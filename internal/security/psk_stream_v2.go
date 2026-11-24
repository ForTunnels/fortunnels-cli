// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package security

import (
	"bytes"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"

	"golang.org/x/crypto/chacha20poly1305"
)

var (
	errNoStreamKey         = errors.New("security: no usable stream encryption key")
	errStreamContextLength = errors.New("security: stream context exceeds uint16 length")
	errStreamDowngrade     = errors.New("security: upgraded peer used legacy framing")
	errNonceExhausted      = errors.New("security: stream nonce counter exhausted")
	errPartialFrame        = errors.New("security: frame only partly written")
)

type streamFrameMode uint8

const (
	streamLegacy streamFrameMode = iota
	streamGuarded
	streamPSKV2
)

const (
	clientToServer = "c2s"
	serverToClient = "s2c"
)

// WrapStream applies the negotiated per-stream framing in the client role.
// A nil negotiation selects published legacy framing. An unsuccessful negotiation
// selects guarded legacy framing, which detects downgrade between upgraded peers.
func (c *ClientPSK) WrapStream(conn io.ReadWriteCloser, tunnelID string, negotiation *ClientStreamNegotiation) (io.ReadWriteCloser, error) {
	w, err := c.wrapNegotiated(conn, tunnelID, negotiation, clientToServer)
	if err != nil {
		return nil, err
	}
	return w, nil
}

func (c *ClientPSK) wrapNegotiated(conn io.ReadWriteCloser, tunnelID string, n *ClientStreamNegotiation, send string) (*ClientAEAD, error) {
	if len(c.secret) == 0 {
		return nil, errNoStreamKey
	}
	if n != nil && n.V2 && len(n.Transcript) == 0 {
		return nil, errNoTranscript
	}
	w, err := c.negotiatedAEAD(tunnelID, n, send)
	if err != nil {
		return nil, err
	}
	w.base = conn
	w.mode = streamLegacy
	if n != nil && n.V2 {
		w.mode = streamPSKV2
		return w, nil
	}
	if err := c.initLegacyNonce(w); err != nil {
		return nil, err
	}
	if n != nil {
		w.mode = streamGuarded
		copy(w.noncePrefix[:], legacyGuardMarker)
	}
	return w, nil
}

func (c *ClientPSK) negotiatedAEAD(tunnelID string, n *ClientStreamNegotiation, send string) (*ClientAEAD, error) {
	w := &ClientAEAD{}
	key, err := c.negotiatedKey(tunnelID, n, send)
	if err != nil {
		return nil, err
	}
	w.seal, err = chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("create stream sender: %w", err)
	}
	peer := serverToClient
	if send == serverToClient {
		peer = clientToServer
	}
	key, err = c.negotiatedKey(tunnelID, n, peer)
	if err != nil {
		return nil, err
	}
	w.open, err = chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("create stream receiver: %w", err)
	}
	return w, nil
}

func (c *ClientPSK) initLegacyNonce(w *ClientAEAD) error {
	readRandom := c.randRead
	if readRandom == nil {
		readRandom = rand.Read
	}
	n, err := readRandom(w.noncePrefix[:])
	if err != nil {
		return fmt.Errorf("generate nonce prefix: %w", err)
	}
	if n != len(w.noncePrefix) {
		return fmt.Errorf("generate nonce prefix: %w", io.ErrUnexpectedEOF)
	}
	return nil
}

func (c *ClientPSK) negotiatedKey(tunnelID string, n *ClientStreamNegotiation, direction string) ([]byte, error) {
	if n == nil || !n.V2 {
		h := sha256.New()
		h.Write(c.secret)
		h.Write([]byte(tunnelID))
		return h.Sum(nil), nil
	}
	tunnelLength := len(tunnelID)
	if tunnelLength > math.MaxUint16 {
		return nil, errStreamContextLength
	}
	transcriptLength := len(n.Transcript)
	if transcriptLength > math.MaxUint16 {
		return nil, errStreamContextLength
	}
	salt := append(append([]byte{}, n.ClientSalt[:]...), n.ServerSalt[:]...)
	info := []byte("fortunnels psk-stream v2\x00" + direction + "\x00")
	info = binary.BigEndian.AppendUint16(info, uint16(tunnelLength))
	info = append(info, tunnelID...)
	info = binary.BigEndian.AppendUint16(info, uint16(transcriptLength))
	info = append(info, n.Transcript...)
	key, err := hkdf.Key(sha256.New, c.secret, salt, string(info), 32)
	if err != nil {
		return nil, fmt.Errorf("derive stream key: %w", err)
	}
	return key, nil
}

func (c *ClientAEAD) headerSize() int {
	if c.mode == streamPSKV2 {
		return lengthFieldSize
	}
	return frameHeaderSize
}

func (c *ClientAEAD) frameAAD(length []byte) []byte {
	if c.mode == streamPSKV2 {
		return length
	}
	return nil
}

func (c *ClientAEAD) frameNonce(header []byte) []byte {
	if c.mode != streamPSKV2 {
		return header[lengthFieldSize:]
	}
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	binary.BigEndian.PutUint64(nonce[noncePrefixSize:], c.rx.next)
	return nonce
}

func (c *ClientAEAD) checkFrameNonce(nonce []byte) error {
	switch c.mode {
	case streamLegacy:
		return nil
	case streamPSKV2:
		if c.rx.next == math.MaxUint64 {
			return errNonceExhausted
		}
	case streamGuarded:
		if bytes.HasPrefix(nonce, []byte(legacyGuardMarker)) {
			return errStreamDowngrade
		}
	}
	return nil
}

func (c *ClientAEAD) finishV2Write(n, size int, err error) (bool, error) {
	if n == size {
		c.encCtr++
		return true, err
	}
	if err == nil {
		err = io.ErrShortWrite
	}
	if n > 0 {
		c.writeErr = fmt.Errorf("%w: %w", errPartialFrame, err)
		return false, c.writeErr
	}
	return false, err
}
