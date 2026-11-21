// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package security

import (
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"sync"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/fortunnels/client/internal/support"
)

// Legacy frames carry a 4-byte big-endian ciphertext length, a 24-byte
// nonce, and ciphertext with its tag. V2 frames carry the length and
// ciphertext with its tag. V2 authenticates the length and derives the
// nonce from the frame counter.
const (
	lengthFieldSize = 4
	frameHeaderSize = lengthFieldSize + chacha20poly1305.NonceSizeX
	noncePrefixSize = 16
	// maxAEADFrameBytes caps the ciphertext+tag length a peer may declare; it
	// matches the server's limit.
	maxAEADFrameBytes = 16 << 20
	maxFramePlaintext = maxAEADFrameBytes - chacha20poly1305.Overhead
	// initialFrameAlloc is the first receive allocation for a frame body. A
	// larger declared frame grows only as its bytes arrive, so a peer cannot
	// make the client allocate maxAEADFrameBytes before the frame is
	// authenticated.
	initialFrameAlloc = 64 << 10
)

var (
	errFrameLength  = errors.New("security: invalid encrypted frame length")
	errNoTranscript = errors.New("security: stream encryption needs the stream setup transcript")
)

// ClientPSK wraps data-plane streams under the pre-shared secret given with
// --encrypt, using the framing selected by the stream setup exchange.
type ClientPSK struct {
	secret   []byte
	randRead func([]byte) (int, error)
}

// ClientAEAD is one encrypted stream. Its keys, nonce source and associated
// data match the selected framing. Read and Write calls are each serialized.
type ClientAEAD struct {
	base        io.ReadWriteCloser
	seal        cipher.AEAD
	open        cipher.AEAD
	noncePrefix [noncePrefixSize]byte
	encCtr      uint64
	// writeErr records a broken frame boundary or an exhausted counter.
	writeErr error
	rx       clientReadState
	mode     streamFrameMode
	writeMu  sync.Mutex
}

// clientReadState owns serialized reads, buffered plaintext, terminal errors
// and the implicit nonce counter of authenticated v2 frames.
type clientReadState struct {
	mu      sync.Mutex
	err     error
	next    uint64
	pending []byte
}

// NewClientPSK returns the stream wrapper for one pre-shared secret.
func NewClientPSK(secret []byte) *ClientPSK {
	return &ClientPSK{secret: secret, randRead: rand.Read}
}

// Wrap applies published legacy framing to conn using the tunnel's PSK key.
// Negotiated streams use WrapStream to select v2 or guarded legacy instead.
func (c *ClientPSK) Wrap(conn io.ReadWriteCloser, tunnelID string) (io.ReadWriteCloser, error) {
	return c.WrapStream(conn, tunnelID, nil)
}

// Read returns decrypted plaintext; a frame larger than p is delivered across
// several calls.
func (c *ClientAEAD) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.rx.mu.Lock()
	defer c.rx.mu.Unlock()
	if c.rx.err != nil {
		return 0, c.rx.err
	}
	for len(c.rx.pending) == 0 {
		pt, err := c.readFrame()
		if err != nil {
			c.rx.err = err
			return 0, err
		}
		c.rx.pending = pt
	}
	n := copy(p, c.rx.pending)
	c.rx.pending = c.rx.pending[n:]
	if len(c.rx.pending) == 0 {
		c.rx.pending = nil
	}
	return n, nil
}

// readFrame validates the declared length before reading the bounded frame body.
func (c *ClientAEAD) readFrame() ([]byte, error) {
	hdr := make([]byte, c.headerSize())
	if _, err := io.ReadFull(c.base, hdr); err != nil {
		return nil, err
	}
	l := binary.BigEndian.Uint32(hdr[:lengthFieldSize])
	if l < chacha20poly1305.Overhead || l > maxAEADFrameBytes {
		return nil, fmt.Errorf("%w: %d bytes", errFrameLength, l)
	}
	nonce := c.frameNonce(hdr)
	if err := c.checkFrameNonce(nonce); err != nil {
		return nil, err
	}
	buf, err := readFrameBody(c.base, int(l))
	if err != nil {
		return nil, err
	}
	plaintext, err := c.open.Open(nil, nonce, buf, c.frameAAD(hdr[:lengthFieldSize]))
	if err != nil {
		return nil, err
	}
	if c.mode == streamPSKV2 {
		c.rx.next++
	}
	return plaintext, nil
}

// readFrameBody reads size bytes, growing the buffer in doubling steps from
// initialFrameAlloc as bytes arrive instead of allocating size up front.
func readFrameBody(r io.Reader, size int) ([]byte, error) {
	buf := make([]byte, 0, min(size, initialFrameAlloc))
	for len(buf) < size {
		if len(buf) == cap(buf) {
			grown := make([]byte, len(buf), min(2*cap(buf), size))
			copy(grown, buf)
			buf = grown
		}
		n, err := r.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if err != nil && len(buf) < size {
			if errors.Is(err, io.EOF) {
				return nil, io.ErrUnexpectedEOF
			}
			return nil, err
		}
	}
	return buf, nil
}

// Write encrypts p as one or more frames, each within maxAEADFrameBytes.
// Negotiated streams permit retrying a write that sent no bytes. A partial
// negotiated frame or any failed plain legacy write permanently ends writing.
func (c *ClientAEAD) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	written := 0
	for written < len(p) {
		chunk := p[written:min(len(p), written+maxFramePlaintext)]
		complete, err := c.writeFrame(chunk)
		if complete {
			written += len(chunk)
		}
		if err != nil {
			if c.mode != streamPSKV2 && c.mode != streamGuarded {
				c.writeErr = err
			}
			return written, err
		}
	}
	return written, nil
}

func (c *ClientAEAD) writeFrame(p []byte) (bool, error) {
	if c.encCtr == math.MaxUint64 {
		c.writeErr = errNonceExhausted
		return false, c.writeErr
	}
	// Legacy uses a random prefix. Per-stream v2 uses a zero prefix because
	// the two salts and transcript already bind its keys to this stream.
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	copy(nonce, c.noncePrefix[:])
	binary.BigEndian.PutUint64(nonce[noncePrefixSize:], c.encCtr)
	if c.mode != streamPSKV2 && c.mode != streamGuarded {
		c.encCtr++
	}
	// ToUint32Size already validates the size limit, no need for duplicate check
	l, err := support.ToUint32Size(len(p) + chacha20poly1305.Overhead)
	if err != nil {
		return false, err
	}
	headerSize := c.headerSize()
	frame := make([]byte, headerSize, headerSize+len(p)+chacha20poly1305.Overhead)
	binary.BigEndian.PutUint32(frame[:lengthFieldSize], l)
	copy(frame[lengthFieldSize:headerSize], nonce)
	frame = c.seal.Seal(frame, nonce, p, c.frameAAD(frame[:lengthFieldSize]))
	n, err := c.base.Write(frame)
	if c.mode == streamPSKV2 || c.mode == streamGuarded {
		return c.finishV2Write(n, len(frame), err)
	}
	complete := n == len(frame)
	if !complete && err == nil {
		err = io.ErrShortWrite
	}
	return complete, err
}

// Close closes the underlying stream.
func (c *ClientAEAD) Close() error { return c.base.Close() }
