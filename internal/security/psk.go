// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package security

import (
	"bytes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/fortunnels/client/internal/support"
	"github.com/fortunnels/client/shared/streamcrypto"
)

// Each frame is [ciphertext length (4 bytes, big-endian) | nonce (24 bytes) | ciphertext+tag].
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
	errFrameLength    = errors.New("security: invalid encrypted frame length")
	errFrameSequence  = errors.New("security: encrypted frame out of sequence")
	errFrameReflected = errors.New("security: encrypted frame reflected from this side")
	errNoTranscript   = errors.New("security: stream encryption needs the stream setup transcript")
)

// ClientPSK wraps data-plane streams with stream encryption v2 (package
// streamcrypto) under the pre-shared secret given with --encrypt.
type ClientPSK struct {
	secret   []byte
	randRead func([]byte) (int, error)
}

// ClientAEAD is one encrypted stream. It seals under the key of its own
// direction and opens under the key of the peer's, and every frame in both
// directions carries the stream's setup transcript as associated data.
type ClientAEAD struct {
	base        io.ReadWriteCloser
	seal        cipher.AEAD
	open        cipher.AEAD
	aad         []byte
	noncePrefix [noncePrefixSize]byte
	encCtr      uint64
	// writeErr ends the stream for writing after any failed write: a retry
	// would skip the consumed counter, which the peer rejects.
	writeErr error
	rx       rxSequence
	pending  []byte // decrypted plaintext not yet returned
}

// rxSequence is the nonce sequence the peer's frames must follow: one nonce
// prefix for the whole stream and a counter that starts at 0 and grows by one
// per frame, as every version 2 writer sends them. The transcript ties frames
// to one stream; this check rejects a replayed, reordered or dropped frame
// within it, and a frame reflected from this side's own writes.
type rxSequence struct {
	prefix  [noncePrefixSize]byte
	next    uint64
	started bool
}

// check reports whether nonce is the next one in the sequence. It does not
// advance the sequence; accept does that once the frame is authenticated.
func (s *rxSequence) check(nonce, ownPrefix []byte) error {
	prefix, counter := nonce[:noncePrefixSize], binary.BigEndian.Uint64(nonce[noncePrefixSize:])
	if bytes.Equal(prefix, ownPrefix) {
		return errFrameReflected
	}
	if !s.started {
		if counter != 0 {
			return fmt.Errorf("%w: first frame has counter %d", errFrameSequence, counter)
		}
		return nil
	}
	if !bytes.Equal(prefix, s.prefix[:]) || counter != s.next {
		return fmt.Errorf("%w: want counter %d", errFrameSequence, s.next)
	}
	return nil
}

func (s *rxSequence) accept(nonce []byte) {
	if !s.started {
		copy(s.prefix[:], nonce[:noncePrefixSize])
		s.started = true
	}
	s.next = binary.BigEndian.Uint64(nonce[noncePrefixSize:]) + 1
}

// NewClientPSK returns the stream wrapper for one pre-shared secret.
func NewClientPSK(secret []byte) *ClientPSK {
	return &ClientPSK{secret: secret, randRead: rand.Read}
}

// Wrap returns conn encrypted with stream encryption v2 for tunnelID. The
// client sends under the client-to-server key and reads under the
// server-to-client key; transcript is streamcrypto.Transcript of the stream's
// setup lines, which the server computes the same way.
func (c *ClientPSK) Wrap(conn io.ReadWriteCloser, tunnelID string, transcript []byte) (io.ReadWriteCloser, error) {
	return c.wrap(conn, tunnelID, transcript, streamcrypto.ClientToServer)
}

// wrap builds a stream that sends as send and reads the peer direction. Tests
// use the server direction to play the server's side of a stream.
func (c *ClientPSK) wrap(conn io.ReadWriteCloser, tunnelID string, transcript []byte, send streamcrypto.Direction) (*ClientAEAD, error) {
	if len(transcript) == 0 {
		return nil, errNoTranscript
	}
	seal, err := c.directionAEAD(tunnelID, send)
	if err != nil {
		return nil, err
	}
	open, err := c.directionAEAD(tunnelID, send.Peer())
	if err != nil {
		return nil, err
	}
	w := &ClientAEAD{base: conn, seal: seal, open: open, aad: transcript}
	readRandom := c.randRead
	if readRandom == nil {
		readRandom = rand.Read
	}
	n, randErr := readRandom(w.noncePrefix[:])
	if randErr != nil {
		return nil, fmt.Errorf("generate nonce prefix: %w", randErr)
	}
	if n != len(w.noncePrefix) {
		return nil, fmt.Errorf("generate nonce prefix: %w", io.ErrUnexpectedEOF)
	}
	return w, nil
}

func (c *ClientPSK) directionAEAD(tunnelID string, d streamcrypto.Direction) (cipher.AEAD, error) {
	key, err := streamcrypto.Key(c.secret, tunnelID, d)
	if err != nil {
		return nil, fmt.Errorf("derive stream key: %w", err)
	}
	a, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("create client AEAD: %w", err)
	}
	return a, nil
}

// Read returns decrypted plaintext; a frame larger than p is delivered across
// several calls.
func (c *ClientAEAD) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for len(c.pending) == 0 {
		pt, err := c.readFrame()
		if err != nil {
			return 0, err
		}
		c.pending = pt
	}
	n := copy(p, c.pending)
	c.pending = c.pending[n:]
	if len(c.pending) == 0 {
		c.pending = nil
	}
	return n, nil
}

// readFrame validates the declared length and the nonce sequence before
// reading the frame body.
func (c *ClientAEAD) readFrame() ([]byte, error) {
	hdr := make([]byte, frameHeaderSize)
	if _, err := io.ReadFull(c.base, hdr); err != nil {
		return nil, err
	}
	l := binary.BigEndian.Uint32(hdr[:lengthFieldSize])
	if l < chacha20poly1305.Overhead || l > maxAEADFrameBytes {
		return nil, fmt.Errorf("%w: %d bytes", errFrameLength, l)
	}
	nonce := hdr[lengthFieldSize:]
	if err := c.rx.check(nonce, c.noncePrefix[:]); err != nil {
		return nil, err
	}
	buf, err := readFrameBody(c.base, int(l))
	if err != nil {
		return nil, err
	}
	plaintext, err := c.open.Open(nil, nonce, buf, c.aad)
	if err != nil {
		return nil, err
	}
	c.rx.accept(nonce)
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
// After a failed write every later write reports the same error.
func (c *ClientAEAD) Write(p []byte) (int, error) {
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	written := 0
	for written < len(p) {
		chunk := p[written:min(len(p), written+maxFramePlaintext)]
		if err := c.writeFrame(chunk); err != nil {
			c.writeErr = err
			return written, err
		}
		written += len(chunk)
	}
	return written, nil
}

func (c *ClientAEAD) writeFrame(p []byte) error {
	// XChaCha20-Poly1305 requires a 24-byte nonce: a random 16-byte prefix
	// fixed per stream, then an 8-byte counter that grows by one per frame.
	// Every stream of a tunnel shares the direction key, so the random prefix
	// keeps a (key, nonce) pair from repeating across streams.
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	copy(nonce, c.noncePrefix[:])
	binary.BigEndian.PutUint64(nonce[noncePrefixSize:], c.encCtr)
	c.encCtr++
	// ToUint32Size already validates the size limit, no need for duplicate check
	l, err := support.ToUint32Size(len(p) + chacha20poly1305.Overhead)
	if err != nil {
		return err
	}
	frame := make([]byte, frameHeaderSize, frameHeaderSize+len(p)+chacha20poly1305.Overhead)
	binary.BigEndian.PutUint32(frame[:lengthFieldSize], l)
	copy(frame[lengthFieldSize:], nonce)
	frame = c.seal.Seal(frame, nonce, p, c.aad)
	_, err = c.base.Write(frame)
	return err
}

// Close closes the underlying stream.
func (c *ClientAEAD) Close() error { return c.base.Close() }
