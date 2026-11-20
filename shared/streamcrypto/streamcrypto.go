// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

// Package streamcrypto holds the parts of data-plane stream encryption v2
// that the client and the server must compute identically: negotiation names,
// the per-direction key schedule and the setup transcript bound into every
// frame.
//
// Version 2 replaces the v1 key, a bare SHA-256 of secret and tunnel ID that
// both directions shared, with one HKDF-SHA256 key per direction. Every frame
// of a stream authenticates the stream's plaintext setup (its preface line
// and, when the stream has one, the setup acknowledgement), so a frame cannot
// be moved to another stream and a rewritten preface fails authentication.
package streamcrypto

import (
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
)

// ErrEmptySecret reports a missing pre-shared secret; version 2 never derives
// a key from an empty one.
var ErrEmptySecret = errors.New("stream encryption v2: empty secret")

const (
	// RequestHeader is the data-plane WebSocket upgrade request header with
	// which a client asks for stream encryption v2 on every stream of the
	// session.
	RequestHeader = "X-Fortunnels-Stream-Encryption"
	// VersionV2 is the RequestHeader value that selects version 2.
	VersionV2 = "v2"
	// FeatureV2 is the token a server lists in the data-plane features header
	// of the upgrade response when it honors RequestHeader. A client that asked
	// for version 2 refuses a session whose response lacks it, so a stripped
	// header cannot downgrade the session to version 1.
	FeatureV2 = "stream-encryption-v2"
	// StreamIDField is the preface field that carries the random stream ID the
	// opener of a version 2 stream chooses.
	StreamIDField = "sid"
	// ClientNonceField is the setup acknowledgement field that carries the
	// client's random contribution to a server-opened version 2 stream.
	ClientNonceField = "cid"
)

// Direction names the sender of a stream direction; each direction has its
// own key.
type Direction uint8

const (
	// ClientToServer is the direction the client encrypts.
	ClientToServer Direction = iota
	// ServerToClient is the direction the server encrypts.
	ServerToClient
)

// Peer returns the opposite direction, the one a sender of d decrypts.
func (d Direction) Peer() Direction {
	if d == ClientToServer {
		return ServerToClient
	}
	return ClientToServer
}

func (d Direction) label() string {
	if d == ClientToServer {
		return "client-to-server"
	}
	return "server-to-client"
}

const (
	keySalt         = "fortunnels stream encryption v2"
	transcriptLabel = "fortunnels stream encryption v2 transcript"
	// KeySize is the length of a derived key, the XChaCha20-Poly1305 key size.
	KeySize = 32
	// randomFieldBytes is the entropy of a stream ID or client nonce.
	randomFieldBytes = 16
)

// Key derives the key of one direction of a tunnel's streams from the shared
// secret with HKDF-SHA256. The tunnel ID and the direction are the context, so
// keys never repeat across tunnels or directions.
func Key(secret []byte, tunnelID string, d Direction) ([]byte, error) {
	if len(secret) == 0 {
		return nil, ErrEmptySecret
	}
	key, err := hkdf.Key(sha256.New, secret, []byte(keySalt), d.label()+"\x00"+tunnelID, KeySize)
	if err != nil {
		return nil, fmt.Errorf("stream encryption v2: derive key: %w", err)
	}
	return key, nil
}

// Transcript returns the associated data of a stream's frames:
// SHA-256(label || SHA-256(line 1) || ... || SHA-256(line n)) over the
// stream's setup lines in order, each without surrounding whitespace. Hashing
// each line to a fixed size keeps the split between lines from shifting.
func Transcript(lines ...string) []byte {
	h := sha256.New()
	h.Write([]byte(transcriptLabel))
	for _, line := range lines {
		digest := sha256.Sum256([]byte(line))
		h.Write(digest[:])
	}
	return h.Sum(nil)
}

// NewRandomField returns a fresh random stream ID or client nonce: 16 random
// bytes as lowercase hex.
func NewRandomField() (string, error) {
	var b [randomFieldBytes]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("stream encryption v2: random field: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}
