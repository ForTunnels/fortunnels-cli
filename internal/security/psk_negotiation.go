// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package security

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
)

const (
	// StreamVersionV2 identifies the per-stream PSK protocol version.
	StreamVersionV2 = "v2"
	// StreamFieldVersion names the protocol version field in setup messages.
	StreamFieldVersion = "psk"
	// StreamFieldSalt names the endpoint salt field in setup messages.
	StreamFieldSalt = "psk_salt"
	// StreamFeatureV2 identifies server support in data-plane feature headers.
	StreamFeatureV2 = "psk-stream-v2"
	// ClientStreamSaltSize is the number of random bytes in each endpoint salt.
	ClientStreamSaltSize = 16
	legacyGuardMarker    = "FTPSK2"
)

var errStreamSalt = errors.New("security: malformed stream salt")

// ClientStreamNegotiation binds one stream to the preface and both endpoint salts.
type ClientStreamNegotiation struct {
	V2         bool
	Transcript []byte
	ClientSalt [ClientStreamSaltSize]byte
	ServerSalt [ClientStreamSaltSize]byte
}

// NewStreamSalt draws a fresh salt for one stream setup exchange.
func NewStreamSalt() ([ClientStreamSaltSize]byte, error) {
	var salt [ClientStreamSaltSize]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return salt, fmt.Errorf("generate stream salt: %w", err)
	}
	return salt, nil
}

// EncodeStreamSalt returns the canonical lowercase hexadecimal salt representation.
func EncodeStreamSalt(salt [ClientStreamSaltSize]byte) string { return hex.EncodeToString(salt[:]) }

// ParseStreamSalt accepts exactly 32 hexadecimal characters in either case.
func ParseStreamSalt(text string) ([ClientStreamSaltSize]byte, error) {
	var salt [ClientStreamSaltSize]byte
	if len(text) != 2*ClientStreamSaltSize {
		return salt, fmt.Errorf("%w: wrong length", errStreamSalt)
	}
	if _, err := hex.Decode(salt[:], []byte(text)); err != nil {
		return salt, fmt.Errorf("%w: %w", errStreamSalt, err)
	}
	return salt, nil
}
