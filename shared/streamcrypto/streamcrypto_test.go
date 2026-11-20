// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package streamcrypto

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	xhkdf "golang.org/x/crypto/hkdf"
)

func TestKey_DependsOnSecretTunnelAndDirection(t *testing.T) {
	base, err := Key([]byte("secret"), "tunnel-1", ClientToServer)
	require.NoError(t, err)
	require.Len(t, base, KeySize)

	for name, other := range map[string]func() ([]byte, error){
		"other direction": func() ([]byte, error) { return Key([]byte("secret"), "tunnel-1", ServerToClient) },
		"other tunnel":    func() ([]byte, error) { return Key([]byte("secret"), "tunnel-2", ClientToServer) },
		"other secret":    func() ([]byte, error) { return Key([]byte("secret2"), "tunnel-1", ClientToServer) },
	} {
		t.Run(name, func(t *testing.T) {
			key, otherErr := other()
			require.NoError(t, otherErr)
			assert.NotEqual(t, base, key)
		})
	}
	again, err := Key([]byte("secret"), "tunnel-1", ClientToServer)
	require.NoError(t, err)
	assert.Equal(t, base, again, "both ends must derive the same key")
}

// TestKey_MatchesTheSpecifiedSchedule pins the key schedule with literal
// labels and a second HKDF implementation: the client and the server are
// released separately, so a change here breaks every pairing.
func TestKey_MatchesTheSpecifiedSchedule(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	for d, info := range map[Direction]string{
		ClientToServer: "client-to-server\x00t-1",
		ServerToClient: "server-to-client\x00t-1",
	} {
		want := make([]byte, 32)
		_, err := io.ReadFull(xhkdf.New(sha256.New, secret, []byte("fortunnels stream encryption v2"), []byte(info)), want)
		require.NoError(t, err)

		key, err := Key(secret, "t-1", d)

		require.NoError(t, err)
		assert.Equal(t, want, key, info)
	}
}

func TestKey_RejectsEmptySecret(t *testing.T) {
	_, err := Key(nil, "tunnel-1", ClientToServer)
	require.ErrorIs(t, err, ErrEmptySecret)
}

func TestDirection_Peer(t *testing.T) {
	assert.Equal(t, ServerToClient, ClientToServer.Peer())
	assert.Equal(t, ClientToServer, ServerToClient.Peer())
}

func TestTranscript_BindsEveryLineAndTheirBoundaries(t *testing.T) {
	base := Transcript(`{"dst":"localhost:3000"}`, `{"ok":true}`)

	assert.Len(t, base, 32)
	assert.Equal(t, base, Transcript(`{"dst":"localhost:3000"}`, `{"ok":true}`))
	assert.NotEqual(t, base, Transcript(`{"dst":"localhost:3001"}`, `{"ok":true}`))
	assert.NotEqual(t, base, Transcript(`{"dst":"localhost:3000"}`))
	assert.NotEqual(t, Transcript("ab", "c"), Transcript("a", "bc"))
	assert.NotEqual(t, Transcript("a", "b"), Transcript("a", "b", ""), "the line count is bound too")
}

func TestNewRandomField_IsFreshHex(t *testing.T) {
	first, err := NewRandomField()
	require.NoError(t, err)
	second, err := NewRandomField()
	require.NoError(t, err)

	assert.Len(t, first, 2*randomFieldBytes)
	_, err = hex.DecodeString(first)
	require.NoError(t, err)
	assert.NotEqual(t, first, second)
}
