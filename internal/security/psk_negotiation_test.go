// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package security

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestClientStreamSalt_IsFreshHex(t *testing.T) {
	first, err := NewStreamSalt()
	require.NoError(t, err)
	second, err := NewStreamSalt()
	require.NoError(t, err)
	require.NotEqual(t, first, second)
	text := EncodeStreamSalt(first)
	require.Len(t, text, 32)
	require.Equal(t, strings.ToLower(text), text)
	for _, encoded := range []string{text, strings.ToUpper(text)} {
		parsed, parseErr := ParseStreamSalt(encoded)
		require.NoError(t, parseErr)
		require.Equal(t, first, parsed)
	}
}

func TestClientParseStreamSalt_RejectsMalformed(t *testing.T) {
	for _, text := range []string{"", strings.Repeat("a", 31), strings.Repeat("a", 33), strings.Repeat("z", 32), " " + strings.Repeat("a", 31)} {
		_, err := ParseStreamSalt(text)
		require.ErrorIs(t, err, errStreamSalt)
	}
}
