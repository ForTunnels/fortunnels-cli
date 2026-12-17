// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package v1

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestClientRefusalContract(t *testing.T) {
	for _, origin := range []string{"https://test.example", "wss://test.example/ws", "ws://[::1]:8000", "http://127.0.0.1:8123", "http://localhost"} {
		require.True(t, TrustClientSupport(origin), origin)
	}
	for _, origin := range []string{"http://test.example", "ws://example.test", "https://user@evil.test", "file:///tmp/x", "%", "ftp://localhost"} {
		require.False(t, TrustClientSupport(origin), origin)
	}
	for _, code := range []string{"client_retired", "client_revoked"} {
		body := fmt.Sprintf(`{"code":"%s","message":{"malformed":true},"download_url":"https://evil.test"}`, code)
		err := ReadClientRefusal(strings.NewReader(body))
		require.True(t, IsClientRefusal(fmt.Errorf("wrapped: %w", err)))
		require.ErrorContains(t, err, strings.TrimPrefix(code, "client_"))
		require.ErrorContains(t, err, ClientDownloadURL)
		require.NotContains(t, err.Error(), "evil.test")
	}
	for _, raw := range []string{
		"not json", `{"code":"Client_revoked"}`, `{"code":4}`, `{"message":"client_revoked"}`,
		`{"client_support":{"code":"client_revoked"}}`, `{"code":"client_revoked"}` + strings.Repeat(" ", 65536),
	} {
		require.NoError(t, ReadClientRefusal(strings.NewReader(raw)))
	}
}
