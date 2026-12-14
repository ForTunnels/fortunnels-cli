// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package control

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRewriteIngressPublicURL(t *testing.T) {
	srv := "https://fortunnels.ru"
	assert.Equal(t, "tcp://fortunnels.ru:30000", rewriteIngressPublicURL(srv, "tcp://127.0.0.1:30000"))
	assert.Equal(t, "tcp://fortunnels.ru:30000", rewriteIngressPublicURL(srv, "tcp://0.0.0.0:30000"))
	assert.Equal(t, "udp://fortunnels.ru:10001", rewriteIngressPublicURL(srv, "udp://127.0.0.1:10001"))
	assert.Equal(t, "https://x.example/t", rewriteIngressPublicURL(srv, "https://x.example/t"))
	assert.Equal(t, "tcp://already.example:1", rewriteIngressPublicURL(srv, "tcp://already.example:1"))
	assert.Equal(t, "tcp://127.0.0.1:9", rewriteIngressPublicURL("", "tcp://127.0.0.1:9"))
	assert.Equal(t, "tcp://127.0.0.1:9", rewriteIngressPublicURL("not-a-url", "tcp://127.0.0.1:9"))
}

func TestResponseUnmarshal(t *testing.T) {
	for _, tt := range []struct {
		name       string
		payload    string
		wantUserID int64
		wantGuest  bool
	}{
		{"account", `{"id":"test-tunnel","user_id":100,"is_guest":false}`, 100, false},
		{"guest", `{"id":"test-tunnel","user_id":0,"is_guest":true}`, 0, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var resp TunnelResponse
			require.NoError(t, json.Unmarshal([]byte(tt.payload), &resp))
			assert.Equal(t, "test-tunnel", resp.ID)
			assert.Equal(t, tt.wantUserID, resp.UserID)
			assert.Equal(t, tt.wantGuest, resp.IsGuest)
		})
	}
}
