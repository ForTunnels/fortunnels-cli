// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package control

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDeleteTunnelWithClientSurvivesCanceledCaller(t *testing.T) {
	var got *http.Request
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Clone(t.Context())
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)

	ctx, cancel := context.WithCancel(t.Context())
	cancel() // cleanup runs after the serve context is gone and must still reach the server
	DeleteTunnelWithClient(ctx, srv.URL, "tun-1", srv.Client(), " token ", " csrf ")

	require.NotNil(t, got, "cleanup request never reached the server")
	assert.Equal(t, http.MethodDelete, got.Method)
	assert.Equal(t, "/api/tunnels", got.URL.Path)
	assert.Equal(t, "tun-1", got.URL.Query().Get("id"))
	assert.Equal(t, "Bearer token", got.Header.Get("Authorization"))
	assert.Equal(t, "csrf", got.Header.Get("X-CSRF-Token"))
}

func TestDeleteTunnelWithClientSkipsEmptyID(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls++ }))
	t.Cleanup(srv.Close)

	DeleteTunnelWithClient(t.Context(), srv.URL, "", srv.Client(), "", "")

	assert.Zero(t, calls)
}

func TestDeleteTunnelWithClientSanitizesLogsOnly(t *testing.T) {
	const baseURL = "https://cleanup.example"
	const prefix = "id[2J&+"
	id := "id\r\n\x1b[2J\u009b\u202e\u2028&+" + strings.Repeat("x", 600)
	display := prefix + strings.Repeat("x", 512-len(prefix))
	for _, tt := range []struct {
		name, serverURL string
		status          int
		result          string
	}{
		{"success", baseURL, http.StatusNoContent, "succeeded tunnelID=" + display},
		{"HTTP failure", baseURL, http.StatusForbidden, "failed tunnelID=" + display + " status=403"},
		{"transport failure", baseURL, 0, "failed tunnelID=" + display + ": "},
		{"invalid URL", "://", 0, "failed tunnelID=" + display + ": "},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var logs capturedOutput
			var requestedID string
			client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				requestedID = req.URL.Query().Get("id")
				if tt.status == 0 {
					return nil, context.DeadlineExceeded
				}
				return &http.Response{StatusCode: tt.status, Body: http.NoBody}, nil
			})}
			auth := requestAuth{client: client}
			auth.deleteTunnel(t.Context(), tt.serverURL, id, &logs)

			if tt.serverURL == baseURL {
				require.Equal(t, id, requestedID)
			} else {
				require.Empty(t, requestedID)
			}
			require.Len(t, logs.lines, 2)
			output := logs.text()
			assert.False(t, strings.ContainsAny(output, "\r\n\x1b\u009b\u202e\u2028"))
			assert.NotContains(t, output, strings.Repeat("x", 513), "HTTP errors can echo the request URL")
			assert.Equal(t, "[WARN] attempting cleanup of tunnel "+display, logs.lines[0])
			assert.Contains(t, logs.lines[1], tt.result)
		})
	}
}
