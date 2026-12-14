// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	ctrl "github.com/fortunnels/client/internal/control"
	protocolv1 "github.com/fortunnels/client/shared/protocol/v1"
)

func TestReservedRecovery(t *testing.T) {
	const address = "shop.example.test"
	const publicURL = "https://" + address
	for _, tc := range []struct {
		name       string
		response   string
		wantErr    error
		wantServed bool
		cancel     bool
	}{
		{name: "same reservation", response: `{"id":"new","user_id":8,"public_url":"https://shop.example.test"}`, wantServed: true},
		{name: "different host", response: `{"id":"new","user_id":8,"public_url":"https://other.example.test"}`, wantErr: errReservationChanged},
		{name: "different owner", response: `{"id":"new","user_id":9,"public_url":"https://shop.example.test"}`, wantErr: errReservationChanged},
		{name: "interrupted during replacement", cancel: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			var creates, oldPolls, newPolls atomic.Int32
			endpoint := &guestCleanupEndpoint{upgraded: make(chan struct{})}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if websocket.IsWebSocketUpgrade(r) {
					endpoint.ServeHTTP(w, r)
					return
				}
				assert.Equal(t, "Bearer owner-token", r.Header.Get("Authorization"))
				assert.Equal(t, "/api/tunnels", r.URL.Path)
				switch {
				case r.Method == http.MethodGet && r.URL.Query().Get("id") == "old":
					oldPolls.Add(1)
					_, _ = io.WriteString(w, `{"exists":true,"tunnels":[{"id":"old","status":"not active","public_url":"https://shop.example.test"}]}`)
				case r.Method == http.MethodGet && r.URL.Query().Get("id") == "new":
					newPolls.Add(1)
					_, _ = io.WriteString(w, `{"exists":false}`)
				case r.Method == http.MethodPost:
					creates.Add(1)
					var body protocolv1.TunnelCreateRequest
					assert.NoError(t, json.NewDecoder(r.Body).Decode(&body))
					assert.Equal(t, address, body.URL)
					assert.Equal(t, "127.0.0.1:8000", body.TargetAddr)
					if tc.cancel {
						cancel()
						return
					}
					w.WriteHeader(http.StatusCreated)
					_, _ = io.WriteString(w, tc.response)
				default:
					t.Errorf("unexpected %s request to %s", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusBadRequest)
				}
			}))
			defer server.Close()
			isolateTunnelProfile(t, server.URL, "")
			cfg, err := parseTunnelTestArgs(t, "--url", address, "http", "127.0.0.1:8000")
			require.NoError(t, err)
			cfg.WatchInterval, cfg.WatchWS = 20*time.Millisecond, false
			request := newCreateRequest(cfg, server.Client(), "owner-token", "")
			current := &ctrl.CreatedTunnel{TunnelResponse: ctrl.TunnelResponse{ID: "old", UserID: 8, PublicURL: publicURL}}
			err = serveWithReservationRecovery(ctx, cfg, request, current)
			require.ErrorIs(t, err, tc.wantErr)
			require.NotErrorIs(t, ctx.Err(), context.DeadlineExceeded)
			require.EqualValues(t, 1, creates.Load())
			require.EqualValues(t, 1, oldPolls.Load())
			require.Equal(t, tc.wantServed, newPolls.Load() == 1)
		})
	}
}

// TestOwnedTunnelCleanupAfterInterrupt checks that the real serve path can
// delete an owned tunnel even when its serving context is already canceled.
func TestOwnedTunnelCleanupAfterInterrupt(t *testing.T) {
	var deletes atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			assert.Equal(t, "/api/tunnels", r.URL.Path)
			assert.Equal(t, "owned", r.URL.Query().Get("id"))
			assert.Equal(t, "Bearer owner-token", r.Header.Get("Authorization"))
			deletes.Add(1)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	isolateTunnelProfile(t, server.URL, "")
	cfg, err := parseTunnelTestArgs(t, "http", "127.0.0.1:8000")
	require.NoError(t, err)
	request := newCreateRequest(cfg, server.Client(), "owner-token", "")
	created := &ctrl.CreatedTunnel{TunnelResponse: ctrl.TunnelResponse{ID: "owned", UserID: 8}}
	require.NoError(t, serveCreatedTunnel(canceledContext(t), cfg, request, created))
	require.EqualValues(t, 1, deletes.Load())
}
