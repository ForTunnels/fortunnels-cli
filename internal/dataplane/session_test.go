// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package dataplane

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/require"

	"github.com/fortunnels/client/internal/config"
)

func TestNextBackoff(t *testing.T) {
	for _, tt := range []struct {
		name                 string
		current, limit, want time.Duration
	}{
		{"double within limit", time.Second, 10 * time.Second, 2 * time.Second},
		{"cap at limit", 5 * time.Second, 8 * time.Second, 8 * time.Second},
		{"exactly at limit", 4 * time.Second, 8 * time.Second, 8 * time.Second},
		{"zero current", 0, 10 * time.Second, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, nextBackoff(tt.current, tt.limit))
		})
	}
}

func TestManager_SessionDialParams(t *testing.T) {
	for _, tt := range []struct{ name, server, token, wantToken string }{
		{"anonymous", "https://example.com", "", ""},
		{"authenticated", "https://example.com?auth=stale", " token with spaces/+ ", "token with spaces/+"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			mgr := NewManager(tt.server, "tunnel-123", tt.token, time.Second, time.Minute, config.RuntimeSettings{})
			raw, headers := mgr.sessionDialParams()
			u, err := url.Parse(raw)
			require.NoError(t, err)
			require.Equal(t, "wss", u.Scheme)
			require.Equal(t, "example.com", u.Host)
			require.Equal(t, "/ws", u.Path)
			require.Equal(t, url.Values{"mode": {"data"}, "tunnel_id": {"tunnel-123"}}, u.Query())
			require.Equal(t, "https://example.com", headers.Get("Origin"))
			require.Equal(t, tt.wantToken, headers.Get(headerDataPlaneAuth))
		})
	}
}

func TestCreateDataPlaneSession_AuthHeader(t *testing.T) {
	type handshake struct {
		header       string
		hasAuthQuery bool
	}
	observed := make(chan handshake, 1)
	release := make(chan struct{})
	upgrader := websocket.Upgrader{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		observed <- handshake{r.Header.Get(headerDataPlaneAuth), r.URL.Query().Has("auth")}
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		<-release
	}))
	defer server.Close()
	defer close(release)
	sess, _, cleanup, err := createDataPlaneSessionWithFeatures(
		dataPlaneEndpoint{serverURL: server.URL + "?auth=stale", tunnelID: "t1", authToken: " fresh-header-token "},
		managerTestSettings(),
	)
	require.NoError(t, err)
	defer cleanup()
	require.NotNil(t, sess)
	select {
	case got := <-observed:
		require.Equal(t, "fresh-header-token", got.header)
		require.False(t, got.hasAuthQuery)
	case <-time.After(time.Second):
		t.Fatal("data-plane handshake not observed")
	}
}
