// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package main

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/fortunnels/client/internal/auth"
	"github.com/fortunnels/client/internal/config"
	ctrl "github.com/fortunnels/client/internal/control"
)

// watchSessionServer models the login cookie's sliding eight-hour lifetime. The
// server reissues the same session only while the jar still presents it.
type watchSessionServer struct {
	mu     sync.Mutex
	counts watchSessionCounts
}

type watchSessionCounts struct {
	logins, touches int
}

func (s *watchSessionServer) snapshot() watchSessionCounts {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.counts
}

func (s *watchSessionServer) RoundTrip(req *http.Request) (*http.Response, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	resp := &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: http.NoBody}
	cookie, err := req.Cookie("session")
	valid := err == nil && cookie.Value == "serving-session"
	switch req.URL.Path {
	case "/auth/login-local":
		s.counts.logins++
	case "/auth/me":
		s.counts.touches++
		if !valid {
			resp.StatusCode = http.StatusUnauthorized
			return resp, nil
		}
		resp.Body = io.NopCloser(strings.NewReader(`{"authenticated":true}`))
		resp.Header.Add("Set-Cookie", "csrf_token=test-csrf; Path=/")
	default:
		if !valid {
			resp.StatusCode = http.StatusUnauthorized
		}
		return resp, nil
	}
	resp.Header.Add("Set-Cookie", "session=serving-session; Max-Age=28800; Path=/")
	return resp, nil
}

// startSessionWatch exercises the actual authentication result and the shared
// serving entry point with an in-memory transport inside the virtual clock.
func startSessionWatch(t *testing.T, cfg *config.Config) (*watchSessionServer, *http.Client) {
	t.Helper()
	server := &watchSessionServer{}
	previous := http.DefaultTransport
	http.DefaultTransport = server
	t.Cleanup(func() { http.DefaultTransport = previous })
	cfg.ServerURL = "https://session.example"
	cfg.WatchInterval = 24 * time.Hour
	session, err := auth.SetupAuthentication(authOptionsForCLI(cfg))
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	watchTunnel(ctx, ctrl.NewTerminalCoordinator(nil, cancel), &tunnelWatch{
		cfg: cfg, client: session.Client, bearer: session.Bearer, id: "serving-tunnel",
	}, nil)
	synctest.Wait()
	return server, session.Client
}

func TestTunnelWatchSessionSurvivesIdleBoundary(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fixture, client := startSessionWatch(t, &config.Config{Login: "alice", Password: "password"})
		<-time.After(8*time.Hour + 30*time.Second)
		synctest.Wait()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://session.example/api/tunnels?id=serving-tunnel", http.NoBody)
		require.NoError(t, err)
		response, err := client.Do(req)
		require.NoError(t, err)
		require.NoError(t, response.Body.Close())
		if response.StatusCode != http.StatusOK {
			t.Errorf("serving cookie expired after eight hours: status %d", response.StatusCode)
		}
		server := fixture.snapshot()
		require.Equal(t, 1, server.logins)
	})
}

func TestTunnelWatchSessionRenewalModes(t *testing.T) {
	for _, tc := range []struct {
		name      string
		cfg       config.Config
		bootstrap int
		first     int
		periodic  int
	}{
		{"password", config.Config{Login: "alice", Password: "password"}, 1, 1, 2},
		{"explicit bearer", config.Config{Login: "alice", Password: "password", TokenFlagProvided: true, Token: "explicit"}, 0, 0, 0},
		{"configured bearer", config.Config{TokenFromConfigFile: true, Token: "ft_config"}, 0, 0, 0},
		{"guest", config.Config{}, 0, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				fixture, _ := startSessionWatch(t, &tc.cfg)
				<-time.After(24 * time.Second)
				synctest.Wait()
				server := fixture.snapshot()
				require.Equal(t, tc.bootstrap, server.touches)
				<-time.After(time.Second)
				synctest.Wait()
				server = fixture.snapshot()
				if attempts := server.touches - tc.bootstrap; attempts != tc.first {
					t.Errorf("unexpected periodic session probes at 25 seconds: got %d, want %d", attempts, tc.first)
				}
				<-time.After(35 * time.Second)
				synctest.Wait()
				server = fixture.snapshot()
				if attempts := server.touches - tc.bootstrap; attempts != tc.periodic {
					t.Errorf("unexpected periodic session probes after one minute: got %d, want %d", attempts, tc.periodic)
				}
			})
		})
	}
}
