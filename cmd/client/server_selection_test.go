// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/fortunnels/client/internal/auth"
	"github.com/fortunnels/client/internal/config"
	ctrl "github.com/fortunnels/client/internal/control"
)

func TestTunnelOriginTrust(t *testing.T) {
	t.Run("profile_switch", testTunnelProfileSwitch)
	t.Run("redirect", testTunnelRedirectPolicy)
	t.Run("redirect_credentials", testTunnelRedirectCredentialRequests)
	t.Run("session", testTunnelOriginSession)
	t.Run("inbox_attachment", testInboxUsesSelectedOrigin)
	t.Run("tls", testTunnelUntrustedTLS)
	t.Run("local_rejection", func(t *testing.T) {
		fixture := newOriginTestServer(t)
		path := isolateTunnelProfile(t, fixture.server.URL, "")
		cfg, err := parseTunnelTestArgs(t, "8000", "--server="+fixture.server.URL+"/?private-marker", "--token-file", path)
		require.Nil(t, cfg)
		require.ErrorContains(t, err, "invalid configured server URL")
		require.NotContains(t, err.Error(), "private-marker")
		require.Empty(t, fixture.requests)
	})
}

func testTunnelProfileSwitch(t *testing.T) {
	const savedToken = "ft_saved_fixture"
	a := newOriginTestServer(t)
	b := newOriginTestServer(t)
	for _, row := range []struct {
		name, profile, cli string
		wantServer         *originTestServer
		explicit           bool
	}{
		{name: "profile_only", profile: b.server.URL, wantServer: b},
		{name: "unspecified_profile", wantServer: a},
		{name: "explicit_matches_profile", profile: b.server.URL, cli: b.server.URL + "/", wantServer: b},
		{name: "explicit_matches_compiled", cli: a.server.URL, wantServer: a},
		{name: "override_to_new_port", cli: b.server.URL},
		{name: "override_to_compiled_port", profile: b.server.URL, cli: a.server.URL},
		{name: "override_with_token", profile: b.server.URL, cli: a.server.URL, wantServer: a, explicit: true},
		{name: "override_changes_scheme", profile: b.server.URL, cli: "https" + strings.TrimPrefix(b.server.URL, "http")},
	} {
		t.Run(row.name, func(t *testing.T) {
			content := "version: 3\nagent:\n  authtoken: " + savedToken + "\n"
			if row.profile != "" {
				content += "  server_url: " + row.profile + "\n"
			}
			path := isolateTunnelProfile(t, a.server.URL, content)
			args := []string{"8000"}
			if row.cli != "" {
				args = append(args, "--server", row.cli)
			}
			token := savedToken
			if row.explicit {
				token = "ft_invocation_fixture"
				args = append(args, "--token", token)
			}
			cfg, err := parseTunnelTestArgs(t, args...)
			if row.wantServer == nil {
				require.ErrorContains(t, err, "saved authtoken belongs to a different server")
				require.NotContains(t, err.Error(), savedToken)
				require.Equal(t, 2, exitCodeFor(err))
			} else {
				require.NoError(t, err)
				require.Error(t, runClientWorkflow(cfg))
				require.Equal(t, "Bearer "+token, takeOriginRequest(row.wantServer.requests))
			}
			require.Empty(t, a.requests)
			require.Empty(t, b.requests)
			got, err := os.ReadFile(path)
			require.NoError(t, err)
			require.Equal(t, content, string(got))
		})
	}
	t.Run("default_port_is_equivalent", func(t *testing.T) {
		isolateTunnelProfile(t, "https://example.com", "version: 3\nagent: {authtoken: "+savedToken+"}\n")
		cfg, err := parseTunnelTestArgs(t, "8000", "--server=https://EXAMPLE.COM:443/")
		require.NoError(t, err)
		require.True(t, cfg.TokenFromConfigFile)
		require.Equal(t, "https://example.com", cfg.ServerURL)
	})
}

type originTestServer struct {
	server   *httptest.Server
	requests chan string
}

func newOriginTestServer(t *testing.T) *originTestServer {
	t.Helper()
	fixture := &originTestServer{requests: make(chan string, 8)}
	fixture.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fixture.requests <- r.Header.Get("Authorization")
		w.WriteHeader(http.StatusBadRequest)
	}))
	t.Cleanup(fixture.server.Close)
	return fixture
}

func takeOriginRequest(requests <-chan string) string {
	select {
	case observed := <-requests:
		return observed
	default:
		return ""
	}
}

func testTunnelRedirectPolicy(t *testing.T) {
	for _, status := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		var finalRequests atomic.Int64
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/tunnels" {
				http.Redirect(w, r, "/complete", status)
				return
			}
			finalRequests.Add(1)
			w.WriteHeader(http.StatusBadRequest)
		}))
		t.Cleanup(server.Close)
		isolateTunnelProfile(t, server.URL, "")
		cfg, err := parseTunnelTestArgs(t, "8000", "--server", server.URL)
		require.NoError(t, err)
		require.Error(t, runClientWorkflow(cfg))
		require.EqualValues(t, 1, finalRequests.Load())

		session, err := auth.SetupAuthentication(authOptionsForCLI(cfg))
		require.NoError(t, err)
		source, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+"/auth/login-local", http.NoBody)
		require.NoError(t, err)
		for _, target := range []string{"http://127.0.0.1:1/complete", "https://" + strings.TrimPrefix(server.URL, "http://") + "/complete"} {
			destination, err := http.NewRequestWithContext(t.Context(), http.MethodPost, target, http.NoBody)
			require.NoError(t, err)
			err = session.Client.CheckRedirect(destination, []*http.Request{source})
			require.ErrorContains(t, err, "outside the configured server origin")
			require.NotContains(t, err.Error(), target)
		}
	}
}

func testTunnelRedirectCredentialRequests(t *testing.T) {
	var redirected atomic.Int64
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		redirected.Add(1)
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer destination.Close()

	var logins, creates atomic.Int64
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/auth/login-local":
			logins.Add(1)
			body, err := io.ReadAll(io.LimitReader(r.Body, 4096))
			assert.NoError(t, err)
			assert.Contains(t, string(body), "dummy-test-password")
		case "/api/tunnels":
			creates.Add(1)
			assert.Equal(t, "Bearer explicit-test-token", r.Header.Get("Authorization"))
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		http.Redirect(w, r, destination.URL+"/fixture-private", http.StatusTemporaryRedirect)
	}))
	defer origin.Close()
	isolateTunnelProfile(t, "https://compiled.example", "")

	loginCfg, err := parseTunnelTestArgs(t, "8000", "--server", origin.URL, "--login", "user", "--pass", "dummy-test-password")
	require.NoError(t, err)
	loginSession, err := auth.SetupAuthentication(authOptionsForCLI(loginCfg))
	require.ErrorContains(t, err, "outside the configured server origin")
	require.NotContains(t, err.Error(), "fixture-private")
	require.Nil(t, loginSession.Client)
	require.Empty(t, loginSession.Bearer)
	require.Empty(t, loginSession.CSRF)

	bearerCfg, err := parseTunnelTestArgs(t, "8000", "--server", origin.URL, "--token", "explicit-test-token")
	require.NoError(t, err)
	session, err := auth.SetupAuthentication(authOptionsForCLI(bearerCfg))
	require.NoError(t, err)
	_, err = ctrl.CreateTunnelWithRetry(t.Context(), newCreateRequest(bearerCfg, session.Client, session.Bearer, session.CSRF), ctrl.DefaultInUseRetry(), nil)
	require.ErrorContains(t, err, "outside the configured server origin")
	require.NotContains(t, err.Error(), "fixture-private")
	require.EqualValues(t, 1, logins.Load())
	require.EqualValues(t, 1, creates.Load())
	require.Zero(t, redirected.Load())
}

func testTunnelOriginSession(t *testing.T) {
	const sessionCookie = "session"
	const csrfValue = "test-csrf"
	for _, status := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		var creates, deletes, polls atomic.Int64
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/auth/login-local":
				http.Redirect(w, r, "/login-finished", status)
			case "/login-finished":
				if r.Method != http.MethodPost {
					t.Errorf("login method = %s", r.Method)
				}
				http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "test-session", Path: "/"})
			case "/auth/me":
				http.SetCookie(w, &http.Cookie{Name: "csrf_token", Value: csrfValue, Path: "/"})
			case "/api/tunnels":
				if cookie, err := r.Cookie(sessionCookie); err != nil || cookie.Value != "test-session" {
					t.Error("session request is missing its cookie")
				}
				if r.Method != http.MethodGet && r.Header.Get("X-CSRF-Token") != csrfValue {
					t.Error("session mutation is missing its CSRF header")
				}
				switch r.Method {
				case http.MethodDelete:
					deletes.Add(1)
					w.WriteHeader(http.StatusNoContent)
				case http.MethodGet:
					polls.Add(1)
					if _, err := io.WriteString(w, `{"exists":false,"tunnels":[]}`); err != nil {
						t.Error(err)
					}
				case http.MethodPost:
					creates.Add(1)
					w.WriteHeader(http.StatusBadRequest)
				}

			default:
				t.Errorf("unexpected session request %s %s", r.Method, r.URL.Path)
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		t.Cleanup(server.Close)
		isolateTunnelProfile(t, "https://compiled.example", "version: 3\nagent: {authtoken: ft_other_origin}")
		cfg, err := parseTunnelTestArgs(t, "8000", "--server", server.URL, "--login", "user", "--pass", "dummy-test-password")
		require.NoError(t, err)
		require.False(t, cfg.TokenFromConfigFile)
		session, err := auth.SetupAuthentication(authOptionsForCLI(cfg))
		require.NoError(t, err)
		require.Empty(t, session.Bearer)
		require.Equal(t, csrfValue, session.CSRF)
		_, err = ctrl.CreateTunnelWithRetry(t.Context(), newCreateRequest(cfg, session.Client, session.Bearer, session.CSRF), ctrl.DefaultInUseRetry(), nil)
		require.Error(t, err)
		ctrl.DeleteTunnelWithClient(t.Context(), cfg.ServerURL, "test-tunnel", session.Client, session.Bearer, session.CSRF)
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		var terminal bool
		poll := ctrl.LifecyclePoll{Client: session.Client, ServerURL: cfg.ServerURL, ID: "test-tunnel", Bearer: session.Bearer}
		poll.Run(ctx, func(err error) {
			require.NoError(t, err)
			terminal = true
		}, time.Millisecond)
		cancel()
		require.True(t, terminal)
		require.EqualValues(t, 1, polls.Load())
		require.EqualValues(t, 1, creates.Load())
		require.EqualValues(t, 1, deletes.Load())
	}
}

func testInboxUsesSelectedOrigin(t *testing.T) {
	other := newOriginTestServer(t)
	var attachmentRequests atomic.Int64
	selected := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/tunnels/test-inbox/attach" {
			t.Errorf("unexpected inbox request %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer ft_inbox_profile" {
			t.Error("inbox request is missing its profile token")
		}
		attachmentRequests.Add(1)
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(selected.Close)
	isolateTunnelProfile(t, other.server.URL, "version: 3\nagent:\n  server_url: "+selected.URL+"\n  authtoken: ft_inbox_profile\n")
	cfg, err := parseTunnelTestArgs(t, "--tunnel-id", "test-inbox")
	require.NoError(t, err)
	require.ErrorContains(t, runClientWorkflow(cfg), "HTTP 403")
	require.EqualValues(t, 1, attachmentRequests.Load())
	require.Empty(t, other.requests)
}

func testTunnelUntrustedTLS(t *testing.T) {
	var requests atomic.Int64
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)
	isolateTunnelProfile(t, server.URL, "")
	cfg, err := parseTunnelTestArgs(t, "8000", "--server", server.URL, "--login", "user", "--pass", "dummy-test-password")
	require.NoError(t, err)
	err = runClientWorkflow(cfg)
	require.ErrorContains(t, err, "certificate")
	require.NotContains(t, err.Error(), "dummy-test-password")
	require.Zero(t, requests.Load())
}

func isolateTunnelProfile(t *testing.T, compiled, profile string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "fortunnels.yml")
	if profile != "" {
		require.NoError(t, os.WriteFile(path, []byte(profile), 0o600))
	}
	t.Setenv("FORTUNNELS_CONFIG", path)
	for _, name := range []string{"FORTUNNELS_TOKEN", "FORTUNNELS_PASSWORD", "FORTUNNELS_DP_AUTH_TOKEN", "FORTUNNELS_DP_AUTH_SECRET", "FORTUNNELS_PSK"} {
		t.Setenv(name, "")
	}
	oldServer := defaultServerURL
	defaultServerURL = compiled
	t.Cleanup(func() {
		defaultServerURL = oldServer
		config.SetDefaultServerURL(oldServer)
	})
	return path
}

func parseTunnelTestArgs(t *testing.T, args ...string) (*config.Config, error) {
	t.Helper()
	oldArgs, oldFlags := os.Args, flag.CommandLine
	t.Cleanup(func() { os.Args, flag.CommandLine = oldArgs, oldFlags })
	os.Args = append([]string{"fortunnels"}, args...)
	flag.CommandLine = flag.NewFlagSet("fortunnels", flag.ContinueOnError)
	flag.CommandLine.SetOutput(io.Discard)
	cfg, err := parseConfig()
	if errors.Is(err, flag.ErrHelp) {
		t.Fatal("unexpected help")
	}
	return cfg, err
}
