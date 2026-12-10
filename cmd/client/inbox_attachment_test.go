// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xtaci/smux"

	"github.com/fortunnels/client/internal/config"
	ctrl "github.com/fortunnels/client/internal/control"
	protocolv1 "github.com/fortunnels/client/shared/protocol/v1"
	"github.com/fortunnels/client/shared/wsconn"
)

const commandInboxID = "owned-inbox"

type inboxCommandOutput chan string

func inboxFixtureSucceeded(t *testing.T, err error) bool {
	t.Helper()
	if err != nil {
		t.Error(err)
		return false
	}
	return true
}

func (o inboxCommandOutput) Printf(pattern string, args ...any) { o <- fmt.Sprintf(pattern, args...) }
func (o inboxCommandOutput) Println(args ...any)                { o <- fmt.Sprintln(args...) }

func TestRecovery_InboxExitPreservesTunnel(t *testing.T) {
	t.Run("ready and reattach use new grants", testInboxCommandReattach)
	t.Run("failed ready leaves row alone", func(t *testing.T) {
		server, grants := newInboxCommandServer(t, func(_ int, stream *smux.Stream) {
			_, err := stream.Write([]byte("{\"event\":\"tunnel_attach_failed\",\"tunnel_id\":\"owned-inbox\",\"code\":\"tunnel_not_attachable\"}\n"))
			inboxFixtureSucceeded(t, err)
		})
		output := make(inboxCommandOutput, 1)
		err := serveCommandInbox(t.Context(), server.URL, output)
		require.ErrorContains(t, err, "tunnel_not_attachable")
		require.Empty(t, output)
		require.EqualValues(t, 1, grants.Load())
	})
	t.Run("ordinary cleanup is preserved", testOrdinaryCommandCleanup)
}

func testInboxCommandReattach(t *testing.T) {
	firstControl := make(chan struct{})
	allowFirst := make(chan struct{})
	releaseFirst := make(chan struct{})
	secondReady := make(chan struct{})
	server, grants := newInboxCommandServer(t, func(attempt int, stream *smux.Stream) {
		if attempt == 1 {
			close(firstControl)
			<-allowFirst
		}
		_, err := stream.Write([]byte(commandInboxReadyFrame))
		inboxFixtureSucceeded(t, err)
		if attempt == 1 {
			<-releaseFirst
			return
		}
		close(secondReady)
		_, _ = stream.Read(make([]byte, 1))
	})
	t.Cleanup(func() {
		closeIfOpen(allowFirst)
		closeIfOpen(releaseFirst)
	})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	output := make(inboxCommandOutput, 1)
	done := make(chan error, 1)
	go func() { done <- serveCommandInbox(ctx, server.URL, output) }()
	awaitInboxCommand(t, firstControl)
	require.Empty(t, output, "success must wait for the server's ready frame")
	close(allowFirst)
	select {
	case text := <-output:
		require.Contains(t, text, "Webhook inbox attached successfully")
	case <-time.After(3 * time.Second):
		t.Fatal("CLI did not announce readiness")
	}
	close(releaseFirst)
	awaitInboxCommand(t, secondReady)
	require.EqualValues(t, 2, grants.Load(), "each dial needs one fresh grant")
	cancel()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("CLI did not stop after cancel")
	}
}

func closeIfOpen(ch chan struct{}) {
	select {
	case <-ch:
	default:
		close(ch)
	}
}

func awaitInboxCommand(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(4 * time.Second):
		t.Fatal("timed out waiting for inbox attachment")
	}
}

func TestRecovery_RejectsOrdinaryWithoutCreating(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		assert.Equal(t, http.MethodPost, r.Method)
		assert.Equal(t, "/api/tunnels/"+commandInboxID+"/attach", r.URL.Path)
		assert.Equal(t, "Bearer owner-account", r.Header.Get("Authorization"))
		w.WriteHeader(http.StatusConflict)
		inboxFixtureSucceeded(t, json.NewEncoder(w).Encode(protocolv1.APIError{Code: "tunnel_not_attachable"}))
	}))
	defer server.Close()
	err := runClientWorkflow(inboxCommandConfig(server.URL))
	require.ErrorContains(t, err, "tunnel_not_attachable")
	require.EqualValues(t, 1, calls.Load(), "no create, delete or WebSocket request should follow a denial")
}

func testOrdinaryCommandCleanup(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		assert.Equal(t, http.MethodDelete, r.Method)
		assert.Equal(t, "/api/tunnels", r.URL.Path)
		assert.Equal(t, "ordinary", r.URL.Query().Get("id"))
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	ctx, stop := context.WithCancel(t.Context())
	stop()
	cleanup := createdTunnelCleanup(false, func() { ctrl.DeleteTunnelWithClient(ctx, server.URL, "ordinary", nil, "", "") })
	err := waitForDataPlaneServe(ctx, ctrl.NewTerminalCoordinator(nil, nil), make(chan error), cleanup)
	require.NoError(t, err)
	require.EqualValues(t, 1, calls.Load())
}

func inboxCommandConfig(serverURL string) *config.Config {
	return &config.Config{
		ServerURL: serverURL, Token: "owner-account", TokenFlagProvided: true,
		TunnelSelection: config.TunnelSelection{TunnelID: commandInboxID},
		PingInterval:    time.Second, PingTimeout: time.Second, SmuxInterval: time.Second, SmuxTimeout: 5 * time.Second,
		WatchInterval: time.Hour, BackoffInitial: time.Millisecond, BackoffMax: 2 * time.Millisecond,
	}
}

func serveCommandInbox(ctx context.Context, serverURL string, output ctrl.Output) error {
	cfg := inboxCommandConfig(serverURL)
	client := ctrl.NewInboxAttachmentClient(serverURL, nil, cfg.Token, "")
	return serveInboxAttachment(ctx, client, &tunnelWatch{cfg: cfg, id: commandInboxID, bearer: cfg.Token}, output)
}

const commandInboxReadyFrame = "{\"event\":\"tunnel_attach_ready\",\"tunnel_id\":\"owned-inbox\"}\n"

func newInboxCommandServer(t *testing.T, ready func(int, *smux.Stream)) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var grants atomic.Int32
	var dials atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "Bearer owner-account", r.Header.Get("Authorization"))
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/tunnels/"+commandInboxID+"/attach":
			ticket := strconv.Itoa(int(grants.Add(1)))
			inboxFixtureSucceeded(t, json.NewEncoder(w).Encode(protocolv1.TunnelAttachmentResponse{
				Tunnel: protocolv1.Tunnel{
					ID: commandInboxID, Kind: "webhook", Protocol: "http", UserID: 52,
					TargetAddr: "127.0.0.1:8082", PublicURL: "https://inbox.example",
				},
				DPAuth: "dp-key-" + ticket, AttachmentTicket: "ticket-" + ticket,
			}))
		case r.Method == http.MethodGet && r.URL.Path == "/ws":
			dial := int(dials.Add(1))
			ticket := strconv.Itoa(dial)
			assert.Equal(t, "dp-key-"+ticket, r.Header.Get("X-Fortunnels-DP-Auth"))
			assert.Equal(t, "ticket-"+ticket, r.Header.Get(protocolv1.AttachmentHeader))
			serveInboxControl(t, w, r, func(stream *smux.Stream) { ready(dial, stream) })
		case r.Method == http.MethodGet && r.URL.Path == "/api/tunnels":
			_, _ = io.WriteString(w, "[]")
		default:
			t.Errorf("unexpected request to %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	return server, &grants
}

func serveInboxControl(t *testing.T, w http.ResponseWriter, r *http.Request, handle func(*smux.Stream)) {
	t.Helper()
	upgrader := websocket.Upgrader{}
	conn, err := upgrader.Upgrade(w, r, nil)
	if !inboxFixtureSucceeded(t, err) {
		return
	}
	defer conn.Close()
	session, err := smux.Server(wsconn.NewWSConn(conn), smux.DefaultConfig())
	if !inboxFixtureSucceeded(t, err) {
		return
	}
	defer session.Close()
	stream, err := session.AcceptStream()
	if !inboxFixtureSucceeded(t, err) {
		return
	}
	defer stream.Close()
	line, err := bufio.NewReader(stream).ReadString('\n')
	if inboxFixtureSucceeded(t, err) && assert.Equal(t, "{\"proto\":\"control\"}\n", line) {
		handle(stream)
	}
}

// TestCreatedTunnelCleanupPolicyOwnership exercises the actual HTTP cleanup for
// both bearer and cookie-only ownership, including competing local exits.
func TestCreatedTunnelCleanupPolicyOwnership(t *testing.T) {
	for _, bearer := range []string{"owner-token", ""} {
		t.Run(fmt.Sprintf("bearer=%t", bearer != ""), func(t *testing.T) {
			var deletes atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				deletes.Add(1)
				assert.Equal(t, http.MethodDelete, r.Method)
				assert.Equal(t, "csrf-value", r.Header.Get("X-CSRF-Token"))
				if bearer != "" {
					assert.Equal(t, "Bearer "+bearer, r.Header.Get("Authorization"))
				} else {
					cookie, err := r.Cookie("session")
					if assert.NoError(t, err) {
						assert.Equal(t, "owner", cookie.Value)
					}
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			defer server.Close()
			jar, err := cookiejar.New(nil)
			require.NoError(t, err)
			origin, err := url.Parse(server.URL)
			require.NoError(t, err)
			jar.SetCookies(origin, []*http.Cookie{{Name: "session", Value: "owner"}})
			client := &http.Client{Jar: jar}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			cleanup := createdTunnelCleanup(false, func() { ctrl.DeleteTunnelWithClient(ctx, server.URL, "owned", client, bearer, "csrf-value") })
			var wg sync.WaitGroup
			errCh := make(chan error, 1)
			errCh <- assert.AnError
			wg.Go(func() { _ = waitForDataPlaneServe(t.Context(), newTestTerminal(), errCh, cleanup) })
			wg.Go(func() { _ = waitForDataPlaneServe(ctx, newTestTerminal(), make(chan error), cleanup) })
			wg.Wait()
			require.EqualValues(t, 1, deletes.Load())
		})
	}
}

func TestCreatedTunnelCleanupPolicyLegacyBearer(t *testing.T) {
	var deletes atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			deletes.Add(1)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"id":"legacy-guest","user_id":0,"protocol":"http"}`)
	}))
	defer server.Close()
	isolateTunnelProfile(t, server.URL, "")
	cfg, err := parseTunnelTestArgs(t, "8000", "--server", server.URL, "--token", "rejected-token")
	require.NoError(t, err)
	err = runClientWorkflow(cfg)
	require.ErrorContains(t, err, "bearer token was not accepted")
	require.Zero(t, deletes.Load())
}

func TestCreatedTunnelCleanupPolicyOwnedInterrupt(t *testing.T) {
	endpoint := &guestCleanupEndpoint{upgraded: make(chan struct{}), ownedDeletes: make(chan string, 1)}
	require.NoError(t, interruptCreatedTunnel(t, endpoint))
	require.EqualValues(t, 1, endpoint.deletes.Load())
	require.Len(t, endpoint.ownedDeletes, 1)
	require.Equal(t, "tunnel-9", <-endpoint.ownedDeletes)
}
