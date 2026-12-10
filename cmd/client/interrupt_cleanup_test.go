// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	ctrl "github.com/fortunnels/client/internal/control"
)

func canceledContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	return ctx
}

func newTestTerminal() *ctrl.TerminalCoordinator {
	return ctrl.NewTerminalCoordinator(nil, func() {})
}

func TestWaitForProtocol_InterruptRunsCleanupOnce(t *testing.T) {
	var cleanups atomic.Int32

	err := waitForProtocol(canceledContext(t), newTestTerminal(), make(chan error),
		serveExit{onInterrupt: func() { cleanups.Add(1) }})

	require.NoError(t, err)
	assert.Equal(t, int32(1), cleanups.Load())
}

func TestWaitForProtocol_ServeLoopStoppedByInterruptIsNotAFailure(t *testing.T) {
	var cleanups, failures atomic.Int32
	errCh := make(chan error, 1)
	errCh <- context.Canceled

	err := waitForProtocol(canceledContext(t), newTestTerminal(), errCh, serveExit{
		onError:     func(err error) error { failures.Add(1); return err },
		onInterrupt: func() { cleanups.Add(1) },
	})

	require.NoError(t, err)
	assert.Equal(t, int32(1), cleanups.Load())
	assert.Zero(t, failures.Load())
}

func TestWaitForProtocol_DataPlaneFailureSkipsInterruptCleanup(t *testing.T) {
	var cleanups atomic.Int32
	errCh := make(chan error, 1)
	errCh <- assert.AnError

	err := waitForProtocol(t.Context(), newTestTerminal(), errCh,
		serveExit{onInterrupt: func() { cleanups.Add(1) }})

	require.ErrorIs(t, err, assert.AnError)
	assert.Zero(t, cleanups.Load())
}

func TestWaitForProtocol_ServerSideEndSkipsInterruptCleanup(t *testing.T) {
	var cleanups atomic.Int32
	terminal := newTestTerminal()
	terminal.Signal(nil)

	err := waitForProtocol(canceledContext(t), terminal, make(chan error),
		serveExit{onInterrupt: func() { cleanups.Add(1) }})

	require.NoError(t, err)
	assert.Zero(t, cleanups.Load())
}

func TestWaitForDataPlaneServe_InterruptDeletesTunnel(t *testing.T) {
	deleted := make(chan string, 1)
	endpoint := &guestCleanupEndpoint{upgraded: make(chan struct{}), ownedDeletes: deleted}
	err := interruptCreatedTunnel(t, endpoint)
	require.NoError(t, err)
	require.Len(t, deleted, 1)
	assert.Equal(t, "tunnel-9", <-deleted)
}

const cleanupPilotURL = "FORTUNNELS_TEST_CLEANUP_URL"

type guestCleanupEndpoint struct {
	deletes      atomic.Int32
	upgraded     chan struct{}
	ownedDeletes chan string
	upgradeOnce  sync.Once
}

func (endpoint *guestCleanupEndpoint) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !websocket.IsWebSocketUpgrade(r) {
		w.Header().Set("Connection", "close")
	}
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/api/tunnels":
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		if endpoint.ownedDeletes != nil {
			_, _ = io.WriteString(w, `{"id":"tunnel-9","is_guest":false,"user_id":42,"protocol":"http"}`)
		} else {
			_, _ = io.WriteString(w, `{"id":"guest-cleanup","is_guest":true,"user_id":0,"protocol":"http"}`)
		}
	case r.Method == http.MethodDelete:
		endpoint.deletes.Add(1)
		if endpoint.ownedDeletes != nil {
			select {
			case endpoint.ownedDeletes <- r.URL.Query().Get("id"):
			default:
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusForbidden)
	case websocket.IsWebSocketUpgrade(r) && r.URL.Query().Get("mode") == "data":
		if endpoint.upgraded == nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		upgrader := websocket.Upgrader{}
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		endpoint.upgradeOnce.Do(func() { close(endpoint.upgraded) })
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				return
			}
		}
	default:
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"guest-cleanup","is_guest":true,"user_id":0,"status":"active"}`)
	}
}

func TestCreatedTunnelCleanupPolicy(t *testing.T) {
	t.Run("guest_fatal", func(t *testing.T) {
		endpoint := &guestCleanupEndpoint{}
		server := httptest.NewServer(endpoint)
		t.Cleanup(server.Close)
		isolateTunnelProfile(t, server.URL, "")
		cfg, err := parseTunnelTestArgs(t, "8000", "--server", server.URL)
		require.NoError(t, err)
		err = runClientWorkflow(cfg)
		require.ErrorContains(t, err, "Data-plane serve stopped")
		require.ErrorContains(t, err, "--dp-auth-secret")
		if removed := endpoint.deletes.Load(); removed != 0 {
			t.Errorf("guest fatal exit must send zero DELETEs: got %d", removed)
		}
	})

	t.Run("guest_interrupt", func(t *testing.T) {
		endpoint := &guestCleanupEndpoint{upgraded: make(chan struct{})}
		require.NoError(t, interruptCreatedTunnel(t, endpoint))
		if removed := endpoint.deletes.Load(); removed != 0 {
			t.Errorf("guest interrupt must send zero DELETEs: got %d", removed)
		}
	})
}

func interruptCreatedTunnel(t *testing.T, endpoint *guestCleanupEndpoint) error {
	t.Helper()
	server := httptest.NewServer(endpoint)
	t.Cleanup(server.Close)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	executable, err := os.Executable()
	require.NoError(t, err)
	cmd := exec.CommandContext(ctx, executable, "-test.run=^TestGuestCleanupChild$")
	cmd.Env = append(os.Environ(), cleanupPilotURL+"="+server.URL)
	var output bytes.Buffer
	cmd.Stdout = &output
	cmd.Stderr = &output
	require.NoError(t, cmd.Start())
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-endpoint.upgraded:
	case childErr := <-done:
		t.Fatalf("client exited before the live upgrade: %v\n%s", childErr, output.String())
	case <-ctx.Done():
		<-done
		t.Fatalf("client upgrade did not arrive before the test deadline\n%s", output.String())
	}
	require.NoError(t, cmd.Process.Signal(os.Interrupt))
	if err = <-done; err != nil {
		t.Log(output.String())
	}
	return err
}

func TestGuestCleanupChild(t *testing.T) {
	server := os.Getenv(cleanupPilotURL)
	if server == "" {
		return
	}
	isolateTunnelProfile(t, server, "")
	cfg, err := parseTunnelTestArgs(t, "8000", "--server", server)
	require.NoError(t, err)
	require.NoError(t, runClientWorkflow(cfg))
}
