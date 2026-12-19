// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package control

import (
	"context"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"github.com/fortunnels/client/internal/dataplane"
	protocolv1 "github.com/fortunnels/client/shared/protocol/v1"
	"github.com/fortunnels/client/shared/wsconn"
)

const (
	lifecycleBackoffInitial = time.Second
	lifecycleBackoffMax     = 30 * time.Second
	lifecycleReadTimeout    = 90 * time.Second
)

// lifecycleAttemptResult summarizes one lifecycle WebSocket connection.
type lifecycleAttemptResult struct {
	terminal   bool  // a terminal event ended the watch
	subscribed bool  // the server confirmed the subscription before the connection ended
	err        error // why a non-terminal connection ended
}

// runLifecycleRetries reconnects the lifecycle watch with exponential backoff
// until a terminal event arrives or ctx ends.
func runLifecycleRetries(
	ctx context.Context,
	attempt func(context.Context) lifecycleAttemptResult,
	wait func(context.Context, time.Duration) bool,
) {
	backoff := lifecycleBackoffInitial
	for ctx.Err() == nil {
		result := attempt(ctx)
		if result.terminal || ctx.Err() != nil {
			return
		}
		if result.subscribed {
			// The server accepted this watch, so its drop starts a new failure sequence.
			backoff = lifecycleBackoffInitial
		}
		if result.err != nil {
			logDebug("lifecycle WebSocket unavailable; next retry in %s", backoff)
		}
		if !wait(ctx, backoff) {
			return
		}
		backoff = min(backoff*2, lifecycleBackoffMax)
	}
}

// waitLifecycleRetry sleeps for d and reports false when ctx ended first.
func waitLifecycleRetry(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

type lifecycleWatchRequest struct {
	httpClient *http.Client
	serverURL  string
	tunnelID   string
	bearer     string
	settings   WatchSettings
}

func (w *Watcher) lifecycleWatchAttempt(ctx context.Context, request *lifecycleWatchRequest) lifecycleAttemptResult {
	// handleControlMessage signals the server's "subscribed" acknowledgement here.
	ackCh := make(chan struct{}, 1)
	terminal, err := w.watchLifecycleConnection(ctx, request, ackCh)
	return lifecycleAttemptResult{terminal: terminal, subscribed: len(ackCh) > 0, err: err}
}

type lifecycleDialResult struct {
	conn     *websocket.Conn
	terminal bool
	stop     func()
}

func (w *Watcher) watchLifecycleConnection(ctx context.Context, request *lifecycleWatchRequest, ackCh chan<- struct{}) (bool, error) {
	dialed, err := w.dialLifecycleConnection(ctx, request)
	if dialed.stop != nil {
		defer dialed.stop()
	}
	if dialed.terminal {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	conn := dialed.conn
	defer conn.Close()
	if err := prepareLifecycleConn(conn); err != nil {
		return false, err
	}
	intervalCh := make(chan time.Duration, 1)
	done := make(chan struct{})
	var doneOnce sync.Once
	closed := make(chan struct{})
	go closeLifecycleConn(ctx, conn, done, closed)
	defer func() { doneOnce.Do(func() { close(done) }); <-closed }()
	ticker := startLifecyclePing(conn, done, &doneOnce, request.settings)
	defer ticker.Stop()
	lastStatus := statusActive
	for {
		var msg protocolv1.Envelope
		if readErr := conn.ReadJSON(&msg); readErr != nil {
			return false, readErr
		}
		if w.handleControlMessage(msg, ackCh, intervalCh, done, &doneOnce, request.settings.WatchInterval, &lastStatus) {
			return true, nil
		}
	}
}

func (w *Watcher) dialLifecycleConnection(ctx context.Context, request *lifecycleWatchRequest) (lifecycleDialResult, error) {
	wsURL, err := buildControlWebSocketURL(request.serverURL, request.tunnelID)
	if err != nil {
		return lifecycleDialResult{}, err
	}
	dialer, stopDialCancellation := lifecycleDialer(ctx)
	conn, resp, err := dialer.DialContext(ctx, wsURL, wsDialHeaders(request.httpClient, request.serverURL, request.bearer))
	if resp != nil && resp.Body != nil {
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusForbidden && w.trusted && w.onTerminal != nil {
			if refusal := protocolv1.ReadClientRefusal(resp.Body); refusal != nil {
				w.onTerminal(refusal)
				return lifecycleDialResult{terminal: true, stop: stopDialCancellation}, nil
			}
		}
	}
	if err != nil {
		stopDialCancellation()
		return lifecycleDialResult{}, err
	}
	return lifecycleDialResult{conn: conn, stop: stopDialCancellation}, nil
}

func lifecycleDialer(ctx context.Context) (dialer *websocket.Dialer, stop func()) {
	configured := *websocket.DefaultDialer
	baseDial := configured.NetDialContext
	if baseDial == nil {
		baseDial = (&net.Dialer{}).DialContext
	}
	stopDialCancellation := func() bool { return false }
	configured.NetDialContext = func(dialCtx context.Context, network, addr string) (net.Conn, error) {
		dialConn, dialErr := baseDial(dialCtx, network, addr)
		if dialErr == nil {
			stopDialCancellation = context.AfterFunc(ctx, func() { _ = dialConn.Close() })
		}
		return dialConn, dialErr
	}
	return &configured, func() { stopDialCancellation() }
}

func prepareLifecycleConn(conn *websocket.Conn) error {
	conn.SetReadLimit(wsconn.MaxWebSocketMessageSize)
	if err := conn.SetReadDeadline(time.Now().Add(lifecycleReadTimeout)); err != nil {
		return err
	}
	conn.SetPongHandler(func(string) error { return conn.SetReadDeadline(time.Now().Add(lifecycleReadTimeout)) })
	return nil
}

func closeLifecycleConn(ctx context.Context, conn *websocket.Conn, done <-chan struct{}, closed chan<- struct{}) {
	defer close(closed)
	select {
	case <-ctx.Done():
	case <-done:
	}
	_ = conn.Close()
}

func startLifecyclePing(conn *websocket.Conn, done chan struct{}, doneOnce *sync.Once, settings WatchSettings) *time.Ticker {
	pingInterval, pingTimeout := settings.PingInterval, settings.PingTimeout
	if pingInterval <= 0 {
		pingInterval = 30 * time.Second
	}
	if pingTimeout <= 0 {
		pingTimeout = 5 * time.Second
	}
	ticker := time.NewTicker(pingInterval)
	dataplane.StartControlPingLoop(done, doneOnce, conn, ticker, pingTimeout)
	return ticker
}
