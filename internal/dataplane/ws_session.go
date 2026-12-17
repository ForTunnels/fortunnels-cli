// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package dataplane

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/xtaci/smux"

	"github.com/fortunnels/client/internal/config"
	protocolv1 "github.com/fortunnels/client/shared/protocol/v1"
	"github.com/fortunnels/client/shared/wsconn"
)

var errInvalidWebsocketURL = errors.New("invalid websocket url")

type websocketDialResult struct {
	resources *sessionResources
	response  *http.Response
}

func (m *Manager) dialSession(ctx context.Context, settings config.RuntimeSettings, handler LifecycleHandler) (websocketDialResult, error) {
	if m.endpoint.inboxGrant != nil {
		return m.dialInboxSession(ctx, settings, handler)
	}
	wsURL, headers := m.sessionDialParams()
	if wsURL == "" {
		return websocketDialResult{}, errInvalidWebsocketURL
	}
	setup := lifecycleSetup{handler: handler, tunnelID: m.endpoint.tunnelID}
	if handler != nil && handoffAllowed(wsURL, headers) {
		headers.Set(handoffHeader, handoffFeature)
	}
	return dialSessionWithHeaders(ctx, wsURL, settings, &websocketSessionSetup{headers: headers, lifecycle: setup, source: m})
}

const (
	inboxAttachmentEpisode = 150 * time.Second
	inboxAttachmentTimeout = 5 * time.Second
)

// InboxGrant returns fresh headers for one upgrade attempt. A failed request
// reports whether it can be retried within the current attachment episode.
type InboxGrant func(context.Context) (headers http.Header, retryable bool, err error)

// NewInboxAttachmentManager creates the data plane for a webhook inbox. The
// manager owns grant retries, readiness, and reconnection of the live session.
func NewInboxAttachmentManager(tunnel *IncomingTunnel, runtime config.RuntimeSettings, grant InboxGrant) *Manager {
	mgr := newIncomingDataPlaneManager(tunnel, runtime)
	mgr.endpoint.inboxGrant = grant
	return mgr
}

func (m *Manager) dialInboxSession(ctx context.Context, settings config.RuntimeSettings, handler LifecycleHandler) (websocketDialResult, error) {
	grantCtx, cancel := context.WithTimeout(ctx, inboxAttachmentTimeout)
	headers, retryable, err := m.endpoint.inboxGrant(grantCtx)
	cancel()
	if err != nil {
		if !retryable {
			err = permanentError{err}
		}
		return websocketDialResult{}, err
	}

	dial, err := m.endpoint.inboxDialParams(headers)
	if err != nil {
		return websocketDialResult{}, errInvalidWebsocketURL
	}
	attemptCtx, cancel := context.WithTimeout(ctx, inboxAttachmentTimeout)
	defer cancel()
	deadline, _ := attemptCtx.Deadline()
	setup := websocketSessionSetup{
		headers:   dial.headers,
		lifecycle: lifecycleSetup{handler: handler, ready: &readyHandshake{inboxID: m.endpoint.tunnelID, deadline: deadline}},
	}
	result, err := dialSessionWithHeaders(attemptCtx, dial.wsURL, settings, &setup)
	if err != nil {
		return websocketDialResult{}, classifyInboxDialError(result.response, err)
	}
	return result, nil
}

func (e dataPlaneEndpoint) inboxDialParams(grant http.Header) (dialRequest, error) {
	dial, err := e.dialParams()
	if err != nil {
		return dialRequest{}, err
	}
	endpoint, err := url.Parse(dial.wsURL)
	if err != nil {
		return dialRequest{}, err
	}
	// The current server uses mode=data to dispatch to the scoped data plane.
	endpoint.RawQuery = url.Values{"mode": {"data"}, "scope": {"dataplane"}, "tunnel_id": {e.tunnelID}}.Encode()
	endpoint.Fragment = ""
	dial.wsURL = endpoint.String()
	for _, name := range []string{"Authorization", "Cookie", headerDataPlaneAuth, protocolv1.AttachmentHeader} {
		dial.headers.Del(name)
		for _, value := range grant.Values(name) {
			dial.headers.Add(name, value)
		}
	}
	return dial, nil
}

var (
	errInboxUpgrade       = errors.New("inbox data-plane connection failed before readiness")
	errInboxUpgradeDenied = errors.New("inbox data-plane upgrade rejected")
)

func classifyInboxDialError(response *http.Response, err error) error {
	var permanent permanentError
	if errors.As(err, &permanent) {
		return err
	}
	if response != nil && response.StatusCode != http.StatusSwitchingProtocols {
		return permanentError{fmt.Errorf("%w (HTTP %d)", errInboxUpgradeDenied, response.StatusCode)}
	}
	if errors.Is(err, errInboxReadyEnded) {
		return errInboxReadyEnded
	}
	var network *net.OpError
	if errors.As(err, &network) || errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return errInboxUpgrade
	}
	return permanentError{errInboxUpgrade}
}

// websocketSessionSetup is what one session dial sends and expects: the
// request headers and the optional lifecycle handler.
type websocketSessionSetup struct {
	source    *Manager
	headers   http.Header
	lifecycle lifecycleSetup
}

func dialSessionWithHeaders(ctx context.Context, wsURL string, settings config.RuntimeSettings, setup *websocketSessionSetup) (websocketDialResult, error) {
	conn, resp, stopCancellation, err := dialWebSocketContext(ctx, wsURL, setup.headers)
	defer stopCancellation()
	if resp != nil && resp.Body != nil {
		if refusal := upgradeRefusal(resp, wsURL); refusal != nil {
			err = refusal
		}
		_ = resp.Body.Close()
	}
	result := websocketDialResult{response: resp}
	if err != nil {
		return result, err
	}
	var group *parallelSession
	if setup.source != nil && setup.headers.Get(handoffHeader) == handoffFeature && resp != nil && resp.Header.Get(handoffHeader) == handoffFeature {
		group = newParallelSession(setup.source, setup.lifecycle.handler)
		setup.lifecycle.offer = group.offer
	}
	resources, err := initializeSession(conn, settings, setup.lifecycle)
	if group != nil {
		if err != nil {
			group.cancel()
		} else {
			group.bind(resources)
			resources = &sessionResources{sess: group}
		}
	}
	stopCancellation()
	if err == nil && ctx.Err() != nil {
		resources.close()
		return result, ctx.Err()
	}
	result.resources = resources
	return result, err
}

func upgradeRefusal(resp *http.Response, wsURL string) error {
	if resp != nil && resp.StatusCode == http.StatusForbidden && resp.Body != nil && protocolv1.TrustClientSupport(wsURL) {
		if refusal := protocolv1.ReadClientRefusal(resp.Body); refusal != nil {
			return permanentError{refusal}
		}
	}
	return nil
}

type wsKeepaliveConn interface {
	SetReadDeadline(time.Time) error
	SetPongHandler(func(string) error)
}

func configureWSReadKeepalive(conn wsKeepaliveConn) {
	//nolint:errcheck // best-effort read deadline
	_ = conn.SetReadDeadline(time.Now().Add(wsReadTimeout))
	conn.SetPongHandler(func(string) error {
		//nolint:errcheck // pong handler best-effort deadline refresh
		_ = conn.SetReadDeadline(time.Now().Add(wsReadTimeout))
		return nil
	})
}

func setupWSSmuxSession(conn *websocket.Conn, settings config.RuntimeSettings) (*smux.Session, error) {
	configureWSReadKeepalive(conn)

	cfg := smux.DefaultConfig()
	cfg.KeepAliveInterval = settings.SmuxKeepAliveInterval
	cfg.KeepAliveTimeout = settings.SmuxKeepAliveTimeout

	sess, err := smux.Client(wsconn.NewWSConn(conn), cfg)
	if err != nil {
		return nil, err
	}
	return sess, nil
}

// StartPingLoop sends WebSocket ping frames until done is closed.
func StartPingLoop(done <-chan struct{}, conn *websocket.Conn, ticker *time.Ticker, pingTimeout time.Duration) {
	go func() {
		for {
			select {
			case <-ticker.C:
				deadline := time.Now().Add(pingTimeout)
				//nolint:errcheck // best-effort ping
				_ = conn.WriteControl(websocket.PingMessage, nil, deadline)
			case <-done:
				return
			}
		}
	}()
}

// StartControlPingLoop sends pings and closes done when a ping write fails.
func StartControlPingLoop(
	done chan struct{},
	doneOnce *sync.Once,
	conn *websocket.Conn,
	ticker *time.Ticker,
	pingTimeout time.Duration,
) {
	go func() {
		for {
			select {
			case <-ticker.C:
				deadline := time.Now().Add(pingTimeout)
				if err := conn.WriteControl(websocket.PingMessage, nil, deadline); err != nil {
					doneOnce.Do(func() { close(done) })
					return
				}
			case <-done:
				return
			}
		}
	}()
}

func sleepReconnectBackoffContext(ctx context.Context, stopped func() bool, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil && !stopped()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	pollEvery := min(d, 50*time.Millisecond)
	poll := time.NewTicker(pollEvery)
	defer poll.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-timer.C:
			return !stopped()
		case <-poll.C:
		}
		if stopped() {
			return false
		}
	}
}
