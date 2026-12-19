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

	protocolv1 "github.com/fortunnels/client/shared/protocol/v1"
	"github.com/fortunnels/client/shared/wsconn"
)

var errInvalidWebsocketURL = errors.New("invalid websocket url")

type websocketDialResult struct {
	resources *sessionResources
	response  *http.Response
}

func (m *Manager) dialSession(ctx context.Context, settings RuntimeSettings, handler LifecycleHandler) (websocketDialResult, error) {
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
		headers.Set(moveHeader, moveFeature)
		headers.Set(drainHeader, drainFeature)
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
func NewInboxAttachmentManager(tunnel *IncomingTunnel, runtime RuntimeSettings, grant InboxGrant) *Manager {
	mgr := newIncomingDataPlaneManager(tunnel, runtime)
	mgr.endpoint.inboxGrant = grant
	return mgr
}

func (m *Manager) dialInboxSession(ctx context.Context, settings RuntimeSettings, handler LifecycleHandler) (websocketDialResult, error) {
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

func dialSessionWithHeaders(ctx context.Context, wsURL string, settings RuntimeSettings, setup *websocketSessionSetup) (websocketDialResult, error) {
	conn, resp, stopCancellation, err := dialWebSocketContext(ctx, wsURL, setup.headers)
	defer stopCancellation()
	err = closeUpgradeResponse(resp, wsURL, err)
	result := websocketDialResult{response: resp}
	if err != nil {
		return result, err
	}
	group := negotiateParallelSession(setup, resp)
	resources, err := initializeSession(conn, settings, setup.lifecycle)
	resources = attachParallelSession(group, resources, err)
	stopCancellation()
	if err == nil && ctx.Err() != nil {
		resources.close()
		return result, ctx.Err()
	}
	result.resources = resources
	return result, err
}

func closeUpgradeResponse(resp *http.Response, wsURL string, err error) error {
	if resp == nil || resp.Body == nil {
		return err
	}
	if refusal := upgradeRefusal(resp, wsURL); refusal != nil {
		err = refusal
	}
	_ = resp.Body.Close()
	return err
}

func negotiateParallelSession(setup *websocketSessionSetup, resp *http.Response) *parallelSession {
	if setup.source == nil || resp == nil || !parallelNegotiated(setup.headers, resp.Header) {
		return nil
	}
	group := newParallelSession(setup.source, setup.lifecycle.handler)
	group.moveEnabled = setup.headers.Get(moveHeader) == moveFeature && resp.Header.Get(moveHeader) == moveFeature
	group.drainEnabled = setup.headers.Get(drainHeader) == drainFeature && resp.Header.Get(drainHeader) == drainFeature
	setup.lifecycle.offer = group.offer
	return group
}

func attachParallelSession(group *parallelSession, resources *sessionResources, err error) *sessionResources {
	if group == nil {
		return resources
	}
	if err != nil {
		group.cancel()
		return resources
	}
	group.bind(resources)
	return &sessionResources{sess: group}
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

func setupWSSmuxSession(conn *websocket.Conn, settings RuntimeSettings) (*smux.Session, error) {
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

const (
	drainFeature = "gateway-move-v2"
	drainHeader  = "X-Fortunnels-Gateway-Drain"
	moveFeature  = "gateway-move-v1"
	moveHeader   = "X-Fortunnels-Gateway-Move"
	moveTicket   = "X-Fortunnels-Gateway-Ticket"
)

func parallelNegotiated(req, resp http.Header) bool {
	return req.Get(moveHeader) == moveFeature && resp.Get(moveHeader) == moveFeature ||
		req.Get(handoffHeader) == handoffFeature && resp.Get(handoffHeader) == handoffFeature
}

// offerMove reserves a second transport while the existing session continues
// to accept streams. Only a negotiated v2 peer can drain busy streams.
func offerMove(h *parallelSession, o handoffOffer) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.moveEnabled || h.connecting || h.ended || h.next != nil || h.opening != 0 || h.ctx.Err() != nil {
		return
	}
	counter, ok := h.source.sess.(interface{ NumStreams() int })
	busy := o.Event == drainFeature
	if !ok || (busy && !h.drainEnabled) || (!busy && counter.NumStreams() != 1) {
		return
	}
	h.connecting = true
	h.staging = busy
	h.moving = make(chan struct{})
	go h.rotate(o)
}

// rotate keeps the logical session alive if the old transport closes while
// the prepared successor waits for exclusive ownership of the gateway.
func (h *parallelSession) rotate(o handoffOffer) {
	next, err := dialMove(h, o)
	h.mu.Lock()
	h.connecting = false
	close(h.moving)
	h.moving = nil
	h.staging = false
	if err != nil || h.ctx.Err() != nil {
		if h.ended {
			h.cancel()
		}
		h.mu.Unlock()
		if next != nil {
			next.close()
		}
		return
	}
	old := h.source
	h.source = next
	h.ended = false
	h.mu.Unlock()
	go h.accept(next)
	if o.Event == drainFeature {
		// The original gateway alone knows when the last bridge and its
		// accounting have completed. Keep accepting already-dispatched work
		// until it closes this transport, even if the new one is busy.
		ticker := time.NewTicker(250 * time.Millisecond)
		defer ticker.Stop()
		for !old.sess.IsClosed() && h.ctx.Err() == nil {
			select {
			case <-h.ctx.Done():
			case <-ticker.C:
			}
		}
	}
	old.close()
}

// dialMove always reuses the configured server and credential. The grant
// cannot change the destination, URL scheme, or identity of the tunnel.
func dialMove(h *parallelSession, o handoffOffer) (*sessionResources, error) {
	d, err := h.endpoint.dialParams()
	if err != nil || !handoffAllowed(d.wsURL, d.headers) {
		return nil, errHandoffRejected
	}
	d.headers.Set(moveHeader, moveFeature)
	d.headers.Set(moveTicket, o.Grant)
	if o.Event == drainFeature {
		d.headers.Set(drainHeader, drainFeature)
	}
	ctx, cancel := context.WithCancel(h.ctx)
	defer cancel()
	ws, resp, stop, err := dialWebSocketContext(ctx, d.wsURL, d.headers)
	defer stop()
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err != nil {
		return nil, err
	}
	if ws.SetWriteDeadline(time.Now().Add(10*time.Second)) != nil || ws.WriteMessage(websocket.TextMessage, []byte(o.Grant)) != nil {
		_ = ws.Close()
		return nil, errHandoffRejected
	}
	if !confirmMove(ws, o.Event, h) {
		_ = ws.Close()
		return nil, errHandoffRejected
	}
	return initializeSession(ws, h.settings, lifecycleSetup{tunnelID: o.ID, handler: h.handler, offer: h.offer})
}

// confirmMove verifies that the receiving gateway can still reach this
// connection when the last participant in the batch has arrived.
func confirmMove(ws *websocket.Conn, event string, h *parallelSession) bool {
	ws.SetReadLimit(128)
	defer ws.SetReadLimit(0)
	confirmed := false
	for {
		if ws.SetReadDeadline(time.Now().Add(time.Minute)) != nil {
			return false
		}
		kind, data, err := ws.ReadMessage()
		if err != nil || kind != websocket.TextMessage {
			return false
		}
		if confirmed && string(data) == event {
			return ws.SetReadDeadline(time.Time{}) == nil && ws.SetWriteDeadline(time.Time{}) == nil
		}
		if !prepareMove(ws, data, h, confirmed && event != drainFeature) {
			return false
		}
		confirmed = true
	}
}

func prepareMove(ws *websocket.Conn, data []byte, h *parallelSession, invalidRepeat bool) bool {
	h.mu.Lock()
	ended := h.ended
	h.mu.Unlock()
	if ended || string(data) != "prepare" || invalidRepeat {
		return false
	}
	return ws.SetWriteDeadline(time.Now().Add(10*time.Second)) == nil && ws.WriteMessage(websocket.TextMessage, []byte("ready")) == nil
}
