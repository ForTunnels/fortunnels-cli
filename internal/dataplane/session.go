// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package dataplane

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/xtaci/smux"

	"github.com/fortunnels/client/internal/config"
	"github.com/fortunnels/client/shared/streamcrypto"
)

type stoppableTicker interface {
	Stop()
}

// createDataPlaneSession creates a WebSocket connection and smux session for data plane operations.
// Returns the session and a cleanup function that should be called when done.
func CreateDataPlaneSession(serverURL, tunnelID string, settings config.RuntimeSettings, dpAuthToken string) (*smux.Session, func(), error) {
	endpoint := dataPlaneEndpoint{serverURL: serverURL, tunnelID: tunnelID, authToken: dpAuthToken}
	sess, _, cleanup, err := createDataPlaneSessionWithFeatures(endpoint, settings)
	return sess, cleanup, err
}

// createDataPlaneSessionWithFeatures is CreateDataPlaneSession that also
// returns the optional features the server advertised on the upgrade response.
// An endpoint that encrypts streams fails permanently on a server without
// stream encryption v2.
func createDataPlaneSessionWithFeatures(
	endpoint dataPlaneEndpoint, settings config.RuntimeSettings,
) (*smux.Session, dataPlaneFeatures, func(), error) {
	dial, err := endpoint.dialParams()
	if err != nil {
		return nil, dataPlaneFeatures{}, nil, err
	}
	authToken := dial.authToken
	conn, resp, err := websocket.DefaultDialer.Dial(dial.wsURL, dial.headers)
	if resp != nil && resp.Body != nil {
		defer resp.Body.Close()
	}
	if err != nil {
		if rejected := dialRejectionError(resp, authToken); rejected != nil {
			return nil, dataPlaneFeatures{}, nil, rejected
		}
		return nil, dataPlaneFeatures{}, nil, fmt.Errorf("ws dial: %w", err)
	}
	features := dataPlaneFeaturesFromResponse(resp)
	if featureErr := endpoint.requireFeatures(features); featureErr != nil {
		_ = conn.Close()
		return nil, dataPlaneFeatures{}, nil, featureErr
	}

	pingDone := make(chan struct{})
	pingTicker := time.NewTicker(settings.PingInterval)
	StartPingLoop(pingDone, conn, pingTicker, settings.PingTimeout)

	sess, err := setupWSSmuxSession(conn, settings)
	if err != nil {
		pingTicker.Stop()
		close(pingDone)
		conn.Close()
		return nil, dataPlaneFeatures{}, nil, fmt.Errorf("smux client: %w", err)
	}

	var cleanupOnce sync.Once
	cleanup := func() {
		cleanupOnce.Do(func() {
			_ = sess.Close()
			close(pingDone)
			pingTicker.Stop()
			conn.Close()
		})
	}

	return sess, features, cleanup, nil
}

// Reconnectable session manager ensures there is a live smux session and
// reconnects with exponential backoff on failures.
type Manager struct {
	endpoint dataPlaneEndpoint
	mu       sync.Mutex
	conn     dataPlaneConn
	sess     dataPlaneSession
	pingDone chan struct{}

	pingTicker stoppableTicker
	lifecycle  managerLifecycle
	stopped    bool
	bounds     backoffBounds
	settings   config.RuntimeSettings
}

// dataPlaneEndpoint identifies the tunnel data plane this manager dials.
// streamV2 is set when the client encrypts streams (--encrypt): every dial
// then asks for stream encryption v2 and requires the server to support it.
type dataPlaneEndpoint struct {
	serverURL, tunnelID, authToken string
	streamV2                       bool
	inboxGrant                     InboxGrant
}

// dialRequest is one data-plane WebSocket dial: its URL, request headers and
// the normalized data-plane token.
type dialRequest struct {
	wsURL     string
	headers   http.Header
	authToken string
}

// dialParams builds the dial request; an encrypting endpoint asks for stream
// encryption v2.
func (e dataPlaneEndpoint) dialParams() (dialRequest, error) {
	wsURL, origin, authToken, err := buildWebSocketURL(e.serverURL, e.tunnelID, e.authToken)
	if err != nil {
		return dialRequest{}, err
	}
	headers := http.Header{}
	headers.Set("Origin", origin)
	headers.Set(headerDataPlaneAuth, authToken)
	if e.streamV2 {
		headers.Set(streamcrypto.RequestHeader, streamcrypto.VersionV2)
	}
	return dialRequest{wsURL: wsURL, headers: headers, authToken: authToken}, nil
}

// managerLifecycle is the optional terminal-event stream of the live session.
type managerLifecycle struct {
	handler LifecycleHandler
	control io.Closer
}

// backoffBounds are the initial and maximum redial delays.
type backoffBounds struct {
	init, max time.Duration
}

// SetLifecycleHandler enables the client-opened smux control stream used for
// terminal tunnel events. Set it before the first EnsureSession call.
func (m *Manager) SetLifecycleHandler(handler LifecycleHandler) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lifecycle.handler = handler
}

// NewManager builds a reconnecting session manager. Unset backoff bounds fall
// back to the CLI defaults so a zero value never produces a tight redial loop.
func NewManager(serverURL, tunnelID, dpAuthToken string, boInit, boMax time.Duration, settings config.RuntimeSettings) *Manager {
	boInit, boMax = normalizeReconnectBackoff(boInit, boMax)
	return &Manager{
		endpoint: dataPlaneEndpoint{serverURL: serverURL, tunnelID: tunnelID, authToken: dpAuthToken},
		bounds:   backoffBounds{init: boInit, max: boMax},
		settings: settings,
	}
}

type dataPlaneConn interface {
	Close() error
}

type dataPlaneSession interface {
	AcceptStream() (*smux.Stream, error)
	OpenStream() (*smux.Stream, error)
	IsClosed() bool
	Close() error
}

// EnsureSessionContext returns a live session while allowing terminal lifecycle
// cancellation to abort an in-flight dial or reconnect backoff.
func (m *Manager) EnsureSessionContext(ctx context.Context) (dataPlaneSession, error) { //nolint:contextcheck // Background only replaces a nil ctx; a caller's ctx is always used
	if ctx == nil {
		ctx = context.Background()
	}
	if m.endpoint.inboxGrant != nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, inboxAttachmentEpisode)
		defer cancel()
	}
	backoff := m.bounds.init
	for attempt := 1; ; attempt++ {
		m.mu.Lock()
		if err := ctx.Err(); err != nil {
			m.mu.Unlock()
			return nil, err
		}
		if m.stopped {
			m.mu.Unlock()
			return nil, errors.New("stopped")
		}
		if m.sess != nil && !m.sess.IsClosed() {
			sess := m.sess
			m.mu.Unlock()
			return sess, nil
		}
		settings, handler := m.settings, m.lifecycle.handler
		m.mu.Unlock()
		dialed, err := m.dialSession(ctx, settings, handler)
		resources, resp := dialed.resources, dialed.response
		if err == nil {
			m.mu.Lock()
			if ctxErr := ctx.Err(); ctxErr != nil {
				m.mu.Unlock()
				resources.close()
				return nil, ctxErr
			}
			if m.stopped {
				m.mu.Unlock()
				resources.close()
				return nil, errors.New("stopped")
			}
			if m.sess != nil && !m.sess.IsClosed() {
				sess := m.sess
				m.mu.Unlock()
				resources.close()
				return sess, nil
			}
			previous := m.detachResourcesLocked()
			m.conn, m.sess = resources.conn, resources.sess
			m.pingDone, m.pingTicker = resources.pingDone, resources.pingTicker
			m.lifecycle.control = resources.lifecycleControl
			m.mu.Unlock()
			previous.close()
			return resources.sess, nil
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		var permanent permanentError
		if errors.Is(err, errInvalidWebsocketURL) || errors.As(err, &permanent) {
			return nil, err
		}
		if m.isStopped() {
			return nil, errors.New("stopped")
		}
		if rejected := dialRejectionError(resp, m.endpoint.authToken); rejected != nil {
			return nil, rejected
		}
		wait := backoff
		log.Printf("data-plane dial failed (attempt %d, next retry in %s): %s%s",
			attempt, wait, redactDialError(err, resp), dialRejectionHint(resp))
		backoff = nextBackoff(backoff, m.bounds.max)
		if !sleepReconnectBackoffContext(ctx, m.isStopped, wait) {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return nil, ctxErr
			}
			return nil, errors.New("stopped")
		}
	}
}

func dialWebSocketContext(
	ctx context.Context,
	wsURL string,
	headers http.Header,
) (*websocket.Conn, *http.Response, func(), error) {
	dialer := *websocket.DefaultDialer
	baseDial := dialer.NetDialContext
	if baseDial == nil {
		baseDial = (&net.Dialer{}).DialContext
	}
	finish := func() {}
	dialer.NetDialContext = func(dialCtx context.Context, network, address string) (net.Conn, error) {
		conn, err := baseDial(dialCtx, network, address)
		if err != nil {
			return nil, err
		}
		finish = guardWebSocketDial(ctx, conn)
		return conn, nil
	}
	conn, resp, err := dialer.DialContext(ctx, wsURL, headers)
	return conn, resp, finish, err
}

// guardWebSocketDial closes a canceled in-flight connection. Its handoff
// waits for any running close before the connection can leave the dial owner.
func guardWebSocketDial(ctx context.Context, conn dataPlaneConn) func() {
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(done)
		_ = conn.Close()
	})
	var once sync.Once
	return func() {
		once.Do(func() {
			if !stop() {
				<-done
			}
		})
	}
}

func (m *Manager) isStopped() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.stopped
}

func (m *Manager) sessionDialParams() (string, http.Header) {
	dial, err := m.endpoint.dialParams()
	if err != nil {
		return "", http.Header{}
	}
	return dial.wsURL, dial.headers
}

type sessionResources struct {
	conn             dataPlaneConn
	sess             dataPlaneSession
	pingDone         chan struct{}
	pingTicker       stoppableTicker
	lifecycleControl io.Closer
}

func (r *sessionResources) close() {
	if r.pingDone != nil {
		close(r.pingDone)
	}
	if r.pingTicker != nil {
		r.pingTicker.Stop()
	}
	if r.lifecycleControl != nil {
		_ = r.lifecycleControl.Close()
	}
	if r.sess != nil {
		_ = r.sess.Close()
	}
	if r.conn != nil {
		_ = r.conn.Close()
	}
}

func initializeSession(conn *websocket.Conn, settings config.RuntimeSettings, lifecycle lifecycleSetup) (*sessionResources, error) {
	sess, err := setupWSSmuxSession(conn, settings)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("smux client: %w", err)
	}

	resources := &sessionResources{conn: conn, sess: sess}
	if lifecycle.handler != nil || lifecycle.inboxID != "" {
		control, controlErr := openLifecycleStream(sess, lifecycle)
		if controlErr != nil {
			resources.close()
			return nil, controlErr
		}
		resources.lifecycleControl = control
	}
	resources.pingDone = make(chan struct{})
	pingTicker := time.NewTicker(settings.PingInterval)
	resources.pingTicker = pingTicker
	StartPingLoop(resources.pingDone, conn, pingTicker, settings.PingTimeout)
	return resources, nil
}

var errDataPlaneCredentialRequired = errors.New("data-plane credential required")

// credentialRejected reports whether the server refused the upgrade for lack of
// an acceptable data-plane credential.
func credentialRejected(resp *http.Response) bool {
	return resp != nil && (resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden)
}

// dialRejectionError is permanent when the server refused a dial that carried
// no credential at all: nothing about a retry would change the answer. A dial
// that sent a credential stays retryable, because key rotation or a paused
// tunnel can make the same credential valid again.
func dialRejectionError(resp *http.Response, authToken string) error {
	if !credentialRejected(resp) || strings.TrimSpace(authToken) != "" {
		return nil
	}
	return permanentError{fmt.Errorf(
		"%w: the server rejected the connection (%s) and no credential was available; "+
			"use a server that issues dp_auth at tunnel creation, or set --dp-auth-secret or --dp-auth-token",
		errDataPlaneCredentialRequired, resp.Status,
	)}
}

// dialRejectionHint tells the user why a retried dial keeps failing.
func dialRejectionHint(resp *http.Response) string {
	if !credentialRejected(resp) {
		return ""
	}
	return "; the server rejected the data-plane credential, check --dp-auth-token or --dp-auth-secret"
}

var dialErrorURL = regexp.MustCompile(`(?:https?|wss?)://[^\s"'<>]+`)

func redactDialError(err error, resp *http.Response) string {
	if resp != nil {
		return resp.Status
	}
	if err == nil {
		return ""
	}
	return dialErrorURL.ReplaceAllStringFunc(err.Error(), func(raw string) string {
		u, parseErr := url.Parse(raw)
		if parseErr != nil {
			return strings.SplitN(raw, "?", 2)[0]
		}
		u.RawQuery, u.Fragment, u.RawFragment = "", "", ""
		u.ForceQuery = false
		return u.String()
	})
}

// detachResourcesLocked transfers sole teardown ownership out of manager state.
func (m *Manager) detachResourcesLocked() *sessionResources {
	r := &sessionResources{conn: m.conn, sess: m.sess, pingDone: m.pingDone, pingTicker: m.pingTicker, lifecycleControl: m.lifecycle.control}
	m.conn, m.sess, m.pingDone, m.pingTicker, m.lifecycle.control = nil, nil, nil, nil, nil
	return r
}

func nextBackoff(current, limit time.Duration) time.Duration {
	next := current * 2
	if next > limit {
		return limit
	}
	return next
}

// resetSession drops a failed smux session so the next EnsureSession call dials
// a fresh data-plane connection. AcceptStream can fail before smux reports the
// session as closed, so relying on IsClosed alone can leave the serve loop
// spinning forever on a session the server closed during pause.
func (m *Manager) resetSession() {
	m.mu.Lock()
	resources := m.detachResourcesLocked()
	m.mu.Unlock()
	resources.close()
}

func (m *Manager) Close() {
	m.mu.Lock()
	m.stopped = true
	resources := m.detachResourcesLocked()
	m.mu.Unlock()
	resources.close()
}
