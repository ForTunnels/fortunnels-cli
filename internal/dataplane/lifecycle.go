// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package dataplane

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xtaci/smux"

	"github.com/fortunnels/client/internal/config"
	"github.com/fortunnels/client/internal/support"
	protocolv1 "github.com/fortunnels/client/shared/protocol/v1"
)

// LifecycleHandler receives the terminal tunnel event the server sends on the
// lifecycle control stream.
type LifecycleHandler func(protocolv1.LifecycleEventPayload)

type lifecycleSetup struct {
	offer    func(string)
	ready    *readyHandshake
	handler  LifecycleHandler
	tunnelID string
}

type readyHandshake struct {
	expected int64
	inboxID  string
	deadline time.Time
}

func openLifecycleStream(sess dataPlaneSession, setup lifecycleSetup) (io.Closer, error) {
	stream, err := sess.OpenStream()
	if err != nil {
		return nil, fmt.Errorf("open lifecycle control stream: %w", err)
	}
	if err := startLifecycleStream(stream, setup); err != nil {
		_ = stream.Close()
		return nil, err
	}
	return stream, nil
}

type lifecycleStream interface {
	io.ReadWriter
	SetDeadline(time.Time) error
}

func startLifecycleStream(stream lifecycleStream, setup lifecycleSetup) error {
	if setup.ready != nil {
		if err := stream.SetDeadline(setup.ready.deadline); err != nil {
			return err
		}
	}
	if _, err := io.WriteString(stream, "{\"proto\":\"control\"}\n"); err != nil {
		return fmt.Errorf("write lifecycle control preface: %w", err)
	}
	if setup.ready == nil {
		go readLifecycleControlStream(stream, setup)
		return nil
	}
	reader := bufio.NewReaderSize(stream, maxPrefaceBytes)
	if setup.ready.expected > 0 {
		if err := readHandoffReady(reader, setup); err != nil {
			return err
		}
	} else if err := readInboxReady(reader, setup.ready.inboxID); err != nil {
		return err
	}
	if err := stream.SetDeadline(time.Time{}); err != nil {
		return err
	}
	go readLifecycleFrames(reader, setup)
	return nil
}

var (
	errInboxReady        = errors.New("invalid inbox attachment ready frame")
	errInboxAttachFailed = errors.New("inbox attachment failed")
	errInboxReadyEnded   = errors.New("inbox attachment ended before readiness")
)

func readInboxReady(reader *bufio.Reader, id string) error {
	line, err := readBoundedLine(reader)
	switch {
	case errors.Is(err, errPrefaceTooLong):
		return permanentError{errPrefaceTooLong}
	case err != nil:
		return errInboxReadyEnded
	}
	var event protocolv1.TunnelAttachmentEvent
	if json.Unmarshal([]byte(line), &event) != nil || event.TunnelID != id {
		return permanentError{errInboxReady}
	}
	if event.Event == protocolv1.EventTunnelAttachReady && event.Code == "" {
		return nil
	}
	if event.Event == protocolv1.EventTunnelAttachFailed &&
		(event.Code == protocolv1.AttachmentAddressUnavailable || event.Code == protocolv1.AttachmentTunnelNotAttachable) {
		return permanentError{fmt.Errorf("%w: %s", errInboxAttachFailed, event.Code)}
	}
	return permanentError{errInboxReady}
}

// readLifecycleControlStream reads newline-delimited lifecycle events until
// the first terminal one. Each event is read as one line of at most
// maxPrefaceBytes, so a server cannot grow the client's memory by sending an
// endless or oversized event; such a stream simply ends.
func readLifecycleControlStream(stream io.Reader, setup lifecycleSetup) {
	readLifecycleFrames(bufio.NewReaderSize(stream, maxPrefaceBytes), setup)
}

func readLifecycleFrames(reader *bufio.Reader, setup lifecycleSetup) {
	for {
		line, err := readBoundedLine(reader)
		if err != nil {
			return
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var record support.LifecycleRecord
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			return
		}
		if (setup.ready != nil && setup.ready.inboxID != "" && record.TunnelID != setup.ready.inboxID) || (setup.tunnelID != "" && record.TunnelID == "") {
			continue
		}
		if (record.Event == handoffFeature || record.Event == moveFeature || record.Event == drainFeature) && setup.offer != nil && record.TunnelID == setup.tunnelID {
			setup.offer(line)
			continue
		}
		payload, ok := record.ForTunnel(setup.tunnelID)
		if !ok || !support.TerminalEvent(record.Event, &payload) {
			continue
		}
		if setup.handler != nil {
			setup.handler(payload)
		}
		return
	}
}

const (
	handoffFeature    = "handoff-v1"
	handoffHeader     = "X-Fortunnels-Handoff"
	handoffGrant      = "X-Fortunnels-Handoff-Grant"
	handoffGeneration = "X-Fortunnels-Handoff-Generation"
)

var errHandoffRejected = errors.New("gateway handoff rejected")

type handoffOffer struct {
	Event       string `json:"event"`
	ID          string `json:"tunnel_id"`
	Grant       string `json:"grant"`
	Source      int64  `json:"source_generation"`
	Destination int64  `json:"destination_generation"`
}

// parallelSession feeds both physical sessions into the existing, bounded
// incoming-stream loop. Only the original session can initiate the transition.
type parallelSession struct {
	bound    chan struct{}
	endpoint dataPlaneEndpoint
	settings config.RuntimeSettings
	handler  LifecycleHandler
	ctx      context.Context
	cancel   context.CancelFunc
	streams  chan *smux.Stream
	parallelState
}

type moveCapabilities struct{ moveEnabled, drainEnabled bool }

type parallelState struct {
	mu         sync.Mutex
	source     *sessionResources
	next       *sessionResources
	connecting bool
	moveCapabilities
	staging   bool
	moving    chan struct{}
	opening   int
	ended     bool
	closeOnce sync.Once
}

// Only the authenticated host from the initial configuration can receive
// credentials. A migration record can never select a URL or a redirect target.
func handoffAllowed(raw string, headers http.Header) bool {
	u, err := url.Parse(raw)
	if err != nil || headers.Get(headerDataPlaneAuth) == "" || u.User != nil {
		return false
	}
	return u.Scheme == "wss" || u.Scheme == "ws" && net.ParseIP(u.Hostname()).IsLoopback()
}

func (h *parallelSession) offer(line string) {
	select {
	case <-h.bound:
	case <-h.ctx.Done():
		return
	}
	var o handoffOffer
	if json.Unmarshal([]byte(line), &o) != nil || o.ID != h.endpoint.tunnelID {
		return
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(o.Grant)
	if err != nil || len(raw) != 32 {
		return
	}
	if (o.Event == moveFeature || o.Event == drainFeature) && o.Source > 0 && o.Destination == 0 {
		offerMove(h, o)
		return
	}
	if o.Event != handoffFeature || o.Source != 0 || o.Destination <= o.Source {
		return
	}
	h.mu.Lock()
	if h.connecting || h.next != nil || h.ctx.Err() != nil {
		h.mu.Unlock()
		return
	}
	h.connecting = true
	h.mu.Unlock()
	go h.connect(o)
}

func (h *parallelSession) dial(o handoffOffer) (*sessionResources, error) {
	d, err := h.endpoint.dialParams()
	if err != nil || !handoffAllowed(d.wsURL, d.headers) {
		return nil, errHandoffRejected
	}
	u, err := url.Parse(d.wsURL)
	if err != nil {
		return nil, errHandoffRejected
	}
	q := u.Query()
	q.Set("mode", "handoff")
	u.RawQuery = q.Encode()
	d.headers.Set(handoffHeader, handoffFeature)
	d.headers.Set(handoffGrant, o.Grant)
	d.headers.Set(moveHeader, moveFeature)
	d.headers.Set(drainHeader, drainFeature)
	d.headers.Set(handoffGeneration, strconv.FormatInt(o.Destination, 10))
	ctx, cancel := context.WithTimeout(h.ctx, 15*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	setup := lifecycleSetup{handler: h.handler, tunnelID: o.ID, offer: h.offer, ready: &readyHandshake{deadline: deadline, expected: o.Destination}}
	result, err := dialSessionWithHeaders(ctx, u.String(), h.settings, &websocketSessionSetup{headers: d.headers, lifecycle: setup})
	if err == nil && result.response != nil {
		h.mu.Lock()
		h.moveEnabled = result.response.Header.Get(moveHeader) == moveFeature
		h.drainEnabled = result.response.Header.Get(drainHeader) == drainFeature
		h.mu.Unlock()
	}
	return result.resources, err
}

func readHandoffReady(reader *bufio.Reader, setup lifecycleSetup) error {
	line, err := readBoundedLine(reader)
	if err != nil {
		return errHandoffRejected
	}
	var ready handoffOffer
	if json.Unmarshal([]byte(line), &ready) != nil || ready.Event != "handoff-ready-v1" || ready.ID != setup.tunnelID || ready.Destination != setup.ready.expected {
		return errHandoffRejected
	}
	return nil
}

func newParallelSession(m *Manager, handler LifecycleHandler) *parallelSession {
	ctx, cancel := context.WithCancel(context.Background())
	return &parallelSession{bound: make(chan struct{}), endpoint: m.endpoint, settings: m.settings, handler: handler, ctx: ctx, cancel: cancel, streams: make(chan *smux.Stream)}
}

func (h *parallelSession) bind(r *sessionResources) {
	h.source = r
	close(h.bound)
	go h.accept(r)
}

func (h *parallelSession) connect(o handoffOffer) {
	next, err := h.dial(o)
	h.mu.Lock()
	h.connecting = false
	if err != nil || h.ctx.Err() != nil {
		h.mu.Unlock()
		if next != nil {
			next.close()
		}
		return
	}
	h.next = next
	h.mu.Unlock()
	go h.accept(next)
	h.drain()
}

// Draining has no deployment deadline. The lifecycle stream is retired only
// after destination readiness. Existing HTTP and upgraded streams retain their
// original session and encryption context until each closes naturally.
func (h *parallelSession) drain() {
	if h.source.lifecycleControl != nil {
		_ = h.source.lifecycleControl.Close()
	}
	counter, ok := h.source.sess.(interface{ NumStreams() int })
	if !ok {
		return
	}
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for counter.NumStreams() > 0 {
		select {
		case <-h.ctx.Done():
			return
		case <-ticker.C:
		}
	}
	// Once the rolling owner has drained, its successor becomes the sole
	// source for future gateway upgrades. Close owns both if it won this race.
	h.mu.Lock()
	if h.next == nil {
		h.mu.Unlock()
		return
	}
	old := h.source
	h.source, h.next = h.next, nil
	h.ended = false
	h.mu.Unlock()
	old.close()
}

func (h *parallelSession) closeSource() {
	h.mu.Lock()
	source := h.source
	h.mu.Unlock()
	h.closeOnce.Do(source.close)
}

func (h *parallelSession) accept(r *sessionResources) {
	for {
		stream, err := r.sess.AcceptStream()
		if err != nil {
			break
		}
		select {
		case h.streams <- stream:
		case <-h.ctx.Done():
			_ = stream.Close()
			return
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if r == h.source {
		h.ended = true
		if h.moving == nil && (h.next == nil || h.next.sess.IsClosed()) {
			h.cancel()
		}
	} else if r == h.next && h.ended {
		h.cancel()
	}
}

func (h *parallelSession) AcceptStream() (*smux.Stream, error) {
	select {
	case stream := <-h.streams:
		return stream, nil
	case <-h.ctx.Done():
		return nil, io.ErrClosedPipe
	}
}

func (h *parallelSession) OpenStream() (*smux.Stream, error) {
	h.mu.Lock()
	for h.moving != nil && !h.staging {
		done := h.moving
		h.mu.Unlock()
		select {
		case <-h.ctx.Done():
			return nil, io.ErrClosedPipe
		case <-done:
		}
		h.mu.Lock()
	}
	current := h.source
	if h.next != nil {
		current = h.next
	}
	h.opening++
	h.mu.Unlock()
	stream, err := current.sess.OpenStream()
	h.mu.Lock()
	h.opening--
	h.mu.Unlock()
	return stream, err
}

func (h *parallelSession) IsClosed() bool { return h.ctx.Err() != nil }

func (h *parallelSession) Close() error {
	h.cancel()
	h.mu.Lock()
	next := h.next
	h.next = nil
	h.mu.Unlock()
	if next != nil {
		next.close()
	}
	h.closeSource()
	return nil
}
