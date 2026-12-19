// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package control

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/fortunnels/client/internal/lifecycle"
	"github.com/fortunnels/client/internal/terminal"
	protocolv1 "github.com/fortunnels/client/shared/protocol/v1"
)

var debugLogging = strings.Contains(
	strings.ToLower(strings.TrimSpace(os.Getenv("LOG_LEVEL"))), "debug",
)

// logDebug logs at DEBUG level when LOG_LEVEL env contains "debug" or "DEBUG".
func logDebug(format string, args ...any) {
	if debugLogging {
		log.Printf("[DEBUG] "+format, args...)
	}
}

// Watcher prints control-plane lifecycle events and reports terminal ones.
type Watcher struct {
	out        Output
	onTerminal func(error)
	tunnelID   string
	notices    *ClientNotices
	trusted    bool
}

func NewWatcher(out Output) *Watcher {
	if out == nil {
		out = StdOutput{}
	}
	return &Watcher{out: out}
}

func NewLifecycleWatcher(out Output, onTerminal func(error)) *Watcher {
	w := NewWatcher(out)
	w.onTerminal = onTerminal
	return w
}

// LifecyclePoll watches one tunnel. Only a client that created a tunnel with
// an explicit --url sets ReservedURL and OwnerID from the creation response.
type LifecyclePoll struct {
	Client      *http.Client
	ServerURL   string
	ID          string
	Bearer      string
	ReservedURL string
	OwnerID     int64
	Notices     *ClientNotices
}

// Watch consumes advice on normal subscription acknowledgements, using the
// same service, audience and startup latch as the fallback status poll.
func (p *LifecyclePoll) Watch(ctx context.Context, settings WatchSettings, onTerminal func(error)) {
	w := NewLifecycleWatcher(nil, onTerminal)
	w.notices = p.Notices
	w.trusted = protocolv1.TrustClientSupport(p.ServerURL)
	w.tunnelID = p.ID
	request := &lifecycleWatchRequest{
		httpClient: p.Client,
		serverURL:  p.ServerURL,
		tunnelID:   p.ID,
		bearer:     p.Bearer,
		settings:   settings,
	}
	runLifecycleRetries(ctx, func(ctx context.Context) lifecycleAttemptResult {
		return w.lifecycleWatchAttempt(ctx, request)
	}, waitLifecycleRetry)
}

// StatusExpired is the wire value for expired tunnel status.
const StatusExpired = protocolv1.StatusExpired

// Lifecycle contract: HTTP 401 from GET /api/tunnels?id=<id> means the tunnel
// was removed for this client session/token (e.g. revoked access, session expired).
// The client must treat this as terminal and exit cleanly. Technical details
// (tunnelID, auth mode, status) belong in DEBUG; user-facing output uses
// MsgTunnelRemovedExiting.
const MsgTunnelRemovedExiting = "Tunnel was removed. Exiting."

const (
	statusActive    = protocolv1.StatusActive
	statusNotActive = protocolv1.StatusNotActive
	statusPaused    = protocolv1.StatusPaused
)

// ensurePollClient returns a client suitable for polling. If httpClient is nil or
// has no timeout, a default client with 2s timeout is used. Preserves cookie jar
// when present for session auth.
func ensurePollClient(httpClient *http.Client) *http.Client {
	if httpClient == nil {
		return &http.Client{Timeout: 2 * time.Second}
	}
	if httpClient.Timeout <= 0 {
		c := *httpClient
		c.Timeout = 2 * time.Second
		return &c
	}
	return httpClient
}

// Run reports the first terminal outcome and stops when the serving context ends.
func (p *LifecyclePoll) Run(ctx context.Context, onTerminal func(error), interval time.Duration) {
	poll := *p
	poll.Client = ensurePollClient(p.Client)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	authRejections := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			result := poll.check(ctx)
			if !result.terminal {
				authRejections = 0
				continue
			}
			if isAuthRejection(result.statusCode) && !protocolv1.IsClientRefusal(result.reason) {
				// A proxy or WAF can answer one poll with 401/403 while the
				// tunnel is fine; only a repeated rejection means removal.
				authRejections++
				if authRejections < authFailureConfirmations {
					continue
				}
			}
			onTerminal(result.reason)
			return
		}
	}
}

// authFailureConfirmations is how many consecutive polls must answer 401/403
// before the tunnel counts as removed or access revoked.
const authFailureConfirmations = 3

func isAuthRejection(statusCode int) bool {
	return statusCode == http.StatusUnauthorized || statusCode == http.StatusForbidden
}

func trafficQuotaErrorFromPayload(payload *protocolv1.TunnelListResponse, tunnelID string) error {
	for i := range payload.Tunnels {
		tunnel := &payload.Tunnels[i]
		if tunnelID != "" && tunnel.ID != "" && tunnel.ID != tunnelID {
			continue
		}
		if err := trafficQuotaError(tunnel.LimitIndicators); err != nil {
			return err
		}
	}
	return nil
}

// An exhausted monthly indicator takes precedence over a reset timestamp
// supplied for a non-exhausted period. Older servers use monthly_egress.
func trafficQuotaError(indicators *protocolv1.LimitIndicators) error {
	if indicators == nil {
		return nil
	}
	monthlyIndicators := [...]protocolv1.MonthlyEgressLimitIndicator{indicators.MonthlyTraffic, indicators.MonthlyEgress}
	var firstReset *time.Time
	for _, monthly := range monthlyIndicators {
		if monthly.State == protocolv1.LimitIndicatorStateExhausted {
			if monthly.ResetAt != nil {
				return &TrafficQuotaError{ResetAt: monthly.ResetAt.UTC()}
			}
			return &TrafficQuotaError{}
		}
		if firstReset == nil {
			firstReset = monthly.ResetAt
		}
	}
	if indicators.Traffic.State == protocolv1.LimitIndicatorStateExhausted {
		if firstReset != nil {
			return &TrafficQuotaError{ResetAt: firstReset.UTC()}
		}
		return &TrafficQuotaError{}
	}
	return nil
}

func tunnelStatusFromPayload(response *protocolv1.TunnelListResponse) string {
	if response.Status != "" {
		return response.Status
	}
	if len(response.Tunnels) > 0 && response.Tunnels[0].Status != "" {
		return response.Tunnels[0].Status
	}
	return ""
}

func (w *Watcher) printTunnelStatusChange(status string) {
	switch status {
	case StatusExpired:
		return
	case statusActive:
		w.out.Printf("%sTunnel status changed to active on server\n", terminal.Emoji("✅ "))
	case statusPaused:
		w.out.Printf("%sTunnel status changed to paused on server\n", terminal.Emoji("⏸️ "))
	case statusNotActive:
		w.out.Printf("%sTunnel status changed to not active on server\n", terminal.Emoji("⚪ "))
	default:
		w.out.Printf("%sTunnel status changed on server: %s\n", terminal.Emoji("📨 "), terminal.SanitizeText(status))
	}
}

func (w *Watcher) handleControlMessage(
	msg protocolv1.Envelope,
	ackCh chan<- struct{},
	intervalCh chan<- time.Duration,
	done chan struct{},
	doneOnce *sync.Once,
	defaultWatchInterval time.Duration,
	lastStatus *string,
) bool {
	switch msg.Type {
	case protocolv1.MessageTypePong:
		w.out.Printf("%sPing received at %s\n", terminal.Emoji("💓 "), time.Now().Format("15:04:05"))
	case protocolv1.EventTunnelClosed, protocolv1.EventTunnelUpdated:
		payload, ok := decodeLifecyclePayload(msg, w.tunnelID)
		if !ok {
			return false
		}
		if lifecycle.TerminalEvent(msg.Type, &payload) {
			w.handleTerminalEvent(msg.Type, &payload, done, doneOnce)
			return true
		}
		if payload.Status != "" && (lastStatus == nil || *lastStatus != payload.Status) {
			w.printTunnelStatusChange(payload.Status)
			if lastStatus != nil {
				*lastStatus = payload.Status
			}
		}
	case protocolv1.MessageTypeSubscribed:
		var ack struct {
			protocolv1.SubscribePayload
			ClientSupport json.RawMessage `json:"client_support,omitempty"`
		}
		if w.trusted && msg.DecodePayload(&ack) == nil && ack.TunnelID == w.tunnelID {
			w.notices.observe(ack.ClientSupport)
		}
		notifyAckReceived(ackCh)
		updateFallbackInterval(intervalCh, defaultWatchInterval)
		w.out.Printf("%sMessage: %s\n", terminal.Emoji("📨 "), terminal.SanitizeText(msg.Type))
	case protocolv1.MessageTypeError:
		if w.trusted && w.onTerminal != nil {
			if refusal := protocolv1.DecodeClientRefusal(msg.Payload); refusal != nil {
				w.onTerminal(refusal)
				doneOnce.Do(func() { close(done) })
				return true
			}
		}
		var payload protocolv1.ErrorPayload
		if err := msg.DecodePayload(&payload); err == nil && payload.Message != "" {
			w.out.Printf("%sError: %s\n", terminal.Emoji("❌ "), terminal.SanitizeText(payload.Message))
		}
	default:
		w.out.Printf("%sMessage: %s\n", terminal.Emoji("📨 "), terminal.SanitizeText(msg.Type))
	}
	return false
}

func (w *Watcher) handleTerminalEvent(event string, payload *protocolv1.LifecycleEventPayload, done chan struct{}, doneOnce *sync.Once) {
	logDebug("terminal event reason=%s", terminal.SanitizeText(payload.Reason))
	terminalErr := LifecycleError(payload)
	if w.trusted && payload.TunnelID == w.tunnelID && event == protocolv1.EventTunnelClosed {
		if refusal := protocolv1.ClientRefusal(payload.Reason); refusal != nil {
			terminalErr = refusal
		}
	}
	if w.onTerminal != nil {
		w.onTerminal(terminalErr)
	} else {
		w.out.Println(terminalErr.Error())
	}
	doneOnce.Do(func() { close(done) })
}

func decodeLifecyclePayload(msg protocolv1.Envelope, id string) (protocolv1.LifecycleEventPayload, bool) {
	var record lifecycle.WatchRecord
	if err := msg.DecodePayload(&record); err != nil {
		return protocolv1.LifecycleEventPayload{}, false
	}
	record.Event = msg.Type
	return record.ForTunnel(id)
}

func notifyAckReceived(ackCh chan<- struct{}) {
	select {
	case ackCh <- struct{}{}:
	default:
	}
}

func updateFallbackInterval(intervalCh chan<- time.Duration, d time.Duration) {
	if d <= 0 {
		return
	}
	select {
	case intervalCh <- d:
	default:
	}
}
