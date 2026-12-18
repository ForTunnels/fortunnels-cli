package control

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	protocolv1 "github.com/fortunnels/client/shared/protocol/v1"
)

type quotaTestOutput struct {
	mu    sync.Mutex
	lines []string
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (fn roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return fn(req) }

func (o *quotaTestOutput) Printf(format string, args ...any) {
	o.Println(fmt.Sprintf(format, args...))
}

func (o *quotaTestOutput) Println(args ...any) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.lines = append(o.lines, fmt.Sprintln(args...))
}

func (o *quotaTestOutput) String() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return strings.Join(o.lines, "")
}

func TestTrafficQuotaMessageIncludesResetWhenAvailable(t *testing.T) {
	resetAt := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	require.Equal(t,
		"Monthly traffic limit reached (incoming + outgoing). Wait until 2026-10-01T00:00:00Z or change your plan. Reconnecting or creating another tunnel will not reset this account's allowance.",
		MonthlyTrafficLimitMessage(resetAt),
	)
	require.Equal(t,
		"Monthly traffic limit reached (incoming + outgoing). Change your plan. Reconnecting or creating another tunnel will not reset this account's allowance.",
		MonthlyTrafficLimitMessage(time.Time{}),
	)
}

func TestTrafficQuotaCanonicalIndicatorIsTerminal(t *testing.T) {
	resetAt := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	payload := protocolv1.TunnelListResponse{
		Exists: true,
		Tunnels: []protocolv1.Tunnel{{
			ID: "tunnel-1",
			LimitIndicators: &protocolv1.LimitIndicators{
				Traffic: protocolv1.TrafficLimitIndicator{State: protocolv1.LimitIndicatorStateExhausted},
				MonthlyEgress: protocolv1.MonthlyEgressLimitIndicator{
					State:   protocolv1.LimitIndicatorStateLimited,
					ResetAt: &resetAt,
				},
			},
		}},
	}

	err := trafficQuotaErrorFromPayload(&payload, "tunnel-1")
	var quotaErr *TrafficQuotaError
	require.ErrorAs(t, err, &quotaErr)
	require.True(t, quotaErr.ResetAt.Equal(resetAt))
}

func TestTrafficQuota_CurrentIndicatorWithoutLegacyAlias(t *testing.T) {
	resetAt := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	payload := protocolv1.TunnelListResponse{
		Tunnels: []protocolv1.Tunnel{{
			ID: "tunnel-1",
			LimitIndicators: &protocolv1.LimitIndicators{
				MonthlyTraffic: protocolv1.MonthlyEgressLimitIndicator{
					State:   protocolv1.LimitIndicatorStateExhausted,
					ResetAt: &resetAt,
				},
			},
		}},
	}

	err := trafficQuotaErrorFromPayload(&payload, "tunnel-1")
	var quotaErr *TrafficQuotaError
	require.ErrorAs(t, err, &quotaErr)
	require.True(t, quotaErr.ResetAt.Equal(resetAt))
}

func TestTrafficQuota_TerminalMessageOnceAcrossSources(t *testing.T) {
	resetAt := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	out := &quotaTestOutput{}
	ctx, cancel := context.WithCancel(t.Context())
	coordinator := NewTerminalCoordinator(out, cancel)

	signals := []error{
		&TrafficQuotaError{ResetAt: resetAt},
		&TrafficQuotaError{ResetAt: resetAt},
		&TrafficQuotaError{ResetAt: resetAt},
	}
	var wg sync.WaitGroup
	for _, signal := range signals {
		wg.Add(1)
		go func(err error) {
			defer wg.Done()
			coordinator.Signal(err)
		}(signal)
	}
	wg.Wait()

	select {
	case <-coordinator.Done():
	case <-time.After(time.Second):
		t.Fatal("terminal coordinator did not close")
	}
	require.Error(t, coordinator.Err())
	require.True(t, IsReportedTerminalError(coordinator.Err()))
	require.Equal(t, 1, strings.Count(out.String(), "Monthly traffic limit reached"))
	require.ErrorIs(t, ctx.Err(), context.Canceled)
}

func TestTrafficQuota_AuthenticatedPollFallback(t *testing.T) {
	resetAt := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	seenAuth := make(chan string, 1)
	payload := fmt.Sprintf(
		`{"exists":true,"tunnels":[{"id":"tunnel-1","limit_indicators":`+
			`{"traffic":{"state":"exhausted"},"monthly_egress":{"state":"limited","reset_at":%q}}}]}`,
		resetAt.Format(time.RFC3339),
	)
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		seenAuth <- r.Header.Get("Authorization")
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader(payload)),
			Request:    r,
		}, nil
	})}

	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	terminal := make(chan error, 1)
	go func() {
		poll := LifecyclePoll{Client: client, ServerURL: "https://server.test", ID: "tunnel-1", Bearer: "signed-token"}
		poll.Run(ctx, func(err error) {
			terminal <- err
		}, time.Millisecond)
	}()

	select {
	case err := <-terminal:
		var quotaErr *TrafficQuotaError
		require.ErrorAs(t, err, &quotaErr)
		require.True(t, quotaErr.ResetAt.Equal(resetAt))
	case <-ctx.Done():
		t.Fatal("poller did not deliver terminal quota state")
	}
	require.Equal(t, "Bearer signed-token", <-seenAuth)
}

func TestTrafficQuota_LegacyWireCompatibility(t *testing.T) {
	resetAt := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	payload := protocolv1.LifecycleEventPayload{
		TunnelID: "tunnel-1",
		Reason:   protocolv1.ReasonMonthlyTraffic,
		ResetAt:  &resetAt,
	}
	msg := protocolv1.NewEnvelope(protocolv1.EventTunnelClosed, payload)
	terminal := make(chan error, 1)
	w := NewLifecycleWatcher(&quotaTestOutput{}, func(err error) { terminal <- err })
	done := make(chan struct{})
	var once sync.Once
	returned := w.handleControlMessage(msg, make(chan struct{}, 1), make(chan time.Duration, 1), done, &once, time.Second, nil)
	require.True(t, returned)
	var quotaErr *TrafficQuotaError
	require.ErrorAs(t, <-terminal, &quotaErr)
	require.True(t, quotaErr.ResetAt.Equal(resetAt))

	legacy := protocolv1.NewEnvelope(protocolv1.EventTunnelClosed, protocolv1.BuildTunnelClosedPayload("tunnel-1", protocolv1.ReasonDeleted))
	legacyTerminal := make(chan error, 1)
	w = NewLifecycleWatcher(&quotaTestOutput{}, func(err error) { legacyTerminal <- err })
	done = make(chan struct{})
	once = sync.Once{}
	require.True(t, w.handleControlMessage(legacy, make(chan struct{}, 1), make(chan time.Duration, 1), done, &once, time.Second, nil))
	require.EqualError(t, <-legacyTerminal, MsgTunnelRemovedExiting)
}

func TestLifecycleOutcomeWatch(t *testing.T) {
	for _, tc := range []struct {
		name, event, body, message string
		failed                     bool
	}{
		{"new reason", "tunnel_updated", `{"tunnel_id":"t","reason":"future","outcome":{"action":"stop_error","message":"new %s"}}`, "new %s", true},
		{"successful override", "tunnel_closed", `{"tunnel_id":"t","reason":"monthly_traffic","outcome":{"action":"stop_ok","message":"done"}}`, "done", false},
		{"continued expiry", "tunnel_updated", `{"tunnel_id":"t","status":"expired","outcome":{"action":"continue"}}`, "", false},
		{"closed contradiction", "tunnel_closed", `{"tunnel_id":"t","reason":"monthly_traffic","outcome":{"action":"continue"}}`, MsgTunnelRemovedExiting, false},
		{"foreign", "tunnel_closed", `{"tunnel_id":"other","outcome":{"action":"stop_ok"}}`, "", false},
		{"unscoped", "tunnel_updated", `{"outcome":{"action":"stop_error"}}`, "", false},
		{"malformed outcome", "tunnel_closed", `{"tunnel_id":"t","reason":"monthly_traffic","outcome":42}`, MonthlyTrafficLimitMessage(time.Time{}), true},
		{"null", "tunnel_closed", `{"tunnel_id":"t","outcome":null}`, MsgTunnelRemovedExiting, false},
		{"unknown", "tunnel_updated", `{"tunnel_id":"t","status":"expired","outcome":{"action":"future"}}`, MsgTunnelRemovedExiting, false},
		{"invalid action", "tunnel_closed", `{"tunnel_id":"t","outcome":{"action":false,"message":"ignored"}}`, MsgTunnelRemovedExiting, false},
		{"unsafe message", "tunnel_updated", `{"tunnel_id":"t","outcome":{"action":"stop_ok","message":"\u001b\r\n\u202e"}}`, MsgTunnelRemovedExiting, false},
		{"invalid message", "tunnel_updated", `{"tunnel_id":"t","outcome":{"action":"stop_error","message":[]}}`, "Tunnel stopped with an error. Exiting.", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := &quotaTestOutput{}
			terminal := NewTerminalCoordinator(out, nil)
			w := NewLifecycleWatcher(out, terminal.Signal)
			w.tunnelID = "t"
			msg := protocolv1.Envelope{Type: tc.event, Payload: []byte(tc.body)}
			var once sync.Once
			stopped := w.handleControlMessage(msg, nil, nil, make(chan struct{}), &once, time.Second, nil)
			require.Equal(t, tc.message != "", stopped)
			require.Equal(t, tc.failed, terminal.ExitError() != nil)
			require.Equal(t, tc.message, strings.TrimSpace(out.String()))
		})
	}
}

func TestLifecycleOutcomePoll(t *testing.T) {
	for _, tc := range []struct {
		name, body, want string
	}{
		{"failure on active", `{"exists":true,"tunnels":[{"id":"t"}],"outcome":{"action":"stop_error","message":"new reason"}}`, "new reason"},
		{"continue overrides exhausted", `{"exists":true,"tunnels":[{"id":"t","limit_indicators":{"traffic":{"state":"exhausted"}}}],"outcome":{"action":"continue"}}`, ""},
		{"ok on missing", `{"exists":false,"outcome":{"action":"stop_ok","message":"gone"}}`, "gone"},
		{"wrong ID", `{"exists":true,"tunnels":[{"id":"other","status":"expired"}],"outcome":{"action":"stop_error"}}`, ""},
		{"legacy expiry", `{"exists":true,"status":"expired","outcome":[]}`, MsgTunnelRemovedExiting},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				require.Equal(t, "Bearer token", r.Header.Get("Authorization"))
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})}
			poll := LifecyclePoll{Client: client, ServerURL: "https://server.test", ID: "t", Bearer: "token"}
			result := poll.check(t.Context())
			require.Equal(t, tc.want != "", result.terminal)
			if result.terminal {
				out := &quotaTestOutput{}
				terminal := NewTerminalCoordinator(out, nil)
				terminal.Signal(result.reason)
				require.Equal(t, tc.want, strings.TrimSpace(out.String()))
				require.Equal(t, tc.name == "failure on active", terminal.ExitError() != nil)
			}
		})
	}
}

func TestConcurrentLifecycleOutcomesAgreeWithFirstMessage(t *testing.T) {
	out := &quotaTestOutput{}
	coordinator := NewTerminalCoordinator(out, nil)
	var wg sync.WaitGroup
	for _, action := range []string{protocolv1.ActionStopOK, protocolv1.ActionStopError} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			coordinator.Signal(terminalOutcome(&protocolv1.LifecycleOutcome{Action: action, Message: action}))
		}()
	}
	wg.Wait()
	if coordinator.ExitError() != nil {
		require.Equal(t, "stop_error\n", out.String())
	} else {
		require.Equal(t, "stop_ok\n", out.String())
	}
}
