// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package dataplane

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strconv"
	"time"

	"github.com/fortunnels/client/internal/terminal"
)

const (
	defaultQUICPort = 8443
	defaultDTLSPort = 443
	maxPingInterval = 45 * time.Second

	quicDescription = "\n%sUDP over QUIC: listening on %s and forwarding to %s via QUIC datagrams ...\n"
	dtlsDescription = "\n%sUDP over DTLS: listening on %s and forwarding to %s via DTLS ...\n"
	wsDescription   = "\n%sUDP mode: listening on %s and forwarding to %s over WS→smux (preface proto=udp) ...\n"
)

// RuntimeSettings bundles the timing, port and TLS settings used by a
// data-plane session.
type RuntimeSettings struct {
	PingInterval          time.Duration
	PingTimeout           time.Duration
	SmuxKeepAliveInterval time.Duration
	SmuxKeepAliveTimeout  time.Duration
	QUICPort              int
	DTLSPort              int
	TransportCAPath       string
}

// QUICPortString returns the QUIC server port as a dial string.
func (r RuntimeSettings) QUICPortString() string {
	if r.QUICPort <= 0 {
		return strconv.Itoa(defaultQUICPort)
	}
	return strconv.Itoa(r.QUICPort)
}

// DTLSPortString returns the DTLS server port as a dial string.
func (r RuntimeSettings) DTLSPortString() string {
	if r.DTLSPort <= 0 {
		return strconv.Itoa(defaultDTLSPort)
	}
	return strconv.Itoa(r.DTLSPort)
}

// EncryptionSettings describes stream encryption preferences.
type EncryptionSettings struct {
	Enabled   bool
	RequireV2 bool
	PSK       string
}

// Strategy encapsulates a UDP data-plane mode.
type Strategy struct {
	Description    string
	RunningMessage string
	ErrLabel       string
	contextRunner  func(context.Context) error
	backoff        *strategyBackoff
}

type strategyBackoff struct {
	initial time.Duration
	max     time.Duration
}

func (s Strategy) RunContext(ctx context.Context) error {
	if s.contextRunner == nil {
		return nil
	}
	var backoff strategyBackoff
	if s.backoff != nil {
		backoff = *s.backoff
	}
	return runReconnecting(ctx, backoff.initial, backoff.max, s.contextRunner)
}

// NewStrategy builds a strategy for the requested UDP mode.
func NewStrategy(
	kind string,
	serverURL, tunnelID, authToken, dst, listen string,
	runtime RuntimeSettings,
	enc EncryptionSettings,
	boInit, boMax time.Duration,
) Strategy {
	var strategy Strategy
	switch kind {
	case "quic", "dtls":
		strategy = secureUDPStrategy(kind, serverURL, tunnelID, authToken, dst, listen, runtime)
	default:
		strategy = contextStrategy(
			fmt.Sprintf(wsDescription, terminal.Emoji("📡 "), listen, dst),
			terminal.Emoji("🔌 ")+"UDP tunnel running. Press Ctrl+C to stop.",
			"udp mode error",
			func(ctx context.Context) error {
				return StartDataPlaneUDPContext(ctx, &UDPStartConfig{
					ServerURL: serverURL, TunnelID: tunnelID, Dst: dst, ListenAddr: listen,
					Runtime: runtime, Encryption: enc, DPAuthToken: authToken,
				})
			},
		)
	}
	strategy.backoff = &strategyBackoff{initial: boInit, max: boMax}
	return strategy
}

type permanentError struct{ err error }

func (e permanentError) Error() string { return e.err.Error() }
func (e permanentError) Unwrap() error { return e.err }

func runReconnecting(ctx context.Context, boInit, boMax time.Duration, attempt func(context.Context) error) error {
	return newReconnectRunner(boInit, boMax).run(ctx, attempt)
}

// reconnectRunner reruns a long-lived transport attempt with exponential
// backoff between failures. An attempt that stayed up for at least the maximum
// backoff was a working session, not part of a fast failure loop, so the retry
// after it starts again from the initial delay.
type reconnectRunner struct {
	retry *reconnectBackoff
	now   func() time.Time
	wait  retryWaiter
}

func newReconnectRunner(boInit, boMax time.Duration) reconnectRunner {
	return reconnectRunner{retry: newReconnectBackoff(boInit, boMax), now: time.Now, wait: waitRetryDelay}
}

func (r reconnectRunner) run(ctx context.Context, attempt func(context.Context) error) error {
	for attempts := 1; ; attempts++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		started := r.now()
		err := attempt(ctx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err == nil {
			return nil
		}
		var permanent permanentError
		if errors.As(err, &permanent) {
			return err
		}
		if r.now().Sub(started) >= r.retry.maximum {
			r.retry.Reset()
		}
		delay := r.retry.Next()
		// Raw transport errors can include an authenticated URL. Keep this
		// retry notice limited to attempt metadata.
		log.Printf("data-plane attempt %d failed; next retry in %s", attempts, delay)
		if waitErr := r.wait(ctx, delay); waitErr != nil {
			return waitErr
		}
	}
}

func secureUDPStrategy(
	kind string,
	serverURL, tunnelID, authToken, dst, listen string,
	runtime RuntimeSettings,
) Strategy {
	description := quicDescription
	running := terminal.Emoji("🔌 ") + "UDP QUIC tunnel running. Press Ctrl+C to stop."
	errLabel := "udp quic mode error"
	port := runtime.QUICPortString()
	start := startQUICDataPlaneUDPContext
	if kind == "dtls" {
		description = dtlsDescription
		running = terminal.Emoji("🔌 ") + "UDP DTLS tunnel running. Press Ctrl+C to stop."
		errLabel = "udp dtls mode error"
		port = runtime.DTLSPortString()
		start = startDTLSDataPlaneUDPContext
	}
	return contextStrategy(
		fmt.Sprintf(description, terminal.Emoji("📡 "), listen, dst),
		running,
		errLabel,
		func(ctx context.Context) error {
			return start(ctx, serverURL, port, tunnelID, authToken, dst, listen, runtime.TransportCAPath)
		},
	)
}

func contextStrategy(description, running, errLabel string, contextRunner func(context.Context) error) Strategy {
	return Strategy{
		Description:    description,
		RunningMessage: running,
		ErrLabel:       errLabel,
		contextRunner:  contextRunner,
	}
}
