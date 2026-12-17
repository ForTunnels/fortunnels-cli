// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package control

import (
	"context"
	"errors"
	"sync"
	"time"

	protocolv1 "github.com/fortunnels/client/shared/protocol/v1"
)

// TerminalCoordinator turns competing lifecycle signals into one CLI outcome.
// The first signal reports the user-facing message, cancels the active
// transport, and closes Done. Later watch, poll, or in-band signals are ignored.
type TerminalCoordinator struct {
	once   sync.Once
	out    Output
	cancel context.CancelFunc
	done   chan struct{}

	mu  sync.RWMutex
	err error
}

// reportedTerminalError marks an error already printed by TerminalCoordinator.
// main uses the marker to preserve a non-zero exit without printing it twice.
type reportedTerminalError struct {
	cause error
}

type tunnelRemovedError struct{ message string }

func (e tunnelRemovedError) Error() string { return e.message }

func newTunnelRemovedError() error { return tunnelRemovedError{message: MsgTunnelRemovedExiting} }

func (e *reportedTerminalError) Error() string { return e.cause.Error() }
func (e *reportedTerminalError) Unwrap() error { return e.cause }

func NewTerminalCoordinator(out Output, cancel context.CancelFunc) *TerminalCoordinator {
	if out == nil {
		out = StdOutput{}
	}
	return &TerminalCoordinator{out: out, cancel: cancel, done: make(chan struct{})}
}

func (c *TerminalCoordinator) Signal(err error) {
	if c == nil {
		return
	}
	if err == nil {
		err = newTunnelRemovedError()
	}
	c.once.Do(func() {
		var reported error = &reportedTerminalError{cause: err}
		// main writes upgrade instructions to stderr, separately from tunnel output.
		if protocolv1.IsClientRefusal(err) {
			reported = err
		}
		c.mu.Lock()
		c.err = reported
		c.mu.Unlock()
		if IsReportedTerminalError(reported) {
			c.out.Println(err.Error())
		}
		if c.cancel != nil {
			c.cancel()
		}
		close(c.done)
	})
}

func (c *TerminalCoordinator) Done() <-chan struct{} {
	if c == nil {
		return nil
	}
	return c.done
}

func (c *TerminalCoordinator) Err() error {
	if c == nil {
		return nil
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.err
}

// ExitError preserves the successful command outcome for ordinary removal and
// expiry while retaining a non-zero outcome for server-reported failures.
func (c *TerminalCoordinator) ExitError() error {
	err := c.Err()
	var removed tunnelRemovedError
	if errors.As(err, &removed) {
		return nil
	}
	return err
}

func IsReportedTerminalError(err error) bool {
	var reported *reportedTerminalError
	return errors.As(err, &reported)
}

// terminalOutcome returns the exit result for a validated stop. Display text
// is optional and cannot change whether the process succeeds.
func terminalOutcome(outcome *protocolv1.LifecycleOutcome) error {
	if outcome.Action == protocolv1.ActionStopOK {
		if outcome.Message == "" {
			return newTunnelRemovedError()
		}
		return tunnelRemovedError{message: outcome.Message}
	}
	if outcome.Message == "" {
		return terminalFailureError("Tunnel stopped with an error. Exiting.")
	}
	return terminalFailureError(outcome.Message)
}

type terminalFailureError string

func (e terminalFailureError) Error() string { return string(e) }

// LifecycleError translates a terminal event from either push channel into
// the same result as a terminal status poll. Old peers only provide a reason.
func LifecycleError(payload *protocolv1.LifecycleEventPayload) error {
	if payload.Outcome != nil {
		return terminalOutcome(payload.Outcome)
	}
	if payload.Reason != protocolv1.ReasonMonthlyTraffic {
		return newTunnelRemovedError()
	}
	resetAt := time.Time{}
	if payload.ResetAt != nil {
		resetAt = payload.ResetAt.UTC()
	}
	return &TrafficQuotaError{ResetAt: resetAt}
}
