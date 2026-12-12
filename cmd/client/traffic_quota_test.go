// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package main

import (
	"bytes"
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	ctrl "github.com/fortunnels/client/internal/control"
	protocolv1 "github.com/fortunnels/client/shared/protocol/v1"
)

type commandQuotaOutput struct{ bytes.Buffer }

func (o *commandQuotaOutput) Printf(format string, args ...any) { _, _ = o.Buffer.WriteString(format) }
func (o *commandQuotaOutput) Println(args ...any)               { _, _ = o.Buffer.WriteString("reported\n") }

func TestTrafficQuota_CommandExitsNonzeroWithoutDuplicateMessage(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	out := &commandQuotaOutput{}
	coordinator := ctrl.NewTerminalCoordinator(out, cancel)
	coordinator.Signal(&ctrl.TrafficQuotaError{})
	<-coordinator.Done()

	errCh := make(chan error, 1)
	errCh <- context.Canceled
	err := waitForProtocol(t.Context(), coordinator, errCh, serveExit{})
	require.Error(t, err, "a reported terminal error makes main exit nonzero")
	var stderr bytes.Buffer
	writeWorkflowError(&stderr, err)
	require.Empty(t, stderr.String(), "main must not print a coordinator-reported error twice")
	require.Equal(t, "reported\n", out.String())
	require.ErrorIs(t, ctx.Err(), context.Canceled)
}

func TestTrafficQuota_OrdinaryRemovalPreservesSuccessfulExit(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	coordinator := ctrl.NewTerminalCoordinator(&commandQuotaOutput{}, cancel)
	coordinator.Signal(nil)

	errCh := make(chan error, 1)
	errCh <- context.Canceled
	require.NoError(t, waitForProtocol(t.Context(), coordinator, errCh, serveExit{}))
	require.ErrorIs(t, ctx.Err(), context.Canceled)
}

func TestLifecycleSignalUsesServerExitCode(t *testing.T) {
	for _, action := range []string{protocolv1.ActionStopOK, protocolv1.ActionStopError} {
		t.Run(action, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			out := &commandQuotaOutput{}
			terminal := ctrl.NewTerminalCoordinator(out, cancel)
			lifecycleSignal(terminal)(protocolv1.LifecycleEventPayload{
				Reason:  "future",
				Outcome: &protocolv1.LifecycleOutcome{Action: action, Message: "server message"},
			})
			err := waitForProtocol(t.Context(), terminal, make(chan error), serveExit{})
			if action == protocolv1.ActionStopOK {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
				require.Equal(t, 1, exitCodeFor(err))
				var stderr bytes.Buffer
				writeWorkflowError(&stderr, err)
				require.Empty(t, stderr.String())
			}
			require.Equal(t, "reported\n", out.String())
			require.ErrorIs(t, ctx.Err(), context.Canceled)
		})
	}
}
