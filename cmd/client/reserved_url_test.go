// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package main

import (
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	ctrl "github.com/fortunnels/client/internal/control"
)

func TestMain_URLErrorHints(t *testing.T) {
	cases := map[string]string{
		ctrl.CodeReservationFrozen:   "Change the plan",
		ctrl.CodeReservationNotFound: "Tunnels page",
		ctrl.CodeAddressUnavailable:  "not available to your account",
		ctrl.CodeInvalidURL:          "tcp://host:port",
		ctrl.CodeQuotaExceeded:       "no free reserved addresses",
		ctrl.CodeFeatureDisabled:     "need a paid plan",
		ctrl.CodeAddressInUse:        "Stop the other client",
	}
	for code, want := range cases {
		t.Run(code, func(t *testing.T) {
			cause := &ctrl.TunnelCreateError{Status: 409, Code: code, Message: "server says no"}
			wrapped := fmt.Errorf("❌ Failed to create tunnel: %w", cause)

			got := withReservationHint(wrapped)

			require.ErrorIs(t, got, cause)
			assert.Contains(t, got.Error(), "server says no")
			assert.Contains(t, got.Error(), "Hint: ")
			assert.Contains(t, got.Error(), want)
		})
	}
}

func TestMain_URLErrorHintsSkipOtherErrors(t *testing.T) {
	plain := errors.New("connection refused")
	other := &ctrl.TunnelCreateError{Status: 500, Code: "internal", Message: "boom"}

	assert.Equal(t, plain, withReservationHint(plain))
	assert.Equal(t, error(other), withReservationHint(other))
	require.NoError(t, withReservationHint(nil))
}
