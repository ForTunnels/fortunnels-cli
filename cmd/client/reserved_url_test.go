// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package main

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/fortunnels/client/internal/config"
	ctrl "github.com/fortunnels/client/internal/control"
)

func TestNewCreateRequestIncludesCLIBuildVersion(t *testing.T) {
	request := newCreateRequest(&config.Config{}, nil, "", "")
	require.Equal(t, version, request.ClientVersion)
}

func TestMain_URLErrorHints(t *testing.T) {
	cases := map[string]string{
		ctrl.CodeReservationFrozen:   "Change the plan",
		ctrl.CodeReservationNotFound: "Tunnels page",
		ctrl.CodeAddressUnavailable:  "not available to your account",
		ctrl.CodeInvalidURL:          "tcp://host:port",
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

func TestQuotaHintsFromServerResponse(t *testing.T) {
	for _, tc := range []struct{ quota, want string }{
		{"max_concurrent_tunnels", "concurrent tunnel limit"},
		{"max_reserved_addresses", "no free reserved addresses"},
		{"unknown", "quota is reached"},
		{"", "quota is reached"},
	} {
		t.Run(tc.quota, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusForbidden)
				_, _ = fmt.Fprintf(w, `{"error":"forbidden","code":"quota_exceeded","quota":%q}`, tc.quota)
			}))
			defer server.Close()
			_, err := ctrl.CreateTunnelWithClient(server.URL, "localhost:3000", "http", "", server.Client(), "", "")
			require.Error(t, err)
			got := withReservationHint(err).Error()
			assert.Contains(t, got, tc.want)
			if tc.quota != "max_reserved_addresses" {
				assert.NotContains(t, got, "reserved addresses")
			}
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
