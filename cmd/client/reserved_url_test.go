// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package main

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/fortunnels/client/internal/auth"
	"github.com/fortunnels/client/internal/config"
	ctrl "github.com/fortunnels/client/internal/control"
	"github.com/fortunnels/client/internal/tunnelerr"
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
			_, err := ctrl.CreateTunnelWithRetry(t.Context(), &ctrl.CreateRequest{
				ServerURL: server.URL, LocalAddr: "localhost:3000", Protocol: "http", Client: server.Client(),
			}, ctrl.DefaultInUseRetry(), nil)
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

func TestServerGuidanceReplacesLegacyHints(t *testing.T) {
	for _, tc := range []struct {
		code            string
		status          int
		bearer, context string
	}{
		{"quota_exceeded", 403, "", "403"},
		{"authentication_required", 401, "", "401"},
		{"authentication_required", 401, "bad", "saved credentials"},
	} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(tc.status)
			_, _ = fmt.Fprintf(w, `{"code":%q,"guidance":"new %%s advice","message":"old message"}`, tc.code)
		}))
		t.Cleanup(server.Close)
		_, err := ctrl.CreateTunnelWithRetry(t.Context(), &ctrl.CreateRequest{
			ServerURL: server.URL, LocalAddr: "localhost:5432", Protocol: "tcp", Client: server.Client(), Bearer: tc.bearer,
		}, ctrl.DefaultInUseRetry(), nil)
		require.Error(t, err)
		got := auth.MapCreateTunnelAuthError(err, auth.CredentialSource{Bearer: tc.bearer, FromConfigFile: true}, "tcp")
		if got == nil {
			got = withReservationHint(tunnelerr.HandleTunnelCreationError(err, server.URL, "tcp", "localhost:5432"))
		}
		require.ErrorContains(t, got, tc.context)
		require.Equal(t, 1, strings.Count(got.Error(), "new %s advice"))
		for _, duplicate := range []string{"guest mode", "Free account", "old message", "Hint:", "bad"} {
			require.NotContains(t, got.Error(), duplicate)
		}
	}
}
