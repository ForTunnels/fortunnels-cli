// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package dataplane

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestBackendStateReporter_ReportsOneTransitionPerDestination(t *testing.T) {
	var output bytes.Buffer
	reporter := newBackendStateReporter("http", &output)
	down := errors.New("connection refused")

	reporter("localhost:4321", down)
	reporter("localhost:4321", down)
	reporter("localhost:4322", down)
	reporter("localhost:4321", nil)
	reporter("localhost:4321", nil)
	reporter("localhost:4322", nil)

	got := output.String()
	require.Equal(t, 1, strings.Count(got, "Backend unreachable for localhost:4321 (HTTP)"))
	require.Equal(t, 1, strings.Count(got, "Backend unreachable for localhost:4322 (HTTP)"))
	require.Equal(t, 1, strings.Count(got, "Backend reachable for localhost:4321 (HTTP)"))
	require.Equal(t, 1, strings.Count(got, "Backend reachable for localhost:4322 (HTTP)"))
	require.Contains(t, got, "tunnel remains active; the next incoming HTTP request retries this backend")
}

func TestBackendStateReporter_NilOutputDoesNotPanic(t *testing.T) {
	reporter := newBackendStateReporter("tcp", nil)
	require.NotPanics(t, func() {
		reporter("localhost:5432", errors.New("connection refused"))
	})
}

func TestBackendStateReporter_LoopbackGuidance(t *testing.T) {
	for _, tc := range []struct {
		target string
		want   bool
	}{
		{"localhost:80", true},
		{"127.0.0.1:80", true},
		{"[::1]:80", true},
		{"example.com:80", false},
		{"192.0.2.1:80", false},
		{"invalid", false},
	} {
		t.Run(tc.target, func(t *testing.T) {
			var output bytes.Buffer
			newBackendStateReporter("tcp", &output)(tc.target, errors.New("refused"))
			require.Equal(t, tc.want, strings.Contains(output.String(), "check whether the backend listens on IPv4, IPv6, or both"))
		})
	}
}

func TestBackendStateReporter_RefusalAndRecovery(t *testing.T) {
	const target = "127.0.0.1:4321"
	var output bytes.Buffer
	reporter := newBackendStateReporter("tcp", &output)
	down := errors.New("connection refused")
	reporter(target, down)
	reporter(target, down)
	reporter(target, nil)
	reporter(target, nil)
	require.Equal(t, 1, strings.Count(output.String(), "Backend unreachable"))
	require.Equal(t, 1, strings.Count(output.String(), "Backend reachable"))
	require.Contains(t, output.String(), "IPv4, IPv6, or both")
}
