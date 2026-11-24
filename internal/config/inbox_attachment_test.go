// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package config

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRecovery_ExplicitValuesAndIncompatibleModes(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want error
	}{
		{"reserved", []string{"--url="}, errInboxAlternative},
		{"user", []string{"--user=default"}, errInboxAlternative},
		{"reverse", []string{"--udp-dst=127.0.0.1:53"}, errInboxAlternative},
		{"quic", []string{"--dp=quic"}, errInboxTransport},
		{"dtls", []string{"--dp=dtls"}, errInboxTransport},
		{"udp", []string{"--protocol=udp"}, errInboxProtocol},
		{"empty-protocol", []string{"--protocol="}, errInboxProtocol},
		{"empty-local", []string{"--local="}, errInvalidTargetAddress},
		{"credential", []string{"--dp-auth-token="}, errInboxCredential},
		{"file", []string{"--dp-auth-secret-file=missing"}, errInboxCredential},
		{"stdin", []string{"--dp-auth-token-stdin"}, errInboxCredential},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := parseRecoveryTestFlags(t, append([]string{"--tunnel-id=inbox-1", "--token=owner"}, tc.args...)...)
			if err == nil {
				err = Validate(cfg)
			}
			require.ErrorIs(t, err, tc.want)
		})
	}
	t.Setenv("FORTUNNELS_DP_AUTH_SECRET", "from-env")
	cfg, err := parseRecoveryTestFlags(t, "--tunnel-id=inbox-1", "--token=owner")
	require.NoError(t, err)
	require.ErrorIs(t, Validate(cfg), errInboxCredential)
	_, err = parseRecoveryTestFlags(t, "--tunnel-id=inbox-1", "--keep-tunnel=false", "--token=owner")
	require.ErrorContains(t, err, "flag provided but not defined")
}

func TestRecovery_InvalidFlagAndSavedTarget(t *testing.T) {
	for _, id := range []string{"", "wrong/id", " spaced", strings.Repeat("a", 129)} {
		_, err := parseRecoveryTestFlags(t, "--tunnel-id="+id, "--token=owner")
		require.ErrorContains(t, err, "--tunnel-id")
	}
	t.Setenv("FORTUNNELS_TOKEN", "")
	t.Setenv("FORTUNNELS_CONFIG", filepath.Join(t.TempDir(), "absent.yml"))
	cfg, err := parseRecoveryTestFlags(t, "--tunnel-id", "inbox_1")
	require.NoError(t, err)
	require.Empty(t, cfg.Protocol)
	require.Empty(t, cfg.TargetAddr)
	require.ErrorIs(t, Validate(cfg), errInboxAccount)
	assertInboxTarget(t, cfg.TunnelSelection)

	explicit, err := parseRecoveryTestFlags(t, "--tunnel-id", "inbox_1", "--token=owner", "--protocol= HTTPS ", "https", "Backend.example:3000")
	require.NoError(t, err)
	require.NoError(t, Validate(explicit))
	protocol, target, err := explicit.ResolveInboxTarget("HTTPS", "backend.example:3000")
	require.NoError(t, err)
	require.Equal(t, "https", protocol)
	require.Equal(t, "backend.example:3000", target)
	_, _, err = explicit.ResolveInboxTarget("http", target)
	require.ErrorIs(t, err, errInboxProtocolMismatch)
	_, _, err = explicit.ResolveInboxTarget("https", "backend.example:3001")
	require.ErrorIs(t, err, errInboxTargetMismatch)

	cfg, err = parseRecoveryTestFlags(t, "--tunnel-id=inbox_1", "--token=owner", "--local=[0:0:0:0:0:0:0:1]:8000")
	require.NoError(t, err)
	_, target, err = cfg.ResolveInboxTarget("http", "[::1]:8000")
	require.NoError(t, err)
	require.Equal(t, "[::1]:8000", target)
}

func assertInboxTarget(t *testing.T, selected TunnelSelection) {
	t.Helper()
	protocol, target, err := selected.ResolveInboxTarget("https", "127.0.0.1:3000")
	require.NoError(t, err)
	require.Equal(t, "https", protocol)
	require.Equal(t, "127.0.0.1:3000", target)
	_, _, err = selected.ResolveInboxTarget("https", "backend.example:3000")
	require.ErrorIs(t, err, errInboxConfirmTarget)
	_, _, err = selected.ResolveInboxTarget("http", "127.0.0.1:99999")
	require.ErrorIs(t, err, errInvalidTargetPort)
	_, _, err = selected.ResolveInboxTarget("http", "127.0.0.1:42\n")
	require.ErrorIs(t, err, errInvalidTargetPort)
	_, _, err = selected.ResolveInboxTarget("udp", "127.0.0.1:3000")
	require.ErrorIs(t, err, errInboxProtocol)
}
