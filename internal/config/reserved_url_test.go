// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package config

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParse_URLFlagAcceptsHTTPAndPortForms(t *testing.T) {
	cases := []struct {
		name string
		args []string
		url  string
	}{
		{"bare host", []string{"--url", "myapp.example.test", "http", "8080"}, "myapp.example.test"},
		{"http url", []string{"--url=http://myapp.example.test", "8080"}, "http://myapp.example.test"},
		{"https url", []string{"--url=https://myapp.example.test/", "https", "8443"}, "https://myapp.example.test/"},
		{"tcp", []string{"--url", "tcp://tunnels.example.test:30001", "tcp", "5432"}, "tcp://tunnels.example.test:30001"},
		{"udp", []string{"--url", "udp://tunnels.example.test:40001", "udp", "5353"}, "udp://tunnels.example.test:40001"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := parseRecoveryTestFlags(t, append([]string{"--token=fixture"}, tc.args...)...)
			require.NoError(t, err)
			require.NoError(t, Validate(cfg))
			require.Equal(t, tc.url, cfg.URL)
		})
	}
}

func TestParse_URLFlagRejectsReverseUDPAndProtocolMismatch(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want error
	}{
		{"reverse udp", []string{"--url", "udp://tunnels.example.test:40001", "--udp-listen", "127.0.0.1:1", "--udp-dst", "127.0.0.1:2", "udp"}, errReservedURLReverse},
		{"tcp scheme with http", []string{"--url", "tcp://tunnels.example.test:30001", "http", "8080"}, errReservedURLMismatch},
		{"udp scheme with tcp", []string{"--url", "udp://tunnels.example.test:40001", "tcp", "5432"}, errReservedURLMismatch},
		{"bare host with tcp", []string{"--url", "myapp.example.test", "tcp", "5432"}, errReservedURLMismatch},
		{"http scheme with udp", []string{"--url", "https://myapp.example.test", "udp", "5353"}, errReservedURLMismatch},
		{"missing port", []string{"--url", "tcp://tunnels.example.test", "tcp", "5432"}, errReservedURLPortParts},
		{"bad port", []string{"--url", "tcp://tunnels.example.test:99999", "tcp", "5432"}, errReservedURLPortParts},
		{"unknown scheme", []string{"--url", "ftp://tunnels.example.test:21", "http", "8080"}, errReservedURLSyntax},
		{"empty host", []string{"--url", "http://", "http", "8080"}, errReservedURLSyntax},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := parseRecoveryTestFlags(t, append([]string{"--token=fixture"}, tc.args...)...)
			require.NoError(t, err)
			require.ErrorIs(t, Validate(cfg), tc.want)
		})
	}
}
