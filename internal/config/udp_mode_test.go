// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package config

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestValidateUDPModeFlags(t *testing.T) {
	tests := []struct {
		name      string
		cfg       *Config
		wantErr   bool
		errSubstr string
	}{
		{
			name:    "expose-local no flags",
			cfg:     &Config{TunnelSelection: TunnelSelection{Protocol: protoUDP}},
			wantErr: false,
		},
		{
			name: "reverse both flags",
			cfg: &Config{
				TunnelSelection: TunnelSelection{Protocol: protoUDP},
				UDPListen:       ":5353",
				UDPDst:          "127.0.0.1:53",
			},
			wantErr: false,
		},
		{
			name: "reverse with an ephemeral IPv6 listener and named destination",
			cfg: &Config{
				TunnelSelection: TunnelSelection{Protocol: protoUDP},
				UDPListen:       "[::1]:0",
				UDPDst:          "dns.example:domain",
			},
		},
		{
			name: "reverse listen missing port",
			cfg: &Config{
				TunnelSelection: TunnelSelection{Protocol: protoUDP},
				UDPListen:       "localhost",
				UDPDst:          "127.0.0.1:53",
			},
			wantErr:   true,
			errSubstr: "invalid UDP listen address",
		},
		{
			name: "reverse destination missing port",
			cfg: &Config{
				TunnelSelection: TunnelSelection{Protocol: protoUDP},
				UDPListen:       ":5353",
				UDPDst:          "dns.example",
			},
			wantErr:   true,
			errSubstr: "invalid UDP destination",
		},
		{
			name: "only listen",
			cfg: &Config{
				TunnelSelection: TunnelSelection{Protocol: protoUDP},
				UDPListen:       ":5353",
			},
			wantErr:   true,
			errSubstr: "both --udp-listen and --udp-dst",
		},
		{
			name: "only dst",
			cfg: &Config{
				TunnelSelection: TunnelSelection{Protocol: protoUDP},
				UDPDst:          "127.0.0.1:53",
			},
			wantErr:   true,
			errSubstr: "both --udp-listen and --udp-dst",
		},
		{
			name: "uppercase UDP protocol",
			cfg: &Config{
				TunnelSelection: TunnelSelection{Protocol: "UDP", TargetAddr: "127.0.0.1:9000"},
			},
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateUDPModeFlags(tt.cfg)
			if tt.wantErr {
				require.Error(t, err)
				require.Contains(t, err.Error(), tt.errSubstr)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestIsUDPExposeLocalMode(t *testing.T) {
	require.True(t, IsUDPExposeLocalMode(&Config{TunnelSelection: TunnelSelection{Protocol: protoUDP}}))
	require.False(t, IsUDPExposeLocalMode(&Config{
		TunnelSelection: TunnelSelection{Protocol: protoUDP},
		UDPListen:       ":1",
		UDPDst:          "127.0.0.1:1",
	}))
}

func TestValidateUDPReversePortRange(t *testing.T) {
	cfg := Config{
		TunnelSelection: TunnelSelection{Protocol: protoUDP},
		UDPListen:       ":65535",
		UDPDst:          "localhost:0",
	}
	require.NoError(t, ValidateUDPModeFlags(&cfg))

	for _, port := range []string{"-1", "65536", "999999999999999999999"} {
		t.Run(port, func(t *testing.T) {
			candidate := cfg
			candidate.UDPListen = ":" + port
			require.ErrorContains(t, ValidateUDPModeFlags(&candidate), "invalid UDP listen address: port must be between 0 and 65535")

			candidate.UDPListen = ":0"
			candidate.UDPDst = "localhost:" + port
			require.ErrorContains(t, ValidateUDPModeFlags(&candidate), "invalid UDP destination: port must be between 0 and 65535")
		})
	}
}

func TestValidateUDPExposeLocalOptions(t *testing.T) {
	err := ValidateUDPExposeLocalOptions(&Config{TunnelSelection: TunnelSelection{Protocol: protoUDP}, DataPlane: "quic"})
	require.Error(t, err)
	require.Contains(t, err.Error(), "WS data-plane")

	err = ValidateUDPExposeLocalOptions(&Config{
		TunnelSelection: TunnelSelection{Protocol: protoUDP}, Encrypt: true, PSK: "12345678901234567890123456789012",
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "--encrypt")
}
