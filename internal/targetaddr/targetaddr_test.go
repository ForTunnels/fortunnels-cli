// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package targetaddr

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestValidate(t *testing.T) {
	tests := []struct {
		name    string
		addr    string
		wantErr error
	}{
		{"valid", "127.0.0.1:8000", nil},
		{"IPv6", "[::1]:8000", nil},
		{"IPv6 zone with space", "[fe80::1%Ethernet 2]:8000", nil},
		{"malformed IPv6", "[2001:db8::gg]:8000", ErrInvalidAddress},
		{"empty IPv6 zone", "[fe80::1%]:8000", ErrInvalidAddress},
		{"bracketed hostname", "[localhost]:8000", ErrInvalidAddress},
		{"bracketed IPv4", "[127.0.0.1]:8000", ErrInvalidAddress},
		{"hostname with space", "bad host:8000", ErrInvalidAddress},
		{"empty", "", ErrInvalidAddress},
		{"invalid port", "127.0.0.1:0", ErrInvalidPort},
		{"bad format", "bad", ErrInvalidAddress},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := Validate(tt.addr)
			if tt.wantErr == nil {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, tt.wantErr)
		})
	}
}
