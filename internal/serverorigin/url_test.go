// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package serverorigin

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestValidateHTTPURL(t *testing.T) {
	tests := []struct {
		name      string
		serverURL string
		wantErr   bool
	}{
		{"configured https", "https://fortunnels.ru", false},
		{"configured remote https", "https://staging.fortunnels.ru", false},
		{"configured local http for tests", "http://127.0.0.1:8080", false},
		{"configured localhost http for tests", "http://localhost:8080", false},
		{"configured local admin http for tests", "http://admin.localhost:8080", false},
		{"configured IPv6 localhost http for tests", "http://[::1]:8080", false},
		{"configured docker service http for tests", "http://server:8080", false},
		{"configured LAN http", "http://192.168.0.120:8443", false},
		{"configured remote IPv6 http", "http://[2001:db8::1]:8080", false},
		{"missing protocol", "127.0.0.1:8080", true},
		{"invalid url", "http://", true},
		{"configured remote http", "http://staging.fortunnels.ru", false},
		{"unsupported scheme rejected", "ftp://fortunnels.ru", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateHTTPURL(tt.serverURL)
			if tt.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestValidateHTTPSOrLocalHTTPURL(t *testing.T) {
	require.NoError(t, ValidateHTTPSOrLocalHTTPURL("https://fortunnels.ru"))
	require.NoError(t, ValidateHTTPSOrLocalHTTPURL("http://localhost:8080"))
	require.NoError(t, ValidateHTTPSOrLocalHTTPURL("http://127.0.0.1:8080"))
	require.Error(t, ValidateHTTPSOrLocalHTTPURL("http://staging.fortunnels.ru"))
	require.Error(t, ValidateHTTPSOrLocalHTTPURL("ftp://localhost"))
}
