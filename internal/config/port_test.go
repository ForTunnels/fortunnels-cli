// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package config

import "testing"

func TestParsePort(t *testing.T) {
	for _, tt := range []struct{ input, want string }{
		{"8080", "8080"},
		{":9090", "9090"},
		{"", ""},
		{"abc", ""},
		{"127.0.0.1:8080", ""},
	} {
		if got := parsePort(tt.input); got != tt.want {
			t.Errorf("parsePort(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}
}
