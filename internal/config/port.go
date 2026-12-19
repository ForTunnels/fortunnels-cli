// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package config

import "strings"

// parsePort parses port from string, accepts forms like 8000 or :8000.
func parsePort(s string) string {
	if s == "" {
		return ""
	}
	// accept forms like 8000 or :8000
	s = strings.TrimPrefix(s, ":")
	for _, ch := range s {
		if ch < '0' || ch > '9' {
			return ""
		}
	}
	return s
}
