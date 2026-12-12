// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package support

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestSanitizeTerminalText(t *testing.T) {
	tests := []struct{ name, in, want string }{
		{"plain text", "https://app.example/path", "https://app.example/path"},
		{"newline and carriage return", "ok\r\nFORGED LINE", "okFORGED LINE"},
		{"escape sequence", "\x1b[2Jcleared", "[2Jcleared"},
		{"C1 control sequence introducer", "a\u009bb", "ab"},
		{"bidirectional override", "abc\u202edef", "abcdef"},
		{"non-ASCII text is kept", "туннель ✅", "туннель ✅"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, SanitizeTerminalText(tt.in))
		})
	}
}

func TestServerTextLimitsDisplayedRunes(t *testing.T) {
	text := strings.Repeat("界", 512)
	assert.Equal(t, text, ServerText([]byte(`"\u0000\u202e`+text+`overflow"`)))
	assert.Empty(t, ServerText([]byte(`{}`)))
}
