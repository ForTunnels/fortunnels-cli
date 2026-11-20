// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package control

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestPrintTunnelInfo_StripsControlCharactersFromServerFields(t *testing.T) {
	out := &capturedOutput{}

	PrintTunnelInfoWithOutput(out, "https://server.test", &TunnelResponse{
		ID: "t1\n✅ FORGED LINE", PublicURL: "https://x.test/\x1b[2J", Status: "active\r\nFORGED",
	})

	text := out.text()
	assert.NotContains(t, text, "\x1b")
	assert.NotContains(t, text, "\r")
	assert.Equal(t, 4, strings.Count(text, "\n"), "server fields must not add output lines: %q", text)
	assert.Contains(t, text, "🆔 Tunnel ID: t1✅ FORGED LINE\n")
}

func TestPrintTunnelStatusChange_StripsControlCharacters(t *testing.T) {
	out := &capturedOutput{}

	NewWatcher(out).printTunnelStatusChange("weird\n❌ FORGED\x1b[31m")

	assert.Equal(t, "📨 Tunnel status changed on server: weird❌ FORGED[31m\n", out.text())
}
