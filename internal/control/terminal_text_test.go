// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package control

import (
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestPrintCreatedTunnel_StripsControlCharactersFromServerFields(t *testing.T) {
	out := &capturedOutput{}

	PrintCreatedTunnel(out, "https://server.test", &CreatedTunnel{TunnelResponse: TunnelResponse{
		ID: "t1\n✅ FORGED LINE", PublicURL: "https://x.test/\x1b[2J", Status: "active\r\nFORGED",
	}})

	text := out.text()
	assert.NotContains(t, text, "\x1b")
	assert.NotContains(t, text, "\r")
	assert.Equal(t, 4, strings.Count(text, "\n"), "server fields must not add output lines: %q", text)
	want := "🆔 Tunnel ID: t1✅ FORGED LINE\n"
	if runtime.GOOS == "windows" {
		want = "Tunnel ID: t1✅ FORGED LINE\n"
		assert.NotContains(t, text, "🆔")
	}
	assert.Contains(t, text, want)
}

func TestPrintTunnelStatusChange_StripsControlCharacters(t *testing.T) {
	out := &capturedOutput{}

	NewWatcher(out).printTunnelStatusChange("weird\n❌ FORGED\x1b[31m")

	want := "Tunnel status changed on server: weird❌ FORGED[31m\n"
	if runtime.GOOS != "windows" {
		want = "📨 " + want
	}
	assert.Equal(t, want, out.text())
}
