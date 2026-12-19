// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

// Package terminal formats CLI output safely and reads secrets from a
// terminal or redirected stdin.
package terminal

import (
	"runtime"
	"strings"
	"unicode"
)

// Emoji returns a decorative emoji and its spacing on supported platforms.
func Emoji(prefix string) string {
	if runtime.GOOS == "windows" {
		return ""
	}
	return prefix
}

// SanitizeText drops control characters (newlines, escape sequences, C1
// controls) and bidirectional formatting marks from a server-derived string
// before it is printed, so a server cannot forge CLI output lines, move the
// cursor or visually reorder text.
func SanitizeText(value string) string {
	const maxRunes = 512
	remaining := maxRunes
	return strings.Map(func(r rune) rune {
		if remaining == 0 || unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) || r == '\u2028' || r == '\u2029' {
			return -1
		}
		remaining--
		return r
	}, value)
}
