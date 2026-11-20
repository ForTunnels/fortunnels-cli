// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package webhookapi

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestDecodeAPIError_StripsControlCharacters(t *testing.T) {
	err := decodeAPIError(500, []byte(`{"code":"bad\u001b[31m","message":"failed\nFORGED LINE"}`))

	text := err.Error()
	assert.NotContains(t, text, "\x1b")
	assert.False(t, strings.ContainsAny(text, "\r\n"), "error text: %q", text)
	assert.Equal(t, "api error (bad[31m): failedFORGED LINE", text)
}
