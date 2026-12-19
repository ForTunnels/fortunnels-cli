// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package dataplane

import (
	"testing"
)

func TestWSReadTimeoutExceedsTwiceMaxPingInterval(t *testing.T) {
	if wsReadTimeout <= 2*maxPingInterval {
		t.Fatalf("ws read timeout %s must exceed twice the maximum ping interval %s", wsReadTimeout, 2*maxPingInterval)
	}
}
