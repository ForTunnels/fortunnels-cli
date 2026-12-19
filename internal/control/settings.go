// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package control

import "time"

// WatchSettings bounds control-plane WebSocket liveness and fallback polling.
type WatchSettings struct {
	PingInterval  time.Duration
	PingTimeout   time.Duration
	WatchInterval time.Duration
}
