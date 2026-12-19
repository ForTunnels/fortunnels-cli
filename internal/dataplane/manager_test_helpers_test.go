// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package dataplane

import "time"

func newManagerForTest(serverURL, tunnelID, authToken string, initial, maximum time.Duration, settings RuntimeSettings) *Manager {
	return NewManager(&ManagerConfig{
		ServerURL: serverURL, TunnelID: tunnelID, DPAuthToken: authToken,
		Backoff: ReconnectBackoff{Initial: initial, Max: maximum}, Settings: settings,
	})
}
