// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package dataplane

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	protocolv1 "github.com/fortunnels/client/shared/protocol/v1"
)

// LifecycleHandler receives the terminal tunnel event the server sends on the
// lifecycle control stream.
type LifecycleHandler func(protocolv1.LifecycleEventPayload)

func openLifecycleStream(sess dataPlaneSession, handler LifecycleHandler) (io.Closer, error) {
	stream, err := sess.OpenStream()
	if err != nil {
		return nil, fmt.Errorf("open lifecycle control stream: %w", err)
	}
	if _, err := io.WriteString(stream, "{\"proto\":\"control\"}\n"); err != nil {
		_ = stream.Close()
		return nil, fmt.Errorf("write lifecycle control preface: %w", err)
	}
	go readLifecycleControlStream(stream, handler)
	return stream, nil
}

// readLifecycleControlStream reads newline-delimited lifecycle events until
// the first terminal one. Each event is read as one line of at most
// maxPrefaceBytes, so a server cannot grow the client's memory by sending an
// endless or oversized event; such a stream simply ends.
func readLifecycleControlStream(stream io.Reader, handler LifecycleHandler) {
	reader := bufio.NewReaderSize(stream, maxPrefaceBytes)
	for {
		line, err := readBoundedLine(reader)
		if err != nil {
			return
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var event struct {
			Event    string     `json:"event"`
			TunnelID string     `json:"tunnel_id"`
			Status   string     `json:"status,omitempty"`
			Reason   string     `json:"reason,omitempty"`
			ResetAt  *time.Time `json:"reset_at,omitempty"`
		}
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			return
		}
		if event.Event != protocolv1.EventTunnelClosed && event.Status != protocolv1.StatusExpired {
			continue
		}
		if handler != nil {
			handler(protocolv1.LifecycleEventPayload{
				TunnelID: event.TunnelID,
				Status:   event.Status,
				Reason:   event.Reason,
				ResetAt:  event.ResetAt,
			})
		}
		return
	}
}
