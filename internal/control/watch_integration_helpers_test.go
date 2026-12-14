// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package control

import (
	"encoding/json"
	"sync"
	"time"

	protocolv1 "github.com/fortunnels/client/shared/protocol/v1"
)

func handleControlMessage(
	msg map[string]interface{},
	ackCh chan<- struct{},
	intervalCh chan<- time.Duration,
	done chan struct{},
	doneOnce *sync.Once,
	lastStatus *string,
) bool {
	return NewWatcher(nil).handleControlMessage(
		envelopeFromMap(msg),
		ackCh,
		intervalCh,
		done,
		doneOnce,
		10*time.Second,
		lastStatus,
	)
}

func envelopeFromMap(msg map[string]interface{}) protocolv1.Envelope {
	envelope := protocolv1.Envelope{}
	if msgType, ok := msg["type"].(string); ok {
		envelope.Type = msgType
	}
	if payload, ok := msg["payload"]; ok {
		if data, err := json.Marshal(payload); err == nil {
			envelope.Payload = data
		}
	}
	return envelope
}
