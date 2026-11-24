// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package dataplane

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	protocolv1 "github.com/fortunnels/client/shared/protocol/v1"
)

// LifecycleHandler receives the terminal tunnel event the server sends on the
// lifecycle control stream.
type LifecycleHandler func(protocolv1.LifecycleEventPayload)

type lifecycleSetup struct {
	handler  LifecycleHandler
	inboxID  string
	deadline time.Time
}

func openLifecycleStream(sess dataPlaneSession, setup lifecycleSetup) (io.Closer, error) {
	stream, err := sess.OpenStream()
	if err != nil {
		return nil, fmt.Errorf("open lifecycle control stream: %w", err)
	}
	if err := startLifecycleStream(stream, setup); err != nil {
		_ = stream.Close()
		return nil, err
	}
	return stream, nil
}

type lifecycleStream interface {
	io.ReadWriter
	SetDeadline(time.Time) error
}

func startLifecycleStream(stream lifecycleStream, setup lifecycleSetup) error {
	if setup.inboxID != "" {
		if err := stream.SetDeadline(setup.deadline); err != nil {
			return err
		}
	}
	if _, err := io.WriteString(stream, "{\"proto\":\"control\"}\n"); err != nil {
		return fmt.Errorf("write lifecycle control preface: %w", err)
	}
	if setup.inboxID == "" {
		go readLifecycleControlStream(stream, setup.handler)
		return nil
	}
	reader := bufio.NewReaderSize(stream, maxPrefaceBytes)
	if err := readInboxReady(reader, setup.inboxID); err != nil {
		return err
	}
	if err := stream.SetDeadline(time.Time{}); err != nil {
		return err
	}
	go readLifecycleFrames(reader, setup)
	return nil
}

var (
	errInboxReady        = errors.New("invalid inbox attachment ready frame")
	errInboxAttachFailed = errors.New("inbox attachment failed")
	errInboxReadyEnded   = errors.New("inbox attachment ended before readiness")
)

func readInboxReady(reader *bufio.Reader, id string) error {
	line, err := readBoundedLine(reader)
	switch {
	case errors.Is(err, errPrefaceTooLong):
		return permanentError{errPrefaceTooLong}
	case err != nil:
		return errInboxReadyEnded
	}
	var event protocolv1.TunnelAttachmentEvent
	if json.Unmarshal([]byte(line), &event) != nil || event.TunnelID != id {
		return permanentError{errInboxReady}
	}
	if event.Event == protocolv1.EventTunnelAttachReady && event.Code == "" {
		return nil
	}
	if event.Event == protocolv1.EventTunnelAttachFailed &&
		(event.Code == protocolv1.AttachmentAddressUnavailable || event.Code == protocolv1.AttachmentTunnelNotAttachable) {
		return permanentError{fmt.Errorf("%w: %s", errInboxAttachFailed, event.Code)}
	}
	return permanentError{errInboxReady}
}

// readLifecycleControlStream reads newline-delimited lifecycle events until
// the first terminal one. Each event is read as one line of at most
// maxPrefaceBytes, so a server cannot grow the client's memory by sending an
// endless or oversized event; such a stream simply ends.
func readLifecycleControlStream(stream io.Reader, handler LifecycleHandler) {
	readLifecycleFrames(bufio.NewReaderSize(stream, maxPrefaceBytes), lifecycleSetup{handler: handler})
}

func readLifecycleFrames(reader *bufio.Reader, setup lifecycleSetup) {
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
		if setup.inboxID != "" && event.TunnelID != setup.inboxID {
			continue
		}
		if event.Event != protocolv1.EventTunnelClosed && event.Status != protocolv1.StatusExpired {
			continue
		}
		if setup.handler != nil {
			setup.handler(protocolv1.LifecycleEventPayload{
				TunnelID: event.TunnelID,
				Status:   event.Status,
				Reason:   event.Reason,
				ResetAt:  event.ResetAt,
			})
		}
		return
	}
}
