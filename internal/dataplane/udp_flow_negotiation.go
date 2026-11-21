// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package dataplane

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/xtaci/smux"

	"github.com/fortunnels/client/internal/config"
	sec "github.com/fortunnels/client/internal/security"
)

const (
	// headerDataPlaneFeatures lists the optional data-plane capabilities a
	// server advertises on the data-plane WebSocket upgrade response.
	headerDataPlaneFeatures = "X-Fortunnels-Dataplane-Features"
	// dataPlaneFeatureUDPFlowV1 means the server accepts "framing":"flow" on a
	// reverse UDP stream preface.
	dataPlaneFeatureUDPFlowV1 = "udp-flow-v1"
)

// dataPlaneFeatures are the capabilities read from one data-plane dial.
type dataPlaneFeatures struct {
	udpFlowV1   bool
	pskStreamV2 bool
}

var errInvalidPSKAck = errors.New("server refused per-stream v2 encryption")

// dataPlaneFeaturesFromResponse reads the advertised features of a dial
// response; a missing response or header means a server without any.
func dataPlaneFeaturesFromResponse(resp *http.Response) dataPlaneFeatures {
	var features dataPlaneFeatures
	if resp == nil {
		return features
	}
	for _, value := range resp.Header.Values(headerDataPlaneFeatures) {
		for _, token := range strings.Split(value, ",") {
			switch token = strings.TrimSpace(token); {
			case strings.EqualFold(token, dataPlaneFeatureUDPFlowV1):
				features.udpFlowV1 = true
			case strings.EqualFold(token, sec.StreamFeatureV2):
				features.pskStreamV2 = true
			}
		}
	}
	return features
}

// reverseUDPPreface is the preface of a reverse UDP stream the client opens.
// flowFraming requests "framing":"flow" and must be set only when the server
// advertised udp-flow-v1; clientSalt adds the per-stream v2 offer when the
// server advertised support for that protocol.
type reverseUDPPreface struct {
	dst, tunnelID string
	flowFraming   bool
	clientSalt    *[sec.ClientStreamSaltSize]byte
	wait          time.Duration
}

// sendUDPStreamPreface writes the reverse UDP stream preface and returns its
// line without the newline.
func sendUDPStreamPreface(stream io.Writer, pre reverseUDPPreface) (string, error) {
	fields := map[string]string{"dst": pre.dst, "proto": "udp", "tunnel_id": pre.tunnelID}
	if pre.flowFraming {
		fields["framing"] = udpFlowFramingName
	}
	if pre.clientSalt != nil {
		fields[sec.StreamFieldVersion] = sec.StreamVersionV2
		fields[sec.StreamFieldSalt] = sec.EncodeStreamSalt(*pre.clientSalt)
	}
	payload, err := encodePreface(fields)
	if err != nil {
		return "", err
	}
	if _, err := stream.Write(payload); err != nil {
		return "", fmt.Errorf("write preface: %w", err)
	}
	return strings.TrimSpace(string(payload)), nil
}

func setupReverseUDPStream(sess *smux.Session, pre reverseUDPPreface, enc config.EncryptionSettings, features dataPlaneFeatures) (io.ReadWriteCloser, error) {
	n, err := reverseUDPStreamNegotiation(enc, features, &pre)
	if err != nil {
		return nil, err
	}
	stream, err := sess.OpenStream()
	if err != nil {
		return nil, fmt.Errorf("open stream: %w", err)
	}
	success := false
	defer func() {
		if !success {
			SafeClose(stream)
		}
	}()
	line, err := sendUDPStreamPreface(stream, pre)
	if err != nil {
		return nil, err
	}
	rd := bufio.NewReader(stream)
	if n != nil && n.V2 {
		n.Transcript = []byte(line)
		wait := pre.wait
		if wait <= 0 {
			wait = defaultPrefaceTimeout
		}
		if ackErr := readReverseUDPAck(stream, rd, n, wait); ackErr != nil {
			return nil, ackErr
		}
	}
	wrapped, err := wrapClientStream(splitConn{Reader: rd, Writer: stream, Closer: stream}, pre.tunnelID, enc, n)
	if err != nil {
		return nil, permanentError{fmt.Errorf("wrap UDP stream: %w", err)}
	}
	success = true
	return wrapped, nil
}

func reverseUDPStreamNegotiation(enc config.EncryptionSettings, features dataPlaneFeatures, pre *reverseUDPPreface) (*sec.ClientStreamNegotiation, error) {
	if enc.Enabled && enc.RequireV2 && !features.pskStreamV2 {
		return nil, permanentError{errStreamV2Required}
	}
	if !enc.Enabled {
		return nil, nil
	}
	n := &sec.ClientStreamNegotiation{V2: features.pskStreamV2}
	if n.V2 {
		salt, err := sec.NewStreamSalt()
		if err != nil {
			return nil, err
		}
		n.ClientSalt = salt
		pre.clientSalt = &n.ClientSalt
	}
	return n, nil
}

func readReverseUDPAck(stream *smux.Stream, rd *bufio.Reader, n *sec.ClientStreamNegotiation, wait time.Duration) error {
	if err := stream.SetReadDeadline(time.Now().Add(wait)); err != nil {
		return err
	}
	line, err := readBoundedLine(rd)
	if err != nil {
		return fmt.Errorf("read stream v2 ack: %w", err)
	}
	if resetErr := stream.SetReadDeadline(time.Time{}); resetErr != nil {
		return resetErr
	}
	var ack struct {
		OK   bool   `json:"ok"`
		PSK  string `json:"psk"`
		Salt string `json:"psk_salt"`
	}
	if decodeErr := json.Unmarshal([]byte(line), &ack); decodeErr != nil {
		return fmt.Errorf("decode stream v2 ack: %w", decodeErr)
	}
	if !ack.OK || ack.PSK != sec.StreamVersionV2 {
		return errInvalidPSKAck
	}
	n.ServerSalt, err = sec.ParseStreamSalt(ack.Salt)
	return err
}
