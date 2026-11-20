// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package dataplane

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/fortunnels/client/shared/streamcrypto"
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
	udpFlowV1          bool
	streamEncryptionV2 bool
}

var errStreamEncryptionUnsupported = errors.New("the server does not support stream encryption v2 " +
	"(it is older than this client or has stream encryption disabled); run without --encrypt or upgrade the server")

// requireFeatures fails permanently when the server lacks a feature this
// endpoint needs. An encrypting client never falls back to the version 1
// stream encryption, which used one key for both directions.
func (e dataPlaneEndpoint) requireFeatures(f dataPlaneFeatures) error {
	if e.streamV2 && !f.streamEncryptionV2 {
		return permanentError{errStreamEncryptionUnsupported}
	}
	return nil
}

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
			case strings.EqualFold(token, streamcrypto.FeatureV2):
				features.streamEncryptionV2 = true
			}
		}
	}
	return features
}

// reverseUDPPreface is the preface of a reverse UDP stream the client opens.
// flowFraming requests "framing":"flow" and must be set only when the server
// advertised udp-flow-v1; streamID adds the random stream id an encrypted
// stream needs, so that no two streams share a transcript.
type reverseUDPPreface struct {
	dst, tunnelID         string
	flowFraming, streamID bool
}

// sendUDPStreamPreface writes the reverse UDP stream preface and returns its
// line without the newline.
func sendUDPStreamPreface(stream io.Writer, pre reverseUDPPreface) (string, error) {
	fields := map[string]string{"dst": pre.dst, "proto": "udp", "tunnel_id": pre.tunnelID}
	if pre.flowFraming {
		fields["framing"] = udpFlowFramingName
	}
	if pre.streamID {
		sid, err := streamcrypto.NewRandomField()
		if err != nil {
			return "", fmt.Errorf("preface stream id: %w", err)
		}
		fields[streamcrypto.StreamIDField] = sid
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
