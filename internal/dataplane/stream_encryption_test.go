// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package dataplane

import (
	"bufio"
	"bytes"
	"crypto/cipher"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/chacha20poly1305"

	"github.com/fortunnels/client/internal/config"
	"github.com/fortunnels/client/shared/streamcrypto"
)

// v2ServerPeer plays the server's side of an encrypted stream with its own
// frame code, so these tests check the client against the stream encryption
// v2 wire format rather than against the client's implementation.
type v2ServerPeer struct {
	rd      io.Reader
	wr      io.Writer
	seal    cipher.AEAD
	open    cipher.AEAD
	aad     []byte
	next    uint64
	pending []byte
}

func newV2ServerPeer(t *testing.T, conn splitConn, psk, tunnelID string, setup ...string) *v2ServerPeer {
	t.Helper()
	aead := func(d streamcrypto.Direction) cipher.AEAD {
		key, err := streamcrypto.Key([]byte(psk), tunnelID, d)
		require.NoError(t, err)
		a, err := chacha20poly1305.NewX(key)
		require.NoError(t, err)
		return a
	}
	return &v2ServerPeer{
		rd: conn.Reader, wr: conn.Writer,
		seal: aead(streamcrypto.ServerToClient), open: aead(streamcrypto.ClientToServer),
		aad: streamcrypto.Transcript(setup...),
	}
}

// Write sends b as one frame under a fixed nonce prefix.
func (p *v2ServerPeer) Write(b []byte) (int, error) {
	nonce := bytes.Repeat([]byte{0x5e}, chacha20poly1305.NonceSizeX)
	binary.BigEndian.PutUint64(nonce[16:], p.next)
	p.next++
	frame := binary.BigEndian.AppendUint32(nil, uint32(len(b)+chacha20poly1305.Overhead)) //nolint:gosec // test frames are small
	frame = append(frame, nonce...)
	if _, err := p.wr.Write(p.seal.Seal(frame, nonce, b, p.aad)); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (p *v2ServerPeer) Read(b []byte) (int, error) {
	for len(p.pending) == 0 {
		header := make([]byte, 4+chacha20poly1305.NonceSizeX)
		if _, err := io.ReadFull(p.rd, header); err != nil {
			return 0, err
		}
		body := make([]byte, binary.BigEndian.Uint32(header))
		if _, err := io.ReadFull(p.rd, body); err != nil {
			return 0, err
		}
		plain, err := p.open.Open(nil, header[4:], body, p.aad)
		if err != nil {
			return 0, err
		}
		p.pending = plain
	}
	n := copy(b, p.pending)
	p.pending = p.pending[n:]
	return n, nil
}

func TestWrapClientStream_ClientFramesMatchTheServerFormat(t *testing.T) {
	const psk = "0123456789abcdef0123456789abcdef"
	setup := []string{`{"dst":"127.0.0.1:80","proto":"tcp","sid":"5e"}`, `{"cid":"01","ok":true}`}
	toServer, toClient := &bytes.Buffer{}, &bytes.Buffer{}
	client, err := WrapClientStream(splitConn{Reader: toClient, Writer: toServer, Closer: io.NopCloser(nil)}, "t-1",
		config.EncryptionSettings{Enabled: true, PSK: psk}, setup)
	require.NoError(t, err)
	server := newV2ServerPeer(t, splitConn{Reader: toServer, Writer: toClient}, psk, "t-1", setup...)

	_, err = client.Write([]byte("request"))
	require.NoError(t, err)
	got := make([]byte, 16)
	n, err := server.Read(got)
	require.NoError(t, err)
	assert.Equal(t, "request", string(got[:n]))
	_, err = server.Write([]byte("reply"))
	require.NoError(t, err)
	n, err = client.Read(got)

	require.NoError(t, err)
	assert.Equal(t, "reply", string(got[:n]))
}

func TestWrapClientStream_RejectsServerFramesForOtherSetupLines(t *testing.T) {
	const psk = "0123456789abcdef0123456789abcdef"
	toClient := &bytes.Buffer{}
	server := newV2ServerPeer(t, splitConn{Reader: &bytes.Buffer{}, Writer: toClient}, psk, "t-1", "preface", `{"cid":"aa","ok":true}`)
	_, err := server.Write([]byte("reply"))
	require.NoError(t, err)
	client, err := WrapClientStream(splitConn{Reader: toClient, Writer: io.Discard, Closer: io.NopCloser(nil)}, "t-1",
		config.EncryptionSettings{Enabled: true, PSK: psk}, []string{"preface", `{"cid":"bb","ok":true}`})
	require.NoError(t, err)

	_, err = client.Read(make([]byte, 16))

	require.Error(t, err)
}

func TestDataPlaneFeaturesFromResponse_ReadsStreamEncryptionV2(t *testing.T) {
	resp := &http.Response{Header: http.Header{headerDataPlaneFeatures: {"udp-flow-v1, Stream-Encryption-V2"}}}

	got := dataPlaneFeaturesFromResponse(resp)

	assert.Equal(t, dataPlaneFeatures{udpFlowV1: true, streamEncryptionV2: true}, got)
	assert.False(t, dataPlaneFeaturesFromResponse(&http.Response{Header: http.Header{headerDataPlaneFeatures: {"udp-flow-v1"}}}).streamEncryptionV2)
}

func TestDataPlaneEndpoint_RequireFeatures(t *testing.T) {
	encrypting := dataPlaneEndpoint{streamV2: true}
	var permanent permanentError

	err := encrypting.requireFeatures(dataPlaneFeatures{udpFlowV1: true})

	require.ErrorAs(t, err, &permanent)
	require.ErrorIs(t, err, errStreamEncryptionUnsupported)
	require.NoError(t, encrypting.requireFeatures(dataPlaneFeatures{streamEncryptionV2: true}))
	require.NoError(t, dataPlaneEndpoint{}.requireFeatures(dataPlaneFeatures{}), "a plaintext client needs no feature")
}

func TestDataPlaneEndpoint_DialParamsAskForStreamEncryptionV2(t *testing.T) {
	endpoint := dataPlaneEndpoint{serverURL: "https://example.com", tunnelID: "t-1", authToken: "token"}

	plain, err := endpoint.dialParams()
	require.NoError(t, err)
	endpoint.streamV2 = true
	encrypted, err := endpoint.dialParams()
	require.NoError(t, err)

	assert.Empty(t, plain.headers.Get(streamcrypto.RequestHeader))
	assert.Equal(t, streamcrypto.VersionV2, encrypted.headers.Get(streamcrypto.RequestHeader))
	assert.Equal(t, "token", encrypted.headers.Get(headerDataPlaneAuth))
	_, err = dataPlaneEndpoint{serverURL: "::not a url"}.dialParams()
	require.Error(t, err)
}

// upgradeCountingServer upgrades data-plane WebSockets with the given features
// and records the stream encryption request of each dial.
func upgradeCountingServer(t *testing.T, features string) (*httptest.Server, *atomic.Int32, *atomic.Value) {
	t.Helper()
	var dials atomic.Int32
	var requested atomic.Value
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dials.Add(1)
		requested.Store(r.Header.Get(streamcrypto.RequestHeader))
		header := http.Header{}
		if features != "" {
			header.Set(headerDataPlaneFeatures, features)
		}
		conn, err := upgrader.Upgrade(w, r, header)
		if err != nil {
			return
		}
		defer conn.Close()
		_, _, _ = conn.ReadMessage()
	}))
	t.Cleanup(server.Close)
	return server, &dials, &requested
}

func TestEnsureSessionContext_EncryptingClientRefusesServerWithoutV2(t *testing.T) {
	server, dials, requested := upgradeCountingServer(t, dataPlaneFeatureUDPFlowV1)
	tunnel := IncomingTunnel{ServerURL: server.URL, TunnelID: "t-1", Encryption: config.EncryptionSettings{Enabled: true, PSK: "k"}}
	tunnel.Backoff.Initial, tunnel.Backoff.Max = time.Millisecond, 5*time.Millisecond
	mgr := newIncomingDataPlaneManager(&tunnel, managerTestSettings())
	t.Cleanup(mgr.Close)

	sess, err := mgr.EnsureSessionContext(t.Context())

	require.Nil(t, sess)
	var permanent permanentError
	require.ErrorAs(t, err, &permanent)
	require.ErrorIs(t, err, errStreamEncryptionUnsupported)
	assert.EqualValues(t, 1, dials.Load(), "a missing feature must not be retried")
	assert.Equal(t, streamcrypto.VersionV2, requested.Load())
}

func TestCreateDataPlaneSession_EncryptingClientRefusesServerWithoutV2(t *testing.T) {
	server, _, requested := upgradeCountingServer(t, "")

	sess, _, cleanup, err := createDataPlaneSessionWithFeatures(dataPlaneEndpoint{serverURL: server.URL, tunnelID: "t-1", streamV2: true}, managerTestSettings())

	require.Nil(t, sess)
	require.Nil(t, cleanup)
	require.ErrorIs(t, err, errStreamEncryptionUnsupported)
	assert.Equal(t, streamcrypto.VersionV2, requested.Load())
}

func TestCreateDataPlaneSession_EncryptingClientAcceptsServerWithV2(t *testing.T) {
	server, _, _ := upgradeCountingServer(t, "udp-flow-v1, "+streamcrypto.FeatureV2)

	sess, features, cleanup, err := createDataPlaneSessionWithFeatures(dataPlaneEndpoint{serverURL: server.URL, tunnelID: "t-1", streamV2: true}, managerTestSettings())

	require.NoError(t, err)
	t.Cleanup(cleanup)
	require.NotNil(t, sess)
	assert.True(t, features.streamEncryptionV2)
}

func TestNewSetupAck(t *testing.T) {
	plain, err := newSetupAck(config.EncryptionSettings{})
	require.NoError(t, err)
	first, err := newSetupAck(config.EncryptionSettings{Enabled: true})
	require.NoError(t, err)
	second, err := newSetupAck(config.EncryptionSettings{Enabled: true})
	require.NoError(t, err)

	assert.Equal(t, `{"ok":true}`, plain)
	var fields map[string]any
	require.NoError(t, json.Unmarshal([]byte(first), &fields))
	assert.Equal(t, true, fields["ok"])
	assert.Len(t, fields[streamcrypto.ClientNonceField], 32)
	assert.NotEqual(t, first, second)
}

func TestSendUDPStreamPreface_EncryptedStreamGetsStreamID(t *testing.T) {
	out := &bytes.Buffer{}

	line, err := sendUDPStreamPreface(out, reverseUDPPreface{dst: "127.0.0.1:53", tunnelID: "t-1", flowFraming: true, streamID: true})

	require.NoError(t, err)
	assert.Equal(t, line+"\n", out.String(), "the returned line is the written preface without its newline")
	var fields map[string]string
	require.NoError(t, json.Unmarshal([]byte(line), &fields))
	assert.Equal(t, udpFlowFramingName, fields["framing"])
	assert.Len(t, fields[streamcrypto.StreamIDField], 32)
	_, err = sendUDPStreamPreface(failingWriter{}, reverseUDPPreface{dst: "127.0.0.1:53", streamID: true})
	require.Error(t, err)
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }

func TestReadStreamPreface_KeepsTrimmedLine(t *testing.T) {
	pre, err := readStreamPreface(bufio.NewReader(strings.NewReader("\n " + `{"dst":"127.0.0.1:80","proto":"tcp","sid":"ab"}` + " \npayload")))

	require.NoError(t, err)
	assert.Equal(t, streamPreface{proto: "tcp", dst: "127.0.0.1:80", line: `{"dst":"127.0.0.1:80","proto":"tcp","sid":"ab"}`}, pre)
}
