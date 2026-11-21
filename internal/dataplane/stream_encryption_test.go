// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package dataplane

import (
	"bufio"
	"bytes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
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
	sec "github.com/fortunnels/client/internal/security"
)

// v2ServerPeer plays the server's side of an encrypted stream with its own
// frame code, so these tests check the client against the stream encryption
// v2 wire format rather than against the client's implementation.
type v2ServerPeer struct {
	rd      io.Reader
	wr      io.Writer
	seal    cipher.AEAD
	open    cipher.AEAD
	v2      bool
	next    uint64
	receive uint64
	pending []byte
}

func newV2ServerPeer(t *testing.T, conn splitConn, psk, tunnelID string, setup ...string) *v2ServerPeer {
	t.Helper()
	n := testStreamNegotiation(t, setup...)
	aead := func(d string) cipher.AEAD {
		key, err := referencePSKKey(psk, tunnelID, n, d)
		require.NoError(t, err)
		a, err := chacha20poly1305.NewX(key)
		require.NoError(t, err)
		return a
	}
	return &v2ServerPeer{
		rd: conn.Reader, wr: conn.Writer,
		seal: aead("s2c"), open: aead("c2s"), v2: n != nil && n.V2,
	}
}

// Write sends b as one frame under a fixed nonce prefix.
func (p *v2ServerPeer) Write(b []byte) (int, error) {
	nonce := bytes.Repeat([]byte{0x5e}, chacha20poly1305.NonceSizeX)
	if p.v2 {
		clear(nonce)
	}
	binary.BigEndian.PutUint64(nonce[16:], p.next)
	p.next++
	frame := binary.BigEndian.AppendUint32(nil, uint32(len(b)+chacha20poly1305.Overhead)) //nolint:gosec // test frames are small
	var aad []byte
	if p.v2 {
		aad = frame[:4]
	} else {
		frame = append(frame, nonce...)
	}
	if _, err := p.wr.Write(p.seal.Seal(frame, nonce, b, aad)); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (p *v2ServerPeer) Read(b []byte) (int, error) {
	for len(p.pending) == 0 {
		size := 4 + chacha20poly1305.NonceSizeX
		if p.v2 {
			size = 4
		}
		header := make([]byte, size)
		if _, err := io.ReadFull(p.rd, header); err != nil {
			return 0, err
		}
		body := make([]byte, binary.BigEndian.Uint32(header))
		if _, err := io.ReadFull(p.rd, body); err != nil {
			return 0, err
		}
		nonce := header[4:]
		var aad []byte
		if p.v2 {
			nonce = make([]byte, chacha20poly1305.NonceSizeX)
			binary.BigEndian.PutUint64(nonce[16:], p.receive)
			aad = header[:4]
		}
		plain, err := p.open.Open(nil, nonce, body, aad)
		if err != nil {
			return 0, err
		}
		p.pending = plain
		p.receive++
	}
	n := copy(b, p.pending)
	p.pending = p.pending[n:]
	return n, nil
}

func testStreamNegotiation(t *testing.T, setup ...string) *sec.ClientStreamNegotiation {
	t.Helper()
	if len(setup) == 0 {
		return nil
	}
	var pre map[string]string
	require.NoError(t, json.Unmarshal([]byte(setup[0]), &pre))
	if pre[sec.StreamFieldVersion] != sec.StreamVersionV2 {
		return &sec.ClientStreamNegotiation{}
	}
	n := &sec.ClientStreamNegotiation{V2: true, Transcript: []byte(strings.TrimSpace(setup[0]))}
	var err error
	n.ServerSalt, err = sec.ParseStreamSalt(pre[sec.StreamFieldSalt])
	require.NoError(t, err)
	if len(setup) > 1 {
		var ack map[string]any
		require.NoError(t, json.Unmarshal([]byte(setup[1]), &ack))
		text, ok := ack[sec.StreamFieldSalt].(string)
		require.True(t, ok)
		n.ClientSalt, err = sec.ParseStreamSalt(text)
		require.NoError(t, err)
	}
	return n
}

func referencePSKKey(secret, tunnelID string, n *sec.ClientStreamNegotiation, direction string) ([]byte, error) {
	if n == nil || !n.V2 {
		key := sha256.Sum256([]byte(secret + tunnelID))
		return key[:], nil
	}
	salt := append(append([]byte{}, n.ClientSalt[:]...), n.ServerSalt[:]...)
	info := []byte("fortunnels psk-stream v2\x00" + direction + "\x00")
	info = binary.BigEndian.AppendUint16(info, uint16(len(tunnelID)))
	info = append(info, tunnelID...)
	info = binary.BigEndian.AppendUint16(info, uint16(len(n.Transcript)))
	info = append(info, n.Transcript...)
	return hkdf.Key(sha256.New, []byte(secret), salt, string(info), 32)
}

func testV2Preface(dst string) string {
	return `{"dst":"` + dst + `","proto":"tcp","psk":"v2","psk_salt":"000102030405060708090a0b0c0d0e0f"}`
}

func testV2Ack() string {
	return `{"ok":true,"psk":"v2","psk_salt":"101112131415161718191a1b1c1d1e1f"}`
}

func TestWrapClientStream_ClientFramesMatchTheServerFormat(t *testing.T) {
	const psk = "0123456789abcdef0123456789abcdef"
	setup := []string{testV2Preface("127.0.0.1:80"), testV2Ack()}
	toServer, toClient := &bytes.Buffer{}, &bytes.Buffer{}
	client, err := WrapClientStream(splitConn{Reader: toClient, Writer: toServer, Closer: io.NopCloser(nil)}, "t-1",
		config.EncryptionSettings{Enabled: true, PSK: psk}, testStreamNegotiation(t, setup...))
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
	server := newV2ServerPeer(t, splitConn{Reader: &bytes.Buffer{}, Writer: toClient}, psk, "t-1", testV2Preface("127.0.0.1:80"), testV2Ack())
	_, err := server.Write([]byte("reply"))
	require.NoError(t, err)
	client, err := WrapClientStream(splitConn{Reader: toClient, Writer: io.Discard, Closer: io.NopCloser(nil)}, "t-1",
		config.EncryptionSettings{Enabled: true, PSK: psk}, testStreamNegotiation(t, testV2Preface("127.0.0.1:81"), testV2Ack()))
	require.NoError(t, err)

	_, err = client.Read(make([]byte, 16))

	require.Error(t, err)
}

func TestDataPlaneFeaturesFromResponse_ReadsStreamEncryptionV2(t *testing.T) {
	resp := &http.Response{Header: http.Header{headerDataPlaneFeatures: {"udp-flow-v1, PSK-Stream-V2"}}}

	got := dataPlaneFeaturesFromResponse(resp)

	assert.Equal(t, dataPlaneFeatures{udpFlowV1: true, pskStreamV2: true}, got)
	assert.False(t, dataPlaneFeaturesFromResponse(&http.Response{Header: http.Header{headerDataPlaneFeatures: {"udp-flow-v1"}}}).pskStreamV2)
}

func TestWrapClientStream_RequireV2RefusesNonV2(t *testing.T) {
	base := splitConn{Reader: &bytes.Buffer{}, Writer: io.Discard, Closer: io.NopCloser(strings.NewReader(""))}
	enc := config.EncryptionSettings{Enabled: true, RequireV2: true, PSK: "key"}
	for _, n := range []*sec.ClientStreamNegotiation{nil, {}} {
		_, err := WrapClientStream(base, "t", enc, n)
		require.ErrorIs(t, err, errStreamV2Required)
	}
	_, err := WrapClientStream(base, "t", enc, testStreamNegotiation(t, testV2Preface("127.0.0.1:80"), testV2Ack()))
	require.NoError(t, err)
}

func TestReverseUDPWS_RequireV2NeedsServerToken(t *testing.T) {
	_, err := setupReverseUDPStream(nil, reverseUDPPreface{}, config.EncryptionSettings{Enabled: true, RequireV2: true}, dataPlaneFeatures{})
	var permanent permanentError
	require.ErrorAs(t, err, &permanent)
	require.ErrorIs(t, err, errStreamV2Required)
}

func TestDataPlaneEndpoint_DialParamsOmitLegacyEncryptionHeader(t *testing.T) {
	endpoint := dataPlaneEndpoint{serverURL: "https://example.com", tunnelID: "t-1", authToken: "token"}

	plain, err := endpoint.dialParams()
	require.NoError(t, err)

	encrypted, err := endpoint.dialParams()
	require.NoError(t, err)

	assert.Empty(t, plain.headers.Get("X-Fortunnels-Stream-Encryption"))
	assert.Empty(t, encrypted.headers.Get("X-Fortunnels-Stream-Encryption"))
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
		requested.Store(r.Header.Get("X-Fortunnels-Stream-Encryption"))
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

func TestEnsureSessionContext_EncryptingClientAcceptsLegacyServerByDefault(t *testing.T) {
	server, dials, requested := upgradeCountingServer(t, dataPlaneFeatureUDPFlowV1)
	tunnel := IncomingTunnel{ServerURL: server.URL, TunnelID: "t-1", Encryption: config.EncryptionSettings{Enabled: true, PSK: "k"}}
	tunnel.Backoff.Initial, tunnel.Backoff.Max = time.Millisecond, 5*time.Millisecond
	mgr := newIncomingDataPlaneManager(&tunnel, managerTestSettings())
	t.Cleanup(mgr.Close)

	sess, err := mgr.EnsureSessionContext(t.Context())

	require.NoError(t, err)
	require.NotNil(t, sess)
	assert.EqualValues(t, 1, dials.Load(), "a missing feature must not be retried")
	assert.Equal(t, "", requested.Load())
}

func TestCreateDataPlaneSession_DefaultsToLegacyServer(t *testing.T) {
	server, _, requested := upgradeCountingServer(t, "")

	sess, _, cleanup, err := createDataPlaneSessionWithFeatures(dataPlaneEndpoint{serverURL: server.URL, tunnelID: "t-1"}, managerTestSettings())

	require.NoError(t, err)
	require.NotNil(t, sess)
	t.Cleanup(cleanup)
	assert.Equal(t, "", requested.Load())
}

func TestCreateDataPlaneSession_EncryptingClientAcceptsServerWithV2(t *testing.T) {
	server, _, _ := upgradeCountingServer(t, "udp-flow-v1, "+sec.StreamFeatureV2)

	sess, features, cleanup, err := createDataPlaneSessionWithFeatures(dataPlaneEndpoint{serverURL: server.URL, tunnelID: "t-1"}, managerTestSettings())

	require.NoError(t, err)
	t.Cleanup(cleanup)
	require.NotNil(t, sess)
	assert.True(t, features.pskStreamV2)
}

func TestNewSetupAck(t *testing.T) {
	plain, err := newSetupAck(nil)
	require.NoError(t, err)
	first, err := newSetupAck(freshTestNegotiation(t))
	require.NoError(t, err)
	second, err := newSetupAck(freshTestNegotiation(t))
	require.NoError(t, err)

	assert.Equal(t, `{"ok":true}`, plain)
	var fields map[string]any
	require.NoError(t, json.Unmarshal([]byte(first), &fields))
	assert.Equal(t, true, fields["ok"])
	assert.Len(t, fields[sec.StreamFieldSalt], 32)
	assert.NotEqual(t, first, second)
}

func TestSendUDPStreamPreface_EncryptedStreamOffersSalt(t *testing.T) {
	out := &bytes.Buffer{}

	line, err := sendUDPStreamPreface(out, reverseUDPPreface{dst: "127.0.0.1:53", tunnelID: "t-1", flowFraming: true, clientSalt: &freshTestNegotiation(t).ClientSalt})

	require.NoError(t, err)
	assert.Equal(t, line+"\n", out.String(), "the returned line is the written preface without its newline")
	var fields map[string]string
	require.NoError(t, json.Unmarshal([]byte(line), &fields))
	assert.Equal(t, udpFlowFramingName, fields["framing"])
	assert.Len(t, fields[sec.StreamFieldSalt], 32)
	_, err = sendUDPStreamPreface(failingWriter{}, reverseUDPPreface{dst: "127.0.0.1:53", clientSalt: &freshTestNegotiation(t).ClientSalt})
	require.Error(t, err)
}

type failingWriter struct{}

func freshTestNegotiation(t *testing.T) *sec.ClientStreamNegotiation {
	t.Helper()
	salt, err := sec.NewStreamSalt()
	require.NoError(t, err)
	return &sec.ClientStreamNegotiation{V2: true, ClientSalt: salt, Transcript: []byte("preface")}
}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }

func TestReadStreamPreface_KeepsTrimmedLine(t *testing.T) {
	line := testV2Preface("127.0.0.1:80")
	pre, err := readStreamPreface(bufio.NewReader(strings.NewReader("\n " + line + " \npayload")))

	require.NoError(t, err)
	assert.Equal(t, streamPreface{proto: "tcp", dst: "127.0.0.1:80", line: line, psk: sec.StreamVersionV2, pskSalt: "000102030405060708090a0b0c0d0e0f"}, pre)
}
