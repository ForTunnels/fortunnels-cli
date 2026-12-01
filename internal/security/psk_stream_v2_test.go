// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package security

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"
	"golang.org/x/crypto/chacha20poly1305"
)

type pskVectorFrame struct {
	Counter   uint64 `json:"counter"`
	Plaintext string `json:"plaintext"`
	FrameHex  string `json:"frame_hex"`
}

func TestMain(m *testing.M) { goleak.VerifyTestMain(m) }

type pskVectorDirection struct {
	KeyHex string           `json:"expected_output_hex"`
	Frames []pskVectorFrame `json:"frames"`
}

type pskVectors struct {
	Secret     string             `json:"psk_input"`
	TunnelID   string             `json:"tunnel_id"`
	Transcript string             `json:"transcript"`
	ClientSalt string             `json:"client_salt_hex"`
	ServerSalt string             `json:"server_salt_hex"`
	Client     pskVectorDirection `json:"client_to_server"`
	Server     pskVectorDirection `json:"server_to_client"`
}

func loadPSKVectors(t testing.TB) pskVectors {
	t.Helper()
	data, err := os.ReadFile("testdata/psk_stream_v2_vectors.json")
	require.NoError(t, err)
	var v pskVectors
	require.NoError(t, json.Unmarshal(data, &v))
	return v
}

func pskNegotiation(t testing.TB) *ClientStreamNegotiation {
	t.Helper()
	v := loadPSKVectors(t)
	client, err := ParseStreamSalt(v.ClientSalt)
	require.NoError(t, err)
	server, err := ParseStreamSalt(v.ServerSalt)
	require.NoError(t, err)
	return &ClientStreamNegotiation{V2: true, Transcript: []byte(v.Transcript), ClientSalt: client, ServerSalt: server}
}

func pskConn(t testing.TB, base io.ReadWriteCloser, send string) *ClientAEAD {
	t.Helper()
	v := loadPSKVectors(t)
	c, err := NewClientPSK([]byte(v.Secret)).wrapNegotiated(base, v.TunnelID, pskNegotiation(t), send)
	require.NoError(t, err)
	return c
}

func pskFrames(t testing.TB) [][]byte {
	t.Helper()
	var wire mockRWC
	c := pskConn(t, &wire, "c2s")
	var frames [][]byte
	for _, text := range []string{"first", "second", "third"} {
		wire.Reset()
		_, err := c.Write([]byte(text))
		require.NoError(t, err)
		frames = append(frames, bytes.Clone(wire.Bytes()))
	}
	return frames
}

func readPSK(t testing.TB, wire []byte) ([]byte, error) {
	t.Helper()
	return io.ReadAll(pskConn(t, &mockRWC{Buffer: *bytes.NewBuffer(wire)}, "s2c"))
}

func TestClientStreamV2_KnownAnswerVectors(t *testing.T) {
	v := loadPSKVectors(t)
	for direction, vectors := range map[string]pskVectorDirection{"c2s": v.Client, "s2c": v.Server} {
		t.Run(direction, func(t *testing.T) {
			key, err := NewClientPSK([]byte(v.Secret)).negotiatedKey(v.TunnelID, pskNegotiation(t), direction)
			require.NoError(t, err)
			require.Equal(t, vectors.KeyHex, hex.EncodeToString(key))
			var wire mockRWC
			c := pskConn(t, &wire, direction)
			var plaintext, frames []byte
			for _, f := range vectors.Frames {
				wire.Reset()
				require.Equal(t, f.Counter, c.encCtr)
				complete, writeErr := c.writeFrame([]byte(f.Plaintext))
				require.NoError(t, writeErr)
				require.True(t, complete)
				require.Equal(t, f.FrameHex, hex.EncodeToString(wire.Bytes()))
				plaintext = append(plaintext, f.Plaintext...)
				frames = append(frames, wire.Bytes()...)
			}
			peer := "c2s"
			if direction == "c2s" {
				peer = "s2c"
			}
			got, err := io.ReadAll(pskConn(t, &mockRWC{Buffer: *bytes.NewBuffer(frames)}, peer))
			require.NoError(t, err)
			require.Equal(t, plaintext, got)
		})
	}
}

func TestClientStreamV2_ReplayedFrameIsRejected(t *testing.T) {
	f := pskFrames(t)
	got, err := readPSK(t, bytes.Join([][]byte{f[0], f[0]}, nil))
	require.Error(t, err)
	require.Equal(t, "first", string(got))
}

func TestClientStreamV2_ReorderedFramesAreRejected(t *testing.T) {
	f := pskFrames(t)
	got, err := readPSK(t, bytes.Join([][]byte{f[1], f[0]}, nil))
	require.Error(t, err)
	require.Empty(t, got)
}

func TestClientStreamV2_DroppedFrameIsDetected(t *testing.T) {
	f := pskFrames(t)
	got, err := readPSK(t, bytes.Join([][]byte{f[0], f[2]}, nil))
	require.Error(t, err)
	require.Equal(t, "first", string(got))
}

func TestClientStreamV2_ReflectedFrameIsRejected(t *testing.T) {
	var wire mockRWC
	c := pskConn(t, &wire, "s2c")
	_, err := c.Write([]byte("reflection"))
	require.NoError(t, err)
	got, err := io.ReadAll(c)
	require.Error(t, err)
	require.Empty(t, got)
}

func TestClientStreamV2_FrameFromAnotherStreamIsRejected(t *testing.T) {
	for _, field := range []string{"client salt", "server salt", "transcript", "tunnel"} {
		t.Run(field, func(t *testing.T) {
			v := loadPSKVectors(t)
			n := pskNegotiation(t)
			switch field {
			case "client salt":
				n.ClientSalt[0] ^= 1
			case "server salt":
				n.ServerSalt[0] ^= 1
			case "transcript":
				n.Transcript = append(n.Transcript, ' ')
			case "tunnel":
				v.TunnelID += "other"
			}
			m := NewClientPSK([]byte(v.Secret))
			var wire mockRWC
			c, err := m.wrapNegotiated(&wire, v.TunnelID, n, "c2s")
			require.NoError(t, err)
			_, err = c.Write([]byte("foreign"))
			require.NoError(t, err)
			got, err := readPSK(t, wire.Bytes())
			require.Error(t, err)
			require.Empty(t, got)
		})
	}
}

func TestClientStreamV2_ReadFailureIsSticky(t *testing.T) {
	f := pskFrames(t)
	f[0][len(f[0])-1] ^= 1
	var wire mockRWC
	wire.Buffer = *bytes.NewBuffer(f[0])
	c := pskConn(t, &wire, "s2c")
	n, first := c.Read(make([]byte, 64))
	require.Error(t, first)
	require.Zero(t, n)
	wire.Reset()
	_, err := wire.Write(f[1])
	require.NoError(t, err)
	n, err = c.Read(make([]byte, 64))
	require.Zero(t, n)
	require.ErrorIs(t, err, first)
}

func TestClientStreamV2_UnwrittenFrameCanBeRetried(t *testing.T) {
	base := &refuseFirstWrite{crossRWC: crossRWC{in: &bytes.Buffer{}, out: &bytes.Buffer{}}}
	c := pskConn(t, base, "c2s")
	n, err := c.Write([]byte("discard"))
	require.ErrorIs(t, err, errWriteRefused)
	require.Zero(t, n)
	require.Zero(t, c.encCtr)
	_, err = c.Write([]byte("retry"))
	require.NoError(t, err)
	got, err := readPSK(t, base.out.Bytes())
	require.NoError(t, err)
	require.Equal(t, "retry", string(got))
}

func TestClientStreamV2_PartialFrameBreaksWriter(t *testing.T) {
	for _, writeErr := range []error{nil, io.ErrClosedPipe} {
		base := &limitedWriter{limit: 2, err: writeErr}
		c := pskConn(t, base, "c2s")
		n, err := c.Write([]byte("partial"))
		require.Zero(t, n)
		require.ErrorIs(t, err, errPartialFrame)
		size := base.Len()
		_, err = c.Write([]byte("retry"))
		require.ErrorIs(t, err, errPartialFrame)
		require.Equal(t, size, base.Len())
	}
}

func TestClientStreamV2_FullFrameWithErrorCountsPlaintext(t *testing.T) {
	base := &limitedWriter{limit: math.MaxInt, err: io.ErrClosedPipe}
	c := pskConn(t, base, "c2s")
	payload := bytes.Repeat([]byte("a"), maxFramePlaintext+1)
	n, err := c.Write(payload)
	require.ErrorIs(t, err, io.ErrClosedPipe)
	require.Equal(t, maxFramePlaintext, n)
	require.Equal(t, uint64(1), c.encCtr)

	base.err = nil
	rest, err := c.Write(payload[n:])
	require.NoError(t, err)
	require.Equal(t, len(payload)-n, rest)
	got, err := readPSK(t, base.Bytes())
	require.NoError(t, err)
	require.Equal(t, payload, got)
}

func TestClientStreamV2_NonceCounterExhaustion(t *testing.T) {
	var wire mockRWC
	c := pskConn(t, &wire, "c2s")
	c.encCtr = math.MaxUint64 - 1
	_, err := c.Write([]byte("last"))
	require.NoError(t, err)
	require.Equal(t, uint64(math.MaxUint64), c.encCtr)
	size := wire.Len()
	_, err = c.Write([]byte("overflow"))
	require.ErrorIs(t, err, errNonceExhausted)
	require.Equal(t, size, wire.Len())
}

func TestClientGuardedLegacy_WritesMarker(t *testing.T) {
	var wire mockRWC
	c := legacyConn(t, &wire, true)
	_, err := c.Write([]byte("legacy"))
	require.NoError(t, err)
	require.Equal(t, legacyGuardMarker, string(wire.Bytes()[4:10]))
	got, err := io.ReadAll(legacyConn(t, &wire, false))
	require.NoError(t, err)
	require.Equal(t, "legacy", string(got))
}

func TestClientGuardedLegacy_FullFrameWithErrorCountsPlaintext(t *testing.T) {
	base := &limitedWriter{limit: math.MaxInt, err: io.ErrClosedPipe}
	c := legacyConn(t, base, true)
	payload := []byte("legacy")
	n, err := c.Write(payload)
	require.ErrorIs(t, err, io.ErrClosedPipe)
	require.Equal(t, len(payload), n)
	require.Equal(t, uint64(1), c.encCtr)
	got, err := io.ReadAll(legacyConn(t, base, false))
	require.NoError(t, err)
	require.Equal(t, payload, got)
}

func TestClientGuardedLegacy_RejectsMarkedFrame(t *testing.T) {
	var wire mockRWC
	_, err := legacyConn(t, &wire, true).Write([]byte("downgrade"))
	require.NoError(t, err)
	c := legacyConn(t, &wire, true)
	got, err := io.ReadAll(c)
	require.ErrorIs(t, err, errStreamDowngrade)
	require.Empty(t, got)
	_, err = c.Read(make([]byte, 32))
	require.ErrorIs(t, err, errStreamDowngrade)
}

func TestClientGuardedLegacy_ReadsPlainLegacyPeers(t *testing.T) {
	for _, zeroPrefix := range []bool{false, true} {
		var wire mockRWC
		sender := legacyConn(t, &wire, false)
		if zeroPrefix {
			clear(sender.noncePrefix[:])
		}
		_, err := sender.Write([]byte("old peer"))
		require.NoError(t, err)
		receiver := legacyConn(t, &wire, true)
		got, err := io.ReadAll(receiver)
		require.NoError(t, err)
		require.Equal(t, "old peer", string(got))
	}
}

func TestClientWrapStream_FailsClosedWithoutUsableKey(t *testing.T) {
	c, err := NewClientPSK(nil).WrapStream(&mockRWC{}, "t", pskNegotiation(t))
	require.Nil(t, c)
	require.ErrorIs(t, err, errNoStreamKey)
}

func TestClientWrapStream_V2RequiresTranscript(t *testing.T) {
	c, err := NewClientPSK([]byte("key")).WrapStream(&mockRWC{}, "t", &ClientStreamNegotiation{V2: true})
	require.Nil(t, c)
	require.ErrorIs(t, err, errNoTranscript)
}

func TestClientWrapStream_NilKeepsLegacy(t *testing.T) {
	var wire mockRWC
	c := legacyConn(t, &wire, false)
	_, err := c.Write([]byte("legacy"))
	require.NoError(t, err)
	h := sha256.Sum256([]byte("legacy-secretlegacy-tunnel"))
	aead, err := chacha20poly1305.NewX(h[:])
	require.NoError(t, err)
	raw := wire.Bytes()
	got, err := aead.Open(nil, raw[4:frameHeaderSize], raw[frameHeaderSize:], nil)
	require.NoError(t, err)
	require.Equal(t, "legacy", string(got))
}

func TestClientStreamV2_RejectsFrameLengthOutsideLimits(t *testing.T) {
	for _, size := range []uint32{0, 15, maxAEADFrameBytes + 1, math.MaxUint32} {
		wire := binary.BigEndian.AppendUint32(nil, size)
		c := pskConn(t, &mockRWC{Buffer: *bytes.NewBuffer(wire)}, "s2c")
		_, err := c.Read(make([]byte, 32))
		require.ErrorIs(t, err, errFrameLength)
		require.Zero(t, cap(c.rx.pending))
	}
}

func TestClientStreamV2_EndOfStreamInsideFrame(t *testing.T) {
	f := pskFrames(t)[0]
	for _, end := range []int{1, 3, 4, len(f) - 1} {
		got, err := readPSK(t, f[:end])
		require.ErrorIs(t, err, io.ErrUnexpectedEOF)
		require.Empty(t, got)
	}
}

func TestClientStreamV2_TimeoutInsideFrameIsPermanent(t *testing.T) {
	f := pskFrames(t)[0]
	base := &scriptedConn{steps: []readStep{{data: f[:2], err: os.ErrDeadlineExceeded}, {data: f}}}
	c := pskConn(t, base, "s2c")
	for range 2 {
		n, err := c.Read(make([]byte, 32))
		require.Zero(t, n)
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	}
	require.Len(t, base.steps, 1)
}

func TestClientStreamV2_RejectsOversizedContext(t *testing.T) {
	n := pskNegotiation(t)
	_, err := NewClientPSK([]byte("key")).negotiatedKey(strings.Repeat("x", math.MaxUint16+1), n, "c2s")
	require.ErrorIs(t, err, errStreamContextLength)
	n.Transcript = bytes.Repeat([]byte("x"), math.MaxUint16+1)
	_, err = NewClientPSK([]byte("key")).negotiatedKey("t", n, "c2s")
	require.ErrorIs(t, err, errStreamContextLength)
}

type mockRWC struct{ bytes.Buffer }

func (m *mockRWC) Close() error { return nil }

type crossRWC struct{ in, out *bytes.Buffer }

func (c crossRWC) Read(p []byte) (int, error)  { return c.in.Read(p) }
func (c crossRWC) Write(p []byte) (int, error) { return c.out.Write(p) }
func (c crossRWC) Close() error                { return nil }

var errWriteRefused = errors.New("write refused")

type refuseFirstWrite struct {
	crossRWC
	refused bool
}

func (w *refuseFirstWrite) Write(p []byte) (int, error) {
	if !w.refused {
		w.refused = true
		return 0, errWriteRefused
	}
	return w.crossRWC.Write(p)
}

type limitedWriter struct {
	mockRWC
	limit int
	err   error
}

func (w *limitedWriter) Write(p []byte) (int, error) {
	n, err := w.mockRWC.Write(p[:min(len(p), w.limit)])
	if err != nil {
		return n, err
	}
	return n, w.err
}

func legacyConn(t testing.TB, base io.ReadWriteCloser, guarded bool) *ClientAEAD {
	t.Helper()
	var n *ClientStreamNegotiation
	if guarded {
		n = &ClientStreamNegotiation{}
	}
	c, err := NewClientPSK([]byte("legacy-secret")).wrapNegotiated(base, "legacy-tunnel", n, "c2s")
	require.NoError(t, err)
	return c
}

type readStep struct {
	data []byte
	err  error
}
type scriptedConn struct{ steps []readStep }

func (s *scriptedConn) Read(p []byte) (int, error) {
	if len(s.steps) == 0 {
		return 0, io.EOF
	}
	step := &s.steps[0]
	n := copy(p, step.data)
	step.data = step.data[n:]
	if len(step.data) > 0 {
		return n, nil
	}
	err := step.err
	s.steps = s.steps[1:]
	return n, err
}

func (s *scriptedConn) Write(p []byte) (int, error) { return len(p), nil }
func (s *scriptedConn) Close() error                { return nil }

func TestClientStreamV2_ConcurrentWritersKeepFramesInOrder(t *testing.T) {
	var wire mockRWC
	c := pskConn(t, &wire, "c2s")
	const writers = 32
	var wg sync.WaitGroup
	results := make(chan error, writers)
	for range writers {
		wg.Go(func() { _, err := c.Write([]byte("concurrent frame")); results <- err })
	}
	wg.Wait()
	close(results)
	for err := range results {
		require.NoError(t, err)
	}
	got, err := readPSK(t, wire.Bytes())
	require.NoError(t, err)
	require.Equal(t, strings.Repeat("concurrent frame", writers), string(got))
	require.Equal(t, uint64(writers), c.encCtr)
}
