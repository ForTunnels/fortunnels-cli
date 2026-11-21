// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package security

import (
	"bytes"
	"encoding/binary"
	"io"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
)

// sealedFrames returns the wire frames the server side of one stream wrote,
// one per payload.
func sealedFrames(t *testing.T, psk *ClientPSK, payloads ...string) [][]byte {
	t.Helper()
	return sealedFramesWithNegotiation(t, psk, testClientNegotiation(testTranscript), payloads)
}

func sealedFramesWithNegotiation(t *testing.T, psk *ClientPSK, n *ClientStreamNegotiation, payloads []string) [][]byte {
	t.Helper()
	base := &mockReadWriteCloser{}
	writer, err := psk.wrapNegotiated(base, "tunnel-123", n, "s2c")
	require.NoError(t, err)
	for _, p := range payloads {
		_, err := writer.Write([]byte(p))
		require.NoError(t, err)
	}
	var frames [][]byte
	wire := base.writeData
	for len(wire) > 0 {
		size := lengthFieldSize + int(binary.BigEndian.Uint32(wire[:lengthFieldSize]))
		frames = append(frames, wire[:size])
		wire = wire[size:]
	}
	require.Len(t, frames, len(payloads))
	return frames
}

// readFrames feeds frames to a fresh reader and returns the payloads it
// accepted before the first error.
func readFrames(t *testing.T, psk *ClientPSK, frames ...[]byte) ([]string, error) {
	t.Helper()
	reader := wrapClientPSKForTest(t, psk, &mockReadWriteCloser{readData: bytes.Join(frames, nil)})
	var got []string
	for {
		pt, err := reader.readFrame()
		if err != nil {
			return got, err
		}
		got = append(got, string(pt))
	}
}

func TestClientAEAD_Read_AcceptsFramesInSequence(t *testing.T) {
	psk := NewClientPSK([]byte("test-secret"))
	frames := sealedFrames(t, psk, "f0", "f1", "f2")

	got, err := readFrames(t, psk, frames...)

	require.ErrorIs(t, err, io.EOF)
	require.Equal(t, []string{"f0", "f1", "f2"}, got)
}

func TestClientAEAD_Read_RejectsReflectedOwnFrame(t *testing.T) {
	psk := NewClientPSK([]byte("test-secret"))
	base := &mockReadWriteCloser{}
	side := wrapClientPSKForTest(t, psk, base)
	_, err := side.Write([]byte("mine"))
	require.NoError(t, err)
	base.readData = base.writeData

	_, err = side.Read(make([]byte, 16))

	require.Error(t, err)
}

func TestClientAEAD_Read_RejectsOutOfSequenceFrames(t *testing.T) {
	psk := NewClientPSK([]byte("test-secret"))
	frames := sealedFrames(t, psk, "f0", "f1", "f2")
	otherNegotiation := testClientNegotiation(testTranscript)
	otherNegotiation.ClientSalt[0] ^= 1
	other := sealedFramesWithNegotiation(t, psk, otherNegotiation, []string{"o0", "o1"})
	tests := []struct {
		name     string
		frames   [][]byte
		accepted []string
	}{
		{name: "replayed frame", frames: [][]byte{frames[0], frames[0]}, accepted: []string{"f0"}},
		{name: "reordered frames", frames: [][]byte{frames[1], frames[0]}},
		{name: "dropped frame", frames: [][]byte{frames[0], frames[2]}, accepted: []string{"f0"}},
		{name: "frame spliced from another stream", frames: [][]byte{frames[0], other[1]}, accepted: []string{"f0"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := readFrames(t, psk, tt.frames...)

			require.Error(t, err)
			require.Equal(t, tt.accepted, got)
		})
	}
}

func TestReadFrameBody_ReadsLargeFrameInSteps(t *testing.T) {
	want := bytes.Repeat([]byte{'x'}, 3*initialFrameAlloc+5)

	got, err := readFrameBody(bytes.NewReader(want), len(want))

	require.NoError(t, err)
	require.Equal(t, want, got)
}

func TestReadFrameBody_DeclaredSizeDoesNotAllocateUpFront(t *testing.T) {
	short := bytes.NewReader(make([]byte, 10))
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)

	_, err := readFrameBody(short, maxAEADFrameBytes)

	runtime.ReadMemStats(&after)
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	require.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(1<<20), "a truncated 16 MiB frame must not allocate its declared size")
}
