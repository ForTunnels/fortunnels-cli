// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package security

import (
	"bytes"
	"encoding/binary"
	"io"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// mockReadWriteCloser implements io.ReadWriteCloser for testing
type mockReadWriteCloser struct {
	readData  []byte
	readErr   error
	writeData []byte
	writeErr  error
	closeErr  error
	closed    bool
}

func (m *mockReadWriteCloser) Read(b []byte) (n int, err error) {
	if m.readErr != nil {
		return 0, m.readErr
	}
	if len(m.readData) == 0 {
		return 0, io.EOF
	}
	n = copy(b, m.readData)
	m.readData = m.readData[n:]
	return n, nil
}

func (m *mockReadWriteCloser) Write(b []byte) (n int, err error) {
	if m.writeErr != nil {
		return 0, m.writeErr
	}
	m.writeData = append(m.writeData, b...)
	return len(b), nil
}

func (m *mockReadWriteCloser) Close() error {
	m.closed = true
	return m.closeErr
}

func TestNewClientPSK(t *testing.T) {
	secret := []byte("test-secret")
	psk := NewClientPSK(secret)

	require.NotNil(t, psk, "NewClientPSK() returned nil")
	if psk.secret == nil {
		t.Error("NewClientPSK() secret is nil")
	}
	if !bytes.Equal(psk.secret, secret) {
		t.Error("NewClientPSK() secret does not match input")
	}
}

// testTranscript stands for the setup transcript of one stream.
var testTranscript = []byte(`{"dst":"127.0.0.1:80","proto":"tcp","psk":"v2"}`)

func testClientNegotiation(transcript []byte) *ClientStreamNegotiation {
	n := &ClientStreamNegotiation{V2: true, Transcript: transcript}
	n.ClientSalt[0] = 1
	n.ServerSalt[0] = 2
	return n
}

func wrapLegacyForTest(t *testing.T, psk *ClientPSK, conn io.ReadWriteCloser) io.ReadWriteCloser {
	t.Helper()
	w, err := psk.Wrap(conn, "tunnel-123")
	require.NoError(t, err)
	return w
}

func TestClientPSK_Wrap_EqualsNilNegotiationLegacy(t *testing.T) {
	psk := NewClientPSK([]byte("key"))
	psk.randRead = func(p []byte) (int, error) {
		for i := range p {
			p[i] = byte(i)
		}
		return len(p), nil
	}
	first, second := &mockReadWriteCloser{}, &mockReadWriteCloser{}
	a, err := psk.Wrap(first, "t")
	require.NoError(t, err)
	b, err := psk.WrapStream(second, "t", nil)
	require.NoError(t, err)
	_, err = a.Write([]byte("legacy"))
	require.NoError(t, err)
	_, err = b.Write([]byte("legacy"))
	require.NoError(t, err)
	require.Equal(t, first.writeData, second.writeData)
}

func TestClientPSK_Wrap(t *testing.T) {
	psk := NewClientPSK([]byte("test-secret"))
	base := &mockReadWriteCloser{}

	wrapped, err := psk.Wrap(base, "tunnel-123")

	require.NoError(t, err)
	aead, ok := wrapped.(*ClientAEAD)
	require.True(t, ok, "ClientPSK.Wrap() should return *ClientAEAD")
	assert.Same(t, base, aead.base)
	assert.NotNil(t, aead.seal)
	assert.NotNil(t, aead.open)
	assert.Equal(t, streamLegacy, aead.mode)
}

func TestClientPSK_WrapStream_RequiresTranscript(t *testing.T) {
	wrapped, err := NewClientPSK([]byte("test-secret")).WrapStream(&mockReadWriteCloser{}, "tunnel-123", &ClientStreamNegotiation{V2: true})

	require.ErrorIs(t, err, errNoTranscript)
	require.Nil(t, wrapped)
}

func TestClientPSK_Wrap_ReturnsErrorWhenRandomFails(t *testing.T) {
	psk := NewClientPSK([]byte("test-secret"))
	psk.randRead = func([]byte) (int, error) { return 0, io.ErrClosedPipe }

	wrapped, err := psk.Wrap(&mockReadWriteCloser{}, "tunnel-123")
	require.ErrorIs(t, err, io.ErrClosedPipe)
	require.Nil(t, wrapped)
}

func wrapClientPSKForTest(t *testing.T, psk *ClientPSK, conn io.ReadWriteCloser) *ClientAEAD {
	t.Helper()
	wrapped, err := psk.WrapStream(conn, "tunnel-123", testClientNegotiation(testTranscript))
	require.NoError(t, err)
	aead, ok := wrapped.(*ClientAEAD)
	require.True(t, ok)
	return aead
}

// wrapServerPeerForTest plays the server's side of the same stream: it sends
// under the server-to-client key and reads client frames.
func wrapServerPeerForTest(t *testing.T, psk *ClientPSK, conn io.ReadWriteCloser) *ClientAEAD {
	t.Helper()
	peer, err := psk.wrapNegotiated(conn, "tunnel-123", testClientNegotiation(testTranscript), "s2c")
	require.NoError(t, err)
	return peer
}

func TestClientAEAD_Write(t *testing.T) {
	secret := []byte("test-secret")
	psk := NewClientPSK(secret)

	base := &mockReadWriteCloser{}
	wrapped := wrapClientPSKForTest(t, psk, base)

	testData := []byte("hello, world")
	n, err := wrapped.Write(testData)
	require.NoError(t, err, "ClientAEAD.Write() error = %v")
	assert.Equal(t, len(testData), n, "ClientAEAD.Write() = %d, want %d")

	// Verify data was written to base (should be encrypted)
	if len(base.writeData) == 0 {
		t.Error("ClientAEAD.Write() did not write to base connection")
	}

	// Verify v2 frame format: [length (4)|ciphertext and tag].
	// Every nonempty frame includes the length and a 16-byte tag.
	if len(base.writeData) < 4+16 {
		t.Errorf("ClientAEAD.Write() wrote %d bytes, want at least %d", len(base.writeData), 4+16)
	}

	// Verify counter increments
	initialCtr := wrapped.encCtr
	_, _ = wrapped.Write([]byte("test"))
	if wrapped.encCtr != initialCtr+1 {
		t.Errorf("ClientAEAD.Write() counter = %d, want %d", wrapped.encCtr, initialCtr+1)
	}
}

func TestClientAEAD_Read(t *testing.T) {
	secret := []byte("test-secret")
	psk := NewClientPSK(secret)

	// Create a writer to encrypt data
	writerBase := &mockReadWriteCloser{}
	writer := wrapServerPeerForTest(t, psk, writerBase)

	// Write some data to get encrypted output
	testData := []byte("hello, world")
	_, err := writer.Write(testData)
	require.NoError(t, err, "ClientAEAD.Write() error = %v")

	// Create a reader with the encrypted data
	readerBase := &mockReadWriteCloser{
		readData: writerBase.writeData,
	}
	reader := wrapClientPSKForTest(t, psk, readerBase)

	// Read and decrypt
	buf := make([]byte, 1024)
	n, err := reader.Read(buf)
	require.NoError(t, err, "ClientAEAD.Read() error = %v")
	assert.Equal(t, len(testData), n, "ClientAEAD.Read() = %d, want %d")
	if !bytes.Equal(buf[:n], testData) {
		t.Errorf("ClientAEAD.Read() = %q, want %q", buf[:n], testData)
	}
}

func TestClientAEAD_Read_ShortBuffer(t *testing.T) {
	secret := []byte("test-secret")
	psk := NewClientPSK(secret)

	// Create encrypted data
	writerBase := &mockReadWriteCloser{}
	writer := wrapServerPeerForTest(t, psk, writerBase)
	testData := []byte("hello, world")
	_, err := writer.Write(testData)
	require.NoError(t, err)

	// Read with a buffer smaller than the decrypted frame
	readerBase := &mockReadWriteCloser{
		readData: writerBase.writeData,
	}
	reader := wrapClientPSKForTest(t, psk, readerBase)

	// The rest of the frame is kept for the following reads, not dropped.
	smallBuf := make([]byte, 5)
	n, err := reader.Read(smallBuf)
	require.NoError(t, err)
	rest, err := io.ReadAll(reader)
	require.NoError(t, err)
	assert.Equal(t, string(testData), string(smallBuf[:n])+string(rest))
}

func TestClientPSK_Wrap_UsesRandomNoncePrefix(t *testing.T) {
	psk := NewClientPSK([]byte("test-secret"))
	first, second := &mockReadWriteCloser{}, &mockReadWriteCloser{}
	_, err := wrapLegacyForTest(t, psk, first).Write([]byte("same payload"))
	require.NoError(t, err)
	_, err = wrapLegacyForTest(t, psk, second).Write([]byte("same payload"))
	require.NoError(t, err)

	prefix := func(frame []byte) []byte { return frame[lengthFieldSize : lengthFieldSize+noncePrefixSize] }
	assert.NotEqual(t, prefix(first.writeData), prefix(second.writeData), "each connection needs its own nonce prefix")
	assert.NotEqual(t, make([]byte, noncePrefixSize), prefix(first.writeData))
	assert.NotEqual(t, first.writeData[frameHeaderSize:], second.writeData[frameHeaderSize:])
}

func TestClientAEAD_Read_AcceptsAllZeroNoncePrefix(t *testing.T) {
	psk := NewClientPSK([]byte("test-secret"))
	server := wrapServerPeerForTest(t, psk, &mockReadWriteCloser{})
	server.noncePrefix = [noncePrefixSize]byte{}
	_, err := server.Write([]byte("zero prefix"))
	require.NoError(t, err)
	wire := server.base.(*mockReadWriteCloser).writeData

	got, err := io.ReadAll(wrapClientPSKForTest(t, psk, &mockReadWriteCloser{readData: wire}))
	require.NoError(t, err)
	assert.Equal(t, "zero prefix", string(got))
}

func TestClientAEAD_Read_RejectsFrameLengthOutsideLimits(t *testing.T) {
	for _, size := range []uint32{0, 15, maxAEADFrameBytes + 1, 0xFFFFFFFF} {
		hdr := make([]byte, frameHeaderSize)
		binary.BigEndian.PutUint32(hdr, size)
		reader := wrapClientPSKForTest(t, NewClientPSK([]byte("test-secret")), &mockReadWriteCloser{readData: hdr})
		_, err := reader.Read(make([]byte, 16))
		require.ErrorIs(t, err, errFrameLength, "declared length %d", size)
	}
}

func TestClientAEAD_Write_SplitsPayloadAboveFrameCap(t *testing.T) {
	psk := NewClientPSK([]byte("test-secret"))
	payload := bytes.Repeat([]byte{0x5a}, maxFramePlaintext+10)
	base := &mockReadWriteCloser{}
	n, err := wrapClientPSKForTest(t, psk, base).Write(payload)
	require.NoError(t, err)
	require.Equal(t, len(payload), n)
	require.EqualValues(t, maxAEADFrameBytes, binary.BigEndian.Uint32(base.writeData[:lengthFieldSize]))

	got, err := io.ReadAll(wrapServerPeerForTest(t, psk, &mockReadWriteCloser{readData: base.writeData}))
	require.NoError(t, err)
	require.True(t, bytes.Equal(payload, got), "payload split across frames must round-trip")
}

func TestClientAEAD_Write_EmptyPayloadEmitsNoFrame(t *testing.T) {
	base := &mockReadWriteCloser{}
	n, err := wrapClientPSKForTest(t, NewClientPSK([]byte("test-secret")), base).Write(nil)
	require.NoError(t, err)
	assert.Zero(t, n)
	assert.Empty(t, base.writeData)
}

func TestClientAEAD_Read_InvalidFrame(t *testing.T) {
	secret := []byte("test-secret")
	psk := NewClientPSK(secret)

	// Create reader with invalid data (too short)
	readerBase := &mockReadWriteCloser{
		readData: []byte{0, 0, 0}, // Too short for header
	}
	reader := wrapClientPSKForTest(t, psk, readerBase)

	buf := make([]byte, 1024)
	_, err := reader.Read(buf)
	require.Error(t, err, "ClientAEAD.Read() with invalid frame should return error")
}

func TestClientAEAD_Read_CorruptedData(t *testing.T) {
	secret := []byte("test-secret")
	psk := NewClientPSK(secret)

	// Create valid header but corrupted ciphertext
	readerBase := &mockReadWriteCloser{
		readData: make([]byte, 4+16+16), // Header + some corrupted data
	}
	// Set a valid length
	readerBase.readData[0] = 0
	readerBase.readData[1] = 0
	readerBase.readData[2] = 0
	readerBase.readData[3] = 16 // 16 bytes of ciphertext

	reader := wrapClientPSKForTest(t, psk, readerBase)

	buf := make([]byte, 1024)
	_, err := reader.Read(buf)
	require.Error(t, err, "ClientAEAD.Read() with corrupted data should return error")
}

func TestClientAEAD_Close(t *testing.T) {
	secret := []byte("test-secret")
	psk := NewClientPSK(secret)

	base := &mockReadWriteCloser{}
	wrapped := wrapClientPSKForTest(t, psk, base)

	err := wrapped.Close()
	if err != nil {
		t.Errorf("ClientAEAD.Close() error = %v", err)
	}
	if !base.closed {
		t.Error("ClientAEAD.Close() did not close base connection")
	}
}

func TestClientAEAD_RoundTrip(t *testing.T) {
	secret := []byte("test-secret")
	psk := NewClientPSK(secret)

	// Create a writer connection
	writerBase := &mockReadWriteCloser{
		readData: make([]byte, 0),
	}
	writer := wrapClientPSKForTest(t, psk, writerBase)

	// Write test data
	testData := []byte("round trip test data")
	_, err := writer.Write(testData)
	require.NoError(t, err, "ClientAEAD.Write() error = %v")

	// Create reader with the written encrypted data
	readerBase := &mockReadWriteCloser{
		readData: writerBase.writeData,
	}
	reader := wrapServerPeerForTest(t, psk, readerBase)

	// Read and verify decryption
	readBuf := make([]byte, 1024)
	n, err := reader.Read(readBuf)
	require.NoError(t, err, "ClientAEAD.Read() error = %v")
	if !bytes.Equal(readBuf[:n], testData) {
		t.Errorf("ClientAEAD round-trip: read %q, want %q", readBuf[:n], testData)
	}
}

func TestClientAEAD_MultipleWrites(t *testing.T) {
	secret := []byte("test-secret")
	psk := NewClientPSK(secret)

	base := &mockReadWriteCloser{}
	wrapped := wrapClientPSKForTest(t, psk, base)

	// Write multiple times
	testData1 := []byte("first")
	testData2 := []byte("second")
	testData3 := []byte("third")

	_, _ = wrapped.Write(testData1)
	_, _ = wrapped.Write(testData2)
	_, _ = wrapped.Write(testData3)

	// Verify counter incremented
	if wrapped.encCtr != 3 {
		t.Errorf("ClientAEAD multiple writes: counter = %d, want 3", wrapped.encCtr)
	}

	// Verify data was written
	if len(base.writeData) == 0 {
		t.Error("ClientAEAD multiple writes: no data written")
	}
}

func TestClientAEAD_RejectsFramesBoundToAnotherStreamOrDirection(t *testing.T) {
	psk := NewClientPSK([]byte("test-secret"))
	tests := []struct {
		name   string
		writer func(conn io.ReadWriteCloser) *ClientAEAD
	}{
		{name: "client direction key", writer: func(conn io.ReadWriteCloser) *ClientAEAD {
			return wrapClientPSKForTest(t, psk, conn)
		}},
		{name: "other transcript", writer: func(conn io.ReadWriteCloser) *ClientAEAD {
			other, err := psk.wrapNegotiated(conn, "tunnel-123", testClientNegotiation([]byte("other stream")), "s2c")
			require.NoError(t, err)
			return other
		}},
		{name: "other tunnel", writer: func(conn io.ReadWriteCloser) *ClientAEAD {
			other, err := psk.wrapNegotiated(conn, "tunnel-456", testClientNegotiation(testTranscript), "s2c")
			require.NoError(t, err)
			return other
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			base := &mockReadWriteCloser{}
			_, err := tt.writer(base).Write([]byte("payload"))
			require.NoError(t, err)

			_, err = wrapClientPSKForTest(t, psk, &mockReadWriteCloser{readData: base.writeData}).Read(make([]byte, 16))

			require.Error(t, err)
			require.Error(t, err)
		})
	}
}

func TestClientAEAD_Write_ZeroByteFailureCanRetry(t *testing.T) {
	base := &mockReadWriteCloser{writeErr: io.ErrClosedPipe}
	writer := wrapClientPSKForTest(t, NewClientPSK([]byte("test-secret")), base)
	_, err := writer.Write([]byte("lost"))
	require.ErrorIs(t, err, io.ErrClosedPipe)
	base.writeErr = nil

	// A zero-byte failure keeps counter zero available for this retry.
	_, err = writer.Write([]byte("retry"))

	require.NoError(t, err)
	assert.NotEmpty(t, base.writeData)
}
