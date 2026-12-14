// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package dataplane

import (
	"errors"
	"io"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/fortunnels/client/internal/config"
	sec "github.com/fortunnels/client/internal/security"
)

type mockReadWriteCloser struct {
	readData  []byte
	writeData []byte
	closeErr  error
	closed    bool
}

func (m *mockReadWriteCloser) Read(b []byte) (int, error) {
	if len(m.readData) == 0 {
		return 0, io.EOF
	}
	n := copy(b, m.readData)
	m.readData = m.readData[n:]
	return n, nil
}

func (m *mockReadWriteCloser) Write(b []byte) (int, error) {
	m.writeData = append(m.writeData, b...)
	return len(b), nil
}

func (m *mockReadWriteCloser) Close() error {
	m.closed = true
	return m.closeErr
}

func TestSafeClose(t *testing.T) {
	SafeClose(nil)
	for _, err := range []error{nil, errors.New("close error")} {
		closer := &mockReadWriteCloser{closeErr: err}
		SafeClose(closer)
		require.True(t, closer.closed, "Close should be called even when it returns %v", err)
	}
}

func TestWrapClientStream(t *testing.T) {
	t.Run("no encryption", func(t *testing.T) {
		stream := &mockReadWriteCloser{}
		enc := config.EncryptionSettings{
			Enabled: false,
		}

		result, err := WrapClientStream(stream, "tunnel-123", enc, nil)
		require.NoError(t, err)
		if result != stream {
			t.Error("WrapClientStream() should return original stream when encryption is disabled")
		}
	})

	t.Run("with encryption", func(t *testing.T) {
		stream := &mockReadWriteCloser{}
		enc := config.EncryptionSettings{
			Enabled: true,
			PSK:     "test-secret-key",
		}

		result, err := WrapClientStream(stream, "tunnel-123", enc, nil)
		require.NoError(t, err)
		if result == stream {
			t.Error("WrapClientStream() should return wrapped stream when encryption is enabled")
		}

		// Verify it's a ClientAEAD
		_, ok := result.(*sec.ClientAEAD)
		if !ok {
			t.Error("WrapClientStream() should return ClientAEAD when encryption is enabled")
		}
	})

	t.Run("encryption with empty PSK", func(t *testing.T) {
		stream := &mockReadWriteCloser{}
		enc := config.EncryptionSettings{
			Enabled: true,
			PSK:     "",
		}

		result, err := WrapClientStream(stream, "tunnel-123", enc, nil)
		// Config validation already requires a PSK; the stream fails closed too.
		require.Error(t, err)
		require.Nil(t, result)
	})
}
