// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package dataplane

import (
	"context"
	"errors"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/fortunnels/client/internal/config"
)

func TestNewStrategy(t *testing.T) {
	for _, tt := range []struct{ name, kind, wantDesc string }{
		{"quic", "quic", "UDP over QUIC"},
		{"dtls", "dtls", "UDP over DTLS"},
		{"ws", "ws", "UDP mode"},
		{"empty kind defaults to ws", "", "UDP mode"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			strategy := NewStrategy(tt.kind, "https://example.com", "tunnel-123", "token",
				"127.0.0.1:8080", "127.0.0.1:9000", managerTestSettings(), config.EncryptionSettings{},
				time.Second, 30*time.Second)

			require.Contains(t, strategy.Description, tt.wantDesc)
			require.NotEmpty(t, strategy.RunningMessage)
			require.NotEmpty(t, strategy.ErrLabel)
			require.NotNil(t, strategy.contextRunner)
		})
	}
}

func TestRunReconnecting_RetriesTransientAndStopsOnPermanent(t *testing.T) {
	t.Run("pre-canceled context", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		attempts := 0
		err := runReconnecting(ctx, time.Second, time.Second, func(context.Context) error { attempts++; return nil })
		require.ErrorIs(t, err, context.Canceled)
		require.Zero(t, attempts)
	})
	t.Run("transient failures then success", func(t *testing.T) {
		attempts := 0
		err := runReconnecting(t.Context(), time.Millisecond, 2*time.Millisecond, func(context.Context) error {
			attempts++
			if attempts < 3 {
				return errors.New("transport failed")
			}
			return nil
		})
		require.NoError(t, err)
		require.Equal(t, 3, attempts)
	})
	t.Run("permanent failure", func(t *testing.T) {
		attempts := 0
		cause := errors.New("invalid listener")
		err := runReconnecting(t.Context(), time.Second, time.Second, func(context.Context) error {
			attempts++
			return fmt.Errorf("local setup: %w", permanentError{cause})
		})
		require.ErrorIs(t, err, cause)
		require.Equal(t, 1, attempts)
	})
	t.Run("cancel during backoff", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		attempted := make(chan struct{})
		done := make(chan error, 1)
		go func() {
			done <- runReconnecting(ctx, time.Hour, time.Hour, func(context.Context) error {
				close(attempted)
				return errors.New("transport failed")
			})
		}()
		<-attempted
		cancel()
		select {
		case err := <-done:
			require.ErrorIs(t, err, context.Canceled)
		case <-time.After(time.Second):
			t.Fatal("retry wait ignored cancellation")
		}
	})
}

func TestReconnectRunner_HealthySessionResetsBackoff(t *testing.T) {
	clock := time.Unix(0, 0)
	var waits []time.Duration
	runner := newReconnectRunner(10*time.Millisecond, 80*time.Millisecond)
	runner.now = func() time.Time { return clock }
	runner.wait = func(_ context.Context, d time.Duration) error {
		waits = append(waits, d)
		if len(waits) == 5 {
			return context.Canceled
		}
		return nil
	}
	attempts := 0
	err := runner.run(t.Context(), func(context.Context) error {
		attempts++
		if attempts == 4 {
			// A session that stays up far longer than the maximum backoff, then drops.
			clock = clock.Add(time.Hour)
		}
		return errors.New("transport failed")
	})

	require.ErrorIs(t, err, context.Canceled)
	ms := time.Millisecond
	require.Equal(t, []time.Duration{10 * ms, 20 * ms, 40 * ms, 10 * ms, 20 * ms}, waits,
		"fast failures grow the delay; the drop of a long-lived session retries after the initial delay")
}

func TestRunReconnecting_DTLSRemoteDNSFailuresRetry(t *testing.T) {
	previous := resolveDTLSServerAddr
	t.Cleanup(func() { resolveDTLSServerAddr = previous })
	for _, dnsErr := range []*net.DNSError{
		{Name: "remote.example", Err: "DNS timeout", IsTimeout: true, IsTemporary: true},
		{Name: "remote.example", Err: "server misbehaving", IsTemporary: true},
	} {
		t.Run(dnsErr.Err, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			attempts := 0
			resolveDTLSServerAddr = func(network, address string) (*net.UDPAddr, error) {
				require.Equal(t, "udp", network)
				require.Equal(t, "remote.example:4444", address)
				attempts++
				if attempts == 2 {
					cancel()
				}
				return nil, dnsErr
			}
			strategy := NewStrategy(
				"dtls", "https://remote.example", "t1", "auth", "127.0.0.1:53", "127.0.0.1:0",
				config.RuntimeSettings{DTLSPort: 4444}, config.EncryptionSettings{}, time.Millisecond, time.Millisecond,
			)
			err := strategy.RunContext(ctx)
			require.ErrorIs(t, err, context.Canceled)
			require.Equal(t, 2, attempts, "remote DNS failure must retry")
		})
	}
}

func TestRunReconnecting_DTLSInvalidServerConfigIsPermanent(t *testing.T) {
	previous := resolveDTLSServerAddr
	t.Cleanup(func() { resolveDTLSServerAddr = previous })
	resolveDTLSServerAddr = func(string, string) (*net.UDPAddr, error) {
		t.Fatal("remote DNS must not run before local configuration validation")
		return nil, errors.New("unexpected lookup")
	}
	for _, tt := range []struct{ name, serverURL, port, caPath string }{
		{"malformed URL", "://bad", "4444", ""},
		{"missing host", "https://", "4444", ""},
		{"unsupported scheme", "ftp://remote.example", "4444", ""},
		{"invalid port", "https://remote.example", "invalid-service", ""},
		{"missing CA", "https://remote.example", "4444", t.TempDir() + "/missing.pem"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			attempts := 0
			err := runReconnecting(t.Context(), time.Hour, time.Hour, func(ctx context.Context) error {
				attempts++
				return startDTLSDataPlaneUDPContext(ctx, tt.serverURL, tt.port, "t1", "auth", "127.0.0.1:53", "127.0.0.1:0", tt.caPath)
			})
			var permanent permanentError
			require.ErrorAs(t, err, &permanent)
			require.Equal(t, 1, attempts)
		})
	}
}

func TestStartDataPlaneUDPContext_ListenFailureIsPermanent(t *testing.T) {
	listener, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	err = StartDataPlaneUDPContext(t.Context(), "http://127.0.0.1:1", "t1", "127.0.0.1:53", listener.LocalAddr().String(), config.RuntimeSettings{}, config.EncryptionSettings{}, "auth")
	var permanent permanentError
	require.ErrorAs(t, err, &permanent)
	require.Contains(t, err.Error(), "listen udp")
	for _, kind := range []string{"ws", "quic", "dtls"} {
		t.Run(kind, func(t *testing.T) {
			strategy := NewStrategy(kind, "http://127.0.0.1:1", "t1", "auth", "127.0.0.1:53", listener.LocalAddr().String(), config.RuntimeSettings{}, config.EncryptionSettings{}, time.Hour, time.Hour)
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			var permanent permanentError
			require.ErrorAs(t, strategy.RunContext(ctx), &permanent)
		})
	}
}
