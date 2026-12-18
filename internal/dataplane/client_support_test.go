// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package dataplane

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/fortunnels/client/internal/config"
	protocolv1 "github.com/fortunnels/client/shared/protocol/v1"
)

func TestDataPlaneRefusalStopsBothDialPaths(t *testing.T) {
	var attempts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"code":"client_retired","message":"bad"}`)
	}))
	defer server.Close()
	settings := config.RuntimeSettings{}
	sess, _, cleanup, err := createDataPlaneSessionWithFeatures(
		dataPlaneEndpoint{serverURL: server.URL, tunnelID: "test", authToken: "credential"},
		settings,
	)
	require.Nil(t, sess)
	require.Nil(t, cleanup)
	require.True(t, protocolv1.IsClientRefusal(err))
	var permanent permanentError
	require.ErrorAs(t, err, &permanent)
	mgr := NewManager(server.URL, "test", "credential", time.Millisecond, time.Millisecond, settings)
	defer mgr.Close()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	_, err = mgr.EnsureSessionContext(ctx)
	require.True(t, protocolv1.IsClientRefusal(err))
	require.ErrorAs(t, err, &permanent)
	require.EqualValues(t, 2, attempts.Load())
}
