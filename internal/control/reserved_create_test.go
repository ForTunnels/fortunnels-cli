// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package control

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	protocolv1 "github.com/fortunnels/client/shared/protocol/v1"
)

func TestCreateTunnel_ReportsOnlyValidBuildVersions(t *testing.T) {
	for _, version := range []string{"2026.12.1+abc", "", "invalid\nversion"} {
		t.Run(version, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				expected := version
				if version == "invalid\nversion" {
					expected = ""
				}
				assert.Equal(t, expected, r.Header.Get(protocolv1.ClientVersionHeader))
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte(`{"id":"t1"}`))
			}))
			defer server.Close()
			req := &CreateRequest{ServerURL: server.URL, LocalAddr: "localhost:3000", Protocol: "http", ClientVersion: version}
			created, err := CreateTunnelWithRetry(t.Context(), req, fastRetry(time.Second), nil)
			require.NoError(t, err)
			assert.Equal(t, "t1", created.ID)
		})
	}
}

func conflictServer(t *testing.T, conflicts int32, code string, urls chan<- string) *httptest.Server {
	t.Helper()
	var attempts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			URL string `json:"url"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		urls <- body.URL
		if attempts.Add(1) <= conflicts {
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"code":"` + code + `","message":"held"}`))
			return
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":"t1"}`))
	}))
	t.Cleanup(server.Close)
	return server
}

func fastRetry(limit time.Duration) InUseRetry {
	return InUseRetry{Limit: limit, Initial: 5 * time.Millisecond, Max: 20 * time.Millisecond}
}

func TestCreateTunnel_SendsURLAndRetriesAddressInUse(t *testing.T) {
	urls := make(chan string, 8)
	server := conflictServer(t, 2, CodeAddressInUse, urls)
	out := &capturedOutput{}
	req := &CreateRequest{ServerURL: server.URL, LocalAddr: "localhost:3000", Protocol: "http", URL: "myapp.example.test"}

	created, err := CreateTunnelWithRetry(t.Context(), req, fastRetry(5*time.Second), out)

	require.NoError(t, err)
	assert.Equal(t, "t1", created.ID)
	close(urls)
	var sent []string
	for u := range urls {
		sent = append(sent, u)
	}
	assert.Equal(t, []string{"myapp.example.test", "myapp.example.test", "myapp.example.test"}, sent)
	assert.Equal(t, addressInUseNotice, out.text(), "the waiting notice is printed exactly once")
}

func TestCreateTunnel_GivesUpAfterRetryLimit(t *testing.T) {
	urls := make(chan string, 1000)
	server := conflictServer(t, 1<<30, CodeAddressInUse, urls)
	req := &CreateRequest{ServerURL: server.URL, LocalAddr: "localhost:3000", Protocol: "http", URL: "myapp.example.test"}

	_, err := CreateTunnelWithRetry(t.Context(), req, fastRetry(60*time.Millisecond), &capturedOutput{})

	require.Error(t, err)
	assert.True(t, IsAddressInUse(err))
}

func TestCreateTunnel_StopsWaitingWhenContextEnds(t *testing.T) {
	urls := make(chan string, 1000)
	server := conflictServer(t, 1<<30, CodeAddressInUse, urls)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer cancel()
	req := &CreateRequest{ServerURL: server.URL, LocalAddr: "localhost:3000", Protocol: "http", URL: "myapp.example.test"}

	_, err := CreateTunnelWithRetry(ctx, req, fastRetry(time.Minute), &capturedOutput{})

	require.ErrorIs(t, err, context.DeadlineExceeded)
}

func TestCreateTunnel_DoesNotRetryOtherConflicts(t *testing.T) {
	for _, code := range []string{CodeAddressUnavailable, CodeReservationFrozen, CodeReservationNotFound, CodeInvalidURL, CodeQuotaExceeded} {
		t.Run(code, func(t *testing.T) {
			urls := make(chan string, 8)
			server := conflictServer(t, 1<<30, code, urls)
			out := &capturedOutput{}
			req := &CreateRequest{ServerURL: server.URL, LocalAddr: "localhost:3000", Protocol: "http", URL: "myapp.example.test"}

			_, err := CreateTunnelWithRetry(t.Context(), req, fastRetry(5*time.Second), out)

			require.Error(t, err)
			assert.False(t, IsAddressInUse(err))
			assert.Len(t, urls, 1, "a non-retryable error is sent once")
			assert.Empty(t, out.text())
		})
	}
}

func TestCreateTunnel_AsksForJSONAndDecodesPlanDeny(t *testing.T) {
	accepts := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		accepts <- r.Header.Get("Accept")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"forbidden","code":"feature_disabled","feature_id":"custom-public-subdomain"}`))
	}))
	t.Cleanup(server.Close)
	req := &CreateRequest{ServerURL: server.URL, LocalAddr: "localhost:3000", Protocol: "http", URL: "myapp.example.test"}

	_, err := CreateTunnelWithRetry(t.Context(), req, fastRetry(time.Second), &capturedOutput{})

	assert.Equal(t, "application/json", <-accepts)
	var createErr *TunnelCreateError
	require.ErrorAs(t, err, &createErr)
	assert.Equal(t, http.StatusForbidden, createErr.Status)
	assert.Equal(t, CodeFeatureDisabled, createErr.Code)
}
