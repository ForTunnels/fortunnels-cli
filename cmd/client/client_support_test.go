// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	protocolv1 "github.com/fortunnels/client/shared/protocol/v1"
)

const createRefusalCase = "create-refusal"

const supportChild = "FORTUNNELS_TEST_SUPPORT_ORIGIN"

func TestClientSupportCLI(t *testing.T) {
	if origin := os.Getenv(supportChild); origin != "" {
		version = "4"
		os.Args = []string{"fortunnels", "8000", "--server", origin, "--token", "owner-test-token", "--watch=" + os.Getenv("FORTUNNELS_TEST_WATCH"), "--watch-interval=40ms"}
		flag.CommandLine = flag.NewFlagSet("fortunnels", flag.ContinueOnError)
		main()
		return
	}
	isolateTunnelProfile(t, "https://fortunnels.ru", "")
	for _, scenario := range []string{createRefusalCase, "data", "watch", "poll", "transient", "continuous", "offline", "malformed", "concurrent"} {
		t.Run(scenario, func(t *testing.T) {
			fixture := &supportFixture{scenario: scenario}
			server := httptest.NewServer(fixture)
			defer server.Close()
			fixture.run(t, server.URL)
		})
	}
}

type supportFixture struct {
	scenario                 string
	creates, polls, refusals atomic.Int32
}

const optionalSupport = `{"state":"outdated","installed":4,"latest":6,"download_url":"https://fortunnels.ru/#downloads"}`

func (f *supportFixture) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Connection", "close")
	switch {
	case r.Method == "POST" && r.URL.Path == "/api/tunnels":
		f.creates.Add(1)
		if r.Header.Get(protocolv1.ClientVersionHeader) != "4" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch f.scenario {
		case createRefusalCase:
			f.reject(w, "client_retired")
			return
		case "transient":
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, `{"code":"client_revoked"}`)
			return
		}
		advice := "null"
		switch f.scenario {
		case "concurrent":
			advice = optionalSupport
		case "malformed":
			advice = `{"state":"client_revoked","installed":4,"latest":3,"download_url":"https://evil.test","message":"secret-test"}`
		case "offline":
			advice = `["unsupported"]`
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = fmt.Fprintf(w, `{"id":"test","public_url":"https://example.test","user_id":8,"dp_auth":"test-dp","client_support":%s}`, advice)
	case r.URL.Path == "/ws":
		data := r.URL.Query().Get("mode") == "data"
		if (f.scenario == "data" && data) || (f.scenario == "watch" && !data) {
			f.reject(w, "client_revoked")
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	case r.Method == "GET" && r.URL.Query().Get("id") == "test":
		polls := f.polls.Add(1)
		switch f.scenario {
		case "poll":
			f.reject(w, "client_retired")
		case "data", "watch":
			_, _ = io.WriteString(w, `{"exists":true}`)
		case "continuous":
			if polls == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			if polls < 4 {
				_, _ = io.WriteString(w, `{"exists":true,"client_support":`+optionalSupport+`}`)
				return
			}
			_, _ = io.WriteString(w, `{"exists":false}`)
		default:
			_, _ = io.WriteString(w, `{"exists":false}`)
		}
	default:
		w.WriteHeader(http.StatusBadRequest)
	}
}

func (f *supportFixture) reject(w http.ResponseWriter, code string) {
	f.refusals.Add(1)
	w.WriteHeader(http.StatusForbidden)
	_, _ = fmt.Fprintf(w, `{"code":"%s","message":"secret-test","guidance":[],"download_url":"https://evil.test"}`, code)
}

func (f *supportFixture) run(t *testing.T, server string) {
	t.Helper()
	bin, err := os.Executable()
	require.NoError(t, err)
	home := t.TempDir()
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	runs := 1
	if f.scenario == "concurrent" {
		runs = 5
	}
	type result struct {
		out, err bytes.Buffer
		code     int
	}
	outputs := make([]result, runs)
	var group sync.WaitGroup
	for i := range outputs {
		group.Go(func() {
			cmd := exec.CommandContext(ctx, bin, "-test.run=^TestClientSupportCLI$")
			cmd.Env = append(os.Environ(), supportChild+"="+server, fmt.Sprintf("FORTUNNELS_TEST_WATCH=%t", f.scenario == "watch"),
				"HOME="+home, "XDG_CACHE_HOME="+home, "LocalAppData="+home, "FORTUNNELS_CONFIG="+filepath.Join(home, "config.yml"))
			result := &outputs[i]
			cmd.Stdout, cmd.Stderr = &result.out, &result.err
			if cmd.Run() != nil {
				result.code = cmd.ProcessState.ExitCode()
			}
		})
	}
	group.Wait()
	require.NoError(t, ctx.Err())
	var notices int
	for i := range outputs {
		res := &outputs[i]
		stdout, stderr := res.out.String(), res.err.String()
		require.NotContains(t, stdout, protocolv1.ClientDownloadURL)
		require.NotContains(t, stdout+stderr, "evil.test")
		require.NotContains(t, stdout+stderr, "secret-test")
		require.NotContains(t, stderr, "owner-test-token")
		require.NotContains(t, stderr, home)
		notices += strings.Count(stderr, protocolv1.ClientDownloadURL)
		switch f.scenario {
		case createRefusalCase, "data", "watch", "poll":
			require.Equal(t, 42, res.code, stderr)
			require.EqualValues(t, 1, f.refusals.Load())
			reason := "retired"
			if f.scenario == "data" || f.scenario == "watch" {
				reason = "revoked"
			}
			require.Contains(t, stderr, reason)
			require.NotContains(t, stdout, reason)
		case "transient":
			require.Equal(t, 1, res.code, stderr)
		default:
			require.Equal(t, 0, res.code, stderr)
		}
	}
	require.EqualValues(t, runs, f.creates.Load())
	switch f.scenario {
	case "offline", "malformed", "transient":
		require.Zero(t, notices)
	default:
		require.Equal(t, 1, notices)
	}
	if f.scenario == "continuous" {
		require.EqualValues(t, 4, f.polls.Load())
	}
}
