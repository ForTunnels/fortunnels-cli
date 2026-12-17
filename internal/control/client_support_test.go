// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package control

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/fortunnels/client/internal/config"
	protocolv1 "github.com/fortunnels/client/shared/protocol/v1"
)

func TestClientSupportNotice(t *testing.T) {
	var out bytes.Buffer
	base := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	now := base
	dir := t.TempDir()
	start := func() *ClientNotices {
		n := NewClientNotices("https://example.test", "4")
		n.path = filepath.Join(dir, "state", "4.json")
		n.now = func() time.Time { return now }
		n.out = &out
		return n
	}
	advice := func(date string) json.RawMessage {
		b, err := json.Marshal(protocolv1.ClientNotice{Installed: 4, Latest: 6, State: "outdated", DownloadURL: protocolv1.ClientDownloadURL, EarliestRetirement: date})
		require.NoError(t, err)
		return b
	}
	count := func(want int) {
		t.Helper()
		require.Equal(t, want, strings.Count(out.String(), protocolv1.ClientDownloadURL), out.String())
	}
	n := start()
	for _, raw := range []string{
		"", "[]", "null", `{"state":"client_revoked"}`, strings.Repeat("X", 2049), string(advice("bogus")),
		strings.Replace(string(advice("")), "6", "3", 1), strings.Replace(string(advice("")), "4", "9", 1),
		strings.Replace(string(advice("")), "fortunnels.ru", "other.test", 1),
	} {
		n.observe([]byte(raw))
	}
	require.Empty(t, out.String())
	require.Nil(t, NewClientNotices("http://remote.test", "4"))
	require.Nil(t, NewClientNotices("https://example.test", "dev"))
	n.observe(advice(""))
	count(1)
	info, err := os.Stat(n.path)
	require.NoError(t, err)
	if runtime.GOOS != windowsOS {
		require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	}
	now = base.Add(7*24*time.Hour - time.Nanosecond)
	start().observe(advice(""))
	count(1)
	now = now.Add(time.Nanosecond)
	n = start()
	n.observe(advice(""))
	count(2)
	soon := advice("2027-01-17")
	n.observe(soon)
	count(3)
	now = now.Add(24*time.Hour - time.Nanosecond)
	start().observe(soon)
	count(3)
	now = now.Add(time.Nanosecond)
	n.observe(soon)
	count(4)
	now = time.Date(2027, 1, 10, 0, 0, 0, 0, time.UTC)
	n.observe(soon)
	n.observe(soon)
	count(5)
	n = start()
	n.observe(soon)
	count(6)
	now = now.Add(24 * time.Hour)
	poll := LifecyclePoll{ID: "t", Notices: n}
	for range 2 {
		result := poll.decode(strings.NewReader(`{"exists":true,"client_support":` + string(soon) + `}`))
		require.False(t, result.terminal)
	}
	count(7)
	require.Contains(t, out.String(), "2027-01-17 UTC")
	require.NoError(t, os.WriteFile(n.path, []byte("corrupt"), 0o600))
	start().observe(advice(""))
	count(8)
	broken := start()
	broken.path = filepath.Join(n.path, "unwritable")
	for range 5 {
		broken.observe(advice(""))
	}
	count(9)
	testSupportWatch(t, start(), advice(""))
}

func testSupportWatch(t *testing.T, n *ClientNotices, advice json.RawMessage) {
	t.Helper()
	n.path = ""
	var buf bytes.Buffer
	n.out = &buf
	var terminal error
	w := NewLifecycleWatcher(nil, func(err error) { terminal = err })
	w.notices, w.trusted, w.tunnelID = n, true, "t"
	done := make(chan struct{})
	var once sync.Once
	handle := func(kind string, raw string) bool {
		return w.handleControlMessage(protocolv1.Envelope{Type: kind, Payload: []byte(raw)}, nil, nil, done, &once, time.Second, nil)
	}
	require.False(t, handle("subscribed", `{"tunnel_id":"other","client_support":`+string(advice)+`}`))
	require.Empty(t, buf.String())
	require.False(t, handle("subscribed", `{"tunnel_id":"t","client_support":`+string(advice)+`}`))
	require.Contains(t, buf.String(), "Build 6")
	require.True(t, handle("tunnel_closed", `{"tunnel_id":"t","reason":"client_revoked"}`))
	require.True(t, protocolv1.IsClientRefusal(terminal))
	require.True(t, handle("error", `{"code":"client_retired","message":{"malformed":true}}`))
	require.ErrorContains(t, terminal, "retired")
}

func TestSupportRefusalAcrossControlRequests(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		if r.Method == http.MethodPost && r.Header.Get(protocolv1.ClientVersionHeader) != "4" {
			return
		}
		_, _ = io.WriteString(w, `{"code":"client_revoked","guidance":"bad","message":42}`)
	}))
	defer server.Close()
	request := &CreateRequest{Client: server.Client(), ServerURL: server.URL, ClientVersion: "4"}
	_, err := createTunnelRequest(t.Context(), request)
	require.True(t, protocolv1.IsClientRefusal(err))
	attach := NewInboxAttachmentClient(server.URL, server.Client(), "owner", "")
	attach.ClientVersion = "4"
	_, err = attach.Attach(t.Context(), "test")
	require.True(t, protocolv1.IsClientRefusal(err))
	require.False(t, IsAttachmentRetryable(err))
	poll := LifecyclePoll{Client: server.Client(), ServerURL: server.URL, ID: "test"}
	result := poll.check(t.Context())
	require.True(t, result.terminal)
	require.True(t, protocolv1.IsClientRefusal(result.reason))
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	terminal := NewTerminalCoordinator(nil, cancel)
	poll.Watch(ctx, config.RuntimeSettings{}, terminal.Signal)
	require.True(t, protocolv1.IsClientRefusal(terminal.ExitError()))
	require.False(t, IsReportedTerminalError(terminal.ExitError()))
}

func TestSupportStateLockRecovery(t *testing.T) {
	dir := t.TempDir()
	n := NewClientNotices("https://test.example", "4")
	n.path = filepath.Join(dir, "private", "state.json")
	lock := n.path + ".lock"
	require.NoError(t, os.MkdirAll(lock, 0o700))
	now := time.Now()
	require.False(t, n.claim(optional, now, false))
	require.True(t, n.claim(finalWeek, now, true))
	old := now.Add(-time.Hour)
	require.NoError(t, os.Chtimes(lock, old, old))
	require.False(t, n.claim(optional, now, false))
	require.True(t, n.claim(optional, now, false))
	require.False(t, n.claim(optional, now, false))
}

func TestNoticeStoreConfinesEntries(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	require.NoError(t, err)
	defer root.Close()
	outside := filepath.Join(t.TempDir(), "history")
	const value = "outside history"
	require.NoError(t, os.WriteFile(outside, []byte(value), 0o600))
	if err = os.Symlink(outside, filepath.Join(dir, "entry")); err != nil {
		t.Skipf("symlinks are unavailable: %v", err)
	}
	require.Empty(t, readNoticeTimes(root, "entry"))
	times := noticeTimes{time.Now().UTC()}
	n := ClientNotices{path: filepath.Join(dir, "entry")}
	n.writeNoticeTimes(root, "entry", times)
	require.Equal(t, times, readNoticeTimes(root, "entry"))
	unchanged, err := os.ReadFile(outside)
	require.NoError(t, err)
	require.Equal(t, value, string(unchanged))
}
