// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package control

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/fortunnels/client/internal/serverorigin"
	protocolv1 "github.com/fortunnels/client/shared/protocol/v1"
)

// ClientNotices shares one startup latch across create, replacement, watch and
// poll. Only the local build number and validated publication facts are printed.
type ClientNotices struct {
	build int64
	path  string
	out   io.Writer
	now   func() time.Time
	mu    sync.Mutex
	shown noticeTimes
}

type urgency int

const (
	optional urgency = iota
	approaching
	finalWeek
)

type noticeTimes [3]time.Time

// NewClientNotices isolates cooldowns by OS user, service and installed build.
// A development build without a published number cannot compare versions.
func NewClientNotices(server, version string) *ClientNotices {
	origin, err := serverorigin.Parse(server)
	if err != nil || !protocolv1.TrustClientSupport(origin) {
		return nil
	}
	build, err := strconv.ParseInt(version, 10, 64)
	if err != nil || build <= 0 || strconv.FormatInt(build, 10) != version {
		return nil
	}
	n := &ClientNotices{build: build, now: time.Now, out: os.Stderr}
	if cache, err := os.UserCacheDir(); err == nil && filepath.IsAbs(cache) {
		key := sha256.Sum256([]byte(origin + "/" + version))
		n.path = filepath.Join(cache, "fortunnels-notices", fmt.Sprintf("%x.json", key))
	}
	return n
}

func (n *ClientNotices) observe(raw json.RawMessage) {
	if n == nil || len(raw) == 0 || len(raw) > 2048 {
		return
	}
	var advice protocolv1.ClientNotice
	if json.Unmarshal(raw, &advice) != nil || !n.valid(advice) {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	now := n.now().UTC()
	level, text, ok := noticeText(advice, now)
	if !ok || !n.due(level, now) {
		return
	}
	fmt.Fprintln(n.out, text)
}

func (n *ClientNotices) valid(advice protocolv1.ClientNotice) bool {
	return advice.State == "outdated" && advice.Installed == n.build && advice.Latest > n.build && advice.DownloadURL == protocolv1.ClientDownloadURL
}

func noticeText(a protocolv1.ClientNotice, now time.Time) (urgency, string, bool) {
	level := optional
	text := fmt.Sprintf("ForTunnels client build %d is installed. Build %d is available.", a.Installed, a.Latest)
	if a.EarliestRetirement != "" {
		date, err := time.Parse(time.DateOnly, a.EarliestRetirement)
		if err != nil {
			return 0, "", false
		}
		level = approaching
		if !date.After(now.Truncate(24*time.Hour).AddDate(0, 0, 7)) {
			level = finalWeek
		}
		text += fmt.Sprintf(" Support for build %d may end starting %s UTC.", a.Installed, a.EarliestRetirement)
	}
	return level, text + " Download the update at " + protocolv1.ClientDownloadURL, true
}

func (times noticeTimes) recent(level urgency, now time.Time) bool {
	interval := 24 * time.Hour
	if level == optional {
		interval *= 7
	}
	for _, last := range times[level:] {
		if !last.IsZero() && now.Sub(last) < interval {
			return true
		}
	}
	return false
}

func (n *ClientNotices) due(level urgency, now time.Time) bool {
	if n.shown.recent(level, now) {
		return false
	}
	startup := level == finalWeek && n.shown[finalWeek].IsZero()
	allowed := n.claim(level, now, startup)
	if allowed {
		n.shown[level] = now
	}
	return allowed
}
