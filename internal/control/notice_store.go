// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package control

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

const windowsOS = "windows"

// openNoticeDirectory pins the private directory before opening any entry.
// Reject a symlink or a replacement between the directory check and the open.
func openNoticeDirectory(dir string) *os.Root {
	if os.MkdirAll(dir, 0o700) != nil {
		return nil
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || (runtime.GOOS != windowsOS && info.Mode().Perm()&0o077 != 0) {
		return nil
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil
	}
	opened, err := root.Stat(".")
	if err != nil || !os.SameFile(info, opened) {
		_ = root.Close()
		return nil
	}
	return root
}

// claim serializes startup checks against other processes. If local storage is
// unavailable the in-memory cooldown still applies. Never wait for another
// process on the control path.
func (n *ClientNotices) claim(level urgency, now time.Time, startup bool) bool {
	if n.path == "" {
		return true
	}
	root := openNoticeDirectory(filepath.Dir(n.path))
	if root == nil {
		return true
	}
	defer root.Close()
	name := filepath.Base(n.path)
	lock := name + ".lock"
	if err := root.Mkdir(lock, 0o700); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return true
		}
		// A killed process may leave an empty lock directory. A later exchange
		// recovers it without waiting or removing the notice history.
		if info, statErr := root.Lstat(lock); statErr == nil && info.IsDir() && time.Since(info.ModTime()) > time.Minute {
			n.removeNoticeEntry(root, lock)
		}
		return startup
	}
	defer n.removeNoticeEntry(root, lock)
	times := readNoticeTimes(root, name)
	if !startup && times.recent(level, now) {
		return false
	}
	times[level] = now
	n.writeNoticeTimes(root, name, times)
	return true
}

func readNoticeTimes(root *os.Root, name string) noticeTimes {
	info, err := root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 1024 {
		return noticeTimes{}
	}
	f, err := root.Open(name)
	if err != nil {
		return noticeTimes{}
	}
	defer f.Close()
	var times noticeTimes
	data, err := io.ReadAll(io.LimitReader(f, 1025))
	if err != nil || json.Unmarshal(data, &times) != nil {
		return noticeTimes{}
	}
	return times
}

func (n *ClientNotices) writeNoticeTimes(root *os.Root, name string, times noticeTimes) {
	temp := ".notice-" + rand.Text()
	f, err := root.OpenFile(temp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}

	err = json.NewEncoder(f).Encode(times)
	if closeErr := f.Close(); err != nil || closeErr != nil || root.Rename(temp, name) != nil {
		n.removeNoticeEntry(root, temp)
	}
}

// A failed cleanup makes the store unreliable for the current process. Keep
// its in-memory cooldown and let the next startup retry the private store.
func (n *ClientNotices) removeNoticeEntry(root *os.Root, name string) {
	if err := root.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
		n.path = ""
	}
}
