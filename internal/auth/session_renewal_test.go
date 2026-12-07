// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package auth

import (
	"context"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const renewalOrigin = "https://server.example"

type renewalTransport func(*http.Request) (*http.Response, error)

func (transport renewalTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return transport(req)
}

func renewalResponse(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}
}

func TestSessionRenewalReusesCookie(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		jar, err := cookiejar.New(nil)
		require.NoError(t, err)
		origin, err := url.Parse(renewalOrigin)
		require.NoError(t, err)
		jar.SetCookies(origin, []*http.Cookie{{Name: "session", Value: "original", Path: "/", Expires: time.Now().Add(8 * time.Hour)}})

		var touches int
		client := &http.Client{Jar: jar, Transport: renewalTransport(func(req *http.Request) (*http.Response, error) {
			cookie, cookieErr := req.Cookie("session")
			if cookieErr != nil {
				return nil, cookieErr
			}
			if cookie.Value != "original" {
				return renewalResponse(http.StatusUnauthorized, ""), nil
			}
			resp := renewalResponse(http.StatusOK, `{"authenticated":true}`)
			if req.URL.Path == "/base/auth/me" {
				touches++
				assert.Equal(t, http.MethodGet, req.Method)
				assert.Equal(t, origin.Host, req.URL.Host)
				refreshed := http.Cookie{Name: "session", Value: "original", Path: "/", Expires: time.Now().Add(8 * time.Hour)}
				resp.Header.Add("Set-Cookie", refreshed.String())
			}
			return resp, nil
		})}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go RunSessionRenewal(ctx, client, renewalOrigin+"/base/")
		<-time.After(8*time.Hour + 30*time.Second)
		synctest.Wait()

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, renewalOrigin+"/base/api/tunnels?id=original", http.NoBody)
		require.NoError(t, err)
		resp, err := client.Do(req)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		require.Equal(t, http.StatusOK, resp.StatusCode)
		require.Equal(t, 1153, touches)
	})
}

func TestSessionRenewalRejectsRedirect(t *testing.T) {
	for _, destination := range []string{"https://sibling.example/auth/me", renewalOrigin + "/another-path", "http://server.example/auth/me"} {
		t.Run(destination, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var requests []string
				client := &http.Client{Transport: renewalTransport(func(req *http.Request) (*http.Response, error) {
					requests = append(requests, req.URL.String())
					resp := renewalResponse(http.StatusOK, `{"authenticated":true}`)
					if req.URL.String() == renewalOrigin+"/auth/me" {
						resp.StatusCode = http.StatusFound
						resp.Header.Set("Location", destination)
					}
					return resp, nil
				})}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				go RunSessionRenewal(ctx, client, renewalOrigin)
				<-time.After(25 * time.Second)
				synctest.Wait()
				require.Equal(t, []string{renewalOrigin + "/auth/me"}, requests)
				require.Nil(t, client.CheckRedirect)
			})
		})
	}
}

func TestSessionRenewalRetriesOnNextTick(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		var attempts []time.Duration
		var timeoutErr error
		client := &http.Client{Transport: renewalTransport(func(req *http.Request) (*http.Response, error) {
			attempts = append(attempts, time.Since(start))
			switch len(attempts) {
			case 1:
				<-req.Context().Done()
				timeoutErr = req.Context().Err()
				assert.Equal(t, 35*time.Second, time.Since(start))
				return nil, req.Context().Err()
			case 2:
				return renewalResponse(http.StatusServiceUnavailable, ""), nil
			case 3:
				return renewalResponse(http.StatusOK, `{"authenticated":false}`), nil
			default:
				return renewalResponse(http.StatusOK, `{"authenticated":true}`), nil
			}
		})}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go RunSessionRenewal(ctx, client, renewalOrigin)
		<-time.After(111 * time.Second)
		synctest.Wait()
		require.ErrorIs(t, timeoutErr, context.DeadlineExceeded)
		require.Equal(t, []time.Duration{25 * time.Second, 60 * time.Second, 85 * time.Second, 110 * time.Second}, attempts)
	})
}

func TestSessionRenewalStopsWithContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls int
		var requestErr error
		client := &http.Client{Transport: renewalTransport(func(req *http.Request) (*http.Response, error) {
			calls++
			<-req.Context().Done()
			requestErr = req.Context().Err()
			return nil, requestErr
		})}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan struct{})
		go func() {
			defer close(done)
			RunSessionRenewal(ctx, client, renewalOrigin)
		}()
		<-time.After(25 * time.Second)
		synctest.Wait()
		cancel()
		synctest.Wait()
		select {
		case <-done:
		default:
			t.Fatal("renewal did not stop after cancellation")
		}
		require.ErrorIs(t, requestErr, context.Canceled)
		<-time.After(2 * time.Minute)
		require.Equal(t, 1, calls)
	})
}

func TestTouchSessionRequiresBoundedAuthenticatedResponse(t *testing.T) {
	for _, tc := range []struct {
		body string
		want bool
	}{
		{`{"authenticated":true,"user":{"login":"alice"}}`, true},
		{`{"authenticated":false}`, false},
		{`{"authenticated":true}bad`, false},
		{`{"authenticated":true}` + strings.Repeat(" ", 65536), false},
	} {
		client := &http.Client{Transport: renewalTransport(func(*http.Request) (*http.Response, error) {
			return renewalResponse(http.StatusOK, tc.body), nil
		})}
		require.Equal(t, tc.want, touchSession(t.Context(), client, renewalOrigin))
	}
}

// thresholdSession models the store's minimum expiry advance and the cookie's
// whole-second wire format. Status requests read the same session without extending it.
type thresholdSession struct {
	mu           sync.Mutex
	expires      time.Time
	probes       int
	subthreshold int
	advances     []time.Time
}

func (s *thresholdSession) cookie() *http.Cookie {
	return &http.Cookie{Name: "session", Value: "original", Path: "/", Expires: s.expires.UTC()}
}

func (s *thresholdSession) RoundTrip(req *http.Request) (*http.Response, error) {
	isProbe := req.URL.Path == "/auth/me"
	if isProbe {
		s.probes++
		switch s.probes {
		case 1:
			<-time.After(500 * time.Millisecond)
		case 5:
			<-time.After(4 * time.Second)
		}
	}
	s.mu.Lock()
	resp := s.respond(req, isProbe)
	s.mu.Unlock()
	if isProbe && s.probes == 4 {
		<-time.After(3 * time.Second)
	}
	return resp, nil
}

func (s *thresholdSession) respond(req *http.Request, isProbe bool) *http.Response {
	now := time.Now()
	cookie, err := req.Cookie("session")
	if err != nil || cookie.Value != "original" || !now.Before(s.expires) {
		return renewalResponse(http.StatusUnauthorized, `{"authenticated":false}`)
	}
	resp := renewalResponse(http.StatusOK, `{"authenticated":true}`)
	if isProbe {
		next := now.Add(2 * time.Minute)
		if next.Sub(s.expires) >= time.Minute {
			s.expires = next
			s.advances = append(s.advances, next)
		} else {
			s.subthreshold++
		}
		resp.Header.Set("Set-Cookie", s.cookie().String())
	}
	return resp
}

func TestSessionRenewalSurvivesTwoMinuteIdleThreshold(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		initialExpiry := start.Add(2 * time.Minute)
		server := &thresholdSession{expires: initialExpiry}
		jar, err := cookiejar.New(nil)
		require.NoError(t, err)
		origin, err := url.Parse(renewalOrigin)
		require.NoError(t, err)
		initial := renewalResponse(http.StatusOK, "")
		initial.Header.Set("Set-Cookie", server.cookie().String())
		jar.SetCookies(origin, initial.Cookies())
		require.NoError(t, initial.Body.Close())
		client := &http.Client{Jar: jar, Transport: server}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan struct{})
		go func() {
			defer close(done)
			RunSessionRenewal(ctx, client, renewalOrigin)
		}()

		readbacks := []time.Duration{121 * time.Second, 200 * time.Second, 300 * time.Second}
		for _, offset := range readbacks {
			<-time.After(time.Until(start.Add(offset)))
			req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, renewalOrigin+"/api/tunnels?id=original", http.NoBody)
			require.NoError(t, reqErr)
			resp, reqErr := client.Do(req)
			require.NoError(t, reqErr)
			require.NoError(t, resp.Body.Close())
			require.Equal(t, http.StatusOK, resp.StatusCode, "status readback at %s", offset)
		}
		cancel()
		<-done
		require.Positive(t, server.subthreshold)
		require.GreaterOrEqual(t, len(server.advances), 3)
		previous := initialExpiry
		for i, expiry := range server.advances {
			arrival := expiry.Add(-2 * time.Minute)
			require.True(t, arrival.Before(previous.Truncate(time.Second)), "touch %d arrived after cookie expiry", i+1)
			require.GreaterOrEqual(t, expiry.Sub(previous), time.Minute)
			previous = expiry
		}
		deadlines := []time.Time{initialExpiry, server.advances[0], server.advances[1]}
		for i, expiry := range deadlines {
			require.True(t, start.Add(readbacks[i]).After(expiry.Truncate(time.Second)))
		}
	})
}
