// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"time"

	"github.com/fortunnels/client/internal/config"
	"github.com/fortunnels/client/internal/serverorigin"
)

// csrfCookieName matches internal/security/csrf.go (double-submit cookie).
const csrfCookieName = "csrf_token"

// SetupAuthentication configures HTTP client and authentication for tunnel creation.
// Returns (httpClient, bearerToken, csrfToken, error). csrfToken is set after login/password
// when the server issues a csrf_token cookie (needed for session POST/DELETE when CSRF is enabled).
//
// Precedence: explicit --token flag, then --login + password, then config/env token, else guest.
func SetupAuthentication(cfg *config.Config) (httpClient *http.Client, bearerToken, csrfToken string, err error) {
	var direct *http.Client
	if cfg.RuntimeServerSelected {
		direct = &http.Client{CheckRedirect: serverorigin.CheckRedirect}
	}
	if cfg.TokenFlagProvided && strings.TrimSpace(cfg.Token) != "" {
		return direct, strings.TrimSpace(cfg.Token), "", nil
	}
	if strings.TrimSpace(cfg.Login) != "" && strings.TrimSpace(cfg.Password) != "" {
		jar, err := cookiejar.New(nil)
		if err != nil {
			return nil, "", "", fmt.Errorf("create cookie jar: %w", err)
		}
		httpClient := &http.Client{Timeout: 10 * time.Second, Jar: jar}
		if direct != nil {
			httpClient.CheckRedirect = direct.CheckRedirect
		}
		if err := loginLocal(httpClient, cfg.ServerURL, cfg.Login, cfg.Password); err != nil {
			return nil, "", "", fmt.Errorf("login failed: %w", err)
		}
		if err := bootstrapCSRFCookie(httpClient, cfg.ServerURL); err != nil {
			return nil, "", "", err
		}
		csrf := csrfTokenFromJar(httpClient, cfg.ServerURL)
		if csrf == "" {
			log.Printf("[WARN] csrf bootstrap: csrf_token cookie not set (server may have CSRF disabled)")
		}
		return httpClient, "", csrf, nil
	}
	if strings.TrimSpace(cfg.Token) != "" {
		token := strings.TrimSpace(cfg.Token)
		if err := validateConfigAuthtoken(token, cfg.TokenFromConfigFile); err != nil {
			return nil, "", "", err
		}
		return direct, token, "", nil
	}
	return direct, "", "", nil
}

// loginLocal performs POST /auth/login-local and stores cookie in provided http.Client jar
func loginLocal(client *http.Client, serverURL, login, password string) error {
	payload := map[string]string{"login": login, "password": password}
	b, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal login payload: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "POST", serverURL+"/auth/login-local", bytes.NewBuffer(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if requestErr := serverorigin.RedactRedirectError(err, client.CheckRedirect != nil); requestErr != nil {
		return requestErr
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("login failed: HTTP %d", resp.StatusCode)
	}
	return nil
}

// bootstrapCSRFCookie performs a safe GET so the server can set csrf_token (CSRF middleware on GET).
func bootstrapCSRFCookie(client *http.Client, serverURL string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := sessionInfoRequest(ctx, serverURL)
	if err != nil {
		return fmt.Errorf("csrf bootstrap: %w", err)
	}
	resp, err := client.Do(req)
	if requestErr := serverorigin.RedactRedirectError(err, client.CheckRedirect != nil); requestErr != nil {
		return fmt.Errorf("csrf bootstrap: %w", requestErr)
	}
	defer resp.Body.Close()
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		return fmt.Errorf("csrf bootstrap: drain body: %w", err)
	}
	if resp.StatusCode >= http.StatusInternalServerError {
		return fmt.Errorf("csrf bootstrap: server returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func sessionInfoRequest(ctx context.Context, serverURL string) (*http.Request, error) {
	return http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(serverURL, "/")+"/auth/me", http.NoBody)
}

func csrfTokenFromJar(client *http.Client, serverURL string) string {
	if client == nil || client.Jar == nil {
		return ""
	}
	u, err := url.Parse(serverURL)
	if err != nil {
		return ""
	}
	if u.Path == "" {
		u.Path = "/"
	}
	for _, c := range client.Jar.Cookies(u) {
		if c.Name == csrfCookieName && c.Value != "" {
			return c.Value
		}
	}
	return ""
}
