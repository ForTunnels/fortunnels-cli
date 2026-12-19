// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSetupAuthentication_ExplicitTokenFlagWinsOverLogin(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatalf("unexpected request to %s", r.URL.Path)
	}))
	t.Cleanup(srv.Close)

	cfg := ClientOptions{
		ServerURL:         srv.URL,
		Token:             "explicit-token",
		TokenFlagProvided: true,
		Login:             "alice",
		Password:          "secret",
	}
	session, err := SetupAuthentication(cfg)
	require.NoError(t, err)
	assert.Nil(t, session.Client)
	assert.Equal(t, "explicit-token", session.Bearer)
	assert.Empty(t, session.CSRF)
}

func TestSetupAuthentication_LoginWinsOverConfigFileToken(t *testing.T) {
	t.Parallel()

	var sawLogin bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/auth/login-local":
			sawLogin = true
			w.WriteHeader(http.StatusOK)
		case "/auth/me":
			w.WriteHeader(http.StatusOK)
		default:
			t.Fatalf("unexpected path %s", r.URL.Path)
		}
	}))
	t.Cleanup(srv.Close)

	cfg := ClientOptions{
		ServerURL:           srv.URL,
		Token:               "ft_from_config_file",
		TokenFromConfigFile: true,
		Login:               "alice",
		Password:            "secret",
	}
	session, err := SetupAuthentication(cfg)
	require.NoError(t, err)
	assert.True(t, sawLogin)
	assert.NotNil(t, session.Client)
	assert.Empty(t, session.Bearer)
}

func TestSetupAuthentication_ConfigFileTokenBearer(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatalf("unexpected request to %s", r.URL.Path)
	}))
	t.Cleanup(srv.Close)

	cfg := ClientOptions{
		ServerURL:           srv.URL,
		Token:               "ft_from_config_file",
		TokenFromConfigFile: true,
	}
	session, err := SetupAuthentication(cfg)
	require.NoError(t, err)
	assert.Nil(t, session.Client)
	assert.Equal(t, "ft_from_config_file", session.Bearer)
	assert.Empty(t, session.CSRF)
}

func TestSetupAuthentication_ConfigFileMalformedJWTFails(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatalf("unexpected request to %s", r.URL.Path)
	}))
	t.Cleanup(srv.Close)

	cfg := ClientOptions{
		ServerURL:           srv.URL,
		Token:               "stale-invalid-token",
		TokenFromConfigFile: true,
	}
	session, err := SetupAuthentication(cfg)
	require.Error(t, err)
	assert.Nil(t, session.Client)
	assert.Empty(t, session.Bearer)
	assert.Empty(t, session.CSRF)
	assert.Contains(t, err.Error(), "fortunnels.yml authtoken is expired or invalid")
}
