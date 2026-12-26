package web_test

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dolonet/mtg-multi/web"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	firstHost  = "one.example.com"
	secondHost = "two.example.com"
)

func setupHosts(t *testing.T, secrets map[string][]byte) *web.Server {
	t.Helper()

	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "index.html"), []byte(decoyBody), 0o600))

	srv, _, err := web.SetupWithExtraHosts(web.Settings{
		BindTo:   "127.0.0.1:18080",
		Host:     firstHost,
		DecoyDir: dir,
	}, []string{" Two.Example.com "}, secrets, func(*web.Stream) {})
	require.NoError(t, err)
	t.Cleanup(srv.Close)

	return srv
}

// bridgeFor opens the page of host with the link issued for linkHost.
func bridgeFor(t *testing.T, srv *web.Server, host, linkHost string, secret []byte) *httptest.ResponseRecorder {
	t.Helper()

	capability, err := web.DeriveCapability(web.ClientSecret(secret, web.SecretModeDD), linkHost)
	require.NoError(t, err)

	r := bridgeRequest(web.Profile{Capability: capability})
	r.Host = host

	return do(srv, r)
}

// Every domain serves the same users, each with its own link: the capability
// is derived from the domain, so a link works only on the domain it names.
func TestSetupExtraHosts(t *testing.T) {
	secret := []byte(testSecret)
	srv := setupHosts(t, map[string][]byte{"alice": secret})

	for _, host := range []string{firstHost, secondHost} {
		rec := bridgeFor(t, srv, host, host, secret)
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Contains(t, rec.Header().Get("Content-Security-Policy"), "sandbox", host)
	}

	assert.Equal(t, decoyBody, bridgeFor(t, srv, secondHost, firstHost, secret).Body.String())
	assert.Equal(t, http.StatusNotFound, bridgeFor(t, srv, "three.example.com", firstHost, secret).Code)
}

// A reload updates the users of every domain, not only of the first one.
func TestReloadExtraHosts(t *testing.T) {
	alice, bob := []byte(testSecret), []byte("fedcba9876543210")
	srv := setupHosts(t, map[string][]byte{"alice": alice})

	update, err := srv.PrepareSecrets(map[string][]byte{"bob": bob})
	require.NoError(t, err)
	assert.Equal(t, 0, update.Apply().DroppedPending)

	for _, host := range []string{firstHost, secondHost} {
		assert.Equal(t, decoyBody, bridgeFor(t, srv, host, host, alice).Body.String(), host)
		assert.Contains(t, bridgeFor(t, srv, host, host, bob).Header().Get("Content-Security-Policy"), "sandbox", host)
	}
}

func TestSetupRejectsBadExtraHosts(t *testing.T) {
	for name, hosts := range map[string][]string{
		"empty":        {""},
		"same as host": {"ONE.example.com"},
		"repeated":     {secondHost, secondHost},
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := web.SetupWithExtraHosts(web.Settings{
				BindTo: "127.0.0.1:18080",
				Host:   firstHost,
			}, hosts, map[string][]byte{"alice": []byte(testSecret)}, func(*web.Stream) {})
			assert.Error(t, err)
		})
	}
}

func TestExtraHostsShareSessionLimit(t *testing.T) {
	srv, _, err := web.SetupWithExtraHosts(web.Settings{
		BindTo: "127.0.0.1:18080", Host: firstHost, MaxSessionsPerUser: 1,
	}, []string{secondHost}, map[string][]byte{"alice": []byte(testSecret)}, func(*web.Stream) {})
	require.NoError(t, err)
	t.Cleanup(srv.Close)
	for _, host := range []string{firstHost, secondHost} {
		rec := bridgeFor(t, srv, host, host, []byte(testSecret))
		_, tail, ok := strings.Cut(rec.Body.String(), "const TOKEN = '")
		require.True(t, ok)
		token, _, ok := strings.Cut(tail, "'")
		require.True(t, ok)
		r := carrierRequest("/api/v1/session", token, web.Encode(web.FrameHello, 0, []byte{1}))
		r.Host = host
		reply := do(srv, r)
		frames, err := web.ParseAll(reply.Body.Bytes(), web.DefaultLimits())
		require.NoError(t, err)
		require.Len(t, frames, 1)
		require.Equal(t, web.FrameWelcome, frames[0].Type)
		require.Equal(t, 1, srv.SessionCount())
	}
}
