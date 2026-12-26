package cli

import (
	"errors"
	"testing"

	"github.com/dolonet/mtg-multi/internal/config"
	"github.com/dolonet/mtg-multi/logger"
	"github.com/dolonet/mtg-multi/mtglib"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Every attempt reports exactly one outcome, even when WEB refuses a set
// before it reaches the proxy.
func TestReloadSecretsRecordsOutcome(t *testing.T) {
	t.Parallel()

	alice := mtglib.GenerateSecret("example.com")
	log := logger.NewNoopLogger()
	proxy := &fakeSecretsUpdater{}
	srv := newReloadWebServer(t, map[string]mtglib.Secret{"alice": alice})
	updater := reloadWithWeb{proxy: proxy, web: srv, logger: log}

	_, err := reloadSecrets(func() (*config.Config, error) {
		return nil, errors.New("cannot parse config")
	}, updater, log)
	require.Error(t, err)
	assert.Zero(t, proxy.callCount())

	_, err = reloadSecrets(func() (*config.Config, error) {
		return &config.Config{Secrets: map[string]mtglib.Secret{"alice": alice, "twin": alice}}, nil
	}, updater, log)
	require.Error(t, err)
	assert.Zero(t, proxy.callCount())

	valid := func() (*config.Config, error) {
		return &config.Config{Secrets: map[string]mtglib.Secret{"alice": alice}}, nil
	}
	proxy.err = mtglib.ErrSecretEmpty
	_, err = reloadSecrets(valid, proxy, log)
	require.ErrorIs(t, err, mtglib.ErrSecretEmpty)
	proxy.err = nil

	_, err = reloadSecrets(valid, updater, log)
	require.NoError(t, err)
	assert.Equal(t, []mtglib.ReloadResult{
		mtglib.ReloadReadError, mtglib.ReloadApplyError, mtglib.ReloadApplyError, mtglib.ReloadOK,
	}, proxy.results)
}
