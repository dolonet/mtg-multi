package mtglib

import (
	"encoding/json"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Check the wire response, including which fields are omitted, and the digest
// of the actual set after a refusal, a change and a successful no-op.
func TestServeHTTPReload(t *testing.T) {
	t.Parallel()

	initial := map[string]Secret{"alice": GenerateSecret("example.com")}
	proxy := newUpdateTestProxy(initial)
	before := proxy.secretSet.Load().digest()
	proxy.stats.SetSecretsDigest(before)

	check := func(digest, reload string) {
		t.Helper()

		var fields map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(readStats(t, proxy.stats), &fields))
		var current string
		require.NoError(t, json.Unmarshal(fields["secrets_sha256"], &current))
		assert.Equal(t, digest, current)

		if reload == "" {
			assert.NotContains(t, fields, "reload")
			return
		}

		assert.JSONEq(t, reload, string(fields["reload"]))
	}

	check(before, "")
	proxy.RecordReload(ReloadReadError)
	check(before, `{"attempts":1,"last_ok":false,"last_error_stage":"read_config"}`)

	_, err := proxy.UpdateSecrets(nil)
	require.ErrorIs(t, err, ErrSecretEmpty)
	proxy.RecordReload(ReloadApplyError)
	check(before, `{"attempts":2,"last_ok":false,"last_error_stage":"apply"}`)

	changed := map[string]Secret{"alice": GenerateSecret("example.com")}
	_, err = proxy.UpdateSecrets(changed)
	require.NoError(t, err)
	after := newSecretSet(changed).digest()
	require.NotEqual(t, before, after)
	proxy.RecordReload(ReloadOK)
	check(after, `{"attempts":3,"last_ok":true}`)

	_, err = proxy.UpdateSecrets(changed)
	require.NoError(t, err)
	proxy.RecordReload(ReloadOK)
	check(after, `{"attempts":4,"last_ok":true}`)

	proxy.RecordReload(ReloadReadError)
	check(after, `{"attempts":5,"last_ok":false,"last_error_stage":"read_config"}`)
}

func TestConcurrentReloadStats(t *testing.T) {
	t.Parallel()

	proxy := &Proxy{stats: NewProxyStats()}
	var writers sync.WaitGroup

	for range 2 {
		writers.Go(func() {
			for range 100 {
				proxy.RecordReload(ReloadOK)
				proxy.RecordReload(ReloadApplyError)
			}
		})
	}

	for range 50 {
		var resp StatsResponse
		require.NoError(t, json.Unmarshal(readStats(t, proxy.stats), &resp))
		if r := resp.Reload; r != nil {
			assert.Equal(t, r.LastOK, r.LastErrorStage == "")
		}
	}

	writers.Wait()

	var final StatsResponse
	require.NoError(t, json.Unmarshal(readStats(t, proxy.stats), &final))
	assert.Equal(t, &ReloadJSON{Attempts: 400, LastErrorStage: "apply"}, final.Reload)
}
