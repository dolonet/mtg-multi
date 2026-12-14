package web_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dolonet/mtg-multi/web"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// runBridgePage runs the real page script under node against srv through a
// front that stands for the network: fault decides the fate of every carrier
// request. It returns the state of the page and the data echoed to it.
func runBridgePage(
	t *testing.T,
	srv *web.Server,
	profile web.Profile,
	messages int,
	fault func(n int64, w http.ResponseWriter, r *http.Request) bool,
) (string, string) {
	t.Helper()

	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}

	var requests atomic.Int64

	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Host = testHost

		if !fault(requests.Add(1), w, r) {
			srv.ServeHTTP(w, r)
		}
	}))
	t.Cleanup(front.Close)

	token := issueToken(t, srv, profile)

	source, err := os.ReadFile(filepath.Join("bridge", "runtime.js"))
	require.NoError(t, err)

	page := strings.ReplaceAll(string(source), "__TOKEN__", token)
	page = strings.ReplaceAll(page, "__REPORT__", "() => {}")
	script := filepath.Join(t.TempDir(), "page.js")
	require.NoError(t, os.WriteFile(script, []byte(page), 0o600))

	types, err := json.Marshal(map[string]int{
		"hello": int(web.FrameHello), "welcome": int(web.FrameWelcome),
		"open": int(web.FrameOpen), "data": int(web.FrameData),
	})
	require.NoError(t, err)

	cmd := exec.Command(node, filepath.Join("testdata", "bridge_page.cjs"), //nolint: gosec
		script, front.URL, fmt.Sprint(messages))
	cmd.Env = append(os.Environ(), "FRAME_TYPES="+string(types))
	cmd.Stderr = os.Stderr

	out, err := cmd.Output()
	require.NoError(t, err)

	var result struct {
		State string `json:"state"`
		Data  string `json:"data"`
	}

	require.NoError(t, json.Unmarshal(out, &result))

	return result.State, result.Data
}

// hangUp closes the client connection without an answer.
func hangUp(w http.ResponseWriter) {
	if conn, _, err := http.NewResponseController(w).Hijack(); err == nil {
		conn.Close() //nolint: errcheck
	}
}

func echo(stream *web.Stream) {
	defer stream.Close() //nolint: errcheck

	_, _ = io.Copy(stream, stream)
}

func messagesText(count int) string {
	var text strings.Builder

	for i := range count {
		fmt.Fprintf(&text, "message %d;", i)
	}

	return text.String()
}

// The page and the server keep the session over a network that breaks every
// other request in turn: before it reaches the server, after the server has
// handled it, or with an error of the reverse proxy. Nothing is lost and
// nothing arrives twice.
func TestBridgePageSurvivesBrokenRequests(t *testing.T) {
	const messages = 150

	srv, profile := newTestServer(t, echo)

	state, data := runBridgePage(t, srv, profile, messages,
		func(n int64, w http.ResponseWriter, r *http.Request) bool {
			switch n % 6 {
			case 1: // the request never reaches the server
				hangUp(w)
			case 3: // the server has handled it, the answer is lost
				srv.ServeHTTP(httptest.NewRecorder(), r)
				hangUp(w)
			case 5:
				w.WriteHeader(http.StatusBadGateway)
			default:
				return false
			}

			return true
		})

	assert.Equal(t, "done", state)
	assert.Equal(t, messagesText(messages), data)
	assert.Equal(t, 1, srv.SessionCount())
}

// Retries are bounded, and an answer that is not ours is final.
func TestBridgePageGivesUp(t *testing.T) {
	for name, c := range map[string]struct {
		answer func(w http.ResponseWriter)
		most   int64
	}{
		"dead network": {answer: hangUp, most: 8},
		"decoy":        {answer: func(w http.ResponseWriter) { stubDecoy{}.ServeHTTP(w, nil) }, most: 1},
		"not found":    {answer: func(w http.ResponseWriter) { w.WriteHeader(http.StatusNotFound) }, most: 1},
	} {
		t.Run(name, func(t *testing.T) {
			var last atomic.Int64

			srv, profile := newTestServer(t, echo)
			start := time.Now()

			state, _ := runBridgePage(t, srv, profile, 1, func(n int64, w http.ResponseWriter, _ *http.Request) bool {
				last.Store(n)
				c.answer(w)

				return true
			})

			assert.Equal(t, "closed", state)
			assert.LessOrEqual(t, last.Load(), c.most)
			assert.Less(t, time.Since(start), 10*time.Second)
		})
	}
}
