package web_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/dolonet/mtg-multi/web"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const carrierType = "application/octet-stream"

// brokenBody gives the data and then fails the way net/http reports a request
// cut in transit.
func brokenBody(data []byte) io.Reader {
	return io.MultiReader(bytes.NewReader(data), errorReader{})
}

type errorReader struct{}

func (errorReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

// collect opens a stream handler that reports everything the stream carried.
func collect() (func(*web.Stream), <-chan string) {
	got := make(chan string, 1)

	return func(stream *web.Stream) {
		data, _ := io.ReadAll(stream)
		got <- string(data)
	}, got
}

func received(t *testing.T, got <-chan string) string {
	t.Helper()

	select {
	case data := <-got:
		return data
	case <-time.After(2 * time.Second):
		t.Fatal("the stream did not end")
	}

	return ""
}

func data(text string) []byte { return web.Encode(web.FrameData, 1, []byte(text)) }

// A batch cut at any byte and sent again reaches the stream exactly once.
func TestAcceptContinuesBrokenBatch(t *testing.T) {
	batch := bytes.Join([][]byte{
		web.Encode(web.FrameOpen, 1, nil), data("one,"), data("two,"), data("three"),
		web.Encode(web.FrameClose, 1, nil),
	}, nil)

	for cut := range len(batch) + 1 {
		handle, got := collect()
		session := newTestSession(t, handle)

		require.ErrorIs(t, session.Accept(context.Background(), 1, brokenBody(batch[:cut])), web.ErrInterrupted)
		require.NoError(t, session.Accept(context.Background(), 1, bytes.NewReader(batch)))
		// The answer was lost too: the batch comes once more.
		require.NoError(t, session.Accept(context.Background(), 1, bytes.NewReader(batch)))

		assert.Equal(t, "one,two,three", received(t, got), "cut at %d", cut)
	}
}

func TestAcceptRejectsBadNumbers(t *testing.T) {
	open := web.Encode(web.FrameOpen, 1, nil)

	t.Run("skipped batch", func(t *testing.T) {
		session := newTestSession(t, nil)
		assert.ErrorIs(t, session.Accept(context.Background(), 2, bytes.NewReader(open)), web.ErrBadSequence)
	})

	t.Run("another batch under the same number", func(t *testing.T) {
		session := newTestSession(t, nil)
		long := append(bytes.Clone(open), data("x")...)

		require.ErrorIs(t, session.Accept(context.Background(), 1, brokenBody(long)), web.ErrInterrupted)
		assert.ErrorIs(t, session.Accept(context.Background(), 1, bytes.NewReader(open)), web.ErrBadSequence)
	})

	// A frame cut inside a body that did arrive in full is malformed, not
	// interrupted.
	t.Run("malformed batch", func(t *testing.T) {
		session := newTestSession(t, nil)
		assert.ErrorIs(t, session.Accept(context.Background(), 1, bytes.NewReader(open[:5])), web.ErrIncomplete)
	})
}

// The batch stays until it is acknowledged, and new frames do not get into a
// repeated one: they go in the next.
func TestDrainRepeatsUnacknowledgedBatch(t *testing.T) {
	replies := make(chan string)

	session := newTestSession(t, func(stream *web.Stream) {
		for reply := range replies {
			_, _ = stream.Write([]byte(reply))
			replies <- ""
		}
	})

	say := func(text string) {
		replies <- text
		<-replies
	}

	ctx := context.Background()
	require.NoError(t, accept(session, web.Encode(web.FrameOpen, 1, nil)))

	say("first")

	first, err := session.Drain(ctx, 0, time.Second)
	require.NoError(t, err)
	assert.Equal(t, uint64(1), first.Seq)
	assert.Equal(t, data("first"), first.Frames)

	say("second")

	again, err := session.Drain(ctx, 0, time.Second)
	require.NoError(t, err)
	assert.Equal(t, uint64(1), again.Seq)
	assert.Equal(t, data("first"), again.Frames)

	second, err := session.Drain(ctx, 1, time.Second)
	require.NoError(t, err)
	assert.Equal(t, uint64(2), second.Seq)
	assert.Equal(t, data("second"), second.Frames)

	// No frames: the number does not move.
	empty, err := session.Drain(ctx, 2, 10*time.Millisecond)
	require.NoError(t, err)
	assert.Equal(t, uint64(2), empty.Seq)
	assert.Empty(t, empty.Frames)

	// A late copy of an old request is refused, a number from the future is
	// an error.
	_, err = session.Drain(ctx, 1, time.Second)
	require.ErrorIs(t, err, web.ErrSuperseded)
	_, err = session.Drain(ctx, 0, time.Second)
	require.ErrorIs(t, err, web.ErrSuperseded)
	_, err = session.Drain(ctx, 3, time.Second)
	require.ErrorIs(t, err, web.ErrBadSequence)

	close(replies)
}

// The page asks again while its broken request still hangs in the reverse
// proxy: the new request is served, the old one ends and may be repeated.
func TestServerNewestDownWins(t *testing.T) {
	srv, profile := newTestServer(t, nil, func(cfg *web.ServerConfig) { cfg.LongPollTimeout = time.Second })
	token := openSession(t, srv, profile)

	first := make(chan *httptest.ResponseRecorder, 1)

	go func() { first <- do(srv, carrierRequest("/api/v1/down", token, nil)) }()

	time.Sleep(200 * time.Millisecond) // the first long poll is waiting by now

	start := time.Now()
	second := do(srv, carrierRequest("/api/v1/down", token, nil))

	assert.Equal(t, carrierType, second.Header().Get("Content-Type"))
	assert.Equal(t, "0", second.Header().Get("X-Down-Seq"))
	assert.GreaterOrEqual(t, time.Since(start), 900*time.Millisecond)
	assert.Equal(t, http.StatusServiceUnavailable, (<-first).Code)
	assert.Equal(t, 1, srv.SessionCount())
}

// cancelledDown makes a long poll whose client goes away.
func cancelledDown(srv *web.Server, token string) {
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	do(srv, carrierRequest("/api/v1/down", token, nil).WithContext(ctx))
}

// A client that went away has ResumeTimeout to come back. If it does not, the
// session is closed: a client that quit must not hold its streams.
func TestServerWaitsForClientToReturn(t *testing.T) {
	srv, profile := newTestServer(t, nil, func(cfg *web.ServerConfig) {
		cfg.ResumeTimeout = 400 * time.Millisecond
	})
	token := openSession(t, srv, profile)

	cancelledDown(srv, token)
	assert.Equal(t, 1, srv.SessionCount())

	for range 3 { // the client is back, for longer than ResumeTimeout
		rec := do(srv, carrierRequest("/api/v1/down", token, nil))
		require.Equal(t, carrierType, rec.Header().Get("Content-Type"))
	}

	assert.Equal(t, 1, srv.SessionCount())

	cancelledDown(srv, token)
	assert.Eventually(t, func() bool { return srv.SessionCount() == 0 }, 2*time.Second, 20*time.Millisecond)
}

// At the per-user cap a session whose client went away gives way before a
// live one, even if the live one has been silent longer.
func TestServerEvictsAbandonedSessionFirst(t *testing.T) {
	srv, profile := newTestServer(t, nil, func(cfg *web.ServerConfig) { cfg.MaxSessionsPerUser = 2 })

	live := openSession(t, srv, profile)
	abandoned := openSession(t, srv, profile)
	cancelledDown(srv, abandoned)

	openSession(t, srv, profile)

	assert.Equal(t, 2, srv.SessionCount())
	assert.True(t, sessionAlive(srv, live))
	assert.False(t, sessionAlive(srv, abandoned))
}

// failingWriter is a connection that breaks while the answer is written.
type failingWriter struct{ *httptest.ResponseRecorder }

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("broken pipe") }

// Frames of an answer that could not be written are not lost.
func TestServerRepeatsAnswerThatFailedToWrite(t *testing.T) {
	srv, profile := newTestServer(t, func(stream *web.Stream) { _, _ = stream.Write([]byte("reply")) })
	token := openSession(t, srv, profile)
	require.Equal(t, http.StatusOK, do(srv, carrierRequest("/api/v1/up", token, web.Encode(web.FrameOpen, 1, nil))).Code)

	srv.ServeHTTP(failingWriter{httptest.NewRecorder()}, carrierRequest("/api/v1/down", token, nil))

	rec := do(srv, carrierRequest("/api/v1/down", token, nil))
	assert.Equal(t, "1", rec.Header().Get("X-Down-Seq"))
	assert.Equal(t, data("reply"), rec.Body.Bytes())
}

// An upload cut in transit is answered with "repeat", and the session lives.
func TestServerAsksToRepeatBrokenUp(t *testing.T) {
	srv, profile := newTestServer(t, nil)
	token := openSession(t, srv, profile)

	broken := carrierRequest("/api/v1/up", token, nil)
	broken.Body = io.NopCloser(brokenBody(web.Encode(web.FrameOpen, 1, nil)))

	assert.Equal(t, http.StatusServiceUnavailable, do(srv, broken).Code)
	assert.Equal(t, 1, srv.SessionCount())

	rec := do(srv, carrierRequest("/api/v1/up", token, web.Encode(web.FrameOpen, 1, nil)))
	assert.Equal(t, carrierType, rec.Header().Get("Content-Type"))
}

// A request without a canonical number is not from our page. A number out of
// sequence is, but its state is broken, and the session ends.
func TestServerChecksNumbers(t *testing.T) {
	open := web.Encode(web.FrameOpen, 1, nil)

	for _, path := range []string{"/api/v1/up", "/api/v1/down"} {
		srv, profile := newTestServer(t, nil)
		token := openSession(t, srv, profile)

		for _, number := range []string{"", "-1", "+1", "01", "1.0", "x", "99999999999999999999"} {
			r := numbered(carrierRequest(path, token, open), number)
			assert.Equal(t, decoyBody, do(srv, r).Body.String(), "%s %q", path, number)
			assert.Equal(t, 1, srv.SessionCount())
		}

		assert.Equal(t, decoyBody, do(srv, numbered(carrierRequest(path, token, nil), "7")).Body.String())
		assert.Equal(t, 0, srv.SessionCount(), path)
	}
}
