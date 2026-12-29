package mtglib

import (
	"bytes"
	"io"
	"testing"
	"time"

	"github.com/dolonet/mtg-multi/web"
	"github.com/stretchr/testify/require"
)

func TestWebSessionCloseAfterStreamEOF(t *testing.T) {
	ready := make(chan *streamContext, 1)
	finished := make(chan struct{})
	session := web.NewSession(web.Token{}, web.Profile{User: "test"}, nil, web.DefaultSessionConfig(), func(s *web.Stream) {
		defer close(finished)
		ctx := newStreamContext(t.Context(), NoopLogger{}, s)
		defer ctx.Close()
		ready <- ctx
		<-ctx.Done()
	})
	defer session.Close()
	body := append(web.Encode(web.FrameOpen, 1, nil), web.Encode(web.FrameClose, 1, nil)...)
	require.NoError(t, session.Accept(t.Context(), bytes.NewReader(body)))
	var ctx *streamContext
	select {
	case ctx = <-ready:
	case <-time.After(time.Second):
		t.Fatal("stream not accepted")
	}
	defer ctx.ctxCancel()
	require.NoError(t, ctx.rawConn.SetReadDeadline(time.Now().Add(time.Second)))
	_, err := ctx.rawConn.Read(make([]byte, 1))
	require.ErrorIs(t, err, io.EOF)
	require.NoError(t, ctx.Err(), "a single stream EOF must still allow a reply")
	session.Close()
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("closing the session must release the reverse direction")
	}
	require.Zero(t, session.StreamCount())
}
