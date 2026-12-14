package web

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"strconv"
	"time"
)

// Retries of the carrier requests.
//
// A mobile client changes networks and a reverse proxy gets reloaded: one
// broken request must not cost the user the whole session. After a failure
// the page cannot know whether the server has handled the request, so it
// simply sends the same request again, and the numbers below make that safe.
//
//   - /up carries headerUpSeq, the number of the batch: 1, 2, 3 and so on. The
//     server remembers the last batch applied in full and how many frames of
//     the next one it has applied, so a repeated batch continues from the
//     frame the broken request stopped at.
//   - /down carries headerDownAck, the number of the last batch the page has
//     received (0 at first), and the response carries headerDownSeq, the
//     number of the batch in it. The server keeps the batch until it is
//     acknowledged and sends it again if the page asks again. A response
//     without frames repeats the acknowledged number.
//   - /session may be repeated until the first /up or /down of the session.
//
// A request that should be repeated gets 503, and everything else that goes
// wrong is final.
const (
	headerUpSeq   = "X-Up-Seq"
	headerDownAck = "X-Down-Ack"
	headerDownSeq = "X-Down-Seq"
)

// Errors of the numbered requests.
var (
	// ErrBadSequence means the client skipped a batch or acknowledged one
	// that was never sent: its state cannot be trusted.
	ErrBadSequence = errors.New("web: batch number out of sequence")
	// ErrInterrupted means the request broke off before its end. The session
	// is intact, and the client may send the same request again.
	ErrInterrupted = errors.New("web: request was interrupted")
	// ErrSuperseded means a newer /down has taken the place of this one, or
	// this one is a late copy of a request answered long ago.
	ErrSuperseded = errors.New("web: superseded by a newer request")
)

// sequenceNumber parses a batch number from a header in its canonical form.
func sequenceNumber(r *http.Request, header string) (uint64, bool) {
	values := r.Header.Values(header)
	if len(values) != 1 {
		return 0, false
	}

	number, err := strconv.ParseUint(values[0], 10, 53) // exact in JavaScript

	return number, err == nil && strconv.FormatUint(number, 10) == values[0]
}

// writeRetry asks the page to repeat the request.
func writeRetry(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusServiceUnavailable)
}

// bodyReader tells a body that broke off in transit from a malformed one: the
// frame reader reports both as a truncated frame.
type bodyReader struct {
	io.Reader

	broken bool
}

func (b *bodyReader) Read(p []byte) (int, error) {
	n, err := b.Reader.Read(p)

	var tooLarge *http.MaxBytesError
	if err != nil && !errors.Is(err, io.EOF) && !errors.As(err, &tooLarge) {
		b.broken = true
	}

	return n, err
}

// Accept reads the /up body number seq frame by frame and applies the frames.
// The caller runs one Accept at a time.
//
// A malformed frame means the client does not speak our protocol, and the
// error tears the whole session down: continuing to parse a stream whose sync
// we are not sure about is more dangerous than dropping it. Frames for streams
// that are already gone are not an error (see deliverData).
//
// ErrInterrupted is the only error the session survives. Frames applied by
// then are counted, and the same batch sent again skips them.
func (s *Session) Accept(ctx context.Context, seq uint64, body io.Reader) error {
	s.mu.Lock()

	if s.closed {
		s.mu.Unlock()

		return ErrSessionClosed
	}

	s.touch()
	s.used = true
	s.mu.Unlock()

	switch {
	case seq <= s.upSeq:
		// The batch is applied already, only the answer was lost. The body is
		// read to the end so that the connection stays usable.
		if _, err := io.Copy(io.Discard, body); err != nil {
			return ErrInterrupted
		}

		return nil
	case seq != s.upSeq+1:
		return ErrBadSequence
	}

	tracked := &bodyReader{Reader: body}
	reader := NewFrameReader(tracked, s.cfg.Limits)

	for count := 0; ; count++ {
		frame, err := reader.Next()

		switch {
		case err != nil && tracked.broken:
			return ErrInterrupted
		case errors.Is(err, io.EOF) && count == 0:
			return ErrEmptyBatch
		case errors.Is(err, io.EOF) && count < s.upFrames:
			return ErrBadSequence // not the batch we have seen the start of
		case errors.Is(err, io.EOF):
			s.upSeq = seq
			s.upFrames = 0

			return nil
		case err != nil:
			return err
		}

		if err := ValidateClientShape(frame); err != nil {
			return err
		}

		if count < s.upFrames {
			continue
		}

		if err := s.applyFrame(ctx, frame); err != nil {
			return err
		}

		s.upFrames++
	}
}

// Batch is the answer to one /down.
type Batch struct {
	// Seq is the number of the batch, or the acknowledged one again if there
	// are no frames.
	Seq uint64
	// Frames must not be modified: the session keeps them until the client
	// acknowledges the batch.
	Frames []byte

	poll uint64
}

// Drain acknowledges the batch number ack and takes the queued frames as the
// next one. If the queue is empty, it waits until wait elapses. This is the
// long poll: without it the client would hammer the server for nothing.
//
// The batch after ack may have been taken already, and then its answer was
// lost: the same batch is returned again.
//
// The newest Drain wins and ends the previous one with ErrSuperseded: after a
// failure the client asks again, while its broken request may still hang in
// the reverse proxy. If ctx is cancelled (the client went away, nginx dropped
// the request), Drain returns ErrInterrupted and leaves the queue as is. The
// returned Batch is valid for Detach even with an error.
func (s *Session) Drain(ctx context.Context, ack uint64, wait time.Duration) (Batch, error) {
	deadline := time.Now().Add(wait)

	s.mu.Lock()
	defer s.mu.Unlock()

	switch {
	case s.closed:
		return Batch{}, ErrSessionClosed
	case ack > s.downSeq:
		return Batch{}, ErrBadSequence
	case ack < s.downSeq && (s.unacked == nil || ack+1 != s.downSeq):
		return Batch{}, ErrSuperseded
	}

	s.touch()
	s.used = true
	s.poll++
	s.changed.notify() // the previous poll, if any, ends

	batch := Batch{Seq: s.downSeq, poll: s.poll}

	if ack < s.downSeq {
		batch.Frames = s.unacked

		return batch, nil
	}

	s.unacked = nil

	for {
		switch {
		case s.closed:
			return batch, ErrSessionClosed
		case s.poll != batch.poll:
			return batch, ErrSuperseded
		case ctx.Err() != nil:
			return batch, ErrInterrupted
		}

		s.touch()

		if len(s.outbound) > 0 {
			s.unacked = s.takeOutboundLocked()
			s.downSeq++
			batch.Seq, batch.Frames = s.downSeq, s.unacked

			return batch, nil
		}

		if err := s.waitLocked(deadline, ctx.Done()); errors.Is(err, os.ErrDeadlineExceeded) {
			// A long poll deadline is normal, not an error: return empty.
			return batch, nil
		}
	}
}

func (s *Session) takeOutboundLocked() []byte {
	body := make([]byte, 0, s.outboundBytes)
	for _, frame := range s.outbound {
		body = append(body, frame...)
	}

	s.outbound = s.outbound[:0]
	s.outboundBytes = 0
	s.changed.notify() // room for waiting writers

	return body
}

// Detach records that the client went away during the poll that returned
// batch. It returns false if a newer poll has replaced that one.
func (s *Session) Detach(batch Batch) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed || s.poll != batch.poll {
		return false
	}

	s.detached = batch.poll

	return true
}

// Detached reports whether the client went away and has not come back yet.
func (s *Session) Detached() bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.detached != 0 && s.detached == s.poll
}

// Used reports whether the client has sent anything after the HELLO.
func (s *Session) Used() bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.used
}
