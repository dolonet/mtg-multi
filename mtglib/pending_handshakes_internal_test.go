package mtglib

import (
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

var (
	testIPA = net.ParseIP("198.51.100.1")
	testIPB = net.ParseIP("198.51.100.2")
)

func TestPendingHandshakesDisabled(t *testing.T) {
	t.Parallel()

	p := newPendingHandshakes()

	for range 100 {
		release, action, ok := p.acquire(testIPA, 0, false)
		if !ok || release != nil || action != "" {
			t.Fatal("limit 0 must admit without tracking")
		}
	}

	if p.trackedIPs() != 0 {
		t.Fatal("nothing must be tracked with limit 0")
	}
}

func TestPendingHandshakesRejectOverLimitAndRelease(t *testing.T) {
	t.Parallel()

	p := newPendingHandshakes()

	var releases []func()

	for range 3 {
		release, action, ok := p.acquire(testIPA, 3, false)
		if !ok || action != "" {
			t.Fatal("expected admission under the limit")
		}

		releases = append(releases, release)
	}

	if _, action, ok := p.acquire(testIPA, 3, false); ok || action != PendingHandshakeRejected {
		t.Fatal("expected rejection over the limit")
	}

	if p.pendingFor(testIPA) != 3 {
		t.Fatalf("a rejection must not take a slot, pending %d", p.pendingFor(testIPA))
	}

	releases[0]()
	releases[0]() // release is idempotent

	if p.pendingFor(testIPA) != 2 {
		t.Fatalf("expected 2 pending after one release, got %d", p.pendingFor(testIPA))
	}

	if _, _, ok := p.acquire(testIPA, 3, false); !ok {
		t.Fatal("a released slot must be available again")
	}
}

func TestPendingHandshakesAddressesAreIndependent(t *testing.T) {
	t.Parallel()

	p := newPendingHandshakes()

	if _, _, ok := p.acquire(testIPA, 1, false); !ok {
		t.Fatal("first address must be admitted")
	}

	if _, _, ok := p.acquire(testIPA, 1, false); ok {
		t.Fatal("first address must be over the limit")
	}

	if _, _, ok := p.acquire(testIPB, 1, false); !ok {
		t.Fatal("another address must not be affected")
	}

	// IPv4-mapped IPv6 is the same address.
	if _, _, ok := p.acquire(net.ParseIP("::ffff:198.51.100.1"), 1, false); ok {
		t.Fatal("IPv4-mapped form must count as the same address")
	}
}

func TestPendingHandshakesDryRun(t *testing.T) {
	t.Parallel()

	p := newPendingHandshakes()

	r1, action, ok := p.acquire(testIPA, 1, true)
	if !ok || action != "" {
		t.Fatal("first must be admitted silently")
	}

	r2, action, ok := p.acquire(testIPA, 1, true)
	if !ok || action != PendingHandshakeObserved {
		t.Fatalf("over the limit in dry run must be admitted and observed, got %q %v", action, ok)
	}

	if p.pendingFor(testIPA) != 2 {
		t.Fatal("dry run must keep counting")
	}

	r1()
	r2()

	if p.trackedIPs() != 0 {
		t.Fatal("entries must be removed when idle")
	}
}

func TestPendingHandshakesConcurrentNeverExceedsLimit(t *testing.T) {
	t.Parallel()

	p := newPendingHandshakes()

	const limit = 8

	var peak atomic.Uint32

	var wg sync.WaitGroup

	for range 16 {
		wg.Go(func() {
			for range 2000 {
				release, _, ok := p.acquire(testIPA, limit, false)
				if !ok {
					continue
				}

				now := p.pendingFor(testIPA)

				for {
					old := peak.Load()
					if now <= old || peak.CompareAndSwap(old, now) {
						break
					}
				}

				release()
			}
		})
	}

	wg.Wait()

	if peak.Load() > limit {
		t.Fatalf("peak %d exceeds limit %d", peak.Load(), limit)
	}

	if p.trackedIPs() != 0 {
		t.Fatal("entries must be removed when idle")
	}
}

// A pending slot belongs to a handshake, not to the subsequent session.
// Keep the first connection open while another user connects from the same IP.
func TestProxyPendingHandshakeLimitReleasesSlot(t *testing.T) {
	for _, path := range []string{"authenticated", "fronted"} {
		t.Run(path, func(t *testing.T) {
			t.Parallel()

			loopback := net.IPv4(127, 0, 0, 1)
			front, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: loopback})
			require.NoError(t, err)
			defer front.Close() //nolint: errcheck

			alice := GenerateSecret("example.com")
			bob := GenerateSecret("example.com")
			events := &dcPoolTestEvents{}
			proxy, err := NewProxy(ProxyOpts{
				Secrets:                map[string]Secret{"alice": alice, "bob": bob},
				Network:                &dcPoolTestNetwork{},
				AntiReplayCache:        &mapAntiReplayCache{seen: map[string]bool{}},
				IPBlocklist:            staticIPList(false),
				IPAllowlist:            staticIPList(true),
				EventStream:            events,
				Logger:                 NoopLogger{},
				HandshakeTimeout:       10 * time.Second,
				PendingHandshakesPerIP: 1,
				DomainFrontingHost:     loopback.String(),
				DomainFrontingPort:     uint(front.Addr().(*net.TCPAddr).Port), //nolint: forcetypeassert, gosec
			})
			require.NoError(t, err)
			t.Cleanup(proxy.Shutdown)

			connect := func(secret Secret) (*net.TCPConn, []byte) {
				t.Helper()

				server, client := tcpPair(t)
				done := make(chan struct{})
				go func() {
					defer close(done)
					proxy.ServeConn(server)
				}()
				t.Cleanup(func() {
					client.Close() //nolint: errcheck
					select {
					case <-done:
					case <-time.After(5 * time.Second):
						t.Error("ServeConn did not finish")
					}
				})

				require.Eventually(t, func() bool {
					return proxy.pendingHandshakes.pendingFor(loopback) == 1
				}, time.Second, time.Millisecond, "a silent connection must occupy the slot")

				hello := signedClientHello(t, secret.Key[:], secret.Host, nil, time.Now())
				require.NoError(t, client.SetDeadline(time.Now().Add(5*time.Second)))
				_, err := client.Write(hello)
				require.NoError(t, err)

				return client, hello
			}

			checkAuthenticated := func(client net.Conn, name string) {
				t.Helper()

				var header [6]byte
				_, err := io.ReadFull(client, header[:])
				require.NoError(t, err)
				require.Equal(t, byte(0x16), header[0], "expected a TLS handshake")
				require.Equal(t, byte(2), header[5], "expected ServerHello")
				require.Eventually(t, func() bool {
					return proxy.stats.lookup(name).connections.Load() == 1
				}, time.Second, time.Millisecond)
			}

			firstKey := alice
			if path == "fronted" {
				// A foreign key with a valid hostname reaches the local backend.
				firstKey = GenerateSecret(alice.Host)
			}

			first, hello := connect(firstKey)
			var backend *net.TCPConn

			if path == "fronted" {
				require.NoError(t, front.SetDeadline(time.Now().Add(5*time.Second)))
				backend, err = front.AcceptTCP()
				require.NoError(t, err)
				defer backend.Close() //nolint: errcheck
				require.NoError(t, backend.SetDeadline(time.Now().Add(5*time.Second)))

				got := make([]byte, len(hello))
				_, err = io.ReadFull(backend, got)
				require.NoError(t, err)
				require.Equal(t, hello, got)
			} else {
				checkAuthenticated(first, "alice")
			}

			require.Zero(t, proxy.pendingHandshakes.pendingFor(loopback))
			second, _ := connect(bob)
			checkAuthenticated(second, "bob")
			require.Zero(t, proxy.pendingHandshakes.pendingFor(loopback))

			fronted := 0
			events.mu.Lock()
			for _, evt := range events.events {
				if _, ok := evt.(EventDomainFronting); ok {
					fronted++
				}
			}
			events.mu.Unlock()

			// The first connection was not closed to make room for the second.
			if backend == nil {
				require.Zero(t, fronted)
				require.EqualValues(t, 1, proxy.stats.lookup("alice").connections.Load())
			} else {
				require.Equal(t, 1, fronted)
				_, err := backend.Write([]byte("ok"))
				require.NoError(t, err)
				var reply [2]byte
				_, err = io.ReadFull(first, reply[:])
				require.NoError(t, err)
				require.Equal(t, "ok", string(reply[:]))
			}
		})
	}
}
