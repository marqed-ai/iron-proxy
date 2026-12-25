package proxy

import (
	"bufio"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/ironsh/iron-proxy/internal/dnsguard"
	"github.com/ironsh/iron-proxy/internal/transform"
	"github.com/ironsh/iron-proxy/internal/transform/allowlist"
)

// TestZonedHost_DoesNotReachUpstream sends a Host header carrying an IPv6
// zone identifier through the proxy. A zone must neither smuggle a request
// past upstream_deny_cidrs nor make an IP literal match a domain glob in the
// allowlist. The request is written by hand because net/http's client strips
// zones from the Host header.
func TestZonedHost_DoesNotReachUpstream(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))

	var hits atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	})

	upstream4 := httptest.NewServer(handler)
	defer upstream4.Close()
	_, port4, err := net.SplitHostPort(upstream4.Listener.Addr().String())
	require.NoError(t, err)

	startProxy := func(t *testing.T, domains, denyCIDRs []string) string {
		t.Helper()
		al, err := allowlist.New(domains, nil)
		require.NoError(t, err)
		pipeline := transform.NewPipeline([]transform.Transformer{al}, transform.BodyLimits{}, logger)
		guard, err := dnsguard.New(denyCIDRs)
		require.NoError(t, err)
		p := New(Options{
			HTTPAddr: "127.0.0.1:0",
			Pipeline: transform.NewPipelineHolder(pipeline),
			Guard:    guard,
			Logger:   logger,
		})
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		go func() { _ = p.httpServer.Serve(ln) }()
		t.Cleanup(func() { _ = p.httpServer.Close() })
		return ln.Addr().String()
	}

	get := func(t *testing.T, proxyAddr, host string) int {
		t.Helper()
		conn, err := net.Dial("tcp", proxyAddr)
		require.NoError(t, err)
		defer conn.Close()
		require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
		_, err = fmt.Fprintf(conn, "GET /test HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host)
		require.NoError(t, err)
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		require.NoError(t, err)
		defer resp.Body.Close()
		return resp.StatusCode
	}

	t.Run("deny guard: zoned 4-in-6 loopback", func(t *testing.T) {
		hits.Store(0)
		proxyAddr := startProxy(t, []string{"*"}, []string{"127.0.0.0/8"})
		code := get(t, proxyAddr, "[::ffff:127.0.0.1%x]:"+port4)
		require.Equal(t, http.StatusBadRequest, code)
		require.Zero(t, hits.Load(), "request reached the upstream")
	})

	t.Run("deny guard: zoned ipv6 loopback", func(t *testing.T) {
		ln6, err := net.Listen("tcp", "[::1]:0")
		if err != nil {
			t.Skipf("no IPv6 loopback: %v", err)
		}
		upstream6 := httptest.NewUnstartedServer(handler)
		upstream6.Listener = ln6
		upstream6.Start()
		defer upstream6.Close()
		_, port6, err := net.SplitHostPort(ln6.Addr().String())
		require.NoError(t, err)

		hits.Store(0)
		proxyAddr := startProxy(t, []string{"*"}, []string{"::1/128"})
		code := get(t, proxyAddr, "[::1%lo]:"+port6)
		require.Equal(t, http.StatusBadRequest, code)
		require.Zero(t, hits.Load(), "request reached the upstream")
	})

	t.Run("allowlist: zone suffix does not match a domain glob", func(t *testing.T) {
		hits.Store(0)
		proxyAddr := startProxy(t, []string{"*.allowed.example"}, nil)
		code := get(t, proxyAddr, "[::ffff:127.0.0.1%x.allowed.example]:"+port4)
		require.Equal(t, http.StatusBadRequest, code)
		require.Zero(t, hits.Load(), "request reached the upstream")
	})
}
