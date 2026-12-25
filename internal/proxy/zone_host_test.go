package proxy

import (
	"bufio"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/ironsh/iron-proxy/internal/dnsguard"
	"github.com/ironsh/iron-proxy/internal/transform"
	"github.com/ironsh/iron-proxy/internal/transform/allowlist"
)

// zoneRejectMsg is the client-facing message validateRequest returns for the
// non_canonical_host reason.
const zoneRejectMsg = "host must be ASCII and must not contain a zone identifier"

// TestRequestValidation_RejectsZonedHost sends a Host header carrying an IPv6
// zone identifier through the proxy and checks that request validation
// (validateRequest, reason non_canonical_host) rejects it before the pipeline
// and before any dial. It covers the setups we run: a deny list with a
// permissive allowlist, a domain-glob allowlist, and an allowlist in warn mode
// that would otherwise let the request through.
//
// It does not exercise the dial-time guard: validation rejects first. The
// guard's handling of zoned addresses is proven by TestDialControl_ZoneForms
// in internal/dnsguard.
//
// Requests are written by hand because net/http's client strips zones from
// the Host header.
func TestRequestValidation_RejectsZonedHost(t *testing.T) {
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

	startProxy := func(t *testing.T, al transform.Transformer, denyCIDRs []string) string {
		t.Helper()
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

	domainAllowlist := func(t *testing.T, domains ...string) transform.Transformer {
		t.Helper()
		al, err := allowlist.New(domains, nil)
		require.NoError(t, err)
		return al
	}

	// warnAllowlist mirrors the mq-infra aos-egress config: warn mode, no
	// domains, so every request is annotated and let through.
	warnAllowlist := func(t *testing.T) transform.Transformer {
		t.Helper()
		var node yaml.Node
		require.NoError(t, yaml.Unmarshal([]byte("warn: true\ndomains: []\n"), &node))
		factory, err := transform.Lookup("allowlist")
		require.NoError(t, err)
		al, err := factory(*node.Content[0], logger)
		require.NoError(t, err)
		return al
	}

	get := func(t *testing.T, proxyAddr, host string) (int, string) {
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
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		return resp.StatusCode, string(body)
	}

	requireZoneRejected := func(t *testing.T, proxyAddr, host string) {
		t.Helper()
		hits.Store(0)
		code, body := get(t, proxyAddr, host)
		require.Equal(t, http.StatusBadRequest, code)
		require.Contains(t, body, zoneRejectMsg)
		require.Zero(t, hits.Load(), "request reached the upstream")
	}

	t.Run("control: unzoned host passes with allowlist in warn mode", func(t *testing.T) {
		hits.Store(0)
		proxyAddr := startProxy(t, warnAllowlist(t), nil)
		code, _ := get(t, proxyAddr, "127.0.0.1:"+port4)
		require.Equal(t, http.StatusOK, code)
		require.EqualValues(t, 1, hits.Load())
	})

	t.Run("allowlist in warn mode: zoned 4-in-6 loopback", func(t *testing.T) {
		proxyAddr := startProxy(t, warnAllowlist(t), nil)
		requireZoneRejected(t, proxyAddr, "[::ffff:127.0.0.1%x]:"+port4)
	})

	t.Run("deny list: zoned 4-in-6 loopback", func(t *testing.T) {
		proxyAddr := startProxy(t, domainAllowlist(t, "*"), []string{"127.0.0.0/8"})
		requireZoneRejected(t, proxyAddr, "[::ffff:127.0.0.1%x]:"+port4)
	})

	t.Run("deny list: zoned ipv6 loopback", func(t *testing.T) {
		// An upstream on [::1] makes the request succeed without validation
		// (as on c751a69), so a pass here is not explained by a dead port.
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

		proxyAddr := startProxy(t, domainAllowlist(t, "*"), []string{"::1/128"})
		requireZoneRejected(t, proxyAddr, "[::1%lo]:"+port6)
	})

	t.Run("domain allowlist: zone suffix does not match a domain glob", func(t *testing.T) {
		proxyAddr := startProxy(t, domainAllowlist(t, "*.allowed.example"), nil)
		requireZoneRejected(t, proxyAddr, "[::ffff:127.0.0.1%x.allowed.example]:"+port4)
	})
}
