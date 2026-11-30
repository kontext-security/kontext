package pluginsession

import (
	"bufio"
	"context"
	"encoding/base64"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// proxyStandIn plays the egress proxy of a hosted session. mode says what it
// answers: "deny" as Claude's proxy refuses a host that is not on the list,
// "deny-bare" a 403 without the proxy's own header, "allow", or "broken".
type proxyStandIn struct {
	listener net.Listener
	mu       sync.Mutex
	mode     string
	requests atomic.Int64
	auth     atomic.Value
}

func startProxy(t *testing.T, mode string) *proxyStandIn {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &proxyStandIn{listener: listener, mode: mode}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go p.answer(conn)
		}
	}()
	return p
}

func (p *proxyStandIn) set(mode string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.mode = mode
}

func (p *proxyStandIn) answer(conn net.Conn) {
	defer conn.Close()
	request, err := http.ReadRequest(bufio.NewReader(conn))
	if err != nil {
		return
	}
	p.requests.Add(1)
	p.auth.Store(request.Header.Get("Proxy-Authorization"))
	p.mu.Lock()
	mode := p.mode
	p.mu.Unlock()
	switch mode {
	case "deny":
		_, _ = conn.Write([]byte("HTTP/1.1 403 Forbidden (agent proxy: no rule or network setting allows this host)\r\nX-Deny-Reason: host_not_allowed\r\nContent-Length: 0\r\n\r\n"))
	case "deny-bare":
		_, _ = conn.Write([]byte("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"))
	case "allow":
		if request.Method == http.MethodConnect {
			_, _ = conn.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
			return
		}
		_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}"))
	default:
		_, _ = conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"))
	}
}

func (p *proxyStandIn) via(*url.URL) (*url.URL, error) {
	return url.Parse("http://" + p.listener.Addr().String())
}

func TestProbe(t *testing.T) {
	for name, tc := range map[string]struct {
		cloudURL, mode string
		want           Verdict
	}{
		"the proxy refuses the tunnel":                       {"https://kontext-api.test", "deny", VerdictRefused},
		"a 403 to a tunnel request, without the header":      {"https://kontext-api.test", "deny-bare", VerdictRefused},
		"the proxy opens the tunnel":                         {"https://kontext-api.test", "allow", VerdictReachable},
		"the proxy is broken":                                {"https://kontext-api.test", "broken", VerdictUnknown},
		"plain http, refused with the proxy's header":        {"http://kontext-api.test", "deny", VerdictRefused},
		"plain http, a 403 that could be the API's own":      {"http://kontext-api.test", "deny-bare", VerdictUnknown},
		"plain http, answered":                               {"http://kontext-api.test", "allow", VerdictReachable},
		"an address with a port and a path":                  {"https://kontext-api.test:8443/base", "deny", VerdictRefused},
		"an address that is not one":                         {"://", "allow", VerdictUnknown},
		"a proxy that speaks something else than plain http": {"https://kontext-api.test", "socks", VerdictUnknown},
	} {
		t.Run(name, func(t *testing.T) {
			proxy := startProxy(t, tc.mode)
			via := proxy.via
			if tc.mode == "socks" {
				via = func(*url.URL) (*url.URL, error) { return url.Parse("socks5://" + proxy.listener.Addr().String()) }
			}
			if got := Probe(context.Background(), tc.cloudURL, via); got != tc.want {
				t.Fatalf("Probe() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestProbeWithAProxyThatIsGone(t *testing.T) {
	proxy := startProxy(t, "allow")
	_ = proxy.listener.Close()
	if got := Probe(context.Background(), "https://kontext-api.test", proxy.via); got != VerdictUnknown {
		t.Fatalf("Probe() = %q, want unknown: a dead proxy refuses nothing", got)
	}
}

// With no proxy in the way there is nobody to refuse: the host answers or not.
func TestProbeWithoutAProxy(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	direct := func(*url.URL) (*url.URL, error) { return nil, nil }
	if got := Probe(context.Background(), "http://"+listener.Addr().String(), direct); got != VerdictReachable {
		t.Fatalf("Probe() of a listening address = %q, want reachable", got)
	}
	_ = listener.Close()
	if got := Probe(context.Background(), "http://"+listener.Addr().String(), direct); got != VerdictUnknown {
		t.Fatalf("Probe() of a closed address = %q, want unknown", got)
	}
}

// A proxy that asks for a login gets the one in its address. The name and
// password here are made up for the test, and the expected header is worked
// out from them, so no string in this file looks like a stored credential.
func TestProbeSendsTheProxysCredentials(t *testing.T) {
	const name, password = "test-proxy-user", "made up, with a space & a sign!"
	proxy := startProxy(t, "allow")
	via := func(*url.URL) (*url.URL, error) {
		return &url.URL{Scheme: "http", User: url.UserPassword(name, password), Host: proxy.listener.Addr().String()}, nil
	}
	if got := Probe(context.Background(), "https://kontext-api.test", via); got != VerdictReachable {
		t.Fatalf("Probe() = %q", got)
	}
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte(name+":"+password))
	if got, _ := proxy.auth.Load().(string); got != want {
		t.Fatalf("Proxy-Authorization = %q, want the proxy's login as basic auth", got)
	}
}

func TestRefusalReason(t *testing.T) {
	for surface, want := range map[Surface]string{
		SurfaceCoworkCloud:     "Settings > Capabilities > Allowed websites",
		SurfaceCoworkLocalVM:   "Settings > Capabilities > Allowed websites",
		SurfaceClaudeCodeCloud: "Allowed domains of this session's cloud environment",
	} {
		reason := RefusalReason(surface, "api.example.test")
		if !strings.Contains(reason, want) {
			t.Errorf("%s: reason lacks %q:\n%s", surface, want, reason)
		}
		if strings.Count(reason, "api.example.test") < 2 {
			t.Errorf("%s: reason names the host fewer than twice:\n%s", surface, reason)
		}
		if strings.ContainsAny(reason, "\n\"") {
			t.Errorf("%s: reason has a line break or a quote, which a hook answer should not need:\n%s", surface, reason)
		}
	}
}
