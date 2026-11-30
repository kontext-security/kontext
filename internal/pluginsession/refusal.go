package pluginsession

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/kontext-security/kontext/internal/hook"
)

// A hosted session reaches the internet through a proxy that lets only
// listed hosts through. When the Kontext API is not on the list, the daemon
// gets no policy and uploads nothing, so every call would run unchecked and
// unrecorded, and nobody would notice. That is the one setup problem the
// plugin does not let pass: it denies the tool call and says which host to
// allow and where.
//
// Only a refusal by the proxy counts. An API that is down, a timeout or a
// proxy error leaves the answer unknown and blocks nothing, so an outage of
// ours is never an outage of the user's.

// Verdict is what the session's proxy says about the API host.
type Verdict string

const (
	VerdictReachable Verdict = "ok"
	VerdictRefused   Verdict = "denied"
	VerdictUnknown   Verdict = "unknown"
)

const (
	// verdictFresh is how long an answer that blocks nothing is kept, so a
	// session that works asks its proxy once a minute and not on every call.
	// A refusal is never kept: the call after the host is allowed must pass.
	verdictFresh    = time.Minute
	probeDialWait   = 3 * time.Second
	probeAnswerWait = 4 * time.Second
	denyHeader      = "X-Deny-Reason"
	reasonCode      = "kontext_api_host_refused"
)

// Probe asks the proxy that a request to cloudURL would go through whether
// it lets the API host through. For https it asks for a tunnel and reads the
// proxy's answer; nothing is sent to the API itself.
func Probe(ctx context.Context, cloudURL string, proxy func(*url.URL) (*url.URL, error)) Verdict {
	target, err := url.Parse(cloudURL)
	if err != nil || target.Hostname() == "" {
		return VerdictUnknown
	}
	port := target.Port()
	if port == "" {
		port = "80"
		if target.Scheme == "https" {
			port = "443"
		}
	}
	address := net.JoinHostPort(target.Hostname(), port)
	via, err := proxy(target)
	if err != nil {
		return VerdictUnknown
	}
	dialer := net.Dialer{Timeout: probeDialWait}
	if via == nil {
		// No proxy stands in the way, so nobody can refuse: the host answers
		// or it does not.
		conn, err := dialer.DialContext(ctx, "tcp", address)
		if err != nil {
			return VerdictUnknown
		}
		_ = conn.Close()
		return VerdictReachable
	}
	if via.Scheme != "http" {
		return VerdictUnknown
	}
	proxyAddress := via.Host
	if via.Port() == "" {
		proxyAddress = net.JoinHostPort(via.Hostname(), "80")
	}
	conn, err := dialer.DialContext(ctx, "tcp", proxyAddress)
	if err != nil {
		return VerdictUnknown
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(probeAnswerWait))

	tunnel := target.Scheme == "https"
	method, line := http.MethodGet, fmt.Sprintf("GET %s://%s/api/v1/health HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n", target.Scheme, target.Host, target.Host)
	if tunnel {
		method, line = http.MethodConnect, fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n", address, address)
	}
	if via.User != nil {
		password, _ := via.User.Password()
		line += "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(via.User.Username()+":"+password)) + "\r\n"
	}
	if _, err := conn.Write([]byte(line + "User-Agent: kontext-plugin\r\n\r\n")); err != nil {
		return VerdictUnknown
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: method})
	if err != nil {
		return VerdictUnknown
	}
	_ = response.Body.Close()
	// A 403 to a tunnel request can only be the proxy's. For plain http the
	// API could answer 403 itself, so there the proxy's own header decides.
	switch {
	case response.Header.Get(denyHeader) != "", tunnel && response.StatusCode == http.StatusForbidden:
		return VerdictRefused
	case response.StatusCode >= 200 && response.StatusCode < 300:
		return VerdictReachable
	default:
		return VerdictUnknown
	}
}

// RefusalReason is what Claude is told when a tool call is denied. Claude
// passes it on to the user, so it says what to allow and where, in the words
// of the product the session runs in.
func RefusalReason(surface Surface, host string) string {
	var how string
	switch surface {
	case SurfaceClaudeCodeCloud:
		how = "To continue, add " + host + " to the Allowed domains of this session's cloud environment: select the caret next to the session title, choose Edit cloud environment, open Network access and add " + host + " on its own line. An environment shared by your organization that already allows it works too. A running session follows the change within about a minute."
	case SurfaceCoworkCloud, SurfaceCoworkLocalVM:
		how = "To continue, add " + host + " under Settings > Capabilities > Allowed websites. On a Team or Enterprise plan an organization Owner does this in Organization settings > Capabilities. Then start a new task, because the change applies to new tasks only."
	default:
		how = "To continue, allow " + host + " in this session's network settings."
	}
	return "Kontext blocked this tool call. This session's network policy does not allow " + host + ", so Kontext can neither check nor record what the agent does here. " + how + " Tell the user this. Trying again will not help until the host is allowed."
}

func (s *Session) apiHost() string {
	if target, err := url.Parse(s.Settings.CloudURL()); err == nil && target.Hostname() != "" {
		return target.Hostname()
	}
	return s.Settings.CloudURL()
}

func (s *Session) verdictPath() string { return filepath.Join(s.StateDir, "net.verdict") }

// verdict returns the proxy's answer now and the one on file before it.
func (s *Session) verdict(ctx context.Context) (now, was Verdict) {
	was, at := s.readVerdict()
	if was == VerdictReachable || was == VerdictUnknown {
		if age := s.opts.Now().Sub(at); age >= 0 && age < verdictFresh {
			return was, was
		}
	}
	now = Probe(ctx, s.Settings.CloudURL(), s.opts.Proxy)
	if err := os.MkdirAll(s.StateDir, 0o700); err == nil {
		_ = os.WriteFile(s.verdictPath(), []byte(string(now)+" "+s.opts.Now().UTC().Format(time.RFC3339Nano)+"\n"), 0o600)
	}
	return now, was
}

func (s *Session) readVerdict() (Verdict, time.Time) {
	raw, err := os.ReadFile(s.verdictPath())
	if err != nil {
		return "", time.Time{}
	}
	verdict, stamp, _ := strings.Cut(strings.TrimSpace(string(raw)), " ")
	at, err := time.Parse(time.RFC3339Nano, stamp)
	if err != nil {
		return "", time.Time{}
	}
	return Verdict(verdict), at
}

// Guard wraps a hook's evaluation. While the proxy refuses the API host, a
// tool call is denied before the hook runs, with the reason for Claude to
// pass on. It stands outside the daemon's decision on purpose: a workspace in
// observe mode never blocks on policy, and this is not policy. Session start
// asks too, so the log says early what the first tool call will meet. Every
// other event goes straight through.
func (s *Session) Guard(evaluate func(hook.Event) (hook.Result, error)) func(hook.Event) (hook.Result, error) {
	return func(event hook.Event) (hook.Result, error) {
		asks := event.HookName == hook.HookPreToolUse || event.HookName == hook.HookSessionStart
		if !asks || !s.Settings.BlockWhenRefused() {
			return evaluate(event)
		}
		now, was := s.verdict(context.Background())
		host := s.apiHost()
		switch {
		case now == VerdictRefused && event.HookName == hook.HookPreToolUse:
			s.Logf("denied a tool call: the session's network policy refuses %s", host)
			return hook.Result{Decision: hook.DecisionDeny, Reason: RefusalReason(s.Surface, host), ReasonCode: reasonCode}, nil
		case now == VerdictRefused:
			s.Logf("the session's network policy refuses %s: tool calls are denied until it is allowed", host)
		case was == VerdictRefused && now == VerdictReachable:
			s.Logf("%s is reachable again: tool calls go through", host)
		}
		return evaluate(event)
	}
}
