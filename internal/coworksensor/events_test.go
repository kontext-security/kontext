package coworksensor

import (
	"encoding/binary"
	"strings"
	"testing"
	"time"
)

func buildRawExec(pid, ppid, uid uint32, comm, filename string, argv []string, truncated bool) []byte {
	buf := make([]byte, execEventSize)
	binary.LittleEndian.PutUint32(buf[0:4], rawKindExec)
	binary.LittleEndian.PutUint32(buf[4:8], pid)
	binary.LittleEndian.PutUint32(buf[8:12], ppid)
	binary.LittleEndian.PutUint32(buf[12:16], uid)
	if truncated {
		buf[20] = 1
	}
	copy(buf[execCommOffset:execCommOffset+execCommLen-1], comm)
	copy(buf[execFileOffset:execFileOffset+execFileLen-1], filename)

	var argvBytes []byte
	for _, a := range argv {
		argvBytes = append(argvBytes, []byte(a)...)
		argvBytes = append(argvBytes, 0)
	}
	if len(argvBytes) > execArgvMaxBytes {
		argvBytes = argvBytes[:execArgvMaxBytes]
	}
	binary.LittleEndian.PutUint32(buf[16:20], uint32(len(argvBytes)))
	copy(buf[execArgvOffset:], argvBytes)
	return buf
}

func buildRawConnectV4(pid, ppid, uid uint32, comm string, ip [4]byte, port uint16) []byte {
	buf := make([]byte, connectEventSize)
	binary.LittleEndian.PutUint32(buf[0:4], rawKindConnect)
	binary.LittleEndian.PutUint32(buf[4:8], pid)
	binary.LittleEndian.PutUint32(buf[8:12], ppid)
	binary.LittleEndian.PutUint32(buf[12:16], uid)
	binary.LittleEndian.PutUint16(buf[16:18], afInet)
	binary.BigEndian.PutUint16(buf[18:20], port)
	copy(buf[20:24], ip[:])
	copy(buf[connectCommOffset:connectCommOffset+connectCommLen-1], comm)
	return buf
}

func buildRawConnectV6(pid, ppid, uid uint32, comm string, ip [16]byte, port uint16) []byte {
	buf := make([]byte, connectEventSize)
	binary.LittleEndian.PutUint32(buf[0:4], rawKindConnect)
	binary.LittleEndian.PutUint32(buf[4:8], pid)
	binary.LittleEndian.PutUint32(buf[8:12], ppid)
	binary.LittleEndian.PutUint32(buf[12:16], uid)
	binary.LittleEndian.PutUint16(buf[16:18], afInet6)
	binary.BigEndian.PutUint16(buf[18:20], port)
	copy(buf[20:36], ip[:])
	copy(buf[connectCommOffset:connectCommOffset+connectCommLen-1], comm)
	return buf
}

func TestDecodeExecAndScrubSecrets(t *testing.T) {
	now := time.Date(2026, 12, 10, 15, 0, 0, 0, time.UTC)

	tests := []struct {
		name           string
		argv           []string
		forbidden      []string
		mustContainAny string
	}{
		{
			name:           "mysql inline password flag",
			argv:           []string{"mysql", "-u", "root", "-pSuperSecretPass123", "prod"},
			forbidden:      []string{"SuperSecretPass123"},
			mustContainAny: "REDACTED",
		},
		{
			name:           "curl bearer header",
			argv:           []string{"curl", "-H", "Authorization: Bearer sk-ant-api03-secretvalue1234567890", "https://api.example.com"},
			forbidden:      []string{"sk-ant-api03-secretvalue1234567890"},
			mustContainAny: "REDACTED",
		},
		{
			name:           "database URL credentials",
			argv:           []string{"psql", "postgres://admin:TopSecret99@db.internal:5432/app"},
			forbidden:      []string{"TopSecret99"},
			mustContainAny: "REDACTED",
		},
		{
			name:           "bwrap two-token setenv password and proxyauth",
			argv:           []string{"bwrap", "--setenv", "CLOUDSDK_PROXY_PASSWORD", "synthetic-proxy-fixture-not-a-secret", "--setenv", "GIT_SSH_COMMAND", "ssh -o ProxyCommand='socat - PROXY:localhost:%h:%p,proxyauth=srt.abc:synthetic-proxy-fixture-not-a-secret'"},
			forbidden:      []string{"synthetic-proxy-fixture-not-a-secret", "srt.abc"},
			mustContainAny: "[REDACTED_SECRET]",
		},
		{
			name:           "sh -c inline setenv password",
			argv:           []string{"/bin/sh", "-c", "bwrap --setenv CLOUDSDK_PROXY_PASSWORD synthetic-proxy-fixture-not-a-secret -- echo hi"},
			forbidden:      []string{"synthetic-proxy-fixture-not-a-secret"},
			mustContainAny: "[REDACTED_SECRET]",
		},
		{
			name:           "long secret flag pair",
			argv:           []string{"mycli", "--client-secret", "super-opaque-value-99", "--host", "api.example.com"},
			forbidden:      []string{"super-opaque-value-99"},
			mustContainAny: "api.example.com",
		},
		{
			name:           "shared ruleset two-token credential flags",
			argv:           []string{"mycli", "--pwd", "hunter2", "--access-key", "ak-live-999", "--credential", "cred-val-88", "--api_key", "key-77"},
			forbidden:      []string{"hunter2", "ak-live-999", "cred-val-88", "key-77"},
			mustContainAny: "[REDACTED_SECRET]",
		},
		{
			name:           "attached passphrase flag and inline shell command",
			argv:           []string{"gpg", "--batch", "--passphrase=ordinary-value", "--decrypt", "file.gpg"},
			forbidden:      []string{"ordinary-value"},
			mustContainAny: "--passphrase=[REDACTED_SECRET]",
		},
		{
			name:           "shell -c inline passphrase and pwd flags",
			argv:           []string{"/bin/sh", "-c", "gpg --batch --passphrase=ordinary-value --decrypt a && mycli --pwd hunter2"},
			forbidden:      []string{"ordinary-value", "hunter2"},
			mustContainAny: "[REDACTED_SECRET]",
		},
		{
			name:           "shell -c inline passphrase with escaped spaces and concatenated quotes",
			argv:           []string{"sh", "-c", `gpg --passphrase first\ second --decrypt file.gpg && tool --passphrase='p1'"p \"2\" 3"\ p4 --out x`},
			forbidden:      []string{"first", "second", "p1", "p4"},
			mustContainAny: "--decrypt file.gpg",
		},
		{
			name:           "shell -c unterminated secret quote fails closed",
			argv:           []string{"sh", "-c", `gpg --passphrase "unterminated secret tail`},
			forbidden:      []string{"unterminated", "secret", "tail"},
			mustContainAny: "--passphrase [REDACTED_SECRET]",
		},
		{
			name:           "benign short -p flag preserved",
			argv:           []string{"ssh", "-p", "2222", "build.internal"},
			mustContainAny: "2222",
		},
		{
			name:           "benign command preserved",
			argv:           []string{"git", "status", "--short"},
			mustContainAny: "--short",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			raw := buildRawExec(420, 100, 1000, tc.argv[0], "/usr/bin/"+tc.argv[0], tc.argv, false)
			ev, ok, err := DecodeRawEvent(raw, now)
			if err != nil || !ok {
				t.Fatalf("DecodeRawEvent failed: ok=%v err=%v", ok, err)
			}
			if ev.Kind != EventKindExec || ev.PID != 420 || ev.PPID != 100 || ev.UID != 1000 {
				t.Fatalf("unexpected header: %+v", ev)
			}
			joined := strings.Join(ev.Argv, " ")
			for _, secret := range tc.forbidden {
				if strings.Contains(joined, secret) {
					t.Fatalf("secret %q survived redaction in %q", secret, joined)
				}
			}
			if tc.mustContainAny != "" && !strings.Contains(joined, tc.mustContainAny) {
				t.Fatalf("expected %q in %q", tc.mustContainAny, joined)
			}
		})
	}
}

func TestDecodeExecTruncated(t *testing.T) {
	now := time.Date(2026, 12, 10, 15, 0, 0, 0, time.UTC)
	raw := buildRawExec(77, 1, 0, "python3", "/usr/bin/python3", []string{"python3", "-c", strings.Repeat("a", 5000)}, true)
	ev, ok, err := DecodeRawEvent(raw, now)
	if err != nil || !ok {
		t.Fatalf("DecodeRawEvent failed: ok=%v err=%v", ok, err)
	}
	if !ev.Truncated {
		t.Fatalf("expected truncated=true")
	}
	if len(ev.Argv) != 3 || ev.Argv[0] != "python3" {
		t.Fatalf("unexpected argv: %v", ev.Argv)
	}
}

func TestDecodeConnectIPv4AndIPv6(t *testing.T) {
	now := time.Date(2026, 12, 10, 15, 0, 0, 0, time.UTC)

	v4 := buildRawConnectV4(500, 200, 1000, "curl", [4]byte{93, 184, 216, 34}, 443)
	ev4, ok, err := DecodeRawEvent(v4, now)
	if err != nil || !ok {
		t.Fatalf("IPv4 decode failed: ok=%v err=%v", ok, err)
	}
	if ev4.Kind != EventKindConnect || ev4.Addr != "93.184.216.34" || ev4.Port == nil || *ev4.Port != 443 || ev4.Family != "ipv4" {
		t.Fatalf("unexpected IPv4 event: %+v", ev4)
	}

	// IPv4-mapped IPv6 address (::ffff:1.1.1.1) unmaps cleanly to ipv4.
	var mapped [16]byte
	mapped[10] = 0xff
	mapped[11] = 0xff
	mapped[12], mapped[13], mapped[14], mapped[15] = 1, 1, 1, 1
	v6Mapped := buildRawConnectV6(501, 200, 1000, "node", mapped, 8443)
	evMapped, ok, err := DecodeRawEvent(v6Mapped, now)
	if err != nil || !ok {
		t.Fatalf("mapped IPv6 decode failed: ok=%v err=%v", ok, err)
	}
	if evMapped.Addr != "1.1.1.1" || evMapped.Family != "ipv4" || evMapped.Port == nil || *evMapped.Port != 8443 {
		t.Fatalf("unexpected mapped IPv6 event: %+v", evMapped)
	}

	// Pure IPv6 address (2606:4700:4700::1111)
	var pure6 [16]byte
	pure6[0], pure6[1] = 0x26, 0x06
	pure6[2], pure6[3] = 0x47, 0x00
	pure6[4], pure6[5] = 0x47, 0x00
	pure6[14], pure6[15] = 0x11, 0x11
	v6 := buildRawConnectV6(502, 200, 1000, "dig", pure6, 53)
	ev6, ok, err := DecodeRawEvent(v6, now)
	if err != nil || !ok {
		t.Fatalf("IPv6 decode failed: ok=%v err=%v", ok, err)
	}
	if ev6.Addr != "2606:4700:4700::1111" || ev6.Family != "ipv6" || ev6.Port == nil || *ev6.Port != 53 {
		t.Fatalf("unexpected IPv6 event: %+v", ev6)
	}

	// Port 0 on a non-unspecified address must still serialize port=0 (never omitted).
	v4PortZero := buildRawConnectV4(503, 200, 1000, "ping", [4]byte{1, 1, 1, 1}, 0)
	evZero, ok, err := DecodeRawEvent(v4PortZero, now)
	if err != nil || !ok {
		t.Fatalf("port-0 decode failed: ok=%v err=%v", ok, err)
	}
	if evZero.Port == nil || *evZero.Port != 0 {
		t.Fatalf("expected non-nil Port=0, got %+v", evZero.Port)
	}
}
