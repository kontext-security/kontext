package coworksensor

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/kontext-security/kontext/internal/payloadcapture"
)

const (
	SchemaVersion = "cowork-edr-v1"

	EventKindExec    = "exec"
	EventKindConnect = "connect"

	rawKindExec    = 1
	rawKindConnect = 2

	afInet  = 2
	afInet6 = 10

	execEventSize    = 16680
	execCommOffset   = 24
	execCommLen      = 16
	execFileOffset   = 40
	execFileLen      = 256
	execArgvOffset   = 296
	execArgvMaxBytes = 16384

	connectEventSize  = 56
	connectCommOffset = 36
	connectCommLen    = 16

	maxArgvElements = 256
	maxArgBytes     = 16000
	redactedSecret  = "[REDACTED_SECRET]"
)

var (
	secretEnvKeyPattern      = regexp.MustCompile(`^(?:[A-Z0-9]{1,32}_){0,6}(?:PASSWORD|PASSWD|PWD|PASS|PASSPHRASE|SECRET|TOKEN|API_KEY|APIKEY|ACCESS_KEY|PRIVATE_KEY|AUTH_KEY|CREDENTIAL|CREDENTIALS)$`)
	inlineSetenvSecretPrefix = regexp.MustCompile(`(?:^|[\s&;|(])--setenv\s+(?:[A-Z0-9]{1,32}_){0,6}(?:PASSWORD|PASSWD|PWD|PASS|PASSPHRASE|SECRET|TOKEN|API_KEY|APIKEY|ACCESS_KEY|PRIVATE_KEY|AUTH_KEY|CREDENTIAL|CREDENTIALS)\s+`)
	inlineProxyAuth          = regexp.MustCompile(`(?i)\bproxyauth=[^,'"\s]+`)

	// Matches the shared payloadcapture sensitive-cli-flag vocabulary (plus passphrase,
	// auth-token, bearer, and prefixed variants like --db-password or --proxy_password).
	// Short flags like -p are intentionally omitted so benign commands (mkdir -p, ssh -p 2222)
	// remain intact; program-specific short flags (mysql -p, sshpass -p, redis-cli -a) are
	// already handled by payloadcapture.RedactValue.
	secretFlagNamePattern        = regexp.MustCompile(`(?i)^--(?:[a-z0-9]{1,24}[-_])?(?:api[-_]?key|access[-_]?(?:key|token)|refresh[-_]?token|client[-_]?secret|auth[-_]?token|private[-_]?key|token|secret|password|passwd|pwd|pass|passphrase|credentials?|bearer)$`)
	attachedSecretFlag           = regexp.MustCompile(`(?i)^(--(?:[a-z0-9]{1,24}[-_])?(?:api[-_]?key|access[-_]?(?:key|token)|refresh[-_]?token|client[-_]?secret|auth[-_]?token|private[-_]?key|token|secret|password|passwd|pwd|pass|passphrase|credentials?|bearer)=).+$`)
	inlineSecretFlagAssignPrefix = regexp.MustCompile(`(?i)(?:^|[\s&;|(])--(?:[a-z0-9]{1,24}[-_])?(?:api[-_]?key|access[-_]?(?:key|token)|refresh[-_]?token|client[-_]?secret|auth[-_]?token|private[-_]?key|token|secret|password|passwd|pwd|pass|passphrase|credentials?|bearer)(?:=|\s+)`)
)

// Event represents a single scrubbed process-exec or outbound-connect record.
type Event struct {
	Seq       uint64   `json:"seq"`
	TS        string   `json:"ts"`
	Kind      string   `json:"kind"`
	PID       uint32   `json:"pid"`
	PPID      uint32   `json:"ppid"`
	UID       uint32   `json:"uid"`
	Comm      string   `json:"comm,omitempty"`
	Filename  string   `json:"filename,omitempty"`
	Argv      []string `json:"argv,omitempty"`
	Truncated bool     `json:"truncated,omitempty"`
	Addr      string   `json:"addr,omitempty"`
	Port      *uint16  `json:"port,omitempty"`
	Family    string   `json:"family,omitempty"`
}

// Batch is the wire payload posted to POST /api/v1/cowork-edr/batches.
type Batch struct {
	SchemaVersion string  `json:"schema_version"`
	BootID        string  `json:"boot_id"`
	SensorVersion string  `json:"sensor_version"`
	Arch          string  `json:"arch"`
	HostRef       string  `json:"host_ref,omitempty"`
	DroppedEvents uint64  `json:"dropped_events"`
	Events        []Event `json:"events"`
}

// DecodeRawEvent parses a binary ringbuf sample emitted by bpf/sensor.c and
// immediately scrubs command arguments and paths via internal/payloadcapture.
func DecodeRawEvent(raw []byte, now time.Time) (Event, bool, error) {
	if len(raw) < 4 {
		return Event{}, false, fmt.Errorf("short ringbuf sample (%d bytes)", len(raw))
	}
	kind := binary.LittleEndian.Uint32(raw[0:4])
	ts := now.UTC().Format(time.RFC3339Nano)

	switch kind {
	case rawKindExec:
		if len(raw) < execEventSize {
			return Event{}, false, fmt.Errorf("short exec sample (%d bytes, want %d)", len(raw), execEventSize)
		}
		argvLen := binary.LittleEndian.Uint32(raw[16:20])
		truncated := raw[20] != 0
		if argvLen > execArgvMaxBytes {
			argvLen = execArgvMaxBytes
			truncated = true
		}
		argv, argvTrunc := splitArgv(raw[execArgvOffset : execArgvOffset+argvLen])
		if argvTrunc {
			truncated = true
		}

		ev := Event{
			TS:        ts,
			Kind:      EventKindExec,
			PID:       binary.LittleEndian.Uint32(raw[4:8]),
			PPID:      binary.LittleEndian.Uint32(raw[8:12]),
			UID:       binary.LittleEndian.Uint32(raw[12:16]),
			Comm:      cString(raw[execCommOffset : execCommOffset+execCommLen]),
			Filename:  cString(raw[execFileOffset : execFileOffset+execFileLen]),
			Argv:      argv,
			Truncated: truncated,
		}
		return RedactEvent(ev), true, nil

	case rawKindConnect:
		if len(raw) < connectEventSize {
			return Event{}, false, fmt.Errorf("short connect sample (%d bytes, want %d)", len(raw), connectEventSize)
		}
		family := binary.LittleEndian.Uint16(raw[16:18])
		port := binary.BigEndian.Uint16(raw[18:20])
		var addr netip.Addr
		var familyName string
		switch family {
		case afInet:
			addr = netip.AddrFrom4([4]byte(raw[20:24]))
			familyName = "ipv4"
		case afInet6:
			addr = netip.AddrFrom16([16]byte(raw[20:36])).Unmap()
			if addr.Is4() {
				familyName = "ipv4"
			} else {
				familyName = "ipv6"
			}
		default:
			return Event{}, false, nil
		}
		if !addr.IsValid() || (addr.IsUnspecified() && port == 0) {
			return Event{}, false, nil
		}

		portVal := port
		ev := Event{
			TS:     ts,
			Kind:   EventKindConnect,
			PID:    binary.LittleEndian.Uint32(raw[4:8]),
			PPID:   binary.LittleEndian.Uint32(raw[8:12]),
			UID:    binary.LittleEndian.Uint32(raw[12:16]),
			Comm:   cString(raw[connectCommOffset : connectCommOffset+connectCommLen]),
			Addr:   addr.String(),
			Port:   &portVal,
			Family: familyName,
		}
		return RedactEvent(ev), true, nil

	default:
		return Event{}, false, fmt.Errorf("unknown ringbuf event kind %d", kind)
	}
}

// RedactEvent reuses internal/payloadcapture's shared secret redactor (same
// ruleset as kontext-cloud) and fails closed by omitting argv if redaction fails.
func RedactEvent(ev Event) Event {
	ok := false
	defer func() {
		if r := recover(); r != nil || !ok {
			ev.Argv = nil
			ev.Filename = ""
			if ev.Kind == EventKindExec {
				ev.Truncated = true
			}
		}
	}()

	if ev.Comm != "" {
		ev.Comm, _ = payloadcapture.RedactText(ev.Comm)
	}
	if ev.Filename != "" {
		ev.Filename, _ = payloadcapture.RedactText(ev.Filename)
	}
	if len(ev.Argv) > 0 {
		rawAny := make([]any, len(ev.Argv))
		for i, arg := range ev.Argv {
			rawAny[i] = arg
		}
		redacted, _ := payloadcapture.RedactValue(rawAny)
		slice, typeOK := redacted.([]any)
		if !typeOK || len(slice) != len(ev.Argv) {
			ev.Argv = nil
			ev.Truncated = true
			ok = true
			return ev
		}
		clean := make([]string, len(slice))
		for i, item := range slice {
			text, strOK := item.(string)
			if !strOK {
				ev.Argv = nil
				ev.Truncated = true
				ok = true
				return ev
			}
			text = scrubInlineArgSecrets(text)
			if len(text) > maxArgBytes {
				text = strings.ToValidUTF8(text[:maxArgBytes], "")
				ev.Truncated = true
			}
			clean[i] = text
		}
		scrubTwoTokenSecrets(clean)
		ev.Argv = clean
	}

	ok = true
	return ev
}

func scrubInlineArgSecrets(s string) string {
	s = inlineProxyAuth.ReplaceAllString(s, "proxyauth="+redactedSecret)
	s = redactShellWordsAfterPrefix(s, inlineSetenvSecretPrefix)
	if attachedSecretFlag.MatchString(s) {
		return attachedSecretFlag.ReplaceAllString(s, "${1}"+redactedSecret)
	}
	s = redactShellWordsAfterPrefix(s, inlineSecretFlagAssignPrefix)
	return s
}

func redactShellWordsAfterPrefix(s string, prefixRe *regexp.Regexp) string {
	var out strings.Builder
	pos := 0
	for pos < len(s) {
		loc := prefixRe.FindStringIndex(s[pos:])
		if loc == nil {
			out.WriteString(s[pos:])
			break
		}
		prefixEnd := pos + loc[1]
		out.WriteString(s[pos:prefixEnd])
		wordEnd := consumeShellWord(s, prefixEnd)
		if wordEnd > prefixEnd {
			out.WriteString(redactedSecret)
			pos = wordEnd
		} else {
			pos = prefixEnd
		}
	}
	return out.String()
}

// consumeShellWord scans one complete POSIX shell word starting at start,
// handling backslash escapes, single/double/ANSI-C quotes, concatenated quoted
// segments, and command substitutions. Unterminated constructs consume through
// len(s) so redaction fails closed.
func consumeShellWord(s string, start int) int {
	i := start
	for i < len(s) {
		ch := s[i]
		switch ch {
		case ' ', '\t', '\r', '\n', ';', '&', '|', ')', '<', '>':
			return i
		case '\\':
			if i+1 < len(s) {
				i += 2
			} else {
				return len(s)
			}
		case '\'':
			i++
			for i < len(s) && s[i] != '\'' {
				i++
			}
			if i >= len(s) {
				return len(s)
			}
			i++
		case '"':
			i = consumeDoubleQuoted(s, i)
		case '`':
			i = consumeBacktick(s, i)
		case '$':
			if i+1 < len(s) && s[i+1] == '\'' {
				i += 2
				for i < len(s) {
					if s[i] == '\\' && i+1 < len(s) {
						i += 2
						continue
					}
					if s[i] == '\'' {
						i++
						break
					}
					i++
				}
			} else if i+1 < len(s) && s[i+1] == '(' {
				i = consumeCommandSub(s, i)
			} else {
				i++
			}
		default:
			i++
		}
	}
	return i
}

func consumeDoubleQuoted(s string, start int) int {
	i := start + 1
	for i < len(s) {
		switch s[i] {
		case '\\':
			if i+1 < len(s) {
				i += 2
			} else {
				return len(s)
			}
		case '"':
			return i + 1
		case '`':
			i = consumeBacktick(s, i)
		case '$':
			if i+1 < len(s) && s[i+1] == '(' {
				i = consumeCommandSub(s, i)
			} else {
				i++
			}
		default:
			i++
		}
	}
	return len(s)
}

func consumeBacktick(s string, start int) int {
	i := start + 1
	for i < len(s) {
		if s[i] == '\\' && i+1 < len(s) {
			i += 2
			continue
		}
		if s[i] == '`' {
			return i + 1
		}
		i++
	}
	return len(s)
}

func consumeCommandSub(s string, start int) int {
	i := start + 2
	depth := 1
	for i < len(s) && depth > 0 {
		switch s[i] {
		case '\\':
			if i+1 < len(s) {
				i += 2
			} else {
				return len(s)
			}
		case '\'':
			i++
			for i < len(s) && s[i] != '\'' {
				i++
			}
			if i < len(s) {
				i++
			}
		case '"':
			i = consumeDoubleQuoted(s, i)
		case '(':
			depth++
			i++
		case ')':
			depth--
			i++
		default:
			i++
		}
	}
	if depth > 0 {
		return len(s)
	}
	return i
}

func scrubTwoTokenSecrets(argv []string) {
	for i := 1; i < len(argv); i++ {
		prev := argv[i-1]
		if secretFlagNamePattern.MatchString(prev) {
			argv[i] = redactedSecret
			continue
		}
		if i >= 2 && (argv[i-2] == "--setenv" || argv[i-2] == "-e" || argv[i-2] == "--env") && secretEnvKeyPattern.MatchString(prev) {
			argv[i] = redactedSecret
		}
	}
}

func cString(buf []byte) string {
	if idx := bytes.IndexByte(buf, 0); idx >= 0 {
		buf = buf[:idx]
	}
	return strings.ToValidUTF8(string(buf), "\uFFFD")
}

func splitArgv(raw []byte) ([]string, bool) {
	if len(raw) == 0 {
		return nil, false
	}
	trimmed := bytes.TrimRight(raw, "\x00")
	if len(trimmed) == 0 {
		return nil, false
	}
	parts := bytes.Split(trimmed, []byte{0})
	truncated := false
	if len(parts) > maxArgvElements {
		parts = parts[:maxArgvElements]
		truncated = true
	}
	out := make([]string, len(parts))
	for i, part := range parts {
		out[i] = strings.ToValidUTF8(string(part), "\uFFFD")
	}
	return out, truncated
}
