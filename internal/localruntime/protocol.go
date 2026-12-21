package localruntime

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"

	"github.com/kontext-security/kontext/internal/hook"
)

type EvaluateRequest struct {
	Type                string          `json:"type"`
	SessionID           string          `json:"session_id,omitempty"`
	Agent               string          `json:"agent"`
	HookEvent           string          `json:"hook_event"`
	ToolName            string          `json:"tool_name"`
	ToolInput           json.RawMessage `json:"tool_input,omitempty"`
	ToolResponse        json.RawMessage `json:"tool_response,omitempty"`
	ToolUseID           string          `json:"tool_use_id"`
	CWD                 string          `json:"cwd"`
	TranscriptPath      string          `json:"transcript_path,omitempty"`
	AgentTranscriptPath string          `json:"agent_transcript_path,omitempty"`
	Model               string          `json:"model,omitempty"`
	PermissionMode      string          `json:"permission_mode,omitempty"`
	FullDiskAccess      *bool           `json:"full_disk_access,omitempty"`
	DurationMs          *int64          `json:"duration_ms,omitempty"`
	ChildSessionID      string          `json:"child_session_id,omitempty"`
	Error               string          `json:"error,omitempty"`
	IsInterrupt         *bool           `json:"is_interrupt,omitempty"`
	UserRequest         string          `json:"user_request,omitempty"`
	ToolSchemas         json.RawMessage `json:"available_tool_schemas,omitempty"`
	// Usage is native, tool-linked model metadata. Keep it separate from
	// user-controlled tool arguments and results.
	Usage []hook.MessageUsage `json:"usage,omitempty"`
	// CodexProxy is a CodexProxyRequestType request's question, as the Codex
	// proxy encodes it.
	CodexProxy json.RawMessage `json:"codex_proxy,omitempty"`
	// Browser is a BrowserRequestType request's message from the browser
	// extension, as `kontext browser-host` relays it (browser/contract).
	Browser json.RawMessage `json:"browser,omitempty"`
	// Capabilities names what the hook understands beyond one request and
	// one answer, such as HoldCapability. A daemon uses a capability only
	// when the request names it, so a hook that predates one is never sent
	// a frame it cannot read; a daemon that predates one ignores the field.
	Capabilities []string `json:"capabilities,omitempty"`
}

// HoldCapability says the hook reads a HoldResultType frame before the
// answer and keeps waiting for the time the frame names.
const HoldCapability = "hold"

// HoldResultType marks a frame the daemon sends before the answer when it
// holds a PreToolUse call until its policy arrives. HoldMs says how long at
// most; the answer follows on the same connection.
const HoldResultType = "hold"

// Accepts reports whether the request names the capability.
func (r *EvaluateRequest) Accepts(capability string) bool {
	for _, have := range r.Capabilities {
		if have == capability {
			return true
		}
	}
	return false
}

type EvaluateResult struct {
	Type       string `json:"type"`
	Decision   string `json:"decision,omitempty"`
	Allowed    bool   `json:"allowed"`
	Reason     string `json:"reason"`
	ReasonCode string `json:"reason_code,omitempty"`
	RequestID  string `json:"request_id,omitempty"`
	Mode       string `json:"mode,omitempty"`
	Epoch      string `json:"epoch,omitempty"`
	// EventID is the persisted decision row's ID — pre-minted when the
	// runtime answers before persisting — so a hook client can correlate
	// its response with the eventual record.
	EventID      string         `json:"event_id,omitempty"`
	UpdatedInput map[string]any `json:"updated_input,omitempty"`
	// CompactToolOutput offers tool output compaction for this PostToolUse:
	// the hook may then send a CompactRequestType request. A daemon that
	// predates the request never offers it.
	CompactToolOutput bool `json:"compact_tool_output,omitempty"`
	// HoldMs, on a HoldResultType frame, is the longest the daemon will hold
	// the call before it answers.
	HoldMs int64 `json:"hold_ms,omitempty"`
}

// CompactRequestType marks a request for tool output compaction instead of
// an evaluation. It carries the PostToolUse event; the answer is a
// CompactResult.
const CompactRequestType = "compact_tool_output"

// CodexProxyRequestType marks a request from the Codex proxy about a model
// request it carries, instead of a hook's. The answer is a CodexProxyResult.
const CodexProxyRequestType = "codex_proxy"

// CapabilitiesRequestType asks the daemon what it supports, before a client
// sends a request an older daemon would treat as ordinary activity. An older
// daemon answers it as an undecodable hook request, which records nothing.
const CapabilitiesRequestType = "capabilities"

// CapabilitiesResult answers a CapabilitiesRequestType request.
type CapabilitiesResult struct {
	Type string `json:"type"`
	// HookVerify: the daemon answers `kontext hooks verify` probes itself.
	HookVerify bool `json:"hook_verify,omitempty"`
}

// CapabilitiesResultType is CapabilitiesResult's type.
const CapabilitiesResultType = "capabilities_result"

// CodexProxyResult answers a CodexProxyRequestType request.
type CodexProxyResult struct {
	Type   string          `json:"type"`
	Answer json.RawMessage `json:"answer,omitempty"`
}

// BrowserRequestType marks a message from the browser extension, relayed by
// `kontext browser-host`, instead of a hook's. The answer is a BrowserResult.
const BrowserRequestType = "browser"

// BrowserResult answers a BrowserRequestType request with the daemon's answer
// to the extension, which the host writes back unchanged.
type BrowserResult struct {
	Type   string          `json:"type"`
	Answer json.RawMessage `json:"answer,omitempty"`
}

// CompactResult answers a CompactRequestType request: the tool response the
// agent should see instead, or none to leave the output unchanged.
type CompactResult struct {
	Type              string          `json:"type"`
	UpdatedToolOutput json.RawMessage `json:"updated_tool_output,omitempty"`
}

// WriteMessage writes v as one frame. It does not HTML-escape, which
// json.Marshal does even inside a json.RawMessage: a relayed browser message
// keeps its bytes, and so its size against the contract's limit.
func WriteMessage(conn net.Conn, v any) error {
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(v); err != nil {
		return fmt.Errorf("marshal: %w", err)
	}
	data := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))

	length := uint32(len(data))
	if err := binary.Write(conn, binary.BigEndian, length); err != nil {
		return fmt.Errorf("write length: %w", err)
	}
	if _, err := conn.Write(data); err != nil {
		return fmt.Errorf("write payload: %w", err)
	}
	return nil
}

func ReadMessage(conn net.Conn, v any) error {
	var length uint32
	if err := binary.Read(conn, binary.BigEndian, &length); err != nil {
		return fmt.Errorf("read length: %w", err)
	}

	if length > 10*1024*1024 {
		return fmt.Errorf("message too large: %d bytes", length)
	}

	data := make([]byte, length)
	if _, err := io.ReadFull(conn, data); err != nil {
		return fmt.Errorf("read payload: %w", err)
	}

	return json.Unmarshal(data, v)
}
