// Package opencode registers the OpenCode v1 plugin adapter.
package opencode

import (
	"github.com/kontext-security/kontext/internal/agent"
	"github.com/kontext-security/kontext/internal/hook"
	"github.com/kontext-security/kontext/internal/hookruntime"
)

func init() { agent.Register(OpenCode{}) }

type OpenCode struct{}

func (OpenCode) Name() string { return "opencode" }

func (a OpenCode) DecodeHookInput(input []byte) (hook.Event, error) {
	return hookruntime.DecodeOpenCodeEvent(input, a.Name())
}

func (OpenCode) EncodeHookResult(event hook.Event, result hook.Result) ([]byte, error) {
	return hookruntime.EncodeOpenCodeResult(event.HookName, result)
}
