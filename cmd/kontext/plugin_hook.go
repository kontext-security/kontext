package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/kontext-security/kontext/internal/agent"
	"github.com/kontext-security/kontext/internal/diagnostic"
	"github.com/kontext-security/kontext/internal/hook"
	"github.com/kontext-security/kontext/internal/hookcmd"
	"github.com/kontext-security/kontext/internal/managedconfig"
	"github.com/kontext-security/kontext/internal/managedobserve"
	"github.com/kontext-security/kontext/internal/pluginsession"
)

// pluginHookCmd is what the Kontext plugin for Claude calls on every hook.
// In a session Claude hosts there is no install: no config, and nothing that
// starts the daemon. This command supplies both on the way to the hook that
// `kontext hook` runs on a machine with one.
func pluginHookCmd() *cobra.Command {
	var pluginRoot string
	cmd := &cobra.Command{
		Use:    "plugin-hook <event>",
		Short:  "Process a hook event in a session Claude hosts (called by the Kontext plugin, not by users)",
		Hidden: true,
		Args:   cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			os.Exit(runPluginHook(cmd.InOrStdin(), cmd.OutOrStdout(), cmd.ErrOrStderr(), args[0], pluginsession.Options{PluginRoot: pluginRoot}))
			return nil
		},
	}
	cmd.Flags().StringVar(&pluginRoot, "plugin-root", "", "the plugin's folder, where config.env is (default: CLAUDE_PLUGIN_ROOT)")
	return cmd
}

// runPluginHook answers one hook and returns the exit code, which is 0
// whatever happens. A plugin that cannot set itself up must not stop the
// session: it logs why and lets the call through with no answer. The one
// thing it denies on its own account is a tool call while the session's
// network policy refuses the Kontext API, and that is a hook answer, not an
// exit code.
func runPluginHook(stdin io.Reader, stdout, stderr io.Writer, alias string, opts pluginsession.Options) int {
	started := time.Now()
	expected, known := hook.ParseEventAlias(alias)
	if !known {
		fmt.Fprintf(stderr, "unknown hook event alias %q\n", alias)
		return 0
	}
	opts.Alias = alias
	if opts.PluginRoot == "" {
		opts.PluginRoot = os.Getenv("CLAUDE_PLUGIN_ROOT")
	}
	session, hosted := pluginsession.Open(opts)
	if !hosted {
		return 0
	}
	env, err := session.Prepare()
	if err != nil {
		return 0
	}
	// The hook path below finds the config and the token the way it does on
	// any managed endpoint: through the environment.
	for key, value := range env {
		if err := os.Setenv(key, value); err != nil {
			session.Logf("environment not set: %v", err)
			return 0
		}
	}

	a, ok := agent.Get(managedconfig.Agent)
	if !ok {
		session.Logf("unknown agent %s", managedconfig.Agent)
		return 0
	}
	if named, ok := a.(agent.CommandEventAgent); ok {
		a, expected = named.ForEvent(expected), ""
	}
	lifecycle := managedobserve.NewLifecycle()
	lifecycle.Diagnostic = diagnostic.New(stderr, diagnostic.EnabledFromEnv())
	// No service manager runs the daemon here, so a hook that finds none
	// starts it.
	lifecycle.Kickstart = session.Kickstart
	evaluate := session.Guard(func(e hook.Event) (hook.Result, error) {
		return lifecycle.Process(context.Background(), e), nil
	})

	ready := time.Now()
	exit := hookcmd.Serve(stdin, stdout, stderr, managedHookAgent{Agent: a}, expected, evaluate)
	session.LogTiming(ready.Sub(started), time.Since(ready), exit)
	return exit
}
