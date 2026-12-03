package deviceid

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
)

const sampleIoregOutput = `+-o MacBookAir10,1  <class IOPlatformExpertDevice, id 0x100000112, registered, matched, active, busy 0 (2 ms), retain 40>
    {
      "IOPlatformSerialNumber" = "C02XXXXXXXXX"
      "IOPlatformUUID" = "0f3a45b2-1c4d-4e5f-8a9b-0c1d2e3f4a5b"
      "board-id" = <"Mac-XXXX">
    }
`

func stubRunCommand(t *testing.T, fn func(ctx context.Context, name string, args ...string) (string, error)) {
	t.Helper()
	previous := runCommand
	runCommand = fn
	t.Cleanup(func() { runCommand = previous })
}

func TestPlatformUUIDParsesAndUppercasesIoregOutput(t *testing.T) {
	stubRunCommand(t, func(_ context.Context, name string, args ...string) (string, error) {
		if name != "/usr/sbin/ioreg" {
			t.Fatalf("command = %q, want absolute ioreg path (launchd has a minimal PATH)", name)
		}
		return sampleIoregOutput, nil
	})

	uuid, err := PlatformUUID(context.Background())
	if err != nil {
		t.Fatalf("PlatformUUID() error = %v", err)
	}
	if uuid != "0F3A45B2-1C4D-4E5F-8A9B-0C1D2E3F4A5B" {
		t.Fatalf("PlatformUUID() = %q, want uppercased UUID", uuid)
	}
}

func TestPlatformUUIDErrors(t *testing.T) {
	t.Run("command failure", func(t *testing.T) {
		stubRunCommand(t, func(context.Context, string, ...string) (string, error) {
			return "", errors.New("exec: not found")
		})
		if _, err := PlatformUUID(context.Background()); err == nil {
			t.Fatal("PlatformUUID() error = nil, want command failure surfaced")
		}
	})

	t.Run("uuid absent", func(t *testing.T) {
		stubRunCommand(t, func(context.Context, string, ...string) (string, error) {
			return `{"IOPlatformSerialNumber" = "C02XXXXXXXXX"}`, nil
		})
		if _, err := PlatformUUID(context.Background()); err == nil {
			t.Fatal("PlatformUUID() error = nil, want parse failure")
		}
	})
}

// The expected values are fixed vectors, computed independently. If this test
// fails after touching Key, the derivation changed — which silently detaches
// every already-reported device key from the machines that reported them. Do
// not update the vectors without a hosted-side migration plan.
func TestKeyMatchesFixedVectors(t *testing.T) {
	key, err := Key("0F3A45B2-1C4D-4E5F-8A9B-0C1D2E3F4A5B", "org_acme")
	if err != nil {
		t.Fatalf("Key() error = %v", err)
	}
	if key != "dk_UGFHI3h-97Mpwk-odh5SGTOJwzLHaxCx_lW2QY5Vtzk" {
		t.Fatalf("Key() = %q, want pinned vector", key)
	}

	other, err := Key("0F3A45B2-1C4D-4E5F-8A9B-0C1D2E3F4A5B", "org_other")
	if err != nil {
		t.Fatalf("Key() error = %v", err)
	}
	if other != "dk_wOHaCumCEoXxMGJTl7KiZ-AranWDM3LpSgC8zass4UQ" {
		t.Fatalf("Key() = %q, want pinned vector", other)
	}
	if key == other {
		t.Fatal("same machine in two workspaces derived one key; workspaces must be unlinkable")
	}
}

func TestKeyNormalizesInputCase(t *testing.T) {
	upper, err := Key("0F3A45B2-1C4D-4E5F-8A9B-0C1D2E3F4A5B", "org_acme")
	if err != nil {
		t.Fatalf("Key() error = %v", err)
	}
	lower, err := Key(" 0f3a45b2-1c4d-4e5f-8a9b-0c1d2e3f4a5b ", "org_acme")
	if err != nil {
		t.Fatalf("Key() error = %v", err)
	}
	if upper != lower {
		t.Fatalf("Key() case-sensitive: %q != %q; the same hardware must derive one key", upper, lower)
	}
}

func TestKeyRequiresBothInputs(t *testing.T) {
	if _, err := Key("", "org_acme"); err == nil {
		t.Fatal("Key() with blank UUID = nil error, want refusal")
	}
	if _, err := Key("0F3A45B2-1C4D-4E5F-8A9B-0C1D2E3F4A5B", " "); err == nil {
		t.Fatal("Key() with blank organization id = nil error, want refusal (unkeyed digests are linkable)")
	}
}

func TestKeyShape(t *testing.T) {
	key, err := Key("0F3A45B2-1C4D-4E5F-8A9B-0C1D2E3F4A5B", "org_acme")
	if err != nil {
		t.Fatalf("Key() error = %v", err)
	}
	if !strings.HasPrefix(key, "dk_") {
		t.Fatalf("Key() = %q, want dk_ prefix", key)
	}
	if len(key) != len("dk_")+43 {
		t.Fatalf("len(Key()) = %d, want 3+43 (raw-url base64 of 32 bytes)", len(key))
	}
}

// K_dev is stable for one Mac and workspace and differs across workspaces,
// so identical hooks are never linkable between organizations.
func TestHookInventoryKeySeparatesWorkspaces(t *testing.T) {
	const mac = "0F3A45B2-1C4D-4E5F-8A9B-0C1D2E3F4A5B"
	a1, err := HookInventoryKey(mac, "org_acme")
	if err != nil {
		t.Fatal(err)
	}
	a2, _ := HookInventoryKey(strings.ToLower(mac), " org_acme ")
	b, _ := HookInventoryKey(mac, "org_other")
	other, _ := HookInventoryKey("11111111-2222-3333-4444-555555555555", "org_acme")
	if !bytes.Equal(a1, a2) {
		t.Fatal("key not stable within one workspace")
	}
	if bytes.Equal(a1, b) || bytes.Equal(a1, other) {
		t.Fatal("key shared across workspaces or Macs")
	}
}

const sessionAccount = "7c9e6679-7425-40de-944b-e07fc1f90ae7"

// The expected values are fixed vectors, computed independently. If this test
// fails after touching HostedSessionKey, the derivation changed: sessions on
// the new build no longer replace the rows of sessions on the old one, and
// each person's rows pile up in Inventory again. Do not update the vectors
// without a plan for the rows already there.
func TestHostedSessionKeyMatchesFixedVectors(t *testing.T) {
	for _, tc := range []struct{ surface, org, want string }{
		{"cowork-cloud", "org_acme", "dk_lfvaeyYg4NmmmgLUe75VE-qajetKw69G0gnob3IYQ70"},
		{"claude-code-cloud", "org_acme", "dk_f0BohbHGuoYAsVghG22sLoXuc1jBHB194fWlggtsc1Y"},
		{"cowork-cloud", "org_other", "dk_Xqe0PRfUNV5he2dP0Pb5wgwBs4fMHI2cvghhP8iFxOU"},
	} {
		key, err := HostedSessionKey(sessionAccount, tc.surface, tc.org)
		if err != nil {
			t.Fatalf("HostedSessionKey(%s, %s) error = %v", tc.surface, tc.org, err)
		}
		if key != tc.want {
			t.Fatalf("HostedSessionKey(%s, %s) = %q, want pinned vector %q", tc.surface, tc.org, key, tc.want)
		}
	}
}

// One person's sessions of one kind share a key, however Claude spells the
// account. Another person, another kind of session and another workspace
// each get a key of their own.
func TestHostedSessionKeyIsOnePerPersonSurfaceAndWorkspace(t *testing.T) {
	key := func(account, surface, org string) string {
		t.Helper()
		k, err := HostedSessionKey(account, surface, org)
		if err != nil {
			t.Fatalf("HostedSessionKey(%q, %q, %q) error = %v", account, surface, org, err)
		}
		return k
	}
	base := key(sessionAccount, "cowork-cloud", "org_acme")
	if again := key(" "+strings.ToUpper(sessionAccount)+" ", " cowork-cloud ", " org_acme "); again != base {
		t.Fatalf("the same account, spelled in capitals with spaces, derived %q, want %q", again, base)
	}
	for name, other := range map[string]string{
		"another person":    key("0f8fad5b-d9cb-469f-a165-70867728950e", "cowork-cloud", "org_acme"),
		"another surface":   key(sessionAccount, "claude-code-cloud", "org_acme"),
		"another workspace": key(sessionAccount, "cowork-cloud", "org_other"),
	} {
		if other == base {
			t.Fatalf("%s derived the same key %q", name, base)
		}
	}
}

// A hosted session's key is never a machine's key, so a session cannot
// remove a laptop's row nor a laptop a session's, whatever ids they hold.
func TestHostedSessionKeyIsNeverAMachinesKey(t *testing.T) {
	machine, err := Key(sessionAccount, "org_acme")
	if err != nil {
		t.Fatal(err)
	}
	for _, surface := range []string{"cowork-cloud", "claude-code-cloud", "cowork-local-vm"} {
		session, err := HostedSessionKey(sessionAccount, surface, "org_acme")
		if err != nil {
			t.Fatal(err)
		}
		if session == machine {
			t.Fatalf("a %s session and a machine with the same id share the key %q", surface, session)
		}
	}
}

func TestHostedSessionKeyRequiresEveryInput(t *testing.T) {
	for name, in := range map[string][3]string{
		"no account":      {" ", "cowork-cloud", "org_acme"},
		"no surface":      {sessionAccount, "", "org_acme"},
		"no organization": {sessionAccount, "cowork-cloud", " "},
	} {
		if key, err := HostedSessionKey(in[0], in[1], in[2]); err == nil {
			t.Fatalf("%s: HostedSessionKey() = %q, want refusal", name, key)
		}
	}
}

// The hosted API stores both kinds of key in one column, so they have one
// shape.
func TestHostedSessionKeyShape(t *testing.T) {
	key, err := HostedSessionKey(sessionAccount, "cowork-cloud", "org_acme")
	if err != nil {
		t.Fatalf("HostedSessionKey() error = %v", err)
	}
	if !strings.HasPrefix(key, "dk_") || len(key) != len("dk_")+43 {
		t.Fatalf("HostedSessionKey() = %q, want dk_ and 43 characters, as Key() gives", key)
	}
}
