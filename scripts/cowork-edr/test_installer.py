from pathlib import Path
import plistlib
import subprocess
import sys
import tempfile
import unittest


HERE = Path(__file__).resolve().parent
MOCKS = r"""
id() { echo 0; }
uname() { echo Linux; }
chown() { :; }
sleep() { :; }
runuser() { shift 3; "$@"; }
timeout() { shift; "$@"; }
kill() { [ "$2" = 4321 ] || exit 99; }
install() {
    if [ "$1" = -d ]; then mkdir -p "$8"; else cp "$7" "$8"; fi
}
rm() {
    flags=$1
    shift
    for path in "$@"; do
        case "$path" in "$ROOT"/*) ;; *) exit 99 ;; esac
    done
    command rm "$flags" "$@"
}
systemctl() {
    echo "$1" >> "$ROOT/calls"
    case "$1" in
        is-enabled) echo enabled ;;
        start)
            [ ! -e "$RUN/status.txt" ] || exit 98
            if [ -n "$STATUS" ]; then printf '%s\n' "$STATUS" > "$RUN/status.txt"; fi
            ;;
        show)
            if [ -e "$ROOT/queried" ]; then echo "$FINAL_PID"; else echo 4321; fi
            touch "$ROOT/queried"
            ;;
    esac
}
"""


class InstallerTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name).resolve()
        self.package = self.root / "package"
        self.config = self.root / "config"
        self.config.write_text('{"test":true}')
        self.state = self.root / "var/lib/kontext-cowork"
        self.runtime = self.root / "run/kontext-cowork"
        self.unit = self.root / "etc/systemd/system/kontext-cowork.service"
        for directory in (self.package / "bin", self.state, self.runtime,
                          self.unit.parent, self.root / "run/systemd/system"):
            directory.mkdir(parents=True)
        self.unit.touch()
        (self.package / self.unit.name).touch()
        (self.package / "bin/kontext-cowork-sensor-arm64").touch()
        (self.runtime / "status.txt").write_text("pid=4321\nstate=ready\nlocal_ready=true\n")
        for name in ("install.sh", "uninstall.sh"):
            script = (HERE / name).read_text()
            for prefix in ("/usr/local/lib/", "/etc/", "/run/", "/var/", "/proc/"):
                script = script.replace(prefix, '"$ROOT"' + prefix)
            (self.package / name).write_text(MOCKS + script)

    def install(self, status="", final_pid="4321"):
        result = subprocess.run(
            ["/bin/sh", self.package / "install.sh"], cwd=self.package,
            env={"PATH": "/usr/bin:/bin", "ROOT": str(self.root), "STATUS": status,
                 "FINAL_PID": final_pid, "COWORK_VM_ARCH": "arm64",
                 "COWORK_EDR_INTEGRATION_CONFIG_FILE": str(self.config)},
            capture_output=True, timeout=5, text=True,
        )
        self.assertIn(result.returncode, (0, 3, 4), result.stderr)
        return result

    def test_stale_status_cannot_pass(self):
        self.assertEqual(self.install().returncode, 4)

    def test_wrong_process_cannot_pass(self):
        self.assertEqual(self.install("pid=4322\nstate=ready\nlocal_ready=true").returncode, 4)

    def test_process_changed_during_check(self):
        self.assertEqual(self.install("pid=4321\nstate=ready\nlocal_ready=true", "4322").returncode, 4)

    def test_startup_is_not_ready(self):
        self.assertEqual(self.install("pid=4321\nstate=starting\nlocal_ready=true").returncode, 4)

    def test_only_known_failure_phase_is_reported(self):
        result = self.install("state=bpf_error\npid=4321\nlast_error=untrusted detail")
        self.assertEqual(result.returncode, 4)
        self.assertIn("state=bpf_error", result.stderr)
        self.assertNotIn("untrusted detail", result.stderr)

    def previous_state(self):
        previous = self.root / "volume/kontext-cowork"
        previous.mkdir(parents=True)
        (previous / "installation-id").write_text("old identity")
        (previous / "credentials.json").write_text("synthetic")
        (previous / "unrelated").touch()
        record = self.root / "etc/kontext-cowork/service.env"
        record.parent.mkdir()
        record.write_text(f"KONTEXT_COWORK_STATE_DIR={previous}\n")
        return previous, record

    def test_upgrade_transfers_previous_identity_once(self):
        previous, record = self.previous_state()
        result = self.install("pid=4321\nstate=ready\nlocal_ready=true")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(record.exists())
        self.assertEqual((self.state / "installation-id").read_text(), "old identity")
        self.assertEqual((self.state / "credentials.json").read_text(), "synthetic")
        self.assertEqual(list(previous.iterdir()), [previous / "unrelated"])

    def test_conflicting_state_is_preserved(self):
        previous, record = self.previous_state()
        (self.state / "credentials.json").write_text("different")
        self.assertEqual(self.install().returncode, 3)
        self.assertTrue(record.exists())
        self.assertTrue((previous / "installation-id").exists())
        self.assertEqual((self.state / "credentials.json").read_text(), "different")

    def test_migration_refuses_symlinked_credentials(self):
        previous, record = self.previous_state()
        (previous / "credentials.json").unlink()
        (previous / "credentials.json").symlink_to(self.config)
        self.assertEqual(self.install().returncode, 3)
        self.assertTrue(record.exists())
        self.assertFalse((self.state / "installation-id").exists())

    def test_managed_removal_cleans_only_known_previous_state(self):
        previous, record = self.previous_state()
        self.config.write_text('{"action":"uninstall"}')
        self.assertEqual(self.install().returncode, 0)
        self.assertFalse(record.exists())
        self.assertEqual(list(previous.iterdir()), [previous / "unrelated"])

    def test_local_initialization_required(self):
        self.assertEqual(self.install("pid=4321\nstate=degraded\nlocal_ready=false").returncode, 4)

    def test_offline_after_local_initialization(self):
        result = self.install("pid=4321\nstate=degraded\nlocal_ready=true")
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = (self.root / "calls").read_text().splitlines()
        self.assertIn("disable", calls)
        self.assertNotIn("enable", calls)
        self.assertNotIn("[Install]", (HERE / self.unit.name).read_text())

    def test_removal_profile_stops_and_cleans_up(self):
        profile = self.root / "removal.mobileconfig"
        subprocess.run([sys.executable, HERE / "mac-profile.py", "--remove-sensor",
                        "--output", profile], check=True, capture_output=True)
        payload = plistlib.loads(profile.read_bytes())["PayloadContent"][0]["PayloadContent"]
        policy = payload["com.anthropic.claudefordesktop"]["Forced"][0]["mcx_preference_settings"]
        self.config.write_text(policy["coworkEDRIntegrationConfig"])
        self.assertEqual(self.config.read_text(), '{"action":"uninstall"}')
        self.assertEqual(self.install().returncode, 0)
        self.assertEqual((self.root / "calls").read_text().splitlines(),
                         ["stop", "is-enabled", "disable", "daemon-reload"])
        for path in (self.state, self.runtime, self.unit):
            self.assertFalse(path.exists())
        self.assertEqual(self.install().returncode, 0)

    def test_removal_accepts_json_whitespace(self):
        for config in (b'{"action":"uninstall"}', b'{"action":"uninstall"}\n',
                       b'{\r\n\t"action" : "uninstall"\r\n}\r\n',
                       b'{"action":"uninstall"}'.ljust(256)):
            with self.subTest(config=config):
                self.state.mkdir(exist_ok=True)
                self.config.write_bytes(config)
                result = self.install()
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("sensor removed", result.stdout)
                self.assertFalse(self.state.exists())

    def test_oversized_removal_is_not_executed(self):
        self.config.write_bytes(b'{"action":"uninstall"}'.ljust(257))
        result = self.install("pid=4321\nstate=ready\nlocal_ready=true")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.state.is_dir())
        self.assertIn("sensor installed", result.stdout)

    def test_malformed_removal_strings_are_not_executed(self):
        for config in (b'{"act ion":"uninstall"}', b'{"action":"uninstall "}', b'{"action":"unin\x00stall"}'):
            with self.subTest(config=config):
                self.state.mkdir(exist_ok=True)
                self.config.write_bytes(config)
                result = self.install("pid=4321\nstate=ready\nlocal_ready=true")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue(self.state.is_dir())
                self.assertIn("sensor installed", result.stdout)

    def test_enrolment_config_is_staged_unchanged(self):
        config = b'{ "cloud_url": "https://example.com", "enrolment_token": "kxe_test" }\r\n'
        self.config.write_bytes(config)
        result = self.install("pid=4321\nstate=ready\nlocal_ready=true")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.root / "etc/kontext-cowork/enroll.json").read_bytes(), config)

    def test_symlink_cannot_request_removal(self):
        source = self.root / "request"
        source.write_text('{"action":"uninstall"}')
        self.config.unlink()
        self.config.symlink_to(source)
        self.assertEqual(self.install().returncode, 3)
        self.assertTrue(self.state.is_dir())

    def test_removal_waits_for_fallback_shutdown(self):
        (self.root / "run/systemd/system").rmdir()
        config_dir = self.root / "etc/kontext-cowork"
        config_dir.mkdir()
        (config_dir / "sensor.pid").write_text("4321")
        process = self.root / "proc/4321"
        process.mkdir(parents=True)
        link = process / "exe"
        link.symlink_to(self.root / "usr/local/lib/kontext-cowork/kontext-cowork-sensor")
        self.config.write_text('{"action":"uninstall"}')
        self.assertEqual(self.install().returncode, 4)
        self.assertTrue(self.state.is_dir())
        link.unlink()
        self.assertEqual(self.install().returncode, 0)
        self.assertFalse(self.state.exists())


if __name__ == "__main__":
    unittest.main()
