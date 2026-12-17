from contextlib import redirect_stderr
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zlib

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("build_pkg", HERE / "build-pkg.py")
pkg = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(pkg)

VERSION = "0.1.0-7e70485c4889"
TEAM = "GB932D44Y3"
CERTIFICATE = f"""Package "release.pkg":
   Status: signed by a developer certificate issued by Apple for distribution
   Certificate Chain:
    1. Developer ID Installer: Kontext (Europe) ({TEAM})
       Expires: 2030-01-01 00:00:00 +0000
    2. Developer ID Certification Authority
"""


class BuildTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name).resolve()
        self.output = self.root / "output"
        self.archive = self.root / f"kontext-cowork-edr-{VERSION}.tar.gz"
        self.signature = self.root / (self.archive.name + ".sig")
        self.signature.write_bytes(b"detached")
        self.write_archive()
        self.argv = ["--archive", str(self.archive), "--signature", str(self.signature),
                     "--output", str(self.output)]
        self.info = {
            "fingerprint": "BBBDFE996C02A0E482F116A6DE2037B4E5CF93B9",
            "signedAt": "2026-12-14T10:09:37Z",
            "expiresAt": "2027-06-12T10:09:37Z",
            "archiveSha256": hashlib.sha256(self.archive.read_bytes()).hexdigest(),
        }

    def write_archive(self, count=1, **fields):
        data = json.dumps({"schema": "kontext-cowork-edr-package-v1", "version": VERSION,
                           "contains_secrets": False, **fields}).encode()
        with tarfile.open(self.archive, "w:gz") as tar:
            for _ in range(count):
                entry = tarfile.TarInfo("manifest.json")
                entry.size = len(data)
                tar.addfile(entry, io.BytesIO(data))

    def test_release_options(self):
        args = pkg.parse_args(self.argv + ["--url-base", "https://example.test:8443/path/",
                                          "--min-claude-desktop", "19.123.4",
                                          "--expected-team-id", "1234ABC567"])
        self.assertEqual(args.url_base, "https://example.test:8443/path")
        self.assertEqual(args.expected_team_id, "1234ABC567")
        self.assertEqual(args.public_key, HERE / "approved-public-key.asc")
        self.assertEqual(args.min_claude_desktop, "19.123.4")

    def test_invalid_options(self):
        invalid = [["--url-base", url] for url in (
            "http://host", "https:///path", "https://user:pw@host", "https://@host",
            "https://host?", "https://host/#bad", "https://host:65536", "https://host:bad",
            "https://bad host", "https://host/\npath", "https://host\\bad",
        )]
        invalid.extend([["--expected-team-id", "bad"], ["--min-claude-desktop", "1.x"],
                        ["--notarize"], ["--sign-identity", " "],
                        ["--notarize", "--sign-identity", "Developer ID Installer: Example"]])
        with patch.dict(os.environ, {"NOTARY_KEYCHAIN_PROFILE": ""}):
            for options in invalid:
                with self.subTest(options=options), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                    pkg.parse_args(self.argv + options)

    def test_archive_version(self):
        self.assertEqual(pkg.sensor_version(self.archive, self.archive.name, VERSION), VERSION)
        for filename, expected in (("bad.tar.gz", None), (self.archive.name, "1.2.3")):
            with self.assertRaises(ValueError):
                pkg.sensor_version(self.archive, filename, expected)
        for fields in ({"count": 0}, {"count": 2}, {"version": "../test"}, {"version": 1},
                       {"schema": "unknown"}, {"contains_secrets": True}, {"extra": "X" * 65536}):
            self.write_archive(**fields)
            with self.assertRaises(ValueError):
                pkg.sensor_version(self.archive, self.archive.name, None)

    def test_verification_fails_before_packaging(self):
        args = pkg.parse_args(self.argv)
        with patch.object(pkg, "build_component") as component, patch.object(subprocess, "run") as run:
            for field in ("fingerprint", "archiveSha256"):
                run.return_value.stdout = json.dumps({**self.info, field: "0" * 64})
                with self.assertRaises(ValueError):
                    pkg.build(args)
            run.side_effect = subprocess.CalledProcessError(1, "go")
            with self.assertRaises(subprocess.CalledProcessError):
                pkg.build(args)
            component.assert_not_called()
        self.assertEqual(list(self.output.iterdir()), [])

    def test_installer_leaf_only(self):
        pkg.check_team(CERTIFICATE, TEAM)
        for output in ("", "Status: no signature", CERTIFICATE.replace("Installer", "Application"),
                       CERTIFICATE.replace("1.", "2."), CERTIFICATE * 2,
                       CERTIFICATE.replace("signed by", "untrusted signature by"),
                       CERTIFICATE.replace(TEAM, "BADTEAM000") + f"  2. Other ({TEAM})"):
            with self.subTest(output=output), self.assertRaises(ValueError):
                pkg.check_team(output, TEAM)

    def test_notarized_manifest_hashes_the_stapled_package(self):
        with patch.dict(os.environ, {"NOTARY_KEYCHAIN_PROFILE": "profile"}):
            args = pkg.parse_args(self.argv + ["--sign-identity", "Developer ID Installer: Example",
                                               "--notarize"])
        calls = []

        def run(cmd, **kwargs):
            self.assertTrue(kwargs["check"])
            calls.append(cmd[0] if cmd[0] != "xcrun" else cmd[1])
            stdout = ""
            if cmd[0] == "go":
                self.assertIn("verify", cmd)
                # Replacing the input after verification cannot change the staged files.
                self.archive.write_bytes(b"replacement")
                self.signature.write_bytes(b"replacement")
                stdout = json.dumps(self.info)
            elif cmd[0] == "pkgbuild":
                root = cmd[cmd.index("--root") + 1]
                payload = root / pkg.DESTINATION
                self.assertEqual(sorted(p.name for p in payload.iterdir()), [pkg.ARCHIVE, pkg.ARCHIVE + ".sig"])
                self.assertEqual(pkg.sha256(payload / pkg.ARCHIVE), self.info["archiveSha256"])
                self.assertEqual((payload / pkg.ARCHIVE).stat().st_mode & 0o777, 0o644)
                self.assertEqual(cmd[cmd.index("--version") + 1], "0.1.0.1797242977")
                self.assertEqual(cmd[cmd.index("--ownership") + 1], "recommended")
                script = cmd[cmd.index("--scripts") + 1] / "postinstall"
                self.assertEqual(script.read_bytes(), (HERE / "postinstall").read_bytes())
                self.assertEqual(script.stat().st_mode & 0o777, 0o755)
                cmd[-1].write_bytes(b"unsigned")
            elif cmd[0] == "productsign":
                cmd[-1].write_bytes(b"signed")
            elif cmd[0] == "pkgutil":
                self.assertEqual(cmd[1], "--check-signature")
                stdout = CERTIFICATE
            elif cmd[1] == "notarytool":
                self.assertIn("--wait", cmd)
                self.assertEqual(cmd[cmd.index("--keychain-profile") + 1], "profile")
                stdout = '{"status":"Accepted"}'
            elif cmd[1] == "stapler":
                cmd[-1].write_bytes(b"stapled")
            elif cmd[0] == "spctl":
                self.assertEqual(cmd[1:5], ["-a", "-vv", "-t", "install"])
            else:
                self.fail(cmd)
            return subprocess.CompletedProcess(cmd, 0, stdout)

        with patch.object(subprocess, "run", run), patch.object(pkg, "normalize_pkg", Path.replace):
            result = pkg.build(args)
        self.assertEqual(calls, ["go", "pkgbuild", "productsign", "pkgutil", "notarytool", "stapler", "spctl"])
        filename = f"kontext-cowork-edr-{VERSION}.pkg"
        digest = hashlib.sha256(b"stapled").hexdigest()
        self.assertEqual((self.output / filename).read_bytes(), b"stapled")
        self.assertEqual((self.output / "SHA256SUMS").read_text(), f"{digest}  {filename}\n")
        self.assertEqual(result, json.loads((self.output / "manifest.json").read_text()))
        self.assertRegex(result.pop("publishedAt"), r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertEqual(result, {
            "schemaVersion": "kontext-cowork-edr-releases-v1", "version": VERSION,
            "filename": filename, "url": f"https://releases.kontext.security/cowork-edr/v{VERSION}/{filename}",
            "sha256": digest, "sizeBytes": 7, "archiveSha256": self.info["archiveSha256"],
            "signatureSha256": hashlib.sha256(b"detached").hexdigest(),
            "signatureExpiresAt": self.info["expiresAt"], "teamId": TEAM,
            "bundleIdentifier": "security.kontext.cowork-edr",
            "vendorId": "06a9bcc2a0ed47cb8029fe34a059a5e8", "minClaudeDesktopVersion": "18.35363",
        })

    def test_failed_team_or_notarization_stops_pipeline(self):
        with patch.dict(os.environ, {"NOTARY_KEYCHAIN_PROFILE": "profile"}):
            args = pkg.parse_args(self.argv + ["--sign-identity", "Example", "--notarize"])
        for certificate, count in ((CERTIFICATE.replace(TEAM, "WRONGTEAM0"), 2), (CERTIFICATE, 3)):
            (self.root / "signed.pkg").touch()
            responses = [None, subprocess.CompletedProcess([], 0, certificate),
                         subprocess.CompletedProcess([], 0, '{"status":"Invalid"}')]
            with patch.object(subprocess, "run", side_effect=responses) as run, self.assertRaises(ValueError):
                pkg.sign(self.root / "release.pkg", args)
            self.assertEqual(run.call_count, count)

    def test_unsigned_xar_normalization(self):
        source, target = self.root / "input.pkg", self.root / "output.pkg"
        outputs = []
        for inode in (1, 2):
            xml = (f'<xar><toc><checksum style="sha1"><offset>0</offset><size>20</size></checksum>'
                   f'<file><inode>{inode}</inode><name>Payload</name></file></toc></xar>').encode()
            raw = zlib.compress(xml)
            header = struct.pack(">4sHHQQI", b"xar!", 28, 1, len(raw), len(xml), 1)
            source.write_bytes(header + raw + hashlib.sha1(raw).digest() + b"payload")
            pkg.normalize_pkg(source, target)
            outputs.append(target.read_bytes())
        self.assertEqual(*outputs)
        self.assertTrue(outputs[0].endswith(b"payload"))
        source.write_bytes(header + raw + b"X" * 20)
        with self.assertRaises(ValueError):
            pkg.normalize_pkg(source, target)


class PostinstallTest(unittest.TestCase):
    token = "ins_" + "Ab9_" * 7 + "0-Z_"
    valid = json.dumps({"installation_id": token}, indent=2).encode() + b"\n"

    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name).resolve()
        self.dest = self.root / "KontextCoworkEDR"
        self.dest.mkdir()
        self.args = self.dest / "kontext-cowork-edr.tar.gz.args"
        self.source = self.root / "Kontext/installation.json"
        self.source.parent.mkdir()
        script = (HERE / "postinstall").read_text()
        self.assertEqual(script.count("/Library/Application Support/"), 2)
        self.script = self.root / "postinstall"
        self.script.write_text('''stat() { echo 0:755; }
chown() { [ "$1" = root:wheel ] && [ -f "$2" ]; }
''' + script.replace("/Library/Application Support/", "$ROOT/"))

    def install(self, expected=0):
        result = subprocess.run(["/bin/sh", self.script], cwd=self.root, timeout=5,
                                env={"ROOT": str(self.root)}, capture_output=True, text=True)
        self.assertEqual(result.returncode, expected, result.stderr)
        self.assertEqual(list(self.dest.glob(".args.*")), [])

    def test_atomic_replacement_and_size_boundary(self):
        self.args.write_text("stale")
        old = self.root / "old"
        os.link(self.args, old)
        self.source.write_bytes(self.valid.ljust(256))
        self.source.chmod(0o600)
        self.install()
        self.assertEqual(old.read_text(), "stale")
        self.assertEqual(self.args.read_text(), self.token)
        self.assertEqual(self.args.stat().st_mode & 0o777, 0o644)

    def test_missing_symlink_fifo_and_directory_clear_stale_args(self):
        other = self.root / "other"
        other.write_bytes(self.valid)
        for kind in ("missing", "symlink", "fifo", "directory"):
            with self.subTest(kind=kind):
                if kind == "symlink":
                    self.source.symlink_to(other)
                elif kind == "fifo":
                    os.mkfifo(self.source)
                elif kind == "directory":
                    self.source.mkdir()
                self.args.write_text("stale")
                self.install()
                self.assertFalse(self.args.exists())
                if kind in ("symlink", "fifo"):
                    self.source.unlink()
        self.assertEqual(other.read_bytes(), self.valid)

    def test_invalid_input_clears_stale_args(self):
        for data in (b"", self.valid.ljust(257, b"\n"), self.valid + b"\0", self.valid + self.valid,
                     self.valid.replace(b"}", b',"other":1}'), self.valid.replace(b"ins_", b"INS_"),
                     self.valid.replace(b"ins_", b"ins_X"), self.valid.replace(b"0-Z_", b"0-Z"),
                     self.valid.replace(b"0-Z_", b"0+Z_"), self.valid.replace(b"0-Z_", b"0\nZ_"),
                     self.valid.replace(b"0-Z_", b"$(touch injected)"), self.valid + b"; touch injected"):
            with self.subTest(data=data):
                self.source.write_bytes(data)
                self.args.write_text("stale")
                self.install()
                self.assertFalse(self.args.exists())
                self.assertFalse((self.root / "injected").exists())

    def test_destination_symlinks_are_never_followed(self):
        self.source.write_bytes(self.valid)
        target = self.root / "target"
        target.write_text("safe")
        self.args.symlink_to(target)
        self.install(expected=1)
        self.assertTrue(self.args.is_symlink())
        self.source.unlink()
        self.install()
        self.assertFalse(self.args.is_symlink())
        self.assertEqual(target.read_text(), "safe")
        self.dest.rmdir()
        self.dest.symlink_to(self.source.parent)
        self.source.write_bytes(self.valid)
        self.install(expected=1)
        self.assertFalse(self.args.exists())


if __name__ == "__main__":
    unittest.main()
