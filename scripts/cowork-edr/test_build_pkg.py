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
import xml.etree.ElementTree as ET
import zlib

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("build_pkg", HERE / "build-pkg.py")
pkg = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(pkg)

VERSION = "0.1.0-7e70485c4889"
TEAM = "GB932D44Y3"
PAYLOAD = ".\n./kontext-cowork-edr.tar.gz\n./kontext-cowork-edr.tar.gz.sig\n"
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
        with patch.object(pkg, "build_distribution") as distribution, patch.object(subprocess, "run") as run:
            for field in ("fingerprint", "archiveSha256"):
                run.return_value.stdout = json.dumps({**self.info, field: "0" * 64})
                with self.assertRaises(ValueError):
                    pkg.build(args)
            run.side_effect = subprocess.CalledProcessError(1, "go")
            with self.assertRaises(subprocess.CalledProcessError):
                pkg.build(args)
            distribution.assert_not_called()
        self.assertEqual(list(self.output.iterdir()), [])

    def test_corrupt_inputs_exit_without_traceback(self):
        for error in (KeyError("signedAt"), zlib.error("bad compression"),
                      struct.error("short header"), ET.ParseError("invalid XML")):
            with self.subTest(error=error), patch.object(pkg, "build", side_effect=error):
                with self.assertRaises(SystemExit) as result:
                    pkg.main(self.argv)
                self.assertEqual(result.exception.code, f"build-pkg: {error}")

    def test_payload_allowlist(self):
        with patch.object(subprocess, "run") as run:
            for listing in ("", ".\n", PAYLOAD * 2, PAYLOAD + "./Library\n",
                            PAYLOAD + "./Library/Application Support\n", PAYLOAD + "./._other\n",
                            PAYLOAD + "./extra\n", PAYLOAD + "./kontext-cowork-edr.tar.gz.args\n"):
                run.return_value.stdout = listing
                with self.subTest(listing=listing), self.assertRaises(ValueError):
                    pkg.check_payload(self.archive, allow_appledouble=True)
            run.return_value.stdout = PAYLOAD + "./._kontext-cowork-edr.tar.gz\n"
            self.assertTrue(pkg.check_payload(self.archive, allow_appledouble=True))
            with self.assertRaises(ValueError):
                pkg.check_payload(self.archive)

    def test_appledouble_cleanup_keeps_bom_and_file_count_in_sync(self):
        component = self.root / "component.pkg"
        expanded = self.root / "expanded"
        rows = (".\t40755\t0/0\n"
                "./kontext-cowork-edr.tar.gz\t100644\t0/0\t7\t123\n"
                "./kontext-cowork-edr.tar.gz.sig\t100644\t0/0\t10\t456\n")
        sidecars = ("./._kontext-cowork-edr.tar.gz\t100644\t0/0\t0\t0\n"
                    "./._kontext-cowork-edr.tar.gz.sig\t100644\t0/0\t0\t0\n")

        def run(cmd, **kwargs):
            self.assertTrue(kwargs["check"])
            if cmd[:2] == ["xar", "-xf"]:
                (expanded / "PackageInfo").write_text(
                    f'<pkg-info install-location="{pkg.DESTINATION}"><payload numberOfFiles="5"/></pkg-info>')
            elif cmd[0] == "/usr/bin/tar":
                self.assertEqual(cmd[-3:-1], ["--exclude", "./._*"])
                (expanded / cmd[cmd.index("-czf") + 1]).write_text(cmd[-1])
            elif cmd[0] == "lsbom":
                return subprocess.CompletedProcess(cmd, 0, rows + sidecars)
            elif cmd[0] == "mkbom":
                self.assertEqual(cmd[2].read_text(), rows)
                self.assertEqual(cmd[-1], expanded / "Bom")
            elif cmd[:2] == ["xar", "--distribution"]:
                self.assertEqual(ET.parse(expanded / "PackageInfo").find("payload").get("numberOfFiles"), "3")
                for name in ("Payload", "Scripts"):
                    self.assertEqual((expanded / name).read_text(), "@" + name)
                self.assertIn(component, cmd)
            else:
                self.fail(cmd)

        with patch.object(subprocess, "run", side_effect=run) as commands:
            pkg.strip_appledouble(component)
        self.assertEqual([call.args[0][0] for call in commands.call_args_list],
                         ["xar", "/usr/bin/tar", "/usr/bin/tar", "lsbom", "mkbom", "xar"])

    def test_residual_sidecars_stop_distribution_before_signing(self):
        args = pkg.parse_args(self.argv + ["--sign-identity", "Example"])
        listing = subprocess.CompletedProcess([], 0, PAYLOAD + "./._kontext-cowork-edr.tar.gz\n")
        with patch.object(pkg, "verify", return_value=self.info), patch.object(pkg, "sign") as sign, \
                patch.object(pkg, "strip_appledouble") as strip, patch.object(pkg, "normalize_pkg"), \
                patch.object(subprocess, "run", side_effect=[None, listing, None, listing]):
            with self.assertRaisesRegex(ValueError, "unexpected package payload"):
                pkg.build(args)
            strip.assert_called_once()
            sign.assert_not_called()
        self.assertEqual(list(self.output.iterdir()), [])

    def test_installer_leaf_only(self):
        pkg.check_team(CERTIFICATE, TEAM)
        for output in ("", "Status: no signature", CERTIFICATE.replace("Installer", "Application"),
                       CERTIFICATE.replace("1.", "2."), CERTIFICATE * 2,
                       CERTIFICATE.replace("signed by", "untrusted signature by"),
                       CERTIFICATE.replace(TEAM, "BADTEAM000") + f"  2. Other ({TEAM})"):
            with self.subTest(output=output), self.assertRaises(ValueError):
                pkg.check_team(output, TEAM)

    @staticmethod
    def fake_distribution(payload, package, version, signed_at):
        package.write_bytes(b"distribution")

    def test_qa_builds_cannot_publish_a_release_manifest(self):
        for options in ([], ["--sign-identity", "Developer ID Installer: Example"]):
            args = pkg.parse_args(self.argv + options)
            with self.subTest(options=options), patch.object(pkg, "verify", return_value=self.info), \
                    patch.object(pkg, "build_distribution", self.fake_distribution), patch.object(pkg, "sign") as sign:
                result = pkg.build(args)
                self.assertEqual(sign.called, bool(options))
                self.assertFalse((self.output / "manifest.json").exists())
                qa = self.output / "manifest-unsigned.json"
                self.assertEqual(result, json.loads(qa.read_text()))
                self.assertNotIn("teamId", result)
                self.assertIs(result["signed"], False)
                self.assertIs(result["notarized"], False)
                qa.unlink()

    def test_qa_build_refuses_to_overwrite_a_release(self):
        self.output.mkdir()
        release = self.output / "manifest.json"
        release.write_text("existing release")
        with self.assertRaisesRegex(ValueError, "separate QA output directory"):
            pkg.build(pkg.parse_args(self.argv))
        self.assertEqual(release.read_text(), "existing release")

    def test_notarized_manifest_hashes_the_stapled_package(self):
        with patch.dict(os.environ, {"NOTARY_KEYCHAIN_PROFILE": "profile"}):
            args = pkg.parse_args(self.argv + ["--sign-identity", "Developer ID Installer: Example",
                                               "--notarize"])
        calls = []

        def run(cmd, **kwargs):
            self.assertTrue(kwargs["check"])
            calls.append(cmd[1] if cmd[0] in ("xcrun", "pkgutil") else cmd[0])
            stdout = ""
            if cmd[0] == "go":
                self.assertIn("verify", cmd)
                # Replacing the input after verification cannot change the staged files.
                self.archive.write_bytes(b"replacement")
                self.signature.write_bytes(b"replacement")
                stdout = json.dumps(self.info)
            elif cmd[0] == "pkgbuild":
                payload = cmd[cmd.index("--root") + 1]
                self.assertEqual(payload.name, "KontextCoworkEDR")
                self.assertEqual(cmd[cmd.index("--install-location") + 1],
                                 "/Library/Application Support/KontextCoworkEDR")
                self.assertEqual(sorted(p.name for p in payload.iterdir()), [pkg.ARCHIVE, pkg.ARCHIVE + ".sig"])
                self.assertEqual(pkg.sha256(payload / pkg.ARCHIVE), self.info["archiveSha256"])
                self.assertEqual((payload / pkg.ARCHIVE).stat().st_mode & 0o777, 0o644)
                self.assertEqual(cmd[cmd.index("--version") + 1], "0.1.0.1797242977")
                self.assertEqual(cmd[cmd.index("--ownership") + 1], "recommended")
                script = cmd[cmd.index("--scripts") + 1] / "postinstall"
                self.assertEqual(script.read_bytes(), (HERE / "postinstall").read_bytes())
                self.assertEqual(script.stat().st_mode & 0o777, 0o755)
                cmd[-1].write_bytes(b"component")
            elif cmd[:2] == ["pkgutil", "--payload-files"]:
                self.assertIn(cmd[-1].read_bytes(), (b"component", b"distribution"))
                stdout = PAYLOAD
            elif cmd[0] == "productbuild":
                self.assertEqual(cmd[1], "--package")
                self.assertEqual(cmd[2].read_bytes(), b"component")
                cmd[-1].write_bytes(b"distribution")
            elif cmd[0] == "productsign":
                self.assertEqual(cmd[-2].read_bytes(), b"distribution")
                cmd[-1].write_bytes(b"signed")
            elif cmd[0] == "pkgutil":
                self.assertEqual(cmd[1], "--check-signature")
                stdout = CERTIFICATE
            elif cmd[1] == "notarytool":
                self.assertIn("--wait", cmd)
                self.assertEqual(cmd[cmd.index("--timeout") + 1], "20m")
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
        self.assertEqual(calls, ["go", "pkgbuild", "--payload-files", "productbuild", "--payload-files",
                                 "productsign", "--check-signature", "notarytool", "stapler", "spctl"])
        filename = f"kontext-cowork-edr-{VERSION}.pkg"
        digest = hashlib.sha256(b"stapled").hexdigest()
        self.assertEqual((self.output / filename).read_bytes(), b"stapled")
        self.assertEqual((self.output / "SHA256SUMS").read_text(), f"{digest}  {filename}\n")
        self.assertEqual(result, json.loads((self.output / "manifest.json").read_text()))
        self.assertFalse((self.output / "manifest-unsigned.json").exists())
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
            def run(cmd, **kwargs):
                if cmd[0] == "productsign":
                    cmd[-1].write_bytes(b"signed")
                elif cmd[0] == "pkgutil":
                    return subprocess.CompletedProcess(cmd, 0, certificate)
                else:
                    self.assertEqual(cmd[:2], ["xcrun", "notarytool"])
                    return subprocess.CompletedProcess(cmd, 0, '{"status":"Invalid"}')

            with self.subTest(certificate=certificate), patch.object(pkg, "verify", return_value=self.info), \
                    patch.object(pkg, "build_distribution", self.fake_distribution), \
                    patch.object(subprocess, "run", side_effect=run) as commands, self.assertRaises(ValueError):
                pkg.build(args)
            self.assertEqual(commands.call_count, count)
            self.assertEqual(list(self.output.iterdir()), [])

    def test_unsigned_xar_normalization(self):
        source, target = self.root / "input.pkg", self.root / "output.pkg"
        outputs = []
        for inode in (1, 2):
            xml = (f'<xar><toc><checksum style="sha1"><offset>0</offset><size>20</size></checksum>'
                   f'<file><name>component.pkg</name><file><inode>{inode}</inode>'
                   f'<name>Payload</name></file></file></toc></xar>').encode()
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
        self.legacy = self.dest / "kontext-cowork-edr.args"
        self.source = self.root / "Kontext/installation.json"
        self.source.parent.mkdir()
        self.source.parent.chmod(0o755)
        script = (HERE / "postinstall").read_text()
        self.assertEqual(script.count("/Library/Application Support/"), 2)
        # Only the test copy trusts the unprivileged owner of the temporary directory.
        self.assertIn("$dir[4] == 0", script)
        script = script.replace("$dir[4] == 0", f"$dir[4] == {os.getuid()}")
        self.script = self.root / "postinstall"
        self.script.write_text('''stat() { echo 0:755; }
chown() { [ "$1" = root:wheel ] && [ -f "$2" ]; }
''' + script.replace("/Library/Application Support/", "$ROOT/"))

    def write_source(self, data):
        self.source.write_bytes(data)
        self.source.chmod(0o600)

    def install(self, volume="/"):
        result = subprocess.run(["/bin/sh", self.script, "test.pkg", "/", volume], cwd=self.root, timeout=5,
                                env={"ROOT": str(self.root)}, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(list(self.dest.glob(".args.*")), [])
        return result.stderr

    def test_non_root_target_volume_leaves_host_files_untouched(self):
        self.write_source(self.valid)
        self.args.write_text("stale")
        self.legacy.write_text("legacy")
        self.assertIn("non-root target volume", self.install("/Volumes/Other"))
        self.assertEqual(self.args.read_text(), "stale")
        self.assertEqual(self.legacy.read_text(), "legacy")
        self.assertEqual(self.source.read_bytes(), self.valid)

    def test_atomic_replacement_and_size_boundary(self):
        self.args.write_text("stale")
        self.legacy.write_text("legacy")
        old = self.root / "old"
        os.link(self.args, old)
        self.write_source(self.valid.ljust(256))
        self.install()
        self.assertEqual(old.read_text(), "stale")
        self.assertEqual(self.args.read_text(), self.token)
        self.assertFalse(self.legacy.exists())
        self.assertEqual(self.args.stat().st_mode & 0o777, 0o644)

    def test_missing_symlink_fifo_and_directory_clear_stale_args(self):
        other = self.root / "other"
        other.write_bytes(self.valid)
        other.chmod(0o600)
        for kind in ("missing", "symlink", "fifo", "directory"):
            with self.subTest(kind=kind):
                if kind == "symlink":
                    self.source.symlink_to(other)
                elif kind == "fifo":
                    os.mkfifo(self.source)
                elif kind == "directory":
                    self.source.mkdir()
                self.args.write_text("stale")
                self.legacy.write_text("legacy")
                self.install()
                self.assertFalse(self.args.exists())
                self.assertFalse(self.legacy.exists())
                if kind in ("symlink", "fifo"):
                    self.source.unlink()
        self.assertEqual(other.read_bytes(), self.valid)

    def test_unsafe_source_permissions_clear_stale_args(self):
        self.write_source(self.valid)
        for directory, file in ((0o777, 0o600), (0o1755, 0o600), (0o755, 0o666),
                                (0o755, 0o644), (0o755, 0o1600)):
            with self.subTest(directory=directory, file=file):
                self.source.parent.chmod(directory)
                self.source.chmod(file)
                self.args.write_text("stale")
                self.legacy.write_text("legacy")
                self.install()
                self.assertFalse(self.args.exists())
                self.assertFalse(self.legacy.exists())

    def test_symlinked_source_directory_clears_stale_args(self):
        self.write_source(self.valid)
        other = self.source.parent.rename(self.root / "other")
        self.source.parent.symlink_to(other)
        self.args.write_text("stale")
        self.install()
        self.assertFalse(self.args.exists())

    def test_source_directory_replacement_cannot_redirect_open(self):
        self.write_source(self.valid)
        replacement = self.root / "replacement"
        replacement.mkdir()
        replacement.chmod(0o755)
        other = replacement / self.source.name
        other.write_bytes(self.valid.replace(b"Ab9_", b"Xy1_"))
        other.chmod(0o600)
        script = self.script.read_text().replace("chdir($dir_fh)", """
            rename("Kontext", "original") or die $!;
            rename("replacement", "Kontext") or die $!;
            chdir($dir_fh)""")
        self.script.write_text(script)
        self.install()
        self.assertTrue((self.root / "original").is_dir())
        self.assertEqual(self.args.read_text(), self.token)

    def test_invalid_input_clears_stale_args(self):
        for data in (b"", self.valid.ljust(257, b"\n"), self.valid + b"\0", self.valid + self.valid,
                     self.valid.replace(b"}", b',"other":1}'), self.valid.replace(b"ins_", b"INS_"),
                     self.valid.replace(b"ins_", b"ins_X"), self.valid.replace(b"0-Z_", b"0-Z"),
                     self.valid.replace(b"0-Z_", b"0+Z_"), self.valid.replace(b"0-Z_", b"0\nZ_"),
                     self.valid.replace(b"0-Z_", b"$(touch injected)"), self.valid + b"; touch injected"):
            with self.subTest(data=data):
                self.write_source(data)
                self.args.write_text("stale")
                self.legacy.write_text("legacy")
                self.install()
                self.assertFalse(self.args.exists())
                self.assertFalse(self.legacy.exists())
                self.assertFalse((self.root / "injected").exists())

    def test_destination_symlinks_are_never_followed(self):
        self.write_source(self.valid)
        target = self.root / "target"
        target.write_text("safe")
        for valid in (True, False):
            with self.subTest(valid=valid):
                if not valid:
                    self.source.unlink()
                self.args.symlink_to(target)
                self.legacy.symlink_to(target)
                self.install()
                self.assertFalse(self.legacy.is_symlink())
                self.assertFalse(self.legacy.exists())
                self.assertFalse(self.args.is_symlink())
                if valid:
                    self.assertEqual(self.args.read_text(), self.token)
                    self.args.unlink()
                else:
                    self.assertFalse(self.args.exists())
                self.assertEqual(target.read_text(), "safe")
        self.dest.rmdir()
        self.dest.symlink_to(self.source.parent)
        self.write_source(self.valid)
        self.legacy.write_text("untouched")
        self.assertIn("unsafe staging directory", self.install())
        self.assertEqual(self.legacy.read_text(), "untouched")
        self.assertFalse(self.args.exists())

    def test_directory_at_args_path_does_not_break_install(self):
        self.args.mkdir()
        self.legacy.write_text("stale")
        self.write_source(self.valid)
        self.assertIn("unexpected host reference file type", self.install())
        self.assertFalse(self.legacy.exists())
        self.source.unlink()
        self.assertIn("could not clear host reference", self.install())
        self.assertEqual(list(self.args.iterdir()), [])

    def test_failed_write_cleans_temporary_file(self):
        self.write_source(self.valid)
        self.script.write_text(self.script.read_text().replace('chown() {', 'chown() { return 1;'))
        self.assertIn("could not update host reference", self.install())
        self.assertFalse(self.args.exists())


if __name__ == "__main__":
    unittest.main()
