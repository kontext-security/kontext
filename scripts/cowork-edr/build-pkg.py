#!/usr/bin/env python3
"""Wrap a verified Cowork EDR release in a macOS installer without enrolment data."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tarfile
import tempfile
from typing import Optional
from urllib.parse import urlsplit
import xml.etree.ElementTree as ET
import zlib

HERE = Path(__file__).resolve().parent
FINGERPRINT = "BBBDFE996C02A0E482F116A6DE2037B4E5CF93B9"
IDENTIFIER = "security.kontext.cowork-edr"
VENDOR = "06a9bcc2a0ed47cb8029fe34a059a5e8"
ARCHIVE = "kontext-cowork-edr.tar.gz"
DESTINATION = "/Library/Application Support/KontextCoworkEDR"
PAYLOAD_FILES = {".", f"./{ARCHIVE}", f"./{ARCHIVE}.sig"}
APPLEDOUBLE_FILES = {f"./._{ARCHIVE}", f"./._{ARCHIVE}.sig"}


def parse_args(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive", required=True, type=Path)
    p.add_argument("--signature", required=True, type=Path)
    p.add_argument("--output", required=True, type=Path)
    p.add_argument("--public-key", type=Path, default=HERE / "approved-public-key.asc")
    p.add_argument("--version", help="require this exact version in the signed archive")
    p.add_argument("--url-base", default="https://releases.kontext.security/cowork-edr")
    p.add_argument("--min-claude-desktop", default="18.35363")
    p.add_argument("--sign-identity", help="Developer ID Installer signing identity")
    p.add_argument("--expected-team-id", default="GB932D44Y3")
    p.add_argument("--notarize", action="store_true", help="use NOTARY_KEYCHAIN_PROFILE")
    args = p.parse_args(argv)
    try:
        url = urlsplit(args.url_base)
        if (url.scheme != "https" or not url.hostname or url.username is not None
                or url.port == 0 or url.netloc.endswith(":")
                or re.search(r"[?#\\\x00-\x20\x7f]", args.url_base)):
            raise ValueError("expected HTTPS URL without credentials, query or fragment")
    except ValueError as exc:
        p.error(f"invalid --url-base: {exc}")
    args.url_base = args.url_base.rstrip("/")
    if not re.fullmatch(r"[A-Z0-9]{10}", args.expected_team_id):
        p.error("invalid --expected-team-id")
    if not re.fullmatch(r"[0-9]+(?:\.[0-9]+)+", args.min_claude_desktop):
        p.error("invalid --min-claude-desktop")
    if args.sign_identity is not None and not args.sign_identity.strip():
        p.error("empty --sign-identity")
    if args.notarize and not args.sign_identity:
        p.error("--notarize requires --sign-identity")
    args.profile = os.environ.get("NOTARY_KEYCHAIN_PROFILE", "").strip()
    if args.notarize and not args.profile:
        p.error("--notarize requires NOTARY_KEYCHAIN_PROFILE")
    return args


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify(archive: Path, signature: Path, public_key: Path) -> dict:
    result = subprocess.run(
        ["go", "run", "-mod=readonly", ".", "verify", "--archive", archive,
         "--signature", signature, "--public-key", public_key.resolve()],
        cwd=HERE / "sign", check=True, text=True, stdout=subprocess.PIPE,
    )
    info = json.loads(result.stdout)
    if info["fingerprint"] != FINGERPRINT or info["archiveSha256"] != sha256(archive):
        raise ValueError("unexpected OpenPGP fingerprint or archive digest")
    return info


def sensor_version(archive: Path, filename: str, expected: Optional[str]) -> str:
    with tarfile.open(archive, "r:gz") as tar:
        manifests = [entry for entry in tar if entry.name == "manifest.json"]
        if len(manifests) != 1 or not manifests[0].isfile() or manifests[0].size > 65536:
            raise ValueError("expected one regular archive manifest")
        with tar.extractfile(manifests[0]) as source:
            manifest = json.load(source)
    if (not isinstance(manifest, dict) or manifest.get("schema") != "kontext-cowork-edr-package-v1"
            or manifest.get("contains_secrets") is not False):
        raise ValueError("expected a secret-free Cowork EDR archive")
    version = manifest.get("version")
    if not isinstance(version, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+_-]{0,62}", version):
        raise ValueError("invalid sensor version")
    if filename != f"kontext-cowork-edr-{version}.tar.gz" or (expected is not None and expected != version):
        raise ValueError("archive version does not match filename or requested version")
    return version


def normalize_pkg(source: Path, target: Path) -> None:
    # Strip local metadata from the distribution and nested component before
    # productsign. Heap offsets are relative to the end of the XAR TOC.
    header = struct.Struct(">4sHHQQI")
    with source.open("rb") as src, target.open("wb") as dst:
        magic, size, version, compressed, length, algorithm = header.unpack(src.read(header.size))
        if (magic, size, version, algorithm) != (b"xar!", header.size, 1, 1):
            raise ValueError("unexpected productbuild XAR format")
        raw = src.read(compressed)
        # XAR v1 headers require a SHA-1 TOC checksum (algorithm=1); integrity
        # for distribution comes from productsign and our SHA-256 manifest.
        if hashlib.sha1(raw, usedforsecurity=False).digest() != src.read(20):
            raise ValueError("invalid XAR table checksum")
        xml = zlib.decompress(raw)
        root = ET.fromstring(xml)
        toc = root.find("toc")
        if (len(xml) != length or toc is None or toc.findtext("checksum/offset") != "0"
                or toc.findtext("checksum/size") != "20" or toc.find("signature") is not None):
            raise ValueError("expected unsigned productbuild output")
        for parent in [toc, *toc.iter("file")]:
            for field in list(parent):
                if field.tag in {"creation-time", "inode", "deviceno", "uid", "user", "gid", "group",
                                 "atime", "mtime", "ctime", "FinderCreateTime"}:
                    parent.remove(field)
        xml = ET.tostring(root, encoding="utf-8", xml_declaration=True)
        raw = zlib.compress(xml)
        dst.write(header.pack(magic, size, version, len(raw), len(xml), algorithm))
        dst.write(raw)
        dst.write(hashlib.sha1(raw, usedforsecurity=False).digest())
        shutil.copyfileobj(src, dst)


def check_payload(package: Path, *, allow_appledouble: bool = False) -> bool:
    """Reject missing, duplicate or unexpected paths and report whether cleanup is needed."""
    result = subprocess.run(["pkgutil", "--payload-files", package], check=True,
                            text=True, stdout=subprocess.PIPE)
    entries = result.stdout.splitlines()
    names = set(entries)
    allowed = PAYLOAD_FILES | APPLEDOUBLE_FILES if allow_appledouble else PAYLOAD_FILES
    if len(entries) != len(names) or not PAYLOAD_FILES <= names <= allowed:
        raise ValueError(f"unexpected package payload: {entries!r}")
    return names != PAYLOAD_FILES


def strip_appledouble(component: Path) -> None:
    # pkgbuild can synthesize ._* files for com.apple.provenance even in a
    # pristine staging tree. Filter the archived entries, keeping the BOM
    # and PackageInfo in sync, before productbuild wraps the component.
    expanded = component.parent / "expanded"
    expanded.mkdir()
    subprocess.run(["xar", "-xf", component], cwd=expanded, check=True)
    for name in ("Payload", "Scripts"):
        subprocess.run(["/usr/bin/tar", "--format", "odc", "--options", "gzip:!timestamp",
                        "-czf", name + ".clean", "--exclude", "./._*", "@" + name],
                       cwd=expanded, check=True)
        (expanded / (name + ".clean")).replace(expanded / name)
    bom = expanded / "Bom"
    rows = subprocess.run(["lsbom", bom], check=True, text=True, stdout=subprocess.PIPE).stdout
    records = [row for row in rows.splitlines() if row.partition("\t")[0] not in APPLEDOUBLE_FILES]
    if sorted(row.partition("\t")[0] for row in records) != sorted(PAYLOAD_FILES):
        raise ValueError("unexpected component BOM")
    listing = expanded / "files"
    listing.write_text("\n".join(records) + "\n")
    subprocess.run(["mkbom", "-i", listing, bom], check=True)
    info = ET.parse(expanded / "PackageInfo")
    payload = info.find("payload")
    if payload is None or info.getroot().get("install-location") != DESTINATION:
        raise ValueError("unexpected component PackageInfo")
    payload.set("numberOfFiles", str(len(records)))
    info.write(expanded / "PackageInfo", encoding="utf-8", xml_declaration=True)
    subprocess.run(["xar", "--distribution", "--compression=none", "-cf", component,
                    "Bom", "PackageInfo", "Payload", "Scripts"], cwd=expanded, check=True)


def build_distribution(payload: Path, package: Path, version: str, signed_at: str) -> None:
    epoch = int(datetime.strptime(signed_at, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp())
    # Keep git-suffixed releases distinct in the numeric installer receipt.
    prefix = re.match(r"[0-9]+(?:\.[0-9]+){0,2}", version)
    numeric = prefix.group() if prefix else "0"
    if numeric != version:
        numeric += f".{epoch}"
    work = package.parent
    scripts = work / "scripts"
    scripts.mkdir()
    shutil.copyfile(HERE / "postinstall", scripts / "postinstall")
    for folder in (payload, scripts):
        for path in [folder, *folder.iterdir()]:
            path.chmod(0o755 if path.is_dir() or path.name == "postinstall" else 0o644)
            os.utime(path, (epoch, epoch))
    component = work / "component.pkg"
    subprocess.run(
        ["pkgbuild", "--root", payload, "--scripts", scripts, "--identifier", IDENTIFIER,
         "--version", numeric, "--install-location", DESTINATION, "--ownership", "recommended",
         "--compression", "legacy", component],
        check=True,
    )
    if check_payload(component, allow_appledouble=True):
        strip_appledouble(component)
    distribution = work / "distribution.pkg"
    subprocess.run(["productbuild", "--package", component, distribution], check=True)
    normalize_pkg(distribution, package)
    check_payload(package)


def check_team(output: str, expected: str) -> None:
    status = re.findall(r"^[ \t]*Status: (.+)$", output, re.M)
    trusted = {
        "signed by a developer certificate issued by Apple for distribution",
        "signed by a certificate trusted by macOS",
        "signed by a certificate trusted by Mac OS X",
    }
    if len(status) != 1 or status[0].strip() not in trusted:
        raise ValueError("pkgutil did not report a trusted installer signature")
    leaves = re.findall(r"^[ \t]*1\. (.+)$", output, re.M)
    if len(leaves) != 1 or not re.fullmatch(rf"Developer ID Installer: .+ \({re.escape(expected)}\)", leaves[0].strip()):
        raise ValueError(f"expected Developer ID Installer leaf for team {expected}")


def sign(package: Path, args) -> None:
    signed = package.with_name("signed.pkg")
    subprocess.run(["productsign", "--sign", args.sign_identity, package, signed], check=True)
    signed.replace(package)
    result = subprocess.run(["pkgutil", "--check-signature", package], check=True,
                            capture_output=True, text=True, env=dict(os.environ, LC_ALL="C"))
    check_team(result.stdout, args.expected_team_id)
    if args.notarize:
        result = subprocess.run(
            ["xcrun", "notarytool", "submit", package, "--wait", "--timeout", "20m",
             "--keychain-profile", args.profile, "--output-format", "json"],
            check=True, text=True, stdout=subprocess.PIPE,
        )
        if json.loads(result.stdout)["status"] != "Accepted":
            raise ValueError("Apple did not accept the package for notarization")
        subprocess.run(["xcrun", "stapler", "staple", package], check=True)
        subprocess.run(["spctl", "-a", "-vv", "-t", "install", package], check=True)


def package_metadata(args, version: str, package: Path, signature: Path, verified: dict) -> dict:
    return {
        "schemaVersion": "kontext-cowork-edr-releases-v1",
        "version": version,
        "filename": package.name,
        "url": f"{args.url_base}/v{version}/{package.name}",
        "sha256": sha256(package),
        "sizeBytes": package.stat().st_size,
        "archiveSha256": verified["archiveSha256"],
        "signatureSha256": sha256(signature),
        "signatureExpiresAt": verified["expiresAt"],
        "publishedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "bundleIdentifier": IDENTIFIER,
        "vendorId": VENDOR,
        "minClaudeDesktopVersion": args.min_claude_desktop,
    }


def build(args) -> dict:
    args.output.mkdir(parents=True, exist_ok=True)
    release = bool(args.sign_identity and args.notarize)
    if not release and os.path.lexists(args.output / "manifest.json"):
        raise ValueError("use a separate QA output directory without a release manifest")
    with tempfile.TemporaryDirectory(dir=args.output.resolve()) as tmp:
        work = Path(tmp)
        # Verify the exact private copies that pkgbuild will consume.
        payload = work / Path(DESTINATION).name
        payload.mkdir()
        archive = payload / ARCHIVE
        signature = payload / (ARCHIVE + ".sig")
        shutil.copyfile(args.archive, archive)
        shutil.copyfile(args.signature, signature)
        verified = verify(archive, signature, args.public_key)
        version = sensor_version(archive, args.archive.name, args.version)
        package = work / f"kontext-cowork-edr-{version}.pkg"
        build_distribution(payload, package, version, verified["signedAt"])
        if args.sign_identity:
            sign(package, args)
        manifest = package_metadata(args, version, package, signature, verified)
        if release:
            metadata = work / "manifest.json"
            manifest["teamId"] = args.expected_team_id
        else:
            metadata = work / "manifest-unsigned.json"
            manifest.update(signed=False, notarized=False)
        sums = work / "SHA256SUMS"
        sums.write_text(f"{manifest['sha256']}  {package.name}\n")
        metadata.write_text(json.dumps(manifest, indent=2) + "\n")
        for path in (package, sums, metadata):
            path.chmod(0o644)
            path.replace(args.output / path.name)
        return manifest


def main(argv=None):
    try:
        print(json.dumps(build(parse_args(argv)), indent=2))
    except (KeyError, ValueError, OSError, EOFError, tarfile.TarError, zlib.error,
            struct.error, ET.ParseError, subprocess.CalledProcessError) as exc:
        raise SystemExit(f"build-pkg: {exc}") from None


if __name__ == "__main__":
    main()
