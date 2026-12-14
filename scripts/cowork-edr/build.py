#!/usr/bin/env python3
"""Build one global, dual-arch (arm64 + amd64) Cowork EDR package with zero baked secrets."""
import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
ARCHES = ("arm64", "amd64")
TOOLCHAIN = "go1.26.12"
MAX_ARCHIVE_BYTES = 512 * 1024 * 1024  # Anthropic Partner Guide §7.2 cap


def git_output(*args: str) -> str:
    res = subprocess.run(
        ["git", *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    return res.stdout.strip()


def check_release(revision: str) -> None:
    if git_output("rev-parse", "HEAD") != revision or git_output("rev-parse", "origin/main") != revision:
        raise SystemExit("release must be built at the fetched origin/main commit")
    if git_output("status", "--porcelain", "--untracked-files=normal"):
        raise SystemExit("release requires a clean working tree")


def build_binary(arch: str, version: str, out_dir: Path) -> Path:
    binary = out_dir / f"kontext-cowork-sensor-{arch}"
    env = dict(
        os.environ,
        GOOS="linux",
        GOARCH=arch,
        CGO_ENABLED="0",
        GOTOOLCHAIN=TOOLCHAIN,
        GOWORK="off",
        GOENV="off",
        GOFLAGS="",
    )
    for key in ("GOAMD64", "GOARM64", "GOEXPERIMENT", "GOROOT"):
        env.pop(key, None)
    actual = subprocess.check_output(["go", "env", "GOVERSION"], cwd=ROOT, env=env, text=True)
    if actual.strip() != TOOLCHAIN:
        raise SystemExit(f"expected {TOOLCHAIN}")
    subprocess.run(
        [
            "go",
            "build",
            "-mod=readonly",
            "-trimpath",
            "-buildvcs=false",
            "-ldflags",
            f"-s -w -X main.version={version}",
            "-o",
            str(binary),
            "./cmd/kontext-cowork-sensor",
        ],
        cwd=ROOT,
        env=env,
        check=True,
    )
    return binary


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--version", default="", help="override version for a test build")
    mode.add_argument("--release", action="store_true", help="require a clean checkout at origin/main")
    p.add_argument("--output", type=Path, required=True, help="output directory for archive and sha256")
    args = p.parse_args()

    revision = git_output("rev-parse", "HEAD")
    rev = revision[:12]
    if args.release:
        check_release(revision)
    version = args.version or f"0.1.0-{rev}" + ("" if args.release else "-local")
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.+_-]{0,62}", version):
        p.error("invalid sensor version")

    args.output.mkdir(parents=True, exist_ok=True)
    os.chmod(args.output, 0o700)

    files: dict[str, tuple[bytes, int]] = {}
    bin_hashes: dict[str, str] = {}
    with tempfile.TemporaryDirectory() as work:
        for arch in ARCHES:
            raw = build_binary(arch, version, Path(work)).read_bytes()
            bin_hashes[f"linux/{arch}"] = hashlib.sha256(raw).hexdigest()
            files[f"bin/kontext-cowork-sensor-{arch}"] = (raw, 0o755)

    manifest = {
        "schema": "kontext-cowork-edr-package-v1",
        "version": version,
        "git_revision": rev,
        "go_version": TOOLCHAIN,
        "architectures": list(ARCHES),
        "binary_sha256": bin_hashes,
        "contains_secrets": False,
    }
    files["manifest.json"] = (json.dumps(manifest, indent=2).encode() + b"\n", 0o644)

    for name, mode in (
        ("install.sh", 0o755),
        ("uninstall.sh", 0o755),
        ("kontext-cowork.service", 0o644),
    ):
        files[name] = ((HERE / name).read_bytes(), mode)

    target = args.output / f"kontext-cowork-edr-{version}.tar.gz"
    if args.release:
        check_release(revision)
        if target.with_name(target.name + ".sig").exists():
            raise SystemExit("refusing to overwrite an existing signed release")
    with target.open("xb" if args.release else "wb") as raw_out:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw_out, mtime=0) as gz:
            with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tar:
                for name, (data, mode) in sorted(files.items()):
                    info = tarfile.TarInfo(name)
                    info.size = len(data)
                    info.mode = mode
                    info.mtime = 0
                    info.uid = 0
                    info.gid = 0
                    tar.addfile(info, io.BytesIO(data))

    size = target.stat().st_size
    if size > MAX_ARCHIVE_BYTES:
        target.unlink()
        raise SystemExit(f"archive {size} bytes exceeds Anthropic 512 MiB limit")

    os.chmod(target, 0o644)
    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    target.with_name(target.name + ".sha256").write_text(f"{digest}  {target.name}\n")

    print(
        json.dumps(
            {
                "archive": str(target.resolve()),
                "sha256": digest,
                "size_bytes": size,
                "version": version,
                "architectures": list(ARCHES),
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
