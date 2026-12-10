#!/usr/bin/env python3
"""Create a macOS system configuration profile for Kontext Cowork EDR (Anthropic §3.9)."""
import argparse
import json
import os
from pathlib import Path
import plistlib
import tempfile
import uuid

DEFAULT_PACKAGE = "/Library/Application Support/KontextCoworkEDR/kontext-cowork-edr.tar.gz"
VENDOR = "06a9bcc2a0ed47cb8029fe34a059a5e8"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--cloud-url", required=True, help="Kontext Cloud origin (e.g. https://api.staging.kontext.security)")
    parser.add_argument("--enrolment-token-file", type=Path, required=True, help="private file containing kxe_ enrolment token")
    parser.add_argument("--package-path", default=DEFAULT_PACKAGE)
    parser.add_argument("--allow-http-loopback", action="store_true")
    parser.add_argument("--display-name", default="Kontext Cowork EDR")
    args = parser.parse_args()

    token = args.enrolment_token_file.read_text(encoding="utf-8").strip()
    if not token:
        parser.error("enrolment token file is empty")

    config: dict[str, object] = {
        "cloud_url": args.cloud_url.rstrip("/"),
        "enrolment_token": token,
    }
    if args.allow_http_loopback:
        config["allow_http_loopback"] = True

    config_json = json.dumps(config, separators=(",", ":"))
    if len(config_json.encode("utf-8")) > 32768:
        parser.error("coworkEDRIntegrationConfig exceeds Anthropic 32 KiB limit")

    profile = {
        "PayloadType": "Configuration",
        "PayloadVersion": 1,
        "PayloadIdentifier": "security.kontext.cowork-edr",
        "PayloadUUID": str(uuid.uuid4()).upper(),
        "PayloadScope": "System",
        "PayloadDisplayName": args.display_name,
        "PayloadDescription": (
            "Configures Kontext Cowork EDR in local Claude Cowork VMs. "
            "Remove this profile to stop future installation; run uninstall.sh inside the VM to remove an existing sensor."
        ),
        "PayloadOrganization": "Kontext",
        "PayloadRemovalDisallowed": False,
        "PayloadContent": [
            {
                "PayloadType": "com.apple.ManagedClient.preferences",
                "PayloadVersion": 1,
                "PayloadIdentifier": "security.kontext.cowork-edr.preferences",
                "PayloadUUID": str(uuid.uuid4()).upper(),
                "PayloadContent": {
                    "com.anthropic.claudefordesktop": {
                        "Forced": [
                            {
                                "mcx_preference_settings": {
                                    "coworkEDRIntegration": args.package_path,
                                    "coworkEDRIntegrationVendor": VENDOR,
                                    "coworkEDRIntegrationConfig": config_json,
                                }
                            }
                        ]
                    }
                },
            }
        ],
    }

    args.output.parent.mkdir(parents=True, exist_ok=True)
    payload_bytes = plistlib.dumps(profile)
    # Create with 0600 atomically so the embedded enrolment_token is never world-readable.
    fd, tmp_name = tempfile.mkstemp(dir=args.output.parent, prefix=".profile.tmp-")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload_bytes)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, args.output)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    print(args.output.resolve())


if __name__ == "__main__":
    main()
