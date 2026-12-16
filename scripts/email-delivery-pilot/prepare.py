#!/usr/bin/env python3
"""Build the owner-only mail manifest and the PII-free D1 seed. No network."""
import base64
import datetime as dt
import getpass
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import sys
import warnings

DOMAIN_ORDER = ("qq.com", "outlook.com", "gmail.com")


def prepare(start, recipients, nonce):
    parsed = dt.datetime.strptime(start, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)
    if parsed.strftime("%Y-%m-%dT%H:%M:%SZ") != start or parsed.date().isoformat() != "2026-12-16":
        raise ValueError("bad_start")
    if parsed.date() != (parsed + dt.timedelta(minutes=10, seconds=-1)).date():
        raise ValueError("window_crosses_midnight")
    if len(recipients) != len(DOMAIN_ORDER):
        raise ValueError("bad_recipients")
    for recipient, domain in zip(recipients, DOMAIN_ORDER):
        local, sep, host = recipient.partition("@")
        if sep != "@" or host != domain or ".." in local or local.endswith(".") or not re.fullmatch(
            r"[a-z0-9][a-z0-9._-]{0,63}", local
        ):
            raise ValueError("bad_recipients")
    canonical = json.dumps(["d63-delivery-v1", start, nonce, recipients], separators=(",", ":"))
    digest = base64.urlsafe_b64encode(hashlib.sha256(canonical.encode()).digest()).decode().rstrip("=")
    cfg = json.dumps({"mode": "send-three", "start": start, "nonce": nonce, "recipients": recipients},
                     separators=(",", ":"))
    return (json.dumps({"EMAIL_DELIVERY_PILOT": cfg}) + "\n",
            "INSERT INTO email_delivery_pilot_run(id,start,manifest_digest) VALUES "
            f"(1,'{start}','{digest}');\n")


def main():
    if len(sys.argv) != 3:
        sys.exit("Usage: prepare.py <YYYY-MM-DDTHH:MM:SSZ> <empty private directory>")
    # A GetPassWarning is an error: do not fall back to reading with terminal echo enabled.
    warnings.simplefilter("error", getpass.GetPassWarning)
    os.umask(0o077)
    destination = Path(sys.argv[2])
    try:
        if destination.is_symlink() or not destination.is_dir() or list(destination.iterdir()):
            raise ValueError("directory_not_empty")
        if destination.stat().st_uid != os.getuid() or stat.S_IMODE(destination.stat().st_mode) != 0o700:
            raise ValueError("directory_not_private")
        recipients = [getpass.getpass(f"{host} approved address (hidden): ") for host in DOMAIN_ORDER]
        config, seed = prepare(sys.argv[1], recipients, secrets.token_hex(16))
        with (destination / "worker-secrets.json").open("x", encoding="utf-8") as f:
            f.write(config)
        with (destination / "seed.sql").open("x", encoding="utf-8") as f:
            f.write(seed)
    except (EOFError, OSError, ValueError, getpass.GetPassWarning):
        sys.exit("Pilot configuration not prepared; check UTC format, approved domains and private directory. Do not print inputs.")
    print("Prepared protected Worker manifest and separate seed. Inspect privately; do not commit or print either file.")


if __name__ == "__main__":
    main()
