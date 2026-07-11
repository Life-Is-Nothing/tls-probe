#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import socket
import ssl
from datetime import datetime


def probe(host: str, port: int = 443, timeout: float = 8.0) -> dict:
    ctx = ssl.create_default_context()
    # still verify by default but capture peer cert even on issues via binary form
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            cert = ssock.getpeercert()
            cipher = ssock.cipher()
            version = ssock.version()
    not_before = cert.get("notBefore")
    not_after = cert.get("notAfter")
    sans = []
    for typ, val in cert.get("subjectAltName", ()) or []:
        sans.append(f"{typ}:{val}")
    subject = dict(x[0] for x in cert.get("subject", ()))
    issuer = dict(x[0] for x in cert.get("issuer", ()))
    return {
        "host": host,
        "port": port,
        "tls_version": version,
        "cipher": cipher[0] if cipher else None,
        "subject_cn": subject.get("commonName"),
        "issuer_cn": issuer.get("commonName"),
        "not_before": not_before,
        "not_after": not_after,
        "san": sans,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("target", help="host or host:port")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    if "://" in args.target:
        args.target = args.target.split("://", 1)[1].split("/")[0]
    host, port = args.target, 443
    if ":" in host:
        host, p = host.rsplit(":", 1)
        if p.isdigit():
            port = int(p)
    try:
        data = probe(host, port)
    except Exception as e:
        print(f"[!] {e}")
        return 1
    if args.json:
        print(json.dumps(data, indent=2))
    else:
        for k, v in data.items():
            print(f"{k:12} {v}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
