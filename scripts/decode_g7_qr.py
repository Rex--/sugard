#!/usr/bin/env python3
"""Decode an xDrip Dexcom G7 KEKS Auto-Config QR image (or raw `xdp2:` payload) into certs.json.

Only needed if you plan to connect directly to a Dexcom G7 sensor (`sugard --source g7`).
Not required for Tandem t:slim X2 / Mobi (`--source tandem`, the default).

Usage:
    ./scripts/decode_g7_qr.py /path/to/G7_keks_QR.png [output_certs.json]
    ./scripts/decode_g7_qr.py 'xdp2:...' [output_certs.json]
"""

from __future__ import annotations

import base64
import gzip
import json
import os
import struct
import subprocess
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization


def default_certs_path() -> Path:
    explicit = os.environ.get("SUGAR_CERTS")
    if explicit and explicit.strip():
        return Path(explicit)
    data_dir = os.environ.get("SUGAR_DATA_DIR") or os.environ.get("SUGARD_DATA_DIR")
    if data_dir and data_dir.strip():
        return Path(data_dir) / "certs.json"
    return Path.home() / ".sugar" / "certs.json"


def decode_xdp2_bytes(payload: bytes) -> dict[str, bytes]:
    raw = payload.strip()
    if not raw.startswith(b"xdp2:"):
        raise ValueError(f"Expected 'xdp2:' prefix, got {raw[:16]!r}")
    decompressed = gzip.decompress(base64.b64decode(raw[5:]))

    offset = 0
    (count,) = struct.unpack_from(">H", decompressed, offset)
    offset += 2

    entries: dict[str, bytes] = {}
    for _ in range(count):
        (key_len,) = struct.unpack_from(">H", decompressed, offset)
        offset += 2
        key = decompressed[offset : offset + key_len].decode("utf-8")
        offset += key_len
        (val_len,) = struct.unpack_from(">H", decompressed, offset)
        offset += 2
        val = decompressed[offset : offset + val_len]
        offset += val_len
        entries[key] = val

    if offset != len(decompressed):
        raise ValueError(f"Unexpected trailing bytes: parsed {offset} of {len(decompressed)}")
    return entries


def validate_keks_bundle(p1_der: bytes, p2_der: bytes, p3_der: bytes) -> tuple[str, str]:
    c1 = x509.load_der_x509_certificate(p1_der)
    c2 = x509.load_der_x509_certificate(p2_der)
    priv = serialization.load_der_private_key(p3_der, password=None)

    if c2.issuer != c1.subject:
        raise ValueError(
            f"Certificate chain mismatch: p2 issuer ({c2.issuer.rfc4514_string()}) "
            f"!= p1 subject ({c1.subject.rfc4514_string()})"
        )

    priv_pub = priv.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    c2_pub = c2.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    if priv_pub != c2_pub:
        raise ValueError("Private key (keks_p3) does not match leaf certificate (keks_p2) public key")

    return c1.subject.rfc4514_string(), c2.subject.rfc4514_string()


def main() -> int:
    if len(sys.argv) < 2 or sys.argv[1] in ("-h", "--help"):
        print(__doc__.strip())
        return 0 if len(sys.argv) >= 2 else 2

    src = sys.argv[1]
    out_path = Path(sys.argv[2]) if len(sys.argv) > 2 else default_certs_path()

    if src.strip().startswith("xdp2:"):
        raw_payload = src.strip().encode("utf-8")
        src_label = "xdp2 payload"
    else:
        qr_path = Path(src)
        if not qr_path.exists():
            print(f"Error: file not found: {qr_path}", file=sys.stderr)
            return 1
        head = qr_path.read_bytes()[:16]
        if head.strip().startswith(b"xdp2:"):
            raw_payload = qr_path.read_bytes()
        else:
            proc = subprocess.run(
                ["zbarimg", "--raw", "-q", str(qr_path)],
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            raw_payload = proc.stdout
        src_label = qr_path.name

    entries = decode_xdp2_bytes(raw_payload)

    required = ("b__keks_p1", "b__keks_p2", "b__keks_p3")
    missing = [k for k in required if k not in entries]
    if missing:
        raise KeyError(f"QR payload missing required keys: {missing} (found: {list(entries)})")

    p1, p2, p3 = entries["b__keks_p1"], entries["b__keks_p2"], entries["b__keks_p3"]
    subj1, subj2 = validate_keks_bundle(p1, p2, p3)

    out_obj = {
        "keks_p1": p1.hex(),
        "keks_p2": p2.hex(),
        "keks_p3": p3.hex(),
    }

    out_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(out_obj, f, indent=2)
        f.write("\n")
    os.chmod(out_path, 0o600)

    print(f"Decoded 3 keys from {src_label} -> {out_path} (mode 0600)")
    print(f"  keks_p1: {len(p1)} bytes (X.509 Intermediate CA: {subj1})")
    print(f"  keks_p2: {len(p2)} bytes (X.509 Client Leaf:     {subj2})")
    print(f"  keks_p3: {len(p3)} bytes (PKCS#8 ECDSA P-256 private key; verified match with keks_p2)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
