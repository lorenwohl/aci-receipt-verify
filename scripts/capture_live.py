#!/usr/bin/env python3
"""Opt-in live endpoint capture helper (keeps verify.py and verify.mjs 100% zero-network).

Connects to a live Phala/RedPill ACI gateway, records the observed TLS leaf
certificate SPKI SHA-256 directly from the TLS handshake, requests a fresh
nonce-bound /v1/aci/attestation report, fetches matching Intel DCAP collateral
from PCCS, writes self-contained offline proof files, and verifies the entire
chain offline with both verify.py and verify.mjs.

Usage:
  python3 scripts/capture_live.py --host tee.redpill.ai --out-dir /tmp/aci-capture
"""
from __future__ import annotations

import argparse
import hashlib
import json
import secrets
import socket
import ssl
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import dcap  # noqa: E402

DEFAULT_PCCS = "https://pccs.phala.network"
MAX_HTTP_BYTES = 4 * 1024 * 1024


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise RuntimeError(f"HTTP redirect refused ({code})")


def _http_get(url: str, timeout: int = 30) -> tuple[bytes, dict[str, str]]:
    opener = urllib.request.build_opener(_NoRedirect())
    req = urllib.request.Request(url, headers={"User-Agent": "aci-receipt-verify-capture/0.5"})
    with opener.open(req, timeout=timeout) as resp:
        data = resp.read(MAX_HTTP_BYTES + 1)
        if len(data) > MAX_HTTP_BYTES:
            raise RuntimeError(f"response from {url} exceeded {MAX_HTTP_BYTES} bytes")
        headers = {k.lower(): v for k, v in resp.headers.items()}
        return data, headers


def _fetch_tls_spki_sha256(host: str, port: int = 443, timeout: int = 15) -> str:
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)
    cert = x509.load_der_x509_certificate(der)
    spki = cert.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(spki).hexdigest()


def _extract_raw_json_field(raw_text: str, key: str) -> str:
    """Extract the exact un-reserialized top-level JSON object substring for `key`
    so ECDSA signatures over Intel's original bytes never break if formatting changes."""
    dec = json.JSONDecoder()
    n = len(raw_text)
    pos = 0
    while pos < n and raw_text[pos] in " \t\r\n":
        pos += 1
    if pos >= n or raw_text[pos] != "{":
        raise RuntimeError("PCCS JSON root is not an object")
    pos += 1
    while pos < n:
        while pos < n and raw_text[pos] in " \t\r\n":
            pos += 1
        if pos < n and raw_text[pos] == "}":
            break
        k, pos = dec.raw_decode(raw_text, pos)
        if not isinstance(k, str):
            raise RuntimeError("expected JSON key string")
        while pos < n and raw_text[pos] in " \t\r\n":
            pos += 1
        if pos >= n or raw_text[pos] != ":":
            raise RuntimeError("expected ':' after key")
        pos += 1
        while pos < n and raw_text[pos] in " \t\r\n":
            pos += 1
        val_start = pos
        _, val_end = dec.raw_decode(raw_text, val_start)
        if k == key:
            return raw_text[val_start:val_end]
        pos = val_end
        while pos < n and raw_text[pos] in " \t\r\n":
            pos += 1
        if pos < n and raw_text[pos] == ",":
            pos += 1
        elif pos < n and raw_text[pos] == "}":
            break
        else:
            raise RuntimeError("expected ',' or '}' in PCCS JSON")
    raise RuntimeError(f"missing top-level {key!r} in PCCS JSON")


def _crl_bytes_to_der_hex(raw: bytes) -> str:
    if raw.startswith(b"-----BEGIN"):
        return x509.load_pem_x509_crl(raw).public_bytes(Encoding.DER).hex()
    # Some PCCS endpoints return hex-encoded ASCII DER even when encoding=der is requested.
    try:
        txt = raw.decode("ascii").strip()
        if len(txt) % 2 == 0 and txt.lower().startswith("30"):
            cand = bytes.fromhex(txt)
            x509.load_der_x509_crl(cand)
            return cand.hex()
    except Exception:
        pass
    x509.load_der_x509_crl(raw)
    return raw.hex()


def _fetch_pccs_collateral(pccs_base: str, fmspc: str, ca_kind: str) -> dict:
    if not pccs_base.startswith("https://"):
        raise RuntimeError("--pccs-url must use https://")
    base = pccs_base.rstrip("/")
    q_fmspc = urllib.parse.quote(fmspc, safe="")
    q_ca = urllib.parse.quote(ca_kind, safe="")
    tcb_raw, tcb_hdrs = _http_get(f"{base}/tdx/certification/v4/tcb?fmspc={q_fmspc}")
    tcb_text = tcb_raw.decode("utf-8")
    tcb_doc = json.loads(tcb_text)
    tcb_issuer = urllib.parse.unquote(tcb_hdrs.get("tcb-info-issuer-chain") or tcb_hdrs.get("sgx-tcb-info-issuer-chain", ""))

    qei_raw, qei_hdrs = _http_get(f"{base}/tdx/certification/v4/qe/identity")
    qei_text = qei_raw.decode("utf-8")
    qei_doc = json.loads(qei_text)
    qei_issuer = urllib.parse.unquote(qei_hdrs.get("sgx-enclave-identity-issuer-chain", ""))

    pck_crl_raw, pck_crl_hdrs = _http_get(f"{base}/sgx/certification/v4/pckcrl?ca={q_ca}&encoding=der")
    pck_crl_issuer = urllib.parse.unquote(pck_crl_hdrs.get("sgx-pck-crl-issuer-chain", ""))

    root_crl_raw, _ = _http_get(f"{base}/sgx/certification/v4/rootcacrl?encoding=der")

    return {
        "pck_crl_issuer_chain": pck_crl_issuer,
        "root_ca_crl": _crl_bytes_to_der_hex(root_crl_raw),
        "pck_crl": _crl_bytes_to_der_hex(pck_crl_raw),
        "tcb_info_issuer_chain": tcb_issuer,
        "tcb_info": _extract_raw_json_field(tcb_text, "tcbInfo"),
        "tcb_info_signature": tcb_doc["signature"],
        "qe_identity_issuer_chain": qei_issuer,
        "qe_identity": _extract_raw_json_field(qei_text, "enclaveIdentity"),
        "qe_identity_signature": qei_doc["signature"],
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="capture_live.py")
    ap.add_argument("--host", required=True, help="Gateway hostname (e.g. tee.redpill.ai)")
    ap.add_argument("--out-dir", required=True, help="Directory to save self-contained offline proof bundle")
    ap.add_argument("--pccs-url", default=DEFAULT_PCCS, help="PCCS base URL (default: https://pccs.phala.network)")
    ap.add_argument("--skip-verify", action="store_true", help="Only capture files; skip offline verify.py/verify.mjs check")
    opts = ap.parse_args(argv)

    out_dir = Path(opts.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    host = opts.host.strip().lower()
    nonce = secrets.token_hex(32)
    captured_at = int(time.time())

    print(f"1. Measuring live TLS peer SPKI for {host}:443 ...")
    observed_spki = _fetch_tls_spki_sha256(host)
    print(f"   observed_tls_spki_sha256 = {observed_spki}")

    print(f"2. Fetching fresh nonce-bound attestation from https://{host}/v1/aci/attestation ...")
    att_raw, _ = _http_get(f"https://{host}/v1/aci/attestation?nonce={nonce}")
    report = json.loads(att_raw.decode("utf-8"))
    quote_hex = report["attestation"]["evidence"]["quote"]
    fmspc, ca_kind = dcap.extract_pck_fmspc_and_ca(quote_hex)
    print(f"   quote FMSPC = {fmspc}, PCK CA = {ca_kind}")

    print(f"3. Fetching Intel DCAP collateral from {opts.pccs_url} ...")
    collateral = _fetch_pccs_collateral(opts.pccs_url, fmspc, ca_kind)

    bundle = {
        "format": "phala_aci_attestation",
        "captured_at": captured_at,
        "hostname": host,
        "base_url": f"https://{host}",
        "nonce": nonce,
        "report": report,
    }
    att_path = out_dir / "attestation.json"
    col_path = out_dir / "collateral.json"
    spki_path = out_dir / "observed_tls_spki.txt"
    att_path.write_text(json.dumps(bundle, indent=2) + "\n", encoding="utf-8")
    col_path.write_text(json.dumps(collateral, indent=2) + "\n", encoding="utf-8")
    spki_path.write_text(observed_spki + "\n", encoding="utf-8")
    print(f"4. Saved offline proof bundle to {out_dir}")

    if opts.skip_verify:
        return 0

    common = [
        "--verify-quote", "--collateral", str(col_path), "--at-epoch", str(captured_at),
        "--nonce", nonce, "--hostname", host, "--pin-tls-spki", observed_spki, str(att_path),
    ]
    print("5. Verifying offline with Python (verify.py --dcap-engine native) ...")
    r_py = subprocess.run([sys.executable, str(ROOT / "verify.py"), *common], cwd=ROOT)
    print("6. Verifying offline with zero-dep Node (verify.mjs) ...")
    r_nd = subprocess.run(["node", str(ROOT / "verify.mjs"), *common], cwd=ROOT)
    return 0 if (r_py.returncode == 0 and r_nd.returncode == 0) else 1


if __name__ == "__main__":
    raise SystemExit(main())
