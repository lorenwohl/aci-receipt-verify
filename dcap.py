#!/usr/bin/env python3
"""Independent, pure-Python (`cryptography` only, zero Rust) Intel TDX DCAP
v4/v5 cryptographic verifier.

Verifies the complete Intel TDX attestation chain offline against caller-
supplied collateral and the pinned official Intel SGX Root CA:
  1. Quote v4/v5 header + TD Report 1.0/1.5 body + ECDSA P-256 quote signature.
  2. Quoting Enclave (QE) report binding:
       qe_report.report_data[0:32] == SHA256(att_pub_key || qe_auth_data)
       qe_report.report_data[32:64] == 0x00 * 32
  3. QE report ECDSA P-256 signature under the PCK leaf certificate.
  4. PCK X.509 certificate chain (leaf -> intermediate CA -> pinned Intel SGX Root CA),
     including CA BasicConstraints, validity window at `at_epoch`, and issuer matching.
  5. Signed X.509 CRLs (`root_ca_crl` and `pck_crl` + `pck_crl_issuer_chain`),
     validity windows, and serial revocation checks for intermediate & leaf certs.
  6. Intel SGX PCK X.509 extension OID 1.2.840.113741.1.13.1 (FMSPC, PCEID,
     16 SGX TCB components, PCESVN).
  7. Signed Intel QE Identity (`TD_QE` v2) and TDX TCB Info (v3) JSON payloads,
     issuer chains to pinned Root CA, validity windows, TDX module identity
     (`tdxModule` / `tdxModuleIdentities`), and `tcbLevels` status + advisory IDs.

Mirror of dcap.mjs (zero-npm-dependency Node.js implementation).
"""
from __future__ import annotations

import datetime
import hashlib
import json
import re
import struct
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

# Official Intel SGX Root CA SHA-256 certificate fingerprint (DER).
INTEL_SGX_ROOT_CA_SHA256 = "44a0196b2b99f889b8e149e95b807a350e7424964399e885a7cbb8ccfab674d3"

SGX_EXT_OID = "1.2.840.113741.1.13.1"
ECDSA_SHA256_OID = x509.oid.SignatureAlgorithmOID.ECDSA_WITH_SHA256
TDX_TEE_TYPE = 0x00000081
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_ISO_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

_STATUS_RANK = {
    "UpToDate": 0,
    "SWHardeningNeeded": 1,
    "ConfigurationNeeded": 2,
    "ConfigurationAndSWHardeningNeeded": 3,
    "OutOfDate": 4,
    "OutOfDateConfigurationNeeded": 5,
    "Revoked": 6,
}


class DcapError(ValueError):
    """Fail-closed Intel TDX DCAP verification error."""


def _reject_constant(value):
    raise DcapError(f"non-finite JSON constant: {value}")


def _no_dup_pairs(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise DcapError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _parse_iso_utc(ts: str) -> int:
    if not isinstance(ts, str) or not _ISO_UTC_RE.fullmatch(ts):
        raise DcapError(f"invalid ISO-8601 UTC timestamp: {ts!r}")
    try:
        dt = datetime.datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
    except ValueError as exc:
        raise DcapError(f"invalid ISO-8601 UTC timestamp: {ts!r}") from exc
    return int(dt.timestamp())


def _cert_time_utc(obj, utc_attr: str, legacy_attr: str) -> int:
    val = getattr(obj, utc_attr, None)
    if val is None:
        val = getattr(obj, legacy_attr)
        if val is not None and val.tzinfo is None:
            val = val.replace(tzinfo=datetime.timezone.utc)
    if val is None:
        raise DcapError(f"missing X.509 timestamp {legacy_attr}")
    return int(val.timestamp())


def _split_pem_chain(pem_text: str) -> list[x509.Certificate]:
    if not isinstance(pem_text, str) or "-----BEGIN CERTIFICATE-----" not in pem_text:
        raise DcapError("certificate chain contains no PEM certificates")
    parts = pem_text.split("-----BEGIN CERTIFICATE-----")[1:]
    certs = []
    for part in parts:
        end_idx = part.find("-----END CERTIFICATE-----")
        if end_idx < 0:
            raise DcapError("unterminated PEM certificate")
        block = ("-----BEGIN CERTIFICATE-----" + part[:end_idx + len("-----END CERTIFICATE-----")]).encode("ascii")
        try:
            certs.append(x509.load_pem_x509_certificate(block))
        except Exception as exc:
            raise DcapError(f"invalid X.509 PEM certificate: {exc}") from exc
    if not certs:
        raise DcapError("empty PEM certificate chain")
    return certs


def _verify_ecdsa_p256_raw(pub_key, raw_sig: bytes, data: bytes, label: str) -> None:
    if not isinstance(pub_key, ec.EllipticCurvePublicKey) or not isinstance(pub_key.curve, ec.SECP256R1):
        raise DcapError(f"{label}: issuer public key is not ECDSA P-256")
    if len(raw_sig) != 64:
        raise DcapError(f"{label}: expected 64-byte raw ECDSA P-256 signature")
    r = int.from_bytes(raw_sig[:32], "big")
    s = int.from_bytes(raw_sig[32:], "big")
    if r == 0 or s == 0:
        raise DcapError(f"{label}: zero ECDSA signature component")
    der_sig = utils.encode_dss_signature(r, s)
    try:
        pub_key.verify(der_sig, data, ec.ECDSA(hashes.SHA256()))
    except Exception as exc:
        raise DcapError(f"{label}: ECDSA P-256 signature invalid") from exc


def _cert_key_usage(cert: x509.Certificate, label: str) -> x509.KeyUsage:
    try:
        return cert.extensions.get_extension_for_class(x509.KeyUsage).value
    except Exception as exc:
        raise DcapError(f"{label}: certificate missing KeyUsage extension") from exc


def _cert_is_ca(cert: x509.Certificate, label: str) -> bool:
    try:
        return bool(cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
    except Exception as exc:
        raise DcapError(f"{label}: certificate missing BasicConstraints extension") from exc


def _verify_cert_chain(certs: list[x509.Certificate], at_epoch: int, label: str, *,
                       exact_len: int, leaf_must_be_ca: bool = False) -> None:
    if len(certs) != exact_len:
        raise DcapError(f"{label}: expected exact chain length {exact_len}, got {len(certs)}")
    root = certs[-1]
    root_fp = root.fingerprint(hashes.SHA256()).hex()
    if root_fp != INTEL_SGX_ROOT_CA_SHA256:
        raise DcapError(f"{label}: root CA fingerprint {root_fp} does not match pinned Intel SGX Root CA")
    for idx, cert in enumerate(certs):
        if cert.signature_algorithm_oid != ECDSA_SHA256_OID:
            raise DcapError(f"{label}: cert[{idx}] signature algorithm is not ecdsa-with-SHA256")
        nb = _cert_time_utc(cert, "not_valid_before_utc", "not_valid_before")
        na = _cert_time_utc(cert, "not_valid_after_utc", "not_valid_after")
        if not (nb <= at_epoch <= na):
            raise DcapError(f"{label}: cert[{idx}] outside validity window at epoch {at_epoch}")
        is_ca = _cert_is_ca(cert, f"{label}[{idx}]")
        ku = _cert_key_usage(cert, f"{label}[{idx}]")
        if idx == 0:
            if leaf_must_be_ca:
                if not is_ca or not ku.crl_sign:
                    raise DcapError(f"{label}: CRL issuer leaf must be a CA with cRLSign")
            else:
                if is_ca:
                    raise DcapError(f"{label}: end-entity leaf cert must not be a CA")
                if not ku.digital_signature:
                    raise DcapError(f"{label}: end-entity leaf cert missing digitalSignature KeyUsage")
        else:
            if not is_ca or not ku.key_cert_sign:
                raise DcapError(f"{label}: issuer cert[{idx}] must be a CA with keyCertSign")
        issuer = certs[idx + 1] if idx + 1 < len(certs) else cert
        if cert.issuer != issuer.subject:
            raise DcapError(f"{label}: cert[{idx}] issuer DN does not match parent subject DN")
        pub = issuer.public_key()
        if not isinstance(pub, ec.EllipticCurvePublicKey) or not isinstance(pub.curve, ec.SECP256R1):
            raise DcapError(f"{label}: cert[{idx}] parent key is not ECDSA P-256")
        try:
            pub.verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(hashes.SHA256()))
        except Exception as exc:
            raise DcapError(f"{label}: cert[{idx}] signature failed against parent") from exc


def _verify_crl(crl_hex: str, issuer_cert: x509.Certificate, checked_serial: int, at_epoch: int, label: str) -> None:
    if not isinstance(crl_hex, str) or not crl_hex or len(crl_hex) % 2 != 0 or not _HEX_RE.match(crl_hex):
        raise DcapError(f"{label}: CRL must be non-empty even hex")
    if not _cert_is_ca(issuer_cert, label) or not _cert_key_usage(issuer_cert, label).crl_sign:
        raise DcapError(f"{label}: CRL issuer cert must be a CA with cRLSign KeyUsage")
    pub = issuer_cert.public_key()
    if not isinstance(pub, ec.EllipticCurvePublicKey) or not isinstance(pub.curve, ec.SECP256R1):
        raise DcapError(f"{label}: CRL issuer key is not ECDSA P-256")
    try:
        crl = x509.load_der_x509_crl(bytes.fromhex(crl_hex))
    except Exception as exc:
        raise DcapError(f"{label}: invalid DER CRL") from exc
    if crl.signature_algorithm_oid != ECDSA_SHA256_OID:
        raise DcapError(f"{label}: CRL signature algorithm is not ecdsa-with-SHA256")
    if crl.issuer != issuer_cert.subject:
        raise DcapError(f"{label}: CRL issuer does not match signing cert subject")
    if not crl.is_signature_valid(pub):
        raise DcapError(f"{label}: CRL signature invalid")
    lu = _cert_time_utc(crl, "last_update_utc", "last_update")
    nu = _cert_time_utc(crl, "next_update_utc", "next_update")
    if not (lu <= at_epoch <= nu):
        raise DcapError(f"{label}: CRL outside validity window at epoch {at_epoch}")
    if crl.get_revoked_certificate_by_serial_number(checked_serial) is not None:
        raise DcapError(f"{label}: certificate serial {hex(checked_serial)} is revoked")


# ------------------------------------------- Minimal strict ASN.1 DER reader

def _der_read(buf: bytes, pos: int = 0) -> tuple[int, bytes, int]:
    if pos + 2 > len(buf):
        raise DcapError("DER truncated")
    tag = buf[pos]
    if (tag & 0x1F) == 0x1F:
        raise DcapError("DER high-tag-number form not supported")
    lb = buf[pos + 1]
    pos += 2
    if lb < 0x80:
        length = lb
    elif lb == 0x80:
        raise DcapError("DER indefinite length not allowed")
    else:
        n = lb & 0x7F
        if n > 4 or pos + n > len(buf):
            raise DcapError("DER invalid length encoding")
        if buf[pos] == 0:
            raise DcapError("DER non-minimal length encoding")
        length = int.from_bytes(buf[pos:pos + n], "big")
        if length < 0x80:
            raise DcapError("DER non-canonical long length")
        pos += n
    end = pos + length
    if end > len(buf):
        raise DcapError("DER element exceeds bounds")
    return tag, buf[pos:end], end


def _der_children(val: bytes) -> list[tuple[int, bytes]]:
    out, pos = [], 0
    while pos < len(val):
        t, v, pos = _der_read(val, pos)
        out.append((t, v))
    return out


def _der_oid(val: bytes) -> str:
    if not val:
        raise DcapError("DER empty OID")
    first = val[0]
    if first < 40:
        out = [0, first]
    elif first < 80:
        out = [1, first - 40]
    else:
        out = [2, first - 80]
    acc = 0
    in_arc = False
    for b in val[1:]:
        if not in_arc and b == 0x80:
            raise DcapError("DER non-canonical OID subidentifier")
        in_arc = True
        acc = (acc << 7) | (b & 0x7F)
        if not (b & 0x80):
            out.append(acc)
            acc = 0
            in_arc = False
    if in_arc:
        raise DcapError("DER truncated OID")
    return ".".join(str(x) for x in out)


def _der_uint(val: bytes) -> int:
    if not val:
        raise DcapError("DER empty INTEGER")
    if val[0] & 0x80:
        raise DcapError("DER negative INTEGER where unsigned expected")
    if len(val) > 1 and val[0] == 0x00 and not (val[1] & 0x80):
        raise DcapError("DER non-minimal INTEGER")
    return int.from_bytes(val, "big")


def parse_pck_sgx_extension(cert: x509.Certificate) -> dict:
    """Extract FMSPC, PCEID, 16 SGX TCB SVN components, and PCESVN from the
    PCK leaf certificate's Intel SGX X.509 extension (OID 1.2.840.113741.1.13.1)."""
    try:
        raw_ext = cert.extensions.get_extension_for_oid(x509.ObjectIdentifier(SGX_EXT_OID)).value.value
    except Exception as exc:
        raise DcapError("PCK leaf cert missing Intel SGX extension") from exc
    tag, seq_val, end = _der_read(raw_ext, 0)
    if tag != 0x30 or end != len(raw_ext):
        raise DcapError("PCK SGX extension is not a DER SEQUENCE")
    fmspc = None
    pce_id = None
    sgx_tcb = {}
    pce_svn = None
    seen_top = set()
    for item_tag, item_val in _der_children(seq_val):
        if item_tag != 0x30:
            raise DcapError("PCK SGX extension contains non-SEQUENCE item")
        pair = _der_children(item_val)
        if len(pair) != 2 or pair[0][0] != 0x06:
            raise DcapError("PCK SGX extension contains malformed OID pair")
        oid = _der_oid(pair[0][1])
        if oid in seen_top:
            raise DcapError(f"PCK SGX extension contains duplicate OID {oid}")
        seen_top.add(oid)
        vtag, vval = pair[1]
        if oid == f"{SGX_EXT_OID}.4":
            if vtag != 0x04 or len(vval) != 6:
                raise DcapError("PCK SGX extension malformed FMSPC")
            fmspc = vval.hex().upper()
        elif oid == f"{SGX_EXT_OID}.3":
            if vtag != 0x04 or len(vval) != 2:
                raise DcapError("PCK SGX extension malformed PCEID")
            pce_id = vval.hex().upper()
        elif oid == f"{SGX_EXT_OID}.2":
            if vtag != 0x30:
                raise DcapError("PCK SGX extension malformed TCB sequence")
            seen_sub = set()
            for st, sv in _der_children(vval):
                if st != 0x30:
                    raise DcapError("PCK SGX TCB contains non-SEQUENCE item")
                sp = _der_children(sv)
                if len(sp) != 2 or sp[0][0] != 0x06:
                    raise DcapError("PCK SGX TCB contains malformed OID pair")
                soid = _der_oid(sp[0][1])
                if soid in seen_sub:
                    raise DcapError(f"PCK SGX TCB contains duplicate OID {soid}")
                seen_sub.add(soid)
                if soid.startswith(f"{SGX_EXT_OID}.2."):
                    suffix = soid.rsplit(".", 1)[1]
                    if suffix.isdigit():
                        idx = int(suffix)
                        if 1 <= idx <= 16:
                            if sp[1][0] != 0x02:
                                raise DcapError(f"PCK SGX TCB component {idx} is not INTEGER")
                            sgx_tcb[idx] = _der_uint(sp[1][1])
                        elif idx == 17:
                            if sp[1][0] != 0x02:
                                raise DcapError("PCK SGX PCESVN is not INTEGER")
                            pce_svn = _der_uint(sp[1][1])
    if fmspc is None or pce_id is None or pce_svn is None or len(sgx_tcb) != 16:
        raise DcapError("PCK SGX extension incomplete (missing FMSPC, PCEID, PCESVN, or 16 SGX TCB SVNs)")
    return {
        "fmspc": fmspc,
        "pce_id": pce_id,
        "pce_svn": pce_svn,
        "sgx_tcb_components": [sgx_tcb[i] for i in range(1, 17)],
    }


def _combine_status(a: str, b: str) -> str:
    if a not in _STATUS_RANK or b not in _STATUS_RANK:
        raise DcapError(f"unknown TCB status: {a!r} / {b!r}")
    pair = {a, b}
    if pair == {"ConfigurationNeeded", "SWHardeningNeeded"}:
        return "ConfigurationAndSWHardeningNeeded"
    if pair == {"OutOfDate", "ConfigurationNeeded"} or pair == {"OutOfDate", "ConfigurationAndSWHardeningNeeded"}:
        return "OutOfDateConfigurationNeeded"
    return a if _STATUS_RANK[a] >= _STATUS_RANK[b] else b


def _strict_int(val, label: str) -> int:
    if type(val) is not int or val < 0:
        raise DcapError(f"{label}: expected non-negative JSON integer")
    return val


def _strict_hex_bytes(val, label: str) -> bytes:
    if not isinstance(val, str) or not val or len(val) % 2 != 0 or not _HEX_RE.match(val):
        raise DcapError(f"{label}: expected non-empty even hex string")
    return bytes.fromhex(val)


def _mask_eq(actual: bytes, mask_hex: str, expected_hex: str, label: str) -> None:
    mask = _strict_hex_bytes(mask_hex, f"{label}.mask")
    expected = _strict_hex_bytes(expected_hex, f"{label}.expected")
    if len(actual) != len(mask) or len(actual) != len(expected):
        raise DcapError(f"{label}: length mismatch")
    if any((e & (~m & 0xFF)) != 0 for e, m in zip(expected, mask)):
        raise DcapError(f"{label}: expected bits set outside mask")
    masked = bytes(a & m for a, m in zip(actual, mask))
    if masked != expected:
        raise DcapError(f"{label}: masked value mismatch")


def _extract_quote_parts(q: bytes) -> dict:
    if len(q) < 48 + 584 + 4:
        raise DcapError("TDX quote too short")
    version, att_key_type, tee_type = struct.unpack_from("<HHI", q, 0)
    if version not in (4, 5):
        raise DcapError(f"unsupported TDX quote version: {version}")
    if att_key_type != 2:
        raise DcapError(f"unsupported attestation key type for ECDSA P-256 DCAP: {att_key_type}")
    if tee_type != TDX_TEE_TYPE:
        raise DcapError(f"not an Intel TDX quote (tee_type=0x{tee_type:08x})")
    if version == 4:
        body_offset = 48
        body_end = 48 + 584
    else:
        if len(q) < 54:
            raise DcapError("TDX v5 quote truncated before body header")
        body_type, body_size = struct.unpack_from("<HI", q, 48)
        if not ((body_type == 2 and body_size == 584) or (body_type == 3 and body_size == 648)):
            raise DcapError(f"unsupported TDX v5 body_type={body_type} body_size={body_size}")
        body_offset = 54
        body_end = 54 + body_size
        if len(q) < body_end + 4:
            raise DcapError("TDX v5 quote truncated before signature length")
    sig_len = struct.unpack_from("<I", q, body_end)[0]
    if sig_len < 134 or len(q) < body_end + 4 + sig_len:
        raise DcapError("TDX quote signature data truncated")
    trailing = q[body_end + 4 + sig_len:]
    if trailing and any(b != 0 for b in trailing):
        raise DcapError("TDX quote carries non-zero trailing bytes")

    signed_data = q[:body_end]
    td_body = q[body_offset:body_offset + 584]
    td_body_ext = q[body_offset + 584:body_end] if body_end > body_offset + 584 else b""
    ad = q[body_end + 4:body_end + 4 + sig_len]
    quote_sig = ad[0:64]
    att_pub_key = ad[64:128]
    cd_type, cd_size = struct.unpack_from("<HI", ad, 128)
    if cd_type != 6:
        raise DcapError(f"expected outer cert_data_type 6 (QE Report Cert Data), got {cd_type}")
    if 134 + cd_size != len(ad):
        raise DcapError("outer cert_data_size does not match auth_data length")
    inner = ad[134:134 + cd_size]
    if len(inner) < 450:
        raise DcapError("QE Report Cert Data truncated")
    qe_report = inner[0:384]
    qe_report_sig = inner[384:448]
    qe_auth_size = struct.unpack_from("<H", inner, 448)[0]
    off = 450 + qe_auth_size
    if off + 6 > len(inner):
        raise DcapError("QE auth data truncated")
    qe_auth_data = inner[450:off]
    pck_type, pck_size = struct.unpack_from("<HI", inner, off)
    if off + 6 + pck_size != len(inner):
        raise DcapError("PCK certification data truncated")
    pck_data = inner[off + 6:off + 6 + pck_size]
    return {
        "version": version,
        "signed_data": signed_data,
        "td_body": td_body,
        "td_body_ext": td_body_ext,
        "quote_sig": quote_sig,
        "att_pub_key": att_pub_key,
        "qe_report": qe_report,
        "qe_report_sig": qe_report_sig,
        "qe_auth_data": qe_auth_data,
        "pck_type": pck_type,
        "pck_data": pck_data,
    }


def extract_pck_fmspc_and_ca(raw_quote: bytes | str) -> tuple[str, str]:
    """Extract (fmspc_upper_hex, ca_kind 'platform'|'processor') from a TDX quote."""
    if isinstance(raw_quote, str):
        h = raw_quote[2:] if raw_quote.startswith(("0x", "0X")) else raw_quote
        q = bytes.fromhex(h)
    else:
        q = bytes(raw_quote)
    parts = _extract_quote_parts(q)
    if parts["pck_type"] != 5:
        raise DcapError(f"expected embedded PCK cert chain (type 5), got {parts['pck_type']}")
    certs = _split_pem_chain(parts["pck_data"].decode("ascii"))
    sgx = parse_pck_sgx_extension(certs[0])
    cns = certs[0].issuer.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)
    cn = cns[0].value.lower() if cns else ""
    if "platform" in cn:
        ca = "platform"
    elif "processor" in cn:
        ca = "processor"
    else:
        raise DcapError(f"unrecognized PCK issuer CN: {cn!r}")
    return sgx["fmspc"], ca


def verify_tdx_quote_native(quote_bytes: bytes, collateral_json: str | dict, at_epoch: int | None = None) -> dict:
    """Verify an Intel TDX v4/v5 quote offline using pure Python + `cryptography`.

    Returns a structured appraisal dictionary on valid cryptographic verification
    (caller still checks policy on `tcb_status` and `advisory_ids`). Raises
    DcapError on any signature, chain, CRL, validity, or binding failure.
    """
    now = int(time.time()) if at_epoch is None else int(at_epoch)
    if isinstance(collateral_json, str):
        try:
            col = json.loads(collateral_json, parse_constant=_reject_constant, object_pairs_hook=_no_dup_pairs)
        except DcapError:
            raise
        except Exception as exc:
            raise DcapError(f"collateral is not valid JSON: {exc}") from exc
    elif isinstance(collateral_json, dict):
        col = collateral_json
    else:
        raise DcapError("collateral must be a JSON string or dict")
    if not isinstance(col, dict):
        raise DcapError("collateral root must be a JSON object")

    parts = _extract_quote_parts(quote_bytes)

    # 1. Verify ECDSA P-256 quote signature over Header + TD Report body.
    try:
        att_pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), b"\x04" + parts["att_pub_key"])
    except Exception as exc:
        raise DcapError("invalid ECDSA P-256 attestation public key") from exc
    _verify_ecdsa_p256_raw(att_pub, parts["quote_sig"], parts["signed_data"], "quote_sig")

    # 2. Verify QE report binding: report_data[0:32] == SHA256(att_pub_key || qe_auth_data), trailing 32 bytes zero.
    qe_report = parts["qe_report"]
    qe_rd = qe_report[320:384]
    exp_qe_rd = hashlib.sha256(parts["att_pub_key"] + parts["qe_auth_data"]).digest()
    if qe_rd[:32] != exp_qe_rd or qe_rd[32:] != bytes(32):
        raise DcapError("QE report_data does not bind attestation key and qe_auth_data")

    # 3. Verify PCK cert chain (embedded type 5, or collateral pck_certificate_chain if type != 5).
    if parts["pck_type"] == 5:
        pck_pem = parts["pck_data"].decode("ascii", errors="strict")
    else:
        pck_pem = col.get("pck_certificate_chain", "")
    pck_certs = _split_pem_chain(pck_pem)
    _verify_cert_chain(pck_certs, now, "pck_chain", exact_len=3, leaf_must_be_ca=False)
    pck_leaf, pck_inter, pck_root = pck_certs[0], pck_certs[1], pck_certs[2]

    # 4. Verify QE report ECDSA P-256 signature under PCK leaf certificate.
    _verify_ecdsa_p256_raw(pck_leaf.public_key(), parts["qe_report_sig"], qe_report, "qe_report_sig")

    # 5. Verify Root CA CRL & PCK CRL signatures, validity windows, and revocation lists.
    _verify_crl(col.get("root_ca_crl", ""), pck_root, pck_inter.serial_number, now, "root_ca_crl")
    pck_crl_certs = _split_pem_chain(col.get("pck_crl_issuer_chain", ""))
    _verify_cert_chain(pck_crl_certs, now, "pck_crl_issuer_chain", exact_len=2, leaf_must_be_ca=True)
    if pck_crl_certs[0].subject != pck_leaf.issuer:
        raise DcapError("pck_crl_issuer_chain leaf does not match PCK leaf issuer")
    _verify_crl(col.get("pck_crl", ""), pck_crl_certs[0], pck_leaf.serial_number, now, "pck_crl")

    # 6. Verify QE Identity JSON signature, issuer chain, validity, and TD_QE enclave fields.
    qei_certs = _split_pem_chain(col.get("qe_identity_issuer_chain", ""))
    _verify_cert_chain(qei_certs, now, "qe_identity_issuer_chain", exact_len=2, leaf_must_be_ca=False)
    qei_raw = col.get("qe_identity")
    qei_sig_hex = col.get("qe_identity_signature", "")
    if not isinstance(qei_raw, str) or not isinstance(qei_sig_hex, str) or len(qei_sig_hex) != 128 or not _HEX_RE.match(qei_sig_hex):
        raise DcapError("missing or malformed qe_identity / qe_identity_signature")
    _verify_ecdsa_p256_raw(qei_certs[0].public_key(), bytes.fromhex(qei_sig_hex), qei_raw.encode("utf-8"), "qe_identity_sig")
    qei = json.loads(qei_raw, parse_constant=_reject_constant, object_pairs_hook=_no_dup_pairs)
    if not isinstance(qei, dict) or qei.get("id") != "TD_QE" or qei.get("version") != 2:
        raise DcapError("qe_identity is not TD_QE v2")
    qei_issue = _parse_iso_utc(qei.get("issueDate"))
    qei_next = _parse_iso_utc(qei.get("nextUpdate"))
    if not (qei_issue <= now <= qei_next):
        raise DcapError("qe_identity outside validity window")

    qe_miscselect = qe_report[16:20]
    qe_attributes = qe_report[48:64]
    qe_mrsigner = qe_report[128:160]
    qe_isvprodid = struct.unpack_from("<H", qe_report, 256)[0]
    qe_isvsvn = struct.unpack_from("<H", qe_report, 258)[0]
    if qe_mrsigner.hex() != str(qei.get("mrsigner", "")).lower():
        raise DcapError("QE report mrsigner does not match TD_QE identity")
    if qe_isvprodid != qei.get("isvprodid"):
        raise DcapError("QE report isvprodid does not match TD_QE identity")
    _mask_eq(qe_miscselect, qei.get("miscselectMask", ""), qei.get("miscselect", ""), "qe_miscselect")
    _mask_eq(qe_attributes, qei.get("attributesMask", ""), qei.get("attributes", ""), "qe_attributes")

    qe_status = None
    advisories: set[str] = set()
    qe_levels = qei.get("tcbLevels")
    if not isinstance(qe_levels, list) or not qe_levels:
        raise DcapError("qe_identity missing tcbLevels")
    for lvl in qe_levels:
        if not isinstance(lvl, dict) or not isinstance(lvl.get("tcb"), dict):
            raise DcapError("malformed qe_identity tcbLevel")
        lvl_svn = _strict_int(lvl["tcb"].get("isvsvn"), "qe_identity.isvsvn")
        st = lvl.get("tcbStatus")
        if not isinstance(st, str) or st not in _STATUS_RANK:
            raise DcapError(f"invalid qe_identity tcbStatus: {st!r}")
        if qe_isvsvn >= lvl_svn:
            qe_status = st
            advs = lvl.get("advisoryIDs")
            if advs is not None:
                if not isinstance(advs, list) or not all(isinstance(a, str) for a in advs):
                    raise DcapError("malformed qe_identity advisoryIDs")
                advisories.update(advs)
            break
    if qe_status is None:
        raise DcapError("QE ISVSVN does not match any TD_QE tcbLevel")

    # 7. Parse PCK SGX OID extension & verify TDX TCB Info v3 JSON signature, issuer chain, and levels.
    sgx = parse_pck_sgx_extension(pck_leaf)
    tcb_certs = _split_pem_chain(col.get("tcb_info_issuer_chain", ""))
    _verify_cert_chain(tcb_certs, now, "tcb_info_issuer_chain", exact_len=2, leaf_must_be_ca=False)
    tcb_raw = col.get("tcb_info")
    tcb_sig_hex = col.get("tcb_info_signature", "")
    if not isinstance(tcb_raw, str) or not isinstance(tcb_sig_hex, str) or len(tcb_sig_hex) != 128 or not _HEX_RE.match(tcb_sig_hex):
        raise DcapError("missing or malformed tcb_info / tcb_info_signature")
    _verify_ecdsa_p256_raw(tcb_certs[0].public_key(), bytes.fromhex(tcb_sig_hex), tcb_raw.encode("utf-8"), "tcb_info_sig")
    tcb_info = json.loads(tcb_raw, parse_constant=_reject_constant, object_pairs_hook=_no_dup_pairs)
    if not isinstance(tcb_info, dict) or tcb_info.get("id") != "TDX" or tcb_info.get("version") != 3:
        raise DcapError("tcb_info is not TDX v3")
    tcb_issue = _parse_iso_utc(tcb_info.get("issueDate"))
    tcb_next = _parse_iso_utc(tcb_info.get("nextUpdate"))
    if not (tcb_issue <= now <= tcb_next):
        raise DcapError("tcb_info outside validity window")
    if str(tcb_info.get("fmspc", "")).upper() != sgx["fmspc"]:
        raise DcapError("tcb_info FMSPC does not match PCK certificate FMSPC")
    if str(tcb_info.get("pceId", "")).upper() != sgx["pce_id"]:
        raise DcapError("tcb_info pceId does not match PCK certificate PCEID")

    # 8. Evaluate TDX Module / TDX Module Identity against TD Report body.
    # For TDX 1.5 (v5 body_type 3, 648B), tee_tcb_svn_2 sits at body[584:600].
    td_body = parts["td_body"]
    tee_tcb_svn = list(td_body[0:16])
    td_ext = parts.get("td_body_ext", b"")
    tee_tcb_svn_2 = list(td_ext[0:16]) if len(td_ext) == 64 else None
    mrsigner_seam = td_body[64:112]
    seam_attributes = td_body[112:120]
    tdx_mod_isvsvn = tee_tcb_svn[0]
    tdx_mod_ver = tee_tcb_svn[1]

    tdx_module_id = f"TDX_{tdx_mod_ver:02X}"
    tdx_module_status = "UpToDate"
    if tdx_mod_ver == 0:
        mod = tcb_info.get("tdxModule")
        if not isinstance(mod, dict):
            raise DcapError("tcb_info missing tdxModule")
        if mrsigner_seam.hex() != str(mod.get("mrsigner", "")).lower():
            raise DcapError("TD Report mrsigner_seam does not match tdxModule")
        _mask_eq(seam_attributes, mod.get("attributesMask", ""), mod.get("attributes", ""), "seam_attributes")
    else:
        mods = tcb_info.get("tdxModuleIdentities") or []
        mod = next((m for m in mods if isinstance(m, dict) and str(m.get("id", "")).upper() == tdx_module_id), None)
        if mod is None:
            raise DcapError(f"tcb_info missing tdxModuleIdentity {tdx_module_id}")
        if mrsigner_seam.hex() != str(mod.get("mrsigner", "")).lower():
            raise DcapError(f"TD Report mrsigner_seam does not match {tdx_module_id}")
        _mask_eq(seam_attributes, mod.get("attributesMask", ""), mod.get("attributes", ""), "seam_attributes")
        matched_mod = None
        mod_levels = mod.get("tcbLevels")
        if not isinstance(mod_levels, list) or not mod_levels:
            raise DcapError(f"tcb_info {tdx_module_id} missing tcbLevels")
        for lvl in mod_levels:
            if not isinstance(lvl, dict) or not isinstance(lvl.get("tcb"), dict):
                raise DcapError(f"malformed {tdx_module_id} tcbLevel")
            lvl_svn = _strict_int(lvl["tcb"].get("isvsvn"), f"{tdx_module_id}.isvsvn")
            st = lvl.get("tcbStatus")
            if not isinstance(st, str) or st not in _STATUS_RANK:
                raise DcapError(f"invalid {tdx_module_id} tcbStatus: {st!r}")
            if tdx_mod_isvsvn >= lvl_svn:
                matched_mod = lvl
                break
        if matched_mod is None:
            raise DcapError(f"TDX module ISVSVN {tdx_mod_isvsvn} does not match any {tdx_module_id} tcbLevel")
        tdx_module_status = str(matched_mod["tcbStatus"])
        advs = matched_mod.get("advisoryIDs")
        if advs is not None:
            if not isinstance(advs, list) or not all(isinstance(a, str) for a in advs):
                raise DcapError(f"malformed {tdx_module_id} advisoryIDs")
            advisories.update(advs)

    # 9. Evaluate platform TDX + SGX TCB levels.
    platform_status = None
    tcb_levels = tcb_info.get("tcbLevels")
    if not isinstance(tcb_levels, list) or not tcb_levels:
        raise DcapError("tcb_info missing tcbLevels")
    for lvl in tcb_levels:
        if not isinstance(lvl, dict) or not isinstance(lvl.get("tcb"), dict):
            raise DcapError("malformed tcb_info tcbLevel")
        t = lvl["tcb"]
        st = lvl.get("tcbStatus")
        if not isinstance(st, str) or st not in _STATUS_RANK:
            raise DcapError(f"invalid tcb_info tcbStatus: {st!r}")
        sgx_raw = t.get("sgxtcbcomponents")
        tdx_raw = t.get("tdxtcbcomponents")
        if not isinstance(sgx_raw, list) or not isinstance(tdx_raw, list) or len(sgx_raw) != 16 or len(tdx_raw) != 16:
            raise DcapError("malformed tcbLevels component length")
        lvl_sgx = [_strict_int(c.get("svn") if isinstance(c, dict) else None, "sgxtcbcomponents.svn") for c in sgx_raw]
        lvl_tdx = [_strict_int(c.get("svn") if isinstance(c, dict) else None, "tdxtcbcomponents.svn") for c in tdx_raw]
        lvl_pcesvn = _strict_int(t.get("pcesvn"), "tcb.pcesvn")
        svn2_ok = True
        if tee_tcb_svn_2 is not None and any(b != 0 for b in tee_tcb_svn_2):
            svn2_ok = all(a >= b for a, b in zip(tee_tcb_svn_2, lvl_tdx))
        if (all(a >= b for a, b in zip(sgx["sgx_tcb_components"], lvl_sgx))
                and sgx["pce_svn"] >= lvl_pcesvn
                and all(a >= b for a, b in zip(tee_tcb_svn, lvl_tdx))
                and svn2_ok):
            platform_status = st
            advs = lvl.get("advisoryIDs")
            if advs is not None:
                if not isinstance(advs, list) or not all(isinstance(a, str) for a in advs):
                    raise DcapError("malformed tcb_info advisoryIDs")
                advisories.update(advs)
            break
    if platform_status is None:
        raise DcapError("platform SGX/TDX TCB SVNs do not match any tcbLevel")

    final_status = _combine_status(_combine_status(platform_status, tdx_module_status), qe_status)
    return {
        "engine": "native",
        "tcb_status": final_status,
        "advisory_ids": sorted(advisories),
        "platform_status": platform_status,
        "qe_status": qe_status,
        "tdx_module_id": tdx_module_id,
        "tdx_module_status": tdx_module_status,
        "fmspc": sgx["fmspc"],
        "pce_id": sgx["pce_id"],
        "collateral_issue_date": tcb_info["issueDate"],
        "collateral_next_update": tcb_info["nextUpdate"],
        "root_ca_sha256": INTEL_SGX_ROOT_CA_SHA256,
    }
