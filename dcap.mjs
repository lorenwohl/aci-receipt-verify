// Independent, zero-npm-dependency (`node:crypto` ONLY) Intel TDX DCAP v4/v5
// cryptographic verifier. Mirror of dcap.py.
//
// Verifies the complete Intel TDX attestation chain offline against caller-
// supplied collateral and the pinned official Intel SGX Root CA:
//   1. Quote v4/v5 header + TD Report 1.0/1.5 body + ECDSA P-256 quote signature.
//   2. QE report binding: report_data[0:32] == SHA256(att_pub_key || qe_auth_data),
//      trailing 32 bytes == 0.
//   3. QE report ECDSA P-256 signature under the PCK leaf certificate.
//   4. PCK X.509 cert chain (leaf -> intermediate CA -> pinned Intel SGX Root CA),
//      CA BasicConstraints, validity window at `atEpoch`, issuer DN matching.
//   5. Signed X.509 DER CRLs (`root_ca_crl` and `pck_crl` + `pck_crl_issuer_chain`),
//      validity windows, and serial revocation checks.
//   6. Intel SGX PCK X.509 extension OID 1.2.840.113741.1.13.1 (FMSPC, PCEID,
//      16 SGX TCB SVN components, PCESVN).
//   7. Signed Intel QE Identity (`TD_QE` v2) and TDX TCB Info (v3) JSON payloads,
//      issuer chains to pinned Root CA, validity windows, TDX module identity
//      (`tdxModule` / `tdxModuleIdentities`), and `tcbLevels` status + advisory IDs.
import { createHash, createPublicKey, verify as cryptoVerify, X509Certificate } from "node:crypto";

export const INTEL_SGX_ROOT_CA_SHA256 =
  "44a0196b2b99f889b8e149e95b807a350e7424964399e885a7cbb8ccfab674d3";

const SGX_EXT_OID = "1.2.840.113741.1.13.1";
const KEY_USAGE_OID = "2.5.29.15";
const ECDSA_SHA256_OID = "1.2.840.10045.4.3.2";
const TDX_TEE_TYPE = 0x00000081;
const HEX_RE = /^[0-9a-fA-F]+$/;

// SubjectPublicKeyInfo prefix for uncompressed ECDSA P-256 (65-byte 0x04||x||y)
const P256_SPKI_PREFIX = Buffer.from("3059301306072a8648ce3d020106082a8648ce3d03010703420004", "hex");

const STATUS_RANK = {
  UpToDate: 0,
  SWHardeningNeeded: 1,
  ConfigurationNeeded: 2,
  ConfigurationAndSWHardeningNeeded: 3,
  OutOfDate: 4,
  OutOfDateConfigurationNeeded: 5,
  Revoked: 6,
};

export class DcapError extends Error {
  constructor(message) {
    super(message);
    this.name = "DcapError";
  }
}

function assertNoDuplicateJsonKeys(src) {
  let i = 0;
  const n = src.length;
  const skipWs = () => { while (i < n && (src[i] === " " || src[i] === "\t" || src[i] === "\r" || src[i] === "\n")) i++; };
  const readStr = () => {
    const start = i;
    if (src[i] !== '"') throw new DcapError("expected JSON string");
    i++;
    while (i < n) {
      const ch = src[i++];
      if (ch === "\\") { if (i >= n) throw new DcapError("unterminated escape"); i++; }
      else if (ch === '"') return JSON.parse(src.slice(start, i));
    }
    throw new DcapError("unterminated JSON string");
  };
  const parseVal = () => {
    skipWs();
    if (i >= n) throw new DcapError("unexpected EOF");
    const ch = src[i];
    if (ch === "{") {
      i++; skipWs();
      const seen = new Set();
      if (src[i] === "}") { i++; return; }
      while (true) {
        skipWs();
        const k = readStr();
        if (seen.has(k)) throw new DcapError(`duplicate JSON key: ${JSON.stringify(k)}`);
        seen.add(k);
        skipWs();
        if (src[i] !== ":") throw new DcapError("expected ':'");
        i++;
        parseVal();
        skipWs();
        if (src[i] === ",") { i++; continue; }
        if (src[i] === "}") { i++; return; }
        throw new DcapError("expected ',' or '}'");
      }
    } else if (ch === "[") {
      i++; skipWs();
      if (src[i] === "]") { i++; return; }
      while (true) {
        parseVal();
        skipWs();
        if (src[i] === ",") { i++; continue; }
        if (src[i] === "]") { i++; return; }
        throw new DcapError("expected ',' or ']'");
      }
    } else if (ch === '"') {
      readStr();
    } else if (src.startsWith("true", i)) { i += 4; }
    else if (src.startsWith("false", i)) { i += 5; }
    else if (src.startsWith("null", i)) { i += 4; }
    else {
      const m = src.slice(i).match(/^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/);
      if (!m || !Number.isFinite(Number(m[0]))) throw new DcapError("invalid JSON token");
      i += m[0].length;
    }
  };
  parseVal();
  skipWs();
  if (i !== n) throw new DcapError("trailing JSON characters");
}

function strictJsonParse(text) {
  assertNoDuplicateJsonKeys(text);
  return JSON.parse(text);
}

function parseIsoUtc(ts) {
  if (typeof ts !== "string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(ts)) {
    throw new DcapError(`invalid ISO-8601 UTC timestamp: ${JSON.stringify(ts)}`);
  }
  const ms = Date.parse(ts);
  if (!Number.isFinite(ms)) throw new DcapError(`invalid ISO-8601 UTC timestamp: ${JSON.stringify(ts)}`);
  return Math.floor(ms / 1000);
}

function certEpoch(dateStr, label) {
  const ms = Date.parse(dateStr);
  if (!Number.isFinite(ms)) throw new DcapError(`${label}: invalid X.509 date ${dateStr}`);
  return Math.floor(ms / 1000);
}

function certSha256Hex(cert) {
  return createHash("sha256").update(cert.raw).digest("hex");
}

function normalizeSerialHex(hexStr) {
  const clean = hexStr.replace(/^0x/i, "").replace(/:/g, "").toLowerCase().replace(/^0+/, "");
  return clean || "0";
}

function splitPemChain(pemText) {
  if (typeof pemText !== "string" || !pemText.includes("-----BEGIN CERTIFICATE-----")) {
    throw new DcapError("certificate chain contains no PEM certificates");
  }
  const parts = pemText.split("-----BEGIN CERTIFICATE-----").slice(1);
  const certs = [];
  for (const part of parts) {
    const endIdx = part.indexOf("-----END CERTIFICATE-----");
    if (endIdx < 0) throw new DcapError("unterminated PEM certificate");
    const block = "-----BEGIN CERTIFICATE-----" + part.slice(0, endIdx + "-----END CERTIFICATE-----".length);
    try {
      certs.push(new X509Certificate(block));
    } catch (err) {
      throw new DcapError(`invalid X.509 PEM certificate: ${err.message}`);
    }
  }
  if (!certs.length) throw new DcapError("empty PEM certificate chain");
  return certs;
}

function verifyEcdsaP256Raw(pubKey, rawSig, data, label) {
  if (!pubKey || pubKey.asymmetricKeyType !== "ec" || pubKey.asymmetricKeyDetails?.namedCurve !== "prime256v1") {
    throw new DcapError(`${label}: issuer public key is not ECDSA P-256`);
  }
  if (rawSig.length !== 64) throw new DcapError(`${label}: expected 64-byte raw ECDSA P-256 signature`);
  if (rawSig.subarray(0, 32).every((b) => b === 0) || rawSig.subarray(32, 64).every((b) => b === 0)) {
    throw new DcapError(`${label}: zero ECDSA signature component`);
  }
  const ok = cryptoVerify("sha256", data, { key: pubKey, dsaEncoding: "ieee-p1363" }, rawSig);
  if (!ok) throw new DcapError(`${label}: ECDSA P-256 signature invalid`);
}

function assertEcdsaSha256AlgId(algEl, label) {
  if (!algEl || algEl.tag !== 0x30) throw new DcapError(`${label}: AlgorithmIdentifier is not a SEQUENCE`);
  const parts = derChildren(algEl.value);
  if (parts.length < 1 || parts.length > 2 || parts[0].tag !== 0x06) {
    throw new DcapError(`${label}: malformed AlgorithmIdentifier`);
  }
  if (derOid(parts[0].value) !== ECDSA_SHA256_OID) {
    throw new DcapError(`${label}: signature algorithm is not ecdsa-with-SHA256`);
  }
  if (parts.length === 2 && (parts[1].tag !== 0x05 || parts[1].value.length !== 0)) {
    throw new DcapError(`${label}: unexpected AlgorithmIdentifier parameters`);
  }
}

function certKeyUsageFlags(certRaw, label) {
  const extVal = extractCertExtension(certRaw, KEY_USAGE_OID);
  if (!extVal) throw new DcapError(`${label}: certificate missing KeyUsage extension`);
  const bs = derRead(extVal, 0);
  if (bs.tag !== 0x03 || bs.next !== extVal.length || bs.value.length < 2) {
    throw new DcapError(`${label}: malformed KeyUsage BIT STRING`);
  }
  const unused = bs.value[0];
  if (unused > 7) throw new DcapError(`${label}: invalid KeyUsage unused bits`);
  const b0 = bs.value[1];
  return {
    digitalSignature: (b0 & 0x80) !== 0,
    keyCertSign: (b0 & 0x04) !== 0,
    cRLSign: (b0 & 0x02) !== 0,
  };
}

function certValidityEpochs(certRaw, label) {
  const outer = derRead(certRaw, 0);
  if (outer.tag !== 0x30 || outer.next !== certRaw.length) throw new DcapError(`${label}: invalid DER certificate`);
  const top = derChildren(outer.value);
  if (top.length !== 3) throw new DcapError(`${label}: invalid Certificate SEQUENCE`);
  assertEcdsaSha256AlgId(top[1], label);
  const fields = derChildren(top[0].value);
  let idx = 0;
  if (fields[idx]?.tag === 0xa0) idx++;
  assertEcdsaSha256AlgId(fields[idx + 1], label);
  if (!top[1].raw.equals(fields[idx + 1].raw)) throw new DcapError(`${label}: cert signatureAlgorithm mismatch`);
  const valEl = fields[idx + 3];
  if (!valEl || valEl.tag !== 0x30) throw new DcapError(`${label}: missing validity SEQUENCE`);
  const vp = derChildren(valEl.value);
  if (vp.length !== 2) throw new DcapError(`${label}: malformed validity SEQUENCE`);
  return [derTimeEpoch(vp[0], label), derTimeEpoch(vp[1], label)];
}

function verifyCertChain(certs, atEpoch, label, exactLen, leafMustBeCa = false) {
  if (certs.length !== exactLen) throw new DcapError(`${label}: expected exact chain length ${exactLen}, got ${certs.length}`);
  const root = certs[certs.length - 1];
  const rootFp = certSha256Hex(root);
  if (rootFp !== INTEL_SGX_ROOT_CA_SHA256) {
    throw new DcapError(`${label}: root CA fingerprint ${rootFp} does not match pinned Intel SGX Root CA`);
  }
  for (let idx = 0; idx < certs.length; idx++) {
    const cert = certs[idx];
    const [nb, na] = certValidityEpochs(cert.raw, `${label}[${idx}]`);
    if (!(nb <= atEpoch && atEpoch <= na)) {
      throw new DcapError(`${label}: cert[${idx}] outside validity window at epoch ${atEpoch}`);
    }
    const ku = certKeyUsageFlags(cert.raw, `${label}[${idx}]`);
    if (idx === 0) {
      if (leafMustBeCa) {
        if (!cert.ca || !ku.cRLSign) throw new DcapError(`${label}: CRL issuer leaf must be a CA with cRLSign`);
      } else {
        if (cert.ca) throw new DcapError(`${label}: end-entity leaf cert must not be a CA`);
        if (!ku.digitalSignature) throw new DcapError(`${label}: end-entity leaf cert missing digitalSignature KeyUsage`);
      }
    } else {
      if (!cert.ca || !ku.keyCertSign) throw new DcapError(`${label}: issuer cert[${idx}] must be a CA with keyCertSign`);
    }
    const issuer = idx + 1 < certs.length ? certs[idx + 1] : cert;
    if (cert.issuer !== issuer.subject) {
      throw new DcapError(`${label}: cert[${idx}] issuer DN does not match parent subject DN`);
    }
    if (issuer.publicKey.asymmetricKeyType !== "ec" || issuer.publicKey.asymmetricKeyDetails?.namedCurve !== "prime256v1") {
      throw new DcapError(`${label}: cert[${idx}] parent key is not ECDSA P-256`);
    }
    if (!cert.verify(issuer.publicKey)) {
      throw new DcapError(`${label}: cert[${idx}] signature failed against parent`);
    }
  }
}

// ------------------------------------------- Minimal strict ASN.1 DER reader

function derRead(buf, pos = 0) {
  if (pos + 2 > buf.length) throw new DcapError("DER truncated");
  const start = pos;
  const tag = buf[pos];
  if ((tag & 0x1f) === 0x1f) throw new DcapError("DER high-tag-number form not supported");
  const lb = buf[pos + 1];
  pos += 2;
  let length;
  if (lb < 0x80) {
    length = lb;
  } else if (lb === 0x80) {
    throw new DcapError("DER indefinite length not allowed");
  } else {
    const n = lb & 0x7f;
    if (n > 4 || pos + n > buf.length) throw new DcapError("DER invalid length encoding");
    if (buf[pos] === 0) throw new DcapError("DER non-minimal length encoding");
    length = 0;
    for (let k = 0; k < n; k++) length = length * 256 + buf[pos + k];
    if (length < 0x80) throw new DcapError("DER non-canonical long length");
    pos += n;
  }
  const end = pos + length;
  if (end > buf.length) throw new DcapError("DER element exceeds bounds");
  return { tag, value: buf.subarray(pos, end), raw: buf.subarray(start, end), next: end };
}

function derChildren(buf) {
  const out = [];
  let pos = 0;
  while (pos < buf.length) {
    const el = derRead(buf, pos);
    out.push(el);
    pos = el.next;
  }
  return out;
}

function derOid(val) {
  if (!val.length) throw new DcapError("DER empty OID");
  const first = val[0];
  const out = first < 40 ? [0, first] : (first < 80 ? [1, first - 40] : [2, first - 80]);
  let acc = 0n;
  let inArc = false;
  for (let i = 1; i < val.length; i++) {
    const b = val[i];
    if (!inArc && b === 0x80) throw new DcapError("DER non-canonical OID subidentifier");
    inArc = true;
    acc = (acc << 7n) | BigInt(b & 0x7f);
    if ((b & 0x80) === 0) {
      out.push(acc.toString());
      acc = 0n;
      inArc = false;
    }
  }
  if (inArc) throw new DcapError("DER truncated OID");
  return out.join(".");
}

function derUint(val) {
  if (!val.length) throw new DcapError("DER empty INTEGER");
  if ((val[0] & 0x80) !== 0) throw new DcapError("DER negative INTEGER where unsigned expected");
  if (val.length > 1 && val[0] === 0x00 && (val[1] & 0x80) === 0) throw new DcapError("DER non-minimal INTEGER");
  let acc = 0n;
  for (const b of val) acc = (acc << 8n) | BigInt(b);
  if (acc > BigInt(Number.MAX_SAFE_INTEGER)) throw new DcapError("DER INTEGER exceeds safe range");
  return Number(acc);
}

function derSerialHex(val) {
  if (!val.length) throw new DcapError("DER empty serial INTEGER");
  if ((val[0] & 0x80) !== 0) throw new DcapError("DER negative serial INTEGER");
  if (val.length > 1 && val[0] === 0x00 && (val[1] & 0x80) === 0) throw new DcapError("DER non-minimal serial INTEGER");
  return normalizeSerialHex(val.toString("hex"));
}

function derTimeEpoch(el, label) {
  const s = el.value.toString("ascii");
  if (el.tag === 0x17) {
    const m = s.match(/^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/);
    if (!m) throw new DcapError(`${label}: invalid UTCTime ${s}`);
    const yy = parseInt(m[1], 10);
    const year = yy >= 50 ? 1900 + yy : 2000 + yy;
    return Math.floor(Date.UTC(year, parseInt(m[2], 10) - 1, parseInt(m[3], 10),
      parseInt(m[4], 10), parseInt(m[5], 10), parseInt(m[6], 10)) / 1000);
  }
  if (el.tag === 0x18) {
    const m = s.match(/^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/);
    if (!m) throw new DcapError(`${label}: invalid GeneralizedTime ${s}`);
    return Math.floor(Date.UTC(parseInt(m[1], 10), parseInt(m[2], 10) - 1, parseInt(m[3], 10),
      parseInt(m[4], 10), parseInt(m[5], 10), parseInt(m[6], 10)) / 1000);
  }
  throw new DcapError(`${label}: expected ASN.1 Time tag, got 0x${el.tag.toString(16)}`);
}

function extractCertSubjectRaw(certRaw) {
  const outer = derRead(certRaw, 0);
  if (outer.tag !== 0x30 || outer.next !== certRaw.length) throw new DcapError("invalid DER certificate");
  const tbs = derChildren(outer.value)[0];
  if (!tbs || tbs.tag !== 0x30) throw new DcapError("invalid tbsCertificate");
  const fields = derChildren(tbs.value);
  let idx = 0;
  if (fields[idx]?.tag === 0xa0) idx++; // optional v3 [0] version
  // serialNumber(idx), signature(idx+1), issuer(idx+2), validity(idx+3), subject(idx+4)
  const subject = fields[idx + 4];
  if (!subject || subject.tag !== 0x30) throw new DcapError("missing subject DN in certificate");
  return subject.raw;
}

function extractCertExtension(certRaw, targetOid) {
  const outer = derRead(certRaw, 0);
  if (outer.tag !== 0x30 || outer.next !== certRaw.length) throw new DcapError("invalid DER certificate");
  const tbs = derChildren(outer.value)[0];
  const fields = derChildren(tbs.value);
  const extWrap = fields.find((f) => f.tag === 0xa3);
  if (!extWrap) return null;
  const extSeq = derRead(extWrap.value, 0);
  if (extSeq.tag !== 0x30 || extSeq.next !== extWrap.value.length) throw new DcapError("invalid certificate extensions");
  for (const ext of derChildren(extSeq.value)) {
    if (ext.tag !== 0x30) continue;
    const parts = derChildren(ext.value);
    if (parts.length < 2 || parts[0].tag !== 0x06) continue;
    if (derOid(parts[0].value) === targetOid) {
      const oct = parts[parts.length - 1];
      if (oct.tag !== 0x04) throw new DcapError("X.509 extension value is not OCTET STRING");
      return oct.value;
    }
  }
  return null;
}

function verifyCrl(crlHex, issuerCert, checkedSerialHex, atEpoch, label) {
  if (typeof crlHex !== "string" || !crlHex.length || crlHex.length % 2 !== 0 || !HEX_RE.test(crlHex)) {
    throw new DcapError(`${label}: CRL must be non-empty even hex`);
  }
  const ku = certKeyUsageFlags(issuerCert.raw, label);
  if (!issuerCert.ca || !ku.cRLSign) {
    throw new DcapError(`${label}: CRL issuer cert must be a CA with cRLSign KeyUsage`);
  }
  if (issuerCert.publicKey.asymmetricKeyType !== "ec" || issuerCert.publicKey.asymmetricKeyDetails?.namedCurve !== "prime256v1") {
    throw new DcapError(`${label}: CRL issuer key is not ECDSA P-256`);
  }
  const der = Buffer.from(crlHex, "hex");
  const outer = derRead(der, 0);
  if (outer.tag !== 0x30 || outer.next !== der.length) throw new DcapError(`${label}: CRL is not a DER SEQUENCE`);
  const top = derChildren(outer.value);
  if (top.length !== 3 || top[0].tag !== 0x30 || top[1].tag !== 0x30 || top[2].tag !== 0x03) {
    throw new DcapError(`${label}: malformed X.509 CertificateList`);
  }
  assertEcdsaSha256AlgId(top[1], label);
  const tbs = top[0];
  const sigBitStr = top[2].value;
  if (sigBitStr.length < 2 || sigBitStr[0] !== 0) throw new DcapError(`${label}: invalid CRL signature BIT STRING`);
  const sigDer = sigBitStr.subarray(1);

  const tbsFields = derChildren(tbs.value);
  let idx = 0;
  if (tbsFields[idx]?.tag === 0x02) idx++; // optional version
  // signatureAlg(idx), issuer(idx+1), thisUpdate(idx+2), nextUpdate(idx+3)
  assertEcdsaSha256AlgId(tbsFields[idx], label);
  if (!top[1].raw.equals(tbsFields[idx].raw)) throw new DcapError(`${label}: CRL signatureAlgorithm mismatch`);
  const issuerEl = tbsFields[idx + 1];
  const thisUpdateEl = tbsFields[idx + 2];
  if (!issuerEl || !thisUpdateEl) throw new DcapError(`${label}: truncated TBSCertList`);
  const expectedIssuerRaw = extractCertSubjectRaw(issuerCert.raw);
  if (!issuerEl.raw.equals(expectedIssuerRaw)) {
    throw new DcapError(`${label}: CRL issuer DN does not match signing cert subject DN`);
  }
  if (!cryptoVerify("sha256", tbs.raw, issuerCert.publicKey, sigDer)) {
    throw new DcapError(`${label}: CRL signature invalid`);
  }
  const lu = derTimeEpoch(thisUpdateEl, label);
  idx += 3;
  if (!tbsFields[idx] || (tbsFields[idx].tag !== 0x17 && tbsFields[idx].tag !== 0x18)) {
    throw new DcapError(`${label}: CRL missing nextUpdate`);
  }
  const nu = derTimeEpoch(tbsFields[idx], label);
  idx++;
  if (!(lu <= atEpoch && atEpoch <= nu)) {
    throw new DcapError(`${label}: CRL outside validity window at epoch ${atEpoch}`);
  }
  const targetSerial = normalizeSerialHex(checkedSerialHex);
  if (tbsFields[idx]?.tag === 0x30) {
    for (const entry of derChildren(tbsFields[idx].value)) {
      if (entry.tag !== 0x30) throw new DcapError(`${label}: malformed revokedCertificates entry`);
      const ep = derChildren(entry.value);
      if (ep.length < 2 || ep[0].tag !== 0x02) throw new DcapError(`${label}: malformed revoked serial`);
      if (derSerialHex(ep[0].value) === targetSerial) {
        throw new DcapError(`${label}: certificate serial 0x${targetSerial} is revoked`);
      }
    }
  }
}

export function parsePckSgxExtension(cert) {
  const rawExt = extractCertExtension(cert.raw, SGX_EXT_OID);
  if (!rawExt) throw new DcapError("PCK leaf cert missing Intel SGX extension");
  const outer = derRead(rawExt, 0);
  if (outer.tag !== 0x30 || outer.next !== rawExt.length) {
    throw new DcapError("PCK SGX extension is not a DER SEQUENCE");
  }
  let fmspc = null;
  let pceId = null;
  const sgxTcb = {};
  let pceSvn = null;
  const seenTop = new Set();
  for (const item of derChildren(outer.value)) {
    if (item.tag !== 0x30) throw new DcapError("PCK SGX extension contains non-SEQUENCE item");
    const pair = derChildren(item.value);
    if (pair.length !== 2 || pair[0].tag !== 0x06) throw new DcapError("PCK SGX extension contains malformed OID pair");
    const oid = derOid(pair[0].value);
    if (seenTop.has(oid)) throw new DcapError(`PCK SGX extension contains duplicate OID ${oid}`);
    seenTop.add(oid);
    const val = pair[1];
    if (oid === `${SGX_EXT_OID}.4`) {
      if (val.tag !== 0x04 || val.value.length !== 6) throw new DcapError("PCK SGX extension malformed FMSPC");
      fmspc = val.value.toString("hex").toUpperCase();
    } else if (oid === `${SGX_EXT_OID}.3`) {
      if (val.tag !== 0x04 || val.value.length !== 2) throw new DcapError("PCK SGX extension malformed PCEID");
      pceId = val.value.toString("hex").toUpperCase();
    } else if (oid === `${SGX_EXT_OID}.2`) {
      if (val.tag !== 0x30) throw new DcapError("PCK SGX extension malformed TCB sequence");
      const seenSub = new Set();
      for (const sub of derChildren(val.value)) {
        if (sub.tag !== 0x30) throw new DcapError("PCK SGX TCB contains non-SEQUENCE item");
        const sp = derChildren(sub.value);
        if (sp.length !== 2 || sp[0].tag !== 0x06) throw new DcapError("PCK SGX TCB contains malformed OID pair");
        const soid = derOid(sp[0].value);
        if (seenSub.has(soid)) throw new DcapError(`PCK SGX TCB contains duplicate OID ${soid}`);
        seenSub.add(soid);
        if (soid.startsWith(`${SGX_EXT_OID}.2.`)) {
          const suffix = soid.slice(`${SGX_EXT_OID}.2.`.length);
          if (/^\d+$/.test(suffix)) {
            const idx = parseInt(suffix, 10);
            if (idx >= 1 && idx <= 16) {
              if (sp[1].tag !== 0x02) throw new DcapError(`PCK SGX TCB component ${idx} is not INTEGER`);
              sgxTcb[idx] = derUint(sp[1].value);
            } else if (idx === 17) {
              if (sp[1].tag !== 0x02) throw new DcapError("PCK SGX PCESVN is not INTEGER");
              pceSvn = derUint(sp[1].value);
            }
          }
        }
      }
    }
  }
  if (!fmspc || !pceId || pceSvn === null || Object.keys(sgxTcb).length !== 16) {
    throw new DcapError("PCK SGX extension incomplete");
  }
  const comps = [];
  for (let i = 1; i <= 16; i++) comps.push(sgxTcb[i]);
  return { fmspc, pce_id: pceId, pce_svn: pceSvn, sgx_tcb_components: comps };
}

function combineStatus(a, b) {
  if (!(a in STATUS_RANK) || !(b in STATUS_RANK)) throw new DcapError(`unknown TCB status: ${a} / ${b}`);
  const pair = new Set([a, b]);
  if (pair.has("ConfigurationNeeded") && pair.has("SWHardeningNeeded")) return "ConfigurationAndSWHardeningNeeded";
  if (pair.has("OutOfDate") && (pair.has("ConfigurationNeeded") || pair.has("ConfigurationAndSWHardeningNeeded"))) {
    return "OutOfDateConfigurationNeeded";
  }
  return STATUS_RANK[a] >= STATUS_RANK[b] ? a : b;
}

function strictInt(val, label) {
  if (typeof val !== "number" || !Number.isInteger(val) || val < 0) {
    throw new DcapError(`${label}: expected non-negative JSON integer`);
  }
  return val;
}

function strictHexBytes(val, label) {
  if (typeof val !== "string" || !val.length || val.length % 2 !== 0 || !HEX_RE.test(val)) {
    throw new DcapError(`${label}: expected non-empty even hex string`);
  }
  return Buffer.from(val, "hex");
}

function maskEq(actual, maskHex, expectedHex, label) {
  const mask = strictHexBytes(maskHex, `${label}.mask`);
  const expected = strictHexBytes(expectedHex, `${label}.expected`);
  if (actual.length !== mask.length || actual.length !== expected.length) throw new DcapError(`${label}: length mismatch`);
  for (let i = 0; i < actual.length; i++) {
    if ((expected[i] & (~mask[i] & 0xff)) !== 0) throw new DcapError(`${label}: expected bits set outside mask`);
    if ((actual[i] & mask[i]) !== expected[i]) throw new DcapError(`${label}: masked value mismatch`);
  }
}

function extractQuoteParts(q) {
  if (q.length < 48 + 584 + 4) throw new DcapError("TDX quote too short");
  const version = q.readUInt16LE(0);
  const attKeyType = q.readUInt16LE(2);
  const teeType = q.readUInt32LE(4);
  if (version !== 4 && version !== 5) throw new DcapError(`unsupported TDX quote version: ${version}`);
  if (attKeyType !== 2) throw new DcapError(`unsupported attestation key type for ECDSA P-256 DCAP: ${attKeyType}`);
  if (teeType !== TDX_TEE_TYPE) throw new DcapError(`not an Intel TDX quote (tee_type=0x${teeType.toString(16)})`);
  let bodyOffset, bodyEnd;
  if (version === 4) {
    bodyOffset = 48;
    bodyEnd = 48 + 584;
  } else {
    if (q.length < 54) throw new DcapError("TDX v5 quote truncated before body header");
    const bodyType = q.readUInt16LE(48);
    const bodySize = q.readUInt32LE(50);
    if (!((bodyType === 2 && bodySize === 584) || (bodyType === 3 && bodySize === 648))) {
      throw new DcapError(`unsupported TDX v5 body_type=${bodyType} body_size=${bodySize}`);
    }
    bodyOffset = 54;
    bodyEnd = 54 + bodySize;
    if (q.length < bodyEnd + 4) throw new DcapError("TDX v5 quote truncated before signature length");
  }
  const sigLen = q.readUInt32LE(bodyEnd);
  if (sigLen < 134 || q.length < bodyEnd + 4 + sigLen) throw new DcapError("TDX quote signature data truncated");
  for (let idx = bodyEnd + 4 + sigLen; idx < q.length; idx++) {
    if (q[idx] !== 0) throw new DcapError("TDX quote carries non-zero trailing bytes");
  }
  const signedData = q.subarray(0, bodyEnd);
  const tdBody = q.subarray(bodyOffset, bodyOffset + 584);
  const tdBodyExt = bodyEnd > bodyOffset + 584 ? q.subarray(bodyOffset + 584, bodyEnd) : Buffer.alloc(0);
  const ad = q.subarray(bodyEnd + 4, bodyEnd + 4 + sigLen);
  const quoteSig = ad.subarray(0, 64);
  const attPubKey = ad.subarray(64, 128);
  const cdType = ad.readUInt16LE(128);
  const cdSize = ad.readUInt32LE(130);
  if (cdType !== 6) throw new DcapError(`expected outer cert_data_type 6, got ${cdType}`);
  if (134 + cdSize !== ad.length) throw new DcapError("outer cert_data_size does not match auth_data length");
  const inner = ad.subarray(134, 134 + cdSize);
  if (inner.length < 450) throw new DcapError("QE Report Cert Data truncated");
  const qeReport = inner.subarray(0, 384);
  const qeReportSig = inner.subarray(384, 448);
  const qeAuthSize = inner.readUInt16LE(448);
  const off = 450 + qeAuthSize;
  if (off + 6 > inner.length) throw new DcapError("QE auth data truncated");
  const qeAuthData = inner.subarray(450, off);
  const pckType = inner.readUInt16LE(off);
  const pckSize = inner.readUInt32LE(off + 2);
  if (off + 6 + pckSize !== inner.length) throw new DcapError("PCK certification data truncated");
  const pckData = inner.subarray(off + 6, off + 6 + pckSize);
  return { version, signedData, tdBody, tdBodyExt, quoteSig, attPubKey, qeReport, qeReportSig, qeAuthData, pckType, pckData };
}

export function verifyTdxQuoteNative(quoteBytes, collateralJson, atEpoch = null) {
  const now = atEpoch === null || atEpoch === undefined ? Math.floor(Date.now() / 1000) : Math.trunc(Number(atEpoch));
  if (!Number.isFinite(now)) throw new DcapError("invalid atEpoch");
  let col;
  if (typeof collateralJson === "string") col = strictJsonParse(collateralJson);
  else if (collateralJson && typeof collateralJson === "object" && !Array.isArray(collateralJson)) col = collateralJson;
  else throw new DcapError("collateral must be a JSON string or object");
  if (!col || typeof col !== "object" || Array.isArray(col)) throw new DcapError("collateral root must be an object");

  const q = Buffer.from(quoteBytes);
  const parts = extractQuoteParts(q);

  // 1. Verify ECDSA P-256 quote signature over Header + TD Report body.
  let attPub;
  try {
    attPub = createPublicKey({ key: Buffer.concat([P256_SPKI_PREFIX, parts.attPubKey]), format: "der", type: "spki" });
  } catch (err) {
    throw new DcapError(`invalid ECDSA P-256 attestation public key: ${err.message}`);
  }
  verifyEcdsaP256Raw(attPub, parts.quoteSig, parts.signedData, "quote_sig");

  // 2. Verify QE report binding: report_data[0:32] == SHA256(att_pub_key || qe_auth_data), trailing 32 bytes zero.
  const qeReport = parts.qeReport;
  const qeRd = qeReport.subarray(320, 384);
  const expQeRd = createHash("sha256").update(Buffer.concat([parts.attPubKey, parts.qeAuthData])).digest();
  if (!qeRd.subarray(0, 32).equals(expQeRd) || !qeRd.subarray(32, 64).every((b) => b === 0)) {
    throw new DcapError("QE report_data does not bind attestation key and qe_auth_data");
  }

  // 3. Verify PCK certificate chain against pinned Intel SGX Root CA.
  const pckPem = parts.pckType === 5 ? parts.pckData.toString("ascii") : (col.pck_certificate_chain || "");
  const pckCerts = splitPemChain(pckPem);
  verifyCertChain(pckCerts, now, "pck_chain", 3, false);
  const [pckLeaf, pckInter, pckRoot] = [pckCerts[0], pckCerts[1], pckCerts[2]];

  // 4. Verify QE report ECDSA P-256 signature under PCK leaf certificate.
  verifyEcdsaP256Raw(pckLeaf.publicKey, parts.qeReportSig, qeReport, "qe_report_sig");

  // 5. Verify Root CA CRL and PCK CRL signatures, validity windows, and revocations.
  verifyCrl(col.root_ca_crl, pckRoot, pckInter.serialNumber, now, "root_ca_crl");
  const pckCrlCerts = splitPemChain(col.pck_crl_issuer_chain);
  verifyCertChain(pckCrlCerts, now, "pck_crl_issuer_chain", 2, true);
  if (pckCrlCerts[0].subject !== pckLeaf.issuer) {
    throw new DcapError("pck_crl_issuer_chain leaf does not match PCK leaf issuer");
  }
  verifyCrl(col.pck_crl, pckCrlCerts[0], pckLeaf.serialNumber, now, "pck_crl");

  // 6. Verify QE Identity JSON signature, issuer chain, validity, and TD_QE fields.
  const qeiCerts = splitPemChain(col.qe_identity_issuer_chain);
  verifyCertChain(qeiCerts, now, "qe_identity_issuer_chain", 2, false);
  const qeiRaw = col.qe_identity;
  const qeiSigHex = col.qe_identity_signature;
  if (typeof qeiRaw !== "string" || typeof qeiSigHex !== "string" || qeiSigHex.length !== 128 || !HEX_RE.test(qeiSigHex)) {
    throw new DcapError("missing or malformed qe_identity / qe_identity_signature");
  }
  verifyEcdsaP256Raw(qeiCerts[0].publicKey, Buffer.from(qeiSigHex, "hex"), Buffer.from(qeiRaw, "utf8"), "qe_identity_sig");
  const qei = strictJsonParse(qeiRaw);
  if (!qei || typeof qei !== "object" || qei.id !== "TD_QE" || qei.version !== 2) {
    throw new DcapError("qe_identity is not TD_QE v2");
  }
  const qeiIssue = parseIsoUtc(qei.issueDate);
  const qeiNext = parseIsoUtc(qei.nextUpdate);
  if (!(qeiIssue <= now && now <= qeiNext)) throw new DcapError("qe_identity outside validity window");

  const qeMiscselect = qeReport.subarray(16, 20);
  const qeAttributes = qeReport.subarray(48, 64);
  const qeMrsigner = qeReport.subarray(128, 160);
  const qeIsvprodid = qeReport.readUInt16LE(256);
  const qeIsvsvn = qeReport.readUInt16LE(258);
  if (qeMrsigner.toString("hex") !== String(qei.mrsigner || "").toLowerCase()) {
    throw new DcapError("QE report mrsigner does not match TD_QE identity");
  }
  if (qeIsvprodid !== qei.isvprodid) throw new DcapError("QE report isvprodid does not match TD_QE identity");
  maskEq(qeMiscselect, qei.miscselectMask, qei.miscselect, "qe_miscselect");
  maskEq(qeAttributes, qei.attributesMask, qei.attributes, "qe_attributes");

  let qeStatus = null;
  const advisories = new Set();
  if (!Array.isArray(qei.tcbLevels) || !qei.tcbLevels.length) throw new DcapError("qe_identity missing tcbLevels");
  for (const lvl of qei.tcbLevels) {
    if (!lvl || typeof lvl !== "object" || !lvl.tcb || typeof lvl.tcb !== "object") {
      throw new DcapError("malformed qe_identity tcbLevel");
    }
    const lvlSvn = strictInt(lvl.tcb.isvsvn, "qe_identity.isvsvn");
    if (typeof lvl.tcbStatus !== "string" || !(lvl.tcbStatus in STATUS_RANK)) {
      throw new DcapError(`invalid qe_identity tcbStatus: ${lvl.tcbStatus}`);
    }
    if (qeIsvsvn >= lvlSvn) {
      qeStatus = lvl.tcbStatus;
      if (lvl.advisoryIDs !== undefined && lvl.advisoryIDs !== null) {
        if (!Array.isArray(lvl.advisoryIDs) || !lvl.advisoryIDs.every((a) => typeof a === "string")) {
          throw new DcapError("malformed qe_identity advisoryIDs");
        }
        for (const a of lvl.advisoryIDs) advisories.add(a);
      }
      break;
    }
  }
  if (!qeStatus) throw new DcapError("QE ISVSVN does not match any TD_QE tcbLevel");

  // 7. Parse PCK SGX OID extension and verify TDX TCB Info v3.
  const sgx = parsePckSgxExtension(pckLeaf);
  const tcbCerts = splitPemChain(col.tcb_info_issuer_chain);
  verifyCertChain(tcbCerts, now, "tcb_info_issuer_chain", 2, false);
  const tcbRaw = col.tcb_info;
  const tcbSigHex = col.tcb_info_signature;
  if (typeof tcbRaw !== "string" || typeof tcbSigHex !== "string" || tcbSigHex.length !== 128 || !HEX_RE.test(tcbSigHex)) {
    throw new DcapError("missing or malformed tcb_info / tcb_info_signature");
  }
  verifyEcdsaP256Raw(tcbCerts[0].publicKey, Buffer.from(tcbSigHex, "hex"), Buffer.from(tcbRaw, "utf8"), "tcb_info_sig");
  const tcbInfo = strictJsonParse(tcbRaw);
  if (!tcbInfo || typeof tcbInfo !== "object" || tcbInfo.id !== "TDX" || tcbInfo.version !== 3) {
    throw new DcapError("tcb_info is not TDX v3");
  }
  const tcbIssue = parseIsoUtc(tcbInfo.issueDate);
  const tcbNext = parseIsoUtc(tcbInfo.nextUpdate);
  if (!(tcbIssue <= now && now <= tcbNext)) throw new DcapError("tcb_info outside validity window");
  if (String(tcbInfo.fmspc || "").toUpperCase() !== sgx.fmspc) {
    throw new DcapError("tcb_info FMSPC does not match PCK certificate FMSPC");
  }
  if (String(tcbInfo.pceId || "").toUpperCase() !== sgx.pce_id) {
    throw new DcapError("tcb_info pceId does not match PCK certificate PCEID");
  }

  // 8. Evaluate TDX Module / TDX Module Identity against TD Report body.
  const tdBody = parts.tdBody;
  const teeTcbSvn = Array.from(tdBody.subarray(0, 16));
  const teeTcbSvn2 = parts.tdBodyExt.length === 64 ? Array.from(parts.tdBodyExt.subarray(0, 16)) : null;
  const mrsignerSeam = tdBody.subarray(64, 112);
  const seamAttributes = tdBody.subarray(112, 120);
  const tdxModIsvsvn = teeTcbSvn[0];
  const tdxModVer = teeTcbSvn[1];
  const tdxModuleId = `TDX_${tdxModVer.toString(16).toUpperCase().padStart(2, "0")}`;
  let tdxModuleStatus = "UpToDate";
  if (tdxModVer === 0) {
    const mod = tcbInfo.tdxModule;
    if (!mod || typeof mod !== "object") throw new DcapError("tcb_info missing tdxModule");
    if (mrsignerSeam.toString("hex") !== String(mod.mrsigner || "").toLowerCase()) {
      throw new DcapError("TD Report mrsigner_seam does not match tdxModule");
    }
    maskEq(seamAttributes, mod.attributesMask, mod.attributes, "seam_attributes");
  } else {
    const mod = (tcbInfo.tdxModuleIdentities || []).find(
      (m) => m && typeof m === "object" && String(m.id || "").toUpperCase() === tdxModuleId
    );
    if (!mod) throw new DcapError(`tcb_info missing tdxModuleIdentity ${tdxModuleId}`);
    if (mrsignerSeam.toString("hex") !== String(mod.mrsigner || "").toLowerCase()) {
      throw new DcapError(`TD Report mrsigner_seam does not match ${tdxModuleId}`);
    }
    maskEq(seamAttributes, mod.attributesMask, mod.attributes, "seam_attributes");
    let matchedMod = null;
    if (!Array.isArray(mod.tcbLevels) || !mod.tcbLevels.length) throw new DcapError(`tcb_info ${tdxModuleId} missing tcbLevels`);
    for (const lvl of mod.tcbLevels) {
      if (!lvl || typeof lvl !== "object" || !lvl.tcb || typeof lvl.tcb !== "object") {
        throw new DcapError(`malformed ${tdxModuleId} tcbLevel`);
      }
      const lvlSvn = strictInt(lvl.tcb.isvsvn, `${tdxModuleId}.isvsvn`);
      if (typeof lvl.tcbStatus !== "string" || !(lvl.tcbStatus in STATUS_RANK)) {
        throw new DcapError(`invalid ${tdxModuleId} tcbStatus: ${lvl.tcbStatus}`);
      }
      if (tdxModIsvsvn >= lvlSvn) { matchedMod = lvl; break; }
    }
    if (!matchedMod) throw new DcapError(`TDX module ISVSVN ${tdxModIsvsvn} does not match any ${tdxModuleId} tcbLevel`);
    tdxModuleStatus = matchedMod.tcbStatus;
    if (matchedMod.advisoryIDs !== undefined && matchedMod.advisoryIDs !== null) {
      if (!Array.isArray(matchedMod.advisoryIDs) || !matchedMod.advisoryIDs.every((a) => typeof a === "string")) {
        throw new DcapError(`malformed ${tdxModuleId} advisoryIDs`);
      }
      for (const a of matchedMod.advisoryIDs) advisories.add(a);
    }
  }

  // 9. Evaluate platform TDX + SGX TCB levels.
  let platformStatus = null;
  if (!Array.isArray(tcbInfo.tcbLevels) || !tcbInfo.tcbLevels.length) throw new DcapError("tcb_info missing tcbLevels");
  for (const lvl of tcbInfo.tcbLevels) {
    if (!lvl || typeof lvl !== "object" || !lvl.tcb || typeof lvl.tcb !== "object") {
      throw new DcapError("malformed tcb_info tcbLevel");
    }
    const t = lvl.tcb;
    if (typeof lvl.tcbStatus !== "string" || !(lvl.tcbStatus in STATUS_RANK)) {
      throw new DcapError(`invalid tcb_info tcbStatus: ${lvl.tcbStatus}`);
    }
    if (!Array.isArray(t.sgxtcbcomponents) || !Array.isArray(t.tdxtcbcomponents) || t.sgxtcbcomponents.length !== 16 || t.tdxtcbcomponents.length !== 16) {
      throw new DcapError("malformed tcbLevels component length");
    }
    const lvlSgx = t.sgxtcbcomponents.map((c) => strictInt(c?.svn, "sgxtcbcomponents.svn"));
    const lvlTdx = t.tdxtcbcomponents.map((c) => strictInt(c?.svn, "tdxtcbcomponents.svn"));
    const lvlPcesvn = strictInt(t.pcesvn, "tcb.pcesvn");
    const svn2Ok = (teeTcbSvn2 && teeTcbSvn2.some((b) => b !== 0))
      ? teeTcbSvn2.every((v, i) => v >= lvlTdx[i])
      : true;
    if (
      sgx.sgx_tcb_components.every((v, i) => v >= lvlSgx[i]) &&
      sgx.pce_svn >= lvlPcesvn &&
      teeTcbSvn.every((v, i) => v >= lvlTdx[i]) &&
      svn2Ok
    ) {
      platformStatus = lvl.tcbStatus;
      if (lvl.advisoryIDs !== undefined && lvl.advisoryIDs !== null) {
        if (!Array.isArray(lvl.advisoryIDs) || !lvl.advisoryIDs.every((a) => typeof a === "string")) {
          throw new DcapError("malformed tcb_info advisoryIDs");
        }
        for (const a of lvl.advisoryIDs) advisories.add(a);
      }
      break;
    }
  }
  if (!platformStatus) throw new DcapError("platform SGX/TDX TCB SVNs do not match any tcbLevel");

  const finalStatus = combineStatus(combineStatus(platformStatus, tdxModuleStatus), qeStatus);
  return {
    engine: "native",
    tcb_status: finalStatus,
    advisory_ids: Array.from(advisories).sort(),
    platform_status: platformStatus,
    qe_status: qeStatus,
    tdx_module_id: tdxModuleId,
    tdx_module_status: tdxModuleStatus,
    fmspc: sgx.fmspc,
    pce_id: sgx.pce_id,
    collateral_issue_date: tcbInfo.issueDate,
    collateral_next_update: tcbInfo.nextUpdate,
    root_ca_sha256: INTEL_SGX_ROOT_CA_SHA256,
  };
}
