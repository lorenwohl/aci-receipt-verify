import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { verify, verifyDetailed, detectFormat, canon, parseTdxQuoteBody, verifyPinBundle, pinBundleCanonicalBytes } from "../verify.mjs";
import { generateKeyPairSync, sign as cryptoSign } from "node:crypto";

const load = (p) => JSON.parse(readFileSync(new URL(`../${p}`, import.meta.url), "utf8"));
const sha = (b) => createHash("sha256").update(b).digest("hex");

for (const [file, fmt] of [["sample-receipt.json", "phala_aci"], ["fixtures/near-ai-sample.json", "near_ai"], ["fixtures/near-ai-provider-tee-sample.json", "near_ai"]]) {
  test(`${fmt} fixture verifies`, async () => {
    const b = load(file); assert.equal(detectFormat(b), fmt);
    const checks = await verify(b); assert.ok(Object.keys(checks).length);
    assert.deepEqual(Object.values(checks), Object.values(checks).map(() => true), JSON.stringify(checks));
  });
}
test("phala tamper mutations fail", async () => {
  const base = load("sample-receipt.json");
  const cases = [];
  let b = structuredClone(base); const raw = Buffer.from(b.response_bytes_b64, "base64"); raw[10] ^= 1;
  b.response_bytes_b64 = raw.toString("base64"); cases.push(b);
  b = structuredClone(base); for (const e of b.receipt.event_log) if (e.type === "response.returned") e.wire_hash = "sha256:" + sha("x"); cases.push(b);
  b = structuredClone(base); b.receipt.event_log = b.receipt.event_log.filter((e) => e.type !== "upstream.verified"); cases.push(b);
  b = structuredClone(base); b.receipt.signature.value = (b.receipt.signature.value[0] !== "0" ? "0" : "1") + b.receipt.signature.value.slice(1); cases.push(b);
  b = structuredClone(base); b.receipt.workload_keyset_digest = "sha256:" + "0".repeat(64); cases.push(b);
  for (const c of cases) assert.ok(!Object.values(await verify(c)).every(Boolean));
});
test("near-ai tamper fails", async () => {
  const b = load("fixtures/near-ai-sample.json"); b.signature = (b.signature[0] !== "0" ? "0" : "1") + b.signature.slice(1);
  assert.ok(!Object.values(await verify(b)).every(Boolean));
});
test("near-ai provider_tee mismatches fail", async () => {
  const b = load("fixtures/near-ai-provider-tee-sample.json");
  assert.equal((await verify(b)).text_binding, true);
  const c = structuredClone(b); c.signature_kind = "gateway";
  assert.equal((await verify(c)).text_binding, false);
  const d = structuredClone(b); d.model_id = "other/model";
  assert.equal((await verify(d)).text_binding, false);
  const e = structuredClone(b); e.signing_public_key_hex = "0".repeat(64);
  assert.equal((await verify(e)).signature, false);
  const g = load("fixtures/near-ai-sample.json"); g.signature_kind = "provider_tee";
  assert.equal((await verify(g)).text_binding, false);
  const h = load("fixtures/near-ai-sample.json"); h.signature_kind = "bogus";
  assert.equal((await verify(h)).text_binding, false);
});
test("tinfoil format rejected", () => {
  assert.throws(() => detectFormat({ format: "tinfoil" }), /unknown format: "tinfoil"/);
});
test("bad inputs throw", () => { assert.throws(() => detectFormat({})); assert.throws(() => detectFormat({ format: "nope" })); assert.throws(() => detectFormat(null)); });

test("empty workload, invalid base64, and bad hex fail closed", async () => {
  const b = load("sample-receipt.json");
  b.attestation.workload_id = "";
  b.receipt.workload_id = "";
  assert.equal((await verify(b)).workload, false);

  const b2 = load("sample-receipt.json");
  b2.response_bytes_b64 = "not!valid!base64!!!";
  await assert.rejects(() => verify(b2));

  const b3 = load("fixtures/near-ai-sample.json");
  b3.signing_public_key_hex = "zz".repeat(32);
  assert.equal((await verify(b3)).signature, false);
});

const _PHALA = load("sample-receipt.json");
const PHALA_KEY = _PHALA.attestation.receipt_signing_keys[0].public_key;
const PHALA_KEYSET = _PHALA.attestation.workload_keyset_digest;
const PTEE_KEY = load("fixtures/near-ai-provider-tee-sample.json").signing_address;
test("pins pass and fail", async () => {
  const b=load("sample-receipt.json");
  assert.equal((await verify(b,{pinKey:PHALA_KEY.toUpperCase()})).pinned_key, true);
  assert.equal((await verify(b,{pinKey:"0".repeat(64)})).pinned_key, false);
  assert.equal((await verify(b,{pinKeyset:PHALA_KEYSET})).pinned_keyset, true);
  assert.equal((await verify(b,{pinKeyset:"sha256:"+"0".repeat(64)})).pinned_keyset, false);
  assert.equal((await verify(load("fixtures/near-ai-sample.json"),{pinKeyset:PHALA_KEYSET})).pinned_keyset, false);
  assert.equal((await verify(load("fixtures/near-ai-provider-tee-sample.json"),{pinKey:PTEE_KEY.toUpperCase()})).pinned_key, true);
  assert.equal((await verify(load("fixtures/near-ai-provider-tee-sample.json"),{pinKey:"0".repeat(64)})).pinned_key, false);
});
test("non-canonical base64, duplicate key_id and duplicate events fail", async () => {
  const b=load("sample-receipt.json"); b.response_bytes_b64="QR=="; await assert.rejects(()=>verify(b));
  const d=load("sample-receipt.json"); d.attestation.receipt_signing_keys.push(structuredClone(d.attestation.receipt_signing_keys[0]));
  assert.equal((await verify(d)).signature, false);
  for (const typ of ["response.returned","upstream.verified"]) {
    const c=load("sample-receipt.json"); c.receipt.event_log.push(structuredClone(c.receipt.event_log.find(e=>e.type===typ)));
    assert.ok(!Object.values(await verify(c)).every(Boolean), typ);
  }
});
test("strict CLI via child process", async () => {
  const { execFile } = await import("node:child_process");
  const run = (args) => new Promise(res => execFile("node", ["./verify.mjs", ...args], {cwd: new URL("..", import.meta.url).pathname}, (e, stdout, stderr) => res({code: e?.code ?? 0, stdout, stderr})));
  assert.equal((await run(["--bogus","sample-receipt.json"])).code, 2);
  assert.equal((await run(["--demo-tamper","extra.json"])).code, 2);
  assert.equal((await run(["--demo-tamper","--json"])).code, 2);
  assert.equal((await run(["a.json","b.json"])).code, 2);
  const ok = await run(["--json","--pin-key",PHALA_KEY,"--pin-keyset",PHALA_KEYSET,"sample-receipt.json"]);
  assert.equal(ok.code, 0, ok.stdout+ok.stderr); assert.equal(JSON.parse(ok.stdout).checks.pinned_key, true);
});

const sha384 = (b) => createHash("sha384").update(b).digest("hex");
const setCompose = (b, fn) => { const c = JSON.parse(b.attestation.app_compose); fn(c); b.attestation.app_compose = JSON.stringify(c, null, 2); return b; };
const rechain = (b) => { let acc = Buffer.alloc(48); for (const e of b.attestation.event_log) if (Number.isInteger(e.imr) && e.imr === 3) acc = createHash("sha384").update(Buffer.concat([acc, Buffer.from(e.digest, "hex")])).digest(); b.attestation.rtmr3 = acc.toString("hex"); };
test("dstack compose fixture verifies and require/publisher flags", async () => {
  const b = load("fixtures/dstack-compose-sample.json");
  assert.ok(Object.values(await verify(b)).every(Boolean));
  assert.equal((await verify(b, { requireComposePolicy: true })).compose_policy, true);
  assert.equal((await verify(b, { allowedPublishers: ["ghcr.io/dstack-tee/"] })).compose_policy, true);
  assert.equal((await verify(b, { allowedPublishers: ["ghcr.io/other/"] })).compose_policy, false);
  assert.equal((await verify(load("sample-receipt.json"), { requireComposePolicy: true })).compose_policy, false);
  const { execFile } = await import("node:child_process");
  const run = (args) => new Promise(res => execFile("node", ["./verify.mjs", ...args], {cwd: new URL("..", import.meta.url).pathname}, (e, stdout, stderr) => res({code: e?.code ?? 0, stdout, stderr})));
  assert.equal((await run(["--require-compose-policy", "fixtures/dstack-compose-sample.json"])).code, 0);
  assert.equal((await run(["--require-compose-policy", "sample-receipt.json"])).code, 1);
  assert.equal((await run(["--allow-publisher", "ghcr.io/dstack-tee/", "fixtures/dstack-compose-sample.json"])).code, 0);
  assert.equal((await run(["--allow-publisher", "ghcr.io/other/", "fixtures/dstack-compose-sample.json"])).code, 1);
});
test("compose policy rejections", async () => {
  for (const [f, v] of [["public_logs", true], ["pre_launch_script", "echo hi"], ["init_script", "echo hi"]]) {
    assert.equal((await verify(setCompose(structuredClone(load("fixtures/dstack-compose-sample.json")), (c) => c[f] = v))).compose_policy, false, f);
  }
  const b = setCompose(structuredClone(load("fixtures/dstack-compose-sample.json")), (c) => c.docker_compose_file = c.docker_compose_file.replace(/@sha256:[0-9a-f]+/, ":latest"));
  assert.equal((await verify(b)).compose_policy, false);
});
test("request and keyset mismatch", async () => {
  const b = structuredClone(load("fixtures/dstack-compose-sample.json")); const raw = Buffer.from(b.request_bytes_b64, "base64"); raw[0] ^= 1; b.request_bytes_b64 = raw.toString("base64");
  assert.equal((await verify(b)).request_hash, false);
  const c = structuredClone(load("fixtures/dstack-compose-sample.json")); c.attestation.workload_keyset.version = 99;
  assert.equal((await verify(c)).keyset_digest, false);
});
test("V1 colon event name rejected", async () => {
  const b = structuredClone(load("fixtures/dstack-compose-sample.json")); const e = b.attestation.event_log.find((x) => x.event === "config");
  e.event = "config:evil"; const hdr = Buffer.alloc(4); hdr.writeUInt32LE(e.event_type);
  e.digest = sha384(Buffer.concat([hdr, Buffer.from(":"), Buffer.from("config:evil"), Buffer.from(":"), Buffer.from(e.event_payload, "hex")])); rechain(b);
  assert.equal((await verify(b)).rtmr3_replay, false);
});
test("conflicting duplicate compose-hash rejected", async () => {
  const b = structuredClone(load("fixtures/dstack-compose-sample.json")); const src = b.attestation.event_log.find((x) => x.event === "compose-hash");
  const dup = { ...src, event_payload: "00".repeat(32) }; dup.digest = sha384(Buffer.from(canon({ name: "compose-hash", payload: dup.event_payload, type: dup.event_type })));
  b.attestation.event_log.splice(1, 0, dup); rechain(b);
  assert.equal((await verify(b)).rtmr3_replay, false);
});
test("demo-tamper catches all 20", async () => {
  const { execFile } = await import("node:child_process");
  const out = await new Promise(res => execFile("node", ["./verify.mjs", "--demo-tamper"], {cwd: new URL("..", import.meta.url).pathname}, (e, stdout) => res({code: e?.code ?? 0, stdout})));
  assert.equal(out.code, 0, out.stdout); assert.equal(out.stdout.split("NOT VERIFIED").length - 1, 20);
});

const TDX = load("fixtures/phala-tdx-attestation-sample.json");
const PIN_PUB = load("fixtures/pin-bundle-signer.pub.json").public_key_hex;
const { execFile } = await import("node:child_process");
const ROOT = new URL("..", import.meta.url).pathname;
const runNode = (args) => new Promise(res => execFile("node", ["./verify.mjs", ...args], {cwd: ROOT}, (e, stdout, stderr) => res({code: e?.code ?? 0, stdout, stderr})));
const quoteBytes = (b) => Buffer.from(b.report.attestation.evidence.quote.replace(/^0x/, ""), "hex");
const setQuote = (b, q) => { b.report.attestation.evidence.quote = "0x" + Buffer.from(q).toString("hex"); };

test("real Phala TDX fixture verifies", async () => {
  const checks = await verify(structuredClone(TDX));
  assert.ok(Object.values(checks).every(Boolean), JSON.stringify(checks));
  const r = await runNode(["--json", "fixtures/phala-tdx-attestation-sample.json"]);
  assert.equal(r.code, 0, r.stdout + r.stderr);
  assert.equal(JSON.parse(r.stdout).format, "phala_aci_attestation");
});

test("TDX parser v4 and synthetic v5", () => {
  const p = parseTdxQuoteBody(quoteBytes(TDX));
  assert.equal(p.version, 4); assert.equal(p.tee_type, 0x81); assert.equal(p.debug, false);
  const q = quoteBytes(TDX); const body = q.subarray(48, 632); const sig = q.subarray(636);
  const hdr = Buffer.alloc(48); hdr.writeUInt16LE(5, 0); hdr.writeUInt16LE(2, 2); hdr.writeUInt32LE(0x81, 4);
  const mk = (bt, bs, extra) => { const bh = Buffer.alloc(6); bh.writeUInt16LE(bt, 0); bh.writeUInt32LE(bs, 2);
    const sl = Buffer.alloc(4); sl.writeUInt32LE(sig.length, 0);
    return Buffer.concat([hdr, bh, body, extra, sl, sig]); };
  assert.equal(parseTdxQuoteBody(mk(2, 584, Buffer.alloc(0))).mr_td, p.mr_td);
  assert.equal(parseTdxQuoteBody(mk(3, 648, Buffer.alloc(64))).mr_td, p.mr_td);
  const bad = Buffer.from(mk(2, 584, Buffer.alloc(0))); bad.writeUInt32LE(0x82, 4);
  assert.throws(() => parseTdxQuoteBody(bad), /tee_type/);
  assert.throws(() => parseTdxQuoteBody(mk(2, 584, Buffer.alloc(0)).subarray(0, 54 + 584 + 6)), /signature/);
  const zeroSig = Buffer.from(mk(2, 584, Buffer.alloc(0))); zeroSig.writeUInt32LE(0, 54 + 584);
  assert.throws(() => parseTdxQuoteBody(zeroSig), /too short/);
  const badTrail = Buffer.from(q); badTrail[badTrail.length - 1] ^= 1;
  assert.throws(() => parseTdxQuoteBody(badTrail), /trailing/);
  const dbg = Buffer.from(q); dbg[48 + 120] |= 1;
  assert.equal(parseTdxQuoteBody(dbg).debug, true);
});

test("boot-register pinning", async () => {
  const p = parseTdxQuoteBody(quoteBytes(TDX));
  const pin = [p.mr_td, p.rtmr0, p.rtmr1, p.rtmr2].join(":");
  assert.equal((await verify(structuredClone(TDX), { pinBootRegisters: pin })).pinned_boot_registers, true);
  const bad = ("ff" + pin.slice(2));
  assert.equal((await verify(structuredClone(TDX), { pinBootRegisters: bad })).pinned_boot_registers, false);
  assert.equal((await runNode(["--json", "--pin-boot-registers", pin, "fixtures/phala-tdx-attestation-sample.json"])).code, 0);
  assert.equal((await runNode(["--json", "--pin-boot-registers", bad, "fixtures/phala-tdx-attestation-sample.json"])).code, 1);
});

test("report_data_binding and nonce", async () => {
  assert.equal((await verify(structuredClone(TDX))).report_data_binding, true);
  assert.equal((await verify(structuredClone(TDX), { nonce: TDX.nonce })).report_data_binding, true);
  assert.equal((await verify(structuredClone(TDX), { nonce: "00".repeat(32) })).report_data_binding, false);
  const c = structuredClone(TDX); c.report.attestation.evidence.quote_report_data = "00".repeat(64);
  assert.equal((await verify(c)).report_data_binding, false);
  assert.equal((await runNode(["--json", "--nonce", TDX.nonce, "fixtures/phala-tdx-attestation-sample.json"])).code, 0);
  assert.equal((await runNode(["--json", "--nonce", "00".repeat(32), "fixtures/phala-tdx-attestation-sample.json"])).code, 1);
});

const setTdxCompose = (b, fn) => { const ev = b.report.attestation.evidence; const ac = JSON.parse(ev.app_compose); fn(ac); ev.app_compose = JSON.stringify(ac, null, 2); return b; };
test("dstack 0x03 mr_config_id tampering", async () => {
  assert.equal((await verify(structuredClone(TDX))).mr_config_id, true);
  const b = structuredClone(TDX); const q = Buffer.from(quoteBytes(b)); q[48 + 184 + 1] ^= 0xff; setQuote(b, q);
  assert.equal((await verify(b)).mr_config_id, false);
  const c = structuredClone(TDX); const ev = c.report.attestation.evidence; const log = JSON.parse(ev.event_log);
  for (const e of log) if (e.event === "key-provider" && e.imr === 3) {
    const doc = JSON.parse(Buffer.from(e.event_payload, "hex").toString()); doc.name = "evil-provider";
    e.event_payload = Buffer.from(JSON.stringify(doc)).toString("hex");
    const h = Buffer.alloc(4); h.writeUInt32LE(e.event_type, 0);
    e.digest = createHash("sha384").update(Buffer.concat([h, Buffer.from(":"), Buffer.from("key-provider"), Buffer.from(":"), Buffer.from(e.event_payload, "hex")])).digest("hex");
  }
  let acc = Buffer.alloc(48); for (const e of log) if (e.imr === 3) acc = createHash("sha384").update(Buffer.concat([acc, Buffer.from(e.digest, "hex")])).digest();
  c.report.attestation.rtmr3 = acc.toString("hex"); ev.event_log = JSON.stringify(log);
  assert.equal((await verify(c)).mr_config_id, false);
  const d = setTdxCompose(structuredClone(TDX), (ac) => { ac.init_script = ["echo hi"]; });
  assert.equal((await verify(d)).mr_config_id, false);
});

test("hostname_tee_policy", async () => {
  assert.equal((await verify(structuredClone(TDX), { hostname: "tee.redpill.ai" })).hostname_tee_policy, true);
  assert.equal((await verify(structuredClone(TDX), { hostname: "evil.example" })).hostname_tee_policy, false);
  assert.equal((await runNode(["--json", "--hostname", "tee.redpill.ai", "fixtures/phala-tdx-attestation-sample.json"])).code, 0);
  assert.equal((await runNode(["--json", "--hostname", "evil.example", "fixtures/phala-tdx-attestation-sample.json"])).code, 1);
  const nonTee = setTdxCompose(structuredClone(TDX), (ac) => { ac.docker_compose_file = ac.docker_compose_file.replace('"middleware": {', '"middleware": {\n          "allow_non_tee_domains": ["tee.redpill.ai"],', 1); });
  assert.equal((await verify(nonTee)).hostname_tee_policy, false);
  const missing = setTdxCompose(structuredClone(TDX), (ac) => { ac.docker_compose_file = ac.docker_compose_file.replace('"middleware": {', '"middleware": {\n          "tee_only_domains": ["other.example"],', 1); });
  assert.equal((await verify(missing)).hostname_tee_policy, false);
  const smuggle = setTdxCompose(structuredClone(TDX), (ac) => { ac.docker_compose_file += '\n      ALLOW_NON_TEE_DOMAINS: "tee.redpill.ai"\n'; });
  assert.equal((await verify(smuggle)).hostname_tee_policy, false);
});

test("ADR-0081 pin bundle fixture, rollback, duplicate keys", async () => {
  const raw = readFileSync(new URL("../fixtures/pin-bundle-sample.json", import.meta.url));
  assert.ok(Object.values(await verifyPinBundle(raw, { signerKeyHex: PIN_PUB, minSeq: 0 })).every(Boolean));
  assert.ok(!Object.values(await verifyPinBundle(raw, { signerKeyHex: PIN_PUB, minSeq: 1 })).every(Boolean));
  assert.equal((await runNode(["--json", "--verify-pins", "--signer-key", PIN_PUB, "fixtures/pin-bundle-sample.json"])).code, 0);
  assert.equal((await runNode(["--json", "--verify-pins", "--signer-key", PIN_PUB, "--min-seq", "1", "fixtures/pin-bundle-sample.json"])).code, 1);
  const dup = Buffer.from(raw.toString().replace('"seq": 1', '"seq": 1, "seq": 1', 1), "utf8");
  assert.ok(!Object.values(await verifyPinBundle(dup, { signerKeyHex: PIN_PUB })).every(Boolean));
});

const ephemeralBundle = (pins, seq, issued_at) => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pub = Buffer.from(publicKey.export({ format: "der", type: "spki" }).subarray(-32)).toString("hex");
  const msg = pinBundleCanonicalBytes(pins, { seq, issued_at, signer_id: "test-pin-signer" });
  return { raw: Buffer.from(JSON.stringify({ issued_at, pins, schema: 1, seq, signer_id: "test-pin-signer", sig: cryptoSign(null, msg, privateKey).toString("base64") })), pub };
};
test("ADR-0081 ephemeral Ed25519 bundles, integer and fractional issued_at", async () => {
  const pins = load("fixtures/pin-bundle-sample.json").pins;
  for (const issued_at of [1798475200, 1798475200.5]) {
    const { raw, pub } = ephemeralBundle(pins, 2, issued_at);
    assert.ok(Object.values(await verifyPinBundle(raw, { signerKeyHex: pub })).every(Boolean), String(issued_at));
    const { writeFileSync, mkdtempSync } = await import("node:fs");
    const { tmpdir } = await import("node:os");
    const p = mkdtempSync(tmpdir() + "/pin-bundle-") + "/bundle.json"; writeFileSync(p, raw);
    assert.equal((await runNode(["--json", "--verify-pins", "--signer-key", pub, p])).code, 0);
  }
});
test("ADR-0081 validly signed guardrail weakening rejected", async () => {
  const base = load("fixtures/pin-bundle-sample.json").pins;
  const muts = [
    (p) => { p.report_data_binding = "loose"; },
    (p) => { p.allow_tcb_status = ["OutOfDate"]; },
    (p) => { p.tls_pin = "optional"; },
    (p) => { p.tls_ingress_evidence = false; },
    (p) => { p.pccs_url = "https://evil.example"; },
    (p) => { p.pccs_url = ""; },
    (p) => { delete p.compose_policy; },
    (p) => { delete p.measurements; },
    (p) => { p.extra_tls_spki_sha256 = ["a".repeat(64)]; },
    (p) => { p.unknown_evil_key = true; },
    (p) => { p.compose_policy.fields.public_logs = true; },
    (p) => { p.compose_policy.fields.init_script = ["echo hi"]; },
    (p) => { p.compose_policy.rules.publishers = ["ghcr.io/evil/"]; },
    (p) => { p.compose_policy.rules.publishers = []; },
  ];
  for (const m of muts) {
    const pins = structuredClone(base); m(pins);
    const { raw, pub } = ephemeralBundle(pins, 2, 1798475200.5);
    const checks = await verifyPinBundle(raw, { signerKeyHex: pub });
    assert.equal(checks.signature, true); assert.equal(checks.guardrails, false, JSON.stringify(checks));
  }
});

test("adversarial audit regressions in Node", async () => {
  // Duplicate gateway-config rejected
  const dupGw = setTdxCompose(structuredClone(TDX), (ac) => {
    ac.docker_compose_file += '\n  gateway-config:\n    content: |\n      {"tls":{"domain_certificates":[{"domain":"tee.redpill.ai","certificate_path":"/evidences/cert-tee.redpill.ai.pem"}]},"allow_non_tee_domains":["tee.redpill.ai"]}\n';
  });
  assert.equal((await verify(dupGw)).hostname_tee_policy, false);
  // allow_non_tee_domains: null fails closed
  const nullNonTee = setTdxCompose(structuredClone(TDX), (ac) => {
    ac.docker_compose_file = ac.docker_compose_file.replace('"middleware": {', '"middleware": {\n          "allow_non_tee_domains": null,', 1);
  });
  assert.equal((await verify(nullNonTee)).hostname_tee_policy, false);
  // Compose build: and flow-style image rejected
  for (const badLine of ["    build: .", "  evil: {image: evil:latest}", "    image: *evil"]) {
    const bc = setCompose(structuredClone(load("fixtures/dstack-compose-sample.json")), (c) => { c.docker_compose_file += "\n" + badLine + "\n"; });
    assert.equal((await verify(bc)).compose_policy, false, badLine);
  }
  // --verify-quote without --collateral exits 2 (native DCAP needs collateral)
  assert.equal((await runNode(["--verify-quote", "fixtures/phala-tdx-attestation-sample.json"])).code, 2);
});

test("v0.5.0 native DCAP real fixture, identical appraisal, CLI guards", async () => {
  const args = ["--verify-quote", "--collateral", "fixtures/phala-tdx-collateral-sample.json", "--at-epoch", String(TDX.captured_at)];
  const r = await runNode(["--json", ...args, "fixtures/phala-tdx-attestation-sample.json"]);
  assert.equal(r.code, 0, r.stderr);
  const py = JSON.parse(r.stdout);
  assert.equal(py.verified, true); assert.equal(py.checks.dcap_quote, true);
  assert.equal(py.appraisal.quote_version, 4); assert.equal(py.appraisal.mr_config_id_version, "v3");
  assert.equal(py.appraisal.tls_spki_sha256, TDX.report.attestation.evidence.downstream_tls_binding.spki_sha256);
  assert.equal(py.appraisal.dcap.tcb_status, "UpToDate"); assert.equal(py.appraisal.dcap.fmspc, "20A06F000000");
  assert.equal(py.appraisal.dcap.qe_status, "UpToDate"); assert.equal(py.appraisal.dcap.tdx_module_id, "TDX_01");
  assert.equal(py.appraisal.dcap.engine, "native");
  const [checks, appraisal] = await verifyDetailed(structuredClone(TDX), { verifyQuote: true, collateralPath: "fixtures/phala-tdx-collateral-sample.json", atEpoch: TDX.captured_at });
  assert.ok(Object.values(checks).every(Boolean)); assert.deepEqual(appraisal, py.appraisal);
  assert.equal((await runNode(["--verify-quote", "--dcap-engine", "both", "--collateral", "fixtures/phala-tdx-collateral-sample.json", "fixtures/phala-tdx-attestation-sample.json"])).code, 2);
});

test("v0.5.0 native DCAP rejects six attacks", async () => {
  const colText = readFileSync(new URL("../fixtures/phala-tdx-collateral-sample.json", import.meta.url), "utf8");
  const epoch = Math.trunc(TDX.captured_at);
  const mut = (fn) => { const b = structuredClone(TDX); fn(Buffer.from(quoteBytes(b)), b); return b; };
  const attacks = [
    ["forged quote sig", mut((q, b) => { q[636 + 10] ^= 1; setQuote(b, q); })],
    ["forged QE sig", mut((q, b) => { q[636 + 134 + 384 + 10] ^= 1; setQuote(b, q); })],
    ["broken QE binding", mut((q, b) => { q[636 + 134 + 450] ^= 1; setQuote(b, q); })],
    ["substituted PCK Root CA", mut((q, b) => { q[q.lastIndexOf(Buffer.from("-----BEGIN CERTIFICATE-----")) + 40] ^= 1; setQuote(b, q); })],
  ];
  for (const [name, b] of attacks) assert.equal((await verify(b, { verifyQuote: true, collateralText: colText, atEpoch: epoch })).dcap_quote, false, name);
  const badCol = JSON.parse(colText); badCol.tcb_info = badCol.tcb_info.replace('"UpToDate"', '"SWHardeningNeeded"');
  assert.equal((await verify(structuredClone(TDX), { verifyQuote: true, collateralText: JSON.stringify(badCol), atEpoch: epoch })).dcap_quote, false, "tampered TCB Info");
  assert.equal((await verify(structuredClone(TDX), { verifyQuote: true, collateralText: colText, atEpoch: epoch + 45 * 86400 })).dcap_quote, false, "expired epoch");
});

test("v0.5.0 pin-tls-spki, hostname, key_custody", async () => {
  const spki = TDX.report.attestation.evidence.downstream_tls_binding.spki_sha256;
  const flip = (spki[0] !== "0" ? "0" : "1") + spki.slice(1);
  assert.equal((await verify(structuredClone(TDX), { pinTlsSpki: spki })).pinned_tls_spki, true);
  assert.equal((await verify(structuredClone(TDX), { pinTlsSpki: flip })).pinned_tls_spki, false);
  assert.equal((await verify(structuredClone(TDX), { pinTlsSpki: spki, hostname: "evil.example.com" })).pinned_tls_spki, false);
  assert.equal((await runNode(["--json", "--pin-tls-spki", spki, "fixtures/phala-tdx-attestation-sample.json"])).code, 0);
  assert.equal((await runNode(["--json", "--pin-tls-spki", spki, "--hostname", "evil.example.com", "fixtures/phala-tdx-attestation-sample.json"])).code, 1);
  const b = structuredClone(TDX);
  for (const k of b.report.attestation.evidence.key_custody.keys) if (k.role === "receipt") k.public_key = (k.public_key[0] !== "0" ? "0" : "1") + k.public_key.slice(1);
  assert.equal((await verify(b)).key_custody_consistent, false);
});

test("v0.5.0 --attestation mismatched sample fails closed; synthetic bound passes", async () => {
  const r = await runNode(["--json", "--attestation", "fixtures/phala-tdx-attestation-sample.json", "sample-receipt.json"]);
  assert.equal(r.code, 1); assert.equal(JSON.parse(r.stdout).checks.receipt_bound_to_attestation, false);
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pub = Buffer.from(publicKey.export({ format: "der", type: "spki" }).subarray(-32)).toString("hex");
  const attB = structuredClone(TDX);
  const ks = structuredClone(attB.report.attestation.workload_keyset);
  const entry = ks.receipt_signing_keys.find((k) => k.algo === "ed25519"); entry.public_key = pub;
  const digest = "sha256:" + sha(canon(ks));
  attB.report.attestation.workload_keyset = ks;
  attB.report.workload_keyset_digest = digest;
  const _exp = sha(canon({ keyset_digest: digest, nonce: attB.nonce, purpose: "aci.report_data.v1" })) + "00".repeat(32);
  const _ev = attB.report.attestation.evidence;
  const _q = quoteBytes(attB); _q.set(Buffer.from(_exp, "hex"), 568); _ev.quote = "0x" + _q.toString("hex");
  _ev.quote_report_data = _exp;
  attB.report.attestation.report_data = _exp.slice(0, 64);
  for (const _k of _ev.key_custody.keys) if (_k.role === "receipt") _k.public_key = pub;
  const wid = "sha256:" + "00".repeat(32);
  const resp = Buffer.from("hello");
  const receipt = { api_version: "aci/1", receipt_id: "rcpt-synth", workload_id: wid, workload_keyset_digest: digest, event_log: [{ type: "response.returned", wire_hash: "sha256:" + sha(resp) }, { type: "upstream.verified", result: "verified" }], signature: { algo: "ed25519", key_id: entry.key_id, value: "" } };
  receipt.signature.value = cryptoSign(null, Buffer.from(canon({ ...receipt, signature: { algo: receipt.signature.algo, key_id: receipt.signature.key_id } })), privateKey).toString("hex");
  const bundle = { attestation: { workload_id: wid, workload_keyset_digest: digest, workload_keyset: ks, receipt_signing_keys: [{ key_id: entry.key_id, algo: "ed25519", public_key: pub }] }, receipt, response_bytes_b64: resp.toString("base64") };
  const [checks] = await verifyDetailed(bundle, { attestationBundle: attB });
  assert.equal(checks.receipt_bound_to_attestation, true); assert.equal(checks.attestation_verified, true);
  const { writeFileSync, mkdtempSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const dir = mkdtempSync(tmpdir() + "/bound-");
  const p = dir + "/r.json"; writeFileSync(p, JSON.stringify(bundle));
  const ap = dir + "/a.json"; writeFileSync(ap, JSON.stringify(attB));
  assert.equal((await runNode(["--json", "--attestation", ap, p])).code, 0);
});
