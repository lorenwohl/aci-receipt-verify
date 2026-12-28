import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { verify, detectFormat, canon } from "../verify.mjs";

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
test("demo-tamper catches all 9", async () => {
  const { execFile } = await import("node:child_process");
  const out = await new Promise(res => execFile("node", ["./verify.mjs", "--demo-tamper"], {cwd: new URL("..", import.meta.url).pathname}, (e, stdout) => res({code: e?.code ?? 0, stdout})));
  assert.equal(out.code, 0, out.stdout); assert.equal(out.stdout.split("NOT VERIFIED").length - 1, 9);
});
