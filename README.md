# aci-receipt-verify (v0.3.0)

Offline, zero-network, multi-format verifier for confidential-inference
receipts. It checks, without trusting the gateway's word, that an AI
model's answer was produced under a signed enclave receipt and was not
altered on the way back. Python and Node.js engines are byte-identical in
the checks they perform; the Node engine has **zero npm dependencies**
(only `node:` builtins).

v0.3.0 adds offline dstack RTMR3 SHA-384 event-log replay and
`app_compose` `mr_config_id` plus compose security-policy verification,
optional both-halves binding of `request_bytes_b64` (with the
`request.received` event) and `response_bytes_b64` (with the
`response.returned` event) plus `workload_keyset` JCS digest binding,
caller-pinning via `--pin-key` and `--pin-keyset`, and an expanded
9-variant Tamper Museum. Intel TDX DCAP quote chain verification still
requires DCAP collateral and `dcap-qvl` and remains out of scope for
this offline verifier.

Scope is Phala ACI (`phala_aci`) and NEAR AI (`near_ai`, Ed25519 SHA-256
gateway and `provider_tee` subset). NEAR AI ECDSA EIP-191 and ML-DSA
receipts are out of scope for this zero-dependency Ed25519 verifier.
Tinfoil is not supported: Tinfoil uses pre-request
`/.well-known/tinfoil-attestation` plus TLS/HPKE transport binding rather
than post-hoc Ed25519 response receipts.

Without pinning, verification proves only **unpinned internal
consistency**: the bundle's own recorded keys, keyset digests, and
measurements agree with its signature. It does not prove the bundle came
from a key, workload, or measurement you expected. **Caller-pinned
verification** (`--pin-key`, `--pin-keyset` for `phala_aci`) additionally
checks those values against trust anchors supplied by the caller, and is
the mode to use when the identity of the signer/workload matters.

## Formats (auto-detected)

| format | bundle | checks |
|---|---|---|
| `phala_aci` | `{attestation, receipt, response_bytes_b64}` | `workload`, `wire_hash`, `upstream_verified`, `signature` (Ed25519 over RFC 8785-subset canonical JSON); when present, `request_hash`, `keyset_digest`, `mr_config_id`, `rtmr3_replay`, `compose_policy` |
| `near_ai` | `{format: "near_ai", request_body_b64, response_body_b64, text, signature, signing_address` or `signing_public_key_hex`, `signing_algo: "ed25519"}` | `request_hash`, `response_hash`, `text_binding`, `signature` (Ed25519 over `text`) |

For `near_ai`, `text` is `<req_sha256>:<resp_sha256>` for the gateway
form (when `signature_kind` is omitted or `"gateway"`), and
`<model_id>:<req_sha256>:<resp_sha256>` for the `provider_tee` form (when
`signature_kind` is `"provider_tee"`, or when `signature_kind` is omitted
and `text` has 3 parts). The key is taken from `signing_address`, with
`signing_public_key_hex` as a backwards-compatible alias; if both are
present and differ, verification fails.

Bad inputs (empty workload fields, invalid base64, malformed hex keys or
signatures, wrong types) fail closed: exit code 1, `NOT VERIFIED` (or
`verified: false` with `--json`).

## Run it

```bash
pip install cryptography        # Python only
python3 verify.py sample-receipt.json
node verify.mjs sample-receipt.json

# Caller-pinned verification (all flags work in both CLIs):
python3 verify.py --pin-key <64-hex-pubkey> --pin-keyset sha256:<digest> sample-receipt.json
node verify.mjs --pin-key <64-hex-pubkey> --pin-keyset sha256:<digest> sample-receipt.json

python3 verify.py fixtures/near-ai-sample.json
python3 verify.py fixtures/near-ai-provider-tee-sample.json
node verify.mjs fixtures/near-ai-provider-tee-sample.json

python3 verify.py --json sample-receipt.json
# {"format": "phala_aci", "verified": true, "checks": {...}, "receipt_id": "..."}
```

`sample-receipt.json` is a real captured Phala/RedPill bundle. The other
fixtures under `fixtures/` are synthetic, deterministically keyed Ed25519 test bundles.

## Tamper Museum

```bash
python3 verify.py --demo-tamper
node verify.mjs --demo-tamper
```

Mutates the intact samples in 9 ways (edited answer byte, swapped wire
hash, stripped `upstream.verified`, forged Ed25519 signature, mismatched
workload keyset, enabled `public_logs` in compose, injected
`pre_launch_script`, forged RTMR3 event log, swapped request prompt
bytes) and prints a PASS/FAIL proof table. Both intact samples must be
`VERIFIED`; all 9 tampered variants must be caught as `NOT VERIFIED`
(exit 0 when all detections succeed).

## Compose policy flags

```bash
python3 verify.py --require-compose-policy fixtures/dstack-compose-sample.json
node verify.mjs --require-compose-policy fixtures/dstack-compose-sample.json
python3 verify.py --allow-publisher ghcr.io/dstack-tee/ --allow-publisher ghcr.io/redpill-ai/ fixtures/dstack-compose-sample.json
node verify.mjs --allow-publisher ghcr.io/dstack-tee/ fixtures/dstack-compose-sample.json
```

`--require-compose-policy` fails closed when `phala_aci` compose or RTMR3
evidence is absent, and on non-`phala_aci` bundles. `--allow-publisher`
is repeatable and requires every pinned container image in
`docker_compose_file` to start with one of the given publisher prefixes.
Compose verification checks `mr_config_id` (`01` plus `sha256` of the
`app_compose` text plus 30 zero hex digits), replays the SHA-384 RTMR3
event log, requires `public_logs: false`, `kms_enabled: true`,
`local_key_provider_enabled` absent or false, empty or absent
`pre_launch_script` and `init_script`, and `@sha256:` digest-pinned
container images.

## What this checks, and where it stops

- **What this checks (offline):**
  - Unpinned mode: the cryptographic Ed25519 signature on the receipt
    under the signing key recorded in the bundle, exact SHA-256 binding
    between the returned wire bytes and the signed receipt hash, and
    workload / measurement consistency and required upstream verification
    events inside the signed receipt. This proves internal consistency
    only. It does not prove that the recorded key or workload is one you trust.
  - Pinned mode (`--pin-key`, `--pin-keyset`): the same checks, plus
    `pinned_key` / `pinned_keyset` against caller-supplied values.
  - dstack compose evidence (when `app_compose` or `event_log` is
    present in `attestation`, or when `--require-compose-policy` is
    set): `mr_config_id` recomputation, offline SHA-384 RTMR3 event-log
    replay, and the compose security policy, plus `request_hash` and
    `keyset_digest` when `request_bytes_b64` and `workload_keyset` are
    present.
- **Where this stops:**
  - This offline CLI does **not** verify the Intel TDX hardware quote
    chain / DCAP collateral or Phala KMS on-chain state behind the
    attestation object inside the JSON file.
  - In production, the caller (for example, a dedicated enclave client
    checking against pinned `workload_keyset_digest` and Intel-signed TDX
    attestation records) must validate the attestation object before
    trusting its signing keys.
  - For `phala_aci`, `upstream.verified = verified` is the gateway's
    signed assertion about the upstream model hardware; this verifier
    checks that the gateway signed that assertion, not the upstream GPU
    quote itself.
  - For `near_ai`, this verifier checks only the Ed25519 gateway and
    `provider_tee` SHA-256 text forms. It does not verify NEAR AI ECDSA
    EIP-191 or ML-DSA receipts, and it does not independently establish
    that a `signing_address` belongs to a trusted provider.

## Relationship to official vendor verifiers

This tool is an offline receipt-consistency checker, not a replacement
for the vendors' hardware attestation verifiers. For full hardware
attestation, use the official verifiers: `@phala/aci-verifier` and
`Phala-Network/dcap-qvl` for Phala ACI, and `nearai/inference-sdk` for
NEAR AI. Those verify the hardware and provider chain that this tool
intentionally leaves out of scope.

## Parity and tests

```bash
pytest -q
node --test tests/verify.test.mjs
```

The Python suite asserts cross-runtime parity: `node verify.mjs --json`
must produce identical `format`, `verified`, and `checks` to Python for
every fixture. The Node engine uses WebCrypto where available and falls back to `node:crypto` Ed25519 verification (SPKI-wrapped raw public key);
requires Node 20+.

## Canonicalization

Signatures are over RFC 8785-subset canonical JSON (keys sorted, compact
separators, UTF-8):

- `phala_aci`: `signature.value` is removed while `signature.algo` and
  `signature.key_id` stay in the signed payload.
- `near_ai`: signed directly over the UTF-8 bytes of `text`
  (`<req_sha256>:<resp_sha256>` or `<model_id>:<req_sha256>:<resp_sha256>`).

Both engines reproduce those exact bytes.

## Files

- `verify.py` - Python verifier (`cryptography` only, offline)
- `verify.mjs` - identical Node verifier, zero npm dependencies
- `sample-receipt.json`, `fixtures/` - real and deterministically signed bundles
- `tests/` - Python + Node test suites
- `SECURITY.md` - vulnerability reporting and trust scope

## License

Run `python3 scripts/verify_claims.py` to re-derive every claim in this README (zero npm dependencies, Python/Node parity across all 4 fixtures, 9-variant Tamper Museum, and both test suites).

MIT.
