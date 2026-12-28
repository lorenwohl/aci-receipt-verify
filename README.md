# aci-receipt-verify (v0.4.0)

Offline, zero-network, multi-format verifier for confidential-inference
receipts and Intel TDX attestation reports. It checks, without trusting
the gateway's word, that an AI model's answer was produced under a signed
enclave receipt and was not altered on the way back. Python and Node.js
engines are byte-identical in the checks they perform; the Node engine
has zero npm dependencies (only `node:` builtins).

v0.4.0 adds a pure-stdlib Intel TDX v4/v5 binary quote parser, the
`aci.report_data.v1` commitment binding, dstack `0x01` and `0x03`
MrConfigV3 verification, SHA-384 RTMR3 replay, measured hostname
TEE-only policy, boot-register pinning, an optional 100 percent offline
Intel DCAP check via `dcap-qvl` with local collateral, ADR-0081
non-weakenable signed pin bundles, and an expanded 14-variant Tamper
Museum.

Scope is Phala ACI (`phala_aci`, `phala_aci_attestation`) and NEAR AI
(`near_ai`, Ed25519 SHA-256 gateway and `provider_tee` subset). NEAR AI
ECDSA EIP-191 and ML-DSA receipts are out of scope for this
zero-dependency Ed25519 verifier. Tinfoil is not supported: Tinfoil uses
pre-request `/.well-known/tinfoil-attestation` plus TLS/HPKE transport
binding rather than post-hoc Ed25519 response receipts.

Without pinning, verification proves only unpinned internal
consistency: the bundle's own recorded keys, keyset digests, and
measurements agree with its signature. It does not prove the bundle came
from a key, workload, or measurement you expected. Caller-pinned
verification (`--pin-key`, `--pin-keyset`, `--pin-boot-registers`)
additionally checks those values against trust anchors supplied by the
caller, and is the mode to use when the identity of the signer or
workload matters.

## Formats (auto-detected)

| format | bundle | checks |
|---|---|---|
| `phala_aci` | `{attestation, receipt, response_bytes_b64}` | `workload`, `wire_hash`, `upstream_verified`, `signature` (Ed25519 over RFC 8785-subset canonical JSON); when present, `request_hash`, `keyset_digest`, `mr_config_id`, `rtmr3_replay`, `compose_policy`, `report_data_binding`, `hostname_tee_policy` |
| `phala_aci_attestation` | `{format, captured_at, hostname, nonce, report}` | `tdx_quote_parsed`, `tdx_not_debug`, `keyset_digest`, `report_data_binding`, `rtmr3_replay`, `mr_config_id`, `compose_policy`, `hostname_tee_policy`; optionally `pinned_boot_registers`, `pinned_keyset`, and `dcap_quote` |
| `near_ai` | `{format: "near_ai", request_body_b64, response_body_b64, text, signature, signing_address` or `signing_public_key_hex`, `signing_algo: "ed25519"}` | `request_hash`, `response_hash`, `text_binding`, `signature` (Ed25519 over `text`) |

For `near_ai`, `text` is `<req_sha256>:<resp_sha256>` for the gateway
form (when `signature_kind` is omitted or `"gateway"`), and
`<model_id>:<req_sha256>:<resp_sha256>` for the `provider_tee` form
(when `signature_kind` is `"provider_tee"`, or when `signature_kind` is
omitted and `text` has 3 parts). The key is taken from
`signing_address`, with `signing_public_key_hex` as a
backwards-compatible alias; if both are present and differ,
verification fails.

Bad inputs (empty workload fields, invalid base64, malformed hex keys
or signatures, wrong types) fail closed: exit code 1, `NOT VERIFIED`
(or `verified: false` with `--json`).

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

python3 verify.py fixtures/phala-tdx-attestation-sample.json
node verify.mjs fixtures/phala-tdx-attestation-sample.json
python3 verify.py --pin-boot-registers <mr_td>:<rtmr0>:<rtmr1>:<rtmr2> fixtures/phala-tdx-attestation-sample.json
python3 verify.py --nonce <hex> --hostname tee.redpill.ai fixtures/phala-tdx-attestation-sample.json

python3 verify.py --json sample-receipt.json
# {"format": "phala_aci", "verified": true, "checks": {...}, "receipt_id": "..."}
```

`sample-receipt.json` is a real captured Phala/RedPill bundle.
`fixtures/phala-tdx-attestation-sample.json` is a real captured Phala
TDX attestation report. The other fixtures under `fixtures/` are
synthetic, deterministically keyed Ed25519 test bundles.

## Offline Intel DCAP (Python only)

```bash
pip install dcap-qvl
python3 verify.py --verify-quote --collateral fixtures/phala-tdx-collateral-sample.json --at-epoch 1798475634 fixtures/phala-tdx-attestation-sample.json
```

`--verify-quote` requires `--collateral` (exit code 2 without it) and
runs entirely offline against caller-supplied local collateral at the
given epoch. The Node engine does not run DCAP quote verification.

## ADR-0081 signed pin bundles

```bash
python3 verify.py --verify-pins --signer-key <64-hex> [--min-seq N] fixtures/pin-bundle-sample.json
node verify.mjs --verify-pins --signer-key <64-hex> [--min-seq N] fixtures/pin-bundle-sample.json
```

Pin bundles are Ed25519-signed, domain-separated, anti-rollback
(`seq` must exceed `--min-seq`), and subject to hardcoded guardrails
that even a validly signed bundle cannot weaken: strict
`report_data_binding`, `allow_tcb_status` limited to `UpToDate` and
`SWHardeningNeeded`, `tls_pin` of `required` or `if-published`,
`tls_ingress_evidence: true`, a known `pccs_url`, and compose policy
fields and publishers that stay within approved values. Duplicate JSON
keys are rejected in both engines.

## Tamper Museum

```bash
python3 verify.py --demo-tamper
node verify.mjs --demo-tamper
```

Mutates the intact samples in 14 ways (edited answer byte, swapped
wire hash, stripped `upstream.verified`, forged Ed25519 signature,
mismatched workload keyset, enabled `public_logs` in compose, injected
`pre_launch_script`, forged RTMR3 event log, swapped request prompt
bytes, TDX debug bit set, tampered quote `mr_config_id`, mismatched
quote report_data nonce, hostname in `allow_non_tee_domains`, and a
signed pin-bundle rollback) and prints a PASS/FAIL proof table. All
intact samples must be `VERIFIED`; all 14 tampered variants must be
caught as `NOT VERIFIED` (exit 0 when all detections succeed).

## Compose policy flags

```bash
python3 verify.py --require-compose-policy fixtures/dstack-compose-sample.json
node verify.mjs --require-compose-policy fixtures/dstack-compose-sample.json
python3 verify.py --allow-publisher ghcr.io/dstack-tee/ --allow-publisher ghcr.io/redpill-ai/ fixtures/dstack-compose-sample.json
node verify.mjs --allow-publisher ghcr.io/dstack-tee/ fixtures/dstack-compose-sample.json
```

`--require-compose-policy` fails closed when `phala_aci` compose or
RTMR3 evidence is absent, and on non-`phala_aci` bundles.
`--allow-publisher` is repeatable and requires every pinned container
image in `docker_compose_file` to start with one of the given
publisher prefixes. Compose verification checks `mr_config_id`
(`01` plus `sha256` of the `app_compose` text plus 30 zero hex digits,
or `03` MrConfigV3 rebuilt from RTMR3-bound events), replays the
SHA-384 RTMR3 event log, requires `public_logs: false`,
`kms_enabled: true`, `local_key_provider_enabled` absent or false,
empty or absent `pre_launch_script` and `init_script`, and
`@sha256:` digest-pinned container images. The measured hostname
TEE-only policy requires the hostname to be a served TLS domain in
the measured `gateway-config`, to not appear in
`allow_non_tee_domains`, and to satisfy `tee_only_domains` when
present, including rejecting `allow_non_tee_domains` smuggled via
environment variables.

## What this checks, and where it stops

- What this checks (offline):
  - Unpinned mode: the cryptographic Ed25519 signature on the receipt
    under the signing key recorded in the bundle, exact SHA-256 binding
    between the returned wire bytes and the signed receipt hash, and
    workload / measurement consistency and required upstream
    verification events inside the signed receipt. This proves internal
    consistency only. It does not prove that the recorded key or
    workload is one you trust.
  - Pinned mode (`--pin-key`, `--pin-keyset`, `--pin-boot-registers`):
    the same checks, plus the pinned values against caller-supplied
    trust anchors.
  - `phala_aci_attestation`: the pure-stdlib Intel TDX v4/v5 binary
    quote body, including the debug bit; the `aci.report_data.v1`
    commitment binding the workload keyset digest and nonce into the
    quote `report_data`; dstack `0x01` and `0x03` MrConfigV3
    verification; SHA-384 RTMR3 event-log replay; the measured
    hostname TEE-only policy; and boot-register pinning.
  - Optional offline Intel DCAP (Python, with `dcap-qvl` and local
    collateral): full quote verification against caller-supplied
    collateral at a caller-supplied epoch, with TCB status and
    advisory guardrails.
  - ADR-0081 signed pin bundles: Ed25519 signature, anti-rollback,
    strict JSON (duplicate keys rejected), and non-weakenable
    guardrails.
- Where this stops:
  - Node does not run DCAP quote verification. The Node engine parses
    the TDX quote body and checks all other offline checks, but
    `--verify-quote` is Python-only.
  - Optional `dcap-qvl` verification in Python uses caller-supplied
    collateral rather than live PCCS. The caller is responsible for
    obtaining trustworthy collateral and choosing the epoch.
  - Without `--verify-quote`, this offline CLI does not verify the
    Intel TDX hardware quote chain / DCAP collateral or Phala KMS
    on-chain state behind the attestation object inside the JSON
    file.
  - For `phala_aci`, `upstream.verified = verified` is the gateway's
    signed assertion about the upstream model hardware; this verifier
    checks that the gateway signed that assertion, not the upstream
    GPU quote itself. Upstream GPU quotes behind `upstream.verified`
    are still gateway-signed assertions.
  - For `near_ai`, this verifier checks only the Ed25519 gateway and
    `provider_tee` SHA-256 text forms. It does not verify NEAR AI
    ECDSA EIP-191 or ML-DSA receipts, and it does not independently
    establish that a `signing_address` belongs to a trusted provider.

## Relationship to official vendor verifiers

This tool is an offline receipt-consistency checker, not a replacement
for the vendors' hardware attestation verifiers. For full hardware
attestation, use the official verifiers: `@phala/aci-verifier` and
`Phala-Network/dcap-qvl` for Phala ACI, and `nearai/inference-sdk`
for NEAR AI. Those verify the hardware and provider chain that this
tool intentionally leaves out of scope.

## Parity and tests

```bash
pytest -q -W error
node --test tests/verify.test.mjs
```

The Python suite asserts cross-runtime parity: `node verify.mjs --json`
must produce identical `format`, `verified`, and `checks` to Python
for every fixture, including the real Phala TDX fixture and
`--verify-pins`. The Node engine uses WebCrypto where available and
falls back to `node:crypto` Ed25519 verification (SPKI-wrapped raw
public key); requires Node 20+.

## Canonicalization

Signatures are over RFC 8785-subset canonical JSON (keys sorted,
compact separators, UTF-8):

- `phala_aci`: `signature.value` is removed while `signature.algo` and
  `signature.key_id` stay in the signed payload.
- `near_ai`: signed directly over the UTF-8 bytes of `text`
  (`<req_sha256>:<resp_sha256>` or
  `<model_id>:<req_sha256>:<resp_sha256>`).

Both engines reproduce those exact bytes.

## Files

- `verify.py` - Python verifier (`cryptography` only, offline;
  optional `dcap-qvl` for `--verify-quote`)
- `verify.mjs` - identical Node verifier, zero npm dependencies
- `sample-receipt.json`, `fixtures/` - real and deterministically
  signed bundles
- `tests/` - Python + Node test suites
- `SECURITY.md` - vulnerability reporting and trust scope

## License

Run `python3 scripts/verify_claims.py` to re-derive every claim in
this README (zero npm dependencies, Python/Node parity across all 5
fixtures plus `--verify-pins`, 14-variant Tamper Museum, both test
suites, and the offline DCAP check when `dcap-qvl` is installed).

MIT.
