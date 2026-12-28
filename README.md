# aci-receipt-verify (v0.5.0)

Offline, zero-network, multi-format verifier for confidential-inference
receipts and Intel TDX attestation reports. It checks, without trusting
the gateway's word, that an AI model's answer was produced under a signed
enclave receipt and was not altered on the way back. Python and Node.js
engines perform identical checks.

v0.5.0 adds an independent native Intel TDX DCAP v4/v5 verifier in BOTH
pure Python (cryptography only) and zero-npm-dependency Node.js
(node:crypto only), pinned to the official Intel SGX Root CA and
cross-checked differentially against Rust dcap-qvl (--dcap-engine both)
in CI. It also adds structured appraisal JSON output, --pin-tls-spki,
--attestation receipt-to-attestation chaining, key_custody consistency,
the separate opt-in scripts/capture_live.py, and a 20-variant Tamper
Museum.

Scope is Phala ACI (phala_aci, phala_aci_attestation) and NEAR AI
(near_ai, Ed25519 SHA-256 gateway and provider_tee subset). NEAR AI
ECDSA EIP-191 and ML-DSA receipts are out of scope for this
zero-dependency Ed25519 verifier. Tinfoil is not supported: Tinfoil uses
pre-request /.well-known/tinfoil-attestation plus TLS/HPKE transport
binding rather than post-hoc Ed25519 response receipts.

Without pinning, verification proves only unpinned internal
consistency: the bundle's own recorded keys, keyset digests, and
measurements agree with its signature. It does not prove the bundle came
from a key, workload, or measurement you expected. Caller-pinned
verification (--pin-key, --pin-keyset, --pin-boot-registers,
--pin-tls-spki) additionally checks those values against trust anchors
supplied by the caller, and is the mode to use when the identity of the
signer or workload matters.

## Formats (auto-detected)

| format | bundle | checks |
|---|---|---|
| phala_aci | {attestation, receipt, response_bytes_b64} | workload, wire_hash, upstream_verified, signature (Ed25519 over RFC 8785-subset canonical JSON); when present, request_hash, keyset_digest, mr_config_id, rtmr3_replay, compose_policy, report_data_binding, hostname_tee_policy; with --attestation also attestation_verified and receipt_bound_to_attestation |
| phala_aci_attestation | {format, captured_at, hostname, nonce, report} | tdx_quote_parsed, tdx_not_debug, keyset_digest, report_data_binding, rtmr3_replay, mr_config_id, compose_policy, hostname_tee_policy, key_custody_consistent; optionally pinned_boot_registers, pinned_keyset, pinned_tls_spki, and dcap_quote |
| near_ai | {format: "near_ai", request_body_b64, response_body_b64, text, signature, signing_address or signing_public_key_hex, signing_algo: "ed25519"} | request_hash, response_hash, text_binding, signature (Ed25519 over text) |

For near_ai, text is <req_sha256>:<resp_sha256> for the gateway form
(when signature_kind is omitted or "gateway"), and
<model_id>:<req_sha256>:<resp_sha256> for the provider_tee form (when
signature_kind is "provider_tee", or when signature_kind is omitted and
text has 3 parts). The key is taken from signing_address, with
signing_public_key_hex as a backwards-compatible alias; if both are
present and differ, verification fails.

Bad inputs (empty workload fields, invalid base64, malformed hex keys
or signatures, wrong types) fail closed: exit code 1, NOT VERIFIED
(or verified: false with --json).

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

sample-receipt.json is a real captured Phala/RedPill bundle.
fixtures/phala-tdx-attestation-sample.json is a real captured Phala
TDX attestation report. The other fixtures under fixtures/ are
synthetic, deterministically keyed Ed25519 test bundles.

## Native Intel DCAP (Python and Node)

```bash
python3 verify.py --verify-quote --collateral fixtures/phala-tdx-collateral-sample.json --at-epoch 1798475634 fixtures/phala-tdx-attestation-sample.json
node verify.mjs --verify-quote --collateral fixtures/phala-tdx-collateral-sample.json --at-epoch 1798475634 fixtures/phala-tdx-attestation-sample.json

# Differential oracle: both independent engines must pass and agree.
pip install dcap-qvl
python3 verify.py --verify-quote --dcap-engine both --collateral fixtures/phala-tdx-collateral-sample.json --at-epoch 1798475634 fixtures/phala-tdx-attestation-sample.json
```

The native verifier checks, entirely offline against caller-supplied
local collateral at the given epoch: the quote v4/v5 header and TD
Report body, the quote ECDSA P-256 signature, QE report binding and
signature, the PCK certificate chain to the pinned official Intel SGX
Root CA, signed CRLs, the Intel SGX PCK X.509 extension, and the signed
Intel QE Identity and TDX TCB Info payloads including TCB status and
advisory IDs. --verify-quote requires --collateral (exit code 2 without
it). Node supports --verify-quote natively (--dcap-engine must stay
native there; dcap-qvl and both are Python-only). --dcap-engine dcap-qvl
uses Rust dcap-qvl; --dcap-engine both requires native and dcap-qvl to
pass and agree on TCB status and advisory IDs, reporting
differential_oracle_agreed in the appraisal. Running independent
implementations side-by-side already surfaced a concrete differential
behavior: when a quote embeds a corrupted type-5 PCK certificate chain
while collateral.pck_certificate_chain is still populated, dcap-qvl
uses the collateral copy and accepts the quote, whereas dcap.py,
dcap.mjs, and --dcap-engine both fail closed on the corrupted quote
bytes. The caller is responsible for obtaining trustworthy collateral
and choosing the epoch.

## Structured appraisal JSON output

With --json, attestation verification includes an appraisal object that
preserves the evidence rather than collapsing it to a boolean. It
includes quote_version, mr_td, mr_config_id_version (v3 for the real
fixture), rtmr0 through rtmr3, tls_spki_sha256, and, when DCAP ran, a
dcap block with engine, tcb_status, advisory_ids, platform_status,
qe_status, tdx_module_id, tdx_module_status, fmspc, pce_id,
collateral_issue_date, collateral_next_update, and root_ca_sha256.
Python and Node produce identical appraisal JSON for the same inputs,
including --verify-quote.

## TLS SPKI pinning and receipt chaining

```bash
python3 verify.py --pin-tls-spki <64-hex-spki-sha256> fixtures/phala-tdx-attestation-sample.json
node verify.mjs --pin-tls-spki <64-hex-spki-sha256> fixtures/phala-tdx-attestation-sample.json
python3 verify.py --attestation fixtures/phala-tdx-attestation-sample.json sample-receipt.json
node verify.mjs --attestation fixtures/phala-tdx-attestation-sample.json sample-receipt.json
```

--pin-tls-spki checks the measured downstream_tls_binding spki_sha256
against the caller pin and, when a hostname is given, that the binding
domain matches it. key_custody_consistent checks that the evidence
key_custody receipt public keys match the attestation workload keyset.
--attestation verifies the attestation bundle first, then requires the
receipt workload keyset digest and its Ed25519 signing key to match the
attestation bundle before reporting receipt_bound_to_attestation.
A receipt from a different keyset fails closed.

## Live capture (opt-in, separate)

```bash
python3 scripts/capture_live.py --help
```

scripts/capture_live.py is the only networked helper: it fetches live
PCCS collateral and a TLS SPKI from a live endpoint and runs both
verifiers on the result. verify.py and verify.mjs remain 100 percent
zero-network; they only read caller-supplied local files.

## ADR-0081 signed pin bundles

```bash
python3 verify.py --verify-pins --signer-key <64-hex> [--min-seq N] fixtures/pin-bundle-sample.json
node verify.mjs --verify-pins --signer-key <64-hex> [--min-seq N] fixtures/pin-bundle-sample.json
```

Pin bundles are Ed25519-signed, domain-separated, anti-rollback
(seq must exceed --min-seq), and subject to hardcoded guardrails that
even a validly signed bundle cannot weaken: strict
report_data_binding, allow_tcb_status limited to UpToDate and
SWHardeningNeeded, tls_pin of required or if-published,
tls_ingress_evidence: true, a known pccs_url, and compose policy
fields and publishers that stay within approved values. Duplicate JSON
keys are rejected in both engines.

## Tamper Museum

```bash
python3 verify.py --demo-tamper
node verify.mjs --demo-tamper
```

Mutates the intact samples in 20 ways (edited answer byte, swapped
wire hash, stripped upstream.verified, forged Ed25519 signature,
mismatched workload keyset, enabled public_logs in compose, injected
pre_launch_script, forged RTMR3 event log, swapped request prompt
bytes, TDX debug bit set, tampered quote mr_config_id, mismatched
quote report_data nonce, hostname in allow_non_tee_domains, signed
pin-bundle rollback, forged quote ECDSA signature, forged QE report
signature, broken QE report binding, substituted PCK Root CA, tampered
Intel TCB Info, and expired collateral epoch) and prints a PASS/FAIL
proof table. All intact samples must be VERIFIED; all 20 tampered
variants must be caught as NOT VERIFIED (exit 0 when all detections
succeed).

## Compose policy flags

```bash
python3 verify.py --require-compose-policy fixtures/dstack-compose-sample.json
node verify.mjs --require-compose-policy fixtures/dstack-compose-sample.json
python3 verify.py --allow-publisher ghcr.io/dstack-tee/ --allow-publisher ghcr.io/redpill-ai/ fixtures/dstack-compose-sample.json
node verify.mjs --allow-publisher ghcr.io/dstack-tee/ fixtures/dstack-compose-sample.json
```

--require-compose-policy fails closed when phala_aci compose or RTMR3
evidence is absent, and on non-phala_aci bundles. --allow-publisher is
repeatable and requires every pinned container image in
docker_compose_file to start with one of the given publisher prefixes.
Compose verification checks mr_config_id (01 plus sha256 of the
app_compose text plus 30 zero hex digits, or 03 MrConfigV3 rebuilt from
RTMR3-bound events), replays the SHA-384 RTMR3 event log, requires
public_logs: false, kms_enabled: true, local_key_provider_enabled
absent or false, empty or absent pre_launch_script and init_script,
and @sha256: digest-pinned container images. The measured hostname
TEE-only policy requires the hostname to be a served TLS domain in the
measured gateway-config, to not appear in allow_non_tee_domains, and to
satisfy tee_only_domains when present, including rejecting
allow_non_tee_domains smuggled via environment variables.

## What this checks, and where it stops

- What this checks (offline): unpinned internal consistency, pinned
  values against caller trust anchors, the TDX v4/v5 quote body, the
  aci.report_data.v1 binding, dstack 0x01 and 0x03 MrConfigV3, SHA-384
  RTMR3 replay, the hostname TEE-only policy, boot-register pinning,
  native DCAP quote verification against local collateral, the
  differential oracle against dcap-qvl, TLS SPKI pinning, key custody,
  receipt-to-attestation chaining, and ADR-0081 pin bundles.
- Where this stops: without --verify-quote, the DCAP chain and
  collateral are not checked. With --verify-quote, the caller supplies
  the collateral and epoch. scripts/capture_live.py is opt-in and the
  only networked path; verify.py and verify.mjs never fetch anything.

## What Still Breaks (Industry-Wide Gaps)

These are gaps in the upstream ecosystem, not bugs this verifier can
patch away:

1. Upstream GPU enclave quotes behind upstream.verified remain
   gateway-signed assertions. This verifier checks that the gateway
   signed that assertion, not the upstream GPU quote itself. Upstream
   GPU quotes behind upstream.verified are still gateway-signed
   assertions until providers chain upstream GPU quotes into the
   receipt or attestation.
2. Container image @sha256: digests prove what ran, not
   reproducible-build equivalence from public source. A pinned digest
   identifies immutable bytes; it does not prove those bytes were
   built reproducibly from the public source a caller inspected.

## Relationship to official vendor verifiers

This tool is an offline receipt-consistency checker, not a replacement
for the vendors' hardware attestation verifiers. For full hardware
attestation, use the official verifiers: @phala/aci-verifier and
Phala-Network/dcap-qvl for Phala ACI, and nearai/inference-sdk for
NEAR AI. Those verify the hardware and provider chain that this tool
intentionally leaves out of scope.

## Parity and tests

```bash
pytest -q -W error
node --test tests/verify.test.mjs
```

The Python suite asserts cross-runtime parity: node verify.mjs --json
must produce identical format, verified, checks, and appraisal to
Python for every fixture, including the real Phala TDX fixture and
--verify-pins and --verify-quote. The Node engine uses node:crypto
only, with zero npm dependencies; it requires Node 20+.

## Canonicalization

Signatures are over RFC 8785-subset canonical JSON (keys sorted,
compact separators, UTF-8):

- phala_aci: signature.value is removed while signature.algo and
  signature.key_id stay in the signed payload.
- near_ai: signed directly over the UTF-8 bytes of text
  (<req_sha256>:<resp_sha256> or <model_id>:<req_sha256>:<resp_sha256>).

Both engines reproduce those exact bytes.

## Files

- verify.py - Python verifier (cryptography only, offline; native DCAP
  plus optional dcap-qvl for --dcap-engine dcap-qvl|both)
- dcap.py - pure Python native Intel TDX DCAP v4/v5 verifier
- verify.mjs - identical Node verifier, zero npm dependencies
- dcap.mjs - zero-dependency Node native Intel TDX DCAP v4/v5 verifier
- scripts/capture_live.py - opt-in live capture helper (only networked path)
- scripts/verify_claims.py - re-derives every claim in this README
- sample-receipt.json, fixtures/ - real and deterministically signed bundles
- tests/ - Python + Node test suites
- SECURITY.md - vulnerability reporting and trust scope

## License

Run python3 scripts/verify_claims.py to re-derive every claim in this
README (zero npm dependencies, Python/Node parity across all 5 fixtures
plus --verify-pins and --verify-quote, 20-variant Tamper Museum, both
test suites, and the differential oracle when dcap-qvl is installed).

MIT.
