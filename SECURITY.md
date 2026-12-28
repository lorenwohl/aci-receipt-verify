# Security Policy

## Reporting a vulnerability

Email **write@loren.studio** with the subject line `aci-receipt-verify security`. Please include:

- the commit SHA and runtime version (Python and/or Node.js),
- the receipt bundle input (redact any private content),
- which check passed when it should have failed, or where Python and Node.js disagreed.

Please do not open a public issue for an unpatched verification bypass. I aim to acknowledge reports within 5 business days and ship a fix with a regression test before public disclosure.

## Supported versions

Only the latest commit on `main` receives security fixes.

## In scope

- Any forged, truncated, or malformed receipt bundle that `verify.py` or `verify.mjs` reports as `VERIFIED` (`verified: true`).
- Cross-runtime discrepancies where `verify.py` and `verify.mjs` disagree on `format`, `verified`, or `checks`.
- Strict base64, hex, canonical JSON, or Ed25519 parsing bugs that weaken fail-closed behavior, including non-canonical base64, non-finite JSON constants (`NaN`/`Infinity`), duplicate `key_id` entries, and duplicate `response.returned` / `upstream.verified` events.
- Caller-pinning bugs: `--pin-key` / `--pin-keyset` (Python) or `pinKey` / `pinKeyset` (Node.js) reporting a pinned check as passing when the bundle value does not match the caller-supplied pin.
- dstack compose and RTMR3 bugs in v0.3.0: `mr_config_id` recomputation, SHA-384 RTMR3 event-log replay (including V1/V2 digests, the colon anti-framing rule, and duplicate `compose-hash` handling), compose security policy (`public_logs`, `kms_enabled`, `local_key_provider_enabled`, `pre_launch_script`, `init_script`, digest-pinned images, `--allow-publisher`), `--require-compose-policy` fail-closed behavior, and both-halves `request_hash` / `keyset_digest` binding reporting a check as passing when it should fail.

## Out of scope

- Hardware quote / Intel TDX DCAP chain verification and DCAP collateral validation, which are explicitly out of scope for this offline receipt verifier. (The verifier does support caller-supplied pinning of keys and keyset digests via `--pin-key` and `--pin-keyset`; choosing trustworthy pin values remains the caller's responsibility.)
- NEAR AI ECDSA EIP-191 and ML-DSA receipts, which are out of scope for this zero-dependency Ed25519 verifier. Tinfoil is also out of scope: it uses pre-request `/.well-known/tinfoil-attestation` and TLS/HPKE transport binding rather than post-hoc Ed25519 response receipts.
- Scope is Phala ACI (`phala_aci`) and NEAR AI (`near_ai`, Ed25519 SHA-256 gateway and `provider_tee` subset). For hardware attestation, use the official vendor verifiers `@phala/aci-verifier`, `Phala-Network/dcap-qvl`, and `nearai/inference-sdk`.
- Vulnerabilities in upstream inference gateways or enclave hardware providers.
