# Security Policy

## Reporting a vulnerability

Email **write@loren.studio** with the subject line
`aci-receipt-verify security`. Please include:

- the commit SHA and runtime version (Python and/or Node.js),
- the receipt bundle input (redact any private content),
- which check passed when it should have failed, or where Python and
  Node.js disagreed.

Please do not open a public issue for an unpatched verification
bypass. I aim to acknowledge reports within 5 business days and ship
a fix with a regression test before public disclosure.

## Supported versions

Only the latest commit on `main` receives security fixes.

## In scope

- Any forged, truncated, or malformed receipt bundle that
  `verify.py` or `verify.mjs` reports as `VERIFIED`
  (`verified: true`).
- Cross-runtime discrepancies where `verify.py` and `verify.mjs`
  disagree on `format`, `verified`, or `checks`.
- Strict base64, hex, canonical JSON, or Ed25519 parsing bugs that
  weaken fail-closed behavior, including non-canonical base64,
  non-finite JSON constants (`NaN`/`Infinity`), duplicate `key_id`
  entries, and duplicate `response.returned` / `upstream.verified`
  events.
- Caller-pinning bugs: `--pin-key` / `--pin-keyset` /
  `--pin-boot-registers` (Python) or `pinKey` / `pinKeyset` /
  `pinBootRegisters` (Node.js) reporting a pinned check as passing
  when the bundle value does not match the caller-supplied pin.
- dstack compose and RTMR3 bugs: `mr_config_id` recomputation for
  both `0x01` and `0x03` MrConfigV3, SHA-384 RTMR3 event-log replay
  (including V1/V2 digests, the colon anti-framing rule, and
  duplicate `compose-hash` handling), compose security policy
  (`public_logs`, `kms_enabled`, `local_key_provider_enabled`,
  `pre_launch_script`, `init_script`, digest-pinned images,
  `--allow-publisher`), `--require-compose-policy` fail-closed
  behavior, and both-halves `request_hash` / `keyset_digest` binding
  reporting a check as passing when it should fail.
- Intel TDX quote parsing bugs in v0.4.0: the pure-stdlib v4/v5
  binary quote body parser (header, `tee_type`, body_type and
  body_size, `sig_len`, truncation), the debug bit check, the
  `aci.report_data.v1` `report_data_binding` commitment including
  mismatched `quote_report_data`, and the measured hostname
  TEE-only policy (served TLS domains, `allow_non_tee_domains`,
  `tee_only_domains`, and environment-variable smuggling).
- Offline DCAP bugs in the Python `--verify-quote` path: accepting a
  quote when `dcap-qvl` rejects it, wrong TCB status or advisory
  handling, or verifying without caller-supplied collateral.
- ADR-0081 signed pin bundle bugs: Ed25519 signature verification,
  anti-rollback (`--min-seq`), duplicate JSON keys, and any
  validly signed bundle that weakens a hardcoded guardrail
  (`report_data_binding`, `allow_tcb_status`, `tls_pin`,
  `tls_ingress_evidence`, `pccs_url`, `public_logs`, `init_script`,
  or an unapproved publisher).

## Out of scope

- Hardware quote / Intel TDX DCAP chain verification and DCAP
  collateral validation when `--verify-quote` is not used. When it
  is used, the Python verifier uses caller-supplied local collateral
  rather than live PCCS; obtaining trustworthy collateral and
  choosing the epoch remains the caller's responsibility. The Node
  engine does not run DCAP quote verification.
- Upstream GPU quotes behind `upstream.verified`, which remain
  gateway-signed assertions.
- NEAR AI ECDSA EIP-191 and ML-DSA receipts, which are out of scope
  for this zero-dependency Ed25519 verifier. Tinfoil is also out of
  scope: it uses pre-request `/.well-known/tinfoil-attestation` and
  TLS/HPKE transport binding rather than post-hoc Ed25519 response
  receipts.
- Scope is Phala ACI (`phala_aci`, `phala_aci_attestation`) and NEAR
  AI (`near_ai`, Ed25519 SHA-256 gateway and `provider_tee` subset).
  For hardware attestation, use the official vendor verifiers
  `@phala/aci-verifier`, `Phala-Network/dcap-qvl`, and
  `nearai/inference-sdk`.
- Vulnerabilities in upstream inference gateways or enclave hardware
  providers.
