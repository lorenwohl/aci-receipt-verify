#!/usr/bin/env python3
"""Re-derive every quantitative claim in aci-receipt-verify's README from live code and tests."""
from __future__ import annotations

import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def check(label: str, ok: bool, detail: str) -> bool:
    print(f"  {'PASS' if ok else 'FAIL'}  {label:<52} ({detail})")
    return ok


def run(*args):
    return subprocess.run(args, cwd=ROOT, capture_output=True, text=True)


def main() -> int:
    print("aci-receipt-verify verify-claims")
    ok = True

    # Zero npm deps: both engines only import node: builtins (+ local ./dcap.mjs).
    for rel, allowed_local in (("verify.mjs", {"./dcap.mjs"}), ("dcap.mjs", set())):
        text = (ROOT / rel).read_text(encoding="utf-8")
        imports = re.findall(r'from\s+"([^"]+)"', text)
        bad = [i for i in imports if not i.startswith("node:") and i not in allowed_local]
        ok &= check(f"{rel} uses node: builtins only", not bad and bool(imports), f"imports={imports}")

    fixtures = [
        "sample-receipt.json",
        "fixtures/near-ai-sample.json",
        "fixtures/near-ai-provider-tee-sample.json",
        "fixtures/dstack-compose-sample.json",
        "fixtures/phala-tdx-attestation-sample.json",
    ]
    parity_ok = True
    for rel in fixtures:
        py, nd = run(sys.executable, "verify.py", "--json", rel), run("node", "./verify.mjs", "--json", rel)
        if py.returncode != 0 or nd.returncode != 0 or json.loads(py.stdout) != json.loads(nd.stdout):
            parity_ok = False
            break
    ok &= check("Python/Node JSON parity on all 5 fixtures", parity_ok, f"fixtures={len(fixtures)}")

    signer_key = json.loads((ROOT / "fixtures/pin-bundle-signer.pub.json").read_text())["public_key_hex"]
    pin_py = run(sys.executable, "verify.py", "--json", "--verify-pins", "--signer-key", signer_key, "fixtures/pin-bundle-sample.json")
    pin_nd = run("node", "./verify.mjs", "--json", "--verify-pins", "--signer-key", signer_key, "fixtures/pin-bundle-sample.json")
    ok &= check("Python/Node --verify-pins parity", pin_py.returncode == 0 and pin_nd.returncode == 0 and json.loads(pin_py.stdout) == json.loads(pin_nd.stdout), f"py={pin_py.returncode} node={pin_nd.returncode}")

    # Native DCAP parity, including identical structured appraisal.
    att = json.loads((ROOT / "fixtures/phala-tdx-attestation-sample.json").read_text())
    qargs = ["--verify-quote", "--collateral", "fixtures/phala-tdx-collateral-sample.json", "--at-epoch", str(att["captured_at"])]
    q_py = run(sys.executable, "verify.py", "--json", *qargs, "fixtures/phala-tdx-attestation-sample.json")
    q_nd = run("node", "./verify.mjs", "--json", *qargs, "fixtures/phala-tdx-attestation-sample.json")
    try:
        q_ok = q_py.returncode == 0 and q_nd.returncode == 0 and json.loads(q_py.stdout) == json.loads(q_nd.stdout) and json.loads(q_py.stdout)["appraisal"]["dcap"]["tcb_status"] == "UpToDate"
    except Exception:
        q_ok = False
    ok &= check("Python/Node --verify-quote parity incl. appraisal", q_ok, f"py={q_py.returncode} node={q_nd.returncode}")

    t_py, t_nd = run(sys.executable, "verify.py", "--demo-tamper"), run("node", "./verify.mjs", "--demo-tamper")
    ok &= check("Python 20-variant Tamper Museum passes", t_py.returncode == 0 and t_py.stdout.count("NOT VERIFIED") == 20, f"caught={t_py.stdout.count('NOT VERIFIED')}, rc={t_py.returncode}")
    ok &= check("Node 20-variant Tamper Museum passes", t_nd.returncode == 0 and t_nd.stdout.count("NOT VERIFIED") == 20, f"caught={t_nd.stdout.count('NOT VERIFIED')}, rc={t_nd.returncode}")

    r_py = run(sys.executable, "-m", "pytest", "-q", "-W", "error")
    m_py = re.search(r"(\d+)\s+passed", r_py.stdout)
    ok &= check("Python pytest suite passes (-W error)", r_py.returncode == 0 and bool(m_py), f"{m_py.group(1) if m_py else 0} passed, rc={r_py.returncode}")

    r_nd = run("node", "--test", "tests/verify.test.mjs")
    m_nd = re.search(r"pass\s+(\d+)", r_nd.stdout)
    ok &= check("Node test suite passes", r_nd.returncode == 0 and bool(m_nd), f"{m_nd.group(1) if m_nd else 0} passed, rc={r_nd.returncode}")

    if importlib.util.find_spec("dcap_qvl") is not None:
        both = run(sys.executable, "verify.py", "--verify-quote", "--dcap-engine", "both", "--collateral", "fixtures/phala-tdx-collateral-sample.json", "--at-epoch", str(att["captured_at"]), "fixtures/phala-tdx-attestation-sample.json")
        ok &= check("--dcap-engine both differential oracle passes", both.returncode == 0, f"rc={both.returncode}")
    else:
        print("  SKIP  --dcap-engine both differential oracle (dcap_qvl not importable)")

    print(f"\n{'PASS' if ok else 'FAIL'} - all README claims re-derived")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
