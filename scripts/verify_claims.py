#!/usr/bin/env python3
"""Re-derive every quantitative claim in aci-receipt-verify's README from live code and tests."""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def check(label: str, ok: bool, detail: str) -> bool:
    print(f"  {'PASS' if ok else 'FAIL'}  {label:<42} ({detail})")
    return ok


def main() -> int:
    print("aci-receipt-verify verify-claims")
    ok = True

    mjs = (ROOT / "verify.mjs").read_text(encoding="utf-8")
    imports = re.findall(r'from\s+"([^"]+)"', mjs)
    non_node = [imp for imp in imports if not imp.startswith("node:")]
    ok &= check("Node verifier uses node: builtins only", not non_node and bool(imports),
                f"imports={imports}")

    fixtures = [
        "sample-receipt.json",
        "fixtures/near-ai-sample.json",
        "fixtures/near-ai-provider-tee-sample.json",
        "fixtures/dstack-compose-sample.json",
        "fixtures/phala-tdx-attestation-sample.json",
    ]
    parity_ok = True
    for rel in fixtures:
        py = subprocess.run([sys.executable, "verify.py", "--json", rel], cwd=ROOT, capture_output=True, text=True)
        nd = subprocess.run(["node", "./verify.mjs", "--json", rel], cwd=ROOT, capture_output=True, text=True)
        if py.returncode != 0 or nd.returncode != 0:
            parity_ok = False
            break
        if json.loads(py.stdout) != json.loads(nd.stdout):
            parity_ok = False
            break
    ok &= check("Python/Node JSON parity on all 5 fixtures", parity_ok, f"fixtures={len(fixtures)}")
    signer_key = json.loads((ROOT / "fixtures/pin-bundle-signer.pub.json").read_text())["public_key_hex"]
    pin_py = subprocess.run([sys.executable, "verify.py", "--json", "--verify-pins", "--signer-key", signer_key, "fixtures/pin-bundle-sample.json"], cwd=ROOT, capture_output=True, text=True)
    pin_nd = subprocess.run(["node", "./verify.mjs", "--json", "--verify-pins", "--signer-key", signer_key, "fixtures/pin-bundle-sample.json"], cwd=ROOT, capture_output=True, text=True)
    ok &= check("Python/Node --verify-pins parity", pin_py.returncode == 0 and pin_nd.returncode == 0 and json.loads(pin_py.stdout) == json.loads(pin_nd.stdout),
                f"py={pin_py.returncode} node={pin_nd.returncode}")

    t_py = subprocess.run([sys.executable, "verify.py", "--demo-tamper"], cwd=ROOT, capture_output=True, text=True)
    t_nd = subprocess.run(["node", "./verify.mjs", "--demo-tamper"], cwd=ROOT, capture_output=True, text=True)
    ok &= check("Python 14-variant Tamper Museum passes",
                t_py.returncode == 0 and t_py.stdout.count("NOT VERIFIED") == 14,
                f"caught={t_py.stdout.count('NOT VERIFIED')}, rc={t_py.returncode}")
    ok &= check("Node 14-variant Tamper Museum passes",
                t_nd.returncode == 0 and t_nd.stdout.count("NOT VERIFIED") == 14,
                f"caught={t_nd.stdout.count('NOT VERIFIED')}, rc={t_nd.returncode}")

    r_py = subprocess.run([sys.executable, "-m", "pytest", "-q", "-W", "error"], cwd=ROOT, capture_output=True, text=True)
    m_py = re.search(r"(\d+)\s+passed", r_py.stdout)
    py_n = int(m_py.group(1)) if m_py else 0
    ok &= check("Python pytest suite passes (-W error)", r_py.returncode == 0 and py_n >= 52,
                f"{py_n} passed, rc={r_py.returncode}")

    r_nd = subprocess.run(["node", "--test", "tests/verify.test.mjs"], cwd=ROOT, capture_output=True, text=True)
    m_nd = re.search(r"pass\s+(\d+)", r_nd.stdout)
    nd_n = int(m_nd.group(1)) if m_nd else 0
    ok &= check("Node test suite passes", r_nd.returncode == 0 and nd_n >= 27,
                f"{nd_n} passed, rc={r_nd.returncode}")

    import importlib.util
    if importlib.util.find_spec("dcap_qvl") is not None:
        captured = json.loads((ROOT / "fixtures/phala-tdx-attestation-sample.json").read_text())["captured_at"]
        d_py = subprocess.run([sys.executable, "verify.py", "--verify-quote", "--collateral", "fixtures/phala-tdx-collateral-sample.json", "--at-epoch", str(captured), "fixtures/phala-tdx-attestation-sample.json"], cwd=ROOT, capture_output=True, text=True)
        ok &= check("Offline Intel TDX DCAP check (dcap-qvl)", d_py.returncode == 0, f"rc={d_py.returncode}")
    else:
        print("  SKIP  Offline Intel TDX DCAP check (dcap_qvl not importable)")

    print(f"\n{'PASS' if ok else 'FAIL'} - all README claims re-derived")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
