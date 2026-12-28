import base64, copy, hashlib, json, subprocess, sys
from pathlib import Path
import pytest
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import verify

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = {"phala_aci": ROOT / "sample-receipt.json", "near_ai": ROOT / "fixtures/near-ai-sample.json",
            "near_ai_provider_tee": ROOT / "fixtures/near-ai-provider-tee-sample.json",
            "dstack_compose": ROOT / "fixtures/dstack-compose-sample.json",
            "phala_aci_attestation": ROOT / "fixtures/phala-tdx-attestation-sample.json"}
PHALA_TDX = ROOT / "fixtures/phala-tdx-attestation-sample.json"
PIN_BUNDLE = ROOT / "fixtures/pin-bundle-sample.json"
PIN_SIGNER = ROOT / "fixtures/pin-bundle-signer.pub.json"
COMPOSE = ROOT / "fixtures/dstack-compose-sample.json"

def load(p): return json.loads(Path(p).read_text())
def run_py(*a):
    return subprocess.run([sys.executable, str(ROOT / "verify.py"), *map(str, a)], capture_output=True, text=True, cwd=ROOT)

@pytest.mark.parametrize("path", FIXTURES.values(), ids=FIXTURES.keys())
def test_all_formats_pass(path):
    bundle = load(path)
    checks = verify.verify(bundle)
    assert checks and all(checks.values()), checks
    assert verify.detect_format(bundle) in FIXTURES
    r = run_py(path); assert r.returncode == 0 and "VERIFIED" in r.stdout, r.stdout + r.stderr

def test_demo_tamper_python():
    r = run_py("--demo-tamper"); assert r.returncode == 0, r.stdout + r.stderr
    assert "PASS" in r.stdout and r.stdout.count("NOT VERIFIED") == 20

def test_demo_tamper_node():
    r = subprocess.run(["node", str(ROOT / "verify.mjs"), "--demo-tamper"], capture_output=True, text=True, cwd=ROOT)
    assert r.returncode == 0, r.stdout + r.stderr
    assert r.stdout.count("NOT VERIFIED") == 20

@pytest.mark.parametrize("name,mutate", [
    ("edited answer byte", lambda b: b.update(response_bytes_b64=base64.b64encode(
        bytes([base64.b64decode(b["response_bytes_b64"])[0] ^ 1]) + base64.b64decode(b["response_bytes_b64"])[1:]).decode())),
    ("swapped wire hash", lambda b: [e.update(wire_hash="sha256:" + hashlib.sha256(b"x").hexdigest())
                                     for e in b["receipt"]["event_log"] if e.get("type") == "response.returned"]),
    ("stripped upstream", lambda b: b["receipt"].update(event_log=[e for e in b["receipt"]["event_log"]
                                                                    if e.get("type") != "upstream.verified"])),
    ("forged signature", lambda b: b["receipt"]["signature"].update(
        value=("0" if b["receipt"]["signature"]["value"][0] != "0" else "1") + b["receipt"]["signature"]["value"][1:])),
    ("mismatched keyset", lambda b: b["receipt"].update(workload_keyset_digest="sha256:" + "0" * 64)),
])
def test_phala_tamper_mutations_fail(name, mutate):
    b = copy.deepcopy(load(FIXTURES["phala_aci"])); mutate(b)
    assert not all(verify.verify(b).values())

def test_near_ai_tamper_fails():
    b = load(FIXTURES["near_ai"]); b["text"] = "0" * 64 + ":" + "1" * 64
    assert not all(verify.verify(b).values())
    b = load(FIXTURES["near_ai"]); b["signature"] = ("0" if b["signature"][0] != "0" else "1") + b["signature"][1:]
    assert not all(verify.verify(b).values())

def test_near_ai_provider_tee_and_mismatches():
    b = load(FIXTURES["near_ai_provider_tee"])
    assert verify.verify(b)["text_binding"] is True
    c = copy.deepcopy(b); c["signature_kind"] = "gateway"
    assert verify.verify(c)["text_binding"] is False
    c = copy.deepcopy(b); c["model_id"] = "other/model"
    assert verify.verify(c)["text_binding"] is False
    c = copy.deepcopy(b); c["signing_public_key_hex"] = "0" * 64
    assert verify.verify(c)["signature"] is False
    assert verify.verify(load(FIXTURES["near_ai"]), pin_key=load(FIXTURES["near_ai_provider_tee"])["signing_address"])["pinned_key"] is False
    c = copy.deepcopy(load(FIXTURES["near_ai"])); c["signature_kind"] = "provider_tee"
    assert verify.verify(c)["text_binding"] is False
    c = copy.deepcopy(load(FIXTURES["near_ai"])); c["signature_kind"] = "bogus"
    assert verify.verify(c)["text_binding"] is False

def test_tinfoil_format_rejected():
    with pytest.raises(ValueError, match="unknown format: tinfoil"):
        verify.detect_format({"format": "tinfoil"})
    with pytest.raises(ValueError, match="unknown format: tinfoil"):
        verify.verify({"format": "tinfoil"})

def test_bad_inputs_fail_closed(tmp_path):
    for content in ('{}', '{"format":"nope"}', 'not json', '[]'):
        p = tmp_path / "bad.json"; p.write_text(content)
        assert run_py("--json", p).returncode == 1
        assert run_py(p).returncode == 1
    with pytest.raises((ValueError, KeyError, TypeError)):
        verify.verify({})
    assert run_py("--json", tmp_path / "missing.json").returncode == 1

@pytest.mark.parametrize("path", FIXTURES.values(), ids=FIXTURES.keys())
def test_cross_runtime_parity(path):
    py = json.loads(run_py("--json", path).stdout)
    node = subprocess.run(["node", "./verify.mjs", "--json", str(path)], capture_output=True, text=True, cwd=ROOT)
    assert node.returncode == 0, node.stdout + node.stderr
    nj = json.loads(node.stdout)
    assert py["format"] == nj["format"] and py["verified"] == nj["verified"] and py["checks"] == nj["checks"]
    assert py["receipt_id"] == nj["receipt_id"]


def test_empty_workload_and_bad_encodings_fail_closed(tmp_path):
    # Empty workload strings must fail closed in both runtimes
    b = copy.deepcopy(load(FIXTURES["phala_aci"]))
    b["attestation"]["workload_id"] = ""
    b["receipt"]["workload_id"] = ""
    assert verify.verify(b)["workload"] is False
    p = tmp_path / "empty_wid.json"
    p.write_text(json.dumps(b))
    py = json.loads(run_py("--json", p).stdout)
    nj = json.loads(subprocess.run(["node", "./verify.mjs", "--json", str(p)], capture_output=True, text=True, cwd=ROOT).stdout)
    assert py["checks"]["workload"] is False and nj["checks"]["workload"] is False

    # Invalid base64 must fail closed in both runtimes
    b2 = copy.deepcopy(load(FIXTURES["phala_aci"]))
    b2["response_bytes_b64"] = "not!valid!base64!!!"
    p2 = tmp_path / "bad_b64.json"
    p2.write_text(json.dumps(b2))
    assert run_py("--json", p2).returncode == 1
    assert subprocess.run(["node", "./verify.mjs", "--json", str(p2)], capture_output=True, text=True, cwd=ROOT).returncode == 1

    # Non-hex / short key and signature must fail closed in both runtimes
    b3 = copy.deepcopy(load(FIXTURES["near_ai"]))
    b3["signing_public_key_hex"] = "zz" * 32
    p3 = tmp_path / "bad_hex.json"
    p3.write_text(json.dumps(b3))
    py3 = json.loads(run_py("--json", p3).stdout)
    nj3 = json.loads(subprocess.run(["node", "./verify.mjs", "--json", str(p3)], capture_output=True, text=True, cwd=ROOT).stdout)
    assert py3["checks"]["signature"] is False and nj3["checks"]["signature"] is False

_PHALA_SAMPLE = load(FIXTURES["phala_aci"])
PHALA_KEY = _PHALA_SAMPLE["attestation"]["receipt_signing_keys"][0]["public_key"]
PHALA_KEYSET = _PHALA_SAMPLE["attestation"]["workload_keyset_digest"]
NEAR_KEY = load(FIXTURES["near_ai"])["signing_public_key_hex"]
NEAR_PTEE_KEY = load(FIXTURES["near_ai_provider_tee"])["signing_address"]
BAD64 = "0" * 64

def run_node(*a):
    return subprocess.run(["node", "./verify.mjs", *map(str, a)], capture_output=True, text=True, cwd=ROOT)

def test_pins_python_and_node():
    b=load(FIXTURES["phala_aci"]); assert verify.verify(b, pin_key=PHALA_KEY.upper())["pinned_key"] is True
    assert verify.verify(b, pin_key=BAD64)["pinned_key"] is False
    assert verify.verify(b, pin_keyset=PHALA_KEYSET)["pinned_keyset"] is True
    assert verify.verify(b, pin_keyset="sha256:"+"0"*64)["pinned_keyset"] is False
    assert verify.verify(load(FIXTURES["near_ai"]), pin_keyset=PHALA_KEYSET)["pinned_keyset"] is False
    assert verify.verify(load(FIXTURES["near_ai"]), pin_key=NEAR_KEY)["pinned_key"] is True
    assert verify.verify(load(FIXTURES["near_ai_provider_tee"]), pin_key=NEAR_PTEE_KEY.upper())["pinned_key"] is True
    assert verify.verify(load(FIXTURES["near_ai_provider_tee"]), pin_key=BAD64)["pinned_key"] is False
    r=run_py("--json","--pin-key",PHALA_KEY,"--pin-keyset",PHALA_KEYSET,FIXTURES["phala_aci"]); assert r.returncode==0 and json.loads(r.stdout)["checks"]["pinned_key"] is True
    assert run_py("--json","--pin-key",BAD64,FIXTURES["phala_aci"]).returncode==1
    r=run_node("--json","--pin-key",NEAR_PTEE_KEY,FIXTURES["near_ai_provider_tee"]); assert r.returncode==0 and json.loads(r.stdout)["checks"]["pinned_key"] is True
    assert run_node("--json","--pin-key",BAD64,FIXTURES["near_ai"]).returncode==1

def test_noncanonical_b64_and_nonfinite_json(tmp_path):
    b=copy.deepcopy(load(FIXTURES["phala_aci"])); b["response_bytes_b64"]="QR=="
    p=tmp_path/"nc.json"; p.write_text(json.dumps(b))
    assert run_py("--json",p).returncode==1 and run_node("--json",p).returncode==1
    with pytest.raises(ValueError): verify.verify(b)
    raw=Path(FIXTURES["phala_aci"]).read_text().replace('"workload_id": "','"x": NaN, "workload_id": "',1)
    # simpler: inject NaN at top level by textual replacement of first numeric-ish field fallback
    p2=tmp_path/"nan.json"; p2.write_text('{"format":"near_ai","x":NaN}')
    assert run_py("--json",p2).returncode==1 and run_node("--json",p2).returncode==1
    p3=tmp_path/"inf.json"; p3.write_text('{"x":Infinity}')
    assert run_py("--json",p3).returncode==1

def test_duplicate_key_id_and_events(tmp_path):
    b=copy.deepcopy(load(FIXTURES["phala_aci"])); b["attestation"]["receipt_signing_keys"].append(dict(b["attestation"]["receipt_signing_keys"][0]))
    assert verify.verify(b)["signature"] is False
    p=tmp_path/"dupkey.json"; p.write_text(json.dumps(b))
    assert json.loads(run_py("--json",p).stdout)["checks"]["signature"] is False
    assert json.loads(run_node("--json",p).stdout)["checks"]["signature"] is False
    for typ,field in [("response.returned","wire_hash"),("upstream.verified","result")]:
        d=copy.deepcopy(load(FIXTURES["phala_aci"])); d["receipt"]["event_log"].append(next(e for e in d["receipt"]["event_log"] if e["type"]==typ))
        assert not all(verify.verify(d).values())
        pp=tmp_path/f"dup_{typ}.json"; pp.write_text(json.dumps(d))
        assert not all(json.loads(run_py("--json",pp).stdout)["checks"].values())
        assert not all(json.loads(run_node("--json",pp).stdout)["checks"].values())

def test_strict_cli():
    assert run_py("--bogus", FIXTURES["phala_aci"]).returncode==2
    assert run_node("--bogus", FIXTURES["phala_aci"]).returncode==2
    assert run_py("--demo-tamper", "extra.json").returncode==2
    assert run_node("--demo-tamper", "extra.json").returncode==2
    assert run_py("--demo-tamper","--json").returncode==2
    assert run_node("--demo-tamper","--json").returncode==2
    assert run_py("a.json","b.json").returncode==2
    assert run_node("a.json","b.json").returncode==2

def _set_compose(b, fn):
    c = json.loads(b["attestation"]["app_compose"]); fn(c)
    b["attestation"]["app_compose"] = json.dumps(c, indent=2, sort_keys=True)
    return b

def _rechain(b):
    acc = bytes(48)
    for e in b["attestation"]["event_log"]:
        if type(e.get("imr")) is int and e["imr"] == 3:
            acc = hashlib.sha384(acc + bytes.fromhex(e["digest"])).digest()
    b["attestation"]["rtmr3"] = acc.hex()

def test_compose_fixture_and_require_and_publisher():
    b = load(COMPOSE)
    assert all(verify.verify(b).values())
    assert verify.verify(b, require_compose_policy=True)["compose_policy"] is True
    assert verify.verify(b, allowed_publishers=["ghcr.io/dstack-tee/"])["compose_policy"] is True
    assert verify.verify(b, allowed_publishers=["ghcr.io/other/"])["compose_policy"] is False
    assert verify.verify(load(FIXTURES["phala_aci"]), require_compose_policy=True)["compose_policy"] is False
    assert run_py("--require-compose-policy", COMPOSE).returncode == 0
    assert run_py("--require-compose-policy", FIXTURES["phala_aci"]).returncode == 1
    assert run_py("--allow-publisher", "ghcr.io/dstack-tee/", COMPOSE).returncode == 0
    assert run_py("--allow-publisher", "ghcr.io/other/", COMPOSE).returncode == 1
    assert run_node("--require-compose-policy", "fixtures/dstack-compose-sample.json").returncode == 0
    assert run_node("--require-compose-policy", "sample-receipt.json").returncode == 1
    assert run_node("--allow-publisher", "ghcr.io/dstack-tee/", "fixtures/dstack-compose-sample.json").returncode == 0
    assert run_node("--allow-publisher", "ghcr.io/other/", "fixtures/dstack-compose-sample.json").returncode == 1

@pytest.mark.parametrize("field,value", [("public_logs", True), ("pre_launch_script", "echo hi"), ("init_script", "echo hi")])
def test_compose_policy_rejections(field, value):
    b = _set_compose(copy.deepcopy(load(COMPOSE)), lambda c, f=field, v=value: c.__setitem__(f, v))
    assert verify.verify(b)["compose_policy"] is False

def test_compose_unpinned_image_rejected():
    b = _set_compose(copy.deepcopy(load(COMPOSE)), lambda c: c.__setitem__("docker_compose_file", c["docker_compose_file"].replace("@sha256:" + "a1" * 32, ":latest")))
    assert verify.verify(b)["compose_policy"] is False

def test_request_and_keyset_mismatch():
    b = copy.deepcopy(load(COMPOSE)); raw = bytearray(base64.b64decode(b["request_bytes_b64"])); raw[0] ^= 1
    b["request_bytes_b64"] = base64.b64encode(bytes(raw)).decode()
    assert verify.verify(b)["request_hash"] is False
    b = copy.deepcopy(load(COMPOSE)); b["attestation"]["workload_keyset"]["version"] = 99
    assert verify.verify(b)["keyset_digest"] is False

def test_v1_colon_event_name_rejected():
    import struct as _struct
    b = copy.deepcopy(load(COMPOSE))
    e = next(e for e in b["attestation"]["event_log"] if e["event"] == "config")
    e["event"] = "config:evil"
    e["digest"] = hashlib.sha384(_struct.pack("<I", e["event_type"]) + b":" + b"config:evil" + b":" + bytes.fromhex(e["event_payload"])).hexdigest()
    _rechain(b)
    assert verify.verify(b)["rtmr3_replay"] is False

def test_conflicting_duplicate_compose_hash_rejected():
    b = copy.deepcopy(load(COMPOSE))
    src = next(e for e in b["attestation"]["event_log"] if e["event"] == "compose-hash")
    dup = dict(src); dup["event_payload"] = "00" * 32
    dup["digest"] = hashlib.sha384(verify.canonical_json({"name": "compose-hash", "payload": dup["event_payload"], "type": dup["event_type"]})).hexdigest()
    b["attestation"]["event_log"].insert(1, dup)
    _rechain(b)
    assert verify.verify(b)["rtmr3_replay"] is False

# ---- v0.4.0: real Phala TDX, quote parser, pinning, nonce, hostname, dstack 0x03, DCAP, ADR-0081 ----

import importlib.util as _ilu
import struct as _struct

TDX_PUB = load(PIN_SIGNER)["public_key_hex"]

def _tdx_bundle():
    return load(PHALA_TDX)

def _quote_bytes_of(b):
    return bytearray(bytes.fromhex(b["report"]["attestation"]["evidence"]["quote"].removeprefix("0x")))

def _set_quote(b, q):
    b["report"]["attestation"]["evidence"]["quote"] = "0x" + bytes(q).hex()

def _parsed_tdx(b=None):
    b = b or _tdx_bundle()
    return verify.parse_tdx_quote_body(_quote_bytes_of(b))

def test_real_phala_tdx_passes_python_and_node_parity():
    b = _tdx_bundle()
    checks = verify.verify(b)
    assert all(checks.values()), checks
    assert checks["mr_config_id"] is True and checks["tdx_quote_parsed"] is True
    py = json.loads(run_py("--json", PHALA_TDX).stdout)
    nd = json.loads(run_node("--json", PHALA_TDX).stdout)
    assert py["format"] == nd["format"] == "phala_aci_attestation"
    assert py["verified"] == nd["verified"] is True
    assert py["checks"] == nd["checks"] and py["receipt_id"] == nd["receipt_id"]
    assert run_py(PHALA_TDX).returncode == 0 and run_node(PHALA_TDX).returncode == 0

def test_tdx_parser_v4_and_synthetic_v5():
    p = _parsed_tdx()
    assert p["version"] == 4 and p["tee_type"] == 0x81 and p["debug"] is False
    q = _quote_bytes_of(_tdx_bundle()); body = bytes(q[48:632]); sig = bytes(q[636:])
    # v5 body_type=2 (584B)
    hdr5 = _struct.pack("<HHI", 5, 2, 0x81) + bytes(40)
    v5 = hdr5 + _struct.pack("<HI", 2, 584) + body + _struct.pack("<I", len(sig)) + sig
    pv = verify.parse_tdx_quote_body(v5)
    assert pv["version"] == 5 and pv["mr_td"] == p["mr_td"] and pv["debug"] is False
    # v5 body_type=3 (648B): 64 extra trailing body bytes
    v5b = hdr5 + _struct.pack("<HI", 3, 648) + body + bytes(64) + _struct.pack("<I", len(sig)) + sig
    assert verify.parse_tdx_quote_body(v5b)["mr_td"] == p["mr_td"]
    # invalid tee_type
    bad = bytearray(v5); _struct.pack_into("<I", bad, 4, 0x82)
    with pytest.raises(ValueError): verify.parse_tdx_quote_body(bytes(bad))
    # truncated sig_len, sig_len < 64, and non-zero trailing bytes
    with pytest.raises(ValueError): verify.parse_tdx_quote_body(v5[:54 + 584 + 4 + 2])
    huge = bytearray(v5); _struct.pack_into("<I", huge, 54 + 584, 999999)
    with pytest.raises(ValueError): verify.parse_tdx_quote_body(bytes(huge))
    zero_sig = bytearray(v5); _struct.pack_into("<I", zero_sig, 54 + 584, 0)
    with pytest.raises(ValueError): verify.parse_tdx_quote_body(bytes(zero_sig))
    bad_trail = bytearray(q); bad_trail[-1] ^= 0x01
    with pytest.raises(ValueError): verify.parse_tdx_quote_body(bytes(bad_trail))
    # debug bit
    dbg = bytearray(q); dbg[48 + 120] |= 1
    assert verify.parse_tdx_quote_body(bytes(dbg))["debug"] is True
    b = _tdx_bundle(); _set_quote(b, dbg)
    assert verify.verify(b)["tdx_not_debug"] is False

def _boot_pin():
    p = _parsed_tdx()
    return ":".join([p["mr_td"], p["rtmr0"], p["rtmr1"], p["rtmr2"]])

def test_boot_register_pinning_python_and_node():
    pin = _boot_pin(); b = _tdx_bundle()
    assert verify.verify(b, pin_boot_registers=pin)["pinned_boot_registers"] is True
    bad = pin.replace(pin[:2], "ff" if pin[:2] != "ff" else "00")
    assert verify.verify(b, pin_boot_registers=bad)["pinned_boot_registers"] is False
    r = run_py("--json", "--pin-boot-registers", pin, PHALA_TDX); assert r.returncode == 0 and json.loads(r.stdout)["checks"]["pinned_boot_registers"] is True
    r = run_py("--json", "--pin-boot-registers", bad, PHALA_TDX); assert r.returncode == 1
    r = run_node("--json", "--pin-boot-registers", pin, PHALA_TDX); assert r.returncode == 0 and json.loads(r.stdout)["checks"]["pinned_boot_registers"] is True
    r = run_node("--json", "--pin-boot-registers", bad, PHALA_TDX); assert r.returncode == 1

def test_report_data_binding_and_nonce():
    b = _tdx_bundle(); nonce = b["nonce"]
    assert verify.verify(b)["report_data_binding"] is True
    assert verify.verify(b, nonce=nonce)["report_data_binding"] is True
    assert verify.verify(b, nonce="00" * 32)["report_data_binding"] is False
    # mismatched quote_report_data in evidence
    c = copy.deepcopy(b); c["report"]["attestation"]["evidence"]["quote_report_data"] = "00" * 64
    assert verify.verify(c)["report_data_binding"] is False
    r = run_py("--json", "--nonce", nonce, PHALA_TDX); assert r.returncode == 0
    r = run_py("--json", "--nonce", "00" * 32, PHALA_TDX); assert r.returncode == 1
    r = run_node("--json", "--nonce", nonce, PHALA_TDX); assert r.returncode == 0
    r = run_node("--json", "--nonce", "00" * 32, PHALA_TDX); assert r.returncode == 1

def _mutate_tdx_compose(b, fn):
    ev = b["report"]["attestation"]["evidence"]
    ac = json.loads(ev["app_compose"]); fn(ac)
    ev["app_compose"] = json.dumps(ac, indent=2, sort_keys=True)
    return b

def test_dstack_mr_config_v3_tampering():
    assert verify.verify(_tdx_bundle())["mr_config_id"] is True
    # tampered mr_config_id in quote
    b = _tdx_bundle(); q = _quote_bytes_of(b); q[48 + 184 + 1] ^= 0xFF; _set_quote(b, q)
    assert verify.verify(b)["mr_config_id"] is False
    # tampered key-provider event: recompute digest + RTMR3 chain
    b = _tdx_bundle(); ev = b["report"]["attestation"]["evidence"]
    log = json.loads(ev["event_log"])
    for e in log:
        if e.get("event") == "key-provider" and e.get("imr") == 3:
            doc = json.loads(bytes.fromhex(e["event_payload"])); doc["name"] = "evil-provider"
            e["event_payload"] = json.dumps(doc, separators=(",", ":"), sort_keys=True).encode().hex()
            e["digest"] = hashlib.sha384(verify.canonical_json({"name": "key-provider", "payload": e["event_payload"], "type": e["event_type"]})).hexdigest()
    acc = bytes(48)
    for e in log:
        if e.get("imr") == 3: acc = hashlib.sha384(acc + bytes.fromhex(e["digest"])).digest()
    b["report"]["attestation"]["rtmr3"] = acc.hex()
    ev["event_log"] = json.dumps(log)
    assert verify.verify(b)["mr_config_id"] is False
    # non-empty init_script list (manifest_version 3)
    b = _mutate_tdx_compose(_tdx_bundle(), lambda ac: ac.__setitem__("init_script", ["echo hi"]))
    assert verify.verify(b)["mr_config_id"] is False

def _hostname_mutate(b, needle, repl):
    def fn(ac):
        assert needle in ac["docker_compose_file"]
        ac["docker_compose_file"] = ac["docker_compose_file"].replace(needle, repl, 1)
    return _mutate_tdx_compose(b, fn)

def test_hostname_tee_policy():
    assert verify.verify(_tdx_bundle(), hostname="tee.redpill.ai")["hostname_tee_policy"] is True
    assert verify.verify(_tdx_bundle(), hostname="evil.example")["hostname_tee_policy"] is False
    assert run_py("--json", "--hostname", "tee.redpill.ai", PHALA_TDX).returncode == 0
    assert run_py("--json", "--hostname", "evil.example", PHALA_TDX).returncode == 1
    assert run_node("--json", "--hostname", "tee.redpill.ai", PHALA_TDX).returncode == 0
    assert run_node("--json", "--hostname", "evil.example", PHALA_TDX).returncode == 1
    # allow_non_tee_domains in gateway-config (JSON form)
    b = _hostname_mutate(_tdx_bundle(), '"middleware": {', '"middleware": {\n          "allow_non_tee_domains": ["tee.redpill.ai"],')
    assert verify.verify(b)["hostname_tee_policy"] is False
    # tee_only_domains missing the host
    b = _hostname_mutate(_tdx_bundle(), '"middleware": {', '"middleware": {\n          "tee_only_domains": ["other.example"],')
    assert verify.verify(b)["hostname_tee_policy"] is False
    # env-var smuggling of allow_non_tee_domains
    b = _tdx_bundle()
    ev = b["report"]["attestation"]["evidence"]; ac = json.loads(ev["app_compose"])
    ac["docker_compose_file"] += '\n      ALLOW_NON_TEE_DOMAINS: "tee.redpill.ai"\n'
    ev["app_compose"] = json.dumps(ac)
    assert verify.verify(b)["hostname_tee_policy"] is False

def test_offline_dcap_requires_collateral():
    assert run_py("--verify-quote", PHALA_TDX).returncode == 2

@pytest.mark.skipif(_ilu.find_spec("dcap_qvl") is None, reason="dcap-qvl not installed")
def test_offline_dcap_real_quote(tmp_path):
    b = _tdx_bundle(); epoch = b["captured_at"]
    r = run_py("--verify-quote", "--collateral", "fixtures/phala-tdx-collateral-sample.json", "--at-epoch", epoch, PHALA_TDX)
    assert r.returncode == 0, r.stdout + r.stderr
    # flip a byte inside the ECDSA quote signature (offset 636..700): parser still passes, DCAP catches it
    c = copy.deepcopy(b); q = bytearray(bytes.fromhex(c["report"]["attestation"]["evidence"]["quote"].removeprefix("0x")))
    q[636 + 10] ^= 0x01
    c["report"]["attestation"]["evidence"]["quote"] = "0x" + q.hex()
    p = tmp_path / "flipped_sig.json"; p.write_text(json.dumps(c))
    r = run_py("--json", "--verify-quote", "--collateral", "fixtures/phala-tdx-collateral-sample.json", "--at-epoch", epoch, p)
    assert r.returncode == 1, r.stdout + r.stderr
    res = json.loads(r.stdout)
    assert res["checks"]["tdx_quote_parsed"] is True and res["checks"]["dcap_quote"] is False, res

def test_pin_bundle_fixture_python_and_node():
    raw = Path(PIN_BUNDLE).read_bytes()
    assert all(verify.verify_pin_bundle(raw, signer_key_hex=TDX_PUB, min_seq=0).values())
    assert not all(verify.verify_pin_bundle(raw, signer_key_hex=TDX_PUB, min_seq=1).values())
    r = run_py("--json", "--verify-pins", "--signer-key", TDX_PUB, PIN_BUNDLE); assert r.returncode == 0 and json.loads(r.stdout)["verified"] is True
    assert run_py("--json", "--verify-pins", "--signer-key", TDX_PUB, "--min-seq", "1", PIN_BUNDLE).returncode == 1
    r = run_node("--json", "--verify-pins", "--signer-key", TDX_PUB, PIN_BUNDLE); assert r.returncode == 0 and json.loads(r.stdout)["verified"] is True
    assert run_node("--json", "--verify-pins", "--signer-key", TDX_PUB, "--min-seq", "1", PIN_BUNDLE).returncode == 1

def _ephemeral_sign(pins, seq, issued_at, signer_id="test-pin-signer"):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    msg = verify.pin_bundle_canonical_bytes(pins, seq=seq, issued_at=issued_at, signer_id=signer_id)
    bundle = {"issued_at": issued_at, "pins": pins, "schema": 1, "seq": seq, "signer_id": signer_id,
              "sig": base64.b64encode(priv.sign(msg)).decode()}
    return json.dumps(bundle, separators=(",", ":"), sort_keys=True).encode(), pub

def test_pin_bundle_ephemeral_integer_and_fractional(tmp_path):
    pins = json.loads(Path(PIN_BUNDLE).read_text())["pins"]
    for issued_at in (1798475200, 1798475200.5):
        raw, pub = _ephemeral_sign(pins, 2, issued_at)
        assert all(verify.verify_pin_bundle(raw, signer_key_hex=pub, min_seq=0).values()), issued_at
        p = tmp_path / f"ephemeral-{issued_at}.json"; p.write_text(raw.decode())
        assert run_py("--json", "--verify-pins", "--signer-key", pub, p).returncode == 0
        assert run_node("--json", "--verify-pins", "--signer-key", pub, p).returncode == 0

@pytest.mark.parametrize("mutate", [
    lambda p: p.__setitem__("report_data_binding", "loose"),
    lambda p: p.__setitem__("allow_tcb_status", ["OutOfDate"]),
    lambda p: p.__setitem__("tls_pin", "optional"),
    lambda p: p.__setitem__("tls_ingress_evidence", False),
    lambda p: p.__setitem__("pccs_url", "https://evil.example"),
    lambda p: p.__setitem__("pccs_url", ""),
    lambda p: p.pop("compose_policy"),
    lambda p: p.pop("measurements"),
    lambda p: p.__setitem__("extra_tls_spki_sha256", ["a" * 64]),
    lambda p: p.__setitem__("unknown_evil_key", True),
    lambda p: p["compose_policy"]["fields"].__setitem__("public_logs", True),
    lambda p: p["compose_policy"]["fields"].__setitem__("init_script", ["echo hi"]),
    lambda p: p["compose_policy"]["rules"].__setitem__("publishers", ["ghcr.io/evil/"]),
    lambda p: p["compose_policy"]["rules"].__setitem__("publishers", []),
])
def test_pin_bundle_validly_signed_guardrail_weakening_rejected(mutate):
    pins = copy.deepcopy(json.loads(Path(PIN_BUNDLE).read_text())["pins"]); mutate(pins)
    raw, pub = _ephemeral_sign(pins, 2, 1798475200.5)
    checks = verify.verify_pin_bundle(raw, signer_key_hex=pub, min_seq=0)
    assert checks["signature"] is True and checks["guardrails"] is False, checks

def test_adversarial_audit_regressions(tmp_path):
    # 1. Duplicate gateway-config block rejected (last-wins smuggling)
    b = _tdx_bundle()
    ev = b["report"]["attestation"]["evidence"]; ac = json.loads(ev["app_compose"])
    ac["docker_compose_file"] += '\n  gateway-config:\n    content: |\n      {"tls":{"domain_certificates":[{"domain":"tee.redpill.ai","certificate_path":"/evidences/cert-tee.redpill.ai.pem"}]},"allow_non_tee_domains":["tee.redpill.ai"]}\n'
    ev["app_compose"] = json.dumps(ac)
    assert verify.verify(b)["hostname_tee_policy"] is False

    # 2. allow_non_tee_domains: null and tee_only_domains: null fail closed
    for field in ("allow_non_tee_domains", "tee_only_domains"):
        b2 = _hostname_mutate(_tdx_bundle(), '"middleware": {', f'"middleware": {{\n          "{field}": null,')
        assert verify.verify(b2)["hostname_tee_policy"] is False, field

    # 3. Unsafe certificate_path rejected
    b3 = _hostname_mutate(_tdx_bundle(), '/evidences/cert-tee.redpill.ai.pem', '/etc/passwd')
    assert verify.verify(b3)["hostname_tee_policy"] is False

    # 4. Compose policy rejects build:, extends:, include:, flow-style image:, and alias image:
    for bad_line in (
        "    build: .",
        "    extends: evil",
        "include:\n  - evil.yml",
        "  evil: {image: evil:latest}",
        "    image: *evil_anchor",
    ):
        bc = _set_compose(copy.deepcopy(load(COMPOSE)), lambda c, bl=bad_line: c.__setitem__("docker_compose_file", c["docker_compose_file"] + "\n" + bl + "\n"))
        assert verify.verify(bc)["compose_policy"] is False, bad_line

    # 5. Non-ASCII label inside pin bundle verifies identically in Python and Node
    pins = copy.deepcopy(json.loads(Path(PIN_BUNDLE).read_text())["pins"])
    pins["measurements"][0]["label"] = "café-tdx"
    raw, pub = _ephemeral_sign(pins, 3, 1798475200.5)
    p = tmp_path / "utf8-pin.json"; p.write_bytes(raw)
    assert run_py("--json", "--verify-pins", "--signer-key", pub, p).returncode == 0
    assert run_node("--json", "--verify-pins", "--signer-key", pub, p).returncode == 0

    # 6. Duplicate JSON keys in outer bundle rejected in both Python and Node
    raw_s = Path(FIXTURES["phala_aci"]).read_text().replace('"model":', '"model":"x","model":', 1)
    pd = tmp_path / "dup-outer.json"; pd.write_text(raw_s)
    assert run_py("--json", pd).returncode == 1
    assert run_node("--json", pd).returncode == 1

    # 7. Node refuses --verify-quote with exit 2
    assert run_node("--verify-quote", PHALA_TDX).returncode == 2

def test_pin_bundle_duplicate_keys_rejected(tmp_path):
    text = Path(PIN_BUNDLE).read_text()
    assert '"seq": 1' in text
    dup = text.replace('"seq": 1', '"seq": 1, "seq": 1', 1)
    assert not all(verify.verify_pin_bundle(dup.encode(), signer_key_hex=TDX_PUB, min_seq=0).values())
    p = tmp_path / "dup-pin.json"; p.write_text(dup)
    assert run_py("--json", "--verify-pins", "--signer-key", TDX_PUB, p).returncode == 1
    assert run_node("--json", "--verify-pins", "--signer-key", TDX_PUB, p).returncode == 1

# ---- v0.5.0: native DCAP in both engines, differential oracle, TLS pin, key custody, --attestation ----

COLLATERAL = ROOT / "fixtures/phala-tdx-collateral-sample.json"
def _flip_hex(h):
    return ("0" if h[0] != "0" else "1") + h[1:]
def _dcap_cli_args():
    return ["--verify-quote", "--collateral", str(COLLATERAL), "--at-epoch", str(_tdx_bundle()["captured_at"])]
def test_native_dcap_real_fixture_python_and_node_identical_appraisal():
    py = json.loads(run_py("--json", *_dcap_cli_args(), PHALA_TDX).stdout)
    nd = json.loads(run_node("--json", *_dcap_cli_args(), PHALA_TDX).stdout)
    assert py == nd, (py, nd)
    assert py["verified"] is True and py["checks"]["dcap_quote"] is True
    a = py["appraisal"]
    assert a["quote_version"] == 4 and a["mr_config_id_version"] == "v3"
    assert a["tls_spki_sha256"] == _tdx_bundle()["report"]["attestation"]["evidence"]["downstream_tls_binding"]["spki_sha256"]
    d = a["dcap"]
    assert d["tcb_status"] == "UpToDate" and d["fmspc"] == "20A06F000000" and d["qe_status"] == "UpToDate" and d["tdx_module_id"] == "TDX_01"
    assert d["engine"] == "native" and "collateral_issue_date" in d and "collateral_next_update" in d
    assert run_py(*_dcap_cli_args(), PHALA_TDX).returncode == 0
    assert run_node(*_dcap_cli_args(), PHALA_TDX).returncode == 0

def test_node_verify_quote_cli_guards():
    assert run_node("--verify-quote", PHALA_TDX).returncode == 2
    assert run_node("--verify-quote", "--dcap-engine", "both", "--collateral", str(COLLATERAL), PHALA_TDX).returncode == 2
    assert run_node(*_dcap_cli_args(), PHALA_TDX).returncode == 0

@pytest.mark.skipif(_ilu.find_spec("dcap_qvl") is None, reason="dcap-qvl not installed")
def test_differential_oracle_both_passes_and_rejects_attacks():
    col_text = COLLATERAL.read_text()
    checks, appraisal = verify.verify_detailed(_tdx_bundle(), verify_quote=True, collateral_text=col_text, at_epoch=_tdx_bundle()["captured_at"], dcap_engine="both")
    assert all(checks.values()), checks
    assert appraisal["dcap"]["differential_oracle_agreed"] is True and appraisal["dcap"]["engine"] == "both"
    for _name, mutated, kw in verify._dcap_tamper_variants(_tdx_bundle(), col_text):
        for engine in ("native", "dcap-qvl", "both"):
            assert verify.verify(mutated, dcap_engine=engine, **kw)["dcap_quote"] is False, (engine, _name)

    # Documented differential finding: corrupting the embedded type-5 PCK cert chain inside
    # the quote while leaving collateral.pck_certificate_chain intact is caught by native
    # Python, native Node, and --dcap-engine both, whereas dcap-qvl falls back to the
    # collateral's pck_certificate_chain.
    corrupt_q = copy.deepcopy(_tdx_bundle())
    qb = _quote_bytes_of(corrupt_q)
    pos = qb.rfind(b"-----BEGIN CERTIFICATE-----")
    qb[pos + 40] ^= 0x01
    _set_quote(corrupt_q, qb)
    ep = corrupt_q["captured_at"]
    assert verify.verify(corrupt_q, verify_quote=True, collateral_text=col_text, at_epoch=ep, dcap_engine="native")["dcap_quote"] is False
    assert verify.verify(corrupt_q, verify_quote=True, collateral_text=col_text, at_epoch=ep, dcap_engine="both")["dcap_quote"] is False

def test_native_dcap_rejects_six_attacks_python_and_node():
    col_text = COLLATERAL.read_text()
    variants = list(verify._dcap_tamper_variants(_tdx_bundle(), col_text))
    assert len(variants) == 6
    for name, mutated, kw in variants:
        assert verify.verify(mutated, **kw)["dcap_quote"] is False, name
    # Node: replicate the same six mutations via CLI tmp files (except TCB Info, which needs collateral mutation)
    import tempfile, os
    with tempfile.TemporaryDirectory() as td:
        for name, mutated, kw in variants[:4] + variants[5:]:
            p = os.path.join(td, "m.json"); Path(p).write_text(json.dumps(mutated))
            r = run_node("--json", "--verify-quote", "--collateral", str(COLLATERAL), "--at-epoch", str(kw["at_epoch"]), p)
            assert r.returncode == 1 and json.loads(r.stdout)["checks"]["dcap_quote"] is False, name
        # TCB Info: mutated collateral
        name, mutated, kw = variants[4]
        col = json.loads(col_text); col["tcb_info"] = col["tcb_info"].replace('"UpToDate"', '"SWHardeningNeeded"', 1)
        cp = os.path.join(td, "col.json"); Path(cp).write_text(json.dumps(col))
        r = run_node("--json", "--verify-quote", "--collateral", cp, "--at-epoch", str(kw["at_epoch"]), PHALA_TDX)
        assert r.returncode == 1 and json.loads(r.stdout)["checks"]["dcap_quote"] is False, name

def test_pin_tls_spki_and_hostname():
    b = _tdx_bundle(); spki = b["report"]["attestation"]["evidence"]["downstream_tls_binding"]["spki_sha256"]
    assert verify.verify(copy.deepcopy(b), pin_tls_spki=spki)["pinned_tls_spki"] is True
    assert verify.verify(copy.deepcopy(b), pin_tls_spki=_flip_hex(spki))["pinned_tls_spki"] is False
    assert verify.verify(copy.deepcopy(b), pin_tls_spki=spki, hostname="evil.example.com")["pinned_tls_spki"] is False
    assert run_py("--json", "--pin-tls-spki", spki, PHALA_TDX).returncode == 0
    assert run_node("--json", "--pin-tls-spki", spki, PHALA_TDX).returncode == 0
    assert run_node("--json", "--pin-tls-spki", spki, "--hostname", "evil.example.com", PHALA_TDX).returncode == 1

def test_key_custody_tamper_fails():
    b = _tdx_bundle()
    for k in b["report"]["attestation"]["evidence"]["key_custody"]["keys"]:
        if k.get("role") == "receipt":
            k["public_key"] = _flip_hex(k["public_key"]); break
    assert verify.verify(b)["key_custody_consistent"] is False
    assert verify.verify(_tdx_bundle())["key_custody_consistent"] is True

def _synthetic_bound_receipt(tmp_path):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    att_b = _tdx_bundle()
    ks = copy.deepcopy(att_b["report"]["attestation"]["workload_keyset"])
    entry = next(k for k in ks["receipt_signing_keys"] if k.get("algo") == "ed25519")
    key_id = entry["key_id"]; entry["public_key"] = pub
    digest = "sha256:" + hashlib.sha256(verify.canonical_json(ks)).hexdigest()
    att_b["report"]["attestation"]["workload_keyset"] = ks
    att_b["report"]["workload_keyset_digest"] = digest
    # Re-bind the synthetic attestation to the new digest/key: patch quote
    # report_data (offset 48+520), evidence quote_report_data, and key custody.
    _exp = hashlib.sha256(verify.canonical_json({"keyset_digest": digest, "nonce": att_b["nonce"], "purpose": "aci.report_data.v1"})).hexdigest() + "00" * 32
    _ev = att_b["report"]["attestation"]["evidence"]
    _q = bytearray(bytes.fromhex(_ev["quote"].removeprefix("0x"))); _q[568:632] = bytes.fromhex(_exp); _ev["quote"] = "0x" + bytes(_q).hex()
    _ev["quote_report_data"] = _exp
    att_b["report"]["attestation"]["report_data"] = _exp[:64]
    for _k in _ev["key_custody"]["keys"]:
        if _k.get("role") == "receipt": _k["public_key"] = pub
    wid = "sha256:" + "00" * 32
    resp = b"hello"; events = [{"type": "response.returned", "wire_hash": "sha256:" + hashlib.sha256(resp).hexdigest()}, {"type": "upstream.verified", "result": "verified"}]
    receipt = {"api_version": "aci/1", "receipt_id": "rcpt-synth", "workload_id": wid, "workload_keyset_digest": digest, "event_log": events, "signature": {"algo": "ed25519", "key_id": key_id, "value": ""}}
    receipt["signature"]["value"] = priv.sign(verify.canonical_signing_bytes(receipt)).hex()
    bundle = {"attestation": {"workload_id": wid, "workload_keyset_digest": digest, "workload_keyset": ks, "receipt_signing_keys": [{"key_id": key_id, "algo": "ed25519", "public_key": pub}]}, "receipt": receipt, "response_bytes_b64": base64.b64encode(resp).decode()}
    return bundle, att_b

def test_attestation_mismatched_sample_fails_closed():
    r = run_py("--json", "--attestation", PHALA_TDX, FIXTURES["phala_aci"])
    assert r.returncode == 1 and json.loads(r.stdout)["checks"]["receipt_bound_to_attestation"] is False
    r = run_node("--json", "--attestation", "fixtures/phala-tdx-attestation-sample.json", "sample-receipt.json")
    assert r.returncode == 1 and json.loads(r.stdout)["checks"]["receipt_bound_to_attestation"] is False

def test_attestation_positive_synthetic_bound(tmp_path):
    bundle, att_b = _synthetic_bound_receipt(tmp_path)
    checks, _ = verify.verify_detailed(bundle, attestation_bundle=att_b)
    assert checks["receipt_bound_to_attestation"] is True and checks["attestation_verified"] is True, checks
    rp = tmp_path / "r.json"; rp.write_text(json.dumps(bundle))
    ap = tmp_path / "a.json"; ap.write_text(json.dumps(att_b))
    assert run_py("--json", "--attestation", ap, rp).returncode == 0
    assert run_node("--json", "--attestation", str(ap), str(rp)).returncode == 0
