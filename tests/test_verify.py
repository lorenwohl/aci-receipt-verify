import base64, copy, hashlib, json, subprocess, sys
from pathlib import Path
import pytest
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import verify

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = {"phala_aci": ROOT / "sample-receipt.json", "near_ai": ROOT / "fixtures/near-ai-sample.json",
            "near_ai_provider_tee": ROOT / "fixtures/near-ai-provider-tee-sample.json",
            "dstack_compose": ROOT / "fixtures/dstack-compose-sample.json"}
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
    assert "PASS" in r.stdout and r.stdout.count("NOT VERIFIED") == 9

def test_demo_tamper_node():
    r = subprocess.run(["node", str(ROOT / "verify.mjs"), "--demo-tamper"], capture_output=True, text=True, cwd=ROOT)
    assert r.returncode == 0, r.stdout + r.stderr
    assert r.stdout.count("NOT VERIFIED") == 9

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
