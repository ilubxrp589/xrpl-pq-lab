#!/usr/bin/env python3
"""UOV validator keys for the private network (uov.sh): three validators whose signing keys are UOV, each with a
validator token that carries its UOV manifest, made by the SDK's pq_referee (branch pq/algorithms) and checked here.

    python3 -I uov_keys.py <pq_referee> <keys dir>

  n1  a UOV master key and a UOV signing key: the validator is named by its master key's 33-byte F2 reference, its
      identity on AlphaNet's rules (93,474-byte manifest)
  n2  an Ed25519 master key and a UOV signing key (46,841-byte manifest)
  n3  a secp256k1 master key and a UOV signing key (46,847-46,849-byte manifest)

Every seed is a fresh random family seed from `pq_referee uov-keygen`; a classic master takes the same kind of seed
(`keys-as <seed> ed25519|secp256k1`). `uov-manifest` signs the manifest. xrpld's [validator_token] is base64 of
{"manifest": base64, "validation_secret_key": hex} (Manifest.cpp:398-438 of xrplf/alphanet-uov-falcon @8b755aec22);
for a UOV signing key (with [validator_ephemeral_key_type] uov) the secret is the 32-byte UOV seed, SHA-512Half of the
family seed's 16 bytes (ValidatorKeys.cpp:109-158; seedFromFamilySeed, PQPublicKey.cpp:609-613). pq_referee prints only
the seed's SHA-256, so it is derived here and checked against that.

Writes, in the keys dir (mode 700, never published): keys.json (seeds and tokens), and the public files public.json and
manifests.hex (one manifest per line, what the listener's --manifests reads).
"""
import base64
import hashlib
import json
import os
import subprocess
import sys

REF, KEYS = sys.argv[1], sys.argv[2]
B58 = "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz"


def ref(*args):
    out = subprocess.run([REF, *args], check=True, capture_output=True, text=True).stdout
    return json.loads(out)


def b58decode(s):
    n = 0
    for c in s:
        n = n * 58 + B58.index(c)
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return b"\0" * (len(s) - len(s.lstrip(B58[0]))) + raw


def entropy_of(seed):
    raw = b58decode(seed)
    assert len(raw) == 21 and raw[0] == 0x21, "a family seed: 0x21, 16 bytes, checksum"
    assert hashlib.sha256(hashlib.sha256(raw[:17]).digest()).digest()[:4] == raw[17:], "checksum"
    return raw[1:17]


os.makedirs(KEYS, mode=0o700, exist_ok=True)
os.chmod(KEYS, 0o700)
validators, public = [], []
for name, master_type in (("n1", "uov"), ("n2", "ed25519"), ("n3", "secp256k1")):
    master_seed, signing_seed = ref("uov-keygen")["seed"], ref("uov-keygen")["seed"]
    signing = ref("uov-derive", signing_seed)
    if master_type == "uov":
        m = ref("uov-derive", master_seed)
        master = {"name": m["validator_reference"], "config": m["validator_reference"], "key_form_sha256": m["key_form_sha256"]}
    else:
        m = ref("keys-as", master_seed, master_type)
        master = {"name": m["public_key"], "config": m["node_public"], "address": m["address"]}
    man = ref("uov-manifest", master_seed, master_type, signing_seed, "1")
    assert man["verify"], man["verify"]   # the SDK verified both signatures
    assert man["master_key_name"] == master["name"], (man["master_key_name"], master["name"])
    assert man["signing_key_name"] == signing["validator_reference"]
    secret = hashlib.sha512(entropy_of(signing_seed)).digest()[:32]
    assert hashlib.sha256(secret).hexdigest().upper() == signing["private_key_sha256"], "the 32-byte UOV seed"
    manifest = bytes.fromhex(man["manifest"])
    token = base64.b64encode(json.dumps({
        "manifest": base64.b64encode(manifest).decode(),
        "validation_secret_key": secret.hex().upper(),
    }, separators=(",", ":")).encode()).decode()
    pub = {
        "name": name, "master_type": master_type, "master_name": master["name"], "master_config": master["config"],
        "master_account": man["master_account"], "signing_reference": signing["validator_reference"],
        "signing_key_form_sha256": signing["key_form_sha256"], "manifest_len": man["manifest_len"],
        "manifest_sha256": man["manifest_sha256"], "fee_at_base_10": man["fee_at_base_10"],
        "master_entry_index": man["master_entry_index"], "signing_entry_index": man["signing_entry_index"],
    }
    public.append(pub)
    validators.append(dict(pub, master_seed=master_seed, signing_seed=signing_seed, token=token, manifest=man["manifest"]))
    print(f"{name}: {master_type} master {master['name'][:12]}…, UOV signing key {signing['validator_reference'][:12]}…, "
          f"manifest {man['manifest_len']} bytes, account {man['master_account']}, token {len(token)} characters")

with open(os.path.join(KEYS, "keys.json"), "w") as f:
    json.dump(validators, f)
os.chmod(os.path.join(KEYS, "keys.json"), 0o600)
json.dump(public, open(os.path.join(KEYS, "public.json"), "w"), indent=1)
with open(os.path.join(KEYS, "manifests.hex"), "w") as f:
    f.write("".join(v["manifest"] + "\n" for v in validators))
print("pq_referee", REF, "sha256", hashlib.sha256(open(REF, "rb").read()).hexdigest()[:16] + "…")
