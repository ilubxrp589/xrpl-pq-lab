#!/usr/bin/env python3
"""The rotation and the revocation uov-learn.sh makes on the live private network, from the keys uov_keys.py made:
  n2  a new UOV signing key and its manifest at sequence 2, signed by n2's Ed25519 master (pq_referee uov-keygen,
      uov-manifest), and the validator token that carries it (as uov_keys.py builds one);
  n3  the revocation of n3's secp256k1 master key: sequence 2^32-1, no signing key (pq_referee uov-revoke).

    python3 -I uov_rotate.py <pq_referee> <keys dir>

Writes, in the keys dir (mode 700, never published): rotation.json (the new seed and token, mode 600) and the public
rotation-public.json (n2's new manifest and reference, n3's revocation).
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
    return json.loads(subprocess.run([REF, *args], check=True, capture_output=True, text=True).stdout)


def entropy_of(seed):
    n = 0
    for c in seed:
        n = n * 58 + B58.index(c)
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    raw = b"\0" * (len(seed) - len(seed.lstrip(B58[0]))) + raw
    assert len(raw) == 21 and raw[0] == 0x21
    assert hashlib.sha256(hashlib.sha256(raw[:17]).digest()).digest()[:4] == raw[17:]
    return raw[1:17]


keys = {v["name"]: v for v in json.load(open(os.path.join(KEYS, "keys.json")))}
n2, n3 = keys["n2"], keys["n3"]
seed = ref("uov-keygen")["seed"]
signing = ref("uov-derive", seed)
man = ref("uov-manifest", n2["master_seed"], n2["master_type"], seed, "2")
assert man["verify"] and man["master_key_name"] == n2["master_name"] and man["signing_key_name"] == signing["validator_reference"]
secret = hashlib.sha512(entropy_of(seed)).digest()[:32]
assert hashlib.sha256(secret).hexdigest().upper() == signing["private_key_sha256"]
token = base64.b64encode(json.dumps({"manifest": base64.b64encode(bytes.fromhex(man["manifest"])).decode(),
                                     "validation_secret_key": secret.hex().upper()}, separators=(",", ":")).encode()).decode()
rev = ref("uov-revoke", n3["master_seed"], n3["master_type"])
assert rev["verify"] and rev["master_key_name"] == n3["master_name"], rev
public = {
    "n2_rotation": {"sequence": 2, "master_name": n2["master_name"], "old_signing_reference": n2["signing_reference"],
                    "signing_reference": signing["validator_reference"], "manifest": man["manifest"],
                    "manifest_len": man["manifest_len"], "manifest_sha256": man["manifest_sha256"],
                    "fee_at_base_10": man["fee_at_base_10"], "master_entry_index": man["master_entry_index"],
                    "signing_entry_index": man["signing_entry_index"]},
    "n3_revocation": {"sequence": 4294967295, "master_name": n3["master_name"], "manifest": rev["manifest"],
                      "manifest_len": rev["manifest_len"], "manifest_sha256": rev["manifest_sha256"],
                      "master_entry_index": rev["master_entry_index"]},
}
path = os.path.join(KEYS, "rotation.json")
with open(path, "w") as f:
    json.dump({"n2_signing_seed": seed, "n2_token": token}, f)
os.chmod(path, 0o600)
json.dump(public, open(os.path.join(KEYS, "rotation-public.json"), "w"), indent=1)
print(f"n2: a new UOV signing key {signing['validator_reference'][:12]}… (was {n2['signing_reference'][:12]}…), manifest "
      f"sequence 2, {man['manifest_len']} bytes, token {len(token)} characters")
print(f"n3: the revocation of {n3['master_name'][:12]}…, {rev['manifest_len']} bytes")
