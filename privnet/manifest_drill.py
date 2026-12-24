#!/usr/bin/env python3
"""manifest_drill.py: validators' manifests put into the ledger (`OnChainManifests`), for an engine to apply again.

    manifest_drill.py <xrpld> <folder with keymoves-am.txt> <out.json.gz> [port] [seed] [steps]

One server alone (`lone.py`). Accounts whose master keys (Ed25519 and secp256k1) sign manifests: first ones, newer and older ones, with a domain,
with the same signing key as before or as somebody else's, and revocations; between them payments that need the account's sequence.
"""
import random
import sys

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from lone import SHA, Account, close, drill, rpc, send, vl

XRPLD, HERE, OUT = sys.argv[1:4]
PORT = int(sys.argv[4]) if len(sys.argv) > 4 else 31000
SEED = int(sys.argv[5]) if len(sys.argv) > 5 else 1
STEPS = int(sys.argv[6]) if len(sys.argv) > 6 else 120
R = random.Random(SEED)
NET, REVOKED = 24199, 2**32 - 1
ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


def field(t, f, b):
    return (bytes([t << 4 | f]) if t < 16 and f < 16 else bytes([t << 4, f]) if t < 16 else bytes([f, t]) if f < 16 else bytes([0, t, f])) + b


class Key:
    """A key made of a random number: what signs a manifest."""
    def __init__(self, kind, raw):
        self.kind, self.raw = kind, raw
        if kind == "ed25519":
            self.k = Ed25519PrivateKey.from_private_bytes(raw)
            from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
            self.public = b"\xed" + self.k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        else:
            from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
            self.k = ec.derive_private_key(int.from_bytes(raw, "big"), ec.SECP256K1())
            self.public = self.k.public_key().public_bytes(Encoding.X962, PublicFormat.CompressedPoint)

    def sign(self, m):
        if self.kind == "ed25519":
            return self.k.sign(m)
        r, s = utils.decode_dss_signature(self.k.sign(SHA(m), ec.ECDSA(utils.Prehashed(hashes.SHA256()))))
        return utils.encode_dss_signature(r, min(s, ORDER - s))


def master(a):
    """The account's own key pair."""
    raw = SHA(bytes.fromhex(rpc("wallet_propose", seed=a.seed, key_type="ed25519")["master_seed_hex"]))
    return Key("ed25519", raw)


def manifest(top, signing, n, domain=None):
    body = field(2, 4, n.to_bytes(4, "big")) + field(7, 1, vl(top.public))
    rest = field(7, 7, vl(domain)) if domain else b""
    own = field(7, 3, vl(signing.public)) if signing else b""
    data = b"MAN\0" + body + own + rest
    return body + own + (field(7, 6, vl(signing.sign(data))) if signing else b"") + rest + field(7, 18, vl(top.sign(data)))


def put(a, m):
    fee = 10 * (100 + 10 * len(m))
    tx = (field(1, 2, (253).to_bytes(2, "big")) + field(2, 1, NET.to_bytes(4, "big")) + field(2, 4, bytes(4)) + field(6, 8, (1 << 62 | fee).to_bytes(8, "big"))
          + field(7, 3, b"\0") + field(7, 4, b"\0") + field(8, 1, vl(a.id)) + field(14, 240, m + b"\xe1"))
    return rpc("submit", tx_blob=tx.hex().upper())


def run():
    close()
    M = Account("genesis")
    people = [Account(f"validator {n} of {SEED}", "ed25519") for n in range(6)]
    for x in people:
        send("Payment", M, Destination=x.address, Amount="900000000")
    close()
    state = {x.address: [0, None] for x in people}
    keys = [Key(R.choice(("ed25519", "secp256k1")), R.randbytes(32)) for _ in range(12)]
    told = {}
    for _ in range(STEPS):
        a = R.choice(people)
        if R.random() < 0.3:
            send(R.choice(("AccountSet", "TicketCreate", "DIDSet")), a, None) if R.random() < 0.3 else send("Payment", a, None, Destination=R.choice([p for p in people if p is not a]).address, Amount=str(R.randrange(1, 10**6)))
        else:
            n, _ = state[a.address]
            n = R.choice((n + 1, n + 1, n + 7, n, max(1, n - 1)))
            end = R.random() < 0.015
            signing = None if end else R.choice(keys)
            r = put(a, manifest(master(a), signing, REVOKED if end else n, R.choice((None, None, b"validator.example"))))
            k = r.get("engine_result") or str(r.get("error_exception"))[:120]
            told[k] = told.get(k, 0) + 1
            if k == "tesSUCCESS":
                state[a.address] = [n, signing]
        if R.random() < 0.6:
            close()
        if R.random() < 0.01:
            close(260)
            send("AccountDelete", a, None, Destination=M.address, Fee=2_000_000)
            close()
    close(2)
    print(told)


if __name__ == "__main__":
    drill(XRPLD, HERE, OUT, PORT, run)
