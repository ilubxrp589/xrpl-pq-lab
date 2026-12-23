#!/usr/bin/env python3
"""gpu_drill.py: the two slow proofs, made on an NVIDIA GPU and on the processor from the same input, and GPU-made ones used
for real: G, the receipt of a ConfidentialMPTMigrate; W, the seed proof of a QuantumRecover. On private networks of OUR merge
of XRPLF's public branches, built for our own program IDs, NOT AlphaNet's build.

    gpu_drill.py --net G|W --dir <drill dir> --servers <xrpld builds and provers> --r0home <RISC0_HOME>

G. The provers are gpu-prover built twice, `migrate-prove-gpu` (feature `cuda`: RISC Zero's own GPU prover) and
`migrate-prove-cpu`; they differ in nothing else. Expected, written before the run:

  all runs   the same input gives a receipt of 223,290 bytes that the processor build accepts, and refuses with one bit changed
  G1         the issuer's key moves to a lattice key: tesSUCCESS
  G2         the holder's Migrate with a GPU-made receipt, one byte changed: tecBAD_PROOF. This uses the holder's sequence, so
  G3         the holder's Migrate needs a new receipt, made on the GPU: tesSUCCESS
  G4         the issuer claws back the 300, now in the lattice form: tesSUCCESS

W. XRPLF's own seed prover (crates/recover/prover), its source unchanged, built with RISC Zero's processor prover
(`recover-prove-cpu`) and with its CUDA prover (`recover-prove-gpu`): only the build command differs. `recover-prove-half` has
one call added, for pieces of 2^19 cycles. Expected, written before the run:

  secp256k1  a proof from a secp256k1 seed fits the 10 GB card as it is
  ed25519    a proof from an Ed25519 seed does not (it takes twice as long on the processor, so its piece is likely full-size,
             which net G's first try could not fit); in half-size pieces it does
  all proofs our engine accepts each on the validated ledger, and refuses it with one byte changed
  R1         a QuantumRecover with a GPU-made proof, one byte changed: tecBAD_PROOF
  R2, R3     the secp256k1 account is recovered with a GPU-made proof, then pays, signed by its new key: tesSUCCESS
  R4, R5     the same for the Ed25519 account

How much faster the GPU is was not predicted: RISC Zero's pages gave no figure for this card.
The card's memory, temperature, power and load are read once a second; a prover is stopped at 72 degrees.
"""
import json, os, secrets, subprocess, threading, time

import clawback_drill as cd
import keymoves_drill as km
from clawback_drill import CAN_CLAWBACK, CAN_CONF, CAN_LOCK, CAN_TRANSFER, tec
from keymoves_drill import Acct, Driver, NOT_AM, OUR_IDS, account_id, need
from overlay_drill import OKP

cd.ROWS.clear()
cd.ROWS.update({
    "G1": ("the issuer's key moves to a lattice key", OKP),
    "G2": ("the holder's Migrate, a GPU-made receipt with one byte changed", tec("tecBAD_PROOF")),
    "G3": ("the holder's Migrate, a GPU-made receipt", OKP),
    "G4": ("the issuer claws back the 300, in the lattice form", OKP),
})
cd.ROWS.update({
    "R1": ("A recovers S (secp256k1), a GPU-made seed proof with one byte changed", tec("tecBAD_PROOF")),
    "R2": ("A recovers S (secp256k1), a GPU-made seed proof", OKP),
    "R3": ("S pays, signed by its new key A", cd.OKA),
    "R4": ("A recovers E (Ed25519), a GPU-made seed proof", OKP),
    "R5": ("E pays, signed by its new key A", cd.OKA),
})
cd.od.ROWS.update(cd.ROWS)
cd.RULES.clear()
cd.RULES["receipts"] = "each run gives a receipt of 223,290 bytes that the processor build accepts, and refuses with one bit changed"
# (the run, the prover, the card by its place on the PCI bus)
MAIN, OTHER = "1", "0"
SAME_INPUT = [("gpu-1", MAIN), ("gpu-2", MAIN), ("gpu-3", MAIN)]
HOTTEST = 72


class Card:
    """One line a second from nvidia-smi while a prover runs."""
    def __init__(self, index):
        self.rows, self.hot = [], False
        self.p = subprocess.Popen(["nvidia-smi", "-i", index, "--query-gpu=memory.used,temperature.gpu,power.draw,utilization.gpu",
                                   "--format=csv,noheader,nounits", "-lms", "1000"], stdout=subprocess.PIPE, text=True)
        self.t = threading.Thread(target=self.read, daemon=True)
        self.t.start()

    def read(self):
        for line in self.p.stdout:
            try:
                r = [float(x) for x in line.split(",")]
            except ValueError:
                continue
            self.rows.append(r)
            self.hot |= r[1] >= HOTTEST

    def close(self):
        self.p.terminate()
        self.p.wait()
        self.t.join(5)
        if not self.rows:
            return {}
        c = list(zip(*self.rows))
        return {"samples": len(self.rows), "most_memory_mib": max(c[0]), "hottest_c": max(c[1]), "most_power_w": max(c[2]),
                "mean_power_w": round(sum(c[2]) / len(c[2]), 1), "mean_load_percent": round(sum(c[3]) / len(c[3]), 1)}


def surroundings(d):
    env = dict(os.environ, RISC0_HOME=d.a.r0home, PATH=d.a.r0path + ":" + os.environ["PATH"])
    env.pop("RISC0_DEV_MODE", None)
    return env


def measured(d, name, args, card=None, po2=None):
    """One run of a prover. Its figures and what it printed, or None when it failed (on a GPU, most likely: too little memory
    on the card)."""
    env = surroundings(d)
    r = {"run": name, "card": None, "po2": po2}
    if card:
        env.update(CUDA_DEVICE_ORDER="PCI_BUS_ID", CUDA_VISIBLE_DEVICES=card)
        r["card"] = subprocess.run(["nvidia-smi", "-i", card, "--query-gpu=name", "--format=csv,noheader"],
                                   capture_output=True, text=True).stdout.strip()
    need(km.disk_free_gb(d.a.dir) >= 26 and km.mem_free_gb() >= 16, "26 GB of disk and 16 GB of memory before a proof")
    args = ["nice", "-n", "10", *args]
    log = os.path.join(d.out, f"prover-{name}{f'-po2-{po2}' if po2 else ''}.log")   # one file a try
    watch = Card(card) if card else None
    t0, low = time.time(), 999.0
    with open(log, "w") as f:
        p = subprocess.Popen(args, stdout=f, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, env=env)
    d.log(f"   {name}: {r['card'] or 'the processor'}{f', po2 {po2}' if po2 else ''}, prover PID {p.pid}")
    try:
        while p.poll() is None:
            low = min(low, km.mem_free_gb())
            need(low >= 8, "the prover: memory under 8 GB")
            need(time.time() - t0 < 5 * 3600, "the prover: over 5 hours")
            need(not (watch and watch.hot), f"the card reached {HOTTEST} degrees")
            d.check_abort()
            time.sleep(1)
    finally:
        if p.poll() is None:
            p.kill()
            p.wait()
        if watch:
            r["card_readings"] = watch.close()
    r.update(wall_seconds=round(time.time() - t0, 1), lowest_memory_available_gb=round(low, 1), exit=p.returncode)
    text = open(log).read()
    if p.returncode:
        r["error"] = text.strip().replace(os.path.dirname(d.a.r0home), "~")[:600]
        d.log(f"   {name}: FAILED {r}")
        d.notes.setdefault("failed_runs", []).append(r)
        d.save()
        return None
    return r, text


def run(d, name, inp, card=None, po2=None):
    """One receipt of a ConfidentialMPTMigrate."""
    out = d.work_file(f"receipt-{name}")
    got = measured(d, name, [os.path.join(d.a.servers, "migrate-prove-gpu" if card else "migrate-prove-cpu"), "prove", inp, out,
                             *([str(po2)] if po2 else [])], card, po2)
    if not got:
        return None
    r, text = got
    r["prover"] = json.loads(text.strip().splitlines()[-1])
    v = subprocess.run([os.path.join(d.a.servers, "migrate-prove-cpu"), "verify", out], capture_output=True, text=True,
                       env=surroundings(d))
    need(v.returncode == 0, f"{name}: the processor build refuses it: {v.stderr[-200:]}")
    r["checked_by_the_processor_build"] = json.loads(v.stdout)
    d.log(f"   {name}: {r}")
    d.notes.setdefault("proofs", []).append(r)
    d.save()
    r["out"] = out
    return r


def kept(r):
    """The receipt's path, out of the record."""
    return r.pop("out")


def run_G(d):
    I, H, P = (d.name(Acct(d.ref, "secp256k1"), n) for n in ("I (issuer)", "H (holder)", "P (pace)"))
    net = d.net
    d.fund([I, H, P], drops=1_000_000_000)
    d.traffic(P)
    T = d.token(I, CAN_LOCK | CAN_TRANSFER | CAN_CLAWBACK | CAN_CONF)
    x_h = secrets.randbelow(2 ** 250) + 1
    d.ec_key(T)
    d.setup("H authorizes", d.tx("MPTokenAuthorize", H, MPTokenIssuanceID=T["iss"]))
    d.setup("the issuer pays H 300", d.pay(T, H, 300))
    drv, seq = Driver(d.a.driver), net.seq(H.address)
    try:
        hpub = drv(f"P {x_h:064x}")
        proof = drv(f"S {drv(f'C {account_id(H.address).hex()} {T['iss']} {seq}')}")
        r = secrets.randbelow(2 ** 250) + 1
        hct, ict = drv(f"E 300 {hpub} {r:064x}"), drv(f"E 300 {T['ipub']} {r:064x}")
    finally:
        drv.close()
    d.setup("EC Convert H 300", d.tx("ConfidentialMPTConvert", H, fee=d.base_fee * 10, MPTokenIssuanceID=T["iss"],
                                     MPTAmount="300", HolderEncryptionKey=hpub, HolderEncryptedAmount=hct,
                                     IssuerEncryptedAmount=ict, BlindingFactor=f"{r:064X}", ZKProof=proof, Sequence=seq))
    staged = ["ConfidentialTransferLattice", "ConfidentialMPTMigration"]
    net.vote(staged)
    d.log("   voted: " + ", ".join(staged))
    need(d.wait_enabled(staged), "the vote did not enable them")
    isecret, _ = d.key()
    T["keys"][I.label] = isecret
    d.one("G1", d.lattice("lattice-issuer-key", I, "MPTokenIssuanceSet", isecret, MPTokenIssuanceID=T["iss"]))
    hsecret, _ = d.key()

    def witness():
        inp = d.work_file("input")
        w = d.ref(["migrate-witness", json.dumps(d.fill({"TransactionType": "ConfidentialMPTMigrate", "MPTokenIssuanceID":
                                                         T["iss"]}, H, fee=350)), json.dumps(d.validated(T, H)),
                   json.dumps(d.node("validated", mpt_issuance=T["iss"])), "--out", inp],
                  stdin=json.dumps({"lattice_secret": hsecret, "ec_secret": f"{x_h:064x}", "spending": 0, "inbox": 300}))
        return inp, w

    def migrate(w, receipt):
        t = dict(w["tx_json"], LastLedgerSequence=net.current() + 20)
        t.pop("ZKProof", None)
        return d.ref(["migrate-sign", H.kt, json.dumps(t), "--receipt", receipt, "--register-proof", w["register_proof"],
                      "--mptoken", json.dumps(d.validated(T, H)), "--issuance",
                      json.dumps(d.node("validated", mpt_issuance=T["iss"]))], stdin=H.seed)

    d.log("   ready; waiting for prove-go")   # the provers may still be building
    while not os.path.exists(os.path.join(d.a.dir, "prove-go")):
        d.check_abort()
        time.sleep(3)
    ids = [subprocess.run([os.path.join(d.a.servers, f"migrate-prove-{k}"), "image-id"], capture_output=True, text=True).stdout.strip()
           for k in ("cpu", "gpu")]
    d.notes["program_id"] = ids[0]
    need(ids[0] == ids[1] and ids[0] in OUR_IDS, f"the program IDs: {ids}")
    first, w = witness()
    env = dict(os.environ, RISC0_HOME=d.a.r0home, PATH=d.a.r0path + ":" + os.environ["PATH"])
    c = subprocess.run([os.path.join(d.a.servers, "migrate-prove-cpu"), "cycles", first], capture_output=True, text=True, env=env)
    need(c.returncode == 0, f"the program does not accept the input: {c.stderr[-200:]}")
    d.notes["program_run"] = json.loads(c.stdout)
    d.log(f"   the input is made; the program alone, not proved: {d.notes['program_run']}")
    po2, made = None, []
    for name, card in SAME_INPUT:
        for p in ([None, 19, 18] if not made else [po2]):   # smaller segments ask less of the card's memory
            got = run(d, name, first, card, p)
            if got:
                po2 = p
                made.append(kept(got))
                break
        need(got, "the card made no receipt in any size")
    changed = d.work_file("changed")
    b = bytearray(open(made[0], "rb").read())
    b[1000] ^= 1
    with open(changed, "wb") as f:
        f.write(b)
    d.one("G2", migrate(w, changed))
    second, w = witness()   # H's sequence moved
    got = run(d, "gpu-4, for the real move", second, MAIN, po2)
    need(got, "no receipt for the real move")
    d.one("G3", migrate(w, kept(got)))
    T["keys"][H.label] = hsecret
    T["ec"] = False
    d.one("G4", d.claw(T, H))
    d.notes["at_the_end"] = {k: v for k, v in d.node("validated", mpt_issuance=T["iss"]).items() if "Outstanding" in k}
    d.save()
    got = run(d, "the other card", first, OTHER, po2)   # more memory, less power; a failure here is only recorded
    if got:
        kept(got)
    got = run(d, "processor", first)
    need(got, "no receipt from the processor")
    kept(got)
    T["drv"].close()


def run_W(d):
    A, S, E, P = (d.name(Acct(d.ref, kt), n) for kt, n in (("dilithium", "A (the new key)"), ("secp256k1", "S (secp256k1)"),
                                                          ("ed25519", "E (Ed25519)"), ("dilithium", "P (pace)")))
    d.fund([A, S, E, P], drops=1_000_000_000)
    d.traffic(P)
    t_changed, t_s, t_e = d.tickets(A, 3)
    d.net.vote(["QuantumSunset"])
    d.log("   voted: QuantumSunset")
    need(d.wait_enabled(["QuantumSunset"]), "the vote did not enable it")
    d.log("   ready; waiting for prove-go")
    while not os.path.exists(os.path.join(d.a.dir, "prove-go")):
        d.check_abort()
        time.sleep(3)
    ids = [subprocess.run([os.path.join(d.a.servers, f"recover-prove-{k}"), "image-id"], capture_output=True, text=True).stdout.strip()
           for k in ("cpu", "gpu", "half")]
    d.notes["program_id"] = ids[0]
    need(len(set(ids)) == 1 and ids[0] in OUR_IDS, f"the program IDs: {ids}")

    def seed_proof(name, who, ticket, card=None, half=False):
        out, sf = d.work_file("proof"), d.work_file("seed", who.seed + "\n")
        exe = os.path.join(d.a.servers, "recover-prove-half" if half else "recover-prove-gpu" if card else "recover-prove-cpu")
        try:
            got = measured(d, name, [exe, "--seed-file", sf, "--key-type", who.kt, "--owner", who.address, "--account", A.address,
                                     "--sequence", str(ticket), "--network-id", str(d.nid), "--out", out],
                           card, 19 if half else None)
        finally:
            subprocess.run(["shred", "-u", sf])
        if not got:
            return None
        r, text = got
        said = dict(line.split("=", 1) for line in text.splitlines() if "=" in line)
        need(said["image_id"] == ids[0] and said["kind"] == "succinct", f"{name}: {said.get('image_id')} {said.get('kind')}")
        r["prover"] = {"backend": "cuda" if card else "processor", "seconds": round(float(said["prove_seconds"]), 1),
                       "receipt_bytes": int(said["receipt_bytes"])}
        r["our_engine"] = [str(asked(recover(who, x, ticket)).get("predicted"))[:60] for x in (out, changed(out))]
        need(r["our_engine"][0].startswith("code:tesSUCCESS") and r["our_engine"][1].startswith("code:tecBAD_PROOF"),
             f"{name}: our engine says {r['our_engine']}")
        d.log(f"   {name}: {r}")
        d.notes.setdefault("proofs", []).append(r)
        d.save()
        return out

    def changed(path):
        b = bytearray(open(path, "rb").read())
        b[1000] ^= 1
        p = d.work_file("changed")
        with open(p, "wb") as f:
            f.write(b)
        return p

    def recover(who, proof, ticket):
        return d.ref(["recover-sign", A.kt, json.dumps(d.fill({"Owner": who.address}, A, fee=d.reserve_inc, ticket=ticket)),
                      "--proof", proof], stdin=A.seed)

    def asked(signed):
        # the engine without the overlay: that one keeps each transaction it is shown as a pending one
        return d.alone.check(signed["tx_blob"].upper(), "a proof", ["validated"]).get("validated") or {}

    made = {}
    for who, ticket in ((S, t_s), (E, t_e)):
        half = False
        for n in (1, 2, 3):
            got = seed_proof(f"{who.kt} gpu-{n}", who, ticket, MAIN, half)
            if not got and n == 1:   # the card's memory: half-size pieces
                half = True
                got = seed_proof(f"{who.kt} gpu-{n}", who, ticket, MAIN, half)
            need(got, "no proof from the card")
            made.setdefault(who.kt, got)
        need(seed_proof(f"{who.kt} the other card", who, ticket, OTHER) or seed_proof(f"{who.kt} the other card", who, ticket, OTHER,
                                                                                    True), "no proof from the other card")
        need(seed_proof(f"{who.kt} processor", who, ticket), "no proof from the processor")
    # A proof is for one ticket: the changed one gets its own, and a failed transaction uses it.
    d.one("R1", recover(S, changed(seed_proof("secp256k1 gpu, for R1", S, t_changed, MAIN)), t_changed))
    pay = lambda who: d.tx("Payment", who, key=A, Destination=P.address, Amount="1000000")  # noqa: E731
    for who, ticket, r, then in ((S, t_s, "R2", "R3"), (E, t_e, "R4", "R5")):
        d.one(r, recover(who, made[who.kt], ticket))
        d.notes.setdefault("after", {})[who.label] = d.root(who.address)
        need(d.root(who.address)["RegularKey"] == A.address, f"{who.label}: its RegularKey is A")
        d.one(then, pay(who))
    d.save()


cd.NETS.clear()
cd.NETS["G"] = ("xrpld-compose-1221-ourids", 16650, cd.NO_LT, [*NOT_AM, "ConfidentialTransferLattice"],
                "pq_mempool_check_ov_lab", ["--lab-image-ids", ",".join(OUR_IDS)])
cd.WHAT["G"], cd.EXPECTED_ROWS["G"], cd.RUNS["G"] = "a migration's receipt made on a GPU", 4, run_G
cd.NETS["W"] = ("xrpld-compose-1221-ourids", 16700, cd.AM, NOT_AM, "pq_mempool_check_ov_lab", ["--lab-image-ids", ",".join(OUR_IDS)])
cd.WHAT["W"], cd.EXPECTED_ROWS["W"], cd.RUNS["W"] = "a seed proof made on a GPU", 5, run_W

if __name__ == "__main__":
    cd.main()
