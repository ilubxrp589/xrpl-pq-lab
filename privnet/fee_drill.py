#!/usr/bin/env python3
"""fee_drill.py: a vote that changes the fees, the reserves and the limits of code (`SetFee` with `SmartEscrow` on), for an engine to apply
again.

    fee_drill.py <xrpld> <folder with keymoves-am.txt> <out.json.gz> [port] [seed]

One server alone (`lone.py`) whose configuration asks for other fees than its first ledger has: it votes with itself, and the change is in the
ledger after the 256th. Payments, checks and escrows go on before and after, some from accounts that the new reserve leaves short.
"""
import random
import sys

from lone import Account, clock, close, drill, restart, send

XRPLD, HERE, OUT = sys.argv[1:4]
PORT = int(sys.argv[4]) if len(sys.argv) > 4 else 31000
SEED = int(sys.argv[5]) if len(sys.argv) > 5 else 1
R = random.Random(SEED)
VOTES = {"reference_fee": (10, 20, 200), "account_reserve": (1_000_000, 5_000_000, 20_000_000), "owner_reserve": (200_000, 1_000_000, 3_000_000),
         "gas_limit": (0, 500_000, 2_000_000), "bytecode_size_limit": (0, 60_000, 200_000), "gas_price": (1, 1_000, 5_000_000)}


def run():
    close()
    M = Account("genesis")
    votes = ["[voting]", *[f"{k} = {R.choice(v)}" for k, v in VOTES.items()]]
    people = [Account(f"{n} of {SEED}") for n in "abcd"]
    for x in people:
        send("Payment", M, Destination=x.address, Amount=str(R.choice((21_000_000, 24_000_000, 60_000_000))))
    close(3)
    restart(*votes)
    for n in range(270):
        if n < 20 or n > 245:
            a, b = R.sample(people, 2)
            x = R.random()
            if x < 0.4:
                send("Payment", a, None, Destination=b.address, Amount=str(R.randrange(1, 3_000_000)))
            elif x < 0.7:
                send("CheckCreate", a, None, Destination=b.address, SendMax="5")
            else:
                send("EscrowCreate", a, None, Destination=b.address, Amount="7", FinishAfter=clock() + 20)
        close()


if __name__ == "__main__":
    drill(XRPLD, HERE, OUT, PORT, run)
