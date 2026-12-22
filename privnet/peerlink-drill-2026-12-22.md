# The post-quantum peer link, xrpld dialling us (2026-12-22)

**Result: 4 of 4 as expected.** XRPLF's `xrplf/alphanet-pq-peering` @64fde56e55 seals every message between two peers
under a key both sides renew with ML-KEM-768. Our engine could already dial such a peer; here real xrpld nodes dial our
engine's code. It is a test only: the live engine accepts no peer.

**Which servers.** Two private networks of three validators, on 127.0.0.1: XRPLF's public branches merged by us with the
peering branch, and the same merge without it. Not AlphaNet's build. The expected results were in the driver first.

| Row | Run | Result |
|---|---|---|
| P1 | a node with the branch dials us, 720 s | sealed; xrpld renewed the key twice by its own timer (at 300 and 660 s), and its `peers` showed the same epoch as ours; 718 proposals and 720 validations read; the link lasted |
| P2 | one byte of one of our records flipped | xrpld closed the link; its log gave no reason |
| P3 | a node without the branch dials us, 60 s | an ordinary link; 60 proposals and 60 validations read |
| P4 | the nodes' own links (control) | SecP384r1MLKEM1024, key renewal on |

**Limit.** The TLS under our own link was X25519, not post-quantum: the engine uses the system's OpenSSL, which has no
ML-KEM group. So the first key, used for about 5 minutes, is only as strong as X25519. We did not check the signatures
of the messages read.

**Records:** `drill-peerlink-2026-12-22.json`; driver `peerlink_drill.py`. No transaction was submitted.
