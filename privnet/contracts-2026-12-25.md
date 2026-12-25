# Contracts that send anything at all: 231,285 answers from XRPLF's code, and ours (25 December 2026)

A smart contract on AlphaNet can send transactions of its own. It builds them itself, so nobody has looked at them before: a contract can try
to send XRP for XRP, a flag that does not exist, a token that is nobody's. XRPLF's code then tells the contract the result code, and the contract goes on.

That makes contracts special for an engine that applies ledgers. Every other transaction came past a server first, and one that is not well formed never
gets into a ledger. So our engine did not check the form again when it applied a ledger. With contracts it has to, for every type, with the exact code: the contract can store that code,
and then it is part of the ledger.

**The test.** One private server alone with XRPLF's code (our own merge of its public branches, AlphaNet's amendments on, 127.0.0.1 only). Contracts made up at random try to send everything there is, and store what they are
told. Then our engine applies the same ledgers, and every entry has to be the same to the byte.

| [`contract_drill.py`](contract_drill.py) | What the contracts do | Runs | Ledgers the same to the byte |
|---|---|---|---|
| `forms` | build transactions of 128 types field by field ([`forms.py`](forms.py)): some right, some with a wrong value, a missing field, a flag of nobody's | 840 | 145,320 of 145,320 |
| `raw` | pass on whole transactions as bytes, some with a flipped bit, a field twice or in the wrong place, cut off | 246 | 41,826 of 41,826 |
| (ordinary) | keep and change data, pay, trade, open vaults, pools, repos; are paid, changed, deleted; escrows with code | 281 | 53,685 of 53,685 |
| (ordinary, with `MIX=<seed>`) | the same, but some calls go with a ticket, in a Batch, by a delegate, or with a sponsor paying the fee | 89 | 23,808 of 23,808 |

In the first two, contracts stored 231,285 answers with more than 50 different codes, from `temINVALID_FLAG` to `terPRE_SEQ`. All of them are the same from our engine now.

## What we had wrong

They were not, when we began. The first difference was that we did not check at all; with our checks in place, the first twelve `forms` runs still had 86 of 2,076 ledgers wrong. All of this was in our engine, on the branch for AlphaNet, not in our live validator. On the main network none of it can happen, since there are no contracts there.

- **The form was not checked at all** for what a contract sends. The checks existed, in the part of our engine that takes transactions in; now both parts use them.
- **Their order was not XRPLF's.** With two mistakes in one transaction, the code depends on which is found first. XRPLF asks for the type's amendments, then the network, the flags, the fee, the key, then for amounts that cannot be, and only then the type's own rules.
- **Single rules:** a trust line without a limit, a loan broker's terms, what a token may never change, a vault's scale, claims of tokens from a channel, objects that lack a field.
- **An account among a contract's stored values** could not be written back to the ledger. This one was not about codes: our engine would have stopped there.
- **A contract called inside a Batch that sends something itself**: transactions in a transaction in a transaction. Our engine lost the innermost ones, and booked the call's fuel to the Batch.

1,664 of XRPLF's answers are now a test of our engine. With the checks as they were a day ago, 182 of them come out wrong. (These changes are not on the engine's public branch yet.)

## AlphaNet's own ledgers, 30 hours of them

For 30 hours we also followed AlphaNet itself, reading only: every ledger from 1,364,937 to 1,398,369, 33,433 in a row, with 612 transactions of other people's in them (606 payments, 3 account settings, 3 trust lines). Our engine
made 33,432 of them again, each from the one before, all the same to the byte. Nobody sent a contract in that time, which is why we have to make our own.

## Good to know if you write contracts

We saw each of these with one call ([`contract_notes_drill.py`](contract_notes_drill.py)). They may be meant this way; we just had not read them anywhere.

| What the contract does | What happens |
|---|---|
| sends two payments, both good | both are sent |
| sends two, and the second fails with a `tec` code (its destination does not exist) | **nothing** is sent, nothing is stored, and the call itself becomes `tecBYTECODE_REJECTED` |
| sends one that is malformed, then a good one | it is told `temBAD_OFFER`, and for the good one `terPRE_SEQ`: **a transaction takes its sequence number when it is built**, so one that was never sent blocks those after it |
| sends one that is malformed, mends its field, sends it again, then a good one | both are sent |

And a payment straight to a contract's account was refused (`tecNO_PERMISSION`; we tried 1 and 500 XRP). The same 500 XRP arrived as a parameter of a call, with the flag `tfSendAmount`.

## A potential bug: a contract that creates a token first

If the **first transaction a contract ever sends** creates a token (`MPTokenIssuanceCreate`), the ledger is fine, but the server cannot show it. We found this by accident, while a contract was issuing the tokens for another test.
In [`contract_first_token_drill.py`](contract_first_token_drill.py) two contracts create a token each, in a ledger with 10 transactions:

| Asked of the server | The token is the contract's first transaction | It is the second |
|---|---|---|
| `tx` of the token's creation | error `internal` | the transaction, with its `mpt_issuance_id` |
| `account_tx` of the contract | error `internal` | its history |
| `ledger` with `transactions` and `expand` | **3 of 10** transactions in one run, 7 of 10 in another, and the status says `success` | 10 of 10 |
| a listener to the stream `transactions` | heard **8 of 10** in one run, 1 of 10 in another | 10 of 10 |
| `ledger` and `account_tx` with `binary` | everything | everything |

So other people's payments in that ledger can be missing too, for somebody who only listens. The next ledger is complete again. No money is affected, and the server keeps running.

What we think happens: a contract's account begins with sequence 0, metadata leaves out a field that is 0, and `getIDFromCreatedIssuance` (`src/xrpld/rpc/detail/MPTokenIssuanceID.cpp`, line 50, branch `alphanet` at `a867de5e66`) insists on it. The log
says `Field not found: Sequence`. Whatever comes after that transaction in the list is then left out. With `mptNode[~sfSequence].value_or(0)` in that place, our server showed and sent all 10, and XRPLF's own contract tests still pass (1,724 checks).
Everybody else's accounts begin with a higher sequence, so we do not see how this could happen on the main network. Until it is changed, a contract can avoid it by sending something else first.

## To run it

`python3 contract_drill.py <xrpld> <folder with keymoves-am.txt and lib.rs> <out.json.gz> [port] [seed] [steps] [forms|raw]`. `lib.rs` is that of XRPLF's crate `xrpl-host-functions`. The programs are
assembled by hand ([`wasm_asm.py`](wasm_asm.py)), no compiler is needed. Not in it: transactions with passkeys. The server is not AlphaNet's own build, and we sent nothing to AlphaNet.
