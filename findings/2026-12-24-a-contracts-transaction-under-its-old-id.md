# Potential bug in `xrplf/smart-contracts`: a transaction a contract sends ready-made can stand in the ledger under an id that is not its hash

**Summary.** A contract (amendment `SmartContract`, on AlphaNet, on no other network) can send a transaction it was given or made as bytes, with the
host function `emit_txn`. When those bytes lack the flag of an inner transaction, xrpld adds the flag, and the transaction is then stored and
executed with it, but filed under the id it had without it. Whoever computes the ledger's transaction tree from the transactions' bytes gets
another root than the ledger's header has.

| | |
|---|---|
| Branch | XRPLF/rippled `xrplf/smart-contracts` @`e9a3094391`, its head on 24 December 2026; the same file is in `alphanet` @`a867de5e66` |
| Seen on | one server alone (`--standalone`), 127.0.0.1 only, our own merge of XRPLF's public branches with AlphaNet's amendments. Not AlphaNet itself, where we sent nothing |
| File | `ContractHostFuncImpl.cpp:683`, the same at those heads as in what we ran |
| To run it | [`../privnet/code_drill.py`](../privnet/code_drill.py): its contract sends a payment without the flag, and [`lone.py`](../privnet/lone.py) computes each ledger's transaction tree |

## What happens

`emitTxn` makes a copy of the transaction and adds `tfInnerBatchTxn` to it:

```cpp
auto flagged = std::make_shared<STTx>(*stxPtr);
...
flagged->setFieldU32(sfFlags, flagged->getFlags() | tfInnerBatchTxn);
txPtr = std::move(flagged);
```

An `STTx` works out its id when it is made, and keeps it; changing a field afterwards does not change the id. So the copy has the flag in its
bytes, and the id of the bytes without it.

In every run of our drill the ledger with that transaction shows it: with each transaction filed under the hash of its own bytes, the tree's
root is not the header's `transaction_hash`; with this one under the hash it had before the flag, it is. The other way to send a transaction,
building it field by field, sets the flag before the `STTx` is made, and is right.

## Why it may matter

- A tool that checks a ledger's transactions against its header, as light clients and archives do, finds it wrong.
- Looking the transaction up by the hash of its bytes finds nothing.
- Two different sets of bytes (with the flag and without) have the same id.

## What might help

Only a thought: set the flag before the transaction is made into an `STTx`, or refuse, as `Batch` does, one that lacks it.

## Is this expected?

If it is meant to be so, or already known, please tell us, and we will say so here.
