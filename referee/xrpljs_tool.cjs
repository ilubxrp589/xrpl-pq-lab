#!/usr/bin/env node
// xrpl.js's side of proof P4: the same command line and JSON as the SDK's `pq_referee` example, so referee.py can
// run checks a–e with XRPLF's xrpl.js `xrplf/quantum` in the SDK's place (and cross-check the two).
//
//   node xrpljs_tool.cjs keygen | derive <seed> | sign <seed> '<tx json>' | msign <seed> '<tx json>' | verify <blob hex>
//
// XJS = the xrpl.js checkout (default ~/pq-work/xrpljs, pinned to 15368c0b5f, built with `lerna run build`).
// Every seed is read as a dilithium seed. It never touches a network. The keys are throwaway test keys.
'use strict'
const path = require('path')
const XJS = process.env.XJS || path.join(process.env.HOME, 'pq-work/xrpljs')
const xrpl = require(path.join(XJS, 'packages/xrpl'))
const codec = require(path.join(XJS, 'packages/ripple-binary-codec'))
const keypairs = require(path.join(XJS, 'packages/ripple-keypairs'))

const { Wallet, ECDSA, verifySignature, hashes } = xrpl
const ALG = { algorithm: ECDSA.dilithium }

function keysJson(w) {
  return {
    seed: w.seed,
    key_type: 'dilithium',
    address: w.classicAddress,
    public_key: w.publicKey.toUpperCase(),
    public_key_len: w.publicKey.length / 2,
  }
}

const hexLen = (tx, f) => (typeof tx[f] === 'string' ? tx[f].length / 2 : 0)

// Verifies a single-signed blob through xrpl.js's own verifySignature, and a multisigned one signer by signer
// (xrpl.js's verifySignature needs a TxnSignature, so multisign goes through ripple-keypairs + encodeForMultisigning).
function verifyAll(tx) {
  try {
    if (Array.isArray(tx.Signers) && tx.Signers.length > 0) {
      const { Signers, ...unsigned } = tx
      return Signers.every(({ Signer }) =>
        keypairs.verify(codec.encodeForMultisigning(unsigned, Signer.Account), Signer.TxnSignature, Signer.SigningPubKey))
    }
    return verifySignature(tx)
  } catch (e) {
    return false
  }
}

function run(args) {
  const [cmd, a1, a2] = args
  switch (cmd) {
    case 'keygen':
      return keysJson(Wallet.generate(ECDSA.dilithium))
    case 'derive':
      return keysJson(Wallet.fromSeed(a1, ALG))
    case 'sign': {
      const w = Wallet.fromSeed(a1, ALG)
      const { tx_blob, hash } = w.sign(JSON.parse(a2))
      const tx = codec.decode(tx_blob)
      return {
        tx_json: tx, tx_blob: tx_blob.toUpperCase(), hash: hash.toUpperCase(),
        signature_len: hexLen(tx, 'TxnSignature'), self_verify: verifyAll(tx),
      }
    }
    case 'msign': {
      const w = Wallet.fromSeed(a1, ALG)
      const { tx_blob } = w.sign(JSON.parse(a2), true)
      return codec.decode(tx_blob).Signers[0] // { Signer: { Account, SigningPubKey, TxnSignature } }
    }
    case 'verify': {
      const blob = a1.trim().toUpperCase()
      const tx = codec.decode(blob)
      const keyLen = hexLen(tx, 'SigningPubKey')
      return {
        tx_json: tx,
        verify: verifyAll(tx),
        signing_pub_key_len: keyLen,
        is_dilithium_key: keyLen === 1312,
        reencodes_to_same_blob: codec.encode(tx).toUpperCase() === blob,
        hash: hashes.hashSignedTx(blob).toUpperCase(),
      }
    }
    default:
      throw new Error(`unknown command ${cmd}: keygen | derive | sign | msign | verify`)
  }
}

try {
  console.log(JSON.stringify(run(process.argv.slice(2))))
} catch (e) {
  console.log(JSON.stringify({ error: String(e && e.message ? e.message : e) }))
  process.exit(1)
}
