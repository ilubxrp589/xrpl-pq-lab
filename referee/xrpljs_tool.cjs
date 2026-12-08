#!/usr/bin/env node
// xrpl.js's side of proof P4: the same command line and JSON as the SDK's `pq_referee` example, so referee.py can
// run its checks with XRPLF's xrpl.js in the SDK's place, or beside it (the cross-checks x, UX and FX).
//
// ML-DSA-44 (xrpl.js `xrplf/quantum`; checks a–e and x):
//   node xrpljs_tool.cjs keygen | derive <seed> | sign <seed> '<tx json>' | msign <seed> '<tx json>' | verify <blob hex>
//
// UOV (xrpl.js `xrplf/alphanet-quantum-uov`, AlphaNet's numbers; check UX), Falcon-512 (xrpl.js `xrplf/falcon`;
// check FX). Each command runs in the checkout of its algorithm; the names and the JSON follow pq_referee's:
//   uov-keygen | uov-derive <seed> | uov-derive-many <seed>...
//   uov-sign [--salt <hex>] <seed> '<tx json>'        single-sign by the 21-byte F1 reference (Wallet.sign)
//   uov-msign [--salt <hex>] <seed> '<tx json>'       one Signers entry (Wallet.sign with multisign)
//   uov-pqkeyset-a [--salt <hex>] <seed> '<fields>'   PQKeySet 242 publishing the seed's key form, signed by its F1
//   uov-verify <blob hex> ['<PQPublicKey node json>' ...]   every signature, F1 references resolved by the nodes
//   uov-batch-signer <seed> <key type> '<batch json>' <account>   one BatchSigners entry (signMultiBatch)
//   uov-combine '<tx json>' ...                       xrpl.js `multisign`: one blob with every Signers entry, sorted
//   uov-encode '<tx json>' | uov-decode <hex>          the codec both ways
//   uov-reencode <blob hex>...                        each blob decoded and encoded again: ID, type, same bytes
//   uov-defs @<server_definitions answer>             xrpl.js's definitions.json against xrpld's
//   falcon-keygen | falcon-derive <seed> | falcon-derive-many <seed>...
//   falcon-sign [--random <hex>] <seed> '<tx json>'   Wallet.sign, or noble with the given random bytes
//   falcon-msign [--random <hex>] <seed> '<tx json>'
//   falcon-verify <blob hex>
//   falcon-batch-signer <seed> <key type> '<batch json>' <account>
//   falcon-claim [--random <hex>] <seed> <channel id> <drops>   signPaymentChannelClaim
//   falcon-claim-verify <channel id> <drops> <signature hex> <public key hex>   verifyPaymentChannelClaim
//   falcon-combine '<tx json>' ... | falcon-encode '<tx json>' | falcon-decode <hex> | falcon-reencode <hex>...
//   falcon-defs @<answer>
//
// Randomness, as pq_referee's: xrpl.js draws a fresh 16-byte UOV salt, or for Falcon 48 bytes that seed noble's
// AES-CTR DRBG (extraEntropy), from the operating system for every signature. `--salt <hex>` (whole 16-byte salts)
// signs through xrpl.js's own `signWithSalt` (ripple-keypairs signing-schemes/uov) instead; `--random <hex>` (whole
// draws of 88 bytes: the 40-byte nonce, then the 48-byte sampler seed) signs through the noble falcon512padded that
// xrpl.js locks, with those bytes as its `random` source. xrpl.js's Wallet cannot take a stream: these two options
// exist so that the same salt or the same random bytes can be given to both libraries and the bytes compared.
//
// XJS, XJS_UOV, XJS_FALCON = the checkouts (default ~/pq-work/xrpljs, ~/pq-work/xrpljs-uov, ~/pq-work/xrpljs-falcon),
// each built with `npm ci && npx lerna run build`. An argument `@<path>` is read from that file. Every seed is a
// family seed read with the command's algorithm. It never touches a network. The keys are throwaway test keys; a
// secret key is printed only by its SHA-256.
'use strict'
const path = require('path')
const fs = require('fs')
const crypto = require('crypto')

const HOME = process.env.HOME
const DIRS = {
  dilithium: process.env.XJS || path.join(HOME, 'pq-work/xrpljs'),
  uov: process.env.XJS_UOV || path.join(HOME, 'pq-work/xrpljs-uov'),
  falcon: process.env.XJS_FALCON || path.join(HOME, 'pq-work/xrpljs-falcon'),
}

// One checkout's packages, loaded only for the commands of its algorithm.
function load(which) {
  const dir = DIRS[which]
  const L = {
    which,
    dir,
    xrpl: require(path.join(dir, 'packages/xrpl')),
    codec: require(path.join(dir, 'packages/ripple-binary-codec')),
    keypairs: require(path.join(dir, 'packages/ripple-keypairs')),
    addr: require(path.join(dir, 'packages/ripple-address-codec')),
  }
  if (which === 'uov') {
    L.uovScheme = require(path.join(dir, 'packages/ripple-keypairs/dist/signing-schemes/uov'))
  }
  if (which === 'falcon') {
    L.noble = require(path.join(dir, 'node_modules/@noble/post-quantum/falcon.js')).falcon512padded
    L.nobleVersion = require(path.join(dir, 'node_modules/@noble/post-quantum/package.json')).version
  }
  return L
}

const U = (h) => String(h).toUpperCase()
const bytes = (h) => Buffer.from(String(h), 'hex')
const sha256 = (hex) => crypto.createHash('sha256').update(bytes(hex)).digest('hex').toUpperCase()
const sha512Half = (hex) => crypto.createHash('sha512').update(bytes(hex)).digest('hex').slice(0, 64).toUpperCase()
const hexLen = (tx, f) => (typeof tx[f] === 'string' ? tx[f].length / 2 : 0)
const argOf = (a) => (typeof a === 'string' && a.startsWith('@') ? fs.readFileSync(a.slice(1), 'utf8') : a)
const isRef = (k) => typeof k === 'string' && k.length === 42 && U(k).startsWith('F1')

// The answer of `f`, or false when it throws (a verify that cannot even run is no valid signature), with the reason.
function attempt(f) {
  try {
    return { ok: f() === true, error: null }
  } catch (e) {
    return { ok: false, error: String(e && e.message ? e.message : e) }
  }
}

// `--salt <hex>` / `--random <hex>` right after the command: a stream each signature takes its bytes from.
function takeStream(args, flag, unit) {
  if (args[1] !== flag) return [args, null]
  const all = bytes(argOf(args[2]).trim())
  if (all.length === 0 || all.length % unit !== 0) {
    throw new Error(`${flag} takes whole draws of ${unit} bytes, got ${all.length}`)
  }
  let used = 0
  const stream = {
    take(n) {
      if (used + n > all.length) throw new Error(`the ${flag} stream ran out after ${used} bytes`)
      const out = new Uint8Array(all.subarray(used, used + n))
      used += n
      return out
    },
    report() {
      return flag === '--salt'
        ? { salt_used: used, salt_left: all.length - used }
        : { random_used: used, random_left: all.length - used }
    },
  }
  return [[args[0], ...args.slice(3)], stream]
}

// ---- ML-DSA-44 (unchanged from the 12-04 driver) ------------------------------------------------------------------
function dilithium(args) {
  const L = load('dilithium')
  const { Wallet, ECDSA, verifySignature, hashes } = L.xrpl
  const ALG = { algorithm: ECDSA.dilithium }
  const keysJson = (w) => ({
    seed: w.seed,
    key_type: 'dilithium',
    address: w.classicAddress,
    public_key: U(w.publicKey),
    public_key_len: w.publicKey.length / 2,
  })
  // A single-signed blob through xrpl.js's own verifySignature, a multisigned one signer by signer (xrpl.js's
  // verifySignature needs a TxnSignature, so multisign goes through ripple-keypairs + encodeForMultisigning).
  const verifyAll = (tx) => {
    try {
      if (Array.isArray(tx.Signers) && tx.Signers.length > 0) {
        const { Signers, ...unsigned } = tx
        return Signers.every(({ Signer }) =>
          L.keypairs.verify(L.codec.encodeForMultisigning(unsigned, Signer.Account), Signer.TxnSignature, Signer.SigningPubKey))
      }
      return verifySignature(tx)
    } catch (e) {
      return false
    }
  }
  const [cmd, a1, a2] = args
  switch (cmd) {
    case 'keygen':
      return keysJson(Wallet.generate(ECDSA.dilithium))
    case 'derive':
      return keysJson(Wallet.fromSeed(a1, ALG))
    case 'sign': {
      const w = Wallet.fromSeed(a1, ALG)
      const { tx_blob, hash } = w.sign(JSON.parse(a2))
      const tx = L.codec.decode(tx_blob)
      return {
        tx_json: tx, tx_blob: U(tx_blob), hash: U(hash),
        signature_len: hexLen(tx, 'TxnSignature'), self_verify: verifyAll(tx),
      }
    }
    case 'msign': {
      const w = Wallet.fromSeed(a1, ALG)
      const { tx_blob } = w.sign(JSON.parse(a2), true)
      return L.codec.decode(tx_blob).Signers[0] // { Signer: { Account, SigningPubKey, TxnSignature } }
    }
    case 'verify': {
      const blob = U(a1.trim())
      const tx = L.codec.decode(blob)
      const keyLen = hexLen(tx, 'SigningPubKey')
      return {
        tx_json: tx,
        verify: verifyAll(tx),
        signing_pub_key_len: keyLen,
        is_dilithium_key: keyLen === 1312,
        reencodes_to_same_blob: U(L.codec.encode(tx)) === blob,
        hash: U(hashes.hashSignedTx(blob)),
      }
    }
    default:
      throw new Error(`unknown command ${cmd}: keygen | derive | sign | msign | verify | uov-* | falcon-*`)
  }
}

// ---- what UOV and Falcon share ------------------------------------------------------------------------------------
const ALGORITHM = { secp256k1: 'ecdsa-secp256k1', ed25519: 'ed25519', dilithium: 'dilithium', uov: 'uov', falcon: 'falcon' }

function wallet(L, seed, keyType) {
  const algorithm = ALGORITHM[keyType]
  if (!algorithm || (L.which === 'falcon' && ['dilithium', 'uov'].includes(keyType))
      || (L.which === 'uov' && keyType === 'falcon')) {
    throw new Error(`key type ${keyType} is not in xrpl.js ${L.which === 'uov' ? 'xrplf/alphanet-quantum-uov' : 'xrplf/falcon'}`)
  }
  return L.xrpl.Wallet.fromSeed(seed, { algorithm })
}

// Every signature of a decoded transaction, checked with xrpl.js's own encoders and ripple-keypairs' verify.
// `resolve(SigningPubKey)` gives the key that verifies it (a UOV F1 reference resolves to its key form), or null.
function verifyAll(L, tx, resolve) {
  const unresolved = []
  const one = (data, sig, spk) => {
    const key = resolve(spk)
    if (key === null) {
      unresolved.push(U(spk).slice(2))
      return { ok: null, error: 'unresolved reference' }
    }
    return attempt(() => L.keypairs.verify(data, sig, key))
  }
  const out = { signers: [], batch_signers: [] }
  if (Array.isArray(tx.Signers) && tx.Signers.length > 0) {
    const { Signers, ...unsigned } = tx
    for (const { Signer } of Signers) {
      const r = one(L.codec.encodeForMultisigning(unsigned, Signer.Account), Signer.TxnSignature, Signer.SigningPubKey)
      out.signers.push({ account: Signer.Account, key_len: Signer.SigningPubKey.length / 2, verify: r.ok, error: r.error })
    }
  } else if (typeof tx.TxnSignature === 'string' && tx.TxnSignature) {
    const r = one(L.codec.encodeForSigning(tx), tx.TxnSignature, tx.SigningPubKey)
    out.signature = r.ok
    out.signature_error = r.error
  } else {
    out.signature = false
    out.signature_error = 'no TxnSignature'
  }
  if (Array.isArray(tx.BatchSigners)) {
    // XLS-56 Batch V1_1, as signMultiBatch signs: the outer account, sequence and flags, the inner IDs, the signer.
    const ids = tx.RawTransactions.map((r) => L.xrpl.hashes.hashSignedTx(r.RawTransaction))
    const sequence = tx.Sequence > 0 ? tx.Sequence : tx.TicketSequence ?? 0
    for (const { BatchSigner } of tx.BatchSigners) {
      if (Array.isArray(BatchSigner.Signers)) {
        out.batch_signers.push({ account: BatchSigner.Account, verify: null, error: 'a multi-signed BatchSigner (not checked)' })
        continue
      }
      const data = L.codec.encodeForSigningBatch({
        account: tx.Account, sequence, flags: tx.Flags, txIDs: ids, batchAccount: BatchSigner.Account,
      })
      const r = one(data, BatchSigner.TxnSignature, BatchSigner.SigningPubKey)
      out.batch_signers.push({ account: BatchSigner.Account, key_len: BatchSigner.SigningPubKey.length / 2, verify: r.ok, error: r.error })
    }
  }
  const all = [out.signature, ...out.signers.map((s) => s.verify), ...out.batch_signers.map((s) => s.verify)]
    .filter((v) => v !== undefined)
  out.verify = all.every((v) => v === true)
  out.check = unresolved.length ? `Unresolved(${unresolved.join(',')})` : out.verify ? 'Valid' : 'Invalid'
  return out
}

function decoded(L, blob) {
  const hex = U(String(blob).trim())
  const tx = L.codec.decode(hex)
  return { hex, tx, reencodes: U(L.codec.encode(tx)) === hex, hash: U(L.xrpl.hashes.hashSignedTx(hex)) }
}

// A Batch's inner transactions as xrpl.js encodes them, with their IDs (what signMultiBatch signs).
function innerOf(L, tx) {
  if (tx.TransactionType !== 'Batch') return {}
  const inner = tx.RawTransactions.map(({ RawTransaction }) => {
    const hex = U(L.codec.encode(RawTransaction))
    return { hash: U(L.xrpl.hashes.hashSignedTx(hex)), tx_blob: hex }
  })
  return { inner_transactions: inner, inner_transaction_ids: inner.map((i) => i.hash) }
}

// Each blob decoded and encoded again: its ID, its type, and whether the bytes come back the same.
function reencodeMany(L, blobs) {
  return {
    transactions: blobs.map((b) => {
      const hex = U(argOf(b).trim())
      try {
        const tx = L.codec.decode(hex)
        return { hash: U(L.xrpl.hashes.hashSignedTx(hex)), type: tx.TransactionType ?? null, reencodes: U(L.codec.encode(tx)) === hex, error: null }
      } catch (e) {
        return { hash: U(L.xrpl.hashes.hashSignedTx(hex)), type: null, reencodes: false, error: String(e && e.message ? e.message : e) }
      }
    }),
  }
}

// xrpl.js's definitions.json beside xrpld's `server_definitions` answer: per section the names that are equal, differ,
// or are only on one side, and the post-quantum items one by one.
const PQ_ITEMS = [
  ['TRANSACTION_TYPES', ['PQKeySet', 'SetManifest']],
  ['LEDGER_ENTRY_TYPES', ['PQPublicKey', 'Manifest']],
  ['TRANSACTION_RESULTS', ['terNO_PQ_KEY', 'telMANIFEST_FEE_MISMATCH', 'tefPAST_MANIFEST_SEQ', 'tefREVOKED_MANIFEST', 'tefMANIFEST_KEY_IN_USE']],
  ['FIELDS', ['PQPublicKeyType', 'PQKeyID', 'PQPublicKeyData', 'PQPublicKey', 'PQKeySignature', 'ManifestID', 'Manifest']],
]
function defs(L, answerText) {
  const answer = JSON.parse(answerText)
  const server = answer.result || answer
  const mine = JSON.parse(fs.readFileSync(path.join(L.dir, 'packages/ripple-binary-codec/src/enums/definitions.json'), 'utf8'))
  const asMap = (v) => (Array.isArray(v) ? Object.fromEntries(v.map(([n, x]) => [n, x])) : v || {})
  const same = (a, b) => JSON.stringify(a) === JSON.stringify(b)
  const norm = (x) => (x && typeof x === 'object' ? Object.fromEntries(Object.keys(x).sort().map((k) => [k, x[k]])) : x)
  const sections = {}
  for (const name of ['TYPES', 'LEDGER_ENTRY_TYPES', 'TRANSACTION_TYPES', 'TRANSACTION_RESULTS', 'FIELDS']) {
    const s = asMap(server[name]), m = asMap(mine[name])
    const differ = [], onlyServer = []
    let equal = 0
    for (const [n, v] of Object.entries(s)) {
      if (!(n in m)) onlyServer.push(n)
      else if (same(norm(m[n]), norm(v))) equal += 1
      else differ.push({ name: n, server: v, xrpljs: m[n] })
    }
    sections[name] = { same: equal, differ, only_server: onlyServer, only_xrpljs: Object.keys(m).filter((n) => !(n in s)) }
  }
  const pq = []
  for (const [section, names] of PQ_ITEMS) {
    const s = asMap(server[section]), m = asMap(mine[section])
    for (const n of names) {
      pq.push({ section, name: n, server: s[n] ?? null, xrpljs: m[n] ?? null, equal: n in s && n in m && same(norm(s[n]), norm(m[n])) })
    }
  }
  return { definitions_file: 'packages/ripple-binary-codec/src/enums/definitions.json', server_hash: server.hash ?? null, sections, post_quantum: pq }
}

function combine(L, args) {
  const blob = L.xrpl.multisign(args.slice(1).map((a) => JSON.parse(argOf(a))))
  const d = decoded(L, blob)
  return { tx_json: d.tx, tx_blob: d.hex, hash: d.hash, signers: d.tx.Signers.map((s) => s.Signer.Account) }
}

function batchSigner(L, args) {
  const w = wallet(L, args[1], args[2])
  const tx = JSON.parse(argOf(args[3]))
  L.xrpl.signMultiBatch(w, tx, { batchAccount: args[4] })
  return { BatchSigner: tx.BatchSigners[0].BatchSigner, key_type: args[2] }
}

// ---- UOV ----------------------------------------------------------------------------------------------------------
function uovKeys(L, w, full = true) {
  const form = U(w.keyForm)
  const ref = U(w.publicKey)
  const sk = bytes(w.privateKey) // xrpl.js's UOV private key: F0 01 ‖ the 32-byte seed (34 bytes)
  const out = {
    seed: w.seed,
    key_type: 'uov',
    address: w.classicAddress,
    public_key: ref,
    public_key_len: ref.length / 2,
    key_id: ref.slice(2),
    reference: ref,
    address_of_key_form: L.keypairs.deriveAddress(form),
    validator_reference: U(L.keypairs.uovValidatorReference(form)),
    node_id: U(Buffer.from(L.addr.decodeAccountID(L.keypairs.deriveNodeAddress(form))).toString('hex')),
    key_form_len: form.length / 2,
    key_form_sha256: sha256(form),
    private_key_len: sk.length,
    private_key_prefix: U(sk.subarray(0, 2).toString('hex')),
    private_key_sha256: sha256(sk.subarray(2).toString('hex')),
  }
  return full ? { ...out, key_form: form } : out
}

function uovSigned(L, w, blob) {
  const d = decoded(L, blob)
  return {
    tx_json: d.tx, tx_blob: d.hex, hash: d.hash, signing_pub_key: d.tx.SigningPubKey ?? null,
    signature_len: hexLen(d.tx, 'TxnSignature'), self_verify: attempt(() => w.verifyTransaction(d.hex)).ok,
    reencodes_to_same_blob: d.reencodes, reference: U(w.publicKey), key_id: U(w.publicKey).slice(2),
    ...innerOf(L, d.tx),
  }
}

// What Wallet.sign does, with xrpl.js's signWithSalt in place of its random salt.
function uovSaltSign(L, w, tx0, salts, signAs) {
  const tx = { ...tx0 }
  L.xrpl.validate(tx)
  const salt = salts.take(16)
  if (signAs) {
    tx.SigningPubKey = ''
    const sig = L.uovScheme.signWithSalt(bytes(L.codec.encodeForMultisigning(tx, signAs)), w.privateKey, salt)
    return { Signer: { Account: signAs, SigningPubKey: w.publicKey, TxnSignature: U(sig) } }
  }
  tx.SigningPubKey = w.publicKey
  tx.TxnSignature = U(L.uovScheme.signWithSalt(bytes(L.codec.encodeForSigning(tx)), w.privateKey, salt))
  return L.codec.encode(tx)
}

function uovResolver(L, nodes, tx) {
  // An AlphaNet PQPublicKey entry holds type 1 (OV-Ip) and the 46,591-byte key: its key form is F0 01 ‖ the key.
  const forms = nodes.filter((n) => n.PQPublicKeyType === 1).map((n) => 'F001' + U(n.PQPublicKeyData))
  // PQKeySet proof (a): the reference names the key the transaction itself publishes.
  if (typeof tx.PQPublicKey === 'string') forms.push(U(tx.PQPublicKey))
  return (spk) => {
    if (!isRef(spk)) return spk
    const want = L.keypairs.deriveAddress(spk) // the key id, as an address
    return forms.find((f) => L.keypairs.deriveAddress(f) === want) || null
  }
}

function uov(args) {
  const L = load('uov')
  const [args1, salts] = takeStream(args, '--salt', 16)
  const a = (i) => argOf(args1[i])
  const cmd = args1[0]
  const uw = (seed) => wallet(L, seed, 'uov')
  let out
  switch (cmd) {
    case 'uov-keygen':
      out = uovKeys(L, uw(L.keypairs.generateSeed({ algorithm: 'uov' })))
      break
    case 'uov-derive':
      out = uovKeys(L, uw(a(1)))
      break
    case 'uov-derive-many':
      out = { keys: args1.slice(1).map((s) => uovKeys(L, uw(argOf(s)), false)) }
      break
    case 'uov-sign': {
      const w = uw(a(1))
      const tx = JSON.parse(a(2))
      out = uovSigned(L, w, salts ? uovSaltSign(L, w, tx, salts) : w.sign(tx).tx_blob)
      break
    }
    case 'uov-msign': {
      const w = uw(a(1))
      const tx = JSON.parse(a(2))
      out = salts ? uovSaltSign(L, w, tx, salts, w.classicAddress) : L.codec.decode(w.sign(tx, true).tx_blob).Signers[0]
      break
    }
    case 'uov-pqkeyset-a': {
      const w = uw(a(1))
      const fields = JSON.parse(a(2))
      const tx = { TransactionType: 'PQKeySet', Account: fields.Account, PQPublicKey: U(w.keyForm), ...fields }
      out = uovSigned(L, w, salts ? uovSaltSign(L, w, tx, salts) : w.sign(tx).tx_blob)
      out.verify_with_carried_key = attempt(() => L.xrpl.verifySignature(out.tx_blob, out.tx_json.PQPublicKey)).ok
      break
    }
    case 'uov-verify': {
      const d = decoded(L, a(1))
      const nodes = args1.slice(2).map((n) => JSON.parse(argOf(n)))
      out = { tx_json: d.tx, ...verifyAll(L, d.tx, uovResolver(L, nodes, d.tx)), entries: nodes.length,
              signing_pub_key_len: hexLen(d.tx, 'SigningPubKey'), signature_len: hexLen(d.tx, 'TxnSignature'),
              reencodes_to_same_blob: d.reencodes, hash: d.hash,
              pq_key_signature: d.tx.PQKeySignature ? 'not checked: xrpl.js has no PQKeySignature helper' : null }
      break
    }
    case 'uov-batch-signer':
      out = batchSigner(L, args1)
      break
    case 'uov-combine':
      out = combine(L, args1)
      break
    case 'uov-encode': {
      const hex = U(L.codec.encode(JSON.parse(a(1))))
      out = { tx_blob: hex, hash: U(L.xrpl.hashes.hashSignedTx(hex)) }
      break
    }
    case 'uov-decode': {
      const hex = U(a(1).trim())
      const json = L.codec.decode(hex)
      out = { json, reencodes_to_same_blob: U(L.codec.encode(json)) === hex }
      break
    }
    case 'uov-reencode':
      out = reencodeMany(L, args1.slice(1))
      break
    case 'uov-defs':
      out = defs(L, a(1))
      break
    default:
      throw new Error(`unknown command ${cmd}`)
  }
  if (salts && !['uov-sign', 'uov-msign', 'uov-pqkeyset-a'].includes(cmd)) throw new Error(`${cmd} takes no --salt`)
  return salts ? { ...out, ...salts.report() } : out
}

// ---- Falcon-512 ---------------------------------------------------------------------------------------------------
function falconKeys(L, w) {
  const pk = U(w.publicKey)
  const token = (f) => {
    try {
      return { value: f(bytes(pk)), error: null }
    } catch (e) {
      return { value: null, error: String(e && e.message ? e.message : e) }
    }
  }
  const ap = token(L.addr.encodeAccountPublic)
  const np = token(L.addr.encodeNodePublic)
  return {
    seed: w.seed,
    key_type: 'falcon',
    address: w.classicAddress,
    public_key: pk,
    public_key_len: pk.length / 2,
    public_key_hash: sha512Half(pk),
    private_key_len: w.privateKey.length / 2,
    private_key_sha256: sha256(w.privateKey),
    account_public: ap.value,
    account_public_error: ap.error,
    node_public: np.value,
    node_public_error: np.error,
  }
}

// The noble signature of `data` with the given random bytes (40-byte nonce, then 48-byte sampler seed).
function nobleSign(L, w, dataHex, stream) {
  return U(Buffer.from(L.noble.sign(bytes(dataHex), bytes(w.privateKey), { random: (n) => stream.take(n) })).toString('hex'))
}

function falconRandomSign(L, w, tx0, stream, signAs) {
  const tx = { ...tx0 }
  L.xrpl.validate(tx)
  if (signAs) {
    tx.SigningPubKey = ''
    const sig = nobleSign(L, w, L.codec.encodeForMultisigning(tx, signAs), stream)
    return { Signer: { Account: signAs, SigningPubKey: U(w.publicKey), TxnSignature: sig } }
  }
  tx.SigningPubKey = U(w.publicKey)
  tx.TxnSignature = nobleSign(L, w, L.codec.encodeForSigning(tx), stream)
  return L.codec.encode(tx)
}

function falcon(args) {
  const L = load('falcon')
  const [args1, stream] = takeStream(args, '--random', 88)
  const a = (i) => argOf(args1[i])
  const cmd = args1[0]
  const fw = (seed) => wallet(L, seed, 'falcon')
  const resolveInline = (spk) => spk
  let out
  switch (cmd) {
    case 'falcon-keygen':
      out = falconKeys(L, fw(L.keypairs.generateSeed({ algorithm: 'falcon' })))
      break
    case 'falcon-derive':
      out = falconKeys(L, fw(a(1)))
      break
    case 'falcon-derive-many':
      out = { keys: args1.slice(1).map((s) => falconKeys(L, fw(argOf(s)))) }
      break
    case 'falcon-sign': {
      const w = fw(a(1))
      const tx = JSON.parse(a(2))
      const d = decoded(L, stream ? falconRandomSign(L, w, tx, stream) : w.sign(tx).tx_blob)
      const v = verifyAll(L, d.tx, resolveInline)
      out = { tx_json: d.tx, tx_blob: d.hex, hash: d.hash, signing_pub_key: d.tx.SigningPubKey,
              signature_len: hexLen(d.tx, 'TxnSignature'), verify: v.verify,
              wallet_verify: attempt(() => w.verifyTransaction(d.hex)).ok, reencodes_to_same_blob: d.reencodes,
              signer: stream ? `noble ${L.nobleVersion} falcon512padded.sign, random bytes injected` : 'Wallet.sign',
              ...innerOf(L, d.tx) }
      break
    }
    case 'falcon-msign': {
      const w = fw(a(1))
      const tx = JSON.parse(a(2))
      out = stream ? falconRandomSign(L, w, tx, stream, w.classicAddress) : L.codec.decode(w.sign(tx, true).tx_blob).Signers[0]
      break
    }
    case 'falcon-verify': {
      const d = decoded(L, a(1))
      const key = d.tx.SigningPubKey || ''
      out = { tx_json: d.tx, ...verifyAll(L, d.tx, resolveInline), signing_pub_key_len: key.length / 2,
              is_falcon_key: key.length === 1794 && U(key).startsWith('09'),
              signature_len: hexLen(d.tx, 'TxnSignature'), reencodes_to_same_blob: d.reencodes, hash: d.hash }
      // xrpl.js's own verifySignature, for a single-signed blob (it reads SigningPubKey itself)
      if (!(Array.isArray(d.tx.Signers) && d.tx.Signers.length)) {
        const vs = attempt(() => L.xrpl.verifySignature(d.hex))
        out.verify_signature = vs.ok
        out.verify_signature_error = vs.error
      }
      break
    }
    case 'falcon-batch-signer':
      out = batchSigner(L, args1)
      break
    case 'falcon-claim': {
      const w = fw(a(1))
      const channel = a(2)
      const drops = a(3)
      const xrp = L.xrpl.dropsToXrp(drops).toString()
      const signature = stream
        ? nobleSign(L, w, L.codec.encodeForSigningClaim({ channel, amount: drops }), stream)
        : U(L.xrpl.signPaymentChannelClaim(channel, xrp, w.privateKey))
      out = { signature, signature_len: signature.length / 2, public_key: U(w.publicKey), address: w.classicAddress,
              verify: attempt(() => L.xrpl.verifyPaymentChannelClaim(channel, xrp, signature, U(w.publicKey))).ok }
      break
    }
    case 'falcon-claim-verify': {
      const xrp = L.xrpl.dropsToXrp(a(2)).toString()
      const r = attempt(() => L.xrpl.verifyPaymentChannelClaim(a(1), xrp, a(3), a(4)))
      out = { verify: r.ok, error: r.error }
      break
    }
    case 'falcon-combine':
      out = combine(L, args1)
      break
    case 'falcon-encode': {
      const hex = U(L.codec.encode(JSON.parse(a(1))))
      out = { tx_blob: hex, hash: U(L.xrpl.hashes.hashSignedTx(hex)) }
      break
    }
    case 'falcon-decode': {
      const hex = U(a(1).trim())
      const json = L.codec.decode(hex)
      out = { json, reencodes_to_same_blob: U(L.codec.encode(json)) === hex }
      break
    }
    case 'falcon-reencode':
      out = reencodeMany(L, args1.slice(1))
      break
    case 'falcon-defs':
      out = defs(L, a(1))
      break
    default:
      throw new Error(`unknown command ${cmd}`)
  }
  if (stream && !['falcon-sign', 'falcon-msign', 'falcon-claim'].includes(cmd)) throw new Error(`${cmd} takes no --random`)
  return stream ? { ...out, ...stream.report() } : out
}

function run(args) {
  const cmd = args[0] || ''
  if (cmd.startsWith('uov-')) return uov(args)
  if (cmd.startsWith('falcon-')) return falcon(args)
  return dilithium(args)
}

try {
  console.log(JSON.stringify(run(process.argv.slice(2))))
} catch (e) {
  console.log(JSON.stringify({ error: String(e && e.message ? e.message : e) }))
  process.exit(1)
}
