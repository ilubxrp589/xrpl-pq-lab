#!/usr/bin/env node
// Test 3 recorder: subscribes to one validator's validations/manifests/ledger streams, waits for N validated ledgers,
// snapshots every validator's server_info / validators / feature Quantum, checks the basics and writes the record.
// Validator seeds are read only to label keys n1..n3; they are never written out.
'use strict'
const fs = require('fs'), path = require('path')
const WebSocket = require(path.join(process.env.XJS || path.join(process.env.HOME, 'pq-work/xrpljs'), 'node_modules/ws'))

const arg = (k, d) => { const i = process.argv.indexOf('--' + k); return i > 0 ? process.argv[i + 1] : d }
const WS = +arg('ws'), RPCS = arg('rpc').split(',').map(Number), LEDGERS = +arg('ledgers', 20)
const NETWORK_ID = +arg('network-id'), OUT = arg('out')
const KEYS = JSON.parse(fs.readFileSync(arg('keys'))).map(k => ({ name: k.name, type: k.type, public: k.public }))
const EXPECT = arg('expect', 'n1d,n2d,n3d').split(',')
// The post-quantum algorithm the validators sign with (defaults: ML-DSA-44 under Quantum, as on 2026-12-04).
// Falcon-512 (2026-12-08): --amendment QuantumFalcon --key-chars 1232 --key-prefix hf --sig-bytes 666 --algo Falcon-512
const AMENDMENT = arg('amendment', 'Quantum'), KEY_CHARS = +arg('key-chars', 1799), KEY_PREFIX = arg('key-prefix', 'p')
const SIG_BYTES = +arg('sig-bytes', 2420), ALGO = arg('algo', 'Dilithium')
const WHAT = arg('what', 'Private 3-validator network after a rolling switch from secp256k1 to ML-DSA-44 (Dilithium) validator keys; XRPLF xrpld xrplf/quantum @' + (process.env.XRPLD_COMMIT || 'ee54310ad4'))
const nameOf = pk => (KEYS.find(k => k.public === pk) || {}).name || 'UNKNOWN'

async function rpc(port, method, params = {}) {
  const r = await fetch(`http://127.0.0.1:${port}`, { method: 'POST', body: JSON.stringify({ method, params: [params] }) })
  return (await r.json()).result
}
async function snapshot(tag) {
  const out = {}
  for (const [i, port] of RPCS.entries()) {
    const si = (await rpc(port, 'server_info')).info
    const v = await rpc(port, 'validators')
    let q = await rpc(port, 'feature', { feature: AMENDMENT })
    q = Object.values(q).find(x => x && x.name === AMENDMENT) || {}
    out['n' + (i + 1)] = {
      server_state: si.server_state, peers: si.peers, network_id: si.network_id, build_version: si.build_version,
      validated_ledger: si.validated_ledger && { seq: si.validated_ledger.seq, hash: si.validated_ledger.hash },
      validation_quorum: si.validation_quorum, pubkey_validator: si.pubkey_validator,
      pubkey_node_len: si.pubkey_node && si.pubkey_node.length, pubkey_node_prefix: si.pubkey_node && si.pubkey_node[0],
      trusted_validator_keys: (v.trusted_validator_keys || []).map(nameOf),
      quantum: { enabled: q.enabled, supported: q.supported },
    }
  }
  console.log(`  [${tag}] ` + Object.entries(out).map(([n, s]) =>
    `${n}:${s.server_state}/peers ${s.peers}/val ${s.validated_ledger ? s.validated_ledger.seq : '-'}`).join('  '))
  return out
}

let failed = 0
const need = (ok, what) => { console.log((ok ? '  ok    ' : '  FAIL  ') + what); if (!ok) failed++ }

;(async () => {
  const validations = [], manifests = [], ledgers = []
  const ws = new WebSocket(`ws://127.0.0.1:${WS}`)
  await new Promise((res, rej) => { ws.on('open', res); ws.on('error', rej) })
  ws.on('message', m => {
    const j = JSON.parse(m)
    if (j.type === 'validationReceived') validations.push(j)
    else if (j.type === 'manifestReceived') manifests.push(j)
    else if (j.type === 'ledgerClosed') { ledgers.push({ seq: j.ledger_index, hash: j.ledger_hash, txn_count: j.txn_count }); process.stdout.write('.') }
  })
  ws.send(JSON.stringify({ id: 1, command: 'subscribe', streams: ['validations', 'manifests', 'ledger'] }))

  const t0 = Date.now(), first = await snapshot('start')
  // Wait for LEDGERS new VALIDATED ledgers on n1 (a node catching up replays old ledgerClosed events quickly).
  const startSeq = (first.n1.validated_ledger && first.n1.validated_ledger.seq) || 0
  for (;;) {
    if (Date.now() - t0 > 360e3) break
    await new Promise(r => setTimeout(r, 2000))
    const si = (await rpc(RPCS[0], 'server_info')).info
    if (si.validated_ledger && si.validated_ledger.seq - startSeq >= LEDGERS) break
  }
  console.log('')
  const end = await snapshot('end')
  ws.close()

  // Checks
  for (const [n, s] of Object.entries(end)) {
    need(s.network_id === NETWORK_ID, `${n}: network_id ${s.network_id}`)
    need(s.server_state === 'proposing', `${n}: server_state ${s.server_state} (a validator taking part in consensus)`)
    need(s.peers >= 1 && s.peers <= 3, `${n}: ${s.peers} peer(s), all local`)
    need(s.quantum.enabled === true, `${n}: ${AMENDMENT} enabled`)
    need(s.pubkey_validator && s.pubkey_validator.length === KEY_CHARS && s.pubkey_validator.startsWith(KEY_PREFIX),
      `${n}: its validator key is a ${KEY_CHARS}-char ${ALGO} node key (${nameOf(s.pubkey_validator)})`)
    need(s.trusted_validator_keys.length === KEYS.length && !s.trusted_validator_keys.includes('UNKNOWN'), `${n}: trusts all ${KEYS.length} listed keys`)
    console.log(`  info  ${n}: peer identity (pubkey_node) ${s.pubkey_node_len} chars '${s.pubkey_node_prefix}…' (kept from the node's first start; the validator key is separate)`)
  }
  need(end.n1.validated_ledger.seq - first.n1.validated_ledger.seq >= LEDGERS, `${end.n1.validated_ledger.seq - first.n1.validated_ledger.seq} ledgers validated while recording (${ledgers.length} ledgerClosed events)`)
  const seqs = [...new Set(validations.map(v => v.ledger_index))]
  const byLedger = Object.fromEntries(seqs.map(s => [s, validations.filter(v => v.ledger_index === s).map(v => nameOf(v.validation_public_key)).sort()]))
  const complete = seqs.filter(s => EXPECT.every(n => byLedger[s].includes(n)))
  need(seqs.length >= 2 && complete.length >= seqs.length - 1, `${complete.length} of ${seqs.length} validated ledgers carry a validation from each of ${EXPECT.join(', ')}`)
  need(validations.every(v => EXPECT.includes(nameOf(v.validation_public_key))), `all ${validations.length} validations are from ${EXPECT.join(', ')}`)
  need(validations.every(v => v.signature.length === 2 * SIG_BYTES), `every validation signature is exactly ${SIG_BYTES} bytes`)
  need(validations.every(v => v.network_id === NETWORK_ID), 'every validation carries our network_id')
  const hashAgree = seqs.every(s => new Set(validations.filter(v => v.ledger_index === s).map(v => v.ledger_hash)).size === 1)
  need(hashAgree, 'for each ledger, all validations name the same ledger hash')

  const record = {
    what: WHAT, amendment: AMENDMENT,
    when: new Date().toISOString(), network_id: NETWORK_ID,
    validators: KEYS, expect: EXPECT, snapshot_start: first, snapshot_end: end,
    ledgers, validations, manifests, failed_checks: failed,
  }
  fs.writeFileSync(OUT, JSON.stringify(record, null, 1))
  console.log(`\n${failed ? 'FAIL' : 'PASS'}: ${validations.length} validations over ${seqs.length} ledgers, ${manifests.length} manifests → ${OUT}`)
  process.exit(failed ? 1 : 0)
})().catch(e => { console.error(e); process.exit(7) })
