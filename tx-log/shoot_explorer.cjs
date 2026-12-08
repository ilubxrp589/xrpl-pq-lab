#!/usr/bin/env node
// Photograph live block-explorer pages: one full-height PNG per transaction, for the runs on a public network.
//
//   GECKODRIVER=/path/to/geckodriver node shoot_explorer.cjs <jobs.json> <out dir> [port]
//
// explorer_shots.sh runs it on the render host. <jobs.json> is [{"name": "<run>/<step>-<id12>-explorer", "url": ...,
// "hash": "<64 hex>"}, ...]. The explorer is a web app that loads the transaction over a websocket after the page has
// loaded, so the browser needs the network here (shoot_cards.cjs, for the lab's own cards, has none). The render host's
// Chrome cannot load any http(s) page (every navigation hangs before it commits; known since 2026-11-20), so this
// driver uses the host's Firefox, headless, through its WebDriver (geckodriver on 127.0.0.1 only), rendering in
// software (no GPU acceleration, no WebGL) with no disk cache.
// For each page it closes the site's cookie notice if there is one (as a visitor would), waits until the page's text
// shows the transaction's ID and a result and no loading spinner is left, then 3 s more for the last requests to
// settle, and takes a full-page screenshot. A page that never gets there within WAIT_MS (150 s) is shot anyway and reported as not
// loaded (explorer_shots.sh does not keep it). <out dir>/results.json records what each page showed when it was shot.
// geckodriver and its Firefox are this script's children: the session is closed, then both are killed by PID.
'use strict'
const { spawn, execFileSync } = require('child_process')
const fs = require('fs')
const path = require('path')

const [jobsFile, outDir, portArg] = process.argv.slice(2)
if (!jobsFile || !outDir || !process.env.GECKODRIVER) {
  console.error('usage: GECKODRIVER=<geckodriver> node shoot_explorer.cjs <jobs.json> <out dir> [port]')
  process.exit(2)
}
const jobs = JSON.parse(fs.readFileSync(jobsFile, 'utf8'))
const PORT = Number(portArg) || 4475
const BASE = `http://127.0.0.1:${PORT}`
const W = 1280
const WAIT_MS = Number(process.env.WAIT_MS) || 150000   // the explorer can take a minute to show a transaction
const H = 1000
fs.mkdirSync(outDir, { recursive: true })
const log = fs.openSync(path.resolve(outDir, '..', 'geckodriver.log'), 'w')
const gd = spawn(process.env.GECKODRIVER, ['--host', '127.0.0.1', '--port', String(PORT)],
  { stdio: ['ignore', log, log], env: { ...process.env, MOZ_HEADLESS: '1' } })
let gdExited = false
gd.on('exit', () => { gdExited = true })
const sleep = (ms) => new Promise((r) => setTimeout(r, ms))

function descendants(pid) {
  let out = []
  try {
    const kids = execFileSync('pgrep', ['-P', String(pid)], { encoding: 'utf8' }).split('\n').filter(Boolean).map(Number)
    for (const k of kids) out = out.concat([k], descendants(k))
  } catch (e) { /* none */ }
  return out
}
function killAll() {
  const pids = [...descendants(gd.pid).reverse(), gd.pid]
  for (const p of pids) { try { process.kill(p, 'SIGKILL') } catch (e) { /* gone */ } }
}
const guard = setTimeout(() => { console.error('timed out'); killAll(); process.exit(3) }, 25 * 60 * 1000)

async function wd(method, url, body) {
  const r = await fetch(BASE + url, { method, headers: { 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body), signal: AbortSignal.timeout(90000) })
  const j = await r.json()
  if (!r.ok) throw new Error(`${method} ${url}: ${JSON.stringify(j.value || j).slice(0, 300)}`)
  return j.value
}

// What the page's text shows: the ID, a result word, and whether a loading spinner is still there.
const PROBE = `
  const hash = arguments[0]
  const t = document.body ? document.body.innerText : ''
  const u = t.toUpperCase()
  const spin = [...document.querySelectorAll('[class*="loader" i], [class*="spinner" i], [class*="loading" i]')]
    .some((e) => e.offsetParent !== null || e.getClientRects().length > 0)
  return {
    hash: u.includes(hash),
    success: /\\bSUCCESS\\b|TESSUCCESS/.test(u),
    result: (u.match(/\\bTE[CSFM][A-Z_]+\\b/) || [null])[0],
    loading: spin || /\\bLOADING\\b/.test(u),
    title: document.title,
    height: Math.ceil(Math.max(document.body ? document.body.scrollHeight : 0, document.documentElement.scrollHeight)),
    chars: t.length,
  }`
// The cookie notice: its own close button, clicked as a visitor would.
const DISMISS = `
  const b = document.querySelector('.osano-cm-dialog__close, .osano-cm-close, [class*="osano"] button[aria-label*="lose" i]')
  if (b) { b.click(); return true }
  return false`

async function main() {
  for (let i = 0; i < 60; i++) {
    try { await wd('GET', '/status'); break } catch (e) { await sleep(500) }
    if (gdExited) throw new Error('geckodriver exited')
  }
  const session = await wd('POST', '/session', { capabilities: { alwaysMatch: {
    browserName: 'firefox', acceptInsecureCerts: false, pageLoadStrategy: 'normal',
    'moz:firefoxOptions': { args: ['-headless', `--width=${W}`, `--height=${H}`], prefs: {
      'gfx.webrender.software': true, 'layers.acceleration.disabled': true, 'webgl.disabled': true,
      'media.hardware-video-decoding.enabled': false, 'browser.cache.disk.enable': false,
      'browser.shell.checkDefaultBrowser': false, 'datareporting.policy.dataSubmissionEnabled': false,
      'toolkit.telemetry.enabled': false, 'app.update.enabled': false } } } } })
  const sid = session.sessionId
  const caps = session.capabilities || {}
  console.log(`firefox ${caps.browserVersion} (${caps.platformName}), headless`)
  await wd('POST', `/session/${sid}/window/rect`, { width: W, height: H })
  const results = []
  for (const job of jobs) {
    const r = { name: job.name, url: job.url, hash: job.hash, started: new Date().toISOString(),
      browser: `firefox ${caps.browserVersion} headless` }
    try {
      await wd('POST', `/session/${sid}/url`, { url: job.url }).catch((e) => { r.load_note = e.message })
      const t0 = Date.now()
      let s = {}
      let ready = false
      r.cookie_notice_closed = false
      r.trace = []
      while (Date.now() - t0 < WAIT_MS) {
        if (!r.cookie_notice_closed) r.cookie_notice_closed = await wd('POST', `/session/${sid}/execute/sync`, { script: DISMISS, args: [] })
        s = await wd('POST', `/session/${sid}/execute/sync`, { script: PROBE, args: [job.hash.toUpperCase()] })
        if (r.trace.length === 0 || r.trace[r.trace.length - 1].state !== `${s.hash}/${s.success}/${s.loading}`) {
          r.trace.push({ ms: Date.now() - t0, state: `${s.hash}/${s.success}/${s.loading}`, chars: s.chars })
        }
        if (s.hash && (s.success || s.result) && !s.loading) { ready = true; break }
        await sleep(1000)
      }
      await sleep(3000)                          // the last requests settle (balances, ledger details)
      if (!r.cookie_notice_closed) r.cookie_notice_closed = await wd('POST', `/session/${sid}/execute/sync`, { script: DISMISS, args: [] })
      s = await wd('POST', `/session/${sid}/execute/sync`, { script: PROBE, args: [job.hash.toUpperCase()] })
      r.ready = ready && s.hash && !s.loading
      Object.assign(r, { shows_hash: s.hash, shows_success: s.success, result_text: s.result, still_loading: s.loading,
        title: s.title, text_chars: s.chars, page_height: s.height, waited_ms: Date.now() - t0 })
      const png = await wd('GET', `/session/${sid}/moz/screenshot/full`)
      const out = path.join(outDir, job.name + '.png')
      fs.mkdirSync(path.dirname(out), { recursive: true })
      fs.writeFileSync(out, Buffer.from(png, 'base64'))
      r.shot = new Date().toISOString()
      console.log(`${job.name}: ${r.ready ? 'loaded' : 'NOT LOADED'} (${r.waited_ms} ms, ${r.result_text || (s.success ? 'success' : '?')})`)
    } catch (e) {
      r.error = e.message
      console.error(`${job.name}: ${e.message}`)
    }
    results.push(r)
    await sleep(1500)                            // a pause between pages: a public site
  }
  fs.writeFileSync(path.join(outDir, 'results.json'), JSON.stringify(results, null, 1))
  await wd('DELETE', `/session/${sid}`).catch(() => {})
  const bad = results.filter((x) => !x.ready).length
  console.log(`shot ${results.filter((x) => x.shot).length} of ${jobs.length} pages; ${bad} not loaded`)
  return bad
}

main().then((bad) => {
  clearTimeout(guard)
  setTimeout(() => { killAll(); process.exit(bad ? 1 : 0) }, 1000)
}, (e) => {
  console.error(e.stack || String(e))
  killAll()
  process.exit(1)
})
