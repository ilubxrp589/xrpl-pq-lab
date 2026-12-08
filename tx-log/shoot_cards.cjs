#!/usr/bin/env node
// Photograph the transaction cards render_cards.py drew: one full-height PNG per card.
//
//   CHROME=/path/to/chrome node shoot_cards.cjs <cards dir> <out dir> <viewport css px> <device scale factor>
//
// screenshots.sh runs it on the render host. One headless Chrome shoots every card, driven over
// --remote-debugging-pipe (no port is opened). It renders on the CPU: no GPU process (--disable-gpu), no Vulkan.
// It has no network either (every host name resolves to nothing): a card is self-contained HTML loaded over
// file://. <out dir>/<run>/<card>.png mirrors <cards dir>/<run>/<card>.html. The browser profile lives in
// <out dir>/../profile and the browser is closed (then killed, by its own PID) when the run ends.
'use strict'
const { spawn } = require('child_process')
const fs = require('fs')
const path = require('path')

const [inDir, outDir, width, scale] = process.argv.slice(2)
const W = Number(width) || 632
const S = Number(scale) || 2
if (!inDir || !outDir || !process.env.CHROME) {
  console.error('usage: CHROME=<chrome> node shoot_cards.cjs <cards dir> <out dir> [css px] [scale]')
  process.exit(2)
}
const cards = []
;(function walk(d) {
  for (const e of fs.readdirSync(d, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
    const p = path.join(d, e.name)
    if (e.isDirectory()) walk(p)
    else if (e.name.endsWith('.html')) cards.push(path.relative(inDir, p))
  }
})(inDir)

const profile = path.resolve(outDir, '..', 'profile')
const flags = [
  '--headless=new', '--remote-debugging-pipe', `--user-data-dir=${profile}`,
  '--no-first-run', '--no-default-browser-check', '--no-sandbox', '--no-zygote', '--disable-dev-shm-usage',
  '--disable-gpu', '--disable-gpu-compositing', '--disable-features=Vulkan,Translate,MediaRouter,OptimizationHints',
  '--disable-extensions', '--disable-background-networking', '--disable-component-update', '--disable-sync',
  '--disable-default-apps', '--mute-audio', '--hide-scrollbars', '--host-resolver-rules=MAP * ~NOTFOUND',
  'about:blank',
]
fs.mkdirSync(outDir, { recursive: true })
const errlog = fs.openSync(path.resolve(outDir, '..', 'chrome.log'), 'w')
const chrome = spawn(process.env.CHROME, flags, { stdio: ['ignore', errlog, errlog, 'pipe', 'pipe'] })
let chromeExited = false
chrome.on('exit', () => { chromeExited = true })
const killChrome = () => { if (!chromeExited) try { process.kill(chrome.pid, 'SIGKILL') } catch (e) { /* gone */ } }
const guard = setTimeout(() => { console.error('timed out'); killChrome(); process.exit(3) }, 20 * 60 * 1000)

// CDP over the pipe: JSON messages, each ended by a NUL byte
const toChrome = chrome.stdio[3]
const fromChrome = chrome.stdio[4]
let buf = Buffer.alloc(0)
let nextId = 0
const waiting = new Map()
const listeners = new Set()
fromChrome.on('data', (d) => {
  buf = Buffer.concat([buf, d])
  let i
  while ((i = buf.indexOf(0)) >= 0) {
    const msg = JSON.parse(buf.subarray(0, i).toString('utf8'))
    buf = buf.subarray(i + 1)
    if (msg.id !== undefined && waiting.has(msg.id)) {
      const { res, rej } = waiting.get(msg.id)
      waiting.delete(msg.id)
      if (msg.error) rej(new Error(`${msg.error.message} (${msg.error.code})`))
      else res(msg.result)
    } else {
      for (const f of listeners) f(msg)
    }
  }
})
function send(method, params = {}, sessionId) {
  const m = { id: ++nextId, method, params }
  if (sessionId) m.sessionId = sessionId
  toChrome.write(JSON.stringify(m) + '\0')
  return new Promise((res, rej) => waiting.set(m.id, { res, rej }))
}
function event(name, sessionId, ms) {
  return new Promise((res, rej) => {
    const t = setTimeout(() => { listeners.delete(f); rej(new Error(`no ${name} within ${ms} ms`)) }, ms)
    const f = (msg) => {
      if (msg.method === name && msg.sessionId === sessionId) { clearTimeout(t); listeners.delete(f); res(msg.params) }
    }
    listeners.add(f)
  })
}

async function main() {
  const { targetId } = await send('Target.createTarget', { url: 'about:blank' })
  const { sessionId } = await send('Target.attachToTarget', { targetId, flatten: true })
  await send('Page.enable', {}, sessionId)
  let ok = 0
  let failed = 0
  for (const rel of cards) {
    try {
      await send('Emulation.setDeviceMetricsOverride', { width: W, height: 800, deviceScaleFactor: S, mobile: false }, sessionId)
      const loaded = event('Page.loadEventFired', sessionId, 15000)
      await send('Page.navigate', { url: 'file://' + path.resolve(inDir, rel) }, sessionId)
      await loaded
      const { result } = await send('Runtime.evaluate', {
        expression: 'document.fonts.ready.then(() => Math.ceil(document.body.getBoundingClientRect().height))',
        awaitPromise: true, returnByValue: true,
      }, sessionId)
      const H = Math.max(200, Number(result.value) || 0)
      const s = H * S > 16000 ? Math.max(1, Math.floor(16000 / H)) : S   // a very tall card: a smaller scale, not a cut-off
      await send('Emulation.setDeviceMetricsOverride', { width: W, height: H, deviceScaleFactor: s, mobile: false }, sessionId)
      const { data } = await send('Page.captureScreenshot', { format: 'png' }, sessionId)
      const out = path.join(outDir, rel.replace(/\.html$/, '.png'))
      fs.mkdirSync(path.dirname(out), { recursive: true })
      fs.writeFileSync(out, Buffer.from(data, 'base64'))
      ok++
    } catch (e) {
      failed++
      console.error(`${rel}: ${e.message}`)
    }
  }
  console.log(`shot ${ok} of ${cards.length} cards at ${W} css px x${S}${failed ? `; ${failed} failed` : ''}`)
  await Promise.race([send('Browser.close').catch(() => {}), new Promise((r) => setTimeout(r, 3000))])
  return failed
}

main().then((failed) => {
  clearTimeout(guard)
  setTimeout(() => { killChrome(); process.exit(failed ? 1 : 0) }, 500)
}, (e) => {
  console.error(e.stack || String(e))
  killChrome()
  process.exit(1)
})
