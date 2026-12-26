// Drives dist/coldsign.html over file:// in headless Chrome with a throwaway
// profile, using public test vectors only. Run: bun run test:browser
import { mkdtemp, rm } from 'node:fs/promises'
import { existsSync } from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { makePsbt, ownScript, scriptOf, STRANGER, wallet, ABANDON } from '../test/helpers'
import { reviewPsbt } from '../src/crypto/review'
import { signReviewed } from '../src/crypto/signing'

const CHROME = process.env.CHROME ?? [
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
  join(homedir(), 'Applications/Google Chrome.app/Contents/MacOS/Google Chrome'),
  '/usr/bin/google-chrome',
  '/usr/bin/chromium',
].find((path) => existsSync(path)) ?? 'chrome'
const page = `file://${resolve('dist/coldsign.html')}`
const profile = await mkdtemp(join(tmpdir(), 'coldsign-chrome-'))
const chrome = Bun.spawn([
  CHROME, '--headless=new', '--remote-debugging-port=0', `--user-data-dir=${profile}`,
  '--no-first-run', '--window-size=900,1400', 'about:blank',
], { stdout: 'ignore', stderr: 'pipe' })

// Stands in for an attacker's server: nothing may ever reach it.
const arrived: string[] = []
const server = Bun.serve({
  port: 0,
  hostname: '127.0.0.1',
  fetch(request) {
    arrived.push(`${request.method} ${new URL(request.url).pathname}`)
    return new Response('x', { headers: { 'Access-Control-Allow-Origin': '*' } })
  },
})
const target = `127.0.0.1:${server.port}`

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms))
const requests: string[] = []
const problems: string[] = []
let failed = 0

function check(ok: unknown, what: string) {
  if (!ok) failed++
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${what}`)
}

async function connect() {
  let log = ''
  const reader = chrome.stderr.getReader()
  for (let r = await reader.read(); !r.done; r = await reader.read()) {
    log += new TextDecoder().decode(r.value)
    const port = /DevTools listening on ws:\/\/127\.0\.0\.1:(\d+)/.exec(log)?.[1]
    if (port) {
      const tabs: any = await (await fetch(`http://127.0.0.1:${port}/json`)).json()
      return new WebSocket(tabs.find((t: any) => t.type === 'page').webSocketDebuggerUrl)
    }
  }
  throw new Error(`Chrome did not start: ${log}`)
}

async function main() {
  const ws = await connect()
  await new Promise((r) => (ws.onopen = r))
  const waiting = new Map<number, { resolve: (v: any) => void; reject: (e: Error) => void }>()
  let id = 0
  ws.onmessage = ({ data }) => {
    const m = JSON.parse(data as string)
    if (m.id) {
      const w = waiting.get(m.id)!
      waiting.delete(m.id)
      m.error ? w.reject(new Error(m.error.message)) : w.resolve(m.result)
    } else if (m.method === 'Network.requestWillBeSent') requests.push(m.params.request.url)
    else if (m.method === 'Runtime.exceptionThrown') problems.push(JSON.stringify(m.params))
    else if (m.method === 'Runtime.consoleAPICalled') problems.push(JSON.stringify(m.params.args))
  }
  const cdp = (method: string, params: object = {}): Promise<any> =>
    new Promise((resolve, reject) => {
      waiting.set(++id, { resolve, reject })
      ws.send(JSON.stringify({ id, method, params }))
    })
  const js = async (expression: string): Promise<any> => {
    const r = await cdp('Runtime.evaluate', {
      expression, awaitPromise: true, returnByValue: true, userGesture: true,
    })
    if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? 'error')
    return r.result.value
  }
  const network = (offline: boolean) => cdp('Network.emulateNetworkConditions', {
    offline, latency: 0, downloadThroughput: -1, uploadThroughput: -1,
  })
  const $ = (id: string) => `document.getElementById('${id}')`
  /** Types like a user: focus, select all, insert. */
  const type = async (id: string, text: string) => {
    await js(`${$(id)}.focus(); ${$(id)}.select()`)
    await cdp('Input.insertText', { text })
    await sleep(700)
  }
  const text = (id: string) => js(`${$(id)}.innerText`)
  const screenshot = async (name: string) => {
    const { data } = await cdp('Page.captureScreenshot', { captureBeyondViewport: true })
    if (process.env.SHOTS) await Bun.write(join(process.env.SHOTS, name), Buffer.from(data, 'base64'))
  }

  for (const domain of ['Page', 'Runtime', 'Network']) await cdp(`${domain}.enable`)
  await cdp('Page.navigate', { url: page })
  await sleep(500)

  check(await js(`navigator.onLine && ${$('seed-fields')}.disabled && !${$('online-gate')}.hidden`),
    'online: seed entry is blocked and a warning is shown')
  await network(true)
  await sleep(300)
  check(await js(`!navigator.onLine && !${$('seed-fields')}.disabled && ${$('online-gate')}.hidden`),
    'offline: seed entry is open')

  // Wallet
  await type('mnemonic', ABANDON)
  const results = await text('results')
  check(results.includes(wallet.extendedPublicKey) && results.includes(wallet.address(0, 4).address) &&
    results.includes(wallet.address(1, 4).address), 'BIP84 vector: public key and addresses shown')
  check((await text('status')).includes('73c5da0a'), 'master fingerprint shown')
  await js(`[...document.querySelectorAll('button')].find(b => b.textContent === 'Show 5 more').click()`)
  check((await text('results')).includes(wallet.address(0, 9).address), 'more addresses on demand')
  await js(`[...document.querySelectorAll('#results button')].find(b => b.textContent === 'QR').click()`)
  check(await js(`document.querySelectorAll('#qr-modal-canvas canvas').length === 1`), 'QR window opens')
  await js(`${$('qr-modal-close')}.click()`)

  // Signing
  const good = makePsbt()
  const expected = signReviewed(reviewPsbt(good, wallet)).psbt
  await type('psbt-input', good)
  const shown = (await js(`${$('review')}.textContent`)) as string
  check(shown.includes(STRANGER) && shown.includes('0.00400000 BTC') &&
    shown.includes('0.00001000 BTC') && shown.includes(reviewPsbt(good, wallet).txid),
    'review shows full address, amount, fee and transaction ID')
  check(await js(`${$('sign-btn')}.disabled`), 'cannot sign before confirming the address')
  await js(`${$('sign-btn')}.disabled = false; ${$('sign-btn')}.disabled = true;
    document.querySelectorAll('#review input').forEach(i => i.click())`)
  check(await js(`!${$('sign-btn')}.disabled`), 'can sign after confirming')
  await screenshot('review.png')
  await js(`${$('sign-btn')}.click()`)
  check((await js(`${$('signed-psbt')}.value`)) === expected, 'signed PSBT is the one the tests verify')
  check(await js(`document.querySelectorAll('#signed-qr canvas').length === 1`), 'signed PSBT as QR')
  await screenshot('signed.png')

  // Swapping the PSBT after confirming must not leave anything signable.
  const swapped = makePsbt({ payments: [{ script: scriptOf(wallet.address(0, 9).address), amount: 999_000n }] })
  check(await js(`(() => {
    const input = ${$('psbt-input')}
    input.value = '${swapped}'
    input.dispatchEvent(new Event('input'))
    ${$('sign-btn')}.click()
    return ${$('sign-btn')}.disabled && ${$('review')}.childElementCount === 0 &&
      ${$('signed-psbt')}.value === '' && ${$('signed-result')}.hidden
  })()`), 'editing the PSBT withdraws review and signature at once')

  for (const [psbt, message, what] of [
    [makePsbt({ coins: [{ amount: 100_000_000n }], payments: [{ amount: 1000n }] }), 'over the limit', 'absurd fee'],
    [makePsbt({ coins: [{ input: { nonWitnessUtxo: undefined } }] }), 'cannot be verified', 'unproven amount'],
    [makePsbt({ coins: [{ script: scriptOf(STRANGER) }] }), 'does not belong', 'foreign coin'],
    ['cHNidP<img src=x onerror=alert(1)>', 'Refusing', 'garbage with markup'],
  ] as const) {
    await type('psbt-input', psbt)
    check((await text('review')).includes('Refusing to sign') && (await text('review')).includes(message) &&
      (await js(`${$('sign-btn')}.disabled && !document.querySelector('#review img')`)), `refuses: ${what}`)
  }
  await type('psbt-input', makePsbt({
    payments: [{ amount: 400_000n }, { script: ownScript(1, 0), amount: 580_000n }],
  }))
  await js(`document.querySelector('#review input').click()`)
  check(await js(`${$('sign-btn')}.disabled && document.querySelectorAll('#review input').length === 3`),
    'each caution needs its own confirmation')
  await screenshot('caution.png')

  // Isolation. These run inside the page, under its policy.
  await network(false)
  await sleep(300)
  check(await js(`${$('mnemonic')}.value === '' && ${$('seed-fields')}.disabled &&
    ${$('results')}.childElementCount === 0`), 'going online clears the seed')
  await js(`${$('online-ack')}.click()`)
  check(await js(`!${$('seed-fields')}.disabled`), 'online testing needs an explicit confirmation')
  const attempts = await js(`(async () => {
    const violations = []
    document.addEventListener('securitypolicyviolation', e => violations.push(e.effectiveDirective))
    const tried = {}
    const attempt = async (name, f) => { try { await f(); tried[name] = 'no error' } catch (e) { tried[name] = e.name } }
    await attempt('fetch', () => fetch('http://${target}/fetch'))
    await attempt('beacon', () => { navigator.sendBeacon('http://${target}/beacon', 'x') })
    await attempt('websocket', () => new Promise((ok, no) => { const w = new WebSocket('ws://${target}/websocket'); w.onopen = ok; w.onerror = () => no(new TypeError()) }))
    await attempt('image', () => new Promise((ok, no) => { const i = new Image(); i.onload = ok; i.onerror = () => no(new TypeError()); i.src = 'http://${target}/image' }))
    await attempt('innerHTML', () => { document.body.lastElementChild.innerHTML = '<b>x</b>' })
    await attempt('script', () => { const s = document.createElement('script'); s.textContent = 'window.pwned = 1'; document.body.append(s); if (!window.pwned) throw new TypeError() })
    await attempt('form', () => { const f = document.createElement('form'); f.action = 'http://${target}/form'; document.body.append(f); f.submit(); throw new TypeError() })
    await new Promise(r => setTimeout(r, 300))
    return { tried, violations }
  })()`)
  for (const [name, outcome] of Object.entries(attempts.tried)) {
    // sendBeacon never reports failure; the server below is what counts.
    if (name !== 'beacon') check(outcome !== 'no error', `policy blocks ${name} (${outcome})`)
  }
  check(attempts.violations.length >= 6, `violations reported: ${attempts.violations.join(', ')}`)
  check(arrived.length === 0, `nothing reached the test server ${arrived.join(', ')}`)
  await cdp('Page.navigate', { url: `http://${target}/control` })
  await sleep(300)
  check(arrived.includes('GET /control'), 'control: the test server was reachable')
  await cdp('Page.navigate', { url: page })
  await sleep(500)
  await js(`${$('online-ack')}.click()`)
  problems.length = 0 // the attempts above may log

  // Clearing
  await type('mnemonic', ABANDON)
  await type('passphrase', 'TREZOR')
  check((await text('status')).includes('b4e3f5ed'), 'passphrase gives the independent wallet\'s fingerprint')
  await js(`${$('clear-btn')}.click()`)
  const isEmpty = `['mnemonic', 'passphrase', 'psbt-input', 'signed-psbt'].every(i => document.getElementById(i).value === '') &&
    ['status', 'results', 'review'].every(i => document.getElementById(i).childElementCount === 0)`
  check(await js(isEmpty), 'Clear everything empties the page')
  await type('mnemonic', ABANDON)
  await cdp('Page.reload')
  await sleep(500)
  check(await js(isEmpty), 'reload leaves nothing behind')

  check(problems.length === 0, `no exceptions or console output ${problems.join('\n')}`)
  check(requests.every((url) => url === page || url.startsWith(`http://${target}/`)),
    'the page requested nothing but its own file')
  ws.close()
}

try {
  await main()
} finally {
  server.stop(true)
  chrome.kill()
  await chrome.exited
  await rm(profile, { recursive: true, force: true })
}
process.exit(failed ? 1 : 0)
