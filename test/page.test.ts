import { describe, expect, test } from 'bun:test'
import decodeQR from 'qr/decode.js'
import { buildHtml } from '../build'
import { qrMatrix } from '../src/qr'
import { makePsbt } from './helpers'

describe('built page', async () => {
  const html = await buildHtml()
  const sha256 = (text: string) => new Bun.CryptoHasher('sha256').update(text).digest('base64')
  const csp = /http-equiv="Content-Security-Policy" content="([^"]*)"/.exec(html)?.[1] ?? ''

  test('is reproducible', async () => {
    expect(await buildHtml()).toBe(html)
  })

  test('has one script and one style, both locked by hash', () => {
    const scripts = [...html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/g)]
    const styles = [...html.matchAll(/<style\b[^>]*>([\s\S]*?)<\/style>/g)]
    expect([scripts.length, styles.length]).toEqual([1, 1])
    expect(csp).toContain(`script-src 'sha256-${sha256(scripts[0]![1]!)}'`)
    expect(csp).toContain(`style-src 'sha256-${sha256(styles[0]![1]!)}'`)
  })

  test('has a policy without any exception', () => {
    expect(csp).toContain("default-src 'none'")
    expect(csp).toContain("connect-src 'none'")
    expect(csp).toContain("require-trusted-types-for 'script'")
    expect(csp).not.toMatch(/unsafe|self|https?:|data:|blob:|\*/)
    // The policy must come before anything it should apply to.
    expect(html.indexOf('Content-Security-Policy')).toBeLessThan(html.indexOf('<style'))
  })

  test('contains no network, storage, logging or code-from-text APIs', () => {
    for (const api of [
      'fetch(', 'XMLHttpRequest', 'WebSocket', 'EventSource', 'sendBeacon', 'RTCPeerConnection',
      'importScripts', 'import(', 'localStorage', 'sessionStorage', 'indexedDB', 'document.cookie',
      'serviceWorker', 'innerHTML', 'outerHTML', 'insertAdjacentHTML', 'document.write',
      'eval(', 'new Function', 'console.', 'window.open', 'postMessage', 'Math.random', 'location',
    ]) {
      expect(html.includes(api), api).toBe(false)
    }
    expect(html).not.toMatch(/\b(src|href|action)\s*=\s*["']/)
  })

  test('has no autofill or spellcheck on any text field', () => {
    const fields = [...html.matchAll(/<(?:textarea|input type="text")[^>]*>/g)].map((m) => m[0])
    expect(fields).toHaveLength(4)
    for (const field of fields) {
      expect(field).toContain('autocomplete="off"')
      expect(field).toContain('spellcheck="false"')
      expect(field).not.toContain(' name=')
    }
  })
})

test('QR codes decode back to the same text', () => {
  for (const text of ['bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu', makePsbt()]) {
    const scale = 4
    const matrix = qrMatrix(text)
    const size = matrix.length * scale
    const data = new Uint8ClampedArray(size * size * 4).fill(255)
    matrix.forEach((row, y) => row.forEach((dark, x) => {
      if (!dark) return
      for (let dy = 0; dy < scale; dy++) {
        for (let dx = 0; dx < scale; dx++) {
          data.fill(0, ((y * scale + dy) * size + x * scale + dx) * 4, ((y * scale + dy) * size + x * scale + dx) * 4 + 3)
        }
      }
    }))
    expect(decodeQR({ width: size, height: size, data })).toBe(text)
  }
  expect(() => qrMatrix('x'.repeat(4000))).toThrow()
})
