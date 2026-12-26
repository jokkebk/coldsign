// Builds dist/coldsign.html: one self-contained file with a hash-locked CSP.
//
// The output is deliberately not minified so that it can be read and diffed.
// Bundler output can change between Bun versions, so the version is enforced:
// the same commit must always give the same SHA-256.
import { mkdir } from 'node:fs/promises'
import pkg from './package.json'

const PLACEHOLDER_CSP = '<!-- CSP: inserted by build.ts -->'
const SCRIPT_TAG = '<script type="module" src="./src/main.ts"></script>'

const sha256 = (data: string, encoding: 'base64' | 'hex') =>
  new Bun.CryptoHasher('sha256').update(data).digest(encoding)

function replaceOnce(text: string, search: string, replacement: string): string {
  if (text.split(search).length !== 2) throw new Error(`Expected exactly one: ${search}`)
  // A function replacement, so "$" sequences in the bundle are not interpreted.
  return text.replace(search, () => replacement)
}

export async function buildHtml(): Promise<string> {
  const wanted = pkg.packageManager.replace('bun@', '')
  if (Bun.version !== wanted) {
    throw new Error(`Build needs Bun ${wanted} to be reproducible, this is ${Bun.version}`)
  }

  const result = await Bun.build({
    entrypoints: ['./src/main.ts'],
    root: '.',
    target: 'browser',
    format: 'iife',
    minify: false,
    sourcemap: 'none',
    throw: true,
  })
  if (result.outputs.length !== 1) throw new Error('Expected a single bundle')

  const script = await result.outputs[0]!.text()
  if (/<\/script|<!--/i.test(script)) throw new Error('Bundle cannot be inlined safely')

  let html = await Bun.file('./coldsign.html').text()
  const styles = [...html.matchAll(/<style>([\s\S]*?)<\/style>/g)]
  if (styles.length !== 1) throw new Error('Expected exactly one <style> block')
  if (/\sstyle=|\son[a-z]+=/i.test(html)) throw new Error('Inline style or event attributes')

  const csp = [
    "default-src 'none'",
    `script-src 'sha256-${sha256(script, 'base64')}'`,
    `style-src 'sha256-${sha256(styles[0]![1]!, 'base64')}'`,
    "connect-src 'none'",
    "img-src 'none'",
    "form-action 'none'",
    "base-uri 'none'",
    "require-trusted-types-for 'script'",
    "trusted-types 'none'",
  ].join('; ')

  html = replaceOnce(
    html,
    PLACEHOLDER_CSP,
    `<meta http-equiv="Content-Security-Policy" content="${csp}">`,
  )
  // The script must stay at the end of <body>: a classic script is not deferred.
  return replaceOnce(html, SCRIPT_TAG, `<script>${script}</script>`)
}

if (import.meta.main) {
  const html = await buildHtml()
  await mkdir('dist', { recursive: true })
  await Bun.write('dist/coldsign.html', html)
  await Bun.write('dist/SHA256SUMS', `${sha256(html, 'hex')}  coldsign.html\n`)
  console.log(`${sha256(html, 'hex')}  dist/coldsign.html (${html.length} bytes)`)
}
