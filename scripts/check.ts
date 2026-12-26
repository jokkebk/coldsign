// Runs the type check and every test file at the same time.
import { Glob } from 'bun'

const files = [...new Glob('test/*.test.ts').scanSync('.')].sort()
const jobs = [['bunx', 'tsc'], ...files.map((file) => ['bun', 'test', file])]

const results = await Promise.all(jobs.map(async (command) => {
  const started = performance.now()
  const p = Bun.spawn(command, { stdout: 'pipe', stderr: 'pipe' })
  const [out, err, code] = await Promise.all([
    new Response(p.stdout).text(), new Response(p.stderr).text(), p.exited,
  ])
  const seconds = ((performance.now() - started) / 1000).toFixed(1)
  const count = /(\d+) pass/.exec(err)?.[1]
  console.log(`${code === 0 ? 'ok  ' : 'FAIL'} ${command.join(' ')}${count ? ` (${count} tests)` : ''} ${seconds}s`)
  if (code !== 0) console.log(out + err)
  return code
}))
process.exit(results.every((code) => code === 0) ? 0 : 1)
