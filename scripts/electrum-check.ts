// Exchanges PSBTs with a real Electrum, running in a container without network
// access. Electrum builds, ColdSign signs, Electrum verifies and finalizes.
// First build the image from an Electrum 4.9.0 checkout in ./electrum:
//   docker build -t coldsign-test-electrum:4.9.0 -f Dockerfile.electrum <dir>
import { reviewPsbt } from '../src/crypto/review'
import { signReviewed } from '../src/crypto/signing'
import { Wallet } from '../src/crypto/wallet'

const cold = Wallet.open(
  'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about',
)

async function electrum(job: object): Promise<any> {
  const script = new URL('./vectors/electrum_psbt.py', import.meta.url).pathname
  const p = Bun.spawn(
    ['docker', 'run', '--rm', '-i', '--network', 'none', '-v', `${script}:/x.py:ro`,
      'coldsign-test-electrum:4.9.0', 'python', '/x.py'],
    { stdin: new Blob([JSON.stringify(job)]), stdout: 'pipe', stderr: 'pipe' },
  )
  const [out, err] = await Promise.all([
    new Response(p.stdout).text(), new Response(p.stderr).text(),
  ])
  if (!out) throw new Error(err)
  return JSON.parse(out)
}

const created = await electrum({
  action: 'create',
  zpub: cold.extendedPublicKey,
  fingerprint: cold.masterFingerprint,
  coins: [[0, 3, 1_000_000], [1, 17, 2_000_000]],
  to: 'bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0',
  amount: 2_500_000,
  change: 498_000,
})
const review = reviewPsbt(created.psbt, cold)
const { psbt, compactPsbt } = signReviewed(review)
const results = await Promise.all(
  [psbt, compactPsbt].map((p) => electrum({ action: 'finalize', psbt: p })),
)
const ok =
  review.txid === created.txid &&
  review.fee === BigInt(created.fee) &&
  results.every((r) => r.valid && r.complete && r.txid === review.txid)
if (!ok) throw new Error(`FAILED: ${JSON.stringify(results)}`)
console.log('ok   Electrum verifies and finalizes what ColdSign signed')

if (process.argv.includes('--save')) {
  const fixture = [{
    name: 'Electrum 4.9.0, two coins to taproot with change', ...created,
    finalTx: results[0].finalTx,
  }]
  await Bun.write('test/vectors/electrum-psbt.json', JSON.stringify(fixture, null, 1) + '\n')
}
