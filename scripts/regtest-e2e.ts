// End-to-end check against Bitcoin Core on a private regtest chain, in a
// container without network access: Core creates and funds a watch-only wallet
// from ColdSign's public key, builds PSBTs, ColdSign signs them, Core accepts
// and mines them. Needs Docker. Run: bun run test:e2e
import { createBase58check, hex } from '@scure/base'
import { sha256 } from '@noble/hashes/sha2.js'
import { OutScript, Address, TEST_NETWORK } from '@scure/btc-signer'
import { reviewPsbt } from '../src/crypto/review'
import { signReviewed } from '../src/crypto/signing'
import { describeScript } from '../src/crypto/address'
import { Wallet } from '../src/crypto/wallet'

const IMAGE =
  'bitcoin/bitcoin@sha256:4c7b3041e3be2f48ed8422d235067d583f5bc37d157682932a29fa4f437dfec8' // 32.1
const REGTEST = { ...TEST_NETWORK, bech32: 'bcrt' }
const container = `coldsign-e2e-${process.pid}`
const base58check = createBase58check(sha256)

async function docker(...args: string[]): Promise<string> {
  const p = Bun.spawn(['docker', ...args], { stdout: 'pipe', stderr: 'pipe' })
  const [out, err, code] = await Promise.all([
    new Response(p.stdout).text(), new Response(p.stderr).text(), p.exited,
  ])
  if (code !== 0) throw new Error(`docker ${args[0]}: ${err || out}`)
  return out.trim()
}

/** JSON-RPC through bitcoin-cli; amounts stay strings to avoid rounding. */
async function rpc(wallet: string, method: string, ...params: unknown[]): Promise<any> {
  const args = params.map((p) => (typeof p === 'string' ? p : JSON.stringify(p)))
  const out = await docker(
    'exec', '-u', 'bitcoin', container, 'bitcoin-cli', '-regtest', '-rpcwait',
    ...(wallet ? [`-rpcwallet=${wallet}`] : []), method, ...args,
  )
  try {
    return JSON.parse(out)
  } catch {
    return out
  }
}

function assert(ok: unknown, what: string): void {
  if (!ok) throw new Error(`FAILED: ${what}`)
  console.log(`ok   ${what}`)
}

const sats = (amount: number) => BigInt(Math.round(amount * 1e8))
const scriptOf = (address: string) =>
  hex.encode(OutScript.encode(Address(REGTEST).decode(address) as never))

async function main() {
  const mnemonic =
    'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about'
  const cold = Wallet.open(mnemonic)
  // Same key, with regtest version bytes so that Core accepts it.
  const tpub = base58check.encode(
    Uint8Array.of(0x04, 0x35, 0x87, 0xcf, ...base58check.decode(cold.extendedPublicKey).slice(4)),
  )

  await rpc('', 'createwallet', 'miner')
  await rpc('', '-named', 'createwallet', 'wallet_name=watch', 'disable_private_keys=true', 'blank=true')
  const descriptors = await Promise.all([0, 1].map(async (chain) => {
    const { descriptor } = await rpc('', 'getdescriptorinfo',
      `wpkh([${cold.masterFingerprint}/84h/0h/0h]${tpub}/${chain}/*)`)
    return { desc: descriptor, active: true, internal: chain === 1, timestamp: 'now', range: [0, 99] }
  }))
  const imported = await rpc('watch', 'importdescriptors', descriptors)
  assert(imported.every((r: any) => r.success), 'Core imports the ColdSign public key')

  const minerAddress = await rpc('miner', 'getnewaddress')
  await rpc('miner', 'generatetoaddress', 101, minerAddress)

  const received: string[] = []
  for (let i = 0; i < 4; i++) received.push(await rpc('watch', 'getnewaddress', '', 'bech32'))
  assert(
    received.every((a, i) => describeScript(hex.decode(scriptOf(a)))!.address === cold.address(0, i).address),
    'Core and ColdSign derive the same receiving addresses',
  )
  for (const address of received) await rpc('miner', 'sendtoaddress', address, 0.5)
  await rpc('miner', 'generatetoaddress', 1, minerAddress)

  const fixtures: object[] = []
  // One coin; several coins with change; everything without change. All address types.
  const cases = [
    { name: 'one coin with change', type: 'bech32', amount: 0.1, subtract: false, compact: false },
    { name: 'several coins with change', type: 'bech32m', amount: 1.1, subtract: false, compact: true },
    { name: 'pay to a p2sh address', type: 'p2sh-segwit', amount: 0.2, subtract: false, compact: false },
    { name: 'everything, to a legacy address', type: 'legacy', amount: 0, subtract: true, compact: true },
  ]
  for (const { name, type, amount, subtract, compact } of cases) {
    const destination = await rpc('miner', 'getnewaddress', '', type)
    const value = subtract ? (await rpc('watch', 'getbalances')).mine.trusted : amount
    const { psbt, fee } = await rpc('watch', 'walletcreatefundedpsbt', [], [{ [destination]: value }], 0, {
      fee_rate: 10, ...(subtract ? { subtractFeeFromOutputs: [0] } : {}),
    }, true, 2, 0)
    const decoded = await rpc('', 'decodepsbt', psbt)

    const review = reviewPsbt(psbt, cold)
    assert(review.txid === decoded.tx.txid, `${name}: same txid as Core`)
    assert(review.fee === sats(fee), `${name}: same fee as Core (${review.fee} sat)`)
    const external = review.outputs.filter((o) => !o.owner)
    assert(
      external.length === 1 &&
        external[0]!.address === describeScript(hex.decode(scriptOf(destination)))!.address &&
        (subtract || external[0]!.amount === sats(amount)),
      `${name}: destination and amount shown correctly`,
    )
    assert(review.outputs.length === (subtract ? 1 : 2), `${name}: change recognised`)

    const signed = signReviewed(review)
    const final = await rpc('', 'finalizepsbt', compact ? signed.compactPsbt : signed.psbt)
    assert(final.complete, `${name}: Core finalizes the ${compact ? 'compact' : 'full'} PSBT`)
    const { vsize } = await rpc('', 'decoderawtransaction', final.hex)
    const estimated = Number(review.fee) / review.feeRate
    assert(estimated >= vsize && estimated < vsize * 1.03, `${name}: size estimate ${estimated} for ${vsize} vB`)
    const [accepted] = await rpc('', 'testmempoolaccept', [final.hex])
    assert(accepted.allowed, `${name}: accepted by Core's mempool rules`)
    const txid = await rpc('', 'sendrawtransaction', final.hex)
    await rpc('miner', 'generatetoaddress', 1, minerAddress)
    const mined = await rpc('watch', 'gettransaction', txid)
    assert(txid === review.txid && mined.confirmations === 1, `${name}: mined`)
    fixtures.push({ name, psbt, txid, fee: Number(review.fee), finalTx: final.hex })
  }

  const left = (await rpc('watch', 'getbalances')).mine.trusted
  assert(left === 0, 'nothing is left in the watched wallet')

  if (process.argv.includes('--save')) {
    await Bun.write('test/vectors/core-regtest.json', JSON.stringify(fixtures, null, 1) + '\n')
  }
}

await docker('run', '-d', '--rm', '--network', 'none', '--name', container, IMAGE,
  '-regtest', '-fallbackfee=0.0001', '-listen=0')
try {
  await main()
} finally {
  await docker('kill', container)
}
