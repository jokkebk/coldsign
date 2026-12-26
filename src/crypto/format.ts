const SATS_PER_BTC = 100_000_000n

/** Always eight decimals, so that amounts line up and none are abbreviated. */
export function formatBtc(satoshis: bigint): string {
  if (satoshis < 0n) return '-' + formatBtc(-satoshis)
  const fraction = (satoshis % SATS_PER_BTC).toString().padStart(8, '0')
  return `${satoshis / SATS_PER_BTC}.${fraction} BTC`
}
