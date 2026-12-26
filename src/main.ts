import { Wallet, type AccountType, type Chain, type Owner } from './crypto/wallet'
import { reviewPsbt, type Review } from './crypto/review'
import { signReviewed } from './crypto/signing'
import { formatBtc } from './crypto/format'
import type { SeedChoice, SeedKind } from './crypto/seed'
import { button, byId, el } from './dom'
import { qrCanvas } from './qr'

const PAGE_SIZE = 5
const TYPING_DELAY_MS = 300
const IDLE_LIMIT_MS = 10 * 60 * 1000
const SEED_LABELS: Record<SeedKind, string> = {
  'bip39': 'BIP39',
  'electrum-segwit': 'Electrum (SegWit)',
  'electrum-standard': 'Electrum (standard)',
}

const onlineGate = byId('online-gate', HTMLDivElement)
const onlineAck = byId('online-ack', HTMLInputElement)
const seedFields = byId('seed-fields', HTMLFieldSetElement)
const mnemonicInput = byId('mnemonic', HTMLTextAreaElement)
const passphraseInput = byId('passphrase', HTMLInputElement)
const statusDiv = byId('status', HTMLDivElement)
const resultsDiv = byId('results', HTMLDivElement)
const signingSection = byId('signing-section', HTMLDivElement)
const psbtInput = byId('psbt-input', HTMLTextAreaElement)
const reviewDiv = byId('review', HTMLDivElement)
const signBtn = byId('sign-btn', HTMLButtonElement)
const signedResult = byId('signed-result', HTMLDivElement)
const signedPsbt = byId('signed-psbt', HTMLTextAreaElement)
const signedQr = byId('signed-qr', HTMLDivElement)
const qrOverlay = byId('qr-modal-overlay', HTMLDivElement)
const qrTitle = byId('qr-modal-title', HTMLSpanElement)
const qrModalCanvas = byId('qr-modal-canvas', HTMLDivElement)
const qrValue = byId('qr-modal-value', HTMLDivElement)

let wallet: Wallet | null = null
let review: Review | null = null
let openTimer: ReturnType<typeof setTimeout>
let reviewTimer: ReturnType<typeof setTimeout>
let idleTimer: ReturnType<typeof setTimeout>

const messageOf = (err: unknown) => (err instanceof Error ? err.message : String(err))

function selectedValue(name: string): string {
  const checked = document.querySelector<HTMLInputElement>(`input[name="${name}"]:checked`)
  if (!checked) throw new Error(`Nothing selected: ${name}`)
  return checked.value
}

// --- Clearing -------------------------------------------------------------

function clearSigned() {
  signedResult.hidden = true
  signedPsbt.value = ''
  signedQr.replaceChildren()
}

/** Any edit makes the reviewed transaction unsignable at once, before any delay. */
function clearReview() {
  clearTimeout(reviewTimer)
  review = null
  signBtn.disabled = true
  reviewDiv.replaceChildren()
  clearSigned()
}

function closeWallet() {
  clearTimeout(openTimer)
  clearReview()
  hideQr()
  wallet?.wipe()
  wallet = null
  statusDiv.replaceChildren()
  resultsDiv.replaceChildren()
  signingSection.hidden = true
}

function clearEverything() {
  closeWallet()
  mnemonicInput.value = ''
  passphraseInput.value = ''
  psbtInput.value = ''
}

// --- Wallet ---------------------------------------------------------------

function openWallet() {
  closeWallet()
  if (!mnemonicInput.value.trim()) return
  try {
    wallet = Wallet.open(mnemonicInput.value, {
      passphrase: passphraseInput.value,
      seed: selectedValue('seedType') as SeedChoice,
      account: selectedValue('derivation') as AccountType | 'auto',
    })
    renderWallet(wallet)
  } catch (err) {
    closeWallet()
    statusDiv.append(el('div', 'error', messageOf(err)))
    return
  }
  signingSection.hidden = false
  updateReview()
}

function openWalletSoon() {
  closeWallet()
  openTimer = setTimeout(openWallet, TYPING_DELAY_MS)
}

function renderWallet(w: Wallet) {
  const facts = [
    `Seed type: ${SEED_LABELS[w.seedKind]}`,
    `Derivation: ${w.account.description} (${w.account.base})`,
    `Passphrase: ${passphraseInput.value ? `YES, ${passphraseInput.value.length} characters including spaces` : 'none'}`,
    `Master fingerprint: ${w.masterFingerprint}`,
  ]
  statusDiv.append(...facts.map((fact) => el('div', 'seed-info', fact)))
  if (w.nonStandard) {
    statusDiv.append(
      el('div', 'error', 'This seed type is not normally used with the selected derivation. ' +
        'Other wallets will show different addresses for this seed.'),
    )
  }

  const key = w.extendedPublicKey
  resultsDiv.append(
    el('div', 'box',
      el('div', 'box-title', 'Extended public key (watch-only) ',
        el('span', 'derivation-path', w.account.base)),
      el('div', 'mono-block', key),
      el('div', 'actions', copyButton(() => key),
        button('QR', 'small', () => showQr(key, 'Extended public key'))),
      el('div', 'hint', 'It cannot spend, but it reveals all your addresses.'),
    ),
    addressList(w, 0, 'Receiving addresses'),
    addressList(w, 1, 'Change addresses'),
  )
}

function addressList(w: Wallet, chain: Chain, title: string): HTMLElement {
  const list = el('ul', 'address-list')
  let shown = 0
  const showMore = () => {
    for (const end = shown + PAGE_SIZE; shown < end; shown++) {
      const { index, address, path } = w.address(chain, shown)
      list.append(
        el('li', 'address-item',
          el('span', 'address-index', `${index}:`),
          el('span', 'address-value', address),
          copyButton(() => address),
          button('QR', 'small', () => showQr(address, path))),
      )
    }
  }
  showMore()
  return el('div', 'section',
    el('div', 'result-header', `${title} `,
      el('span', 'derivation-path', `${w.account.base}/${chain}/x`)),
    list,
    button(`Show ${PAGE_SIZE} more`, 'small', showMore))
}

// --- Transaction review ---------------------------------------------------

function updateReview() {
  clearReview()
  if (!wallet || !psbtInput.value.trim()) return
  try {
    review = reviewPsbt(psbtInput.value, wallet)
    renderReview(review)
  } catch (err) {
    clearReview()
    reviewDiv.append(
      el('div', 'error', el('strong', '', 'Refusing to sign. '), messageOf(err)),
    )
  }
}

function updateReviewSoon() {
  clearReview()
  reviewTimer = setTimeout(updateReview, TYPING_DELAY_MS)
}

/** Full address in groups of four; copying it still gives the plain address. */
function fullAddress(address: string): HTMLElement {
  const groups = address.match(/.{1,4}/g) ?? []
  return el('div', 'full-address', ...groups.map((group) => el('span', '', group)))
}

const ownerLabel = (owner: Owner) =>
  `${owner.chain === 1 ? 'Change' : 'Receiving address'}, verified from seed: ${owner.path}`

function renderReview(r: Review) {
  const checks: HTMLInputElement[] = []
  const confirmation = (text: string) => {
    const box = el('input')
    box.type = 'checkbox'
    box.addEventListener('change', () => {
      signBtn.disabled = review !== r || !checks.every((c) => c.checked)
    })
    checks.push(box)
    return el('label', 'confirm', box, el('span', '', text))
  }

  const external = r.outputs.filter((o) => !o.owner)
  const own = r.outputs.filter((o) => o.owner)

  reviewDiv.append(el('h3', '', 'Leaving this wallet'))
  for (const output of external) {
    reviewDiv.append(
      el('div', 'box external',
        el('div', 'amount', formatBtc(output.amount)),
        el('div', 'hint', 'to'),
        fullAddress(output.address),
        confirmation('I compared the whole address and the amount with their original source')),
    )
  }
  if (external.length === 0) {
    reviewDiv.append(
      el('div', 'box', 'Nothing: every output returns to this wallet.',
        confirmation('I intend to move coins within my own wallet')),
    )
  }

  if (own.length > 0) reviewDiv.append(el('h3', '', 'Returning to this wallet'))
  for (const output of own) {
    reviewDiv.append(
      el('div', 'box own',
        el('div', 'amount', formatBtc(output.amount)),
        fullAddress(output.address),
        el('div', 'hint', ownerLabel(output.owner!))),
    )
  }

  const row = (label: string, value: string) =>
    el('div', 'tx-item', el('span', '', label), el('span', 'mono', value))
  reviewDiv.append(
    el('h3', '', 'Totals'),
    el('div', 'box',
      row(`Spending ${r.inputs.length} coin(s)`, formatBtc(r.totalIn)),
      row('Leaving this wallet', formatBtc(r.totalExternal)),
      row('Returning to this wallet', formatBtc(r.totalOwn)),
      row('Network fee', formatBtc(r.fee)),
      row('Fee rate', `about ${r.feeRate.toFixed(1)} sat/vB (${r.fee} sat)`),
      r.notBefore ? row('Cannot confirm before', r.notBefore) : null),
    el('h3', '', 'Coins being spent'),
    el('div', 'box', ...r.inputs.map((input) =>
      el('div', 'coin',
        row(input.owner.path, formatBtc(input.amount)),
        el('div', 'hint mono', input.address),
        el('div', 'hint mono', input.outpoint)))),
    el('h3', '', 'Transaction ID'),
    el('div', 'mono-block', r.txid),
  )

  for (const caution of r.cautions) {
    reviewDiv.append(el('div', 'error', el('strong', '', 'Caution: '), caution,
      confirmation('I understand and want to continue')))
  }
}

function sign() {
  clearSigned()
  if (!review || signBtn.disabled) return
  try {
    const { psbt, compactPsbt } = signReviewed(review)
    signedPsbt.value = psbt
    signedQr.replaceChildren(...signedQrContent(psbt, compactPsbt))
    signedResult.hidden = false
  } catch (err) {
    clearReview()
    reviewDiv.append(el('div', 'error', 'Signing failed, nothing was signed: ', messageOf(err)))
  }
}

function signedQrContent(psbt: string, compactPsbt: string): HTMLElement[] {
  try {
    return [qrCanvas(psbt, 320)]
  } catch {
    // Does not fit; try without the previous transactions.
  }
  try {
    return [
      qrCanvas(compactPsbt, 320),
      el('div', 'hint', 'This QR code leaves out the previous transactions to save space.'),
    ]
  } catch {
    return [el('div', 'hint', 'Too large for one QR code. Use the text above.')]
  }
}

// --- QR window and clipboard ----------------------------------------------

function showQr(value: string, title: string) {
  qrTitle.textContent = title
  qrValue.textContent = value
  qrModalCanvas.replaceChildren(qrCanvas(value, 280))
  qrOverlay.hidden = false
}

function hideQr() {
  qrOverlay.hidden = true
  qrTitle.textContent = ''
  qrValue.textContent = ''
  qrModalCanvas.replaceChildren()
}

function copyButton(text: () => string): HTMLButtonElement {
  const node = button('Copy', 'small', async () => {
    let label = 'Copied!'
    try {
      await navigator.clipboard.writeText(text())
    } catch {
      label = 'Copy failed'
    }
    node.textContent = label
    setTimeout(() => (node.textContent = 'Copy'), 1500)
  })
  return node
}

// --- Network state --------------------------------------------------------

function updateOnlineGate() {
  const blocked = navigator.onLine && !onlineAck.checked
  onlineGate.hidden = !navigator.onLine
  seedFields.disabled = blocked
  if (blocked) clearEverything()
}

function restartIdleTimer() {
  clearTimeout(idleTimer)
  idleTimer = setTimeout(clearEverything, IDLE_LIMIT_MS)
}

// --- Wiring ---------------------------------------------------------------

mnemonicInput.addEventListener('input', openWalletSoon)
passphraseInput.addEventListener('input', openWalletSoon)
for (const name of ['seedType', 'derivation']) {
  for (const radio of document.getElementsByName(name)) radio.addEventListener('change', openWallet)
}
psbtInput.addEventListener('input', updateReviewSoon)
signBtn.addEventListener('click', sign)
byId('clear-btn', HTMLButtonElement).addEventListener('click', clearEverything)
byId('signed-copy', HTMLSpanElement).append(copyButton(() => signedPsbt.value))

byId('qr-modal-close', HTMLButtonElement).addEventListener('click', hideQr)
qrOverlay.addEventListener('click', (e) => {
  if (e.target === qrOverlay) hideQr()
})
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') hideQr()
})

for (const event of ['pointerdown', 'pointermove', 'keydown', 'input', 'scroll']) {
  document.addEventListener(event, restartIdleTimer, { passive: true })
}

onlineAck.addEventListener('change', updateOnlineGate)
window.addEventListener('offline', updateOnlineGate)
window.addEventListener('online', () => {
  onlineAck.checked = false
  updateOnlineGate()
})

// Also covers browsers that restore form contents or keep the page in memory.
window.addEventListener('pagehide', clearEverything)
window.addEventListener('pageshow', () => {
  onlineAck.checked = false
  clearEverything()
  updateOnlineGate()
})

clearEverything()
updateOnlineGate()
restartIdleTimer()
