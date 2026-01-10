import { validateMnemonic, mnemonicToSeed, normalizeMnemonic } from './crypto/bip39'
import { detectElectrumSeedType, electrumMnemonicToSeed } from './crypto/electrum'
import { deriveAddresses, deriveZpub, DERIVATION_PATHS, getAddressPath } from './crypto/bip84'
import { parsePsbt, signPsbt, formatBtc } from './crypto/signing'
import type { DerivedAddress, DerivationType } from './crypto/bip84'
import type { ParsedPsbt } from './crypto/signing'
import QRCode from 'qrcode'

type SeedType = 'auto' | 'bip39' | 'electrum'

interface GenerationResult {
  receiving: DerivedAddress[]
  change: DerivedAddress[]
  seedType: 'bip39' | 'electrum'
  electrumType?: string
  seed: Uint8Array
  zpub: string
}

let currentSeed: Uint8Array | null = null
let currentDerivation: DerivationType = 'bip84'
let receivingCount = 5
let changeCount = 5

function getSelectedSeedType(): SeedType {
  const radios = document.getElementsByName('seedType') as NodeListOf<HTMLInputElement>
  for (const radio of radios) {
    if (radio.checked) return radio.value as SeedType
  }
  return 'auto'
}

function getSelectedDerivation(): DerivationType {
  const radios = document.getElementsByName('derivation') as NodeListOf<HTMLInputElement>
  for (const radio of radios) {
    if (radio.checked) return radio.value as DerivationType
  }
  return 'bip84'
}

function generateAddresses(mnemonic: string, seedType: SeedType, derivation: DerivationType): GenerationResult {
  const normalized = normalizeMnemonic(mnemonic)
  const words = normalized.split(' ')

  if (words.length !== 12) {
    throw new Error(`Expected 12 words, got ${words.length}`)
  }

  let seed: Uint8Array
  let detectedSeedType: 'bip39' | 'electrum'
  let electrumType: string | undefined

  if (seedType === 'bip39') {
    if (!validateMnemonic(normalized)) {
      throw new Error('Invalid BIP39 mnemonic (checksum failed)')
    }
    seed = mnemonicToSeed(normalized)
    detectedSeedType = 'bip39'
  } else if (seedType === 'electrum') {
    electrumType = detectElectrumSeedType(normalized) || undefined
    if (!electrumType) {
      throw new Error('Not a valid Electrum seed (version prefix not recognized)')
    }
    seed = electrumMnemonicToSeed(normalized)
    detectedSeedType = 'electrum'
  } else {
    // Auto-detect
    const isBip39Valid = validateMnemonic(normalized)
    electrumType = detectElectrumSeedType(normalized) || undefined

    if (isBip39Valid) {
      seed = mnemonicToSeed(normalized)
      detectedSeedType = 'bip39'
    } else if (electrumType) {
      seed = electrumMnemonicToSeed(normalized)
      detectedSeedType = 'electrum'
    } else {
      throw new Error('Could not identify seed format.')
    }
  }

  return {
    receiving: deriveAddresses(seed, derivation, 0, receivingCount),
    change: deriveAddresses(seed, derivation, 1, changeCount),
    seedType: detectedSeedType,
    electrumType,
    seed,
    zpub: deriveZpub(seed, derivation)
  }
}

function renderAddressList(
  addresses: DerivedAddress[],
  title: string,
  chainPath: string,
  showMoreId: string
): string {
  let html = `
    <div class="result-header">
      ${title}
      <span class="derivation-path">${chainPath}/x</span>
    </div>
    <ul class="address-list">
  `

  for (const addr of addresses) {
    html += `
      <li class="address-item">
        <span class="address-index">${addr.index}:</span>
        <span class="address-value">${addr.address}</span>
        <div class="address-actions">
          <button class="copy-btn" data-address="${addr.address}">Copy</button>
          <button class="qr-btn" data-qr="${addr.address}" data-label="Address ${addr.index}">QR</button>
        </div>
      </li>
    `
  }

  html += `
    </ul>
    <button class="show-more-btn" id="${showMoreId}">Show 5 more</button>
  `

  return html
}

function renderResults(result: GenerationResult, derivation: DerivationType): string {
  const typeLabel = result.seedType === 'electrum'
    ? `Electrum (${result.electrumType})`
    : 'BIP39'

  const basePath = DERIVATION_PATHS[derivation].base

  let html = `<div class="seed-info">Seed type: ${typeLabel}</div>`

  // Extended public key section
  html += `
    <div class="zpub-section">
      <div class="zpub-header">
        Extended Public Key (watch-only)
        <span class="derivation-path">${basePath}</span>
      </div>
      <div class="zpub-value">${result.zpub}</div>
      <div class="zpub-actions">
        <button class="copy-btn" data-address="${result.zpub}">Copy</button>
        <button class="qr-btn" data-qr="${result.zpub}" data-label="Extended Public Key">QR</button>
      </div>
    </div>
  `

  html += `<div class="address-section">`
  html += renderAddressList(
    result.receiving,
    'Receiving Addresses',
    `${basePath}/0`,
    'show-more-receiving'
  )
  html += `</div>`

  html += `<div class="address-section">`
  html += renderAddressList(
    result.change,
    'Change Addresses',
    `${basePath}/1`,
    'show-more-change'
  )
  html += `</div>`

  return html
}

function renderError(message: string): string {
  return `<div class="error">${message}</div>`
}

function renderTxSummary(parsed: ParsedPsbt): string {
  let html = '<div class="tx-summary">'

  html += '<h3>Inputs</h3><div class="tx-inputs">'
  for (const input of parsed.inputs) {
    const signable = input.canSign ? ' signable' : ''
    const signableLabel = input.canSign ? ' (can sign)' : ''
    const addr = input.address ? shortenAddress(input.address) : 'unknown'
    html += `
      <div class="tx-item${signable}">
        <span class="address">${addr}${signableLabel}</span>
        <span class="amount">${formatBtc(input.amount)}</span>
      </div>
    `
  }
  html += '</div>'

  html += '<h3>Outputs</h3><div class="tx-outputs">'
  for (const output of parsed.outputs) {
    const addr = output.address ? shortenAddress(output.address) : 'unknown'
    let label = ''
    let cssClass = ''

    if (output.isKnown) {
      if (output.chain === 1) {
        label = ' (change)'
        cssClass = ' known-change'
      } else {
        label = ' (yours)'
        cssClass = ' known-receiving'
      }
    }

    html += `
      <div class="tx-item${cssClass}">
        <span class="address">${addr}${label}</span>
        <span class="amount">${formatBtc(output.amount)}</span>
      </div>
    `
  }
  html += '</div>'

  html += `
    <div class="tx-fee">
      <strong>Fee:</strong> ${formatBtc(parsed.fee)}
    </div>
  `

  // Warning if any output is unknown
  const unknownOutputs = parsed.outputs.filter(o => !o.isKnown)
  if (unknownOutputs.length > 0) {
    const unknownAmount = unknownOutputs.reduce((sum, o) => sum + o.amount, 0n)
    html += `
      <div class="info" style="margin-top: 12px;">
        Sending ${formatBtc(unknownAmount)} to external address(es).
      </div>
    `
  }

  if (parsed.signableCount > 0) {
    html += `
      <div class="info" style="margin-top: 12px;">
        ${parsed.signableCount} of ${parsed.inputs.length} inputs can be signed.
      </div>
    `
  } else {
    html += `
      <div class="error" style="margin-top: 12px;">
        No inputs match this wallet. Check derivation path.
      </div>
    `
  }

  html += '</div>'
  return html
}

function shortenAddress(addr: string): string {
  if (addr.length > 20) {
    return addr.slice(0, 10) + '...' + addr.slice(-8)
  }
  return addr
}

function copyToClipboard(text: string, button: HTMLButtonElement) {
  navigator.clipboard.writeText(text).then(() => {
    const original = button.textContent
    button.textContent = 'Copied!'
    setTimeout(() => {
      button.textContent = original
    }, 1500)
  })
}

function clearMnemonicFromMemory(textarea: HTMLTextAreaElement) {
  const length = textarea.value.length
  textarea.value = 'x'.repeat(length)
  textarea.value = ''
}

document.addEventListener('DOMContentLoaded', () => {
  const mnemonicInput = document.getElementById('mnemonic') as HTMLTextAreaElement
  const resultsDiv = document.getElementById('results') as HTMLDivElement
  const seedTypeRadios = document.getElementsByName('seedType')
  const derivationRadios = document.getElementsByName('derivation')

  // Signing elements
  const signingSection = document.getElementById('signing-section') as HTMLDivElement
  const psbtInput = document.getElementById('psbt-input') as HTMLTextAreaElement
  const txSummaryDiv = document.getElementById('tx-summary') as HTMLDivElement
  const signBtn = document.getElementById('sign-btn') as HTMLButtonElement
  const signedResult = document.getElementById('signed-result') as HTMLDivElement
  const signedPsbtTextarea = document.getElementById('signed-psbt') as HTMLTextAreaElement
  const copySignedBtn = document.getElementById('copy-signed') as HTMLButtonElement
  const qrcodeDiv = document.getElementById('qrcode') as HTMLDivElement

  // QR Modal elements
  const qrModalOverlay = document.getElementById('qr-modal-overlay') as HTMLDivElement
  const qrModalTitle = document.getElementById('qr-modal-title') as HTMLSpanElement
  const qrModalCanvas = document.getElementById('qr-modal-canvas') as HTMLDivElement
  const qrModalValue = document.getElementById('qr-modal-value') as HTMLDivElement
  const qrModalClose = document.getElementById('qr-modal-close') as HTMLButtonElement

  let debounceTimer: ReturnType<typeof setTimeout>
  let psbtDebounceTimer: ReturnType<typeof setTimeout>

  function showQrModal(value: string, label: string) {
    qrModalTitle.textContent = label
    qrModalValue.textContent = value
    qrModalCanvas.innerHTML = ''

    QRCode.toCanvas(value, {
      width: 280,
      margin: 1,
      color: {
        dark: '#000000',
        light: '#ffffff'
      }
    }).then((canvas) => {
      qrModalCanvas.appendChild(canvas)
    }).catch(() => {
      qrModalCanvas.innerHTML = '<p style="color: #f88;">QR code too large</p>'
    })

    qrModalOverlay.classList.add('visible')
  }

  function hideQrModal() {
    qrModalOverlay.classList.remove('visible')
    qrModalCanvas.innerHTML = ''
  }

  function tryGenerate() {
    const mnemonic = mnemonicInput.value
    const words = mnemonic.trim().split(/\s+/).filter(w => w.length > 0)

    if (words.length !== 12) {
      resultsDiv.innerHTML = ''
      signingSection.classList.remove('visible')
      currentSeed = null
      return
    }

    const seedType = getSelectedSeedType()
    currentDerivation = getSelectedDerivation()

    try {
      const result = generateAddresses(mnemonic, seedType, currentDerivation)
      resultsDiv.innerHTML = renderResults(result, currentDerivation)
      currentSeed = result.seed
      signingSection.classList.add('visible')

      // Re-parse PSBT if one was entered
      if (psbtInput.value.trim()) {
        tryParsePsbt()
      }
    } catch (err) {
      resultsDiv.innerHTML = renderError(err instanceof Error ? err.message : String(err))
      signingSection.classList.remove('visible')
      currentSeed = null
    }
  }

  function showMoreAddresses(chain: 0 | 1) {
    if (!currentSeed) return

    if (chain === 0) {
      receivingCount += 5
    } else {
      changeCount += 5
    }

    // Re-render
    const mnemonic = mnemonicInput.value
    const seedType = getSelectedSeedType()
    try {
      const result = generateAddresses(mnemonic, seedType, currentDerivation)
      resultsDiv.innerHTML = renderResults(result, currentDerivation)
    } catch (err) {
      // Shouldn't happen
    }
  }

  function tryParsePsbt() {
    const psbtBase64 = psbtInput.value.trim()

    if (!psbtBase64 || !currentSeed) {
      txSummaryDiv.innerHTML = ''
      signBtn.disabled = true
      signedResult.style.display = 'none'
      return
    }

    try {
      const parsed = parsePsbt(psbtBase64, currentSeed, currentDerivation)
      txSummaryDiv.innerHTML = renderTxSummary(parsed)
      signBtn.disabled = parsed.signableCount === 0
      signedResult.style.display = 'none'
    } catch (err) {
      txSummaryDiv.innerHTML = renderError(
        'Invalid PSBT: ' + (err instanceof Error ? err.message : String(err))
      )
      signBtn.disabled = true
    }
  }

  function doSign() {
    const psbtBase64 = psbtInput.value.trim()

    if (!psbtBase64 || !currentSeed) {
      return
    }

    try {
      const result = signPsbt(psbtBase64, currentSeed, currentDerivation)
      signedPsbtTextarea.value = result.signedPsbtBase64
      signedResult.style.display = 'block'

      // Generate QR code
      qrcodeDiv.innerHTML = ''
      QRCode.toCanvas(result.signedPsbtBase64, {
        width: 256,
        margin: 1,
        color: {
          dark: '#000000',
          light: '#ffffff'
        }
      }).then((canvas) => {
        qrcodeDiv.appendChild(canvas)
      }).catch(() => {
        qrcodeDiv.innerHTML = '<p style="color: #f88;">QR code too large</p>'
      })
    } catch (err) {
      txSummaryDiv.innerHTML += renderError(
        'Signing failed: ' + (err instanceof Error ? err.message : String(err))
      )
    }
  }

  function debouncedGenerate() {
    clearTimeout(debounceTimer)
    debounceTimer = setTimeout(tryGenerate, 300)
  }

  function debouncedParsePsbt() {
    clearTimeout(psbtDebounceTimer)
    psbtDebounceTimer = setTimeout(tryParsePsbt, 300)
  }

  // Event listeners
  mnemonicInput.addEventListener('input', () => {
    receivingCount = 5
    changeCount = 5
    debouncedGenerate()
  })
  psbtInput.addEventListener('input', debouncedParsePsbt)
  signBtn.addEventListener('click', doSign)

  for (const radio of seedTypeRadios) {
    radio.addEventListener('change', tryGenerate)
  }
  for (const radio of derivationRadios) {
    radio.addEventListener('change', () => {
      receivingCount = 5
      changeCount = 5
      tryGenerate()
      tryParsePsbt()
    })
  }

  resultsDiv.addEventListener('click', (e) => {
    const target = e.target as HTMLElement

    if (target.classList.contains('copy-btn')) {
      const address = target.getAttribute('data-address')
      if (address) {
        copyToClipboard(address, target as HTMLButtonElement)
      }
    }

    if (target.classList.contains('qr-btn')) {
      const qrValue = target.getAttribute('data-qr')
      const label = target.getAttribute('data-label') || 'QR Code'
      if (qrValue) {
        showQrModal(qrValue, label)
      }
    }

    if (target.id === 'show-more-receiving') {
      showMoreAddresses(0)
    }
    if (target.id === 'show-more-change') {
      showMoreAddresses(1)
    }
  })

  // QR Modal close handlers
  qrModalClose.addEventListener('click', hideQrModal)
  qrModalOverlay.addEventListener('click', (e) => {
    if (e.target === qrModalOverlay) {
      hideQrModal()
    }
  })
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && qrModalOverlay.classList.contains('visible')) {
      hideQrModal()
    }
  })

  copySignedBtn.addEventListener('click', () => {
    copyToClipboard(signedPsbtTextarea.value, copySignedBtn)
  })

  // Clear mnemonic when user leaves the page
  window.addEventListener('beforeunload', () => {
    clearMnemonicFromMemory(mnemonicInput)
    currentSeed = null
  })
})
