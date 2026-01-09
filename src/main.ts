import { validateMnemonic, mnemonicToSeed, normalizeMnemonic } from './crypto/bip39'
import { detectElectrumSeedType, electrumMnemonicToSeed } from './crypto/electrum'
import { deriveAddresses, DERIVATION_PATHS } from './crypto/bip84'
import { parsePsbt, signPsbt, formatBtc } from './crypto/signing'
import type { DerivedAddress, DerivationType } from './crypto/bip84'
import type { ParsedPsbt } from './crypto/signing'
import QRCode from 'qrcode'

type SeedType = 'auto' | 'bip39' | 'electrum'

interface GenerationResult {
  addresses: DerivedAddress[]
  seedType: 'bip39' | 'electrum'
  electrumType?: string
  derivationBase: string
  seed: Uint8Array
}

let currentSeed: Uint8Array | null = null
let currentParsedPsbt: ParsedPsbt | null = null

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

  const derivationBase = DERIVATION_PATHS[derivation].base

  if (seedType === 'bip39') {
    if (!validateMnemonic(normalized)) {
      throw new Error('Invalid BIP39 mnemonic (checksum failed)')
    }
    const seed = mnemonicToSeed(normalized)
    return {
      addresses: deriveAddresses(seed, derivation),
      seedType: 'bip39',
      derivationBase,
      seed
    }
  }

  if (seedType === 'electrum') {
    const electrumType = detectElectrumSeedType(normalized)
    if (!electrumType) {
      throw new Error('Not a valid Electrum seed (version prefix not recognized)')
    }
    const seed = electrumMnemonicToSeed(normalized)
    return {
      addresses: deriveAddresses(seed, derivation),
      seedType: 'electrum',
      electrumType,
      derivationBase,
      seed
    }
  }

  // Auto-detect seed format
  const isBip39Valid = validateMnemonic(normalized)
  const electrumType = detectElectrumSeedType(normalized)

  if (isBip39Valid) {
    const seed = mnemonicToSeed(normalized)
    return {
      addresses: deriveAddresses(seed, derivation),
      seedType: 'bip39',
      derivationBase,
      seed
    }
  }

  if (electrumType) {
    const seed = electrumMnemonicToSeed(normalized)
    return {
      addresses: deriveAddresses(seed, derivation),
      seedType: 'electrum',
      electrumType,
      derivationBase,
      seed
    }
  }

  throw new Error(
    'Could not identify seed format. Not a valid BIP39 mnemonic and not a recognized Electrum seed.'
  )
}

function renderResults(result: GenerationResult): string {
  const typeLabel = result.seedType === 'electrum'
    ? `Electrum (${result.electrumType})`
    : 'BIP39'

  let html = `
    <div class="result-header">
      Addresses - ${typeLabel}
      <span class="derivation-path">${result.derivationBase}/x</span>
    </div>
    <ul class="address-list">
  `

  for (const addr of result.addresses) {
    html += `
      <li class="address-item">
        <span class="address-index">${addr.index}:</span>
        <span class="address-value">${addr.address}</span>
        <button class="copy-btn" data-address="${addr.address}">Copy</button>
      </li>
    `
  }

  html += '</ul>'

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
    html += `
      <div class="tx-item">
        <span class="address">${addr}</span>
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

  if (parsed.signableCount > 0) {
    html += `
      <div class="info" style="margin-top: 12px;">
        ${parsed.signableCount} of ${parsed.inputs.length} inputs can be signed with this wallet.
      </div>
    `
  } else {
    html += `
      <div class="error" style="margin-top: 12px;">
        No inputs match addresses from this wallet. Check derivation path.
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

  let debounceTimer: ReturnType<typeof setTimeout>
  let psbtDebounceTimer: ReturnType<typeof setTimeout>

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
    const derivation = getSelectedDerivation()

    try {
      const result = generateAddresses(mnemonic, seedType, derivation)
      resultsDiv.innerHTML = renderResults(result)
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

  function tryParsePsbt() {
    const psbtBase64 = psbtInput.value.trim()

    if (!psbtBase64 || !currentSeed) {
      txSummaryDiv.innerHTML = ''
      signBtn.disabled = true
      signedResult.style.display = 'none'
      currentParsedPsbt = null
      return
    }

    const derivation = getSelectedDerivation()

    try {
      const parsed = parsePsbt(psbtBase64, currentSeed, derivation)
      currentParsedPsbt = parsed
      txSummaryDiv.innerHTML = renderTxSummary(parsed)
      signBtn.disabled = parsed.signableCount === 0
      signedResult.style.display = 'none'
    } catch (err) {
      txSummaryDiv.innerHTML = renderError(
        'Invalid PSBT: ' + (err instanceof Error ? err.message : String(err))
      )
      signBtn.disabled = true
      currentParsedPsbt = null
    }
  }

  function doSign() {
    const psbtBase64 = psbtInput.value.trim()

    if (!psbtBase64 || !currentSeed) {
      return
    }

    const derivation = getSelectedDerivation()

    try {
      const result = signPsbt(psbtBase64, currentSeed, derivation)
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
      }).catch((err) => {
        console.error('QR generation failed:', err)
        qrcodeDiv.innerHTML = '<p style="color: #f88;">QR code too large for this transaction</p>'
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
  mnemonicInput.addEventListener('input', debouncedGenerate)
  psbtInput.addEventListener('input', debouncedParsePsbt)
  signBtn.addEventListener('click', doSign)

  for (const radio of seedTypeRadios) {
    radio.addEventListener('change', tryGenerate)
  }
  for (const radio of derivationRadios) {
    radio.addEventListener('change', () => {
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
