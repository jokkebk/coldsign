import encodeQR from 'qr'

/** Rows of modules, true = dark, with the standard 4-module quiet zone. */
export function qrMatrix(text: string): boolean[][] {
  return encodeQR(text, 'raw', { ecc: 'low', border: 4 })
}

export function qrCanvas(text: string, minSize: number): HTMLCanvasElement {
  const matrix = qrMatrix(text)
  const scale = Math.max(3, Math.ceil(minSize / matrix.length))
  const canvas = document.createElement('canvas')
  canvas.width = canvas.height = matrix.length * scale
  const context = canvas.getContext('2d')!
  context.fillStyle = '#ffffff'
  context.fillRect(0, 0, canvas.width, canvas.height)
  context.fillStyle = '#000000'
  matrix.forEach((row, y) =>
    row.forEach((dark, x) => {
      if (dark) context.fillRect(x * scale, y * scale, scale, scale)
    }),
  )
  return canvas
}
