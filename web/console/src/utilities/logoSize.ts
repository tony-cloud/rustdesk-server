// Read the compressed header before the browser allocates a decoded image.
// The file picker caps the entire input at 8 MiB, including JPEG metadata.
export async function logoSize(file: File): Promise<[number, number]> {
  const data = new DataView(await file.arrayBuffer())
  const tag = (offset: number) => String.fromCharCode(...new Uint8Array(data.buffer, offset, 4))
  if (file.type === 'image/png' && data.getUint32(0) === 0x89504e47 &&
      data.getUint32(4) === 0x0d0a1a0a && data.getUint32(8) === 13 && tag(12) === 'IHDR') {
    return [data.getUint32(16), data.getUint32(20)]
  }
  if (file.type === 'image/jpeg' && data.getUint16(0) === 0xffd8) {
    let pos = 2
    while (pos < data.byteLength && data.getUint8(pos) === 0xff) {
      while (data.getUint8(pos) === 0xff) pos++
      const marker = data.getUint8(pos++)
      if (marker === 0xda || marker === 0xd9) break
      const length = data.getUint16(pos)
      if (length < 2 || pos + length > data.byteLength) break
      // Start of frame, excluding the table and extension markers.
      if (marker >= 0xc0 && marker <= 0xcf && ![0xc4, 0xc8, 0xcc].includes(marker)) {
        if (length < 8) break
        return [data.getUint16(pos + 5), data.getUint16(pos + 3)]
      }
      pos += length
    }
  }
  if (file.type === 'image/webp' && tag(0) === 'RIFF' && tag(8) === 'WEBP') {
    switch (tag(12)) {
      case 'VP8 ':
        if (data.getUint8(23) === 0x9d && data.getUint16(24) === 0x012a) {
          return [data.getUint16(26, true) & 0x3fff, data.getUint16(28, true) & 0x3fff]
        }
        break
      case 'VP8L':
        if (data.getUint8(20) === 0x2f) {
          const bits = data.getUint32(21, true)
          return [(bits & 0x3fff) + 1, ((bits >>> 14) & 0x3fff) + 1]
        }
        break
      case 'VP8X': {
        const size = (offset: number) => data.getUint16(offset, true) + data.getUint8(offset + 2) * 65536 + 1
        return [size(24), size(27)]
      }
    }
  }
  throw new Error('Invalid logo header')
}

export function oversized(width: number, height: number) {
  return width > 8192 || height > 8192 || width * height > 16_000_000
}
