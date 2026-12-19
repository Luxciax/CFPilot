// Shadowsocks AEAD 2017. MD5 仅用于兼容旧式口令派生。
const utf8 = new TextEncoder()
const shifts = [7,12,17,22, 5,9,14,20, 4,11,16,23, 6,10,15,21]
const constants = Int32Array.from({ length: 64 }, (_, i) => Math.abs(Math.sin(i + 1)) * 2 ** 32)
const rot = (x: number, n: number) => (x << n) | (x >>> (32 - n))

function md5(data: Uint8Array): Uint8Array {
  const padded = new Uint8Array(Math.ceil((data.length + 9) / 64) * 64)
  padded.set(data)
  padded[data.length] = 128
  const view = new DataView(padded.buffer)
  view.setUint32(padded.length - 8, data.length * 8, true)
  const state = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476] as const
  const hash = new Uint32Array(state)
  for (let offset = 0; offset < padded.length; offset += 64) {
    let a = hash[0]!, b = hash[1]!, c = hash[2]!, d = hash[3]!
    for (let i = 0; i < 64; i++) {
      const round = i >>> 4
      const f = round === 0 ? (b & c) | (~b & d) : round === 1 ? (d & b) | (~d & c)
        : round === 2 ? b ^ c ^ d : c ^ (b | ~d)
      const g = [i, 5 * i + 1, 3 * i + 5, 7 * i][round]! % 16
      const next = b + rot(a + f + constants[i]! + view.getUint32(offset + g * 4, true), shifts[round * 4 + i % 4]!)
      a = d
      d = c
      c = b
      b = next | 0
    }
    hash[0] = hash[0]! + a
    hash[1] = hash[1]! + b
    hash[2] = hash[2]! + c
    hash[3] = hash[3]! + d
  }
  const out = new DataView(new ArrayBuffer(16))
  hash.forEach((word, i) => out.setUint32(i * 4, word, true))
  return new Uint8Array(out.buffer)
}

export function masterKey(password: string, size: 16 | 32) {
  const bytes = utf8.encode(password)
  const key = new Uint8Array(size)
  key.set(md5(bytes))
  if (size === 32) key.set(md5(new Uint8Array([...key.subarray(0, 16), ...bytes])), 16)
  return key
}

export async function subkey(master: Uint8Array, salt: Uint8Array) {
  const key = await crypto.subtle.importKey('raw', master.slice(), 'HKDF', false, ['deriveBits'])
  return new Uint8Array(await crypto.subtle.deriveBits({
    name: 'HKDF', hash: 'SHA-1', salt: salt.slice(), info: utf8.encode('ss-subkey'),
  }, key, master.length * 8))
}

function quarter(x: Uint32Array, a: number, b: number, c: number, d: number) {
  x[a] = x[a]! + x[b]!
  x[d] = rot(x[d]! ^ x[a]!, 16)
  x[c] = x[c]! + x[d]!
  x[b] = rot(x[b]! ^ x[c]!, 12)
  x[a] = x[a]! + x[b]!
  x[d] = rot(x[d]! ^ x[a]!, 8)
  x[c] = x[c]! + x[d]!
  x[b] = rot(x[b]! ^ x[c]!, 7)
}

// RFC 8439 §2.8，计数器 0 留给一次性 Poly1305 密钥。
export function chacha(key: Uint8Array, nonce: Uint8Array, input: Uint8Array, decrypt = false, aad = new Uint8Array()) {
  if (key.length !== 32 || nonce.length !== 12 || (decrypt && input.length < 16)) throw Error('AEAD 参数无效')
  const state = new Uint32Array(16)
  state.set([0x61707865, 0x3320646e, 0x79622d32, 0x6b206574])
  for (const [bytes, offset] of [[key, 4], [nonce, 13]] as const) {
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.length)
    for (let i = 0; i < bytes.length; i += 4) state[offset + i / 4] = view.getUint32(i, true)
  }
  const x = new Uint32Array(16)
  const view = new DataView(new ArrayBuffer(64))
  const block = (counter: number) => {
    state[12] = counter
    x.set(state)
    for (let i = 0; i < 10; i++) {
      quarter(x, 0, 4, 8, 12)
      quarter(x, 1, 5, 9, 13)
      quarter(x, 2, 6, 10, 14)
      quarter(x, 3, 7, 11, 15)
      quarter(x, 0, 5, 10, 15)
      quarter(x, 1, 6, 11, 12)
      quarter(x, 2, 7, 8, 13)
      quarter(x, 3, 4, 9, 14)
    }
    for (let i = 0; i < 16; i++) view.setUint32(i * 4, state[i]! + x[i]!, true)
  }
  const length = input.length - (decrypt ? 16 : 0)
  const output = new Uint8Array(length + (decrypt ? 0 : 16))
  const xor = () => {
    for (let i = 0; i < length; i++) {
      if (!(i & 63)) block(1 + (i >>> 6))
      output[i] = input[i]! ^ view.getUint8(i & 63)
    }
  }
  if (!decrypt) xor()
  block(0)
  const little = (v: DataView, i: number) => v.getBigUint64(i, true) | (v.getBigUint64(i + 8, true) << 64n)
  const r = little(view, 0) & 0x0ffffffc0ffffffc0ffffffc0fffffffn
  const pad = (n: number) => (n + 15) & ~15
  const mac = new Uint8Array(pad(aad.length) + pad(length) + 16)
  mac.set(aad)
  mac.set((decrypt ? input : output).subarray(0, length), pad(aad.length))
  const m = new DataView(mac.buffer)
  m.setUint32(mac.length - 16, aad.length, true)
  m.setUint32(mac.length - 8, length, true)
  let acc = 0n
  for (let i = 0; i < mac.length; i += 16) {
    acc = ((acc + little(m, i) + (1n << 128n)) * r) % ((1n << 130n) - 5n)
  }
  acc += little(view, 16)
  let diff = 0
  for (let i = 0; i < 16; i++) {
    const byte = Number(acc & 255n)
    if (decrypt) diff |= input[length + i]! ^ byte
    else output[length + i] = byte
    acc >>= 8n
  }
  if (diff) throw Error('AEAD 认证失败')
  if (decrypt) xor()
  return output
}

export async function cipher(master: Uint8Array, salt: Uint8Array, useChaCha: boolean, decrypt: boolean) {
  const key = await subkey(master, salt)
  const nonce = new Uint8Array(12)
  const op = decrypt ? 'decrypt' : 'encrypt'
  const aes = useChaCha ? null : await crypto.subtle.importKey('raw', key, 'AES-GCM', false, [op])
  return async (data: Uint8Array) => {
    const result = aes
      ? new Uint8Array(await crypto.subtle[op]({ name: 'AES-GCM', iv: nonce }, aes, data.slice()))
      : chacha(key, nonce, data, decrypt)
    for (let i = 0; i < nonce.length; i++) {
      nonce[i] = nonce[i]! + 1
      if (nonce[i]) return result
    }
    throw Error('AEAD nonce 已耗尽')
  }
}
