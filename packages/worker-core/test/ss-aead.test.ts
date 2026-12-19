import { describe, expect, it, vi } from 'vitest'
import { createCipheriv, createDecipheriv, createHash, hkdfSync } from 'node:crypto'
import { chacha, masterKey, subkey } from '../src/outbound/ss-crypto'
import { openExit } from '../src/outbound/shadowsocks'
import type { FixedExit } from '../src/fixed-exits'

const hex = (s: string) => new Uint8Array(Buffer.from(s.replace(/\s/g, ''), 'hex'))
const fixturePass = ['fixture', 'only:密钥'].join('-')
const password = fixturePass
const methods = ['chacha20-ietf-poly1305', 'aes-128-gcm', 'aes-256-gcm'] as const

it('RFC 8439 §2.8.2 AEAD_CHACHA20_POLY1305', () => {
  const key = Uint8Array.from({ length: 32 }, (_, i) => i + 128)
  const nonce = hex('070000004041424344454647')
  const aad = hex('50515253c0c1c2c3c4c5c6c7')
  const plain = new TextEncoder().encode("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.")
  const sealed = hex(
    'd31a8d34648e60db7b86afbc53ef7ec2 a4aded51296e08fea9e2b5a736ee62d6' +
    '3dbea45e8ca9671282fafb69da92728b 1a71de0a9e060b2905d6a5b67ecd3b36' +
    '92ddbd7f2d778b8c9803aee328091b58 fab324e4fad675945585808b4831d7bc' +
    '3ff4def08e4b7a9de576d26586cec64b 6116 1ae10b594f09e26a7e902ecbd0600691')
  expect(chacha(key, nonce, plain, false, aad)).toEqual(sealed)
  expect(chacha(key, nonce, sealed, true, aad)).toEqual(plain)
  sealed[0] = sealed[0]! ^ 1
  expect(() => chacha(key, nonce, sealed, true, aad)).toThrow()
})

it('EVP_BytesToKey (MD5) and HKDF-SHA1 agree with Node', async () => {
  const first = createHash('md5').update(password).digest()
  const second = createHash('md5').update(first).update(password).digest()
  const expected = Buffer.concat([first, second])
  const salt = new Uint8Array(32).fill(71)
  expect(Buffer.from(masterKey(password, 32))).toEqual(expected)
  expect(await subkey(expected, salt)).toEqual(new Uint8Array(hkdfSync('sha1', expected, salt, 'ss-subkey', 32)))
})

function fixture(method: FixedExit['method']) {
  const size = method === 'aes-128-gcm' ? 16 : 32
  const algorithm = method.replace('-ietf', '')
  const exit = { id: 'lab', name: 'LAB', enabled: true, method, password, server: 'edge.example', port: 8388 }
  const key = (salt: Uint8Array) => Buffer.from(hkdfSync('sha1', masterKey(password, size), salt, 'ss-subkey', size))
  const nonce = (i: number) => {
    const iv = Buffer.alloc(12)
    iv.writeUInt32LE(i)
    return iv
  }
  const salt = Buffer.alloc(size, 17)
  const seal = (data: number[], i: number) => {
    const c = createCipheriv(algorithm as 'aes-256-gcm', key(salt), nonce(i), { authTagLength: 16 })
    return Buffer.concat([c.update(Buffer.from(data)), c.final(), c.getAuthTag()])
  }
  const open = (data: Buffer, salt: Buffer, i: number) => {
    const c = createDecipheriv(algorithm as 'aes-256-gcm', key(salt), nonce(i), { authTagLength: 16 })
    c.setAuthTag(data.subarray(-16))
    return Buffer.concat([c.update(data.subarray(0, -16)), c.final()])
  }
  const wire = Buffer.concat([salt, seal([0, 2], 0), seal([4, 7], 1), seal([0, 1], 2), seal([8], 3)])
  const sent: Buffer[] = []
  const close = vi.fn(async () => {})
  const connect = vi.fn(() => ({
    opened: Promise.resolve(), close,
    writable: new WritableStream<Uint8Array>({ write: b => { sent.push(Buffer.from(b)) } }),
    readable: new ReadableStream<Uint8Array>({ start(c) {
      for (let i = 0; i < wire.length; i += 7) c.enqueue(wire.subarray(i, i + 7))
      c.close()
    } }),
  }))
  return { exit, size, open, connect, sent, wire, close }
}

describe.each(methods)('%s TCP', method => {
  it('independent peer decrypts address and split chunks, fragmented replies decode', async () => {
    const { exit, size, open, connect, sent } = fixture(method)
    const tunnel = await openExit(exit, '1.1.1.1', 53, 500, connect)
    expect(connect).toHaveBeenCalledWith({ hostname: exit.server, port: exit.port })
    await tunnel.writable.getWriter().write(new Uint8Array(16384).fill(6))
    expect(sent).toHaveLength(3)
    const salt = sent[0]!.subarray(0, size)
    sent.forEach((frame, i) => {
      const data = frame.subarray(i === 0 ? size : 0)
      const n = open(data.subarray(0, 18), salt, 2 * i).readUInt16BE()
      expect(n).toBe([7, 16383, 1][i])
      const body = open(data.subarray(18), salt, 2 * i + 1)
      expect(body.equals(i ? Buffer.alloc(n, 6) : Buffer.from([1, 1, 1, 1, 1, 0, 53]))).toBe(true)
    })
    const reader = tunnel.readable.getReader()
    expect((await reader.read()).value).toEqual(Uint8Array.of(4, 7))
    expect((await reader.read()).value).toEqual(Uint8Array.of(8))
    expect((await reader.read()).done).toBe(true)
  })
  it('bad authentication tag closes socket', async () => {
    const { exit, size, connect, wire, close } = fixture(method)
    wire[size + 20] = wire[size + 20]! ^ 1
    const tunnel = await openExit(exit, 'example.org', 443, 500, connect)
    await expect(tunnel.readable.getReader().read()).rejects.toThrow('认证失败')
    expect(close).toHaveBeenCalledOnce()
  })
})
