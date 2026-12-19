import type { DialResult } from '../outbound/dial'
import { concatBytes } from './stream'

// VLESS UDP 的帧已是 RFC 1035 长度前缀。Trojan 还需逐包检查目标端口、
// 去除地址与 CRLF，并按 DNS 事务 ID 恢复响应头（TCP 响应可乱序）。
export function trojanDns(tunnel: DialResult): DialResult {
  const pending = new Map<number, Uint8Array>()
  function frames(upload: boolean) {
    let buffer: Uint8Array = new Uint8Array()
    return new TransformStream<Uint8Array, Uint8Array>({
      transform(chunk, controller) {
        buffer = concatBytes(buffer, chunk)
        while (buffer.length >= 2) {
          const type = buffer[0]
          const offset = !upload ? 0 : type === 1 ? 7 : type === 4 ? 19 : type === 3 ? 4 + buffer[1]! : -1
          if (offset < 0) throw Error('UDP 地址无效')
          const start = offset + (upload ? 4 : 2)
          if (buffer.length < start) break
          if (upload && (buffer[offset - 2] !== 0 || buffer[offset - 1] !== 53 ||
            buffer[offset + 2] !== 13 || buffer[offset + 3] !== 10)) throw Error('仅允许 DNS/53')
          const n = buffer[offset]! * 256 + buffer[offset + 1]!
          if (n < 12) throw Error('DNS 帧无效')
          if (buffer.length < start + n) break
          const id = buffer[start]! * 256 + buffer[start + 1]!
          const data = buffer.subarray(start, start + n)
          const length = buffer.subarray(offset, offset + 2)
          if (upload) {
            if (pending.size >= 32 || pending.has(id)) throw Error('DNS 事务冲突或过多')
            pending.set(id, buffer.slice(0, offset))
            controller.enqueue(concatBytes(length, data))
          } else {
            const address = pending.get(id)
            if (!address) throw Error('DNS 事务无效')
            pending.delete(id)
            controller.enqueue(concatBytes(address, concatBytes(length, concatBytes(Uint8Array.of(13, 10), data))))
          }
          buffer = buffer.subarray(start + n)
        }
      },
      flush() { if (buffer.length) throw Error('DNS 帧截断') },
    })
  }
  const up = frames(true)
  void up.readable.pipeTo(tunnel.writable).catch(() => tunnel.close?.())
  return { ...tunnel, writable: up.writable, readable: tunnel.readable.pipeThrough(frames(false)) }
}
