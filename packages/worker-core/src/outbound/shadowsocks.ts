import type { FixedExit } from '../fixed-exits'
import { ByteStream, concatBytes } from '../protocols/stream'
import { getConnect, type ConnectFn, type DialResult, type SocketLike } from './dial'
import { encodeSocks5Address } from './socks5'
import { cipher, masterKey } from './ss-crypto'

const MAX_CHUNK = 0x3fff

// 两个方向分别派生子密钥。地址作为第一个数据块发送，不能等远端先回数据。
export async function openExit(
  exit: FixedExit, hostname: string, port: number, timeoutMs: number, connect?: ConnectFn
): Promise<DialResult> {
  let socket: SocketLike | undefined
  let timer: ReturnType<typeof setTimeout> | undefined
  let replyTimer: ReturnType<typeof setTimeout> | undefined
  let closed = false
  const close = async () => {
    clearTimeout(timer)
    clearTimeout(replyTimer)
    if (closed) return
    closed = true
    try { await socket?.close() } catch { /* 已断开 */ }
  }
  const open = async (): Promise<DialResult> => {
    const dial = connect ?? await getConnect()
    if (closed) throw Error()
    socket = dial({ hostname: exit.server, port: exit.port })
    await socket.opened
    const master = masterKey(exit.password, exit.method === 'aes-128-gcm' ? 16 : 32)
    const useChaCha = exit.method === 'chacha20-ietf-poly1305'
    const salt = crypto.getRandomValues(new Uint8Array(master.length))
    const encrypt = await cipher(master, salt, useChaCha, false)
    const writer = socket.writable.getWriter()
    const write = async (data: Uint8Array, prefix?: Uint8Array) => {
      try {
        for (let i = 0; i < data.length; i += MAX_CHUNK) {
          const chunk = data.subarray(i, i + MAX_CHUNK)
          const length = await encrypt(Uint8Array.of(chunk.length >> 8, chunk.length))
          const frame = concatBytes(length, await encrypt(chunk))
          await writer.write(prefix && !i ? concatBytes(prefix, frame) : frame)
        }
      } catch {
        void close()
        throw Error('固定出口写入失败')
      }
    }
    await write(encodeSocks5Address(hostname, port), salt)
    const stream = new ByteStream(socket.readable)
    let decrypt: Awaited<ReturnType<typeof cipher>> | undefined
    let received = false
    const exact = async (n: number) => {
      const data = await stream.readExactly(n)
      if (!data) throw Error()
      return data
    }
    const readable = new ReadableStream<Uint8Array>({
      async pull(controller) {
        try {
          if (!decrypt) {
            const remote = await exact(master.length)
            if (remote.every((b, i) => b === salt[i])) throw Error()
            decrypt = await cipher(master, remote, useChaCha, true)
          }
          if (received && !(await stream.peekExactly(1))) {
            controller.close()
            void close()
            return
          }
          const size = await decrypt(await exact(18))
          const n = (size[0]! << 8) | size[1]!
          if (n > MAX_CHUNK || !n) throw Error()
          controller.enqueue(await decrypt(await exact(n + 16)))
          clearTimeout(replyTimer)
          received = true
        } catch {
          void close()
          controller.error(Error('固定出口响应截断或认证失败'))
        }
      },
      cancel: close,
    })
    const writable = new WritableStream<Uint8Array>({
      async write(data) {
        // SS 没有单独的握手应答，首个通过认证的下行块才证明密钥正确。
        if (!received && !replyTimer && data.length) {
          replyTimer = setTimeout(() => { void close() }, timeoutMs)
        }
        await write(data)
      },
      close: () => writer.close(),
      abort: close,
    })
    return { via: 'ss', endpoint: exit.id, readable, writable, close }
  }
  try {
    return await Promise.race([open(), new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(Error()), timeoutMs)
    })])
  } catch {
    void close()
    throw Error('固定出口连接失败')
  } finally {
    clearTimeout(timer)
  }
}
