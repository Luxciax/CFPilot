import type { ProbeResult } from './exit-probe-rpc'
import type { FixedExit } from './fixed-exits'
import { COUNTRY_NAMES } from './data/pools'
import { openExit } from './outbound/shadowsocks'
import type { DialResult } from './outbound/dial'

// HTTP/1.0 避免分块编码。只取国家码，不回传服务商响应正文、出口 IP 或异常原文。
export async function probeExit(exit: FixedExit): Promise<ProbeResult> {
  const start = Date.now()
  let tunnel: DialResult | undefined
  let timer: ReturnType<typeof setTimeout> | undefined
  let connectMs: number | null = null
  const run = async (): Promise<Omit<ProbeResult, 'connectMs' | 'latencyMs'>> => {
    tunnel = await openExit(exit, 'ip-api.com', 80, 4000)
    connectMs = Date.now() - start
    const writer = tunnel.writable.getWriter()
    await writer.write(new TextEncoder().encode(
      'GET /line/?fields=status,countryCode HTTP/1.0\r\nHost: ip-api.com\r\nConnection: close\r\n\r\n'
    ))
    const reader = tunnel.readable.getReader()
    const decoder = new TextDecoder()
    let response = ''
    while (response.length < 8192) {
      const { done, value } = await reader.read()
      if (done) break
      response += decoder.decode(value)
      if (/\r\n\r\nsuccess\r?\n[A-Z]{2}\r?\n/.test(response)) break
    }
    if (!/^HTTP\/1\.[01] [1-5]\d\d /.test(response)) throw Error()
    const code = /\r\n\r\nsuccess\r?\n([A-Z]{2})(?:\r?\n|$)/.exec(response)?.[1]
    return {
      connected: true, countryCode: code ?? '', countryName: code ? COUNTRY_NAMES[code] ?? code : '',
      status: code ? 'ok' : 'country_unknown',
    }
  }
  try {
    const result = await Promise.race([run(), new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(Error()), 8000)
    })])
    return { ...result, connectMs, latencyMs: Date.now() - start }
  } catch {
    return { connected: false, connectMs, latencyMs: Date.now() - start, status: 'failed', countryCode: '', countryName: '' }
  } finally {
    clearTimeout(timer)
    void tunnel?.close?.()
  }
}
