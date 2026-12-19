import { validateExits, type FixedExit } from './fixed-exits'
import type { Store } from './store'
import { isDomain } from './protocols/address'
import { randomHex, readBodyLimited } from './util'

export const PROBE_PATH = '/__fixed_exit_probe'
const KEY = 'FIXED_EXIT_PROBE_KEY'
const encoder = new TextEncoder()

// 仅控制面可初始化共享随机密钥。与管理员会话、订阅签名和入站凭据相互独立。
async function probeKey(store: Store, create: boolean) {
  let secret = await store.get(KEY)
  if (!secret && create) {
    secret = randomHex(32)
    await store.put(KEY, secret)
  }
  if (!secret || !/^[0-9a-f]{64}$/.test(secret)) throw Error()
  const bytes = Uint8Array.from(secret.match(/../g)!, b => parseInt(b, 16))
  return crypto.subtle.importKey('raw', bytes, 'AES-GCM', false, ['encrypt', 'decrypt'])
}

async function seal(key: CryptoKey, payload: unknown, context: string) {
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const data = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: encoder.encode(context) },
    key, encoder.encode(JSON.stringify(payload)))
  const body = new Uint8Array(12 + data.byteLength)
  body.set(iv)
  body.set(new Uint8Array(data), 12)
  return body
}

async function unseal(key: CryptoKey, body: Uint8Array, context: string) {
  const data = await crypto.subtle.decrypt({
    name: 'AES-GCM', iv: body.slice(0, 12), additionalData: encoder.encode(context),
  }, key, body.slice(12))
  return JSON.parse(new TextDecoder().decode(data))
}

export interface ProbeResult {
  status: 'ok' | 'country_unknown' | 'failed' | 'unavailable'
  connected: boolean
  connectMs: number | null
  latencyMs: number
  countryCode: string
  countryName: string
}

// 只使用部署绑定的 DATA_HOST，不接受客户端指定的探测 URL，禁止重定向。
export async function requestProbe(store: Store, host: string | undefined, exit: FixedExit): Promise<ProbeResult> {
  const start = Date.now()
  try {
    if (!host || !isDomain(host)) throw Error()
    const key = await probeKey(store, true)
    const reply = randomHex(16)
    const body = await seal(key, { time: start, reply, exit }, PROBE_PATH)
    const response = await fetch('https://' + host + PROBE_PATH, {
      method: 'POST', body, redirect: 'error', signal: AbortSignal.timeout(10000),
    })
    if (!response.ok) throw Error()
    const bytes = await readBodyLimited(response, 2048)
    if (!bytes) throw Error()
    return await unseal(key, bytes, reply)
  } catch {
    return { status: 'unavailable', connected: false, connectMs: null, latencyMs: Date.now() - start,
      countryCode: '', countryName: '' }
  }
}

export async function handleProbe(request: Request, store: Store, probe: (exit: FixedExit) => Promise<ProbeResult>) {
  try {
    if (request.method !== 'POST') throw Error()
    const body = await readBodyLimited(request, 32 * 1024)
    if (!body || body.length < 28) throw Error()
    const key = await probeKey(store, false)
    const { time, reply, exit } = await unseal(key, body, PROBE_PATH)
    if (!Number.isSafeInteger(time) || Math.abs(Date.now() - time) > 15000 || !/^[a-f0-9]{32}$/.test(reply)) throw Error()
    const [validated] = validateExits([exit], [], true)
    const result = await probe(validated!)
    return new Response(await seal(key, result, reply), { headers: { 'Cache-Control': 'no-store' } })
  } catch {
    return new Response(null, { status: 403 })
  }
}
