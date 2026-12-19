import type { UserConfig } from './types'
import { isDomain, isIpv4, isIpv6 } from './protocols/address'

export interface FixedExit {
  id: string
  name: string
  server: string
  port: number
  method: 'aes-128-gcm' | 'aes-256-gcm' | 'chacha20-ietf-poly1305'
  password: string
  enabled: boolean
  countryCode?: string
  countryName?: string
}

// 请求专属字段，不能由 CONFIG 反序列化或写回 KV。
export const binding = Symbol('exit')
export type InboundConfig = UserConfig & { [binding]?: FixedExit }

const countries = new Set(('AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW').split(' '))

export class ExitError extends Error {}
function invalid(message: string): never { throw new ExitError(message) }

function decode64(value: string) {
  if (!/^[\w+/-]+={0,2}$/.test(value)) invalid('Base64 格式无效')
  const bytes = atob(value.replace(/-/g, '+').replace(/_/g, '/'))
  return new TextDecoder('utf-8', { fatal: true }).decode(Uint8Array.from(bytes, c => c.charCodeAt(0)))
}

function parseLink(link: string) {
  try {
    if (!/^ss:\/\//i.test(link)) invalid('需要 Shadowsocks 链接')
    const [raw, remark = ''] = link.slice(5).split(/#(.*)/s)
    if (!raw || /\?./.test(raw)) invalid('不支持插件或查询参数')
    let text = raw.replace(/\?$/, '')
    if (!text.includes('@')) text = decode64(text)
    const at = text.lastIndexOf('@')
    const addr = /^(\[[\da-fA-F:.]+\]|[^:/@]+):(\d{1,5})\/?$/.exec(text.slice(at + 1))
    if (at < 1 || !addr) invalid('服务器或端口格式无效')
    const auth = text.slice(0, at)
    const plain = auth.includes(':') ? auth : decode64(decodeURIComponent(auth))
    const colon = plain.indexOf(':')
    if (colon <= 0 || !plain.slice(colon + 1)) invalid('缺少算法或密码')
    const password = plain.slice(colon + 1)
    return {
      method: plain.slice(0, colon), server: addr[1]!.replace(/^\[|\]$/g, ''), port: Number(addr[2]),
      password: raw.includes('@') && auth.includes(':') ? decodeURIComponent(password) : password,
      name: decodeURIComponent(remark),
    }
  } catch (e) {
    if (e instanceof ExitError) throw e
    invalid('链接编码无效')
  }
}

function label(value: unknown) {
  if (typeof value !== 'string' || /[\ud800-\udfff]/u.test(value) || !value.trim() || value.length > 64 ||
    /[\x00-\x1f\x7f]|ss:\/\//i.test(value)) invalid('名称无效（1–64 字符，不含链接或控制字符）')
  return value.trim()
}

export function validateExits(input: unknown, previous: FixedExit[] = [], stored = false): FixedExit[] {
  if (!Array.isArray(input)) invalid('固定出口应为数组')
  const old = new Map(previous.map(e => [e.id, e]))
  const aliases = new Set<string>()
  return input.map(item => {
    if (!item || typeof item !== 'object' || Array.isArray(item)) invalid('出口应为对象')
    const { id, enabled } = item
    if (typeof id !== 'string' || !/^[a-z0-9][a-z0-9_-]{0,47}$/.test(id)) invalid('出口 ID 无效')
    if (typeof enabled !== 'boolean') invalid('enabled 必须为布尔值')
    if (item.link !== undefined && (stored || typeof item.link !== 'string')) invalid('链接格式无效')
    const link = item.link === undefined ? undefined : parseLink(item.link.trim())
    const { server, port, method } = link ?? item
    if (typeof server !== 'string' || !(isIpv4(server) || isIpv6(server) || (!/^[\d.]+$/.test(server) && isDomain(server)))) invalid('服务器地址无效')
    if (!Number.isInteger(port) || port < 1 || port > 65535) invalid('端口必须为 1–65535')
    if (!['aes-128-gcm', 'aes-256-gcm', 'chacha20-ietf-poly1305'].includes(method)) invalid('不支持此加密算法')
    const name = label(item.name ?? (link ? link.name || id : undefined))
    for (const alias of new Set([id, name.toLowerCase()])) {
      if (aliases.has(alias)) invalid('出口 ID 或名称冲突')
      aliases.add(alias)
    }
    let password = link?.password ?? item.password
    if (!stored && !link && (password === undefined || password === '' ||
      (typeof password === 'string' && /^[*•●]{3,}$/.test(password)))) {
      const prior = old.get(id)
      if (!prior || prior.server !== server || prior.port !== port || prior.method !== method) invalid('新建或变更服务器、端口、算法时请提供密码')
      password = prior.password
    }
    if (typeof password !== 'string' || !password || password.length > 4096 || /ss:\/\//i.test(password)) invalid('密码无效')
    const exit: FixedExit = { id, name, enabled, server, port, method, password }
    if (item.countryCode !== undefined && item.countryCode !== '') {
      if (typeof item.countryCode !== 'string' || !countries.has(item.countryCode.toUpperCase())) invalid('国家代码无效')
      exit.countryCode = item.countryCode.toUpperCase()
    }
    if (item.countryName !== undefined && item.countryName !== '') exit.countryName = label(item.countryName)
    if ([id, name, exit.countryName].some(s => s === password || (password.length >= 6 && s?.includes(password)))) {
      invalid('公开标签不能包含密码')
    }
    return exit
  })
}

export function storedExits(input: unknown): FixedExit[] {
  try { return validateExits(input, [], true) } catch { return [] }
}

export function publicExit({ password, ...fields }: FixedExit) {
  return { ...fields, hasPassword: !!password }
}

export function publicConfig(config: UserConfig) {
  return { ...config, fixedExits: storedExits(config.fixedExits).map(publicExit) }
}

export function bindExit(url: URL, config: UserConfig): InboundConfig | null {
  const values = url.searchParams.getAll('exit')
  if (!values.length) return config
  const key = values[0]?.toLowerCase()
  if (!key || values.length !== 1) return null
  const exit = storedExits(config.fixedExits).find(e => e.enabled && (e.id === key || e.name.toLowerCase() === key))
  return exit ? { ...config, [binding]: exit } : null
}
