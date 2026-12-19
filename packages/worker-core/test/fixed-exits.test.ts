import { describe, expect, it, vi } from 'vitest'
import { parse } from 'yaml'
import { handleApi } from '../src/api'
import { createSession, SESSION_COOKIE, type AuthContext } from '../src/auth'
import { DEFAULT_CONFIG, loadConfig } from '../src/config'
import { MemoryStore } from '../src/store'
import { validateExits, type FixedExit } from '../src/fixed-exits'
import { renderBase64, renderClash, renderSingbox, renderSurge, type RenderContext } from '../src/sub-engine'
import { handleProbe } from '../src/exit-probe-rpc'
import { probeExit } from '../src/exit-probe'
import { openExit } from '../src/outbound/shadowsocks'

vi.mock('../src/outbound/shadowsocks', () => ({ openExit: vi.fn() }))
const fixturePass = ['fixture', 'only:密钥'].join('-')
const password = fixturePass
const exit: FixedExit = { id: 'rn', name: 'RN', server: 'edge.example', port: 8388,
  enabled: true, password, method: 'chacha20-ietf-poly1305', countryCode: 'US' }
const auth = exit.method + ':' + password
const b64 = (s: string) => Buffer.from(s).toString('base64url')
const link = 'ss://' + b64(auth) + '@edge.example:8388/#RN'
const draft = { id: 'rn', enabled: true, link }

describe('出口配置', () => {
  it.each([link, 'ss://' + b64(auth + '@edge.example:8388') + '#RN',
    'ss://' + exit.method + ':' + encodeURIComponent(password) + '@edge.example:8388#RN'])('解析虚拟链接 %#', value => {
    expect(validateExits([{ ...draft, link: value }])[0]).toEqual({ ...exit, countryCode: undefined })
  })
  it.each([{ method: 'rc4' }, { port: 65536 }, { port: 0 }, { link: 'ss://invalid!' }, { link: link.replace('/#', '/?plugin=x#') },
    { server: '999.0.0.0' }, { countryCode: 'XX' }, { id: 'a/b' }, { enabled: 'true' }, { name: link }, { name: password }])('拒绝非法字段 %#', patch => {
    expect(() => validateExits([{ ...exit, ...patch }])).toThrow()
  })
  it('拒绝跨出口重名、空密码替换服务器', () => {
    expect(() => validateExits([exit, { ...exit, id: 'de' }])).toThrow('冲突')
    expect(() => validateExits([{ ...exit, password: '', server: 'other.example' }], [exit])).toThrow('密码')
  })
})

async function admin() {
  const store = new MemoryStore()
  const session = await createSession(store)
  const ctx = { store, env: { DATA_HOST: 'data.example' }, config: DEFAULT_CONFIG, auth: {} as AuthContext, onConfigChanged: vi.fn() }
  return {
    store,
    async call(path: string, body?: unknown, authorized = true) {
      const url = new URL('https://admin.example/api/v1/' + path)
      const res = await handleApi(new Request(url, {
        method: body ? path === 'config' ? 'PUT' : 'POST' : 'GET',
        headers: { Cookie: authorized ? SESSION_COOKIE + '=' + session : '', 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      }), url, ctx)
      const text = await res!.text()
      for (const sensitive of [password, 'ss://', b64(auth)]) expect(text).not.toContain(sensitive)
      return { status: res!.status, ...JSON.parse(text) }
    },
  }
}

it('管理员保存、读取、保密更新、导出、导入与删除', async () => {
  const { call, store } = await admin()
  const save = (fixedExits: unknown[]) => call('config', { config: { fixedExits } })
  expect((await call('fixed-exits/parse', { exit: draft })).exit).toMatchObject({ name: 'RN', hasPassword: true })
  expect((await save([draft])).config.fixedExits[0]).not.toHaveProperty('password')
  const item = (await call('config')).config.fixedExits[0]
  expect(item.hasPassword).toBe(true)
  for (const mask of [undefined, '', '******', '••••••']) {
    expect((await save([{ ...item, password: mask, enabled: false }])).ok).toBe(true)
    expect((await loadConfig(store, {})).fixedExits?.[0]).toMatchObject({ password, enabled: false })
  }
  expect((await save([{ ...item, method: 'bad' }])).status).toBe(400)
  expect((await call('config/export')).config).not.toHaveProperty('fixedExits')
  await call('config/import', { config: { subName: 'demo' }, dryRun: false })
  await call('config', { config: { subName: 'new' } })
  expect((await loadConfig(store, {})).fixedExits?.[0]?.password).toBe(password)
  expect((await save([])).config.fixedExits).toEqual([])
  expect((await loadConfig(store, {})).fixedExits).toEqual([])
})

it('探测必须登录，仅读取指定出口，识别国家，错误脱敏，失败不写入', async () => {
  const { call, store } = await admin()
  const path = 'fixed-exits/probe'
  expect((await call(path, { exit: draft }, false)).status).toBe(401)
  expect((await call(path, { id: 'rn' })).status).toBe(404)
  expect(openExit).not.toHaveBeenCalled()
  await call('config', { config: { fixedExits: [exit] } })
  const before = await store.get('CONFIG')
  const remote = vi.spyOn(globalThis, 'fetch').mockImplementation(async (url, init) => {
    const req = new Request(url, init)
    expect(req.url).toBe('https://data.example/__fixed_exit_probe')
    expect(req.headers.has('Cookie')).toBe(false)
    const bytes = new Uint8Array(await req.clone().arrayBuffer())
    expect(new TextDecoder().decode(bytes)).not.toContain(password)
    bytes[16] = bytes[16]! ^ 1
    const tampered = new Request(req.url, { method: 'POST', body: bytes })
    expect((await handleProbe(tampered, store, probeExit)).status).toBe(403)
    return handleProbe(req, store, probeExit)
  })
  const close = vi.fn(async () => {})
  vi.mocked(openExit).mockResolvedValueOnce({
    via: 'ss', endpoint: 'rn', close, writable: new WritableStream(),
    readable: new ReadableStream({ start(c) {
      for (const s of ['HTTP/1.0 200 OK\r\n\r\nsuccess\n', 'DE\n']) c.enqueue(new TextEncoder().encode(s))
      c.close()
    } }),
  })
  expect(await call(path, { id: 'rn' })).toMatchObject({ connected: true, countryCode: 'DE', countryName: '德国' })
  expect(close).toHaveBeenCalledOnce()
  vi.mocked(openExit).mockRejectedValueOnce(Error(password))
  expect(await call(path, { exit: draft })).toMatchObject({ connected: false, status: 'failed' })
  expect(openExit).toHaveBeenCalledTimes(2)
  remote.mockRejectedValueOnce(Error('unreachable'))
  expect(await call(path, { id: 'rn' })).toMatchObject({ connected: false, status: 'unavailable' })
  remote.mockRestore()
  expect(await store.get('CONFIG')).toBe(before)
})

const fixtureTrojan = ['inbound', 'test'].join('-')
const ctx: RenderContext = {
  config: { ...DEFAULT_CONFIG, uuid: '11111111-2222-3333-4444-555555555555', trojanPassword: fixtureTrojan,
    enableTrojan: true, enableXhttp: true, subVariants: 'vless-ws,vless-xhttp,trojan',
    fixedExits: [exit, { ...exit, id: 'de', name: 'Frankfurt', countryCode: 'DE' },
      { ...exit, id: 'off', name: 'disabled', enabled: false }] },
  nodes: ['HKG', 'NRT'].map((colo, i) => ({ ip: '192.0.2.' + (i + 1), port: 443, source: 'local', remark: '', colo, latency: 5, speed: 1 })),
  port: 443, ports: [443], protocol: 'both', transport: 'both', domain: 'front.example',
}
it('已有 ed 参数和片段不会吞掉固定出口绑定', () => {
  const body = renderClash({ ...ctx, config: { ...ctx.config, wsPath: '/vless?ed=2560#tag' } })
  expect(body).toContain('/vless?ed=2560&exit=rn')
})

it('Clash 固定组每个只含自己的六个节点，普通组无绑定', () => {
  const yaml = parse(renderClash(ctx))
  const [main, ...groups] = yaml['proxy-groups']
  expect(yaml.proxies).toHaveLength(18)
  for (const id of ['rn', 'de']) {
    const group = groups.find((g: any) => g.name.endsWith('[' + id + ']'))
    expect(main.proxies).toContain(group.name)
    expect(group.type).toBe('url-test')
    expect(group.proxies).toHaveLength(6)
    for (const name of group.proxies) {
      const p = yaml.proxies.find((p: any) => p.name === name)
      expect(p[p.network + '-opts'].path).toContain('?exit=' + id)
    }
  }
  for (const group of groups.filter((g: any) => !g.name.startsWith('🔒'))) {
    expect(group.proxies.join()).not.toContain('🔒')
  }
})
it('Sing-box 独立 urltest，Surge 自动组仅普通节点', () => {
  const { outbounds } = JSON.parse(renderSingbox(ctx))
  const tests = outbounds.filter((o: any) => o.type === 'urltest')
  expect(tests).toHaveLength(2)
  for (const t of tests) {
    expect(t.outbounds).toHaveLength(4)
    expect(t.outbounds.every((n: string) => n.startsWith(t.tag))).toBe(true)
  }
  expect(renderSurge(ctx).split('\n').find(s => s.startsWith('CFPilot Auto ='))).not.toContain('🔒')
})
it.each([renderBase64, renderSingbox, renderClash, renderSurge])('订阅 %# 不泄漏出口凭据，双地区命名且普通节点保留', render => {
  const body = render === renderBase64 ? decodeURIComponent(Buffer.from(render(ctx), 'base64').toString()) : render(ctx)
  for (const sensitive of [password, exit.server, 'ss://'+b64(auth), 'exit=off']) expect(body).not.toContain(sensitive)
  for (const part of ['🇺🇸 美国 RN', '香港', '德国 Frankfurt', 'exit=rn', 'exit=de']) expect(body).toContain(part)
  const empty = { ...ctx, config: { ...ctx.config, fixedExits: [] } }
  expect(render(empty)).toBe(render({ ...empty, config: { ...empty.config, fixedExits: undefined } }))
})
