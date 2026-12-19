import { beforeEach, afterEach, it, expect, vi } from 'vitest'
import { DEFAULT_CONFIG } from '../src/config'
import { routeDataPlane } from '../src/routes/data'
import { loadDataPlaneConfig } from '../src/routes/control'
import { openExit } from '../src/outbound/shadowsocks'
import { dial } from '../src/outbound/dial'
import { trojanPasswordHash } from '../src/protocols/trojan'
import { trojanDns } from '../src/protocols/fixed-dns'
import { clearXhttpSessions } from '../src/protocols/xhttp'
import type { FixedExit } from '../src/fixed-exits'

vi.mock('../src/routes/control', () => ({ loadDataPlaneConfig: vi.fn() }))
vi.mock('../src/outbound/shadowsocks', () => ({ openExit: vi.fn() }))
vi.mock('../src/outbound/dial', () => ({ dial: vi.fn() }))

const fixturePass = ['fake', 'only'].join('-')
const fixtureTrojan = ['test', 'only'].join('-')
const exit: FixedExit = { id: 'lab', name: 'RN', enabled: true, server: 'ss.example', port: 80,
  method: 'aes-128-gcm', password: fixturePass }
const config = { ...DEFAULT_CONFIG, enableTrojan: true, enableXhttp: true, udpDns: 'doh' as const,
  uuid: '11111111-1111-1111-1111-111111111111', trojanPassword: fixtureTrojan, aggressiveRedial: true,
  proxyIp: '192.0.2.5:443', socks5: '192.0.2.6:1080', httpProxy: '192.0.2.7:8080',
  fixedExits: [exit, { ...exit, id: 'de', name: 'Germany' }, { ...exit, id: 'off', name: 'off', enabled: false }] }

class Socket extends EventTarget {
  close = vi.fn()
  accept() {}
  send() {}
}
let server: Socket
beforeEach(() => {
  vi.resetAllMocks()
  vi.mocked(loadDataPlaneConfig).mockResolvedValue(config)
  vi.stubGlobal('WebSocketPair', class { client = new Socket(); server = server = new Socket() })
  vi.stubGlobal('fetch', vi.fn())
  vi.spyOn(console, 'error').mockImplementation(() => {})
})
afterEach(() => {
  clearXhttpSessions()
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

const dns = [0, 12, 1, 4, ...new Array(10).fill(0)]
const address = [1, 8, 8, 8, 8, 0, 53]
const packet = [...address, 0, 12, 13, 10, ...dns.slice(2)]
const vless = (udp: boolean, port: number) => Uint8Array.of(0, ...new Array(16).fill(17), 0,
  udp ? 2 : 1, port >> 8, port, 1, 8, 8, 8, 8, ...dns)
async function ws(path: string, query: string, udp = false, port = 443) {
  const req = new Request('https://data.example/' + path + query, { headers: { Upgrade: 'websocket' } })
  await routeDataPlane(req, {}, { waitUntil() {} })
  const bytes = path === 'trojan' ? Uint8Array.of(...new TextEncoder().encode(trojanPasswordHash(config.trojanPassword)),
    13, 10, udp ? 3 : 1, 1, 8, 8, 8, 8, port >> 8, port, 13, 10, ...packet) : vless(udp, port)
  server.dispatchEvent(new MessageEvent('message', { data: bytes }))
  await vi.waitFor(() => expect(server.close).toHaveBeenCalled(), { interval: 5 })
}
function xhttp(query: string, udp = false, port = 443, path = '/xhttp') {
  return routeDataPlane(new Request('https://data.example' + path + query, { method: 'POST', body: vless(udp, port) }), {})
}
function eof(write = vi.fn()) {
  return { via: 'ss' as const, endpoint: 'lab', writable: new WritableStream<Uint8Array>({ write }),
    readable: new ReadableStream<Uint8Array>({ start(c) { c.close() } }), close: vi.fn() }
}

it.each(['vless', 'trojan', 'xhttp'])('%s 空值、歧义、禁用、缺失和损坏配置直接拒绝', async path => {
  for (const query of ['exit=', 'exit=missing', 'exit=off', 'exit=rn&exit=de', 'exit=bad']) {
    if (query === 'exit=bad') vi.mocked(loadDataPlaneConfig).mockResolvedValueOnce({
      ...config, fixedExits: [{ ...exit, id: 'bad', password: '' }],
    })
    const res = await routeDataPlane(new Request('https://dp.example/' + path + '?' + query,
      path === 'xhttp' ? { method: 'POST' } : { headers: { Upgrade: 'websocket' } }), {})
    expect(res?.status).toBe(403)
  }
  expect(openExit).not.toHaveBeenCalled()
  expect(dial).not.toHaveBeenCalled()
})

it.each(['vless', 'trojan'])('%s 普通走原有代理，固定出口失败或 EOF 不重拨', async path => {
  vi.mocked(dial).mockRejectedValueOnce(Error('ordinary'))
  await ws(path, '?ed=2560')
  expect(dial).toHaveBeenCalledOnce()
  expect(vi.mocked(dial).mock.calls[0]![0].proxies).toHaveLength(3)
  expect(openExit).not.toHaveBeenCalled()
  vi.mocked(openExit).mockRejectedValueOnce(Error('offline')).mockResolvedValueOnce(eof())
  for (const query of ['?ed=2560&exit=RN', '?exit=lab']) {
    await ws(path, query)
    expect(server.close).toHaveBeenCalledWith(1011, expect.any(String))
  }
  expect(openExit).toHaveBeenCalledTimes(2)
  expect(openExit).toHaveBeenCalledWith(exit, '8.8.8.8', 443, config.dialConnectMs)
  expect(dial).toHaveBeenCalledOnce()
})

it.each(['vless', 'trojan'])('%s 固定 UDP 仅经 SS TCP DNS', async path => {
  await ws(path, '?exit=lab', true, 443)
  expect(openExit).not.toHaveBeenCalled()
  const write = vi.fn()
  vi.mocked(openExit).mockResolvedValueOnce(eof(write))
  await ws(path, '?exit=lab', true, 53)
  expect(openExit).toHaveBeenCalledWith(exit, '1.1.1.1', 53, config.dialConnectMs)
  expect(write).toHaveBeenCalledWith(Uint8Array.from(dns), expect.anything())
  expect(fetch).not.toHaveBeenCalled()
  expect(dial).not.toHaveBeenCalled()
})

it('XHTTP 普通、固定连接失败和 UDP/53 分流', async () => {
  vi.mocked(dial).mockRejectedValueOnce(Error('offline'))
  await (await xhttp(''))?.arrayBuffer()
  expect(dial).toHaveBeenCalledOnce()
  expect((await xhttp('?exit=rn', true, 443))?.status).toBe(403)
  expect(openExit).not.toHaveBeenCalled()
  vi.mocked(openExit).mockRejectedValue(Error('offline'))
  for (const udp of [false, true]) {
    const res = await xhttp('?ed=2560&exit=RN', udp, udp ? 53 : 443)
    await expect(res!.arrayBuffer()).rejects.toThrow()
    expect(openExit).toHaveBeenLastCalledWith(exit, udp ? '1.1.1.1' : '8.8.8.8', udp ? 53 : 443, config.dialConnectMs)
  }
  expect(dial).toHaveBeenCalledOnce()
  expect(fetch).not.toHaveBeenCalled()
})

it('XHTTP packet-up 相同 session ID 按出口独立绑定', async () => {
  vi.mocked(openExit).mockResolvedValue(eof())
  await xhttp('?exit=lab', false, 443, '/xhttp/shared/0')
  await xhttp('?exit=de', false, 80, '/xhttp/shared/0')
  const res = await routeDataPlane(new Request('https://dp.example/xhttp/shared?exit=de'), {})
  await res!.arrayBuffer()
  expect(openExit).toHaveBeenCalledWith(config.fixedExits[1], '8.8.8.8', 80, config.dialConnectMs)
  expect(dial).not.toHaveBeenCalled()
})

it('Trojan UDP 分片还原地址，并拒绝包内非 DNS 端口', async () => {
  const echo = new TransformStream<Uint8Array, Uint8Array>()
  const tunnel = trojanDns({ ...eof(), writable: echo.writable, readable: echo.readable })
  const writer = tunnel.writable.getWriter()
  const reader = tunnel.readable.getReader()
  await writer.write(Uint8Array.from(packet.slice(0, 5)))
  await writer.write(Uint8Array.from(packet.slice(5)))
  expect((await reader.read()).value).toEqual(Uint8Array.from(packet))
  const invalid = Uint8Array.from(packet)
  invalid[6] = 80
  await expect(writer.write(invalid)).rejects.toThrow('DNS')
})
