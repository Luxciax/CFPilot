// Offline compiler. No network access, no credentials in argv or terminal output.
import { readFileSync, writeFileSync, realpathSync } from 'node:fs'
import { isIPv4 } from 'node:net'
import { resolve, relative, isAbsolute, dirname, basename } from 'node:path'
import { fileURLToPath } from 'node:url'

const slots = ['RN', 'CCS', 'Frankfurt', 'Turkey']
const root = fileURLToPath(new URL('../', import.meta.url))

function outsideRepo(file, creating = false) {
  const path = creating
    ? resolve(realpathSync(dirname(file)), basename(file))
    : realpathSync(file)
  const rel = relative(root, path)
  if (!isAbsolute(rel) && !/^\.\.([\\/]|$)/.test(rel)) throw Error()
  return path
}

function readExit(label, uri) {
  // SIP002 userinfo, numeric IPv4, no plugin or additional query parameters.
  const match = /^ss:\/\/([a-zA-Z0-9+/_-]+={0,2})@([\d.]+):(\d{1,5})\/?\??(?:#.*)?$/.exec(uri)
  if (!match) throw Error()
  const [, encoded, server, port] = match
  const bytes = Buffer.from(encoded, 'base64url')
  if (bytes.toString('base64url') !== encoded.replace(/=+$/, '').replaceAll('+', '-').replaceAll('/', '_')) throw Error()
  const auth = new TextDecoder('utf-8', { fatal: true }).decode(bytes)
  const split = auth.indexOf(':')
  const cipher = auth.slice(0, split)
  const password = auth.slice(split + 1)
  if (!isIPv4(server) || +port < 1 || +port > 65535 ||
      !['chacha20-ietf-poly1305', 'aes-128-gcm', 'aes-256-gcm'].includes(cipher) ||
      split < 1 || !password || /[\x00-\x1f]/.test(password)) throw Error()
  return { name: '固定-' + label, type: 'ss', server, port: +port, cipher, password,
    udp: false, 'dialer-proxy': 'CFP-前置' }
}

// Self-contained so the generated subscription script needs no Node APIs.
function transform(config, exits) {
  const nodes = config.proxies || []
  const groups = config['proxy-groups'] || []
  const reserved = ['CFP-线路', 'CFP-前置', ...exits.map(p => p.name)]
  const names = [...nodes, ...groups].map(p => p.name)
  if (!groups.some(g => g.name === 'CFPilot' && g.type === 'select') ||
      new Set(names).size !== names.length || names.some(n => reserved.includes(n)) ||
      config['proxy-providers'] || config['sub-rules']) {
    throw new Error('需要未经合并且名称唯一的 CFPilot Clash 订阅')
  }
  const entries = nodes.filter(p =>
    ((p.type === 'vless' && p.tls === true) || p.type === 'trojan') &&
    ['ws', 'xhttp'].includes(p.network) && !p['skip-cert-verify'] && !p['dialer-proxy']
  ).map(p => p.name)
  if (!entries.length) throw new Error('没有符合要求的 TLS 前置节点，停止更新')

  // Keep the selector stable across subscription refreshes. No direct/other
  // exit in the fallback group. Explicit reject if selection is not restored.
  config.proxies = [...nodes, ...exits]
  config['proxy-groups'] = [
    { name: 'CFP-线路', type: 'select', proxies: ['REJECT', 'CFPilot', ...exits.map(p => p.name)] },
    ...groups,
    { name: 'CFP-前置', type: 'fallback', proxies: entries, lazy: false,
      url: 'https://www.gstatic.com/generate_204', interval: 90, timeout: 5000 },
  ]
  config.profile = { ...config.profile, 'store-selected': true }
  config.mode = 'rule'
  config.ipv6 = false
  config.dns = { ...config.dns, ipv6: false }
  // Original DIRECT rules must not take precedence over a fixed exit.
  config.rules = ['NETWORK,UDP,REJECT', 'MATCH,CFP-线路']
  return config
}

async function compile() {
  const [input, output, subscription, ...extra] = process.argv.slice(2)
  if (!input || !output || extra.length || !output.endsWith(subscription ? '.yaml' : '.js')) {
    console.error('用法: npm run fixed-exits -- exits.json override.js 或 exits.json profile.yaml source.yaml（均使用仓库外路径）')
    process.exitCode = 2
    return
  }
  const raw = JSON.parse(readFileSync(outsideRepo(input), 'utf8').replace(/^\uFEFF/, ''))
  const exits = slots.map(k => readExit(k, raw[k]))
  if (new Set(exits.map(p => p.server)).size !== slots.length) throw Error()
  let content
  if (subscription) {
    const { parse, stringify } = await import('yaml')
    const source = parse(readFileSync(outsideRepo(subscription), 'utf8'), { maxAliasCount: 0 })
    content = stringify(transform(source, exits))
  } else {
    content = transform.toString() + '\nfunction main(config) { return transform(config, ' +
      JSON.stringify(exits).replace(/\u2028/g, '\\u2028').replace(/\u2029/g, '\\u2029') + ') }\n'
  }
  writeFileSync(outsideRepo(output, true), content, { flag: 'wx', mode: 0o600 })
  console.log('已生成含四条固定线路的本地私密配置，请勿上传或同步。')
}

compile().catch(() => {
  console.error('生成失败。请检查四条 SS 链接、订阅格式、yaml 依赖、目录权限及输出文件是否已存在。')
  process.exitCode = 1
})
