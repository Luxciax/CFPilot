# Mihomo 四路固定 SS 出口

本分支基于 v0.87.1。仅对可信、获准转发的前置服务使用。Cloudflare [自助服务协议 §2.2.1(j)](https://www.cloudflare.com/terms/) 要求相关代理服务获得明确书面许可。脚本不部署或修改云端资源。

## 本地生成

使用 Node.js 20.10+，在仓库根目录执行。输入和输出均放在仓库外、不参与同步且仅当前用户可读的目录。Windows 需先限制目录 ACL，Unix 新文件权限为 0600。生成的 JS 和 YAML 都包含可还原的代理密码，禁止分享、提交、粘贴到在线转换器或开启配置同步。

准备 exits.json，键名固定，值为各自完整的 SIP002 链接。示意结构如下，实际链接中无需转义冒号。

```json
{
  "RN": "ss://BASE64_USERINFO@192.0.2.1:8388",
  "CCS": "ss://BASE64_USERINFO@192.0.2.2:8388",
  "Frankfurt": "ss://BASE64_USERINFO@192.0.2.3:8388",
  "Turkey": "ss://BASE64_USERINFO@192.0.2.4:8388"
}
```

支持四个不同的 IPv4、无插件、Base64 编码的 method:password，算法为 chacha20-ietf-poly1305、aes-128-gcm 或 aes-256-gcm。程序按键名绑定出口，无法判断用户是否填反地址。

### 自动跟随订阅

```sh
npm run fixed-exits -- ../private/exits.json ../private/override.js
```

在支持 main(config) 的客户端（如 Clash Verge Rev）复制一份 CFPilot Clash 订阅，仅给副本绑定本地覆写脚本。开启订阅定期更新。每次重新应用脚本时从当前节点重建前置组。不要全局加载，不要叠加其他规则覆写。若客户端脚本错误会自动加载原始订阅，请改用下方离线配置。

### 独立配置

已安装仓库锁定的 yaml 依赖时可直接转换本地订阅，无需客户端脚本引擎。

```sh
npm run fixed-exits -- ../private/exits.json ../private/profile.yaml ../private/source.yaml
```

导入生成的 profile.yaml。离线模式仅自动切换文件内的前置，源订阅变更后需生成新文件并重新加载。两种模式都拒绝覆盖现有文件。

## 选路和故障边界

保持规则模式，在 CFP-线路 中选择固定-RN、固定-CCS、固定-Frankfurt、固定-Turkey 或 CFPilot。后者使用原主组内的普通节点。首次未选择时默认 REJECT。原始订阅另行保留，可随时切回完整分流。

固定节点的 dialer-proxy 指向 CFP-前置。该组只含订阅的 TLS VLESS/Trojan WS 或 XHTTP 前置，每 90 秒经前置访问一次 Google 204 地址检查可用性，按顺序选可用项。检查只反映前置到探测地址的连通性。前置切换只影响新连接，已有连接需要重连。若仅前置到某台 SS 的路径故障，通用健康检查可能无法发现。

四个 SS 出口不参与自动切换。固定配置将原规则替换为拒绝 UDP、其余流量匹配手选组，避免原 DIRECT 规则绕过出口。DNS 仍使用原订阅解析器。系统旁路、未接管的应用、客户端全局/直连模式及脚本加载失败不在此保护范围。此功能未提供系统级断网保护。
