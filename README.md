# Net Profiles

面向中国大陆多端环境的统一代理分流模板与安全底座仓库：一份 `tower-main.ini` 管全端 5 级分流，搭配 `rules/apns.list`、`source/security-source.yaml` 与 `source/private-relay.yaml` 经 GitHub Actions 自动编译同步 15 份客户端模块（6 份安全底座 + 5 份独立解耦 APNs 守卫 + 4 份可选 iCloud 私密转送双跳守卫）。

> **安全红线**：本仓库仅存放脱敏模板与安全底座，严禁提交包含节点 IP、端口、UUID、密码或订阅 Token 的导出文件。

<!-- AUTO-GEN:STATS:START -->
| 工程指标 | 当前基线（确定性统计） |
| :--- | :--- |
| **验证通过 IR 规则总数** | `325` 条（严格语义校验 + 跨客户端方言门禁通过） |
| **支持目标客户端** | `6` 端（共 `15` 份客户端模块 + `5` 份 Mihomo `.mrs` 二进制规则集） |
| **上游规则分发模式** | `release_bundle` + `jsdelivr`（`19` 源保序预聚合为 `15` 个托管规则桶 + `1` 份同源派生纯域名 DNS 表 `rulesets/*.list`，经 jsDelivr 零 GitHub Raw 并发） |
| **离线回归断言总数** | `360` 组（`60` cases × `6` clients，`--mode stub`） |
| **当前主订阅通道** | `release`（仓库 `shaoshibai/net-profiles`，由 `profile.yaml` 的 `repo.subscribe_ref` 控制） |
<!-- AUTO-GEN:STATS:END -->

## 一、各端 Raw 导入链接

<!-- AUTO-GEN:ARTIFACTS:START -->
### 1. 全端模块与远程配置索引

> 当前主订阅通道：`release`（修改 `profile.yaml` 的 `repo.subscribe_ref` 并重跑 `render_readme.py` 即可统一切流）。独立 APNs 守卫默认指向主配置 `APNs`；挂载至第三方机场配置（无该策略组）时请按各端提示改为 `PROXY`。iCloud 私密转送（`private-relay-guard`）为**可选启用模块**（仅 enable 双跳模式，未挂载时零副作用）。

| 目标 / 客户端 | 产物文件与用途 | 规则数 | Raw 订阅链接 | 导入顺序与兼容提示 |
| :--- | :--- | :---: | :--- | :--- |
| **塔台 / Subconverter 主模板** | `subconverter/tower-main.ini`<br>5 级分流主模板（含独立 `APNs` fallback 组，上游模式 `release_bundle` / `jsdelivr`） | `303` 条 | `https://raw.githubusercontent.com/shaoshibai/net-profiles/release/subconverter/tower-main.ini`<br>CDN: `https://cdn.jsdelivr.net/gh/shaoshibai/net-profiles@release/subconverter/tower-main.ini` | 供塔台 / Subconverter 拉取导出各端完整主配置 |
| **单一 APNs 纯规则源** | `rules/apns.list`<br>全端复用无策略名纯规则源（域名 + 5 段 Push CIDR） | `7` 条 | `https://raw.githubusercontent.com/shaoshibai/net-profiles/release/rules/apns.list` | 可独立作为 rule-set 引用；5223 补漏由各端 apns-guard 注入 |
| **iCloud 私密转送纯规则源** | `rulesets/private-relay.list`<br>可选双跳启用无策略名纯规则源（1 地区探测域 + 6 中继端点，仅 enable） | `7` 条 | `https://raw.githubusercontent.com/shaoshibai/net-profiles/release/rulesets/private-relay.list`<br>CDN: `https://cdn.jsdelivr.net/gh/shaoshibai/net-profiles@release/rulesets/private-relay.list` | 可选独立挂载（如 Mihomo / 第三方 rule-set），指向 `🇺🇸 美国节点` 等海外组启用双跳；严禁对 mask* 写 REJECT |
| **Egern** | `modules/egern/security-base.yaml`<br>安全底座（DNS / 防白屏 / MITM 排除） | DNS/配置 | `https://raw.githubusercontent.com/shaoshibai/net-profiles/release/modules/egern/security-base.yaml` | 先挂安全底座再挂 APNs 守卫；界面开启 IPv6 / 拦截 QUIC / 包含所有网络与 APNs；第三方机场在 compat_arguments 改 APNS_POLICY |
| **Egern** | `modules/egern/apns-guard.yaml`<br>APNs 守卫（置顶 + 5223 补漏 + compat_arguments） | `8` 条 | `https://raw.githubusercontent.com/shaoshibai/net-profiles/release/modules/egern/apns-guard.yaml` | 挂载在对应安全底座之后；独立挂第三方机场时按上方说明调整 APNs 策略名 |
| **Egern** | `modules/egern/private-relay-guard.yaml`<br>可选：iCloud 私密转送双跳守卫（UDP:443 拒连回退 + compat_arguments） | `8` 条 | `https://raw.githubusercontent.com/shaoshibai/net-profiles/release/modules/egern/private-relay-guard.yaml` | 可选双跳启用模块（未挂载零副作用），默认指向 `🇺🇸 美国节点`；内置 mask.icloud.com UDP:443 拒连回退 HTTP/2 |
| **Mihomo（移动端/路由）** | `modules/mihomo/security-override.yaml`<br>安全底座（零泄露 DNS + 非 CN QUIC 拦截） | `1` 条 | `https://raw.githubusercontent.com/shaoshibai/net-profiles/release/modules/mihomo/security-override.yaml` | 适用于支持 +rules 前置合并语法的覆写加载器；桌面端请改用 desktop-override.js |
| **Mihomo（移动端/路由）** | `modules/mihomo/apns-guard.yaml`<br>APNs 守卫（+rules 前置 + 5223 补漏） | `8` 条 | `https://raw.githubusercontent.com/shaoshibai/net-profiles/release/modules/mihomo/apns-guard.yaml` | 挂载在对应安全底座之后；独立挂第三方机场时按上方说明调整 APNs 策略名 |
| **Mihomo（Win/macOS）** | `modules/mihomo/desktop-override.js`<br>桌面全局扩展（DNS + APNs + QUIC + TUN 旁路 + 进程直连） | `21` 条 | `https://raw.githubusercontent.com/shaoshibai/net-profiles/release/modules/mihomo/desktop-override.js` | Clash Verge Rev / Mihomo Party 全局扩展脚本（内置零泄露 DNS + APNs + QUIC 拦截 + 进程直连，自动回退 PROXY） |
| **Stash** | `modules/stash/security-base.stoverride`<br>安全底座（DNS + 非 CN QUIC 拦截 + MITM 排除） | `1` 条 | `https://raw.githubusercontent.com/shaoshibai/net-profiles/release/modules/stash/security-base.stoverride` | 兼容 Stash 3.x / 5.x；先挂安全底座再挂 APNs 守卫，独立挂载第三方机场时替换策略组名 |
| **Stash** | `modules/stash/apns-guard.stoverride`<br>APNs 守卫（置顶 + 5223 补漏 + MITM 排除） | `8` 条 | `https://raw.githubusercontent.com/shaoshibai/net-profiles/release/modules/stash/apns-guard.stoverride` | 挂载在对应安全底座之后；独立挂第三方机场时按上方说明调整 APNs 策略名 |
| **Stash** | `modules/stash/private-relay-guard.stoverride`<br>可选：iCloud 私密转送双跳守卫（仅 enable 模式） | `7` 条 | `https://raw.githubusercontent.com/shaoshibai/net-profiles/release/modules/stash/private-relay-guard.stoverride` | 可选双跳启用模块（未挂载零副作用），默认指向 `🇺🇸 美国节点`；QUIC 回退依赖 security-base.stoverride |
| **Surge** | `modules/surge/security-base.sgmodule`<br>安全底座（DNS / QUIC / 全网与 APNs 接管） | DNS/配置 | `https://raw.githubusercontent.com/shaoshibai/net-profiles/release/modules/surge/security-base.sgmodule` | 支持 #!arguments 界面修改 APNS_POLICY；严禁在 [SSID Setting] 中将 suspend = true 与 include-all-networks = true 混用 |
| **Surge** | `modules/surge/apns-guard.sgmodule`<br>APNs 守卫（#!arguments + 5223 补漏） | `8` 条 | `https://raw.githubusercontent.com/shaoshibai/net-profiles/release/modules/surge/apns-guard.sgmodule` | 挂载在对应安全底座之后；独立挂第三方机场时按上方说明调整 APNs 策略名 |
| **Surge** | `modules/surge/private-relay-guard.sgmodule`<br>可选：iCloud 私密转送双跳守卫（#!arguments 参数化） | `7` 条 | `https://raw.githubusercontent.com/shaoshibai/net-profiles/release/modules/surge/private-relay-guard.sgmodule` | 可选双跳启用模块（未挂载零副作用），默认指向 `🇺🇸 美国节点`；QUIC 回退依赖 block-quic = all-proxy |
| **Shadowrocket** | `modules/shadowrocket/security-base.module`<br>安全底座（DNS / QUIC / 隧道参数与防白屏） | DNS/配置 | `https://raw.githubusercontent.com/shaoshibai/net-profiles/release/modules/shadowrocket/security-base.module` | 需同步在 App「设置 → 隧道」手动开启：包括所有网络 / 包括 APNs / 强制路由（关闭本地网络与蜂窝服务） |
| **Shadowrocket** | `modules/shadowrocket/apns-guard.module`<br>APNs 守卫（置顶 + 5223 补漏 + MITM 排除） | `8` 条 | `https://raw.githubusercontent.com/shaoshibai/net-profiles/release/modules/shadowrocket/apns-guard.module` | 挂载在对应安全底座之后；独立挂第三方机场时按上方说明调整 APNs 策略名 |
| **Shadowrocket** | `modules/shadowrocket/private-relay-guard.module`<br>可选：iCloud 私密转送双跳守卫（纯 DOMAIN 零 AND） | `7` 条 | `https://raw.githubusercontent.com/shaoshibai/net-profiles/release/modules/shadowrocket/private-relay-guard.module` | 可选双跳启用模块（未挂载零副作用），默认指向 `🇺🇸 美国节点`；QUIC 回退依赖 block-quic = all-proxy |

### 2. Mihomo `.mrs` 二进制规则集索引

> 以下 `.mrs` 二进制规则集固定从独立 `release` 分支分发（**合入 `main` 首次发布后生效**）；仅包含 `domain` / `ipcidr` 可二值化条目，残余 `AND` / `PROCESS-NAME` 等复合规则继续由对应覆写模块或 `desktop-override.js` 承接。

| 二进制规则集 | behavior | 条目数 | 使用提示（搭配 `no-resolve` 与覆写） | Raw 下载链接（固定 `release` 分支） |
| :--- | :---: | :---: | :--- | :--- |
| `mrs/apns-domain.mrs` | `domain` | `2` 条 | 指向 `APNs`；5223 复合补漏仍由 `apns-guard.yaml` 承接 | `https://raw.githubusercontent.com/shaoshibai/net-profiles/release/mrs/apns-domain.mrs` |
| `mrs/apns-ipcidr.mrs` | `ipcidr` | `5` 条 | 指向 `APNs`，务必搭配 `no-resolve`；残余 `AND` 规则由守卫模块承接 | `https://raw.githubusercontent.com/shaoshibai/net-profiles/release/mrs/apns-ipcidr.mrs` |
| `mrs/security-direct-domain.mrs` | `domain` | `69` 条 | 指向 `🎯 全球直连`（银行/政务/一键登录/高敏直连域） | `https://raw.githubusercontent.com/shaoshibai/net-profiles/release/mrs/security-direct-domain.mrs` |
| `mrs/security-direct-ipcidr.mrs` | `ipcidr` | `11` 条 | 指向 `🎯 全球直连`，务必搭配 `no-resolve`；桌面进程规则由 `desktop-override.js` 承接 | `https://raw.githubusercontent.com/shaoshibai/net-profiles/release/mrs/security-direct-ipcidr.mrs` |
| `mrs/private-relay-domain.mrs` | `domain` | `7` 条 | 可选：指向 `🇺🇸 美国节点` 启用 iCloud 私密转送双跳（不注入桌面覆写，严禁改写为 REJECT） | `https://raw.githubusercontent.com/shaoshibai/net-profiles/release/mrs/private-relay-domain.mrs` |

### 3. CI 预聚合上游规则桶索引（`rulesets/*.list`）

> 为彻底消除 Egern 等客户端导入模板时并发直连 `raw.githubusercontent.com` 触发 429/503 频控，CI 在 `main` 发布及每日定时巡检中对全部 `19` 个外部上游源执行三层熔断校验（传输/HTML 污染、格式一致性、体量漂移、`no-resolve` 审计及 360 组等效性回归），严格保序清洗去重后原子托管为 `15` 个独立规则桶 + `1` 份同源派生纯域名 DNS 表至 `release` 分支（当前 `profile.yaml` 配置：`mode=release_bundle`, `cdn=jsdelivr`）。
>
> **Fork 首次发布说明**：Fork 用户修改 `profile.yaml` 并首次推送 `main` 后，GitHub Actions（`publish-release`）会自动建立 `release` 分支及全部 `rulesets/*.list`；在首次建立 `release` 分支前如需立即试用，可临时将 `profile.yaml` 中 `upstream` 设为 `mode: "direct"` + `cdn: "jsdelivr"` 过渡。

| 规则桶文件 | 层级 | 目标策略组 | 合并上游源 | 托管下载链接（`release` 分支 / `jsdelivr`） |
| :--- | :---: | :--- | :--- | :--- |
| `rulesets/tier2-direct.list` | Tier 2 | `🎯 全球直连` | `non_ip/apple_cn.txt` + `non_ip/microsoft_cdn.txt` + `classical/steam@cn.list` | `https://cdn.jsdelivr.net/gh/shaoshibai/net-profiles@release/rulesets/tier2-direct.list` |
| `rulesets/tier3-youtube.list` | Tier 3 | `📹 YouTube` | `classical/youtube.list` | `https://cdn.jsdelivr.net/gh/shaoshibai/net-profiles@release/rulesets/tier3-youtube.list` |
| `rulesets/tier3-tiktok.list` | Tier 3 | `🎵 TikTok` | `classical/tiktok.list` | `https://cdn.jsdelivr.net/gh/shaoshibai/net-profiles@release/rulesets/tier3-tiktok.list` |
| `rulesets/tier3-netflix.list` | Tier 3 | `🎥 奈飞视频` | `classical/netflix.list` | `https://cdn.jsdelivr.net/gh/shaoshibai/net-profiles@release/rulesets/tier3-netflix.list` |
| `rulesets/tier3-disney.list` | Tier 3 | `🐭 迪士尼+` | `classical/disney.list` | `https://cdn.jsdelivr.net/gh/shaoshibai/net-profiles@release/rulesets/tier3-disney.list` |
| `rulesets/tier3-spotify.list` | Tier 3 | `🎧 Spotify` | `classical/spotify.list` | `https://cdn.jsdelivr.net/gh/shaoshibai/net-profiles@release/rulesets/tier3-spotify.list` |
| `rulesets/tier3-proxy.list` | Tier 3 | `🚀 节点选择` | `classical/onedrive.list` | `https://cdn.jsdelivr.net/gh/shaoshibai/net-profiles@release/rulesets/tier3-proxy.list` |
| `rulesets/tier3-steam.list` | Tier 3 | `🎮 Steam` | `classical/steam.list` | `https://cdn.jsdelivr.net/gh/shaoshibai/net-profiles@release/rulesets/tier3-steam.list` |
| `rulesets/tier3-apple.list` | Tier 3 | `🍎 苹果服务` | `classical/apple.list` | `https://cdn.jsdelivr.net/gh/shaoshibai/net-profiles@release/rulesets/tier3-apple.list` |
| `rulesets/tier3-microsoft.list` | Tier 3 | `Ⓜ 微软服务` | `non_ip/microsoft.txt` | `https://cdn.jsdelivr.net/gh/shaoshibai/net-profiles@release/rulesets/tier3-microsoft.list` |
| `rulesets/tier3-telegram.list` | Tier 3 | `📲 电报消息` | `non_ip/telegram.txt` | `https://cdn.jsdelivr.net/gh/shaoshibai/net-profiles@release/rulesets/tier3-telegram.list` |
| `rulesets/tier5-direct.list` | Tier 5 | `🎯 全球直连` | `non_ip/domestic.txt` + `non_ip/direct.txt` | `https://cdn.jsdelivr.net/gh/shaoshibai/net-profiles@release/rulesets/tier5-direct.list` |
| `rulesets/tier5-proxy.list` | Tier 5 | `🚀 节点选择` | `non_ip/cdn.txt` + `non_ip/global.txt` | `https://cdn.jsdelivr.net/gh/shaoshibai/net-profiles@release/rulesets/tier5-proxy.list` |
| `rulesets/tier5-apple.list` | Tier 5 | `🍎 苹果服务` | `ip/apple_services.txt` | `https://cdn.jsdelivr.net/gh/shaoshibai/net-profiles@release/rulesets/tier5-apple.list` |
| `rulesets/tier5-telegram.list` | Tier 5 | `📲 电报消息` | `ip/telegram.txt` | `https://cdn.jsdelivr.net/gh/shaoshibai/net-profiles@release/rulesets/tier5-telegram.list` |
| `rulesets/tier5-direct-dns.list` | Tier 5 | `cn_doh（Egern DNS）` | `derived:tier5-direct.list（纯 DOMAIN / DOMAIN-SUFFIX）` | `https://cdn.jsdelivr.net/gh/shaoshibai/net-profiles@release/rulesets/tier5-direct-dns.list` |
<!-- AUTO-GEN:ARTIFACTS:END -->

## 二、部署必核对清单

1. **节点命名前缀与自建分组用法**：为高信任度独享/自建节点备注加上 `自建`、`独享`、`Private` 或 `MyVPS` 任一关键字，即可归入 `🛡 自建节点` 组。`💳 金融支付` 默认锁定 `🛡 自建节点` 硬隔离（无自建节点时自动触发 `REJECT` 熔断防脏 IP）；`🤖 AI 服务`（默认首位 `🇺🇸 美国节点`）与 `🔒 核心账号`（默认首位 `🚀 节点选择`）对纯机场用户开箱即用，拥有自建节点的用户可在客户端面板将其手动切换至 `🛡 自建节点`。若有专用低抖动纯 TCP 推送主稳节点，可附加 `APNs` 或 `Push` 关键字优先锁入独立 `APNs`（`fallback`）组。
2. **Shadowrocket 界面必核项**：除导入模块外，小火箭需同步在 App 内「设置 → 隧道」手动开启 **包括所有网络 / 包括 APNs / 强制路由**（保持「包括本地网络」与「包括蜂窝服务」关闭）。
3. **Egern 界面/Profile 必核项**：`設定` 中开启 **IPv6**、开启 **拦截 QUIC（`block_quic: true`）**、开启 **策略变更时关闭连接**；`隧道` 中开启 **包含所有网络** 与 **包含 APNs**（保持「包含本地网络」和「包含蜂窝服务」关闭；需开 iPhone 个人热点时临时关闭代理）。如塔台导出的主配置第 1 行自带 `dns: {}` 且导致模块 DNS 未生效，删除该空行即可。
4. **Surge 禁区**：严禁在主配置 `[SSID Setting]` 中将 `suspend = true` 与 `include-all-networks = true` 混用。
5. **Mihomo `+rules:` 加载器适用范围**：`modules/mihomo/security-override.yaml` 与 `apns-guard.yaml` 使用的 `+rules:` 前置合并语法适用于支持该扩展的覆写加载器（如 Sub-Store、Mihomo Party 等）；Clash Verge Rev 桌面端请统一挂载 `modules/mihomo/desktop-override.js`，裸内核 `mihomo -c` 用户请直接通过 `rule-providers` 挂载 `mrs/*.mrs` 二进制规则集。
6. **系统与浏览器防旁路**：
   - iOS：删除未使用的第三方加密 DNS 描述文件；若启用 MITM，确认首位已排除 `-*.push.apple.com`。
   - Android：系统「私人 DNS」设为关闭。
   - Windows / macOS：开启客户端 TUN 模式（使用 `desktop-override.js`）；关闭 Chrome / Edge / Firefox 设置中的「使用安全 DNS」。

## 三、中国大陆环境专项说明

### 1. 无代理冷启动流程
国内裸网环境无法直连 `raw.githubusercontent.com`。新设备或重装系统时：
1. 先导入一份离线保存的 `tower-main.ini` 与对应模块（或直接先用单条可用节点建连）。
2. 开启代理连通外网后，再将远程订阅链接切换回上述 GitHub Raw 地址（`tower-main.ini` 已内置 `githubusercontent.com` 自举代理规则）。

### 2. 安卓国内 ROM「分应用绕过」清单
部分国内银行、政务和运营商 App 会直接读取安卓 `VPNService` 接口拒绝运行，仅靠 `fake-ip-filter` 无效。请在安卓客户端的「分应用代理 → 绕过模式」中手动勾选：
- 国有银行及股份制银行 App、云闪付
- 个人所得税、交管 12123、国家医保服务平台、铁路 12306
- 中国移动 / 中国电信 / 中国联通掌上营业厅

### 3. 晚高峰与认证 Wi-Fi 排错速查
- **公网认证 Wi-Fi 弹不出登录页**：若遇非标准第三方跳转认证页，先暂停代理完成网页认证，再重开代理。
- **跨运营商切网（家庭宽带 ↔ 公司宽带 ↔ 5G）变慢**：若节点未达 3 秒超时未自动切换，手动点切一次节点即可在 1 秒内释放旧连接恢复。
- **桌面端与公司 VPN / WSL2 冲突**：将 `source/security-source.yaml` 中的 `desktop_tun_bypass.strict_route` 改为 `false` 推送即可自动重建 `desktop-override.js`。
- **日常增删白名单**：仅修改 `source/security-source.yaml` 并提交，等待约 20 秒 GitHub Actions 跑绿后，各端一键更新模块即可。
  
## 四、免责声明与合规说明（Disclaimer）

### 1. **项目性质与技术中立**
   本仓库仅包含纯文本格式的网络分流语法模板、本地 DNS 调度配置示例及自动化脚本，旨在用于个人网络工程学习、多端配置语法研究以及局域网与弱网环境下的解析优化测试。本项目**不提供、不内置、不分发、不推荐**任何代理客户端软件、服务器节点、网络接入通道或订阅服务，亦不以任何形式从事商业推广或营利活动。

2. **合规使用义务**
   任何浏览、克隆、引用、修改或使用本仓库内容的个人与组织，均应严格遵守其所在国家及地区的现行法律法规（包括但不限于网络安全、数据安全及电信管理相关规定）。严禁将本项目用于任何违法违规或侵害第三方合法权益的用途；若所在法域限制或禁止相关配置的使用，请立即停止访问并删除全部本地副本。

3. **无担保声明（“按现状”提供）**
   本仓库全部文件均按“现状”（"AS IS"）提供，作者不对其准确性、完整性、安全性、时效性或特定用途适用性作任何明示或默示的担保。使用者因直接或间接使用、修改本仓库配置所引发的一切后果——包括但不限于网络中断、解析异常、第三方平台风控、数据或财产损失及相关法律责任——均由使用者自行承担，作者不承担任何直接、间接或连带责任。

4. **第三方资源免责**
   模板中引用的公开规则列表均归属各自第三方维护者并独立更新，作者无法控制其内容变更与可用性，对其准确性、安全性及合法性不作任何背书或保证。

5. **权利通知与移除机制**
   如任何权利人或相关机构认为本仓库内容存在侵权或合规争议，请通过本仓库 GitHub Issue 提交具体说明，作者将在核实后及时予以修改或删除。
