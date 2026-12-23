# Net Profiles

面向中国大陆多端环境的统一代理分流模板与安全底座仓库：一份 `tower-main.ini` 管全端 5 级分流，一份纯规则源 `rules/apns.list` + 一份 `source/security-source.yaml` 经 GitHub Actions 自动编译同步 11 份客户端模块（6 份安全底座 + 5 份独立解耦 APNs 守卫）。

> **安全红线**：本仓库仅存放脱敏模板与安全底座，严禁提交包含节点 IP、端口、UUID、密码或订阅 Token 的导出文件。

## 一、各端 Raw 导入链接

### 1. 主模板与单一纯规则源
| 类型 | 用途 | Raw 链接 |
| :--- | :--- | :--- |
| **塔台 / Subconverter** | 5 级规则转换主模板（含独立 `🔔 APNs` fallback 组） | `https://raw.githubusercontent.com/shaoshibai/net-profiles/main/subconverter/tower-main.ini` |
| **单一 APNs 规则源** | 全端复用纯规则源（无策略名，含域名与专用 Push 网段） | `https://raw.githubusercontent.com/shaoshibai/net-profiles/main/rules/apns.list` |

### 2. 安全底座模块（DNS / IPv6 / QUIC / 隧道 / MITM 排除）
| 客户端 | 用途 | Raw 链接 |
| :--- | :--- | :--- |
| **Egern** | 安全 DNS 与防白屏模块 | `https://raw.githubusercontent.com/shaoshibai/net-profiles/main/modules/egern/security-base.yaml` |
| **Mihomo（移动端/路由）** | 零泄露弱网 + 非 CN QUIC 拦截 YAML 覆写（支持 `+rules` 加载器） | `https://raw.githubusercontent.com/shaoshibai/net-profiles/main/modules/mihomo/security-override.yaml` |
| **Mihomo（Win/macOS）** | 桌面 TUN 旁路 + APNs + 非 CN QUIC 拦截 + 零泄露 JS 覆写（Clash Verge Rev 桌面端统一用此文件） | `https://raw.githubusercontent.com/shaoshibai/net-profiles/main/modules/mihomo/desktop-override.js` |
| **Stash** | 安全 DNS + 非 CN QUIC 拦截覆写 | `https://raw.githubusercontent.com/shaoshibai/net-profiles/main/modules/stash/security-base.stoverride` |
| **Surge** | 安全 DNS、QUIC 拦截与推送底座模块 | `https://raw.githubusercontent.com/shaoshibai/net-profiles/main/modules/surge/security-base.sgmodule` |
| **Shadowrocket** | 安全 DNS、QUIC 拦截与双网推送底座模块 | `https://raw.githubusercontent.com/shaoshibai/net-profiles/main/modules/shadowrocket/security-base.module` |

### 3. 独立解耦 APNs 守卫模块（含 `17.0.0.0/8:5223` 纯 IP 补漏）
> 默认策略名指向主配置 `🔔 APNs`；若独立挂载至第三方机场配置（无 `🔔 APNs` 组），Surge / Egern 直接在模块参数界面将 `APNS_POLICY` 改为 `PROXY`，Shadowrocket / Stash / Mihomo YAML 请将模块内 `🔔 APNs` 替换为 `PROXY`。

| 客户端 | 用途 | Raw 链接 |
| :--- | :--- | :--- |
| **Surge** | 独立 APNs 置顶与 `DEST-PORT,5223` 守卫（支持 `#!arguments`） | `https://raw.githubusercontent.com/shaoshibai/net-profiles/main/modules/surge/apns-guard.sgmodule` |
| **Shadowrocket** | 独立 APNs 置顶与 `DEST-PORT,5223` 守卫 | `https://raw.githubusercontent.com/shaoshibai/net-profiles/main/modules/shadowrocket/apns-guard.module` |
| **Egern** | 独立 APNs 置顶与 `dest_port: 5223` 守卫（支持 `compat_arguments`） | `https://raw.githubusercontent.com/shaoshibai/net-profiles/main/modules/egern/apns-guard.yaml` |
| **Stash** | 独立 APNs 置顶与 `DST-PORT,5223` 守卫 | `https://raw.githubusercontent.com/shaoshibai/net-profiles/main/modules/stash/apns-guard.stoverride` |
| **Mihomo** | 独立 APNs `+rules` 前置与 `DST-PORT,5223` 守卫（适用于支持 `+rules` 合并的覆写加载器；Clash Verge Rev 桌面端统一使用 `desktop-override.js`） | `https://raw.githubusercontent.com/shaoshibai/net-profiles/main/modules/mihomo/apns-guard.yaml` |

## 二、部署必核对清单

1. **节点命名前缀**：为高信任度独享/自建节点备注加上 `自建`、`独享`、`Private` 或 `MyVPS` 任一关键字，方可进入 `🛡️ 自建节点` 硬隔离组（未匹配到自建节点时金融组自动触发 `REJECT` 熔断）；若有专用低抖动纯 TCP 推送主稳节点，可附加 `APNs` 或 `Push` 关键字优先锁入独立 `🔔 APNs`（`fallback`）组。
2. **Shadowrocket 界面必核项**：除导入模块外，小火箭需同步在 App 内「设置 → 隧道」手动开启 **包括所有网络 / 包括 APNs / 强制路由**（保持「包括本地网络」与「包括蜂窝服务」关闭）。
3. **Egern 界面/Profile 必核项**：`設定` 中开启 **IPv6**、开启 **拦截 QUIC（`block_quic: true`）**、开启 **策略变更时关闭连接**；`隧道` 中开启 **包含所有网络** 与 **包含 APNs**（保持「包含本地网络」和「包含蜂窝服务」关闭；需开 iPhone 个人热点时临时关闭代理）。如塔台导出的主配置第 1 行自带 `dns: {}` 且导致模块 DNS 未生效，删除该空行即可。
4. **Surge 禁区**：严禁在主配置 `[SSID Setting]` 中将 `suspend = true` 与 `include-all-networks = true` 混用。
5. **系统与浏览器防旁路**：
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
  
##四、免责声明与合规说明（Disclaimer）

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
