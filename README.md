# Net Profiles

面向中国大陆多端环境的统一代理分流模板与安全底座仓库：一份 `tower-main.ini` 管全端规则，一份 `source/security-source.yaml` 经 GitHub Actions 自动编译同步 6 份客户端安全模块。

> **安全红线**：本仓库仅存放脱敏模板与安全底座，严禁提交包含节点 IP、端口、UUID、密码或订阅 Token 的导出文件。

## 一、各端 Raw 导入链接

| 客户端 | 用途 | Raw 链接 |
| :--- | :--- | :--- |
| **塔台 / Subconverter** | 规则转换主模板 | `https://raw.githubusercontent.com/shaoshibai/net-profiles/main/subconverter/tower-main.ini` |
| **Egern** | 安全 DNS 与防白屏模块 | `https://raw.githubusercontent.com/shaoshibai/net-profiles/main/modules/egern/security-base.yaml` |
| **Mihomo（移动端/路由）** | 零泄露弱网 YAML 覆写 | `https://raw.githubusercontent.com/shaoshibai/net-profiles/main/modules/mihomo/security-override.yaml` |
| **Mihomo（Win/macOS）** | 桌面 TUN 旁路 + 零泄露 JS 覆写 | `https://raw.githubusercontent.com/shaoshibai/net-profiles/main/modules/mihomo/desktop-override.js` |
| **Stash** | 安全 DNS 覆写 | `https://raw.githubusercontent.com/shaoshibai/net-profiles/main/modules/stash/security-base.stoverride` |
| **Surge** | 安全 DNS 与推送模块 | `https://raw.githubusercontent.com/shaoshibai/net-profiles/main/modules/surge/security-base.sgmodule` |
| **Shadowrocket** | 安全 DNS 与防白屏模块 | `https://raw.githubusercontent.com/shaoshibai/net-profiles/main/modules/shadowrocket/security-base.module` |

## 二、部署必核对清单

1. **自建节点命名前缀**：为高信任度独享/自建节点备注加上 `自建`、`独享`、`Private` 或 `MyVPS` 任一关键字，方可进入 `🛡️ 自建节点` 硬隔离组（未匹配到自建节点时金融组自动触发 `REJECT` 熔断）。
2. **Egern 界面必开 4 项**：`設定` 中关闭 **IPv6**、开启 **策略变更时关闭连接**；`隧道` 中开启 **包含所有网络** 与 **包含 APNs**（保持「包含本地网络」和「包含蜂窝服务」关闭；需开 iPhone 个人热点时临时关闭代理）。如塔台导出的主配置第 1 行自带 `dns: {}` 且导致模块 DNS 未生效，删除该空行即可。
3. **系统与浏览器防旁路**：
   - iOS：删除未使用的第三方加密 DNS 描述文件；确认「证书信任设置」中无遗留 MITM 代理根证书。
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
