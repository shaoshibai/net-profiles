# AGENTS.md — `shaoshibai/net-profiles` 工程护栏

本仓库为多端代理分流模板与安全底座的自动化构建库。所有人工与 AI 协作均须严格遵守以下红线。

## 1. 分支与合并红线
- **唯一开发分支**：所有改动仅在 `ai-sandbox` 提交，动手前先快进对齐最新 `origin/main`。
- **禁直推受保护通道**：`main` 受 `protect-main` Ruleset 保护，严禁直接修改或推送 `main`、`release` 分支；`release` 仅由 CI `publish-release` / `refresh-release-upstreams` 原子更新，每日定时保鲜严禁创建 Git Tag；严禁手工改写历史、强推或清理/伪造远端版本 Tag。
- **唯一合并方式**：PR（`ai-sandbox` → `main`）必须使用 `gh pr merge <num> --merge`；严禁 `--squash`、`--rebase`、`--admin`、`--delete-branch` 或 `--force`，必须保留 `ai-sandbox`。

## 2. 单一真源（SSOT）与构建纪律
- **仅改真源**：只允许编辑 `profile.yaml`、`source/security-source.yaml`、`source/private-relay.yaml`、`rules/apns.list`、`subconverter/tower-main.ini.tmpl`、`scripts/`、`tests/`、`AGENTS.md` 与 `.github/workflows/`。
- **严禁手改产物**：禁止直接手改 `modules/*`、`rulesets/private-relay.list`、`subconverter/tower-main.ini` 或 `README.md` 的 `AUTO-GEN` 锚点区。
- **变更必重建**：修改任意真源或模板后，必须执行 `python3 scripts/build_modules.py && python3 scripts/render_readme.py --write` 同步磁盘产物与文档。
- **动态 SSOT 校验**：CI 对 `dist/` 与 `manifest.json` 必须通过 `build_modules.py --verify-dist` 动态对账，严禁在工作流中硬编码产物总数、规则桶数量或静态文件清单。

## 3. 冻结与架构边界
- **APNs 冻结区**：`rules/apns.list` 与 `17.0.0.0/8:5223` 独立 `APNs`（`fallback`）链路默认冻结，未经明确批准禁止改动，严禁纳入 443 端口。
- **32 策略组与拓扑安全红线（F-05 / F-10）**：现有 32 个策略组名称与面板结构默认冻结；`profile.yaml` 的 `policies` 严禁使用内核保留字（`DIRECT`、`REJECT`、`REJECT-DROP`、`PASS`、`COMPATIBLE`、`FINAL`、`GLOBAL`、`MATCH` 等）或重名，`custom_proxy_group=` 严禁悬空引用与直接/间接自引用环路；全部节点正则筛选策略组必须保留无环安全兜底，且 `private_node` 必须保留 `[]REJECT` 硬隔离防商业机场泄露。
- **安全底座、DNS 与 Real-IP 防裂脑红线（PR-2a / PR-2b）**：`security-base` 必须保持自包含与离线确定性编译，严禁硬编码第三方 `ruleset.skk.moe` 直链；Egern `dns.forward` 须严守「顶部 `proxy_doh` 例外（`push.apple.com`、`apple-relay.*`、6 个 Private Relay 域）→ `apple.com`/`icloud.com` 走 `cn_doh` → 同源派生纯净 `rulesets/tier5-direct-dns.list`」顺序；`real_ip` / `fake-ip-filter` 仅允许精准 CloudKit 内容域，严禁泛化加入 `icloud.com` 或 `gspe1-ssl.ls.apple.com`（防 Private Relay DNS 自杀）。
- **Private Relay 独立双层交付红线（PR-2b）**：`private-relay-guard` 仅提供启用分流能力，严禁写入 `REJECT` 阻断 `mask*` 域，严禁注入 `modules/mihomo/desktop-override.js`，Shadowrocket 模块严禁包含 `AND` 规则。
- **上游与离线构建红线**：拒绝已归档/停更上游源（如 `blackmatrix7` / `ACL4SSR`）；IP/CIDR/ASN 规则必须带 `no-resolve`（除末尾兜底 `GEOIP,CN`）；`build_modules.py` / `profile.py` / `upstream_plan.py` 必须保持 100% 离线零网络请求。
- **敏感信息零入库**：严禁提交任何节点地址、端口、UUID、密码、真实订阅 Token 或客户端导出成品。

## 4. 提交前必跑本地门禁
```bash
python3 scripts/build_modules.py --check-only --strict
python3 scripts/build_modules.py --check-sync
python3 scripts/render_readme.py --profile profile.yaml --check
python3 scripts/test_routing.py --cases tests/routing_cases.yaml --mode stub
python3 -m unittest tests/test_audit_regressions.py
```

## 5. 交付规范
- **小切片 PR**：每次 PR 仅解决单一清晰目标，严禁顺手夹带无关重构、策略组改名或范围外修补。
- **遇错即停**：任一本地门禁、单测或云端 CI 失败必须立即中止合并或推送，保留现场并贴出报错日志定位根因，严禁绕过检查。
