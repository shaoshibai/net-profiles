#!/usr/bin/env python3
"""从 source/security-source.yaml 与 rules/apns.list 经「解析 → IR → 校验 → 方言门禁 → 多端渲染」生成 11 份模块并同步 tower-main.ini。"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Any
import yaml

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from dialects import (  # noqa: E402
    LoweredRule,
    lower_rules_for_client,
    render_classical,
    render_egern_yaml,
    render_subconverter_ruleset,
    write_mrs_sources,
)
from ir import (  # noqa: E402
    Diagnostic,
    RuleIR,
    RuleType,
    SourceLoc,
    domain_pattern_to_ir,
    extract_directives,
    parse_list_file,
    parse_rule_line,
    parse_yaml_string_list_items,
)
from validator import validate_rules, validate_security_invariants  # noqa: E402

ROOT = SCRIPT_DIR.parent
SOURCE_FILE = ROOT / "source" / "security-source.yaml"
APNS_RULES_FILE = ROOT / "rules" / "apns.list"
TOWER_INI_FILE = ROOT / "subconverter" / "tower-main.ini"

BANNER = "# Auto-generated from source/security-source.yaml. DO NOT EDIT DIRECTLY."
APNS_BANNER = "# Auto-generated from rules/apns.list & source/security-source.yaml. DO NOT EDIT DIRECTLY."
JS_BANNER = "// Auto-generated from source/security-source.yaml & rules/apns.list. DO NOT EDIT DIRECTLY."

APNS_START_MARKER = "; >>> AUTO-SYNC:APNS:START <<<"
APNS_END_MARKER = "; >>> AUTO-SYNC:APNS:END <<<"
TOWER_START_MARKER = "; >>> AUTO-SYNC:BANK-AND-CARRIER:START <<<"
TOWER_END_MARKER = "; >>> AUTO-SYNC:BANK-AND-CARRIER:END <<<"

_TIER0_HEADER_RE = re.compile(r"^;\s*=+\s*前置基础")
_TIER_HEADER_RE = re.compile(r"^;\s*=+\s*第\s*(\d+)\s*级")
_TIER_TAG_RE = re.compile(r"@tier:(\d+)")

# 仅匹配指向本仓库自身（shaoshibai/net-profiles）的 GitHub Raw URL 分支段，绝不误改第三方源（如 MetaCubeX）
# 注：经全仓扫描，当前 runtime 产物（tower-main.ini / source / modules）中自引用链接为 0 条（13 条仅在 README.md）；
# 保留该重写逻辑以确保未来任何产物新增本仓自引用链接时自动对齐 release 分支。
SELF_REPO_SLUG = "shaoshibai/net-profiles"
SELF_RAW_URL_RE = re.compile(
    rf"(https://raw\.githubusercontent\.com/{re.escape(SELF_REPO_SLUG)}/)"
    rf"(?:refs/heads/)?(?:main|ai-sandbox)/"
)

DESKTOP_JS_TEMPLATE = """__JS_BANNER__
// 适用于 Clash Verge Rev / Mihomo Party (Clash Party) 全局扩展脚本（Global Extend Script）
// 功能：注入零泄露弱网 DNS（IPv6 启用 + IPv4 优先 + APNs 远端解析保护）+ APNs 置顶/5223 补漏 + 非 CN QUIC 拦截 + TUN 防 SMHNR 泄露 + 高吞吐进程直连前置
// 独立挂载说明：默认指向主配置「__APNS_POLICY__」策略组；挂载至第三方机场配置时会自动回退匹配「PROXY」或「🚀 节点选择」，避免找不到策略组报错。

function resolveApnsPolicy(config, defaultPolicy) {
  const groups = Array.isArray(config["proxy-groups"]) ? config["proxy-groups"] : [];
  if (groups.length === 0) return defaultPolicy;
  const names = new Set(groups.map((g) => g && g.name).filter(Boolean));
  for (const candidate of [defaultPolicy, "PROXY", "🚀 节点选择"]) {
    if (names.has(candidate)) return candidate;
  }
  return null;
}

function main(config) {
  config.ipv6 = __IPV6__;
  config["tcp-concurrent"] = true;
  config["keep-alive-idle"] = 15;
  config["keep-alive-interval"] = 15;

  config.dns = __DNS_JSON__;

  config.tun = Object.assign({}, config.tun || {}, {
    enable: true,
    stack: "mixed",
    "auto-route": true,
    "auto-detect-interface": true,
    "strict-route": __STRICT_ROUTE__,
    "dns-hijack": ["any:53", "tcp://any:53"],
    "route-exclude-address": __EXCLUDE_CIDRS__,
  });

  const apnsPolicy = resolveApnsPolicy(config, "__APNS_POLICY__");
  const apnsTemplates = __APNS_TEMPLATES__;
  const apnsRules = apnsPolicy
    ? apnsTemplates.map((tpl) => tpl.replace("__POLICY__", apnsPolicy))
    : [];
  const quicBlockRules = __QUIC_BLOCK_RULES__;
  const bypassRules = __PROCESS_RULES__;

  const existing = Array.isArray(config.rules) ? config.rules : [];
  const existingSet = new Set(existing);
  const toPrepend = [...apnsRules, ...quicBlockRules, ...bypassRules].filter(
    (r) => !existingSet.has(r)
  );
  config.rules = [...toPrepend, ...existing];

  return config;
}
"""


def dedup(items: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            result.append(item)
    return result


def bool_str(val: bool) -> str:
    return "true" if val else "false"


def to_clash_policy_key(domain: str) -> str:
    """将前缀 *.example.com 转为 Clash/Mihomo/Stash nameserver-policy 使用的 +.example.com。"""
    return f"+.{domain[2:]}" if domain.startswith("*.") else domain


def yaml_list(items: list[str], indent: int = 2, quote: bool = True) -> str:
    pad = " " * indent
    if quote:
        return "\n".join(f'{pad}- "{item}"' for item in items)
    return "\n".join(f"{pad}- {item}" for item in items)


def format_doh_for_sr(urls: list[str], no_h3: bool) -> list[str]:
    if not no_h3:
        return urls
    return [f"{u}#no-h3" if u.startswith("https://") else u for u in urls]


def _make_apns_5223_rule(apns_policy: str) -> RuleIR:
    """构造 17.0.0.0/8 + 5223 纯 IP 补漏统一 IR（仅限原生客户端守卫模块，不含 subconverter）。"""
    loc = SourceLoc(file="rules/apns.list", line=3, module="apns-guard", tier=1)
    return parse_rule_line(
        f"AND,((IP-CIDR,17.0.0.0/8,no-resolve),(DEST-PORT,5223)),{apns_policy}",
        loc=loc,
        has_policy=True,
        inherited_only=frozenset(
            {"surge", "egern", "shadowrocket", "stash", "mihomo", "mihomo_desktop"}
        ),
    )


def _make_quic_block_rule() -> RuleIR:
    """构造非 CN UDP/443 QUIC 拦截统一 IR（仅限 Stash / Mihomo 底座）。"""
    loc = SourceLoc(
        file="source/security-source.yaml", line=7, module="security-base", tier=1
    )
    return parse_rule_line(
        "AND,((PROTOCOL,UDP),(DEST-PORT,443),(NOT,((GEOSITE,cn)))),REJECT",
        loc=loc,
        has_policy=True,
        inherited_only=frozenset({"stash", "mihomo", "mihomo_desktop"}),
    )


def load_synced_direct_ir(
    source_path: Path = SOURCE_FILE,
    *,
    root: Path = ROOT,
) -> list[RuleIR]:
    """从 source/security-source.yaml 解析需同步至 tower-main.ini 的直连域名 IR（去重保序）。"""
    rel_file = str(source_path.relative_to(root))
    raw_items: list[tuple[str, int, frozenset[str], frozenset[str]]] = []
    for key in ("bank_gov_domains", "carrier_auth_domains", "cn_extra_direct_domains"):
        raw_items.extend(parse_yaml_string_list_items(source_path, (key,), root=root))

    seen: set[str] = set()
    rules: list[RuleIR] = []
    for pattern, lineno, only_targets, lint_ignore in raw_items:
        if pattern in seen:
            continue
        seen.add(pattern)
        loc = SourceLoc(file=rel_file, line=lineno, module="security-source", tier=2)
        rules.append(
            domain_pattern_to_ir(
                pattern,
                policy="🎯 全球直连",
                loc=loc,
                only_targets=only_targets,
                lint_ignore=lint_ignore,
            )
        )
    return rules


def load_desktop_process_ir(
    source_path: Path = SOURCE_FILE,
    *,
    root: Path = ROOT,
) -> list[RuleIR]:
    """从 source/security-source.yaml 解析桌面端进程直连规则 IR。"""
    rel_file = str(source_path.relative_to(root))
    raw_items = parse_yaml_string_list_items(
        source_path, ("desktop_tun_bypass", "direct_processes"), root=root
    )
    seen: set[str] = set()
    rules: list[RuleIR] = []
    for proc, lineno, only_targets, lint_ignore in raw_items:
        if proc in seen:
            continue
        seen.add(proc)
        loc = SourceLoc(file=rel_file, line=lineno, module="desktop-bypass", tier=1)
        rules.append(
            RuleIR(
                rule_type=RuleType.PROCESS_NAME,
                value=proc,
                policy="DIRECT",
                options=(),
                children=(),
                loc=loc,
                only_targets=only_targets or frozenset({"mihomo_desktop"}),
                lint_ignore=lint_ignore,
            )
        )
    return rules


def parse_tower_ini_inline_ir(
    ini_path: Path = TOWER_INI_FILE,
    *,
    apns_rules: list[RuleIR],
    synced_direct_rules: list[RuleIR],
    root: Path = ROOT,
) -> tuple[list[RuleIR], list[Diagnostic]]:
    """解析 tower-main.ini 全部内联规则（用最新编译结果替换两处自动同步区块用于全流校验）。"""
    rel_file = str(ini_path.relative_to(root))
    diags: list[Diagnostic] = []

    if not ini_path.exists():
        diags.append(
            Diagnostic(
                level="ERROR",
                code="E004_BAD_VALUE",
                message=f"未找到塔台模板文件: {rel_file}",
                loc=SourceLoc(file=rel_file, line=1, module="tower-main", tier=0),
            )
        )
        return [], diags

    text = ini_path.read_text(encoding="utf-8")
    for marker in (
        APNS_START_MARKER,
        APNS_END_MARKER,
        TOWER_START_MARKER,
        TOWER_END_MARKER,
    ):
        if marker not in text:
            diags.append(
                Diagnostic(
                    level="ERROR",
                    code="E007_INVARIANT",
                    message=f"{rel_file} 缺少自动化同步锚点: {marker}",
                    loc=SourceLoc(file=rel_file, line=1, module="tower-main", tier=0),
                )
            )

    rules: list[RuleIR] = []
    current_tier = 0
    in_sync_block: str | None = None
    pending_only: frozenset[str] = frozenset()
    pending_ignore: frozenset[str] = frozenset()

    for lineno, raw in enumerate(text.splitlines(), 1):
        stripped = raw.strip()
        if not stripped:
            pending_only = frozenset()
            pending_ignore = frozenset()
            continue

        if stripped == APNS_START_MARKER:
            in_sync_block = "apns"
            rules.extend(apns_rules)
            pending_only = frozenset()
            pending_ignore = frozenset()
            continue
        if stripped == APNS_END_MARKER:
            in_sync_block = None
            continue
        if stripped == TOWER_START_MARKER:
            in_sync_block = "bank"
            rules.extend(synced_direct_rules)
            pending_only = frozenset()
            pending_ignore = frozenset()
            continue
        if stripped == TOWER_END_MARKER:
            in_sync_block = None
            continue
        if in_sync_block is not None:
            continue

        if stripped.startswith(";") or stripped.startswith("#"):
            tag_m = _TIER_TAG_RE.search(stripped)
            if tag_m:
                current_tier = int(tag_m.group(1))
            elif _TIER0_HEADER_RE.search(stripped):
                current_tier = 0
            else:
                hdr_m = _TIER_HEADER_RE.search(stripped)
                if hdr_m:
                    current_tier = int(hdr_m.group(1))
            c_only, c_ignore = extract_directives(stripped[1:])
            if c_only or c_ignore:
                pending_only = pending_only | c_only
                pending_ignore = pending_ignore | c_ignore
            continue

        if not stripped.startswith("ruleset="):
            pending_only = frozenset()
            pending_ignore = frozenset()
            continue

        rest = stripped[len("ruleset=") :]
        if "," not in rest:
            diags.append(
                Diagnostic(
                    level="ERROR",
                    code="E004_BAD_VALUE",
                    message=f"非法 ruleset 行: {stripped}",
                    loc=SourceLoc(file=rel_file, line=lineno, module="tower-main", tier=current_tier),
                )
            )
            pending_only = frozenset()
            pending_ignore = frozenset()
            continue

        policy, target = rest.split(",", 1)
        policy = policy.strip()
        target = target.strip()
        if not target.startswith("[]"):
            # 远程规则集由 router_sim.py 在 stub 模式下模拟，不作为内联规则静态校验
            pending_only = frozenset()
            pending_ignore = frozenset()
            continue

        loc = SourceLoc(
            file=rel_file, line=lineno, module="tower-main", tier=current_tier
        )
        try:
            rule = parse_rule_line(
                target[2:],
                loc=loc,
                has_policy=False,
                default_policy=policy,
                inherited_only=pending_only,
                inherited_ignore=pending_ignore,
            )
            rules.append(rule)
        except ValueError as exc:
            diags.append(
                Diagnostic(
                    level="ERROR",
                    code="E004_BAD_VALUE",
                    message=str(exc),
                    loc=loc,
                )
            )
        pending_only = frozenset()
        pending_ignore = frozenset()

    return rules, diags


def compile_pipeline(
    *,
    source_file: Path = SOURCE_FILE,
    apns_file: Path = APNS_RULES_FILE,
    tower_ini_file: Path = TOWER_INI_FILE,
    root: Path = ROOT,
) -> dict[str, Any]:
    """执行完整编译流水线：解析 → IR → 语义校验 → 跨客户端方言门禁与降级转译。"""
    with source_file.open("r", encoding="utf-8") as fh:
        cfg = yaml.safe_load(fh)

    opts = cfg.get("options", {})
    apns_policy = opts.get("apns_policy_name", "🔔 APNs")

    all_diags: list[Diagnostic] = []

    # 1. 解析单一纯规则源 rules/apns.list
    if not apns_file.exists():
        all_diags.append(
            Diagnostic(
                level="ERROR",
                code="E007_INVARIANT",
                message=f"未找到单一 APNs 规则源: {apns_file}",
                loc=SourceLoc(file=str(apns_file), line=1, module="apns", tier=1),
            )
        )
        apns_pure_ir: list[RuleIR] = []
    else:
        apns_pure_ir, parse_diags = parse_list_file(
            apns_file,
            root=root,
            module="apns",
            tier=1,
            has_policy=False,
            default_policy=apns_policy,
            reject_inline_policy=True,
        )
        all_diags.extend(parse_diags)

    # 2. 构造派生规则与 security-source.yaml 同步规则 IR
    apns_5223_ir = _make_apns_5223_rule(apns_policy)
    quic_block_ir = _make_quic_block_rule()
    synced_direct_ir = load_synced_direct_ir(source_file, root=root)
    desktop_process_ir = load_desktop_process_ir(source_file, root=root)

    # 3. 解析 tower-main.ini 生效内联规则流
    tower_inline_ir, tower_parse_diags = parse_tower_ini_inline_ir(
        tower_ini_file,
        apns_rules=apns_pure_ir,
        synced_direct_rules=synced_direct_ir,
        root=root,
    )
    all_diags.extend(tower_parse_diags)

    # 4. IR 语义校验 + 安全红线校验
    all_diags.extend(validate_security_invariants(cfg, apns_pure_ir))
    all_diags.extend(validate_rules(tower_inline_ir))

    # 客户端覆写/守卫模块规则集合（APNs + 5223 补漏 + QUIC 拦截 + 桌面进程直连）
    client_overlay_ir = apns_pure_ir + [apns_5223_ir, quic_block_ir] + desktop_process_ir
    # 单独验证客户端守卫侧派生规则（跳过与 tower 重复汇报的 apns_pure_ir 单条告警，仅增量检查）
    overlay_diags = validate_rules(client_overlay_ir)
    seen_diag_keys = {(d.level, d.code, d.loc, d.message) for d in all_diags}
    for d in overlay_diags:
        key = (d.level, d.code, d.loc, d.message)
        if key not in seen_diag_keys:
            seen_diag_keys.add(key)
            all_diags.append(d)

    # 5. 跨客户端方言门禁与降级转译
    lowered_by_client: dict[str, dict[str, list[LoweredRule]]] = {}

    # 5a. Subconverter 基线门禁（tower-main.ini 全部内联规则 + APNs 纯规则 + 同步直连规则）
    sub_apns, sub_apns_d = lower_rules_for_client(apns_pure_ir, "subconverter")
    sub_direct, sub_direct_d = lower_rules_for_client(synced_direct_ir, "subconverter")
    _, sub_tower_d = lower_rules_for_client(tower_inline_ir, "subconverter")
    for d in sub_apns_d + sub_direct_d + sub_tower_d:
        key = (d.level, d.code, d.loc, d.message)
        if key not in seen_diag_keys:
            seen_diag_keys.add(key)
            all_diags.append(d)
    lowered_by_client["subconverter"] = {
        "apns": sub_apns,
        "synced_direct": sub_direct,
    }

    # 5b. 各运行端方言门禁与转译（Surge / Egern / Shadowrocket / Stash / Mihomo / Mihomo Desktop）
    for client_name in (
        "surge",
        "egern",
        "shadowrocket",
        "stash",
        "mihomo",
        "mihomo_desktop",
    ):
        l_apns, d1 = lower_rules_for_client(apns_pure_ir + [apns_5223_ir], client_name)
        l_quic, d2 = lower_rules_for_client([quic_block_ir], client_name)
        l_proc, d3 = lower_rules_for_client(desktop_process_ir, client_name)
        for d in d1 + d2 + d3:
            key = (d.level, d.code, d.loc, d.message)
            if key not in seen_diag_keys:
                seen_diag_keys.add(key)
                all_diags.append(d)
        lowered_by_client[client_name] = {
            "apns": l_apns,
            "quic": l_quic,
            "process": l_proc,
        }

    return {
        "cfg": cfg,
        "apns_pure_ir": apns_pure_ir,
        "apns_5223_ir": apns_5223_ir,
        "quic_block_ir": quic_block_ir,
        "synced_direct_ir": synced_direct_ir,
        "desktop_process_ir": desktop_process_ir,
        "tower_inline_ir": tower_inline_ir,
        "lowered": lowered_by_client,
        "diagnostics": all_diags,
    }


def build_mihomo_dns_dict(cfg: dict) -> dict:
    dns = cfg["dns"]
    opts = cfg.get("options", {})
    dns_ipv6 = bool(opts.get("prefer_ipv6", False))

    real_ip = dedup(
        cfg["lan_domains"]
        + cfg["bank_gov_domains"]
        + cfg["carrier_auth_domains"]
        + cfg["captive_domains"]
        + cfg["system_probe_and_time_domains"]
        + cfg["domestic_stun_domains"]
    )
    system_domains = dedup(
        cfg["captive_domains"] + cfg["carrier_auth_domains"] + cfg["lan_domains"]
    )
    apns_proxy_domains = dedup(cfg.get("apns_proxy_dns_domains", []))
    apple_local_domains = dedup(cfg.get("apple_local_dns_domains", []))
    cn_extra_domains = dedup(
        cfg["domestic_stun_domains"]
        + cfg["system_probe_and_time_domains"]
        + apple_local_domains
        + [
            d
            for d in (
                cfg["bank_gov_domains"] + cfg.get("cn_extra_direct_domains", [])
            )
            if not d.endswith(".cn")
        ]
    )

    policy: dict[str, Any] = {}
    # 首位锁死 APNs 走海外加密 DNS，防止被下方 apple-cn 误截走
    for d in apns_proxy_domains:
        policy[to_clash_policy_key(d)] = list(dns["proxy_doh"])
    for d in system_domains:
        policy[to_clash_policy_key(d)] = "system"

    policy[dns["mihomo_geosite_cn"]] = list(dns["cn_doh"])
    policy["+.cn"] = list(dns["cn_doh"])
    for d in cn_extra_domains:
        policy[to_clash_policy_key(d)] = list(dns["cn_doh"])

    return {
        "enable": True,
        "cache-algorithm": "arc",
        "prefer-h3": False,
        "ipv6": dns_ipv6,
        "enhanced-mode": "fake-ip",
        "fake-ip-range": "198.18.0.1/16",
        "respect-rules": True,
        "default-nameserver": list(dns["bootstrap"]),
        "proxy-server-nameserver": list(dns["proxy_nameservers"]),
        "direct-nameserver": list(dns["cn_doh"]),
        "direct-nameserver-follow-policy": True,
        "nameserver": list(dns["proxy_doh"]),
        "nameserver-policy": policy,
        "fake-ip-filter": real_ip,
    }


def build_egern(cfg: dict) -> str:
    dns = cfg["dns"]
    opts = cfg.get("options", {})
    mitm_exclude = opts.get("apns_mitm_exclude", "*.push.apple.com")
    bypass = dedup(cfg["bank_gov_domains"] + cfg["carrier_auth_domains"])
    real_ip = dedup(
        cfg["lan_domains"]
        + cfg["bank_gov_domains"]
        + cfg["carrier_auth_domains"]
        + cfg["captive_domains"]
        + cfg["system_probe_and_time_domains"]
        + cfg["domestic_stun_domains"]
    )
    bootstrap = dedup(dns["bootstrap"] + ["system"])

    apns_proxy_domains = dedup(cfg.get("apns_proxy_dns_domains", []))
    system_domains = dedup(
        cfg["captive_domains"] + cfg["carrier_auth_domains"] + cfg["lan_domains"]
    )
    cn_extra_domains = dedup(
        cfg["domestic_stun_domains"]
        + cfg["system_probe_and_time_domains"]
        + cfg.get("apple_local_dns_domains", [])
        + cfg.get("cn_cdn_direct_domains", [])
        + ["*.cn"]
        + [
            d
            for d in (
                cfg["bank_gov_domains"] + cfg.get("cn_extra_direct_domains", [])
            )
            if not d.endswith(".cn")
        ]
    )

    forward_blocks: list[str] = []

    def add_forward(domains: list[str], upstream: str) -> None:
        for d in domains:
            rule_type = "domain_wildcard" if "*" in d else "domain"
            forward_blocks.append(
                f"    - {rule_type}:\n"
                f'        match: "{d}"\n'
                f"        value: {upstream}"
            )

    add_forward(apns_proxy_domains, "proxy_doh")
    add_forward(system_domains, "system")
    add_forward(cn_extra_domains, "cn_doh")
    forward_blocks.append(
        "    - proxy_rule_set:\n"
        f"        match: {dns['egern_domestic_ruleset']}\n"
        "        value: cn_doh"
    )
    forward_blocks.append(
        "    - domain_wildcard:\n"
        '        match: "*"\n'
        "        value: proxy_doh"
    )

    return (
        f"{BANNER}\n"
        "# Egern Profile/界面必核项（模块规范不包含顶层隧道与协议开关）：ipv6: true / block_quic: true / include_all_networks: true / include_apns: true / include_local_networks: false / include_cellular_services: false\n"
        "name: 安全 DNS 与防白屏底座（大陆弱网零泄露版）\n"
        "description: DoH+DoT 竞速，APNs 强制海外加密解析与 MITM 排除，苹果本地 DNS 缩窄防误伤，银行/政务绕过隧道\n"
        "author: Custom\n\n"
        "bypass_tunnel_proxy:\n"
        f"{yaml_list(bypass, indent=2, quote=True)}\n\n"
        "real_ip_domains:\n"
        f"{yaml_list(real_ip, indent=2, quote=True)}\n\n"
        "mitm:\n"
        "  hostnames:\n"
        "    excludes:\n"
        f'      - "{mitm_exclude}"\n\n'
        "dns:\n"
        "  bootstrap:\n"
        f"{yaml_list(bootstrap, indent=4, quote=False)}\n"
        "  proxy_nameservers:\n"
        f"{yaml_list(dns['proxy_nameservers'], indent=4, quote=False)}\n"
        "  upstreams:\n"
        "    cn_doh:\n"
        f"{yaml_list(dns['cn_doh'], indent=6, quote=False)}\n"
        "    proxy_doh:\n"
        f"{yaml_list(dns['proxy_doh'], indent=6, quote=False)}\n"
        "  forward:\n"
        + "\n".join(forward_blocks)
        + "\n"
    )


def build_egern_apns_guard(cfg: dict, lowered_apns: list[LoweredRule]) -> str:
    opts = cfg.get("options", {})
    default_policy = opts.get("apns_policy_name", "🔔 APNs")
    mitm_exclude = opts.get("apns_mitm_exclude", "*.push.apple.com")

    rule_blocks = [
        render_egern_yaml(r, policy_override="{{{APNS_POLICY}}}", indent=2)
        for r in lowered_apns
    ]

    return (
        f"{APNS_BANNER}\n"
        f"# 独立挂载说明：默认配合本仓库主配置使用「{default_policy}」策略组；\n"
        "# 若独立挂载至第三方机场配置（无该策略组），请在 Egern 模块参数的 compat_arguments 中将 APNS_POLICY 改为 PROXY（或目标代理组名），避免找不到策略组报错。\n"
        "name: APNs 推送独立接管与防误杀守卫\n"
        "description: 由 rules/apns.list 自动编译，置顶接管 APNs 域名/专用网段及 17.0.0.0/8:5223 纯 IP 补漏，并排除 MITM\n"
        "author: Custom\n"
        "compat_arguments:\n"
        f'  APNS_POLICY: "{default_policy}"\n'
        f'compat_arguments_desc: "默认指向主配置「{default_policy}」独立 fallback 策略组；独立挂载至第三方机场配置时请改为 PROXY（或对应策略组名）"\n\n'
        "rules:\n"
        + "\n".join(rule_blocks)
        + "\n\n"
        "mitm:\n"
        "  hostnames:\n"
        "    excludes:\n"
        f'      - "{mitm_exclude}"\n'
    )


def build_mihomo(cfg: dict, lowered_quic: list[LoweredRule]) -> str:
    opts = cfg.get("options", {})
    ipv6_flag = bool_str(opts.get("ipv6", True))
    dns_dict = build_mihomo_dns_dict(cfg)
    policy_lines = []
    for k, v in dns_dict["nameserver-policy"].items():
        if isinstance(v, list):
            policy_lines.append(f'    "{k}":\n{yaml_list(v, indent=6, quote=False)}')
        else:
            policy_lines.append(f'    "{k}": {v}')

    quic_rules = [render_classical(r) for r in lowered_quic]

    return (
        f"{BANNER}\n"
        f"ipv6: {ipv6_flag}\n"
        "tcp-concurrent: true\n"
        "keep-alive-idle: 15\n"
        "keep-alive-interval: 15\n\n"
        "dns:\n"
        "  enable: true\n"
        "  cache-algorithm: arc\n"
        "  prefer-h3: false\n"
        f"  ipv6: {bool_str(dns_dict['ipv6'])}\n"
        "  enhanced-mode: fake-ip\n"
        "  fake-ip-range: 198.18.0.1/16\n"
        "  respect-rules: true\n"
        "  default-nameserver:\n"
        f"{yaml_list(dns_dict['default-nameserver'], indent=4, quote=False)}\n"
        "  proxy-server-nameserver:\n"
        f"{yaml_list(dns_dict['proxy-server-nameserver'], indent=4, quote=False)}\n"
        "  direct-nameserver:\n"
        f"{yaml_list(dns_dict['direct-nameserver'], indent=4, quote=False)}\n"
        "  direct-nameserver-follow-policy: true\n"
        "  nameserver:\n"
        f"{yaml_list(dns_dict['nameserver'], indent=4, quote=False)}\n"
        "  nameserver-policy:\n"
        + "\n".join(policy_lines)
        + "\n"
        "  fake-ip-filter:\n"
        f"{yaml_list(dns_dict['fake-ip-filter'], indent=4, quote=True)}\n\n"
        "# 适用于支持 +rules 前置合并语法的 Mihomo 覆写加载器；Clash Verge Rev 桌面端统一使用 desktop-override.js\n"
        "+rules:\n"
        f"{yaml_list(quic_rules, indent=2, quote=True)}\n"
    )


def build_mihomo_apns_guard(cfg: dict, lowered_apns: list[LoweredRule]) -> str:
    opts = cfg.get("options", {})
    policy = opts.get("apns_policy_name", "🔔 APNs")
    rules = [render_classical(r) for r in lowered_apns]

    return (
        f"{APNS_BANNER}\n"
        "# 适用说明：+rules 适用于支持该前置合并语法的覆写加载器（不会覆盖主配置其余规则）；Clash Verge Rev 桌面端请统一使用 modules/mihomo/desktop-override.js。\n"
        f"# 独立挂载说明：默认指向主配置「{policy}」独立 fallback 策略组；若挂载至第三方机场配置（无该策略组），请将下方所有「{policy}」替换为 PROXY（或目标策略组名），避免找不到策略组导致内核加载报错。\n"
        "+rules:\n"
        f"{yaml_list(rules, indent=2, quote=True)}\n"
    )


def build_mihomo_desktop_js(
    cfg: dict,
    lowered_apns: list[LoweredRule],
    lowered_quic: list[LoweredRule],
    lowered_proc: list[LoweredRule],
) -> str:
    opts = cfg.get("options", {})
    ipv6_flag = bool_str(opts.get("ipv6", True))
    apns_policy = opts.get("apns_policy_name", "🔔 APNs")
    dns_dict = build_mihomo_dns_dict(cfg)
    desktop = cfg.get("desktop_tun_bypass", {})
    strict_route = bool_str(desktop.get("strict_route", True))
    exclude_cidrs = dedup(desktop.get("route_exclude_cidrs", cfg["lan_cidrs"]))

    apns_templates = [
        render_classical(r, policy_override="__POLICY__") for r in lowered_apns
    ]
    quic_rules = [render_classical(r) for r in lowered_quic]
    proc_rules = [render_classical(r) for r in lowered_proc]

    dns_json = json.dumps(dns_dict, ensure_ascii=False, indent=2).replace("\n", "\n  ")
    cidrs_json = json.dumps(exclude_cidrs, ensure_ascii=False, indent=2).replace(
        "\n", "\n    "
    )
    apns_json = json.dumps(apns_templates, ensure_ascii=False, indent=2).replace(
        "\n", "\n  "
    )
    quic_json = json.dumps(quic_rules, ensure_ascii=False, indent=2).replace(
        "\n", "\n  "
    )
    rules_json = json.dumps(proc_rules, ensure_ascii=False, indent=2).replace(
        "\n", "\n  "
    )

    return (
        DESKTOP_JS_TEMPLATE.replace("__JS_BANNER__", JS_BANNER)
        .replace("__IPV6__", ipv6_flag)
        .replace("__APNS_POLICY__", apns_policy)
        .replace("__DNS_JSON__", dns_json)
        .replace("__STRICT_ROUTE__", strict_route)
        .replace("__EXCLUDE_CIDRS__", cidrs_json)
        .replace("__APNS_TEMPLATES__", apns_json)
        .replace("__QUIC_BLOCK_RULES__", quic_json)
        .replace("__PROCESS_RULES__", rules_json)
    )


def build_stash(cfg: dict, lowered_quic: list[LoweredRule]) -> str:
    dns = cfg["dns"]
    opts = cfg.get("options", {})
    ipv6_flag = bool_str(opts.get("ipv6", True))
    dns_ipv6 = bool_str(opts.get("prefer_ipv6", False))
    mitm_exclude = opts.get("apns_mitm_exclude", "*.push.apple.com")

    real_ip = dedup(
        cfg["lan_domains"]
        + cfg["bank_gov_domains"]
        + cfg["carrier_auth_domains"]
        + cfg["captive_domains"]
        + cfg["system_probe_and_time_domains"]
        + cfg["domestic_stun_domains"]
    )
    apns_proxy_domains = dedup(cfg.get("apns_proxy_dns_domains", []))
    system_domains = dedup(
        cfg["captive_domains"] + cfg["carrier_auth_domains"] + cfg["lan_domains"]
    )
    apple_local_domains = dedup(cfg.get("apple_local_dns_domains", []))

    policy_lines = []
    for d in apns_proxy_domains:
        policy_lines.append(
            f'    "{to_clash_policy_key(d)}":\n{yaml_list(dns["proxy_doh"], indent=6, quote=False)}'
        )
    for d in system_domains:
        policy_lines.append(f'    "{to_clash_policy_key(d)}": system')
    for d in apple_local_domains:
        policy_lines.append(
            f'    "{to_clash_policy_key(d)}":\n{yaml_list(dns["cn_doh"], indent=6, quote=False)}'
        )

    quic_rules = [render_classical(r) for r in lowered_quic]

    return (
        f"{BANNER}\n"
        "name: 安全 DNS 与防白屏底座（弱网优化版）\n"
        "desc: IPv6 启用+IPv4 优先、代理侧非 CN QUIC 拦截、APNs 远端解析与 MITM 排除、银行与政务真实 IP 放行\n\n"
        f"ipv6: {ipv6_flag}\n\n"
        "http:\n"
        "  mitm:\n"
        f'    - "-{mitm_exclude}"\n\n'
        "dns:\n"
        "  enable: true\n"
        f"  ipv6: {dns_ipv6}\n"
        "  enhanced-mode: fake-ip\n"
        "  fake-ip-range: 198.18.0.1/16\n"
        "  default-nameserver:\n"
        f"{yaml_list(dns['bootstrap'], indent=4, quote=False)}\n"
        "  nameserver:\n"
        f"{yaml_list(dns['cn_doh'], indent=4, quote=False)}\n"
        "  nameserver-policy:\n"
        + "\n".join(policy_lines)
        + "\n"
        "  fake-ip-filter:\n"
        f"{yaml_list(real_ip, indent=4, quote=True)}\n\n"
        "rules:\n"
        f"{yaml_list(quic_rules, indent=2, quote=True)}\n"
    )


def build_stash_apns_guard(cfg: dict, lowered_apns: list[LoweredRule]) -> str:
    opts = cfg.get("options", {})
    policy = opts.get("apns_policy_name", "🔔 APNs")
    mitm_exclude = opts.get("apns_mitm_exclude", "*.push.apple.com")

    rules = [render_classical(r) for r in lowered_apns]

    return (
        f"{APNS_BANNER}\n"
        f"# 独立挂载说明：兼容 Stash 3.x / 5.x，默认指向主配置「{policy}」独立 fallback 策略组；\n"
        f"# 若独立挂载至第三方机场配置（无该策略组），请将下方所有「{policy}」替换为 PROXY（或目标策略组名），避免找不到策略组导致覆写加载报错。\n"
        "name: APNs 推送独立接管与防误杀守卫\n"
        "desc: 由 rules/apns.list 自动编译，置顶接管 APNs 域名/专用网段与 17.0.0.0/8:5223 纯 IP 补漏并首位排除 MITM\n\n"
        "http:\n"
        "  mitm:\n"
        f'    - "-{mitm_exclude}"\n\n'
        "rules:\n"
        f"{yaml_list(rules, indent=2, quote=True)}\n"
    )


def build_surge(cfg: dict) -> str:
    dns = cfg["dns"]
    opts = cfg.get("options", {})
    ipv6_flag = bool_str(opts.get("ipv6", True))
    block_quic = opts.get("block_quic", "all-proxy")
    use_local_host = bool_str(opts.get("use_local_host_item_for_proxy", False))
    inc_all = bool_str(opts.get("include_all_networks", True))
    inc_apns = bool_str(opts.get("include_apns", True))
    inc_local = bool_str(opts.get("include_local_networks", False))
    inc_cell = bool_str(opts.get("include_cellular_services", False))
    mitm_exclude = opts.get("apns_mitm_exclude", "*.push.apple.com")

    skip_proxy = dedup(
        ["127.0.0.1"]
        + cfg["lan_cidrs"]
        + ["localhost"]
        + cfg["lan_domains"]
        + cfg["captive_domains"]
        + cfg["bank_gov_domains"]
        + cfg["carrier_auth_domains"]
    )
    real_ip = dedup(
        cfg["lan_domains"]
        + cfg["bank_gov_domains"]
        + cfg["carrier_auth_domains"]
        + cfg["captive_domains"]
        + cfg["system_probe_and_time_domains"]
        + cfg["domestic_stun_domains"]
    )
    system_hosts = dedup(
        cfg["captive_domains"]
        + cfg["carrier_auth_domains"]
        + cfg["lan_domains"]
        + cfg.get("apple_local_dns_domains", [])
    )
    dns_server = ", ".join(dedup(dns["bootstrap"] + ["system"]))
    encrypted_dns = ", ".join(dns["cn_doh"])
    host_lines = "\n".join(f"{d} = server:system" for d in system_hosts)

    output = (
        f"{BANNER}\n"
        "# Surge 禁区提示：严禁在主配置 [SSID Setting] 中将 suspend = true 与 include-all-networks = true 混用。\n"
        "#!name=安全 DNS 与防白屏底座（弱网优化版）\n"
        "#!desc=IPv6 启用、代理侧禁 QUIC、禁用 UDP 降级直连、缩窄苹果本地 [Host]、MITM 首位排除 push.apple.com\n\n"
        "[General]\n"
        f"ipv6 = {ipv6_flag}\n"
        "ipv6-vif = auto\n"
        "test-timeout = 3\n"
        f"use-local-host-item-for-proxy = {use_local_host}\n"
        f"block-quic = {block_quic}\n"
        "udp-policy-not-supported-behaviour = REJECT\n"
        f"include-all-networks = {inc_all}\n"
        f"include-apns = {inc_apns}\n"
        f"include-local-networks = {inc_local}\n"
        f"include-cellular-services = {inc_cell}\n\n"
        f"dns-server = {dns_server}\n"
        f"encrypted-dns-server = {encrypted_dns}\n"
        "encrypted-dns-follow-outbound-mode = false\n\n"
        f"skip-proxy = %APPEND% {', '.join(skip_proxy)}\n\n"
        f"always-real-ip = %APPEND% {', '.join(real_ip)}\n\n"
        "[Host]\n"
        f"{host_lines}\n\n"
        "[MITM]\n"
        f"hostname = %INSERT% -{mitm_exclude}\n"
    )
    active_lines = [
        line.strip()
        for line in output.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    if any(
        line.startswith("[SSID Setting]") or "suspend = true" in line
        for line in active_lines
    ):
        raise ValueError("红线违规：Surge 模块严禁包含 [SSID Setting] / suspend = true")
    return output


def build_surge_apns_guard(cfg: dict, lowered_apns: list[LoweredRule]) -> str:
    opts = cfg.get("options", {})
    default_policy = opts.get("apns_policy_name", "🔔 APNs")
    mitm_exclude = opts.get("apns_mitm_exclude", "*.push.apple.com")

    rules = [
        render_classical(r, policy_override="{{{APNS_POLICY}}}") for r in lowered_apns
    ]

    return (
        f"{APNS_BANNER}\n"
        f"# 独立挂载说明：默认配合本仓库主配置使用「{default_policy}」独立 fallback 策略组；\n"
        "# 若独立挂载至第三方机场配置（无该策略组），请在 Surge 模块参数界面将 APNS_POLICY 改为 PROXY（或目标代理组名），避免加载报错。\n"
        "#!name=APNs 推送独立接管与防误杀守卫\n"
        "#!desc=由 rules/apns.list 自动编译，置顶接管 APNs 域名/专用网段与 17.0.0.0/8:5223 纯 IP 补漏，并在 MITM 首位排除 *.push.apple.com\n"
        f"#!arguments=APNS_POLICY:{default_policy}\n"
        f"#!arguments-desc=默认指向主配置「{default_policy}」策略组；独立挂载至第三方机场配置时，请在此参数改为 PROXY（或对应策略组名）\n\n"
        "[Rule]\n"
        + "\n".join(rules)
        + "\n\n"
        "[MITM]\n"
        f"hostname = %INSERT% -{mitm_exclude}\n"
    )


def build_shadowrocket(cfg: dict) -> str:
    dns = cfg["dns"]
    opts = cfg.get("options", {})
    ipv6_flag = bool_str(opts.get("ipv6", True))
    prefer_ipv6 = bool_str(opts.get("prefer_ipv6", False))
    dns_fallback_proxy = bool_str(opts.get("dns_direct_fallback_proxy", True))
    use_local_host = bool_str(opts.get("use_local_host_item_for_proxy", False))
    block_quic = opts.get("block_quic", "all-proxy")
    inc_all = bool_str(opts.get("include_all_networks", True))
    inc_apns = bool_str(opts.get("include_apns", True))
    inc_local = bool_str(opts.get("include_local_networks", False))
    inc_cell = bool_str(opts.get("include_cellular_services", False))
    mitm_exclude = opts.get("apns_mitm_exclude", "*.push.apple.com")
    no_h3 = bool(opts.get("shadowrocket_no_h3", True))

    skip_proxy = dedup(
        cfg["lan_cidrs"]
        + ["localhost"]
        + cfg["lan_domains"]
        + cfg["captive_domains"]
        + cfg["bank_gov_domains"]
        + cfg["carrier_auth_domains"]
    )
    real_ip = dedup(
        cfg["lan_domains"]
        + cfg["bank_gov_domains"]
        + cfg["carrier_auth_domains"]
        + cfg["captive_domains"]
        + cfg["system_probe_and_time_domains"]
        + cfg["domestic_stun_domains"]
    )
    system_hosts = dedup(
        cfg["captive_domains"]
        + cfg["carrier_auth_domains"]
        + cfg["lan_domains"]
        + cfg.get("apple_local_dns_domains", [])
    )
    dns_server = ", ".join(format_doh_for_sr(dns["cn_doh"], no_h3))
    proxy_dns = ", ".join(format_doh_for_sr(dns["proxy_nameservers"], no_h3))
    tun_routes = ", ".join(cfg["shadowrocket_tun_excluded_routes"])
    host_lines = "\n".join(f"{d} = server:system" for d in system_hosts)

    return (
        f"{BANNER}\n"
        "# App 界面必核项：小火箭需同步在 App 内「设置 → 隧道」手动开启「包括所有网络 / 包括 APNs / 强制路由」（保持「包括本地网络」与「包括蜂窝服务」关闭）。\n"
        "#!name=安全 DNS 与防白屏底座（弱网优化版）\n"
        "#!desc=IPv6 启用+IPv4 优先、代理侧禁 QUIC、全网与 APNs 接管、缩窄苹果本地 [Host]、MITM 首位排除 push.apple.com\n\n"
        "[General]\n"
        f"ipv6 = {ipv6_flag}\n"
        f"prefer-ipv6 = {prefer_ipv6}\n"
        f"dns-direct-fallback-proxy = {dns_fallback_proxy}\n"
        f"use-local-host-item-for-proxy = {use_local_host}\n"
        f"block-quic = {block_quic}\n"
        "udp-policy-not-supported-behaviour = REJECT\n"
        f"include-all-networks = {inc_all}\n"
        f"include-apns = {inc_apns}\n"
        f"include-local-networks = {inc_local}\n"
        f"include-cellular-services = {inc_cell}\n\n"
        f"dns-server = {dns_server}\n"
        "fallback-dns-server = system\n"
        f"proxy-dns-server = {proxy_dns}\n\n"
        f"skip-proxy = {', '.join(skip_proxy)}\n\n"
        f"always-real-ip = {', '.join(real_ip)}\n\n"
        f"tun-excluded-routes = {tun_routes}\n\n"
        "[Host]\n"
        f"{host_lines}\n\n"
        "[MITM]\n"
        f"hostname = %INSERT% -{mitm_exclude}\n"
    )


def build_shadowrocket_apns_guard(cfg: dict, lowered_apns: list[LoweredRule]) -> str:
    opts = cfg.get("options", {})
    policy = opts.get("apns_policy_name", "🔔 APNs")
    mitm_exclude = opts.get("apns_mitm_exclude", "*.push.apple.com")

    rules = [render_classical(r) for r in lowered_apns]

    return (
        f"{APNS_BANNER}\n"
        f"# 独立挂载说明：默认配合本仓库主配置使用「{policy}」独立 fallback 策略组；\n"
        f"# 若独立挂载至第三方机场配置（无该策略组），请将下方所有「{policy}」替换为 PROXY（或目标代理组名），避免找不到策略组导致加载报错。\n"
        "#!name=APNs 推送独立接管与防误杀守卫\n"
        "#!desc=由 rules/apns.list 自动编译，置顶接管 APNs 域名/专用网段与 17.0.0.0/8:5223 纯 IP 补漏，并在 MITM 首位排除 *.push.apple.com\n\n"
        "[Rule]\n"
        + "\n".join(rules)
        + "\n\n"
        "[MITM]\n"
        f"hostname = %INSERT% -{mitm_exclude}\n"
    )


def replace_sync_block(
    content: str, start_marker: str, end_marker: str, block: str
) -> str:
    pattern = re.compile(
        rf"({re.escape(start_marker)}\r?\n)(.*?)(\r?\n{re.escape(end_marker)})",
        re.DOTALL,
    )
    if not pattern.search(content):
        raise RuntimeError(
            f"{TOWER_INI_FILE.relative_to(ROOT)} 中缺少同步锚点:\n"
            f"  {start_marker}\n  {end_marker}"
        )
    return pattern.sub(lambda m: f"{m.group(1)}{block}{m.group(3)}", content, count=1)


def render_synced_tower_ini(
    lowered_apns: list[LoweredRule],
    lowered_direct: list[LoweredRule],
    *,
    ini_path: Path = TOWER_INI_FILE,
) -> str:
    if not ini_path.exists():
        raise FileNotFoundError(f"未找到塔台模板文件: {ini_path}")

    content = ini_path.read_text(encoding="utf-8")
    apns_block = "\n".join(render_subconverter_ruleset(r) for r in lowered_apns)
    updated = replace_sync_block(content, APNS_START_MARKER, APNS_END_MARKER, apns_block)

    bank_block = "\n".join(render_subconverter_ruleset(r) for r in lowered_direct)
    return replace_sync_block(updated, TOWER_START_MARKER, TOWER_END_MARKER, bank_block)


def sync_tower_ini(
    lowered_apns: list[LoweredRule],
    lowered_direct: list[LoweredRule],
    *,
    ini_path: Path = TOWER_INI_FILE,
) -> None:
    updated = render_synced_tower_ini(lowered_apns, lowered_direct, ini_path=ini_path)
    ini_path.write_text(updated, encoding="utf-8", newline="\n")
    print(
        f"Synced:    {ini_path.relative_to(ROOT)} "
        f"(APNs={len(lowered_apns)} rules, Bank/Carrier/Direct={len(lowered_direct)} rules)"
    )


def rewrite_self_raw_urls(content: str, release_ref: str | None) -> tuple[str, int]:
    """仅重写指向本仓库自身的 GitHub Raw URL 分支段（/main/ -> /<release_ref>/）。"""
    if not release_ref:
        return content, 0
    ref = release_ref.strip("/")
    return SELF_RAW_URL_RE.subn(rf"\g<1>{ref}/", content)


def build_mrs_rule_sets(result: dict[str, Any]) -> dict[str, list[RuleIR]]:
    """从统一 IR 按本地模块语义组装 Mihomo .mrs 分桶输入集合。"""
    cfg = result["cfg"]
    apns_group: list[RuleIR] = list(result["apns_pure_ir"]) + [result["apns_5223_ir"]]

    # 安全直连集合：bank/carrier/cn_extra 域名 + captive.apple.com + 私有/局域网 CIDR + 桌面进程（残余跳过）
    security_direct: list[RuleIR] = list(result["synced_direct_ir"])
    security_direct.append(
        RuleIR(
            rule_type=RuleType.DOMAIN,
            value="captive.apple.com",
            policy="🎯 全球直连",
            loc=SourceLoc("source/security-source.yaml", 67, "security-source", 2),
        )
    )
    private_cidrs = dedup(
        cfg.get("desktop_tun_bypass", {}).get("route_exclude_cidrs", cfg["lan_cidrs"])
    )
    for cidr in private_cidrs:
        rt = RuleType.IP_CIDR6 if ":" in cidr else RuleType.IP_CIDR
        security_direct.append(
            RuleIR(
                rule_type=rt,
                value=cidr,
                policy="🎯 全球直连",
                options=("no-resolve",),
                loc=SourceLoc("source/security-source.yaml", 190, "security-source", 5),
            )
        )
    security_direct.extend(result["desktop_process_ir"])

    return {
        "apns": apns_group,
        "security-direct": security_direct,
    }


def _git_head_sha(root: Path = ROOT) -> str:
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=root, text=True, stderr=subprocess.DEVNULL
        ).strip()
        return out or "unknown"
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def _file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _artifact_category(rel_posix: str) -> str:
    if rel_posix.startswith("modules/"):
        return "module"
    if rel_posix.startswith("rules/"):
        return "ruleset"
    if rel_posix.startswith("subconverter/"):
        return "subconverter"
    if rel_posix.startswith("mrs/"):
        return "mrs"
    return "other"


def write_manifest(
    dist_dir: Path,
    *,
    release_ref: str | None,
    rule_counts: dict[str, int],
    self_raw_rewrites: int,
    mrs_meta_path: Path | None = None,
) -> Path:
    """扫描 dist_dir 中全部发布产物（排除隐藏目录与 manifest.json 自身）生成 manifest.json。"""
    mrs_targets: dict[str, dict[str, Any]] = {}
    if mrs_meta_path and mrs_meta_path.exists():
        meta_doc = json.loads(mrs_meta_path.read_text(encoding="utf-8"))
        mrs_targets = meta_doc.get("mrs_targets", {})

    artifacts: list[dict[str, Any]] = []
    for file_path in sorted(dist_dir.rglob("*")):
        if not file_path.is_file():
            continue
        rel = file_path.relative_to(dist_dir)
        # 排除隐藏目录（如 .mrs-src/）与 manifest.json 自身
        if any(part.startswith(".") for part in rel.parts) or rel.as_posix() == "manifest.json":
            continue
        rel_posix = rel.as_posix()
        entry: dict[str, Any] = {
            "path": rel_posix,
            "category": _artifact_category(rel_posix),
            "bytes": file_path.stat().st_size,
            "sha256": _file_sha256(file_path),
        }
        if rel_posix in rule_counts:
            entry["rule_count"] = rule_counts[rel_posix]
        if rel_posix.startswith("mrs/"):
            fname = file_path.name
            meta = mrs_targets.get(fname, {})
            if "behavior" in meta:
                entry["behavior"] = meta["behavior"]
            elif fname.endswith("-domain.mrs"):
                entry["behavior"] = "domain"
            elif fname.endswith("-ipcidr.mrs"):
                entry["behavior"] = "ipcidr"
            if "rule_count" in meta:
                entry["rule_count"] = meta["rule_count"]
        artifacts.append(entry)

    manifest = {
        "schema_version": 1,
        "source_commit": _git_head_sha(ROOT),
        "release_ref": release_ref or "main",
        "built_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "self_raw_url_rewrites": self_raw_rewrites,
        "artifacts": artifacts,
    }
    manifest_path = dist_dir / "manifest.json"
    manifest_path.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    print(f"Manifest:  {manifest_path} ({len(artifacts)} artifacts)")
    return manifest_path


def finalize_manifest(dist_dir: Path, *, mrs_meta_path: Path | None = None) -> Path:
    """在 .mrs 编译完成后刷新 dist/manifest.json，补全 mrs/*.mrs 的大小、条数与 sha256。"""
    manifest_path = dist_dir / "manifest.json"
    existing: dict[str, Any] = {}
    if manifest_path.exists():
        existing = json.loads(manifest_path.read_text(encoding="utf-8"))

    existing_rule_counts = {
        item["path"]: item["rule_count"]
        for item in existing.get("artifacts", [])
        if "path" in item and "rule_count" in item
    }
    meta_candidate = mrs_meta_path or (dist_dir / ".mrs-src" / "meta.json")
    return write_manifest(
        dist_dir,
        release_ref=existing.get("release_ref"),
        rule_counts=existing_rule_counts,
        self_raw_rewrites=int(existing.get("self_raw_url_rewrites", 0)),
        mrs_meta_path=meta_candidate if meta_candidate.exists() else None,
    )


def format_diagnostic(diag: Diagnostic, *, github_actions: bool) -> str:
    related = (
        f" (related: {diag.related_loc.file}:{diag.related_loc.line})"
        if diag.related_loc is not None
        else ""
    )
    if github_actions:
        gh_level = "error" if diag.level == "ERROR" else "warning"
        msg = f"{diag.message}{related}".replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
        return f"::{gh_level} file={diag.loc.file},line={diag.loc.line},title={diag.code}::{msg}"
    return (
        f"[{diag.level}] {diag.code} {diag.loc.file}:{diag.loc.line} "
        f"(tier={diag.loc.tier}) - {diag.message}{related}"
    )


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="分流规则编译器：解析 → IR → 语义校验 → 跨客户端方言门禁 → 多端渲染"
    )
    parser.add_argument(
        "--check-only",
        action="store_true",
        help="仅执行解析、语义校验与全端方言门禁，不覆写任何产物文件",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="将 WARN 同样视为非零退出码（默认仅 ERROR 返回退出码 1）",
    )
    parser.add_argument(
        "--dist-dir",
        type=Path,
        default=None,
        help="将全部可订阅产物装配到自包含发布目录（如 dist/），不修改源码工作区",
    )
    parser.add_argument(
        "--release-ref",
        default=None,
        help="配合 --dist-dir 使用：将产物中指向本仓库自身的 Raw URL 分支段重写为指定 ref（如 release）",
    )
    parser.add_argument(
        "--emit-mrs-src",
        type=Path,
        default=None,
        help="导出供 mihomo convert-ruleset 编译的 .txt 中间源目录（传 --dist-dir 时默认同步输出到 <dist-dir>/.mrs-src）",
    )
    parser.add_argument(
        "--finalize-manifest",
        type=Path,
        default=None,
        help="刷新指定 dist 目录的 manifest.json（纳入新编译的 mrs/*.mrs 字节大小与 sha256）",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    gh_actions = os.environ.get("GITHUB_ACTIONS") == "true"

    if args.finalize_manifest is not None:
        dist_target = (
            args.finalize_manifest
            if args.finalize_manifest.is_absolute()
            else ROOT / args.finalize_manifest
        )
        finalize_manifest(dist_target)
        return 0

    result = compile_pipeline()
    diags: list[Diagnostic] = result["diagnostics"]

    errors = [d for d in diags if d.level == "ERROR"]
    warnings = [d for d in diags if d.level == "WARN"]

    for d in diags:
        stream = sys.stderr if d.level == "ERROR" else sys.stdout
        print(format_diagnostic(d, github_actions=gh_actions), file=stream)

    failed = bool(errors) or (args.strict and bool(warnings))
    if failed:
        print(
            f"Validation FAILED: {len(errors)} error(s), {len(warnings)} warning(s).",
            file=sys.stderr,
        )
        return 1

    if args.check_only:
        total_rules = len(result["tower_inline_ir"]) + len(result["desktop_process_ir"]) + 2
        print(
            f"Check PASSED: {total_rules} IR rules validated across "
            f"{len(result['lowered'])} targets "
            f"({len(errors)} errors, {len(warnings)} warnings)."
        )
        return 0

    cfg = result["cfg"]
    lowered = result["lowered"]

    rel_outputs: dict[str, str] = {
        # 6 份升级后的基础安全底座
        "modules/egern/security-base.yaml": build_egern(cfg),
        "modules/mihomo/security-override.yaml": build_mihomo(
            cfg, lowered["mihomo"]["quic"]
        ),
        "modules/mihomo/desktop-override.js": build_mihomo_desktop_js(
            cfg,
            lowered["mihomo_desktop"]["apns"],
            lowered["mihomo_desktop"]["quic"],
            lowered["mihomo_desktop"]["process"],
        ),
        "modules/stash/security-base.stoverride": build_stash(
            cfg, lowered["stash"]["quic"]
        ),
        "modules/surge/security-base.sgmodule": build_surge(cfg),
        "modules/shadowrocket/security-base.module": build_shadowrocket(cfg),
        # 5 份独立解耦 APNs 守卫模块
        "modules/egern/apns-guard.yaml": build_egern_apns_guard(
            cfg, lowered["egern"]["apns"]
        ),
        "modules/mihomo/apns-guard.yaml": build_mihomo_apns_guard(
            cfg, lowered["mihomo"]["apns"]
        ),
        "modules/stash/apns-guard.stoverride": build_stash_apns_guard(
            cfg, lowered["stash"]["apns"]
        ),
        "modules/surge/apns-guard.sgmodule": build_surge_apns_guard(
            cfg, lowered["surge"]["apns"]
        ),
        "modules/shadowrocket/apns-guard.module": build_shadowrocket_apns_guard(
            cfg, lowered["shadowrocket"]["apns"]
        ),
    }

    # 模式 A：指定 --dist-dir 时，装配自包含发布目录（绝不改动源码工作区）
    if args.dist_dir is not None:
        dist_dir = args.dist_dir if args.dist_dir.is_absolute() else ROOT / args.dist_dir
        dist_dir.mkdir(parents=True, exist_ok=True)
        total_rewrites = 0

        for rel_path, content in rel_outputs.items():
            rewritten, n_rw = rewrite_self_raw_urls(content, args.release_ref)
            total_rewrites += n_rw
            out_path = dist_dir / rel_path
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(rewritten, encoding="utf-8", newline="\n")
            print(f"Dist file: {rel_path}")

        # 拷贝纯规则源 rules/apns.list
        apns_txt = APNS_RULES_FILE.read_text(encoding="utf-8")
        apns_txt, n_rw = rewrite_self_raw_urls(apns_txt, args.release_ref)
        total_rewrites += n_rw
        dist_apns = dist_dir / "rules" / "apns.list"
        dist_apns.parent.mkdir(parents=True, exist_ok=True)
        dist_apns.write_text(apns_txt, encoding="utf-8", newline="\n")
        print("Dist file: rules/apns.list")

        # 输出同步后的 subconverter/tower-main.ini
        tower_txt = render_synced_tower_ini(
            lowered["subconverter"]["apns"],
            lowered["subconverter"]["synced_direct"],
        )
        tower_txt, n_rw = rewrite_self_raw_urls(tower_txt, args.release_ref)
        total_rewrites += n_rw
        dist_tower = dist_dir / "subconverter" / "tower-main.ini"
        dist_tower.parent.mkdir(parents=True, exist_ok=True)
        dist_tower.write_text(tower_txt, encoding="utf-8", newline="\n")
        print("Dist file: subconverter/tower-main.ini")

        if args.release_ref:
            print(
                f"Rewrite:   release_ref='{args.release_ref}' "
                f"(self-referencing raw URLs rewritten={total_rewrites})"
            )

        # 导出 .mrs 编译中间源（显式路径或默认 <dist-dir>/.mrs-src）
        mrs_src_dir = (
            (args.emit_mrs_src if args.emit_mrs_src.is_absolute() else ROOT / args.emit_mrs_src)
            if args.emit_mrs_src is not None
            else (dist_dir / ".mrs-src")
        )
        write_mrs_sources(build_mrs_rule_sets(result), mrs_src_dir)

        rule_counts = {
            "rules/apns.list": len(result["apns_pure_ir"]),
            "subconverter/tower-main.ini": len(result["tower_inline_ir"]),
            "modules/egern/apns-guard.yaml": len(lowered["egern"]["apns"]),
            "modules/mihomo/apns-guard.yaml": len(lowered["mihomo"]["apns"]),
            "modules/stash/apns-guard.stoverride": len(lowered["stash"]["apns"]),
            "modules/surge/apns-guard.sgmodule": len(lowered["surge"]["apns"]),
            "modules/shadowrocket/apns-guard.module": len(lowered["shadowrocket"]["apns"]),
            "modules/mihomo/security-override.yaml": len(lowered["mihomo"]["quic"]),
            "modules/stash/security-base.stoverride": len(lowered["stash"]["quic"]),
            "modules/mihomo/desktop-override.js": (
                len(lowered["mihomo_desktop"]["apns"])
                + len(lowered["mihomo_desktop"]["quic"])
                + len(lowered["mihomo_desktop"]["process"])
            ),
        }
        write_manifest(
            dist_dir,
            release_ref=args.release_ref,
            rule_counts=rule_counts,
            self_raw_rewrites=total_rewrites,
            mrs_meta_path=mrs_src_dir / "meta.json",
        )
        return 0

    # 模式 B：默认行为（与 P0 100% 保持一致：生成 11 份模块并同步 tower-main.ini）
    for rel_path, content in rel_outputs.items():
        path = ROOT / rel_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8", newline="\n")
        print(f"Generated: {path.relative_to(ROOT)}")

    sync_tower_ini(
        lowered["subconverter"]["apns"],
        lowered["subconverter"]["synced_direct"],
    )

    if args.emit_mrs_src is not None:
        mrs_src_dir = (
            args.emit_mrs_src
            if args.emit_mrs_src.is_absolute()
            else ROOT / args.emit_mrs_src
        )
        write_mrs_sources(build_mrs_rule_sets(result), mrs_src_dir)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

