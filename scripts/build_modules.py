#!/usr/bin/env python3
"""与个人身份解耦的分流规则编译器：profile.yaml → 模板渲染 → IR → 语义校验 → 方言门禁 → 多端产物 / dist / .mrs 源。"""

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
    bucket_rules_for_mrs,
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
from profile import (  # noqa: E402
    DEFAULT_PROFILE_FILE,
    ProfileConfig,
    expand_custom_proxy_groups_to_mihomo,
    load_profile,
    validate_custom_proxy_groups,
)
from upstream_plan import (  # noqa: E402
    DERIVED_DIRECT_DNS_FILENAME,
    STATIC_RULESET_FILENAMES,
    expected_bundled_ruleset_paths,
    plan_upstream_buckets,
    resolve_bucket_url,
    rewrite_tower_upstreams,
)
from validator import validate_rules, validate_security_invariants  # noqa: E402

ROOT = SCRIPT_DIR.parent
SOURCE_FILE = ROOT / "source" / "security-source.yaml"
PRIVATE_RELAY_SOURCE_FILE = ROOT / "source" / "private-relay.yaml"
APNS_RULES_FILE = ROOT / "rules" / "apns.list"
TOWER_INI_FILE = ROOT / "subconverter" / "tower-main.ini"
TOWER_TMPL_FILE = ROOT / "subconverter" / "tower-main.ini.tmpl"

BANNER = "# Auto-generated from source/security-source.yaml. DO NOT EDIT DIRECTLY."
APNS_BANNER = "# Auto-generated from rules/apns.list & source/security-source.yaml. DO NOT EDIT DIRECTLY."
PRIVATE_RELAY_BANNER = "# Auto-generated from source/private-relay.yaml. DO NOT EDIT DIRECTLY."
JS_BANNER = "// Auto-generated from source/security-source.yaml & rules/apns.list. DO NOT EDIT DIRECTLY."

APNS_START_MARKER = "; >>> AUTO-SYNC:APNS:START <<<"
APNS_END_MARKER = "; >>> AUTO-SYNC:APNS:END <<<"
TOWER_START_MARKER = "; >>> AUTO-SYNC:BANK-AND-CARRIER:START <<<"
TOWER_END_MARKER = "; >>> AUTO-SYNC:BANK-AND-CARRIER:END <<<"

_TIER0_HEADER_RE = re.compile(r"^;\s*=+\s*前置基础")
_TIER_HEADER_RE = re.compile(r"^;\s*=+\s*第\s*(\d+)\s*级")
_TIER_TAG_RE = re.compile(r"@tier:(\d+)")

DESKTOP_JS_TEMPLATE = """__JS_BANNER__
// 适用于 Clash Verge Rev / Mihomo Party (Clash Party) 全局扩展脚本（Global Extend Script）
// 功能：注入零泄露弱网 DNS（IPv6 启用 + IPv4 优先 + APNs 远端解析保护）+ APNs 置顶/5223 补漏 + 非 CN QUIC 拦截 + TUN 防 SMHNR 泄露 + 高吞吐进程直连前置
// 独立挂载说明：默认指向主配置「__APNS_POLICY_COMMENT__」策略组；挂载至第三方机场配置时会自动回退匹配「PROXY」或「__PROXY_POLICY_COMMENT__」，避免找不到策略组报错。

function resolveApnsPolicy(config, defaultPolicy) {
  const groups = Array.isArray(config["proxy-groups"]) ? config["proxy-groups"] : [];
  if (groups.length === 0) return defaultPolicy;
  const names = new Set(groups.map((g) => g && g.name).filter(Boolean));
  for (const candidate of __FALLBACK_CANDIDATES__) {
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

  const apnsPolicy = resolveApnsPolicy(config, __APNS_POLICY_JSON__);
  const apnsTemplates = __APNS_TEMPLATES__;
  const apnsRules = apnsPolicy
    ? apnsTemplates.map((tpl) => tpl.split("__POLICY__").join(apnsPolicy))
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


def _single_line(val: Any) -> str:
    """将单行注释/INI 头标量中的换行符折叠为空格，防止多行注入逃逸。"""
    return re.sub(r"[\r\n]+", " ", str(val)).strip()


def yaml_scalar(val: Any) -> str:
    """使用 JSON 双引号字面量安全转义 YAML 标量（兼容 `: `、换行、引号与特殊符号）。"""
    return json.dumps(str(val), ensure_ascii=False)


def to_clash_policy_key(domain: str) -> str:
    """将单前导 *.example.com 转为 Clash/Mihomo/Stash 使用的 +.example.com（同时匹配裸根域与子域）。"""
    if domain.startswith("*.") and "*" not in domain[2:] and "?" not in domain[2:]:
        return f"+.{domain[2:]}"
    return domain


def yaml_list(items: list[str], indent: int = 2, quote: bool = True) -> str:
    pad = " " * indent
    if quote:
        return "\n".join(f"{pad}- {yaml_scalar(item)}" for item in items)
    return "\n".join(f"{pad}- {item}" for item in items)


def format_doh_for_sr(urls: list[str], no_h3: bool) -> list[str]:
    if not no_h3:
        return urls
    return [f"{u}#no-h3" if u.startswith("https://") else u for u in urls]


def _make_apns_5223_rule(apns_policy: str) -> RuleIR:
    """构造 17.0.0.0/8 + 5223 纯 IP 补漏统一 IR（仅限原生客户端守卫模块，不含 subconverter）。"""
    loc = SourceLoc(file="rules/apns.list", line=3, module="apns-guard", tier=1)
    return parse_rule_line(
        "AND,((IP-CIDR,17.0.0.0/8,no-resolve),(DEST-PORT,5223))",
        loc=loc,
        has_policy=False,
        default_policy=apns_policy,
        inherited_only=frozenset(
            {"surge", "egern", "shadowrocket", "stash", "mihomo", "mihomo_desktop"}
        ),
    )


def _make_quic_block_rule() -> RuleIR:
    """构造非国内/非私网 UDP/443 QUIC 拦截统一 IR（仅限 Stash / Mihomo 底座，均采用双端原生支持语法）。"""
    loc = SourceLoc(
        file="source/security-source.yaml", line=7, module="security-base", tier=1
    )
    bypass_expr = ",".join(
        [
            "(GEOSITE,cn)",
            "(GEOIP,CN,no-resolve)",
            "(IP-CIDR,10.0.0.0/8,no-resolve)",
            "(IP-CIDR,100.64.0.0/10,no-resolve)",
            "(IP-CIDR,127.0.0.0/8,no-resolve)",
            "(IP-CIDR,169.254.0.0/16,no-resolve)",
            "(IP-CIDR,172.16.0.0/12,no-resolve)",
            "(IP-CIDR,192.168.0.0/16,no-resolve)",
            "(IP-CIDR6,::1/128,no-resolve)",
            "(IP-CIDR6,fc00::/7,no-resolve)",
            "(IP-CIDR6,fe80::/10,no-resolve)",
        ]
    )
    return parse_rule_line(
        f"AND,((PROTOCOL,UDP),(DEST-PORT,443),(NOT,((OR,({bypass_expr}))))) ,REJECT".replace(
            ") ,REJECT", "),REJECT"
        ),
        loc=loc,
        has_policy=True,
        inherited_only=frozenset({"stash", "mihomo", "mihomo_desktop"}),
    )


def _make_private_relay_egern_udp443_rule(
    source_rel: str = "source/private-relay.yaml",
) -> RuleIR:
    """构造 Egern 专用 mask.icloud.com UDP:443 QUIC 拒连回退规则（强制秒切 HTTP/2 TCP mask-h2，绝不阻断 TCP）。"""
    loc = SourceLoc(file=source_rel, line=12, module="private-relay-guard", tier=1)
    return parse_rule_line(
        "AND,((DOMAIN,mask.icloud.com),(PROTOCOL,UDP),(DEST-PORT,443)),REJECT",
        loc=loc,
        has_policy=True,
        inherited_only=frozenset({"egern"}),
    )


_REQUIRED_PRIVATE_RELAY_PROBE: tuple[str, ...] = ("gspe1-ssl.ls.apple.com",)
_REQUIRED_PRIVATE_RELAY_ENDPOINTS: tuple[str, ...] = (
    "mask.icloud.com",
    "mask-h2.icloud.com",
    "mask-api.icloud.com",
    "mask.apple-dns.net",
    "mask-t.apple-dns.net",
    "oblivious.icloud.com",
)


def load_private_relay_ir(
    source_path: Path = PRIVATE_RELAY_SOURCE_FILE,
    *,
    profile: ProfileConfig,
    root: Path = ROOT,
) -> tuple[list[RuleIR], RuleIR | None, str, list[Diagnostic]]:
    """解析 source/private-relay.yaml 并执行 enable-only 安全红线校验。

    返回 `(pure_ir, egern_udp443_ir, default_policy, diagnostics)`。
    """
    rel_file = (
        str(source_path.relative_to(root))
        if source_path.is_relative_to(root)
        else str(source_path)
    )
    loc0 = SourceLoc(file=rel_file, line=1, module="private-relay", tier=1)
    diags: list[Diagnostic] = []

    if not source_path.exists():
        diags.append(
            Diagnostic(
                level="ERROR",
                code="E007_INVARIANT",
                message=f"未找到 iCloud 私密转送单一数据源: {rel_file}",
                loc=loc0,
            )
        )
        return [], None, "", diags

    raw_text = source_path.read_text(encoding="utf-8")
    doc = yaml.safe_load(raw_text)
    if not isinstance(doc, dict):
        diags.append(
            Diagnostic(
                level="ERROR",
                code="E007_INVARIANT",
                message=f"{rel_file} 顶层必须为 YAML 映射对象",
                loc=loc0,
            )
        )
        return [], None, "", diags

    # 红线校验：严禁在 source/private-relay.yaml 中声明任何 REJECT / block 降级动作
    for forbidden_key in ("block_domains", "reject_domains", "action"):
        if forbidden_key in doc:
            diags.append(
                Diagnostic(
                    level="ERROR",
                    code="E007_INVARIANT",
                    message=f"{rel_file} 仅支持 enable 双跳启用模式，严禁配置 {forbidden_key}",
                    loc=loc0,
                )
            )

    policy_key = str(doc.get("default_policy_key", "region_us")).strip() or "region_us"
    if policy_key not in profile.policies:
        diags.append(
            Diagnostic(
                level="ERROR",
                code="E007_PROFILE_INVALID",
                message=f"{rel_file} 引用的 default_policy_key='{policy_key}' 在 profile.yaml policies 中未定义",
                loc=loc0,
            )
        )
        return [], None, "", diags

    default_policy = profile.policy(policy_key)
    if default_policy.upper() in ("REJECT", "REJECT-DROP"):
        diags.append(
            Diagnostic(
                level="ERROR",
                code="E007_INVARIANT",
                message=f"{rel_file} 默认策略严禁指向 {default_policy}（禁止对 mask* 域名做域名级 REJECT 降级）",
                loc=loc0,
            )
        )

    raw_items: list[tuple[str, int, frozenset[str], frozenset[str]]] = []
    for section in ("region_probe", "relay_endpoints"):
        raw_items.extend(
            parse_yaml_string_list_items(source_path, (section,), root=root)
        )

    seen: set[str] = set()
    pure_ir: list[RuleIR] = []
    for domain, lineno, only_targets, lint_ignore in raw_items:
        norm = domain.strip().lower().strip(".")
        if not norm or norm in seen:
            continue
        if "*" in norm or "?" in norm:
            diags.append(
                Diagnostic(
                    level="ERROR",
                    code="E004_BAD_VALUE",
                    message=f"{rel_file}:{lineno} 仅允许精确域名（DOMAIN），收到通配符: {domain}",
                    loc=SourceLoc(file=rel_file, line=lineno, module="private-relay", tier=1),
                )
            )
            continue
        seen.add(norm)
        pure_ir.append(
            RuleIR(
                rule_type=RuleType.DOMAIN,
                value=norm,
                policy=default_policy,
                options=(),
                children=(),
                loc=SourceLoc(file=rel_file, line=lineno, module="private-relay", tier=1),
                only_targets=only_targets,
                lint_ignore=lint_ignore,
            )
        )

    for required in _REQUIRED_PRIVATE_RELAY_PROBE + _REQUIRED_PRIVATE_RELAY_ENDPOINTS:
        if required not in seen:
            diags.append(
                Diagnostic(
                    level="ERROR",
                    code="E007_INVARIANT",
                    message=f"{rel_file} 缺少必需的 Private Relay 精确域名: {required}",
                    loc=loc0,
                )
            )

    egern_udp443_ir = _make_private_relay_egern_udp443_rule(rel_file)
    return pure_ir, egern_udp443_ir, default_policy, diags


def load_synced_direct_ir(
    source_path: Path = SOURCE_FILE,
    *,
    direct_policy: str,
    root: Path = ROOT,
) -> list[RuleIR]:
    """从 source/security-source.yaml 解析需同步至 tower-main.ini 的直连域名 IR（去重保序，含 Captive 探测域）。"""
    rel_file = str(source_path.relative_to(root))
    raw_items: list[tuple[str, int, frozenset[str], frozenset[str]]] = []
    for key in (
        "bank_gov_domains",
        "carrier_auth_domains",
        "captive_domains",
        "cn_extra_direct_domains",
    ):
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
                policy=direct_policy,
                loc=loc,
                only_targets=only_targets,
                lint_ignore=lint_ignore,
            )
        )
    return rules


def load_extension_rules(
    file_paths: tuple[str, ...],
    *,
    policy: str,
    tier: int,
    module: str,
    root: Path = ROOT,
) -> tuple[list[RuleIR], list[Diagnostic]]:
    """加载 profile.extensions 中声明的个人附加 .list 规则文件。"""
    rules: list[RuleIR] = []
    diags: list[Diagnostic] = []
    for rel_str in file_paths:
        p = Path(rel_str)
        resolved = p if p.is_absolute() else root / p
        f_rules, f_diags = parse_list_file(
            resolved,
            root=root,
            module=module,
            tier=tier,
            has_policy=False,
            default_policy=policy,
            reject_inline_policy=True,
        )
        rules.extend(f_rules)
        diags.extend(f_diags)
    return rules, diags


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


def parse_tower_ini_text_inline_ir(
    text: str,
    *,
    source_label: str,
    apns_rules: list[RuleIR],
    synced_direct_rules: list[RuleIR],
    extra_proxy_rules: list[RuleIR] = (),
) -> tuple[list[RuleIR], list[Diagnostic]]:
    """解析渲染后的 tower-main.ini 文本中全部内联规则（含自动同步块与扩展钩子）。"""
    diags: list[Diagnostic] = []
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
                    message=f"{source_label} 缺少自动化同步锚点: {marker}",
                    loc=SourceLoc(file=source_label, line=1, module="tower-main", tier=0),
                )
            )

    rules: list[RuleIR] = []
    current_tier = 0
    in_sync_block: str | None = None
    extra_proxy_injected = False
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
                new_tier = int(tag_m.group(1))
            elif _TIER0_HEADER_RE.search(stripped):
                new_tier = 0
            else:
                hdr_m = _TIER_HEADER_RE.search(stripped)
                new_tier = int(hdr_m.group(1)) if hdr_m else current_tier

            if new_tier >= 4 and not extra_proxy_injected and extra_proxy_rules:
                rules.extend(extra_proxy_rules)
                extra_proxy_injected = True
            current_tier = new_tier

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
                    loc=SourceLoc(
                        file=source_label, line=lineno, module="tower-main", tier=current_tier
                    ),
                )
            )
            pending_only = frozenset()
            pending_ignore = frozenset()
            continue

        policy, target = rest.split(",", 1)
        policy = policy.strip()
        target = target.strip()
        if not target.startswith("[]"):
            pending_only = frozenset()
            pending_ignore = frozenset()
            continue

        loc = SourceLoc(
            file=source_label, line=lineno, module="tower-main", tier=current_tier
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

    if not extra_proxy_injected and extra_proxy_rules:
        rules.extend(extra_proxy_rules)

    return rules, diags


def render_tower_template(
    profile: ProfileConfig,
    *,
    tmpl_path: Path = TOWER_TMPL_FILE,
    root: Path = ROOT,
) -> tuple[str, list[Diagnostic]]:
    """从 subconverter/tower-main.ini.tmpl 按 ProfileConfig 内存渲染塔台模板文本。"""
    rel_tmpl = (
        str(tmpl_path.relative_to(root))
        if tmpl_path.is_relative_to(root)
        else str(tmpl_path)
    )
    if not tmpl_path.exists():
        return "", [
            Diagnostic(
                level="ERROR",
                code="E007_PROFILE_INVALID",
                message=f"未找到塔台模板源文件: {rel_tmpl}",
                loc=SourceLoc(file=rel_tmpl, line=1, module="tower-main", tier=0),
            )
        ]
    tmpl_text = tmpl_path.read_text(encoding="utf-8")
    return profile.render_template(tmpl_text, template_file=rel_tmpl)


def compile_pipeline(
    *,
    profile_path: Path | str = DEFAULT_PROFILE_FILE,
    profile: ProfileConfig | None = None,
    source_file: Path = SOURCE_FILE,
    private_relay_file: Path = PRIVATE_RELAY_SOURCE_FILE,
    apns_file: Path = APNS_RULES_FILE,
    tower_tmpl_file: Path = TOWER_TMPL_FILE,
    root: Path = ROOT,
) -> dict[str, Any]:
    """执行完整编译流水线：加载 Profile → 模板渲染 → IR → 语义校验 → 跨客户端方言门禁。"""
    all_diags: list[Diagnostic] = []

    if profile is None:
        profile, prof_diags = load_profile(
            profile_path, root=root, raise_on_error=False
        )
        all_diags.extend(prof_diags)
        if profile is None:
            return {
                "profile": None,
                "cfg": None,
                "tower_tmpl_text": "",
                "rendered_tower_base": "",
                "upstream_buckets": [],
                "apns_pure_ir": [],
                "apns_5223_ir": None,
                "quic_block_ir": None,
                "private_relay_pure_ir": [],
                "private_relay_egern_udp443_ir": None,
                "private_relay_policy": "",
                "synced_direct_ir": [],
                "extra_direct_ir": [],
                "extra_proxy_ir": [],
                "desktop_process_ir": [],
                "tower_inline_ir": [],
                "lowered": {},
                "diagnostics": all_diags,
            }

    with source_file.open("r", encoding="utf-8") as fh:
        cfg = yaml.safe_load(fh)

    apns_policy = profile.policy("apns")
    direct_policy = profile.policy("direct")
    proxy_policy = profile.policy("proxy")

    # 1. 内存渲染 tower-main.ini.tmpl 并规划离线确定性上游聚合桶
    tower_tmpl_text = (
        tower_tmpl_file.read_text(encoding="utf-8") if tower_tmpl_file.exists() else ""
    )
    rendered_tower_base, tmpl_diags = render_tower_template(
        profile, tmpl_path=tower_tmpl_file, root=root
    )
    all_diags.extend(tmpl_diags)
    upstream_buckets = (
        plan_upstream_buckets(tower_tmpl_text) if tower_tmpl_text else []
    )

    # 2. 解析单一纯规则源 rules/apns.list 与 source/private-relay.yaml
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

    (
        private_relay_pure_ir,
        private_relay_egern_udp443_ir,
        private_relay_policy,
        pr_diags,
    ) = load_private_relay_ir(private_relay_file, profile=profile, root=root)
    all_diags.extend(pr_diags)

    # 3. 构造派生规则、security-source.yaml 同步规则与个人扩展规则 IR
    apns_5223_ir = _make_apns_5223_rule(apns_policy)
    quic_block_ir = _make_quic_block_rule()
    base_direct_ir = load_synced_direct_ir(
        source_file, direct_policy=direct_policy, root=root
    )
    extra_direct_ir, ext_d_diags = load_extension_rules(
        profile.extensions.extra_direct_files,
        policy=direct_policy,
        tier=2,
        module="ext-direct",
        root=root,
    )
    extra_proxy_ir, ext_p_diags = load_extension_rules(
        profile.extensions.extra_proxy_files,
        policy=proxy_policy,
        tier=3,
        module="ext-proxy",
        root=root,
    )
    all_diags.extend(ext_d_diags)
    all_diags.extend(ext_p_diags)

    synced_direct_ir = base_direct_ir + extra_direct_ir
    desktop_process_ir = load_desktop_process_ir(source_file, root=root)

    # 4. 解析渲染后 tower-main.ini 生效内联规则流
    rel_tmpl = (
        str(tower_tmpl_file.relative_to(root))
        if tower_tmpl_file.is_relative_to(root)
        else str(tower_tmpl_file)
    )
    tower_inline_ir: list[RuleIR] = []
    if rendered_tower_base:
        all_diags.extend(
            validate_custom_proxy_groups(rendered_tower_base, source_file=rel_tmpl)
        )
        tower_inline_ir, tower_parse_diags = parse_tower_ini_text_inline_ir(
            rendered_tower_base,
            source_label=rel_tmpl,
            apns_rules=apns_pure_ir,
            synced_direct_rules=synced_direct_ir,
            extra_proxy_rules=extra_proxy_ir,
        )
        all_diags.extend(tower_parse_diags)

    # 5. IR 语义校验 + 安全红线校验
    all_diags.extend(validate_security_invariants(cfg, apns_pure_ir))
    all_diags.extend(validate_rules(tower_inline_ir))

    private_relay_overlay_ir: list[RuleIR] = (
        ([private_relay_egern_udp443_ir] if private_relay_egern_udp443_ir is not None else [])
        + private_relay_pure_ir
    )
    client_overlay_ir = apns_pure_ir + [apns_5223_ir, quic_block_ir] + desktop_process_ir
    overlay_diags = validate_rules(client_overlay_ir) + validate_rules(private_relay_overlay_ir)
    seen_diag_keys = {(d.level, d.code, d.loc, d.message) for d in all_diags}
    for d in overlay_diags:
        key = (d.level, d.code, d.loc, d.message)
        if key not in seen_diag_keys:
            seen_diag_keys.add(key)
            all_diags.append(d)

    # 6. 跨客户端方言门禁与降级转译
    lowered_by_client: dict[str, dict[str, list[LoweredRule]]] = {}

    sub_apns, sub_apns_d = lower_rules_for_client(apns_pure_ir, "subconverter")
    sub_direct, sub_direct_d = lower_rules_for_client(synced_direct_ir, "subconverter")
    sub_ext_proxy, sub_ext_p_d = lower_rules_for_client(extra_proxy_ir, "subconverter")
    _, sub_tower_d = lower_rules_for_client(tower_inline_ir, "subconverter")
    for d in sub_apns_d + sub_direct_d + sub_ext_p_d + sub_tower_d:
        key = (d.level, d.code, d.loc, d.message)
        if key not in seen_diag_keys:
            seen_diag_keys.add(key)
            all_diags.append(d)
    lowered_by_client["subconverter"] = {
        "apns": sub_apns,
        "synced_direct": sub_direct,
        "extra_proxy": sub_ext_proxy,
    }

    apple_pr_clients = frozenset({"egern", "surge", "stash", "shadowrocket"})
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
        if client_name in apple_pr_clients:
            l_pr, d4 = lower_rules_for_client(private_relay_overlay_ir, client_name)
        else:
            l_pr, d4 = [], []
        for d in d1 + d2 + d3 + d4:
            key = (d.level, d.code, d.loc, d.message)
            if key not in seen_diag_keys:
                seen_diag_keys.add(key)
                all_diags.append(d)
        lowered_by_client[client_name] = {
            "apns": l_apns,
            "quic": l_quic,
            "process": l_proc,
            "private_relay": l_pr,
        }

    return {
        "profile": profile,
        "cfg": cfg,
        "tower_tmpl_text": tower_tmpl_text,
        "rendered_tower_base": rendered_tower_base,
        "upstream_buckets": upstream_buckets,
        "apns_pure_ir": apns_pure_ir,
        "apns_5223_ir": apns_5223_ir,
        "quic_block_ir": quic_block_ir,
        "private_relay_pure_ir": private_relay_pure_ir,
        "private_relay_egern_udp443_ir": private_relay_egern_udp443_ir,
        "private_relay_policy": private_relay_policy,
        "synced_direct_ir": synced_direct_ir,
        "extra_direct_ir": extra_direct_ir,
        "extra_proxy_ir": extra_proxy_ir,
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
        + cfg.get("icloud_real_ip_domains", [])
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
        "fake-ip-filter": dedup([to_clash_policy_key(d) for d in real_ip]),
    }


def build_egern(cfg: dict, profile: ProfileConfig) -> str:
    dns = cfg["dns"]
    opts = cfg.get("options", {})
    mitm_exclude = opts.get("apns_mitm_exclude", "*.push.apple.com")
    mod_name, mod_desc, mod_author = profile.module_meta("security", "egern")

    bypass = dedup(
        ["127.0.0.1"]
        + cfg["lan_cidrs"]
        + ["localhost"]
        + cfg["lan_domains"]
        + cfg["bank_gov_domains"]
        + cfg["carrier_auth_domains"]
        + cfg["captive_domains"]
    )
    real_ip = dedup(
        cfg["lan_domains"]
        + cfg["bank_gov_domains"]
        + cfg["carrier_auth_domains"]
        + cfg["captive_domains"]
        + cfg["system_probe_and_time_domains"]
        + cfg["domestic_stun_domains"]
        + cfg.get("icloud_real_ip_domains", [])
    )
    bootstrap = dedup(dns["bootstrap"] + ["system"])

    egern_proxy_domains = dedup(
        cfg.get("apns_proxy_dns_domains", []) + cfg.get("apple_proxy_dns_domains", [])
    )
    system_domains = dedup(
        cfg["captive_domains"] + cfg["carrier_auth_domains"] + cfg["lan_domains"]
    )
    cn_extra_domains = dedup(
        cfg["domestic_stun_domains"]
        + cfg["system_probe_and_time_domains"]
        + cfg.get("apple_local_dns_domains", [])
        + cfg.get("cn_cdn_direct_domains", [])
        + cfg.get("egern_apple_direct_dns_domains", [])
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
            if d.startswith("*.") and "*" not in d[2:] and "?" not in d[2:]:
                rule_type = "domain_suffix"
                match_val = d[2:]
            elif "*" in d or "?" in d:
                rule_type = "domain_wildcard"
                match_val = d
            else:
                rule_type = "domain"
                match_val = d
            forward_blocks.append(
                f"    - {rule_type}:\n"
                f"        match: {yaml_scalar(match_val)}\n"
                f"        value: {upstream}"
            )

    add_forward(egern_proxy_domains, "proxy_doh")
    add_forward(system_domains, "system")
    add_forward(cn_extra_domains, "cn_doh")
    egern_dns_ruleset_url = profile.repo.asset_url(
        f"{profile.upstream.ruleset_dir}/{DERIVED_DIRECT_DNS_FILENAME}",
        ref=profile.upstream.release_ref,
        cdn=profile.upstream.cdn,
    )
    forward_blocks.append(
        "    - proxy_rule_set:\n"
        f"        match: {egern_dns_ruleset_url}\n"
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
        f"name: {yaml_scalar(mod_name)}\n"
        f"description: {yaml_scalar(mod_desc)}\n"
        f"author: {yaml_scalar(mod_author)}\n\n"
        "bypass_tunnel_proxy:\n"
        f"{yaml_list(bypass, indent=2, quote=True)}\n\n"
        "real_ip_domains:\n"
        f"{yaml_list(real_ip, indent=2, quote=True)}\n\n"
        "mitm:\n"
        "  hostnames:\n"
        "    excludes:\n"
        f"      - {yaml_scalar(mitm_exclude)}\n\n"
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


def build_egern_apns_guard(
    cfg: dict, lowered_apns: list[LoweredRule], profile: ProfileConfig
) -> str:
    opts = cfg.get("options", {})
    default_policy = profile.policy("apns")
    safe_comment_policy = _single_line(default_policy)
    mitm_exclude = opts.get("apns_mitm_exclude", "*.push.apple.com")
    mod_name, mod_desc, mod_author = profile.module_meta("apns", "egern")
    compat_desc = (
        f"默认指向主配置「{default_policy}」独立 fallback 策略组；"
        "独立挂载至第三方机场配置时请改为 PROXY（或对应策略组名）"
    )

    rule_blocks = [
        render_egern_yaml(r, policy_override="{{{APNS_POLICY}}}", indent=2)
        for r in lowered_apns
    ]

    return (
        f"{APNS_BANNER}\n"
        f"# 独立挂载说明：默认配合本仓库主配置使用「{safe_comment_policy}」策略组；\n"
        "# 若独立挂载至第三方机场配置（无该策略组），请在 Egern 模块参数的 compat_arguments 中将 APNS_POLICY 改为 PROXY（或目标代理组名），避免找不到策略组报错。\n"
        f"name: {yaml_scalar(mod_name)}\n"
        f"description: {yaml_scalar(mod_desc)}\n"
        f"author: {yaml_scalar(mod_author)}\n"
        "compat_arguments:\n"
        f"  APNS_POLICY: {yaml_scalar(default_policy)}\n"
        f"compat_arguments_desc: {yaml_scalar(compat_desc)}\n\n"
        "rules:\n"
        + "\n".join(rule_blocks)
        + "\n\n"
        "mitm:\n"
        "  hostnames:\n"
        "    excludes:\n"
        f"      - {yaml_scalar(mitm_exclude)}\n"
    )


def build_mihomo(cfg: dict, lowered_quic: list[LoweredRule]) -> str:
    opts = cfg.get("options", {})
    ipv6_flag = bool_str(opts.get("ipv6", True))
    dns_dict = build_mihomo_dns_dict(cfg)
    policy_lines = []
    for k, v in dns_dict["nameserver-policy"].items():
        if isinstance(v, list):
            policy_lines.append(
                f"    {yaml_scalar(k)}:\n{yaml_list(v, indent=6, quote=False)}"
            )
        else:
            policy_lines.append(f"    {yaml_scalar(k)}: {v}")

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
        "# 适用于支持 +rules 前置合并语法的 Mihomo 覆写加载器（如 Sub-Store / Mihomo Party）；Clash Verge Rev 桌面端统一使用 desktop-override.js\n"
        "+rules:\n"
        f"{yaml_list(quic_rules, indent=2, quote=True)}\n"
    )


def build_mihomo_apns_guard(
    lowered_apns: list[LoweredRule], profile: ProfileConfig
) -> str:
    policy = profile.policy("apns")
    safe_comment_policy = _single_line(policy)
    rules = [render_classical(r) for r in lowered_apns]

    return (
        f"{APNS_BANNER}\n"
        "# 适用说明：+rules 适用于支持该前置合并语法的覆写加载器（如 Sub-Store / Mihomo Party，不会覆盖主配置其余规则）；Clash Verge Rev 桌面端请统一使用 modules/mihomo/desktop-override.js。\n"
        f"# 独立挂载说明：默认指向主配置「{safe_comment_policy}」独立 fallback 策略组；若挂载至第三方机场配置（无该策略组），请将下方所有「{safe_comment_policy}」替换为 PROXY（或目标策略组名），避免找不到策略组导致内核加载报错。\n"
        "+rules:\n"
        f"{yaml_list(rules, indent=2, quote=True)}\n"
    )


def build_mihomo_desktop_js(
    cfg: dict,
    lowered_apns: list[LoweredRule],
    lowered_quic: list[LoweredRule],
    lowered_proc: list[LoweredRule],
    profile: ProfileConfig,
) -> str:
    opts = cfg.get("options", {})
    ipv6_flag = bool_str(opts.get("ipv6", True))
    apns_policy = profile.policy("apns")
    proxy_policy = profile.policy("proxy")
    dns_dict = build_mihomo_dns_dict(cfg)
    desktop = cfg.get("desktop_tun_bypass", {})
    strict_route = bool_str(desktop.get("strict_route", True))
    exclude_cidrs = dedup(desktop.get("route_exclude_cidrs", cfg["lan_cidrs"]))

    apns_templates = [
        render_classical(r, policy_override="__POLICY__") for r in lowered_apns
    ]
    quic_rules = [render_classical(r) for r in lowered_quic]
    proc_rules = [render_classical(r) for r in lowered_proc]

    if proxy_policy == "PROXY":
        fallback_candidates = '[defaultPolicy, "PROXY"]'
    else:
        fallback_candidates = (
            f'[defaultPolicy, "PROXY", {json.dumps(proxy_policy, ensure_ascii=False)}]'
        )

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

    replacements = {
        "__JS_BANNER__": JS_BANNER,
        "__IPV6__": ipv6_flag,
        "__APNS_POLICY_COMMENT__": _single_line(apns_policy),
        "__PROXY_POLICY_COMMENT__": _single_line(proxy_policy),
        "__APNS_POLICY_JSON__": json.dumps(apns_policy, ensure_ascii=False),
        "__FALLBACK_CANDIDATES__": fallback_candidates,
        "__DNS_JSON__": dns_json,
        "__STRICT_ROUTE__": strict_route,
        "__EXCLUDE_CIDRS__": cidrs_json,
        "__APNS_TEMPLATES__": apns_json,
        "__QUIC_BLOCK_RULES__": quic_json,
        "__PROCESS_RULES__": rules_json,
    }
    return re.sub(
        r"__[A-Z0-9_]+__",
        lambda m: replacements.get(m.group(0), m.group(0)),
        DESKTOP_JS_TEMPLATE,
    )


def build_stash(
    cfg: dict, lowered_quic: list[LoweredRule], profile: ProfileConfig
) -> str:
    dns = cfg["dns"]
    opts = cfg.get("options", {})
    ipv6_flag = bool_str(opts.get("ipv6", True))
    dns_ipv6 = bool_str(opts.get("prefer_ipv6", False))
    mitm_exclude = opts.get("apns_mitm_exclude", "*.push.apple.com")
    mod_name, mod_desc, _ = profile.module_meta("security", "stash")

    real_ip = dedup(
        [
            to_clash_policy_key(d)
            for d in dedup(
                cfg["lan_domains"]
                + cfg["bank_gov_domains"]
                + cfg["carrier_auth_domains"]
                + cfg["captive_domains"]
                + cfg["system_probe_and_time_domains"]
                + cfg["domestic_stun_domains"]
                + cfg.get("icloud_real_ip_domains", [])
            )
        ]
    )
    apns_proxy_domains = dedup(cfg.get("apns_proxy_dns_domains", []))
    system_domains = dedup(
        cfg["captive_domains"] + cfg["carrier_auth_domains"] + cfg["lan_domains"]
    )
    apple_local_domains = dedup(cfg.get("apple_local_dns_domains", []))

    policy_lines = []
    for d in apns_proxy_domains:
        policy_lines.append(
            f"    {yaml_scalar(to_clash_policy_key(d))}:\n{yaml_list(dns['proxy_doh'], indent=6, quote=False)}"
        )
    for d in system_domains:
        policy_lines.append(f"    {yaml_scalar(to_clash_policy_key(d))}: system")
    for d in apple_local_domains:
        policy_lines.append(
            f"    {yaml_scalar(to_clash_policy_key(d))}:\n{yaml_list(dns['cn_doh'], indent=6, quote=False)}"
        )

    quic_rules = [render_classical(r) for r in lowered_quic]

    return (
        f"{BANNER}\n"
        f"name: {yaml_scalar(mod_name)}\n"
        f"desc: {yaml_scalar(mod_desc)}\n\n"
        f"ipv6: {ipv6_flag}\n\n"
        "http:\n"
        "  mitm:\n"
        f"    - {yaml_scalar(f'-{mitm_exclude}')}\n\n"
        "dns:\n"
        "  enable: true\n"
        f"  ipv6: {dns_ipv6}\n"
        "  enhanced-mode: fake-ip\n"
        "  fake-ip-range: 198.18.0.1/16\n"
        "  follow-rule: true\n"
        "  default-nameserver: #!replace\n"
        f"{yaml_list(dns['bootstrap'], indent=4, quote=False)}\n"
        "  proxy-server-nameserver: #!replace\n"
        f"{yaml_list(dns['cn_doh'], indent=4, quote=False)}\n"
        "  nameserver: #!replace\n"
        f"{yaml_list(dns['cn_doh'], indent=4, quote=False)}\n"
        "  nameserver-policy:\n"
        + "\n".join(policy_lines)
        + "\n"
        "  fake-ip-filter:\n"
        f"{yaml_list(real_ip, indent=4, quote=True)}\n\n"
        "rules:\n"
        f"{yaml_list(quic_rules, indent=2, quote=True)}\n"
    )


def build_stash_apns_guard(
    cfg: dict, lowered_apns: list[LoweredRule], profile: ProfileConfig
) -> str:
    opts = cfg.get("options", {})
    policy = profile.policy("apns")
    safe_comment_policy = _single_line(policy)
    mitm_exclude = opts.get("apns_mitm_exclude", "*.push.apple.com")
    mod_name, mod_desc, _ = profile.module_meta("apns", "stash")

    rules = [render_classical(r) for r in lowered_apns]

    return (
        f"{APNS_BANNER}\n"
        f"# 独立挂载说明：兼容 Stash 3.x / 5.x，默认指向主配置「{safe_comment_policy}」独立 fallback 策略组；\n"
        f"# 若独立挂载至第三方机场配置（无该策略组），请将下方所有「{safe_comment_policy}」替换为 PROXY（或目标策略组名），避免找不到策略组导致覆写加载报错。\n"
        f"name: {yaml_scalar(mod_name)}\n"
        f"desc: {yaml_scalar(mod_desc)}\n\n"
        "http:\n"
        "  mitm:\n"
        f"    - {yaml_scalar(f'-{mitm_exclude}')}\n\n"
        "rules:\n"
        f"{yaml_list(rules, indent=2, quote=True)}\n"
    )


def build_surge(cfg: dict, profile: ProfileConfig) -> str:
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
    mod_name, mod_desc, _ = profile.module_meta("security", "surge")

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
        + cfg.get("icloud_real_ip_domains", [])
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
        f"#!name={_single_line(mod_name)}\n"
        f"#!desc={_single_line(mod_desc)}\n\n"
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


def build_surge_apns_guard(
    cfg: dict, lowered_apns: list[LoweredRule], profile: ProfileConfig
) -> str:
    opts = cfg.get("options", {})
    default_policy = _single_line(profile.policy("apns"))
    mitm_exclude = opts.get("apns_mitm_exclude", "*.push.apple.com")
    mod_name, mod_desc, _ = profile.module_meta("apns", "surge")

    rules = [
        render_classical(r, policy_override="{{{APNS_POLICY}}}") for r in lowered_apns
    ]

    return (
        f"{APNS_BANNER}\n"
        f"# 独立挂载说明：默认配合本仓库主配置使用「{default_policy}」独立 fallback 策略组；\n"
        "# 若独立挂载至第三方机场配置（无该策略组），请在 Surge 模块参数界面将 APNS_POLICY 改为 PROXY（或目标代理组名），避免加载报错。\n"
        f"#!name={_single_line(mod_name)}\n"
        f"#!desc={_single_line(mod_desc)}\n"
        f"#!arguments=APNS_POLICY:{default_policy}\n"
        f"#!arguments-desc=默认指向主配置「{default_policy}」策略组；独立挂载至第三方机场配置时，请在此参数改为 PROXY（或对应策略组名）\n\n"
        "[Rule]\n"
        + "\n".join(rules)
        + "\n\n"
        "[MITM]\n"
        f"hostname = %INSERT% -{mitm_exclude}\n"
    )


def build_shadowrocket(cfg: dict, profile: ProfileConfig) -> str:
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
    mod_name, mod_desc, _ = profile.module_meta("security", "shadowrocket")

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
        + cfg.get("icloud_real_ip_domains", [])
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
        f"#!name={_single_line(mod_name)}\n"
        f"#!desc={_single_line(mod_desc)}\n\n"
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


def build_shadowrocket_apns_guard(
    cfg: dict, lowered_apns: list[LoweredRule], profile: ProfileConfig
) -> str:
    opts = cfg.get("options", {})
    policy = _single_line(profile.policy("apns"))
    mitm_exclude = opts.get("apns_mitm_exclude", "*.push.apple.com")
    mod_name, mod_desc, _ = profile.module_meta("apns", "shadowrocket")

    rules = [render_classical(r) for r in lowered_apns]

    return (
        f"{APNS_BANNER}\n"
        f"# 独立挂载说明：默认配合本仓库主配置使用「{policy}」独立 fallback 策略组；\n"
        f"# 若独立挂载至第三方机场配置（无该策略组），请将下方所有「{policy}」替换为 PROXY（或目标代理组名），避免找不到策略组导致加载报错。\n"
        f"#!name={_single_line(mod_name)}\n"
        f"#!desc={_single_line(mod_desc)}\n\n"
        "[Rule]\n"
        + "\n".join(rules)
        + "\n\n"
        "[MITM]\n"
        f"hostname = %INSERT% -{mitm_exclude}\n"
    )


def build_private_relay_pure_list(pure_ir: list[RuleIR]) -> str:
    """渲染无策略名的 iCloud 私密转送纯规则集（供跨端 rule-set / Mihomo .mrs 复用）。"""
    lines = [
        PRIVATE_RELAY_BANNER,
        "# iCloud Private Relay enable-only pure ruleset (zero policy name, 1 region probe + 6 relay endpoints).",
        "# Route to an overseas proxy group (e.g. US) to enable double-hop Private Relay; never REJECT mask* domains.",
    ]
    for r in pure_ir:
        lines.append(f"{r.rule_type.value},{r.value}")
    return "\n".join(lines) + "\n"


def build_egern_private_relay_guard(
    lowered_pr: list[LoweredRule], default_policy: str, profile: ProfileConfig
) -> str:
    safe_comment_policy = _single_line(default_policy)
    mod_name, mod_desc, mod_author = profile.module_meta("private_relay", "egern")
    compat_desc = (
        f"默认指向主配置「{default_policy}」策略组；"
        "独立挂载至第三方机场配置时请改为目标海外节点/策略组名（如 PROXY）"
    )

    rule_blocks = [
        render_egern_yaml(
            r,
            policy_override=(
                None if r.policy == "REJECT" else "{{{PRIVATE_RELAY_POLICY}}}"
            ),
            indent=2,
        )
        for r in lowered_pr
    ]

    return (
        f"{PRIVATE_RELAY_BANNER}\n"
        f"# 可选模块（仅 enable 双跳启用模式，未挂载时零副作用）：默认指向主配置「{safe_comment_policy}」策略组；\n"
        "# 若独立挂载至第三方机场配置（无该策略组），请在 Egern 模块参数 compat_arguments 中修改 PRIVATE_RELAY_POLICY。\n"
        "# 顶部已内置 mask.icloud.com UDP:443 拒连规则以强制快速回退 HTTP/2（mask-h2），绝不阻断 TCP。\n"
        f"name: {yaml_scalar(mod_name)}\n"
        f"description: {yaml_scalar(mod_desc)}\n"
        f"author: {yaml_scalar(mod_author)}\n"
        "compat_arguments:\n"
        f"  PRIVATE_RELAY_POLICY: {yaml_scalar(default_policy)}\n"
        f"compat_arguments_desc: {yaml_scalar(compat_desc)}\n\n"
        "rules:\n"
        + "\n".join(rule_blocks)
        + "\n"
    )


def build_surge_private_relay_guard(
    lowered_pr: list[LoweredRule], default_policy: str, profile: ProfileConfig
) -> str:
    safe_policy = _single_line(default_policy)
    mod_name, mod_desc, _ = profile.module_meta("private_relay", "surge")
    rules = [
        render_classical(r, policy_override="{{{PRIVATE_RELAY_POLICY}}}")
        for r in lowered_pr
    ]

    return (
        f"{PRIVATE_RELAY_BANNER}\n"
        f"# 可选模块（仅 enable 双跳启用模式，未挂载时零副作用）：默认指向主配置「{safe_policy}」策略组；\n"
        "# 若独立挂载至第三方机场配置（无该策略组），请在 Surge 模块参数界面修改 PRIVATE_RELAY_POLICY。\n"
        "# QUIC 快速回退 HTTP/2 依赖宿主 security-base.sgmodule 中的 block-quic = all-proxy。\n"
        f"#!name={_single_line(mod_name)}\n"
        f"#!desc={_single_line(mod_desc)}\n"
        f"#!arguments=PRIVATE_RELAY_POLICY:{safe_policy}\n"
        f"#!arguments-desc=默认指向主配置「{safe_policy}」策略组；独立挂载至第三方机场配置时请改为目标海外策略组名\n\n"
        "[Rule]\n"
        + "\n".join(rules)
        + "\n"
    )


def build_stash_private_relay_guard(
    lowered_pr: list[LoweredRule], default_policy: str, profile: ProfileConfig
) -> str:
    safe_policy = _single_line(default_policy)
    mod_name, mod_desc, _ = profile.module_meta("private_relay", "stash")
    rules = [render_classical(r) for r in lowered_pr]

    return (
        f"{PRIVATE_RELAY_BANNER}\n"
        f"# 可选模块（仅 enable 双跳启用模式，未挂载时零副作用）：兼容 Stash 3.x / 5.x，默认指向主配置「{safe_policy}」策略组；\n"
        f"# 若独立挂载至第三方机场配置（无该策略组），请将下方所有「{safe_policy}」替换为目标海外策略组名（如 PROXY）。\n"
        "# QUIC 快速回退 HTTP/2 依赖宿主 security-base.stoverride 中的非国内 UDP:443 拦截规则。\n"
        f"name: {yaml_scalar(mod_name)}\n"
        f"desc: {yaml_scalar(mod_desc)}\n\n"
        "rules:\n"
        f"{yaml_list(rules, indent=2, quote=True)}\n"
    )


def build_shadowrocket_private_relay_guard(
    lowered_pr: list[LoweredRule], default_policy: str, profile: ProfileConfig
) -> str:
    safe_policy = _single_line(default_policy)
    mod_name, mod_desc, _ = profile.module_meta("private_relay", "shadowrocket")
    # 红线保护：Shadowrocket 模块严禁混入 AND 规则，仅允许纯 DOMAIN 条目
    if any(r.rule_type != RuleType.DOMAIN for r in lowered_pr):
        raise ValueError("红线违规：Shadowrocket private-relay-guard 仅允许纯 DOMAIN 规则，严禁写入 AND 规则")
    rules = [render_classical(r) for r in lowered_pr]

    return (
        f"{PRIVATE_RELAY_BANNER}\n"
        f"# 可选模块（仅 enable 双跳启用模式，未挂载时零副作用）：默认指向主配置「{safe_policy}」策略组；\n"
        f"# 若独立挂载至第三方机场配置（无该策略组），请将下方所有「{safe_policy}」替换为目标海外策略组名（如 PROXY）。\n"
        "# 仅含 7 条纯 DOMAIN 规则（零 AND 规则），QUIC 快速回退 HTTP/2 依赖宿主 security-base.module 中的 block-quic = all-proxy。\n"
        f"#!name={_single_line(mod_name)}\n"
        f"#!desc={_single_line(mod_desc)}\n\n"
        "[Rule]\n"
        + "\n".join(rules)
        + "\n"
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
            f"塔台模板中缺少同步锚点:\n  {start_marker}\n  {end_marker}"
        )
    return pattern.sub(lambda m: f"{m.group(1)}{block}{m.group(3)}", content, count=1)


def render_synced_tower_ini(
    rendered_tower_base: str,
    lowered_apns: list[LoweredRule],
    lowered_direct: list[LoweredRule],
    lowered_extra_proxy: list[LoweredRule] = (),
    *,
    tmpl_text: str | None = None,
    profile: ProfileConfig | None = None,
    upstream_mode: str | None = None,
    upstream_cdn: str | None = None,
    bundle_ref: str | None = None,
) -> str:
    apns_block = "\n".join(render_subconverter_ruleset(r) for r in lowered_apns)
    updated = replace_sync_block(
        rendered_tower_base, APNS_START_MARKER, APNS_END_MARKER, apns_block
    )

    bank_block = "\n".join(render_subconverter_ruleset(r) for r in lowered_direct)
    updated = replace_sync_block(
        updated, TOWER_START_MARKER, TOWER_END_MARKER, bank_block
    )

    if lowered_extra_proxy:
        extra_block = (
            "; 10b. 个人附加代理规则（由 profile.yaml extensions.extra_proxy_files 注入）\n"
            + "\n".join(render_subconverter_ruleset(r) for r in lowered_extra_proxy)
            + "\n\n"
        )
        m_tier4 = re.search(r"^[;#][^\r\n]*@tier:4\b", updated, re.MULTILINE)
        if m_tier4:
            pos = m_tier4.start()
            updated = updated[:pos] + extra_block + updated[pos:]
        else:
            tier4_anchor = "; ==================== 第 4 级"
            if tier4_anchor in updated:
                updated = updated.replace(tier4_anchor, extra_block + tier4_anchor, 1)
            else:
                updated = updated.rstrip("\n") + "\n\n" + extra_block

    if profile is not None and tmpl_text is not None:
        updated, _ = rewrite_tower_upstreams(
            updated,
            tmpl_text,
            profile,
            mode=upstream_mode,
            cdn=upstream_cdn,
            release_ref=bundle_ref,
        )

    return updated


def rewrite_self_raw_urls(
    content: str,
    release_ref: str | None,
    *,
    profile: ProfileConfig | None = None,
) -> tuple[str, int]:
    """仅重写指向当前 Profile 仓库自身的 GitHub Raw URL 分支段（绝不误改第三方源）。"""
    if not release_ref:
        return content, 0
    if profile is None:
        profile, _ = load_profile(DEFAULT_PROFILE_FILE, raise_on_error=True)
    assert profile is not None
    return profile.rewrite_self_raw_urls(content, release_ref)


def build_mrs_rule_sets(result: dict[str, Any]) -> dict[str, list[RuleIR]]:
    """从统一 IR 按本地模块语义组装 Mihomo .mrs 分桶输入集合。"""
    cfg = result["cfg"]
    profile: ProfileConfig = result["profile"]
    direct_policy = profile.policy("direct")

    apns_group: list[RuleIR] = list(result["apns_pure_ir"]) + [result["apns_5223_ir"]]

    security_direct: list[RuleIR] = list(result["synced_direct_ir"])
    private_cidrs = dedup(
        cfg.get("desktop_tun_bypass", {}).get("route_exclude_cidrs", cfg["lan_cidrs"])
    )
    for cidr in private_cidrs:
        rt = RuleType.IP_CIDR6 if ":" in cidr else RuleType.IP_CIDR
        security_direct.append(
            RuleIR(
                rule_type=rt,
                value=cidr,
                policy=direct_policy,
                options=("no-resolve",),
                loc=SourceLoc("source/security-source.yaml", 190, "security-source", 5),
            )
        )
    security_direct.extend(result["desktop_process_ir"])

    return {
        "apns": apns_group,
        "security-direct": security_direct,
        "private-relay": list(result["private_relay_pure_ir"]),
    }


def collect_artifact_metadata(
    profile: ProfileConfig,
    *,
    root: Path = ROOT,
) -> dict[str, Any]:
    """返回结构化产物与分桶元数据（供 render_readme.py 直接消费，禁止用正则猜文件）。"""
    result = compile_pipeline(profile=profile, root=root)
    diags: list[Diagnostic] = result["diagnostics"]
    errors = [d for d in diags if d.level == "ERROR"]
    if errors:
        msg = "; ".join(f"{d.code} {d.loc.file}:{d.loc.line} - {d.message}" for d in errors)
        raise RuntimeError(f"编译校验失败，无法收集产物元数据: {msg}")

    lowered = result["lowered"]
    pr_extra = 1 if result["private_relay_egern_udp443_ir"] is not None else 0
    ir_rule_count = (
        len(result["tower_inline_ir"])
        + len(result["desktop_process_ir"])
        + len(result["private_relay_pure_ir"])
        + pr_extra
        + 2
    )
    pr_policy = result["private_relay_policy"]

    client_file_specs: dict[str, list[dict[str, Any]]] = {
        "egern": [
            {
                "path": "modules/egern/security-base.yaml",
                "role": "安全底座（DNS / 防白屏 / MITM 排除）",
                "rule_count": None,
            },
            {
                "path": "modules/egern/apns-guard.yaml",
                "role": "APNs 守卫（置顶 + 5223 补漏 + compat_arguments）",
                "rule_count": len(lowered["egern"]["apns"]),
            },
            {
                "path": "modules/egern/private-relay-guard.yaml",
                "role": "可选：iCloud 私密转送双跳守卫（UDP:443 拒连回退 + compat_arguments）",
                "rule_count": len(lowered["egern"]["private_relay"]),
                "import_note": f"可选双跳启用模块（未挂载零副作用），默认指向 `{pr_policy}`；内置 mask.icloud.com UDP:443 拒连回退 HTTP/2",
            },
        ],
        "mihomo": [
            {
                "path": "modules/mihomo/security-override.yaml",
                "role": "安全底座（零泄露 DNS + 非 CN QUIC 拦截）",
                "rule_count": len(lowered["mihomo"]["quic"]),
            },
            {
                "path": "modules/mihomo/apns-guard.yaml",
                "role": "APNs 守卫（+rules 前置 + 5223 补漏）",
                "rule_count": len(lowered["mihomo"]["apns"]),
            },
        ],
        "mihomo_desktop": [
            {
                "path": "modules/mihomo/desktop-override.js",
                "role": "桌面全局扩展（DNS + APNs + QUIC + TUN 旁路 + 进程直连）",
                "rule_count": (
                    len(lowered["mihomo_desktop"]["apns"])
                    + len(lowered["mihomo_desktop"]["quic"])
                    + len(lowered["mihomo_desktop"]["process"])
                ),
            },
        ],
        "stash": [
            {
                "path": "modules/stash/security-base.stoverride",
                "role": "安全底座（DNS + 非 CN QUIC 拦截 + MITM 排除）",
                "rule_count": len(lowered["stash"]["quic"]),
            },
            {
                "path": "modules/stash/apns-guard.stoverride",
                "role": "APNs 守卫（置顶 + 5223 补漏 + MITM 排除）",
                "rule_count": len(lowered["stash"]["apns"]),
            },
            {
                "path": "modules/stash/private-relay-guard.stoverride",
                "role": "可选：iCloud 私密转送双跳守卫（仅 enable 模式）",
                "rule_count": len(lowered["stash"]["private_relay"]),
                "import_note": f"可选双跳启用模块（未挂载零副作用），默认指向 `{pr_policy}`；QUIC 回退依赖 security-base.stoverride",
            },
        ],
        "surge": [
            {
                "path": "modules/surge/security-base.sgmodule",
                "role": "安全底座（DNS / QUIC / 全网与 APNs 接管）",
                "rule_count": None,
            },
            {
                "path": "modules/surge/apns-guard.sgmodule",
                "role": "APNs 守卫（#!arguments + 5223 补漏）",
                "rule_count": len(lowered["surge"]["apns"]),
            },
            {
                "path": "modules/surge/private-relay-guard.sgmodule",
                "role": "可选：iCloud 私密转送双跳守卫（#!arguments 参数化）",
                "rule_count": len(lowered["surge"]["private_relay"]),
                "import_note": f"可选双跳启用模块（未挂载零副作用），默认指向 `{pr_policy}`；QUIC 回退依赖 block-quic = all-proxy",
            },
        ],
        "shadowrocket": [
            {
                "path": "modules/shadowrocket/security-base.module",
                "role": "安全底座（DNS / QUIC / 隧道参数与防白屏）",
                "rule_count": None,
            },
            {
                "path": "modules/shadowrocket/apns-guard.module",
                "role": "APNs 守卫（置顶 + 5223 补漏 + MITM 排除）",
                "rule_count": len(lowered["shadowrocket"]["apns"]),
            },
            {
                "path": "modules/shadowrocket/private-relay-guard.module",
                "role": "可选：iCloud 私密转送双跳守卫（纯 DOMAIN 零 AND）",
                "rule_count": len(lowered["shadowrocket"]["private_relay"]),
                "import_note": f"可选双跳启用模块（未挂载零副作用），默认指向 `{pr_policy}`；QUIC 回退依赖 block-quic = all-proxy",
            },
        ],
    }

    core_artifacts = [
        {
            "label": "塔台 / Subconverter 主模板",
            "path": "subconverter/tower-main.ini",
            "role": f"5 级分流主模板（含独立 `{profile.policy('apns')}` fallback 组，上游模式 `{profile.upstream.mode}` / `{profile.upstream.cdn}`）",
            "rule_count": len(result["tower_inline_ir"]),
            "subscribe_url": profile.repo.raw_url("subconverter/tower-main.ini"),
            "jsdelivr_url": profile.repo.jsdelivr_url("subconverter/tower-main.ini"),
            "import_note": "供塔台 / Subconverter 拉取导出各端完整主配置",
        },
        {
            "label": "单一 APNs 纯规则源",
            "path": "rules/apns.list",
            "role": "全端复用无策略名纯规则源（域名 + 5 段 Push CIDR）",
            "rule_count": len(result["apns_pure_ir"]),
            "subscribe_url": profile.repo.raw_url("rules/apns.list"),
            "jsdelivr_url": profile.repo.jsdelivr_url("rules/apns.list"),
            "import_note": "可独立作为 rule-set 引用；5223 补漏由各端 apns-guard 注入",
        },
        {
            "label": "iCloud 私密转送纯规则源",
            "path": "rulesets/private-relay.list",
            "role": "可选双跳启用无策略名纯规则源（1 地区探测域 + 6 中继端点，仅 enable）",
            "rule_count": len(result["private_relay_pure_ir"]),
            "subscribe_url": profile.repo.raw_url("rulesets/private-relay.list"),
            "jsdelivr_url": profile.repo.jsdelivr_url("rulesets/private-relay.list"),
            "import_note": f"可选独立挂载（如 Mihomo / 第三方 rule-set），指向 `{pr_policy}` 等海外组启用双跳；严禁对 mask* 写 REJECT",
        },
    ]

    client_artifacts: list[dict[str, Any]] = []
    for target in profile.targets:
        files = []
        for spec in client_file_specs.get(target.id, []):
            files.append(
                {
                    **spec,
                    "subscribe_url": profile.repo.raw_url(spec["path"]),
                }
            )
        client_artifacts.append(
            {
                "id": target.id,
                "label": target.label,
                "import_note": target.import_note,
                "files": files,
            }
        )

    mrs_rule_sets = build_mrs_rule_sets(result)
    mrs_artifacts: list[dict[str, Any]] = []
    mrs_usage_notes = {
        ("apns", "domain"): f"指向 `{profile.policy('apns')}`；5223 复合补漏仍由 `apns-guard.yaml` 承接",
        ("apns", "ipcidr"): f"指向 `{profile.policy('apns')}`，务必搭配 `no-resolve`；残余 `AND` 规则由守卫模块承接",
        ("security-direct", "domain"): f"指向 `{profile.policy('direct')}`（银行/政务/一键登录/高敏直连域）",
        ("security-direct", "ipcidr"): f"指向 `{profile.policy('direct')}`，务必搭配 `no-resolve`；桌面进程规则由 `desktop-override.js` 承接",
        ("private-relay", "domain"): f"可选：指向 `{pr_policy}` 启用 iCloud 私密转送双跳（不注入桌面覆写，严禁改写为 REJECT）",
    }
    for group_name, rules in mrs_rule_sets.items():
        buckets = bucket_rules_for_mrs(rules)
        skipped_types = sorted({r.rule_type.value for r in buckets.skipped})
        if buckets.domain:
            rel_mrs = f"mrs/{group_name}-domain.mrs"
            mrs_artifacts.append(
                {
                    "path": rel_mrs,
                    "group": group_name,
                    "behavior": "domain",
                    "rule_count": len(buckets.domain),
                    "skipped_count": len(buckets.skipped),
                    "skipped_types": skipped_types,
                    "release_url": profile.repo.raw_url(rel_mrs, ref="release"),
                    "jsdelivr_release_url": profile.repo.jsdelivr_url(
                        rel_mrs, ref="release"
                    ),
                    "usage_note": mrs_usage_notes.get((group_name, "domain"), ""),
                }
            )
        if buckets.ipcidr:
            rel_mrs = f"mrs/{group_name}-ipcidr.mrs"
            mrs_artifacts.append(
                {
                    "path": rel_mrs,
                    "group": group_name,
                    "behavior": "ipcidr",
                    "rule_count": len(buckets.ipcidr),
                    "skipped_count": len(buckets.skipped),
                    "skipped_types": skipped_types,
                    "release_url": profile.repo.raw_url(rel_mrs, ref="release"),
                    "jsdelivr_release_url": profile.repo.jsdelivr_url(
                        rel_mrs, ref="release"
                    ),
                    "usage_note": mrs_usage_notes.get((group_name, "ipcidr"), ""),
                }
            )

    upstream_buckets_meta: list[dict[str, Any]] = []
    for b in result["upstream_buckets"]:
        upstream_buckets_meta.append(
            {
                "bucket_id": b.bucket_id,
                "filename": b.filename,
                "path": b.rel_path(profile.upstream.ruleset_dir),
                "tier": b.tier,
                "policy_key": b.policy_key,
                "policy_name": profile.policies.get(b.policy_key, b.policy_key),
                "source_count": len(b.source_urls),
                "source_labels": list(b.source_labels),
                "source_urls": list(b.source_urls),
                "release_url": resolve_bucket_url(b, profile),
                "raw_release_url": resolve_bucket_url(b, profile, cdn="raw"),
                "jsdelivr_release_url": resolve_bucket_url(b, profile, cdn="jsdelivr"),
            }
        )

    derived_dns_rel = f"{profile.upstream.ruleset_dir}/{DERIVED_DIRECT_DNS_FILENAME}"
    derived_rulesets_meta = [
        {
            "bucket_id": DERIVED_DIRECT_DNS_FILENAME.removesuffix(".list"),
            "filename": DERIVED_DIRECT_DNS_FILENAME,
            "path": derived_dns_rel,
            "tier": 5,
            "policy_key": "direct",
            "policy_name": "cn_doh（Egern DNS）",
            "source_labels": ["derived:tier5-direct.list（纯 DOMAIN / DOMAIN-SUFFIX）"],
            "release_url": profile.repo.asset_url(
                derived_dns_rel,
                ref=profile.upstream.release_ref,
                cdn=profile.upstream.cdn,
            ),
        }
    ]

    return {
        "repo_slug": profile.repo.slug,
        "subscribe_ref": profile.repo.subscribe_ref,
        "ir_rule_count": ir_rule_count,
        "target_count": len(profile.targets),
        "module_count": sum(len(c["files"]) for c in client_artifacts),
        "upstream_mode": profile.upstream.mode,
        "upstream_cdn": profile.upstream.cdn,
        "upstream_release_ref": profile.upstream.release_ref,
        "upstream_ruleset_dir": profile.upstream.ruleset_dir,
        "upstream_original_count": sum(
            len(b.source_urls) for b in result["upstream_buckets"]
        ),
        "upstream_bucket_count": len(upstream_buckets_meta),
        "tower_jsdelivr_url": profile.repo.jsdelivr_url("subconverter/tower-main.ini"),
        "core_artifacts": core_artifacts,
        "client_artifacts": client_artifacts,
        "mrs_artifacts": mrs_artifacts,
        "upstream_buckets": upstream_buckets_meta,
        "derived_rulesets": derived_rulesets_meta,
    }


def _git_head_sha(root: Path = ROOT) -> str:
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "HEAD"],
            cwd=root,
            text=True,
            encoding="utf-8",
            errors="replace",
            stderr=subprocess.DEVNULL,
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
    if rel_posix.startswith("rulesets/"):
        if Path(rel_posix).name in STATIC_RULESET_FILENAMES:
            return "ruleset"
        return "bundled_ruleset"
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
    bundle_meta_path: Path | None = None,
) -> Path:
    """扫描 dist_dir 中全部发布产物（排除隐藏目录与 manifest.json 自身）生成 manifest.json。"""
    mrs_targets: dict[str, dict[str, Any]] = {}
    if mrs_meta_path and mrs_meta_path.exists():
        meta_doc = json.loads(mrs_meta_path.read_text(encoding="utf-8"))
        mrs_targets = meta_doc.get("mrs_targets", {})

    bundle_buckets: dict[str, dict[str, Any]] = {}
    if bundle_meta_path and bundle_meta_path.exists():
        b_doc = json.loads(bundle_meta_path.read_text(encoding="utf-8"))
        bundle_buckets = b_doc.get("buckets", {})

    artifacts: list[dict[str, Any]] = []
    for file_path in sorted(dist_dir.rglob("*")):
        if not file_path.is_file():
            continue
        rel = file_path.relative_to(dist_dir)
        if any(part.startswith(".") for part in rel.parts) or rel.as_posix() == "manifest.json":
            continue
        rel_posix = rel.as_posix()
        category = _artifact_category(rel_posix)
        entry: dict[str, Any] = {
            "path": rel_posix,
            "category": category,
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
        elif category == "bundled_ruleset":
            fname = file_path.name
            bmeta = bundle_buckets.get(fname, {})
            if "tier" in bmeta:
                entry["tier"] = bmeta["tier"]
            if "rule_count" in bmeta:
                entry["rule_count"] = bmeta["rule_count"]
            if "sources" in bmeta:
                entry["sources"] = bmeta["sources"]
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


def finalize_manifest(
    dist_dir: Path,
    *,
    mrs_meta_path: Path | None = None,
    bundle_meta_path: Path | None = None,
) -> Path:
    """在 .mrs 与 rulesets/*.list 编译完成后刷新 dist/manifest.json，补全字节大小、条数与 sha256。"""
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
    bundle_candidate = bundle_meta_path or (dist_dir / ".bundle-meta.json")
    return write_manifest(
        dist_dir,
        release_ref=existing.get("release_ref"),
        rule_counts=existing_rule_counts,
        self_raw_rewrites=int(existing.get("self_raw_url_rewrites", 0)),
        mrs_meta_path=meta_candidate if meta_candidate.exists() else None,
        bundle_meta_path=bundle_candidate if bundle_candidate.exists() else None,
    )


def render_mihomo_smoke_config(profile: ProfileConfig) -> str:
    """按当前生效的 ProfileConfig 无特判动态渲染 Mihomo 真内核语法冒烟配置（F-05：不再掩盖保留字或重名冲突）。"""
    apns_p = profile.policy("apns")
    proxy_p = profile.policy("proxy")
    direct_p = profile.policy("direct")
    final_p = profile.policy("final")

    proxy_groups: list[dict[str, Any]] = [
        {
            "name": apns_p,
            "type": "fallback",
            "proxies": ["dummy-apns-node"],
            "url": "http://www.gstatic.com/generate_204",
            "interval": 600,
            "timeout": 5000,
        },
        {
            "name": proxy_p,
            "type": "select",
            "proxies": ["dummy-apns-node", "DIRECT"],
        },
        {
            "name": direct_p,
            "type": "select",
            "proxies": ["DIRECT", proxy_p],
        },
        {
            "name": final_p,
            "type": "select",
            "proxies": [proxy_p, direct_p, "dummy-apns-node"],
        },
    ]

    doc: dict[str, Any] = {
        "mixed-port": 7890,
        "allow-lan": False,
        "mode": "rule",
        "ipv6": True,
        "log-level": "warning",
        "proxies": [
            {
                "name": "dummy-apns-node",
                "type": "socks5",
                "server": "127.0.0.1",
                "port": 1080,
                "udp": True,
            }
        ],
        "proxy-groups": proxy_groups,
        "rule-providers": {
            "apns-pure": {
                "type": "file",
                "behavior": "classical",
                "format": "text",
                "path": "./rules/apns.list",
            },
            "apns-domain-mrs": {
                "type": "file",
                "behavior": "domain",
                "format": "mrs",
                "path": "./mrs/apns-domain.mrs",
            },
            "apns-ipcidr-mrs": {
                "type": "file",
                "behavior": "ipcidr",
                "format": "mrs",
                "path": "./mrs/apns-ipcidr.mrs",
            },
            "security-direct-domain-mrs": {
                "type": "file",
                "behavior": "domain",
                "format": "mrs",
                "path": "./mrs/security-direct-domain.mrs",
            },
            "security-direct-ipcidr-mrs": {
                "type": "file",
                "behavior": "ipcidr",
                "format": "mrs",
                "path": "./mrs/security-direct-ipcidr.mrs",
            },
            "private-relay-domain-mrs": {
                "type": "file",
                "behavior": "domain",
                "format": "mrs",
                "path": "./mrs/private-relay-domain.mrs",
            },
        },
        "rules": [
            f"RULE-SET,apns-pure,{apns_p}",
            f"RULE-SET,apns-domain-mrs,{apns_p}",
            f"RULE-SET,apns-ipcidr-mrs,{apns_p},no-resolve",
            f"AND,((IP-CIDR,17.0.0.0/8,no-resolve),(DST-PORT,5223)),{apns_p}",
            f"RULE-SET,private-relay-domain-mrs,{proxy_p}",
            f"RULE-SET,security-direct-domain-mrs,{direct_p}",
            f"RULE-SET,security-direct-ipcidr-mrs,{direct_p},no-resolve",
            f"DOMAIN-SUFFIX,openai.com,{proxy_p}",
            "PROCESS-NAME,obs64.exe,DIRECT",
            f"MATCH,{final_p}",
        ],
    }

    header = (
        "# 极简 Mihomo 真内核语法冒烟配置（由 ProfileConfig 无特判动态渲染，供 mihomo -d <home> -t -f 校验）\n"
    )
    return header + yaml.safe_dump(doc, allow_unicode=True, sort_keys=False)


def render_mihomo_airport_smoke_config(
    profile: ProfileConfig,
    *,
    node_names: list[str] | None = None,
    tmpl_path: Path = TOWER_TMPL_FILE,
    root: Path = ROOT,
) -> str:
    """F-10: 将全部 32 个 custom_proxy_group= 展开到最小纯机场单节点订阅，供 Mihomo 真内核验证零空组与无环兜底。"""
    nodes = list(node_names) if node_names is not None else ["Airport-Generic-01"]
    rendered_base, tmpl_diags = render_tower_template(
        profile, tmpl_path=tmpl_path, root=root
    )
    if tmpl_diags:
        raise RuntimeError(
            f"渲染塔台模板失败: {'; '.join(d.message for d in tmpl_diags)}"
        )
    group_diags = validate_custom_proxy_groups(rendered_base)
    if group_diags:
        raise RuntimeError(
            f"策略组拓扑校验失败: {'; '.join(d.message for d in group_diags)}"
        )

    proxy_groups = expand_custom_proxy_groups_to_mihomo(rendered_base, nodes)
    empty_groups = [g["name"] for g in proxy_groups if not g.get("proxies")]
    if empty_groups:
        raise RuntimeError(
            f"纯机场最小节点展开检出空策略组: {', '.join(empty_groups)}"
        )

    proxies = [
        {
            "name": name,
            "type": "socks5",
            "server": "127.0.0.1",
            "port": 1080 + idx,
            "udp": True,
        }
        for idx, name in enumerate(nodes)
    ]

    apns_p = profile.policy("apns")
    proxy_p = profile.policy("proxy")
    direct_p = profile.policy("direct")
    final_p = profile.policy("final")
    ai_p = profile.policy("ai")
    finance_p = profile.policy("finance")

    doc: dict[str, Any] = {
        "mixed-port": 7890,
        "allow-lan": False,
        "mode": "rule",
        "ipv6": True,
        "log-level": "warning",
        "proxies": proxies,
        "proxy-groups": proxy_groups,
        "rule-providers": {
            "apns-pure": {
                "type": "file",
                "behavior": "classical",
                "format": "text",
                "path": "./rules/apns.list",
            },
            "private-relay-domain-mrs": {
                "type": "file",
                "behavior": "domain",
                "format": "mrs",
                "path": "./mrs/private-relay-domain.mrs",
            },
        },
        "rules": [
            f"RULE-SET,apns-pure,{apns_p}",
            f"RULE-SET,private-relay-domain-mrs,{profile.policy('region_us')}",
            f"DOMAIN-SUFFIX,openai.com,{ai_p}",
            f"DOMAIN-SUFFIX,paypal.com,{finance_p}",
            f"DOMAIN-SUFFIX,icbc.com.cn,{direct_p}",
            f"DOMAIN-SUFFIX,google.com,{proxy_p}",
            f"MATCH,{final_p}",
        ],
    }

    header = (
        "# F-10 纯机场缺地区/无自建最小节点全 32 组真内核冒烟配置（供 mihomo -d <home> -t -f 校验）\n"
    )
    return header + yaml.safe_dump(doc, allow_unicode=True, sort_keys=False)


def verify_dist_directory(
    dist_dir: Path,
    *,
    profile: ProfileConfig,
    expected_sha: str | None = None,
    expect_bundled_upstreams: bool = False,
    expect_mrs: bool = True,
    root: Path = ROOT,
) -> list[str]:
    """F-12: 基于 SSOT 元数据动态校验 dist/ 全部 YAML、INI、manifest.json 完整性（零手写魔法数字）。"""
    errors: list[str] = []
    if not dist_dir.is_dir():
        return [f"dist 目录不存在: {dist_dir}"]

    # 1. 动态扫描并解析仓库真源/测试 YAML 与 dist/ 内全部 YAML/stoverride
    yaml_targets: list[Path] = [
        root / "profile.yaml",
        *sorted((root / "source").glob("*.yaml")),
        *sorted((root / "tests").rglob("*.yaml")),
        *sorted(dist_dir.rglob("*.yaml")),
        *sorted(dist_dir.rglob("*.yml")),
        *sorted(dist_dir.rglob("*.stoverride")),
    ]
    seen_yaml: set[Path] = set()
    for yf in yaml_targets:
        if not yf.is_file() or yf in seen_yaml:
            continue
        seen_yaml.add(yf)
        try:
            with yf.open("r", encoding="utf-8") as fh:
                yaml.safe_load(fh)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"YAML 解析失败 {yf}: {exc}")

    # 2. 基于 SSOT 推导完整期望产物集合并与 manifest.json 做精确集合比对
    manifest_path = dist_dir / "manifest.json"
    if not manifest_path.is_file():
        errors.append(f"缺少 manifest.json: {manifest_path}")
        return errors

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if expected_sha and manifest.get("source_commit") != expected_sha:
        errors.append(
            f"manifest.source_commit 不一致: {manifest.get('source_commit')} != {expected_sha}"
        )

    meta = collect_artifact_metadata(profile, root=root)
    expected_paths: set[str] = set()
    for core in meta["core_artifacts"]:
        expected_paths.add(core["path"])
    for client in meta["client_artifacts"]:
        for f_spec in client["files"]:
            expected_paths.add(f_spec["path"])
    if expect_mrs:
        for mrs in meta["mrs_artifacts"]:
            expected_paths.add(mrs["path"])

    expected_bundled: set[str] = set()
    if expect_bundled_upstreams:
        tmpl_text = (root / "subconverter" / "tower-main.ini.tmpl").read_text(
            encoding="utf-8"
        )
        expected_bundled = expected_bundled_ruleset_paths(
            tmpl_text, profile.upstream.ruleset_dir
        )
        expected_paths.update(expected_bundled)

    artifacts = manifest.get("artifacts", [])
    actual_paths = {a["path"] for a in artifacts}
    if any(p.startswith(".") or "/." in p for p in actual_paths):
        errors.append("manifest.json 包含隐藏文件路径")

    missing = sorted(expected_paths - actual_paths)
    extra = sorted(actual_paths - expected_paths)
    if missing:
        errors.append(f"manifest.json 缺少预期产物: {missing}")
    if extra:
        errors.append(f"manifest.json 包含未预期产物: {extra}")

    for item in artifacts:
        rel_p = item["path"]
        disk_f = dist_dir / rel_p
        if not disk_f.is_file():
            errors.append(f"manifest 记录的产物文件缺失: {rel_p}")
            continue
        actual_size = disk_f.stat().st_size
        if actual_size <= 0 or actual_size != item.get("bytes"):
            errors.append(
                f"产物字节数异常 {rel_p}: disk={actual_size}, manifest={item.get('bytes')}"
            )
        actual_sha = _file_sha256(disk_f)
        if actual_sha != item.get("sha256"):
            errors.append(f"产物 SHA-256 与 manifest 不一致: {rel_p}")
        if item.get("category") == "bundled_ruleset" and item.get("rule_count", 0) <= 0:
            errors.append(f"聚合规则桶 rule_count 异常: {rel_p}")

    if expect_bundled_upstreams:
        bundled_actual = {
            a["path"] for a in artifacts if a.get("category") == "bundled_ruleset"
        }
        if bundled_actual != expected_bundled:
            errors.append(
                f"bundled_ruleset 集合不一致: expected={sorted(expected_bundled)}, "
                f"actual={sorted(bundled_actual)}"
            )

    # 3. 校验 dist/subconverter/tower-main.ini 同步锚点及关键安全不变量
    ini_path = dist_dir / "subconverter" / "tower-main.ini"
    if ini_path.is_file():
        ini_txt = ini_path.read_text(encoding="utf-8")
        for marker in (
            APNS_START_MARKER,
            APNS_END_MARKER,
            TOWER_START_MARKER,
            TOWER_END_MARKER,
        ):
            if marker not in ini_txt:
                errors.append(f"dist/subconverter/tower-main.ini 缺少同步锚点: {marker}")

    egern_base = dist_dir / "modules" / "egern" / "security-base.yaml"
    if egern_base.is_file() and "ruleset.skk.moe" in egern_base.read_text(encoding="utf-8"):
        errors.append("dist/modules/egern/security-base.yaml 残留第三方 ruleset.skk.moe 硬编码")

    desktop_js = dist_dir / "modules" / "mihomo" / "desktop-override.js"
    if desktop_js.is_file():
        js_txt = desktop_js.read_text(encoding="utf-8")
        if "mask.icloud.com" in js_txt or "gspe1-ssl.ls.apple.com" in js_txt:
            errors.append("dist/modules/mihomo/desktop-override.js 不得注入 private-relay 规则")

    return errors


def format_diagnostic(diag: Diagnostic, *, github_actions: bool) -> str:
    related = (
        f" (related: {diag.related_loc.file}:{diag.related_loc.line})"
        if diag.related_loc is not None
        else ""
    )
    if github_actions:
        gh_level = "error" if diag.level == "ERROR" else "warning"
        msg = (
            f"{diag.message}{related}"
            .replace("%", "%25")
            .replace("\r", "%0D")
            .replace("\n", "%0A")
        )
        return f"::{gh_level} file={diag.loc.file},line={diag.loc.line},title={diag.code}::{msg}"
    return (
        f"[{diag.level}] {diag.code} {diag.loc.file}:{diag.loc.line} "
        f"(tier={diag.loc.tier}) - {diag.message}{related}"
    )


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="分流规则编译器：profile.yaml → 模板渲染 → IR → 语义校验 → 跨客户端方言门禁 → 多端渲染"
    )
    parser.add_argument(
        "--profile",
        type=Path,
        default=DEFAULT_PROFILE_FILE,
        help="个人拓扑配置文件路径（默认 profile.yaml）",
    )
    parser.add_argument(
        "--check-only",
        action="store_true",
        help="仅执行解析、语义校验与全端方言门禁，不覆写任何产物文件",
    )
    parser.add_argument(
        "--check-sync",
        action="store_true",
        help="在内存完成编译与渲染后，逐字节校验工作区 subconverter/tower-main.ini、rulesets/private-relay.list 与全部 modules/* 是否与当前模板/配置同步（绝不覆写磁盘）",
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
        help="将全部可订阅产物装配到自包含发布目录（如 dist/），绝不修改源码工作区",
    )
    parser.add_argument(
        "--release-ref",
        default=None,
        help="配合 --dist-dir 使用：将产物中指向当前 Profile 仓库自身的 Raw URL 分支段重写为指定 ref（如 release）",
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
    parser.add_argument(
        "--emit-mihomo-smoke",
        type=Path,
        default=None,
        help="按当前 --profile 无特判动态渲染 Mihomo 真内核冒烟配置 YAML 到指定路径",
    )
    parser.add_argument(
        "--emit-airport-smoke",
        type=Path,
        default=None,
        help="按当前 --profile 展开全部 32 组到纯机场单节点最小订阅配置，供 Mihomo 真内核校验（F-10）",
    )
    parser.add_argument(
        "--verify-dist",
        type=Path,
        default=None,
        help="基于 SSOT 元数据动态校验指定 dist 目录的 YAML、INI 与 manifest.json 完整性（F-12）",
    )
    parser.add_argument(
        "--expect-bundled-upstreams",
        action="store_true",
        help="配合 --verify-dist 使用：要求 manifest.json 同时包含全部预聚合与同源派生规则桶",
    )
    parser.add_argument(
        "--expect-commit",
        default=None,
        help="配合 --verify-dist 使用：校验 manifest.json 的 source_commit 与指定 Git SHA 一致",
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

    if args.emit_mihomo_smoke is not None:
        prof, p_diags = load_profile(args.profile, root=ROOT, raise_on_error=False)
        if prof is None:
            for d in p_diags:
                print(format_diagnostic(d, github_actions=gh_actions), file=sys.stderr)
            return 1
        out_smoke = (
            args.emit_mihomo_smoke
            if args.emit_mihomo_smoke.is_absolute()
            else ROOT / args.emit_mihomo_smoke
        )
        out_smoke.parent.mkdir(parents=True, exist_ok=True)
        out_smoke.write_text(
            render_mihomo_smoke_config(prof), encoding="utf-8", newline="\n"
        )
        print(f"Mihomo smoke config: {out_smoke}")
        return 0

    if args.emit_airport_smoke is not None:
        prof, p_diags = load_profile(args.profile, root=ROOT, raise_on_error=False)
        if prof is None:
            for d in p_diags:
                print(format_diagnostic(d, github_actions=gh_actions), file=sys.stderr)
            return 1
        out_air = (
            args.emit_airport_smoke
            if args.emit_airport_smoke.is_absolute()
            else ROOT / args.emit_airport_smoke
        )
        out_air.parent.mkdir(parents=True, exist_ok=True)
        out_air.write_text(
            render_mihomo_airport_smoke_config(prof), encoding="utf-8", newline="\n"
        )
        print(f"Mihomo 32-group pure-airport smoke config: {out_air}")
        return 0

    if args.verify_dist is not None:
        prof, p_diags = load_profile(args.profile, root=ROOT, raise_on_error=False)
        if prof is None:
            for d in p_diags:
                print(format_diagnostic(d, github_actions=gh_actions), file=sys.stderr)
            return 1
        dist_target = (
            args.verify_dist
            if args.verify_dist.is_absolute()
            else ROOT / args.verify_dist
        )
        v_errors = verify_dist_directory(
            dist_target,
            profile=prof,
            expected_sha=args.expect_commit,
            expect_bundled_upstreams=args.expect_bundled_upstreams,
            expect_mrs=True,
            root=ROOT,
        )
        if v_errors:
            for err in v_errors:
                print(f"ERROR: {err}", file=sys.stderr)
                if gh_actions:
                    print(f"::error title=DIST_VERIFY_FAIL::{err}", file=sys.stderr)
            return 1
        doc = json.loads((dist_target / "manifest.json").read_text(encoding="utf-8"))
        arts = doc["artifacts"]
        bundled_cnt = sum(1 for a in arts if a.get("category") == "bundled_ruleset")
        mrs_cnt = sum(1 for a in arts if a.get("category") == "mrs")
        print(
            f"Dist verify PASSED: {len(arts)} artifacts "
            f"(bundled_rulesets={bundled_cnt}, mrs={mrs_cnt}, profile={prof.repo.slug})"
        )
        return 0

    result = compile_pipeline(profile_path=args.profile)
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

    if args.check_only and not args.check_sync:
        pr_extra = 1 if result["private_relay_egern_udp443_ir"] is not None else 0
        total_rules = (
            len(result["tower_inline_ir"])
            + len(result["desktop_process_ir"])
            + len(result["private_relay_pure_ir"])
            + pr_extra
            + 2
        )
        print(
            f"Check PASSED: {total_rules} IR rules validated across "
            f"{len(result['lowered'])} targets "
            f"({len(errors)} errors, {len(warnings)} warnings)."
        )
        return 0

    profile: ProfileConfig = result["profile"]
    cfg = result["cfg"]
    lowered = result["lowered"]
    pr_policy = result["private_relay_policy"]

    rel_outputs: dict[str, str] = {
        # 6 份升级后的基础安全底座
        "modules/egern/security-base.yaml": build_egern(cfg, profile),
        "modules/mihomo/security-override.yaml": build_mihomo(
            cfg, lowered["mihomo"]["quic"]
        ),
        "modules/mihomo/desktop-override.js": build_mihomo_desktop_js(
            cfg,
            lowered["mihomo_desktop"]["apns"],
            lowered["mihomo_desktop"]["quic"],
            lowered["mihomo_desktop"]["process"],
            profile,
        ),
        "modules/stash/security-base.stoverride": build_stash(
            cfg, lowered["stash"]["quic"], profile
        ),
        "modules/surge/security-base.sgmodule": build_surge(cfg, profile),
        "modules/shadowrocket/security-base.module": build_shadowrocket(cfg, profile),
        # 5 份独立解耦 APNs 守卫模块
        "modules/egern/apns-guard.yaml": build_egern_apns_guard(
            cfg, lowered["egern"]["apns"], profile
        ),
        "modules/mihomo/apns-guard.yaml": build_mihomo_apns_guard(
            lowered["mihomo"]["apns"], profile
        ),
        "modules/stash/apns-guard.stoverride": build_stash_apns_guard(
            cfg, lowered["stash"]["apns"], profile
        ),
        "modules/surge/apns-guard.sgmodule": build_surge_apns_guard(
            cfg, lowered["surge"]["apns"], profile
        ),
        "modules/shadowrocket/apns-guard.module": build_shadowrocket_apns_guard(
            cfg, lowered["shadowrocket"]["apns"], profile
        ),
        # 4 份可选苹果生态 iCloud 私密转送（enable-only）双跳守卫模块 + 1 份跨端纯规则集
        "modules/egern/private-relay-guard.yaml": build_egern_private_relay_guard(
            lowered["egern"]["private_relay"], pr_policy, profile
        ),
        "modules/surge/private-relay-guard.sgmodule": build_surge_private_relay_guard(
            lowered["surge"]["private_relay"], pr_policy, profile
        ),
        "modules/stash/private-relay-guard.stoverride": build_stash_private_relay_guard(
            lowered["stash"]["private_relay"], pr_policy, profile
        ),
        "modules/shadowrocket/private-relay-guard.module": build_shadowrocket_private_relay_guard(
            lowered["shadowrocket"]["private_relay"], pr_policy, profile
        ),
        "rulesets/private-relay.list": build_private_relay_pure_list(
            result["private_relay_pure_ir"]
        ),
    }

    tower_rendered = render_synced_tower_ini(
        result["rendered_tower_base"],
        lowered["subconverter"]["apns"],
        lowered["subconverter"]["synced_direct"],
        lowered["subconverter"]["extra_proxy"],
        tmpl_text=result["tower_tmpl_text"],
        profile=profile,
        bundle_ref=profile.upstream.release_ref,
    )

    if args.check_sync:
        expected_workspace: dict[str, str] = {
            "subconverter/tower-main.ini": tower_rendered,
            **rel_outputs,
        }
        stale: list[tuple[str, str]] = []
        for rel_path, expected_text in expected_workspace.items():
            disk_path = ROOT / rel_path
            expected_bytes = expected_text.encode("utf-8")
            if not disk_path.exists():
                stale.append((rel_path, "missing on disk"))
                continue
            actual_bytes = disk_path.read_bytes()
            if actual_bytes != expected_bytes:
                stale.append((rel_path, "content differs from rendered output"))

        if stale:
            print(
                f"Sync check FAILED: {len(stale)}/{len(expected_workspace)} workspace artifact(s) out of sync:",
                file=sys.stderr,
            )
            for rel_path, reason in stale:
                print(f"  - {rel_path} ({reason})", file=sys.stderr)
                if gh_actions:
                    print(
                        f"::error file={rel_path},title=ARTIFACT_OUT_OF_SYNC::"
                        f"{rel_path} 与当前模板/配置渲染结果不一致（{reason}），请运行 python3 scripts/build_modules.py 同步。",
                        file=sys.stderr,
                    )
            print(
                "请运行 `python3 scripts/build_modules.py` 刷新工作区产物。",
                file=sys.stderr,
            )
            return 1

        module_count = sum(1 for k in rel_outputs if k.startswith("modules/"))
        print(
            f"Sync check PASSED: all {len(expected_workspace)} workspace artifacts "
            f"(subconverter/tower-main.ini + {module_count} modules + static rulesets) are up to date "
            f"(profile={profile.repo.slug})."
        )
        return 0

    # 模式 A：指定 --dist-dir 时，装配自包含发布目录（绝不改动源码工作区）
    if args.dist_dir is not None:
        dist_dir = args.dist_dir if args.dist_dir.is_absolute() else ROOT / args.dist_dir
        dist_dir.mkdir(parents=True, exist_ok=True)
        total_rewrites = 0

        for rel_path, content in rel_outputs.items():
            rewritten, n_rw = profile.rewrite_self_raw_urls(content, args.release_ref)
            total_rewrites += n_rw
            out_path = dist_dir / rel_path
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(rewritten, encoding="utf-8", newline="\n")
            print(f"Dist file: {rel_path}")

        apns_txt = APNS_RULES_FILE.read_text(encoding="utf-8")
        apns_txt, n_rw = profile.rewrite_self_raw_urls(apns_txt, args.release_ref)
        total_rewrites += n_rw
        dist_apns = dist_dir / "rules" / "apns.list"
        dist_apns.parent.mkdir(parents=True, exist_ok=True)
        dist_apns.write_text(apns_txt, encoding="utf-8", newline="\n")
        print("Dist file: rules/apns.list")

        tower_txt, n_rw = profile.rewrite_self_raw_urls(tower_rendered, args.release_ref)
        total_rewrites += n_rw
        dist_tower = dist_dir / "subconverter" / "tower-main.ini"
        dist_tower.parent.mkdir(parents=True, exist_ok=True)
        dist_tower.write_text(tower_txt, encoding="utf-8", newline="\n")
        print("Dist file: subconverter/tower-main.ini")

        if args.release_ref:
            print(
                f"Rewrite:   repo='{profile.repo.slug}' release_ref='{args.release_ref}' "
                f"(self-referencing raw URLs rewritten={total_rewrites})"
            )

        mrs_src_dir = (
            (
                args.emit_mrs_src
                if args.emit_mrs_src.is_absolute()
                else ROOT / args.emit_mrs_src
            )
            if args.emit_mrs_src is not None
            else (dist_dir / ".mrs-src")
        )
        write_mrs_sources(build_mrs_rule_sets(result), mrs_src_dir)

        rule_counts = {
            "rules/apns.list": len(result["apns_pure_ir"]),
            "rulesets/private-relay.list": len(result["private_relay_pure_ir"]),
            "subconverter/tower-main.ini": len(result["tower_inline_ir"]),
            "modules/egern/apns-guard.yaml": len(lowered["egern"]["apns"]),
            "modules/mihomo/apns-guard.yaml": len(lowered["mihomo"]["apns"]),
            "modules/stash/apns-guard.stoverride": len(lowered["stash"]["apns"]),
            "modules/surge/apns-guard.sgmodule": len(lowered["surge"]["apns"]),
            "modules/shadowrocket/apns-guard.module": len(lowered["shadowrocket"]["apns"]),
            "modules/egern/private-relay-guard.yaml": len(lowered["egern"]["private_relay"]),
            "modules/surge/private-relay-guard.sgmodule": len(lowered["surge"]["private_relay"]),
            "modules/stash/private-relay-guard.stoverride": len(lowered["stash"]["private_relay"]),
            "modules/shadowrocket/private-relay-guard.module": len(lowered["shadowrocket"]["private_relay"]),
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

    # 模式 B：默认行为（同步写入工作区 modules/ 与 subconverter/tower-main.ini）
    for rel_path, content in rel_outputs.items():
        path = ROOT / rel_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8", newline="\n")
        print(f"Generated: {path.relative_to(ROOT)}")

    TOWER_INI_FILE.write_text(tower_rendered, encoding="utf-8", newline="\n")
    print(
        f"Synced:    {TOWER_INI_FILE.relative_to(ROOT)} "
        f"(APNs={len(lowered['subconverter']['apns'])} rules, "
        f"Bank/Carrier/Direct={len(lowered['subconverter']['synced_direct'])} rules)"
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
