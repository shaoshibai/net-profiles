#!/usr/bin/env python3
"""从 source/security-source.yaml 与 rules/apns.list 自动生成 11 份跨端底座/APNs 守卫模块并同步 tower-main.ini。"""

import json
from pathlib import Path
import re
import yaml

ROOT = Path(__file__).resolve().parent.parent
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

CLASH_QUIC_BLOCK_RULE = (
    "AND,((NETWORK,UDP),(DST-PORT,443),(NOT,((GEOSITE,cn)))),REJECT"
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


def dedup(items):
    seen = set()
    result = []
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


def to_tower_ruleset_line(domain: str, policy: str = "🎯 全球直连") -> str:
    """将源码域名转为塔台 / Subconverter 规则行；拦截不支持的中间通配符。"""
    if domain.startswith("*.") and "*" not in domain[2:]:
        return f"ruleset={policy},[]DOMAIN-SUFFIX,{domain[2:]}"
    if "*" not in domain:
        return f"ruleset={policy},[]DOMAIN,{domain}"
    raise ValueError(
        f"同步至 tower-main.ini 的域名包含不支持的通配符格式: {domain}"
    )


def yaml_list(items, indent=2, quote=True):
    pad = " " * indent
    if quote:
        return "\n".join(f'{pad}- "{item}"' for item in items)
    return "\n".join(f"{pad}- {item}" for item in items)


def format_doh_for_sr(urls, no_h3: bool):
    if not no_h3:
        return urls
    return [f"{u}#no-h3" if u.startswith("https://") else u for u in urls]


def load_apns_rules() -> list[dict]:
    """解析单一纯 APNs 规则源 rules/apns.list，并执行防坑格式校验。"""
    if not APNS_RULES_FILE.exists():
        raise FileNotFoundError(f"未找到单一 APNs 规则源: {APNS_RULES_FILE}")

    parsed = []
    for lineno, raw in enumerate(
        APNS_RULES_FILE.read_text(encoding="utf-8").splitlines(), 1
    ):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "443" in line:
            raise ValueError(
                f"{APNS_RULES_FILE.relative_to(ROOT)}:{lineno} 严禁纳入 443 端口: {line}"
            )
        parts = [p.strip() for p in line.split(",")]
        rtype = parts[0]
        if rtype in ("DOMAIN", "DOMAIN-SUFFIX"):
            if len(parts) != 2:
                raise ValueError(
                    f"{APNS_RULES_FILE.relative_to(ROOT)}:{lineno} 必须是不含策略名的纯规则: {line}"
                )
            parsed.append(
                {"type": rtype, "value": parts[1], "no_resolve": False, "raw": line}
            )
        elif rtype in ("IP-CIDR", "IP-CIDR6"):
            if len(parts) != 3 or parts[2].lower() != "no-resolve":
                raise ValueError(
                    f"{APNS_RULES_FILE.relative_to(ROOT)}:{lineno} IP 规则必须不含策略名且带 no-resolve: {line}"
                )
            parsed.append(
                {"type": rtype, "value": parts[1], "no_resolve": True, "raw": line}
            )
        else:
            raise ValueError(
                f"{APNS_RULES_FILE.relative_to(ROOT)}:{lineno} 不支持的纯规则类型 {rtype}: {line}"
            )

    if not parsed:
        raise ValueError(f"{APNS_RULES_FILE.relative_to(ROOT)} 为空")
    return parsed


def format_apns_rule_classical(rule: dict, policy: str) -> str:
    """将纯 APNs 规则转为 Surge / Shadowrocket / Stash / Mihomo 完整策略规则行。"""
    if rule["no_resolve"]:
        return f"{rule['type']},{rule['value']},{policy},no-resolve"
    return f"{rule['type']},{rule['value']},{policy}"


def validate_invariants(cfg: dict, apns_rules: list[dict]) -> None:
    """编译期红线自检，阻止宽泛 *.apple.com 本地解析或排除 17.0.0.0/8 / push.apple.com 回归。"""
    opts = cfg.get("options", {})
    if opts.get("use_local_host_item_for_proxy", False):
        raise ValueError("红线违规：use_local_host_item_for_proxy 必须为 false")

    for field in ("apple_local_dns_domains", "cn_cdn_direct_domains"):
        for d in cfg.get(field, []):
            if d.lower() in ("*.apple.com", "apple.com"):
                raise ValueError(f"红线违规：{field} 严禁包含宽泛域名 {d}")

    forbidden_bypass = {"17.0.0.0/8", "*.push.apple.com", "push.apple.com"}
    for field in (
        "lan_cidrs",
        "lan_domains",
        "captive_domains",
        "carrier_auth_domains",
        "bank_gov_domains",
        "system_probe_and_time_domains",
        "domestic_stun_domains",
        "shadowrocket_tun_excluded_routes",
    ):
        for item in cfg.get(field, []):
            if item.lower() in forbidden_bypass or "push.apple.com" in item.lower():
                raise ValueError(f"红线违规：{field} 严禁排除 {item}")

    for cidr in cfg.get("desktop_tun_bypass", {}).get("route_exclude_cidrs", []):
        if cidr == "17.0.0.0/8":
            raise ValueError("红线违规：desktop_tun_bypass.route_exclude_cidrs 严禁排除 17.0.0.0/8")

    values = {r["value"] for r in apns_rules}
    for required in (
        "push.apple.com",
        "push-apple.com.akadns.net",
        "17.57.144.0/22",
        "17.188.128.0/18",
        "17.188.20.0/23",
        "17.249.0.0/16",
        "17.252.0.0/16",
    ):
        if required not in values:
            raise ValueError(f"rules/apns.list 缺少必需 APNs 条目: {required}")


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

    policy = {}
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

    forward_blocks = []

    def add_forward(domains, upstream):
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


def build_egern_apns_guard(cfg: dict, apns_rules: list[dict]) -> str:
    opts = cfg.get("options", {})
    default_policy = opts.get("apns_policy_name", "🔔 APNs")
    mitm_exclude = opts.get("apns_mitm_exclude", "*.push.apple.com")

    rule_blocks = []
    for r in apns_rules:
        if r["type"] == "DOMAIN-SUFFIX":
            rule_blocks.append(
                "  - domain_suffix:\n"
                f'      match: "{r["value"]}"\n'
                '      policy: "{{{APNS_POLICY}}}"'
            )
        elif r["type"] == "DOMAIN":
            rule_blocks.append(
                "  - domain:\n"
                f'      match: "{r["value"]}"\n'
                '      policy: "{{{APNS_POLICY}}}"'
            )
        elif r["type"] == "IP-CIDR":
            rule_blocks.append(
                "  - ip_cidr:\n"
                f'      match: "{r["value"]}"\n'
                "      no_resolve: true\n"
                '      policy: "{{{APNS_POLICY}}}"'
            )
        elif r["type"] == "IP-CIDR6":
            rule_blocks.append(
                "  - ip_cidr6:\n"
                f'      match: "{r["value"]}"\n'
                "      no_resolve: true\n"
                '      policy: "{{{APNS_POLICY}}}"'
            )

    rule_blocks.append(
        "  - and:\n"
        "      match:\n"
        "        - ip_cidr:\n"
        '            match: "17.0.0.0/8"\n'
        "            no_resolve: true\n"
        "        - dest_port:\n"
        '            match: "5223"\n'
        '      policy: "{{{APNS_POLICY}}}"'
    )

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


def build_mihomo(cfg: dict) -> str:
    opts = cfg.get("options", {})
    ipv6_flag = bool_str(opts.get("ipv6", True))
    dns_dict = build_mihomo_dns_dict(cfg)
    policy_lines = []
    for k, v in dns_dict["nameserver-policy"].items():
        if isinstance(v, list):
            policy_lines.append(f'    "{k}":\n{yaml_list(v, indent=6, quote=False)}')
        else:
            policy_lines.append(f'    "{k}": {v}')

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
        f'  - "{CLASH_QUIC_BLOCK_RULE}"\n'
    )


def build_mihomo_apns_guard(cfg: dict, apns_rules: list[dict]) -> str:
    opts = cfg.get("options", {})
    policy = opts.get("apns_policy_name", "🔔 APNs")
    rules = [format_apns_rule_classical(r, policy) for r in apns_rules]
    rules.append(f"AND,((IP-CIDR,17.0.0.0/8,no-resolve),(DST-PORT,5223)),{policy}")

    return (
        f"{APNS_BANNER}\n"
        "# 适用说明：+rules 适用于支持该前置合并语法的覆写加载器（不会覆盖主配置其余规则）；Clash Verge Rev 桌面端请统一使用 modules/mihomo/desktop-override.js。\n"
        f"# 独立挂载说明：默认指向主配置「{policy}」独立 fallback 策略组；若挂载至第三方机场配置（无该策略组），请将下方所有「{policy}」替换为 PROXY（或目标策略组名），避免找不到策略组导致内核加载报错。\n"
        "+rules:\n"
        f"{yaml_list(rules, indent=2, quote=True)}\n"
    )


def build_mihomo_desktop_js(cfg: dict, apns_rules: list[dict]) -> str:
    opts = cfg.get("options", {})
    ipv6_flag = bool_str(opts.get("ipv6", True))
    apns_policy = opts.get("apns_policy_name", "🔔 APNs")
    dns_dict = build_mihomo_dns_dict(cfg)
    desktop = cfg.get("desktop_tun_bypass", {})
    strict_route = bool_str(desktop.get("strict_route", True))
    exclude_cidrs = dedup(desktop.get("route_exclude_cidrs", cfg["lan_cidrs"]))
    proc_rules = [
        f"PROCESS-NAME,{p},DIRECT" for p in dedup(desktop.get("direct_processes", []))
    ]
    apns_templates = [format_apns_rule_classical(r, "__POLICY__") for r in apns_rules]
    apns_templates.append(
        "AND,((IP-CIDR,17.0.0.0/8,no-resolve),(DST-PORT,5223)),__POLICY__"
    )
    quic_rules = [CLASH_QUIC_BLOCK_RULE]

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


def build_stash(cfg: dict) -> str:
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
        f'  - "{CLASH_QUIC_BLOCK_RULE}"\n'
    )


def build_stash_apns_guard(cfg: dict, apns_rules: list[dict]) -> str:
    opts = cfg.get("options", {})
    policy = opts.get("apns_policy_name", "🔔 APNs")
    mitm_exclude = opts.get("apns_mitm_exclude", "*.push.apple.com")

    rules = [format_apns_rule_classical(r, policy) for r in apns_rules]
    rules.append(f"AND,((IP-CIDR,17.0.0.0/8,no-resolve),(DST-PORT,5223)),{policy}")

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


def build_surge_apns_guard(cfg: dict, apns_rules: list[dict]) -> str:
    opts = cfg.get("options", {})
    default_policy = opts.get("apns_policy_name", "🔔 APNs")
    mitm_exclude = opts.get("apns_mitm_exclude", "*.push.apple.com")

    placeholder = "{{{APNS_POLICY}}}"
    rules = [format_apns_rule_classical(r, placeholder) for r in apns_rules]
    rules.append(
        f"AND,((IP-CIDR,17.0.0.0/8,no-resolve),(DEST-PORT,5223)),{placeholder}"
    )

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


def build_shadowrocket_apns_guard(cfg: dict, apns_rules: list[dict]) -> str:
    opts = cfg.get("options", {})
    policy = opts.get("apns_policy_name", "🔔 APNs")
    mitm_exclude = opts.get("apns_mitm_exclude", "*.push.apple.com")

    rules = [format_apns_rule_classical(r, policy) for r in apns_rules]
    rules.append(f"AND,((IP-CIDR,17.0.0.0/8,no-resolve),(DEST-PORT,5223)),{policy}")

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


def replace_sync_block(content: str, start_marker: str, end_marker: str, block: str) -> str:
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


def sync_tower_ini(cfg: dict, apns_rules: list[dict]) -> None:
    if not TOWER_INI_FILE.exists():
        raise FileNotFoundError(f"未找到塔台模板文件: {TOWER_INI_FILE}")

    content = TOWER_INI_FILE.read_text(encoding="utf-8")
    apns_policy = cfg.get("options", {}).get("apns_policy_name", "🔔 APNs")
    apns_block = "\n".join(
        f"ruleset={apns_policy},[]{r['raw']}" for r in apns_rules
    )
    updated = replace_sync_block(content, APNS_START_MARKER, APNS_END_MARKER, apns_block)

    domains = dedup(
        cfg["bank_gov_domains"]
        + cfg["carrier_auth_domains"]
        + cfg.get("cn_extra_direct_domains", [])
    )
    bank_block = "\n".join(to_tower_ruleset_line(d) for d in domains)
    updated = replace_sync_block(
        updated, TOWER_START_MARKER, TOWER_END_MARKER, bank_block
    )

    TOWER_INI_FILE.write_text(updated, encoding="utf-8", newline="\n")
    print(
        f"Synced:    {TOWER_INI_FILE.relative_to(ROOT)} "
        f"(APNs={len(apns_rules)} rules, Bank/Carrier/Direct={len(domains)} rules)"
    )


def main():
    with SOURCE_FILE.open("r", encoding="utf-8") as f:
        cfg = yaml.safe_load(f)

    apns_rules = load_apns_rules()
    validate_invariants(cfg, apns_rules)

    outputs = {
        # 6 份升级后的基础安全底座
        ROOT / "modules" / "egern" / "security-base.yaml": build_egern(cfg),
        ROOT / "modules" / "mihomo" / "security-override.yaml": build_mihomo(cfg),
        ROOT / "modules" / "mihomo" / "desktop-override.js": build_mihomo_desktop_js(cfg, apns_rules),
        ROOT / "modules" / "stash" / "security-base.stoverride": build_stash(cfg),
        ROOT / "modules" / "surge" / "security-base.sgmodule": build_surge(cfg),
        ROOT / "modules" / "shadowrocket" / "security-base.module": build_shadowrocket(cfg),
        # 5 份独立解耦 APNs 守卫模块
        ROOT / "modules" / "egern" / "apns-guard.yaml": build_egern_apns_guard(cfg, apns_rules),
        ROOT / "modules" / "mihomo" / "apns-guard.yaml": build_mihomo_apns_guard(cfg, apns_rules),
        ROOT / "modules" / "stash" / "apns-guard.stoverride": build_stash_apns_guard(cfg, apns_rules),
        ROOT / "modules" / "surge" / "apns-guard.sgmodule": build_surge_apns_guard(cfg, apns_rules),
        ROOT / "modules" / "shadowrocket" / "apns-guard.module": build_shadowrocket_apns_guard(cfg, apns_rules),
    }

    for path, content in outputs.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8", newline="\n")
        print(f"Generated: {path.relative_to(ROOT)}")

    sync_tower_ini(cfg, apns_rules)


if __name__ == "__main__":
    main()
