#!/usr/bin/env python3
"""从 source/security-source.yaml 自动生成 6 份跨端底座（含桌面 Mihomo JS 覆写）并同步 tower-main.ini。"""

import json
from pathlib import Path
import re
import yaml

ROOT = Path(__file__).resolve().parent.parent
SOURCE_FILE = ROOT / "source" / "security-source.yaml"
TOWER_INI_FILE = ROOT / "subconverter" / "tower-main.ini"
BANNER = "# Auto-generated from source/security-source.yaml. DO NOT EDIT DIRECTLY."
JS_BANNER = "// Auto-generated from source/security-source.yaml. DO NOT EDIT DIRECTLY."

TOWER_START_MARKER = "; >>> AUTO-SYNC:BANK-AND-CARRIER:START <<<"
TOWER_END_MARKER = "; >>> AUTO-SYNC:BANK-AND-CARRIER:END <<<"

DESKTOP_JS_TEMPLATE = """__JS_BANNER__
// 适用于 Clash Verge Rev / Mihomo Party (Clash Party) 全局扩展脚本（Global Extend Script）
// 功能：注入零泄露弱网 DNS + TUN 防 SMHNR 泄露 + 局域网零拷贝排除 + 高吞吐进程直连前置

function main(config) {
  config.ipv6 = false;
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

  const bypassRules = __PROCESS_RULES__;
  const existing = Array.isArray(config.rules) ? config.rules : [];
  const existingSet = new Set(existing);
  const toPrepend = bypassRules.filter((r) => !existingSet.has(r));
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


def build_mihomo_dns_dict(cfg: dict) -> dict:
    dns = cfg["dns"]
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
    cn_extra_domains = dedup(
        cfg["domestic_stun_domains"]
        + cfg["system_probe_and_time_domains"]
        + [
            d
            for d in (
                cfg["bank_gov_domains"] + cfg.get("cn_extra_direct_domains", [])
            )
            if not d.endswith(".cn")
        ]
    )

    policy = {}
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
        "ipv6": False,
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

    system_domains = dedup(
        cfg["captive_domains"] + cfg["carrier_auth_domains"] + cfg["lan_domains"]
    )
    cn_extra_domains = dedup(
        cfg["domestic_stun_domains"]
        + cfg["system_probe_and_time_domains"]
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
        "name: 安全 DNS 与防白屏底座（大陆弱网零泄露版）\n"
        "description: DoH+DoT 竞速，国内 AI/网盘/苹果与微软 CDN 本地加密解析，未知海外域经代理防泄露，银行/政务绕过隧道\n"
        "author: Custom\n\n"
        "bypass_tunnel_proxy:\n"
        f"{yaml_list(bypass, indent=2, quote=True)}\n\n"
        "real_ip_domains:\n"
        f"{yaml_list(real_ip, indent=2, quote=True)}\n\n"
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


def build_mihomo(cfg: dict) -> str:
    dns_dict = build_mihomo_dns_dict(cfg)
    policy_lines = []
    for k, v in dns_dict["nameserver-policy"].items():
        if isinstance(v, list):
            policy_lines.append(f'    "{k}":\n{yaml_list(v, indent=6, quote=False)}')
        else:
            policy_lines.append(f'    "{k}": {v}')

    return (
        f"{BANNER}\n"
        "ipv6: false\n"
        "tcp-concurrent: true\n"
        "keep-alive-idle: 15\n"
        "keep-alive-interval: 15\n\n"
        "dns:\n"
        "  enable: true\n"
        "  cache-algorithm: arc\n"
        "  prefer-h3: false\n"
        "  ipv6: false\n"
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
        f"{yaml_list(dns_dict['fake-ip-filter'], indent=4, quote=True)}\n"
    )


def build_mihomo_desktop_js(cfg: dict) -> str:
    dns_dict = build_mihomo_dns_dict(cfg)
    desktop = cfg.get("desktop_tun_bypass", {})
    strict_route = "true" if desktop.get("strict_route", True) else "false"
    exclude_cidrs = dedup(desktop.get("route_exclude_cidrs", cfg["lan_cidrs"]))
    proc_rules = [
        f"PROCESS-NAME,{p},DIRECT" for p in dedup(desktop.get("direct_processes", []))
    ]

    dns_json = json.dumps(dns_dict, ensure_ascii=False, indent=2).replace("\n", "\n  ")
    cidrs_json = json.dumps(exclude_cidrs, ensure_ascii=False, indent=2).replace(
        "\n", "\n    "
    )
    rules_json = json.dumps(proc_rules, ensure_ascii=False, indent=2).replace(
        "\n", "\n  "
    )

    return (
        DESKTOP_JS_TEMPLATE.replace("__JS_BANNER__", JS_BANNER)
        .replace("__DNS_JSON__", dns_json)
        .replace("__STRICT_ROUTE__", strict_route)
        .replace("__EXCLUDE_CIDRS__", cidrs_json)
        .replace("__PROCESS_RULES__", rules_json)
    )


def build_stash(cfg: dict) -> str:
    dns = cfg["dns"]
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
    policy_lines = [
        f'    "{to_clash_policy_key(d)}": system' for d in system_domains
    ]

    return (
        f"{BANNER}\n"
        "name: 安全 DNS 与防白屏底座（弱网优化版）\n"
        "desc: 国内 DoH+DoT 双协议竞速、一键登录走系统 DNS、银行与政务真实 IP 放行，防海外 STUN 污染\n\n"
        "ipv6: false\n\n"
        "dns:\n"
        "  enable: true\n"
        "  ipv6: false\n"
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
        f"{yaml_list(real_ip, indent=4, quote=True)}\n"
    )


def build_surge(cfg: dict) -> str:
    dns = cfg["dns"]
    opts = cfg.get("options", {})
    inc_all = "true" if opts.get("surge_include_all_networks", True) else "false"
    inc_apns = "true" if opts.get("surge_include_apns", True) else "false"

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
        cfg["captive_domains"] + cfg["carrier_auth_domains"] + cfg["lan_domains"]
    )
    dns_server = ", ".join(dedup(dns["bootstrap"] + ["system"]))
    encrypted_dns = ", ".join(dns["cn_doh"])
    host_lines = "\n".join(f"{d} = server:system" for d in system_hosts)

    return (
        f"{BANNER}\n"
        "#!name=安全 DNS 与防白屏底座（弱网优化版）\n"
        "#!desc=国内 DoH+DoT 双协议、3 秒快速测活、禁用 UDP 降级直连、银行与政务绕过代理及一键登录走系统 DNS\n\n"
        "[General]\n"
        "ipv6 = false\n"
        "test-timeout = 3\n"
        "udp-policy-not-supported-behaviour = REJECT\n"
        f"include-all-networks = {inc_all}\n"
        f"include-apns = {inc_apns}\n"
        "include-local-networks = false\n"
        "include-cellular-services = false\n\n"
        f"dns-server = {dns_server}\n"
        f"encrypted-dns-server = {encrypted_dns}\n"
        "encrypted-dns-follow-outbound-mode = false\n\n"
        f"skip-proxy = %APPEND% {', '.join(skip_proxy)}\n\n"
        f"always-real-ip = %APPEND% {', '.join(real_ip)}\n\n"
        "[Host]\n"
        f"{host_lines}\n"
    )


def build_shadowrocket(cfg: dict) -> str:
    dns = cfg["dns"]
    no_h3 = bool(cfg.get("options", {}).get("shadowrocket_no_h3", True))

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
    dns_server = ", ".join(format_doh_for_sr(dns["cn_doh"], no_h3))
    proxy_dns = ", ".join(format_doh_for_sr(dns["proxy_nameservers"], no_h3))
    tun_routes = ", ".join(cfg["shadowrocket_tun_excluded_routes"])

    return (
        f"{BANNER}\n"
        "#!name=安全 DNS 与防白屏底座（弱网优化版）\n"
        "#!desc=默认禁蜂窝 DoH3 改走 H2 DoH+DoT 竞速，覆盖代理节点 DNS、银行/政务/一键登录绕过与真实 IP\n\n"
        "[General]\n"
        "ipv6 = false\n"
        "prefer-ipv6 = false\n\n"
        f"dns-server = {dns_server}\n"
        "fallback-dns-server = system\n"
        f"proxy-dns-server = {proxy_dns}\n\n"
        f"skip-proxy = {', '.join(skip_proxy)}\n\n"
        f"always-real-ip = {', '.join(real_ip)}\n\n"
        f"tun-excluded-routes = {tun_routes}\n"
    )


def sync_tower_ini(cfg: dict) -> None:
    if not TOWER_INI_FILE.exists():
        raise FileNotFoundError(f"未找到塔台模板文件: {TOWER_INI_FILE}")

    content = TOWER_INI_FILE.read_text(encoding="utf-8")
    pattern = re.compile(
        rf"({re.escape(TOWER_START_MARKER)}\r?\n)(.*?)(\r?\n{re.escape(TOWER_END_MARKER)})",
        re.DOTALL,
    )
    if not pattern.search(content):
        raise RuntimeError(
            f"{TOWER_INI_FILE.relative_to(ROOT)} 中缺少同步锚点:\n"
            f"  {TOWER_START_MARKER}\n  {TOWER_END_MARKER}"
        )

    domains = dedup(
        cfg["bank_gov_domains"]
        + cfg["carrier_auth_domains"]
        + cfg.get("cn_extra_direct_domains", [])
    )
    rules_block = "\n".join(to_tower_ruleset_line(d) for d in domains)

    updated = pattern.sub(
        lambda m: f"{m.group(1)}{rules_block}{m.group(3)}", content, count=1
    )
    TOWER_INI_FILE.write_text(updated, encoding="utf-8", newline="\n")
    print(f"Synced:    {TOWER_INI_FILE.relative_to(ROOT)} ({len(domains)} rules)")


def main():
    with SOURCE_FILE.open("r", encoding="utf-8") as f:
        cfg = yaml.safe_load(f)

    outputs = {
        ROOT / "modules" / "egern" / "security-base.yaml": build_egern(cfg),
        ROOT / "modules" / "mihomo" / "security-override.yaml": build_mihomo(cfg),
        ROOT / "modules" / "mihomo" / "desktop-override.js": build_mihomo_desktop_js(cfg),
        ROOT / "modules" / "stash" / "security-base.stoverride": build_stash(cfg),
        ROOT / "modules" / "surge" / "security-base.sgmodule": build_surge(cfg),
        ROOT / "modules" / "shadowrocket" / "security-base.module": build_shadowrocket(cfg),
    }

    for path, content in outputs.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8", newline="\n")
        print(f"Generated: {path.relative_to(ROOT)}")

    sync_tower_ini(cfg)


if __name__ == "__main__":
    main()
