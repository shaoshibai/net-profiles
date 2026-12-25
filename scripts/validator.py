#!/usr/bin/env python3
"""IR 层语义校验器：单条合法性检查 + 全局顺序流冲突/死规则/冗余/重复检测。"""

from __future__ import annotations

import ipaddress
import re
from typing import Iterable

from ir import (
    COMPOUND_TYPES,
    IP_BASED_TYPES,
    Diagnostic,
    RuleIR,
    RuleType,
    SourceLoc,
)

_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_WILDCARD_RE = re.compile(r"^[a-z0-9*?._-]+$")
_GEOIP_RE = re.compile(r"^[A-Z]{2,8}$")
_GEOSITE_RE = re.compile(r"^[a-z0-9_@!.-]+$")
_VALID_PROTOCOLS: frozenset[str] = frozenset(
    {"TCP", "UDP", "HTTP", "HTTPS", "QUIC", "TLS", "DNS"}
)


def _is_valid_domain(value: str) -> bool:
    if not value or len(value) > 253 or ".." in value:
        return False
    labels = value.split(".")
    return all(_DOMAIN_LABEL_RE.match(label) is not None for label in labels)


def _is_valid_port_spec(value: str) -> bool:
    """支持单端口（5223）、范围（8000-9000）及斜杠分隔（80/443）。"""
    if not value:
        return False
    for token in value.split("/"):
        t = token.strip()
        if not t:
            return False
        if "-" in t:
            parts = t.split("-")
            if len(parts) != 2 or not (parts[0].isdigit() and parts[1].isdigit()):
                return False
            start, end = int(parts[0]), int(parts[1])
            if not (1 <= start <= end <= 65535):
                return False
        else:
            if not t.isdigit():
                return False
            port = int(t)
            if not (1 <= port <= 65535):
                return False
    return True


from functools import lru_cache

_MASK_V4: tuple[int, ...] = tuple(
    ((0xFFFFFFFF << (32 - p)) & 0xFFFFFFFF) if p > 0 else 0 for p in range(33)
)
_U128_MAX = (1 << 128) - 1
_MASK_V6: tuple[int, ...] = tuple(
    ((_U128_MAX << (128 - p)) & _U128_MAX) if p > 0 else 0 for p in range(129)
)


@lru_cache(maxsize=8192)
def _wildcard_to_regex(pattern: str) -> re.Pattern[str]:
    escaped = re.escape(pattern)
    regex = "^" + escaped.replace(r"\*", ".*").replace(r"\?", ".") + "$"
    return re.compile(regex)


@lru_cache(maxsize=8192)
def _compile_domain_regex(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern)


@lru_cache(maxsize=16384)
def _parse_strict_network(
    val: str,
) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network | None, str | None]:
    try:
        return ipaddress.ip_network(val, strict=True), None
    except ValueError as exc:
        return None, str(exc)


def _validate_single_rule(
    rule: RuleIR,
    *,
    inherited_ignore: frozenset[str] = frozenset(),
) -> list[Diagnostic]:
    """对单条 RuleIR（含复合子规则）执行 E003_NO_RESOLVE 与 E004_BAD_VALUE 检查。"""
    diags: list[Diagnostic] = []
    effective_ignore = inherited_ignore | rule.lint_ignore
    rt = rule.rule_type
    val = rule.value

    # 复合逻辑规则递归检查
    if rt in COMPOUND_TYPES:
        if rt in (RuleType.AND, RuleType.OR) and len(rule.children) < 2:
            if "E004_BAD_VALUE" not in effective_ignore:
                diags.append(
                    Diagnostic(
                        level="ERROR",
                        code="E004_BAD_VALUE",
                        message=f"{rt.value} 逻辑规则至少需要 2 个子条件，当前仅 {len(rule.children)} 个",
                        loc=rule.loc,
                    )
                )
        elif rt == RuleType.NOT and len(rule.children) != 1:
            if "E004_BAD_VALUE" not in effective_ignore:
                diags.append(
                    Diagnostic(
                        level="ERROR",
                        code="E004_BAD_VALUE",
                        message=f"NOT 逻辑规则必须恰好包含 1 个子条件，当前为 {len(rule.children)} 个",
                        loc=rule.loc,
                    )
                )
        for child in rule.children:
            diags.extend(
                _validate_single_rule(child, inherited_ignore=effective_ignore)
            )
        return diags

    # E003_NO_RESOLVE：IP/GEOIP/ASN 必须显式携带 no-resolve（除非命中 lint_ignore）
    if rt in IP_BASED_TYPES:
        if "no-resolve" not in rule.options and "E003_NO_RESOLVE" not in effective_ignore:
            diags.append(
                Diagnostic(
                    level="ERROR",
                    code="E003_NO_RESOLVE",
                    message=(
                        f"{rt.value},{val} 缺失 no-resolve，存在触发本地 DNS 提前解析与泄露风险"
                        "（若为末尾兜底意图，请添加 lint:ignore=E003_NO_RESOLVE）"
                    ),
                    loc=rule.loc,
                )
            )

    # E004_BAD_VALUE：严格语法与值域校验
    if "E004_BAD_VALUE" in effective_ignore:
        return diags

    if rt == RuleType.IP_CIDR:
        net, err = _parse_strict_network(val)
        if net is None:
            diags.append(
                Diagnostic(
                    level="ERROR",
                    code="E004_BAD_VALUE",
                    message=f"IP-CIDR 非法或包含非零主机位 '{val}': {err}",
                    loc=rule.loc,
                )
            )
        elif net.version != 4:
            diags.append(
                Diagnostic(
                    level="ERROR",
                    code="E004_BAD_VALUE",
                    message=f"IP-CIDR 误填了 IPv6 网段 '{val}'，应使用 IP-CIDR6",
                    loc=rule.loc,
                )
            )
    elif rt == RuleType.IP_CIDR6:
        net, err = _parse_strict_network(val)
        if net is None:
            diags.append(
                Diagnostic(
                    level="ERROR",
                    code="E004_BAD_VALUE",
                    message=f"IP-CIDR6 非法或包含非零主机位 '{val}': {err}",
                    loc=rule.loc,
                )
            )
        elif net.version != 6:
            diags.append(
                Diagnostic(
                    level="ERROR",
                    code="E004_BAD_VALUE",
                    message=f"IP-CIDR6 误填了 IPv4 网段 '{val}'，应使用 IP-CIDR",
                    loc=rule.loc,
                )
            )
    elif rt == RuleType.IP_ASN:
        if not (val.isdigit() and 1 <= int(val) <= 4294967295):
            diags.append(
                Diagnostic(
                    level="ERROR",
                    code="E004_BAD_VALUE",
                    message=f"IP-ASN 必须为合法正整数 ASN 编号: '{val}'",
                    loc=rule.loc,
                )
            )
    elif rt == RuleType.GEOIP:
        if not _GEOIP_RE.match(val):
            diags.append(
                Diagnostic(
                    level="ERROR",
                    code="E004_BAD_VALUE",
                    message=f"GEOIP 国家/地区代码非法: '{val}'",
                    loc=rule.loc,
                )
            )
    elif rt == RuleType.GEOSITE:
        if not _GEOSITE_RE.match(val):
            diags.append(
                Diagnostic(
                    level="ERROR",
                    code="E004_BAD_VALUE",
                    message=f"GEOSITE 标识非法: '{val}'",
                    loc=rule.loc,
                )
            )
    elif rt in (RuleType.DOMAIN, RuleType.DOMAIN_SUFFIX):
        if not _is_valid_domain(val):
            diags.append(
                Diagnostic(
                    level="ERROR",
                    code="E004_BAD_VALUE",
                    message=f"{rt.value} 域名格式非法: '{val}'",
                    loc=rule.loc,
                )
            )
    elif rt == RuleType.DOMAIN_KEYWORD:
        if not val or any(ch.isspace() or ch == "," for ch in val):
            diags.append(
                Diagnostic(
                    level="ERROR",
                    code="E004_BAD_VALUE",
                    message=f"DOMAIN-KEYWORD 关键字非法: '{val}'",
                    loc=rule.loc,
                )
            )
    elif rt == RuleType.DOMAIN_WILDCARD:
        if not val or not _WILDCARD_RE.match(val):
            diags.append(
                Diagnostic(
                    level="ERROR",
                    code="E004_BAD_VALUE",
                    message=f"DOMAIN-WILDCARD 通配符格式非法: '{val}'",
                    loc=rule.loc,
                )
            )
    elif rt == RuleType.DOMAIN_REGEX:
        try:
            _compile_domain_regex(val)
        except re.error as exc:
            diags.append(
                Diagnostic(
                    level="ERROR",
                    code="E004_BAD_VALUE",
                    message=f"DOMAIN-REGEX 正则表达式无效 '{val}': {exc}",
                    loc=rule.loc,
                )
            )
    elif rt == RuleType.DEST_PORT:
        if not _is_valid_port_spec(val):
            diags.append(
                Diagnostic(
                    level="ERROR",
                    code="E004_BAD_VALUE",
                    message=f"DEST-PORT 端口/范围格式非法: '{val}'",
                    loc=rule.loc,
                )
            )
    elif rt == RuleType.PROTOCOL:
        if val not in _VALID_PROTOCOLS:
            diags.append(
                Diagnostic(
                    level="ERROR",
                    code="E004_BAD_VALUE",
                    message=f"PROTOCOL 协议名非法 '{val}'（允许：{sorted(_VALID_PROTOCOLS)}）",
                    loc=rule.loc,
                )
            )
    elif rt == RuleType.PROCESS_NAME:
        if not val or "," in val:
            diags.append(
                Diagnostic(
                    level="ERROR",
                    code="E004_BAD_VALUE",
                    message=f"PROCESS-NAME 进程名非法: '{val}'",
                    loc=rule.loc,
                )
            )

    return diags


def _targets_overlap(a: frozenset[str], b: frozenset[str]) -> bool:
    """判断两条规则的目标客户端集合是否存在交集（空集合表示全部客户端）。"""
    if not a or not b:
        return True
    return bool(a & b)


def _rule_strictly_covers(broad: RuleIR, narrow: RuleIR) -> bool:
    """判断前置规则 broad 是否严格覆盖后置规则 narrow（不含完全同型同值）。"""
    if broad.signature() == narrow.signature():
        return False

    bt, bv = broad.rule_type, broad.value
    nt, nv = narrow.rule_type, narrow.value

    if bt == RuleType.DOMAIN_SUFFIX:
        if nt == RuleType.DOMAIN:
            return nv == bv or nv.endswith("." + bv)
        if nt == RuleType.DOMAIN_SUFFIX:
            return nv.endswith("." + bv)
        return False

    if bt == RuleType.DOMAIN_KEYWORD:
        if nt in (RuleType.DOMAIN, RuleType.DOMAIN_SUFFIX):
            return bv in nv
        if nt == RuleType.DOMAIN_KEYWORD:
            return bv in nv and bv != nv
        return False

    if bt == RuleType.DOMAIN_WILDCARD:
        if nt == RuleType.DOMAIN:
            try:
                return _wildcard_to_regex(bv).match(nv) is not None
            except re.error:
                return False
        return False

    if bt in (RuleType.IP_CIDR, RuleType.IP_CIDR6) and nt == bt:
        bnet, _ = _parse_strict_network(bv)
        nnet, _ = _parse_strict_network(nv)
        if bnet is None or nnet is None or bnet.version != nnet.version:
            return False
        return nnet.subnet_of(bnet) and nnet != bnet

    return False


def _format_rule_brief(rule: RuleIR) -> str:
    if rule.rule_type in COMPOUND_TYPES:
        return f"{rule.rule_type.value}(...) -> {rule.policy}"
    if rule.rule_type == RuleType.FINAL:
        return f"FINAL -> {rule.policy}"
    return f"{rule.rule_type.value},{rule.value} -> {rule.policy}"


def validate_rules(rules: Iterable[RuleIR]) -> list[Diagnostic]:
    """执行单条校验 + 按 (tier 升序, 文件行序) 全局顺序流索引校验。"""
    indexed = list(enumerate(rules))
    # 稳定按 tier 升序扫描，同 tier 保持原始顺序（即文件行号顺序）
    ordered = [r for _, r in sorted(indexed, key=lambda pair: (pair[1].loc.tier, pair[0]))]

    diags: list[Diagnostic] = []
    seen_exact: dict[tuple, list[RuleIR]] = {}

    # 域名后缀哈希、关键字 3-gram 索引、预编译通配符列表与 CIDR 掩码哈希索引
    suffix_index: dict[str, list[tuple[int, RuleIR]]] = {}
    kw_short: list[tuple[int, RuleIR]] = []
    kw_trigram_index: dict[str, list[tuple[int, RuleIR]]] = {}
    prior_wildcards: list[tuple[int, RuleIR, re.Pattern[str]]] = []
    cidr4_index: dict[tuple[int, int], list[tuple[int, RuleIR]]] = {}
    seen_v4_plen: set[int] = set()
    cidr6_index: dict[tuple[int, int], list[tuple[int, RuleIR]]] = {}
    seen_v6_plen: set[int] = set()

    for order_idx, rule in enumerate(ordered):
        # 1. 单条合法性 & no-resolve 检查
        diags.extend(_validate_single_rule(rule))

        # 2. 同类型同值检查（E001_CONFLICT / W002_DUPLICATE）
        sig = rule.signature()
        exact_hit = False
        for prev in seen_exact.get(sig, ()):
            if not _targets_overlap(prev.only_targets, rule.only_targets):
                continue
            if prev.policy != rule.policy:
                if "E001_CONFLICT" not in rule.lint_ignore:
                    diags.append(
                        Diagnostic(
                            level="ERROR",
                            code="E001_CONFLICT",
                            message=(
                                f"规则冲突：{_format_rule_brief(rule)} 与前置规则 "
                                f"{prev.loc.file}:{prev.loc.line} ({_format_rule_brief(prev)}) 策略不一致"
                            ),
                            loc=rule.loc,
                            related_loc=prev.loc,
                        )
                    )
                exact_hit = True
                break
            else:
                if "W002_DUPLICATE" not in rule.lint_ignore:
                    diags.append(
                        Diagnostic(
                            level="WARN",
                            code="W002_DUPLICATE",
                            message=(
                                f"重复规则：{_format_rule_brief(rule)} 与前置规则 "
                                f"{prev.loc.file}:{prev.loc.line} 完全重复"
                            ),
                            loc=rule.loc,
                            related_loc=prev.loc,
                        )
                    )
                exact_hit = True
                break

        # 3. 宽泛覆盖检查（E002_DEAD_RULE / W001_REDUNDANT）——索引查找最早命中的前置宽泛规则
        rt = rule.rule_type
        nv = rule.value
        if not exact_hit:
            best_idx: int | None = None
            best_prev: RuleIR | None = None
            r_targets = rule.only_targets

            if rt in (RuleType.DOMAIN, RuleType.DOMAIN_SUFFIX):
                # (a) DOMAIN-SUFFIX 覆盖链（最多检查域名标签数次哈希）
                if rt == RuleType.DOMAIN:
                    for p_idx, prev in suffix_index.get(nv, ()):
                        if best_idx is not None and p_idx >= best_idx:
                            break
                        if _targets_overlap(prev.only_targets, r_targets):
                            best_idx, best_prev = p_idx, prev
                            break
                pos = nv.find(".")
                while pos != -1:
                    suf = nv[pos + 1 :]
                    for p_idx, prev in suffix_index.get(suf, ()):
                        if best_idx is not None and p_idx >= best_idx:
                            break
                        if _targets_overlap(prev.only_targets, r_targets):
                            best_idx, best_prev = p_idx, prev
                            break
                    pos = nv.find(".", pos + 1)

                # (b) DOMAIN-KEYWORD 子串覆盖
                for p_idx, prev in kw_short:
                    if best_idx is not None and p_idx >= best_idx:
                        break
                    if prev.value in nv and _targets_overlap(prev.only_targets, r_targets):
                        best_idx, best_prev = p_idx, prev
                        break
                if kw_trigram_index and len(nv) >= 3:
                    for tg in {nv[i : i + 3] for i in range(len(nv) - 2)}:
                        for p_idx, prev in kw_trigram_index.get(tg, ()):
                            if best_idx is not None and p_idx >= best_idx:
                                break
                            if prev.value in nv and _targets_overlap(
                                prev.only_targets, r_targets
                            ):
                                best_idx, best_prev = p_idx, prev
                                break

                # (c) DOMAIN-WILDCARD 通配覆盖（仅对 DOMAIN 生效）
                if rt == RuleType.DOMAIN and prior_wildcards:
                    for p_idx, prev, pat in prior_wildcards:
                        if best_idx is not None and p_idx >= best_idx:
                            break
                        if pat.match(nv) is not None and _targets_overlap(
                            prev.only_targets, r_targets
                        ):
                            best_idx, best_prev = p_idx, prev
                            break

            elif rt == RuleType.DOMAIN_KEYWORD:
                for p_idx, prev in kw_short:
                    if best_idx is not None and p_idx >= best_idx:
                        break
                    if (
                        prev.value in nv
                        and prev.value != nv
                        and _targets_overlap(prev.only_targets, r_targets)
                    ):
                        best_idx, best_prev = p_idx, prev
                        break
                if kw_trigram_index and len(nv) >= 3:
                    for tg in {nv[i : i + 3] for i in range(len(nv) - 2)}:
                        for p_idx, prev in kw_trigram_index.get(tg, ()):
                            if best_idx is not None and p_idx >= best_idx:
                                break
                            if (
                                prev.value in nv
                                and prev.value != nv
                                and _targets_overlap(prev.only_targets, r_targets)
                            ):
                                best_idx, best_prev = p_idx, prev
                                break

            elif rt == RuleType.IP_CIDR and seen_v4_plen:
                nnet, _ = _parse_strict_network(nv)
                if nnet is not None and nnet.version == 4:
                    addr = int(nnet.network_address)
                    n_plen = nnet.prefixlen
                    for plen in seen_v4_plen:
                        if plen >= n_plen:
                            continue
                        for p_idx, prev in cidr4_index.get(
                            (addr & _MASK_V4[plen], plen), ()
                        ):
                            if best_idx is not None and p_idx >= best_idx:
                                break
                            if _targets_overlap(prev.only_targets, r_targets):
                                best_idx, best_prev = p_idx, prev
                                break

            elif rt == RuleType.IP_CIDR6 and seen_v6_plen:
                nnet, _ = _parse_strict_network(nv)
                if nnet is not None and nnet.version == 6:
                    addr = int(nnet.network_address)
                    n_plen = nnet.prefixlen
                    for plen in seen_v6_plen:
                        if plen >= n_plen:
                            continue
                        for p_idx, prev in cidr6_index.get(
                            (addr & _MASK_V6[plen], plen), ()
                        ):
                            if best_idx is not None and p_idx >= best_idx:
                                break
                            if _targets_overlap(prev.only_targets, r_targets):
                                best_idx, best_prev = p_idx, prev
                                break

            if best_prev is not None:
                if best_prev.policy != rule.policy:
                    if "E002_DEAD_RULE" not in rule.lint_ignore:
                        diags.append(
                            Diagnostic(
                                level="ERROR",
                                code="E002_DEAD_RULE",
                                message=(
                                    f"死规则被吞并：{_format_rule_brief(rule)} 被前置更宽泛规则 "
                                    f"{best_prev.loc.file}:{best_prev.loc.line} ({_format_rule_brief(best_prev)}) 提前截胡"
                                ),
                                loc=rule.loc,
                                related_loc=best_prev.loc,
                            )
                        )
                else:
                    if "W001_REDUNDANT" not in rule.lint_ignore:
                        diags.append(
                            Diagnostic(
                                level="WARN",
                                code="W001_REDUNDANT",
                                message=(
                                    f"冗余规则：{_format_rule_brief(rule)} 已被前置同策略规则 "
                                    f"{best_prev.loc.file}:{best_prev.loc.line} ({_format_rule_brief(best_prev)}) 覆盖"
                                ),
                                loc=rule.loc,
                                related_loc=best_prev.loc,
                            )
                        )

        seen_exact.setdefault(sig, []).append(rule)
        if rt == RuleType.DOMAIN_SUFFIX:
            suffix_index.setdefault(nv, []).append((order_idx, rule))
        elif rt == RuleType.DOMAIN_KEYWORD:
            if len(nv) >= 3:
                kw_trigram_index.setdefault(nv[:3], []).append((order_idx, rule))
            elif nv:
                kw_short.append((order_idx, rule))
        elif rt == RuleType.DOMAIN_WILDCARD:
            try:
                prior_wildcards.append((order_idx, rule, _wildcard_to_regex(nv)))
            except re.error:
                pass
        elif rt == RuleType.IP_CIDR:
            bnet, _ = _parse_strict_network(nv)
            if bnet is not None and bnet.version == 4:
                plen = bnet.prefixlen
                seen_v4_plen.add(plen)
                cidr4_index.setdefault((int(bnet.network_address), plen), []).append(
                    (order_idx, rule)
                )
        elif rt == RuleType.IP_CIDR6:
            bnet, _ = _parse_strict_network(nv)
            if bnet is not None and bnet.version == 6:
                plen = bnet.prefixlen
                seen_v6_plen.add(plen)
                cidr6_index.setdefault((int(bnet.network_address), plen), []).append(
                    (order_idx, rule)
                )

    return diags


def validate_security_invariants(
    cfg: dict,
    apns_rules: list[RuleIR],
    *,
    source_file: str = "source/security-source.yaml",
    apns_file: str = "rules/apns.list",
) -> list[Diagnostic]:
    """保留原有安全红线校验，并统一以 Diagnostic 形式输出。"""
    diags: list[Diagnostic] = []
    src_loc = SourceLoc(file=source_file, line=1, module="security-source", tier=0)
    apns_loc = SourceLoc(file=apns_file, line=1, module="apns", tier=1)

    opts = cfg.get("options", {})
    if opts.get("use_local_host_item_for_proxy", False):
        diags.append(
            Diagnostic(
                level="ERROR",
                code="E007_INVARIANT",
                message="红线违规：options.use_local_host_item_for_proxy 必须为 false",
                loc=src_loc,
            )
        )

    for field in ("apple_local_dns_domains", "cn_cdn_direct_domains"):
        for d in cfg.get(field, []):
            if str(d).lower() in ("*.apple.com", "apple.com"):
                diags.append(
                    Diagnostic(
                        level="ERROR",
                        code="E007_INVARIANT",
                        message=f"红线违规：{field} 严禁包含宽泛域名 {d}",
                        loc=src_loc,
                    )
                )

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
            item_l = str(item).lower()
            if item_l in forbidden_bypass or "push.apple.com" in item_l:
                diags.append(
                    Diagnostic(
                        level="ERROR",
                        code="E007_INVARIANT",
                        message=f"红线违规：{field} 严禁排除 {item}",
                        loc=src_loc,
                    )
                )

    for cidr in cfg.get("desktop_tun_bypass", {}).get("route_exclude_cidrs", []):
        if cidr == "17.0.0.0/8":
            diags.append(
                Diagnostic(
                    level="ERROR",
                    code="E007_INVARIANT",
                    message="红线违规：desktop_tun_bypass.route_exclude_cidrs 严禁排除 17.0.0.0/8",
                    loc=src_loc,
                )
            )

    if not apns_rules:
        diags.append(
            Diagnostic(
                level="ERROR",
                code="E007_INVARIANT",
                message=f"{apns_file} 为空",
                loc=apns_loc,
            )
        )
        return diags

    for r in apns_rules:
        if "443" in r.value or any("443" in c.value for c in r.children):
            diags.append(
                Diagnostic(
                    level="ERROR",
                    code="E007_INVARIANT",
                    message=f"{apns_file} 严禁纳入 443 端口: {r.rule_type.value},{r.value}",
                    loc=r.loc,
                )
            )

    values = {r.value for r in apns_rules}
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
            diags.append(
                Diagnostic(
                    level="ERROR",
                    code="E007_INVARIANT",
                    message=f"{apns_file} 缺少必需 APNs 条目: {required}",
                    loc=apns_loc,
                )
            )

    return diags
