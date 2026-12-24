#!/usr/bin/env python3
"""跨客户端方言能力注册表、方言门禁与降级转译/渲染器。"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Mapping

from ir import COMPOUND_TYPES, Diagnostic, RuleIR, RuleType


class DialectAction(str, Enum):
    """某客户端对特定规则类型的支持策略。"""

    NATIVE = "NATIVE"
    TRANSFORM = "TRANSFORM"
    REJECT = "REJECT"


@dataclass(frozen=True)
class ClientSpec:
    """目标代理客户端的规则方言能力描述。"""

    name: str
    capabilities: Mapping[RuleType, DialectAction]
    type_aliases: Mapping[RuleType, str]
    allowed_options: frozenset[str]
    rule_format: str = "classical"  # "classical" | "egern_yaml" | "subconverter"


@dataclass(frozen=True)
class LoweredRule:
    """已通过特定客户端方言门禁与转译的规则表示。"""

    client: str
    rule_type: RuleType
    emitted_type: str
    value: str
    policy: str | None
    options: tuple[str, ...]
    children: tuple[LoweredRule, ...]
    source: RuleIR


_EGERN_YAML_KEYS: dict[RuleType, str] = {
    RuleType.DOMAIN: "domain",
    RuleType.DOMAIN_SUFFIX: "domain_suffix",
    RuleType.DOMAIN_KEYWORD: "domain_keyword",
    RuleType.DOMAIN_WILDCARD: "domain_wildcard",
    RuleType.DOMAIN_REGEX: "domain_regex",
    RuleType.IP_CIDR: "ip_cidr",
    RuleType.IP_CIDR6: "ip_cidr6",
    RuleType.IP_ASN: "ip_asn",
    RuleType.GEOIP: "geoip",
    RuleType.DEST_PORT: "dest_port",
    RuleType.PROTOCOL: "protocol",
    RuleType.AND: "and",
    RuleType.OR: "or",
    RuleType.NOT: "not",
}


# 覆盖仓库现有全部目标客户端（含桌面/移动端变体及 Subconverter 基线）
# 注：关于 Shadowrocket 兼容性核对：
#   - Shadowrocket 2.2+ 原生支持 Surge 风格逻辑规则 AND/OR/NOT 及 DEST-PORT，
#     且本仓库现有 modules/shadowrocket/apns-guard.module 已使用
#     AND,((IP-CIDR,17.0.0.0/8,no-resolve),(DEST-PORT,5223)),🔔 APNs 作为 5223 纯 IP 补漏；
#   - 因此在 shadowrocket 方言中保留 AND/OR/NOT 与 DEST-PORT 为 NATIVE（保证零破坏兼容），
#     同时严格 REJECT Shadowrocket iOS 不支持的 DOMAIN-WILDCARD、PROTOCOL、PROCESS-NAME、GEOSITE。
CLIENT_REGISTRY: dict[str, ClientSpec] = {
    "surge": ClientSpec(
        name="surge",
        capabilities={
            RuleType.DOMAIN: DialectAction.NATIVE,
            RuleType.DOMAIN_SUFFIX: DialectAction.NATIVE,
            RuleType.DOMAIN_KEYWORD: DialectAction.NATIVE,
            RuleType.DOMAIN_WILDCARD: DialectAction.NATIVE,
            RuleType.DOMAIN_REGEX: DialectAction.NATIVE,
            RuleType.IP_CIDR: DialectAction.NATIVE,
            RuleType.IP_CIDR6: DialectAction.NATIVE,
            RuleType.IP_ASN: DialectAction.NATIVE,
            RuleType.GEOIP: DialectAction.NATIVE,
            RuleType.GEOSITE: DialectAction.REJECT,
            RuleType.DEST_PORT: DialectAction.NATIVE,
            RuleType.PROTOCOL: DialectAction.NATIVE,
            RuleType.PROCESS_NAME: DialectAction.NATIVE,
            RuleType.AND: DialectAction.NATIVE,
            RuleType.OR: DialectAction.NATIVE,
            RuleType.NOT: DialectAction.NATIVE,
            RuleType.FINAL: DialectAction.NATIVE,
        },
        type_aliases={},
        allowed_options=frozenset(
            {
                "no-resolve",
                "extended-matching",
                "pre-matching",
                "force-remote-dns",
                "no-alert",
            }
        ),
        rule_format="classical",
    ),
    "egern": ClientSpec(
        name="egern",
        capabilities={
            RuleType.DOMAIN: DialectAction.NATIVE,
            RuleType.DOMAIN_SUFFIX: DialectAction.NATIVE,
            RuleType.DOMAIN_KEYWORD: DialectAction.NATIVE,
            RuleType.DOMAIN_WILDCARD: DialectAction.NATIVE,
            RuleType.DOMAIN_REGEX: DialectAction.NATIVE,
            RuleType.IP_CIDR: DialectAction.NATIVE,
            RuleType.IP_CIDR6: DialectAction.NATIVE,
            RuleType.IP_ASN: DialectAction.NATIVE,
            RuleType.GEOIP: DialectAction.NATIVE,
            RuleType.GEOSITE: DialectAction.REJECT,
            RuleType.DEST_PORT: DialectAction.NATIVE,
            RuleType.PROTOCOL: DialectAction.NATIVE,
            RuleType.PROCESS_NAME: DialectAction.REJECT,
            RuleType.AND: DialectAction.NATIVE,
            RuleType.OR: DialectAction.NATIVE,
            RuleType.NOT: DialectAction.NATIVE,
            RuleType.FINAL: DialectAction.NATIVE,
        },
        type_aliases=_EGERN_YAML_KEYS,
        allowed_options=frozenset({"no-resolve"}),
        rule_format="egern_yaml",
    ),
    "shadowrocket": ClientSpec(
        name="shadowrocket",
        capabilities={
            RuleType.DOMAIN: DialectAction.NATIVE,
            RuleType.DOMAIN_SUFFIX: DialectAction.NATIVE,
            RuleType.DOMAIN_KEYWORD: DialectAction.NATIVE,
            RuleType.DOMAIN_WILDCARD: DialectAction.REJECT,
            RuleType.DOMAIN_REGEX: DialectAction.NATIVE,
            RuleType.IP_CIDR: DialectAction.NATIVE,
            RuleType.IP_CIDR6: DialectAction.NATIVE,
            RuleType.IP_ASN: DialectAction.NATIVE,
            RuleType.GEOIP: DialectAction.NATIVE,
            RuleType.GEOSITE: DialectAction.REJECT,
            RuleType.DEST_PORT: DialectAction.NATIVE,
            RuleType.PROTOCOL: DialectAction.REJECT,
            RuleType.PROCESS_NAME: DialectAction.REJECT,
            RuleType.AND: DialectAction.NATIVE,
            RuleType.OR: DialectAction.NATIVE,
            RuleType.NOT: DialectAction.NATIVE,
            RuleType.FINAL: DialectAction.NATIVE,
        },
        type_aliases={},
        allowed_options=frozenset({"no-resolve"}),
        rule_format="classical",
    ),
    "stash": ClientSpec(
        name="stash",
        capabilities={
            RuleType.DOMAIN: DialectAction.NATIVE,
            RuleType.DOMAIN_SUFFIX: DialectAction.NATIVE,
            RuleType.DOMAIN_KEYWORD: DialectAction.NATIVE,
            RuleType.DOMAIN_WILDCARD: DialectAction.NATIVE,
            RuleType.DOMAIN_REGEX: DialectAction.NATIVE,
            RuleType.IP_CIDR: DialectAction.NATIVE,
            RuleType.IP_CIDR6: DialectAction.NATIVE,
            RuleType.IP_ASN: DialectAction.NATIVE,
            RuleType.GEOIP: DialectAction.NATIVE,
            RuleType.GEOSITE: DialectAction.NATIVE,
            RuleType.DEST_PORT: DialectAction.TRANSFORM,
            RuleType.PROTOCOL: DialectAction.TRANSFORM,
            RuleType.PROCESS_NAME: DialectAction.REJECT,
            RuleType.AND: DialectAction.NATIVE,
            RuleType.OR: DialectAction.NATIVE,
            RuleType.NOT: DialectAction.NATIVE,
            RuleType.FINAL: DialectAction.TRANSFORM,
        },
        type_aliases={
            RuleType.DEST_PORT: "DST-PORT",
            RuleType.PROTOCOL: "NETWORK",
            RuleType.FINAL: "MATCH",
        },
        allowed_options=frozenset({"no-resolve"}),
        rule_format="classical",
    ),
    "mihomo": ClientSpec(
        name="mihomo",
        capabilities={
            RuleType.DOMAIN: DialectAction.NATIVE,
            RuleType.DOMAIN_SUFFIX: DialectAction.NATIVE,
            RuleType.DOMAIN_KEYWORD: DialectAction.NATIVE,
            RuleType.DOMAIN_WILDCARD: DialectAction.NATIVE,
            RuleType.DOMAIN_REGEX: DialectAction.NATIVE,
            RuleType.IP_CIDR: DialectAction.NATIVE,
            RuleType.IP_CIDR6: DialectAction.NATIVE,
            RuleType.IP_ASN: DialectAction.NATIVE,
            RuleType.GEOIP: DialectAction.NATIVE,
            RuleType.GEOSITE: DialectAction.NATIVE,
            RuleType.DEST_PORT: DialectAction.TRANSFORM,
            RuleType.PROTOCOL: DialectAction.TRANSFORM,
            RuleType.PROCESS_NAME: DialectAction.NATIVE,
            RuleType.AND: DialectAction.NATIVE,
            RuleType.OR: DialectAction.NATIVE,
            RuleType.NOT: DialectAction.NATIVE,
            RuleType.FINAL: DialectAction.TRANSFORM,
        },
        type_aliases={
            RuleType.DEST_PORT: "DST-PORT",
            RuleType.PROTOCOL: "NETWORK",
            RuleType.FINAL: "MATCH",
        },
        allowed_options=frozenset({"no-resolve"}),
        rule_format="classical",
    ),
    "mihomo_desktop": ClientSpec(
        name="mihomo_desktop",
        capabilities={
            RuleType.DOMAIN: DialectAction.NATIVE,
            RuleType.DOMAIN_SUFFIX: DialectAction.NATIVE,
            RuleType.DOMAIN_KEYWORD: DialectAction.NATIVE,
            RuleType.DOMAIN_WILDCARD: DialectAction.NATIVE,
            RuleType.DOMAIN_REGEX: DialectAction.NATIVE,
            RuleType.IP_CIDR: DialectAction.NATIVE,
            RuleType.IP_CIDR6: DialectAction.NATIVE,
            RuleType.IP_ASN: DialectAction.NATIVE,
            RuleType.GEOIP: DialectAction.NATIVE,
            RuleType.GEOSITE: DialectAction.NATIVE,
            RuleType.DEST_PORT: DialectAction.TRANSFORM,
            RuleType.PROTOCOL: DialectAction.TRANSFORM,
            RuleType.PROCESS_NAME: DialectAction.NATIVE,
            RuleType.AND: DialectAction.NATIVE,
            RuleType.OR: DialectAction.NATIVE,
            RuleType.NOT: DialectAction.NATIVE,
            RuleType.FINAL: DialectAction.TRANSFORM,
        },
        type_aliases={
            RuleType.DEST_PORT: "DST-PORT",
            RuleType.PROTOCOL: "NETWORK",
            RuleType.FINAL: "MATCH",
        },
        allowed_options=frozenset({"no-resolve"}),
        rule_format="classical",
    ),
    "subconverter": ClientSpec(
        name="subconverter",
        capabilities={
            RuleType.DOMAIN: DialectAction.NATIVE,
            RuleType.DOMAIN_SUFFIX: DialectAction.NATIVE,
            RuleType.DOMAIN_KEYWORD: DialectAction.NATIVE,
            RuleType.DOMAIN_WILDCARD: DialectAction.REJECT,
            RuleType.DOMAIN_REGEX: DialectAction.REJECT,
            RuleType.IP_CIDR: DialectAction.NATIVE,
            RuleType.IP_CIDR6: DialectAction.NATIVE,
            RuleType.IP_ASN: DialectAction.NATIVE,
            RuleType.GEOIP: DialectAction.NATIVE,
            RuleType.GEOSITE: DialectAction.REJECT,
            RuleType.DEST_PORT: DialectAction.REJECT,
            RuleType.PROTOCOL: DialectAction.REJECT,
            RuleType.PROCESS_NAME: DialectAction.REJECT,
            RuleType.AND: DialectAction.REJECT,
            RuleType.OR: DialectAction.REJECT,
            RuleType.NOT: DialectAction.REJECT,
            RuleType.FINAL: DialectAction.NATIVE,
        },
        type_aliases={},
        allowed_options=frozenset({"no-resolve"}),
        rule_format="subconverter",
    ),
}

# 用于默认跨端一致回归测试的 6 端运行时目标
RUNTIME_CLIENTS: tuple[str, ...] = (
    "surge",
    "egern",
    "shadowrocket",
    "stash",
    "mihomo",
    "mihomo_desktop",
)


def get_client_spec(client: str | ClientSpec) -> ClientSpec:
    if isinstance(client, ClientSpec):
        return client
    if client not in CLIENT_REGISTRY:
        raise KeyError(f"未注册的客户端方言: '{client}'")
    return CLIENT_REGISTRY[client]


def lower_rule_for_client(
    rule: RuleIR,
    client: str | ClientSpec,
    *,
    inherited_ignore: frozenset[str] = frozenset(),
) -> tuple[LoweredRule | None, list[Diagnostic]]:
    """按目标客户端方言门禁递归转译单条 RuleIR。

    - 若规则通过 `only_targets` 限定了目标端且不含当前端，则静默跳过返回 `(None, [])`；
    - 若规则类型命中 `REJECT`，返回 `E005_DIALECT_UNSUPPORTED`；
    - 若选项不在 `allowed_options` 内，返回 `E006_OPTION_UNSUPPORTED`。
    """
    spec = get_client_spec(client)
    effective_ignore = inherited_ignore | rule.lint_ignore

    # 仅针对指定目标客户端生效的规则在非目标端静默跳过
    if rule.only_targets and spec.name not in rule.only_targets:
        return None, []

    diags: list[Diagnostic] = []
    action = spec.capabilities.get(rule.rule_type, DialectAction.REJECT)
    if action == DialectAction.REJECT:
        if "E005_DIALECT_UNSUPPORTED" not in effective_ignore:
            diags.append(
                Diagnostic(
                    level="ERROR",
                    code="E005_DIALECT_UNSUPPORTED",
                    message=(
                        f"客户端 '{spec.name}' 不支持规则类型 '{rule.rule_type.value}'"
                        "（若为特定端专有规则，请使用 # only:<clients> 标注）"
                    ),
                    loc=rule.loc,
                )
            )
        return None, diags

    for opt in rule.options:
        if opt not in spec.allowed_options:
            if "E006_OPTION_UNSUPPORTED" not in effective_ignore:
                diags.append(
                    Diagnostic(
                        level="ERROR",
                        code="E006_OPTION_UNSUPPORTED",
                        message=(
                            f"客户端 '{spec.name}' 不支持规则选项 '{opt}'"
                            f"（允许选项：{sorted(spec.allowed_options)}）"
                        ),
                        loc=rule.loc,
                    )
                )

    lowered_children: list[LoweredRule] = []
    if rule.rule_type in COMPOUND_TYPES:
        for child in rule.children:
            l_child, c_diags = lower_rule_for_client(
                child, spec, inherited_ignore=effective_ignore
            )
            diags.extend(c_diags)
            if l_child is not None:
                lowered_children.append(l_child)
        if any(d.level == "ERROR" for d in diags):
            return None, diags

    if any(d.level == "ERROR" for d in diags):
        return None, diags

    if action == DialectAction.TRANSFORM:
        emitted_type = spec.type_aliases[rule.rule_type]
    else:
        emitted_type = spec.type_aliases.get(rule.rule_type, rule.rule_type.value)

    lowered = LoweredRule(
        client=spec.name,
        rule_type=rule.rule_type,
        emitted_type=emitted_type,
        value=rule.value,
        policy=rule.policy,
        options=rule.options,
        children=tuple(lowered_children),
        source=rule,
    )
    return lowered, diags


def lower_rules_for_client(
    rules: list[RuleIR],
    client: str | ClientSpec,
) -> tuple[list[LoweredRule], list[Diagnostic]]:
    """批量转译规则列表，收集全部方言诊断。"""
    lowered_list: list[LoweredRule] = []
    all_diags: list[Diagnostic] = []
    for rule in rules:
        lowered, diags = lower_rule_for_client(rule, client)
        all_diags.extend(diags)
        if lowered is not None:
            lowered_list.append(lowered)
    return lowered_list, all_diags


def render_classical(
    lowered: LoweredRule,
    *,
    policy_override: str | None = None,
    include_policy: bool = True,
) -> str:
    """将 LoweredRule 渲染为 Surge / Shadowrocket / Stash / Mihomo classical 规则字符串。"""
    policy = policy_override if policy_override is not None else lowered.policy

    if lowered.rule_type == RuleType.FINAL:
        if include_policy and policy:
            return f"{lowered.emitted_type},{policy}"
        return lowered.emitted_type

    if lowered.rule_type in COMPOUND_TYPES:
        inner = ",".join(
            f"({render_classical(c, include_policy=False)})" for c in lowered.children
        )
        parts = [lowered.emitted_type, f"({inner})"]
        if include_policy and policy:
            parts.append(policy)
        parts.extend(lowered.options)
        return ",".join(parts)

    parts = [lowered.emitted_type, lowered.value]
    if include_policy and policy:
        parts.append(policy)
    parts.extend(lowered.options)
    return ",".join(parts)


def render_subconverter_ruleset(
    lowered: LoweredRule,
    *,
    policy_override: str | None = None,
) -> str:
    """将 LoweredRule 渲染为 Subconverter `ruleset=POLICY,[]TYPE,VALUE[,OPTIONS]` 行。"""
    policy = policy_override if policy_override is not None else lowered.policy
    if not policy:
        raise ValueError(f"Subconverter 规则缺少策略名: {lowered}")
    pure = render_classical(lowered, include_policy=False)
    return f"ruleset={policy},[]{pure}"


def render_egern_yaml(
    lowered: LoweredRule,
    *,
    policy_override: str | None = None,
    indent: int = 2,
    include_policy: bool = True,
) -> str:
    """将 LoweredRule 渲染为 Egern YAML 规则块。"""
    pad = " " * indent
    inner_pad = " " * (indent + 4)
    key = lowered.emitted_type
    policy = policy_override if policy_override is not None else lowered.policy

    if lowered.rule_type in COMPOUND_TYPES:
        lines = [f"{pad}- {key}:", f"{inner_pad}match:"]
        for child in lowered.children:
            lines.append(
                render_egern_yaml(
                    child,
                    indent=indent + 6,
                    include_policy=False,
                )
            )
        if include_policy and policy:
            lines.append(f'{inner_pad}policy: "{policy}"')
        return "\n".join(lines)

    lines = [
        f"{pad}- {key}:",
        f'{inner_pad}match: "{lowered.value}"',
    ]
    if "no-resolve" in lowered.options:
        lines.append(f"{inner_pad}no_resolve: true")
    if include_policy and policy:
        lines.append(f'{inner_pad}policy: "{policy}"')
    return "\n".join(lines)
