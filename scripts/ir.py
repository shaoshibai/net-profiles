#!/usr/bin/env python3
"""统一分流规则中间表示（IR）及 .list / .yaml / .ini 解析器。"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import ipaddress
from pathlib import Path
import re
from typing import Any
import yaml


class RuleType(str, Enum):
    """统一规则类型枚举（IR 内部规范化为 DEST-PORT 与 PROTOCOL）。"""

    DOMAIN = "DOMAIN"
    DOMAIN_SUFFIX = "DOMAIN-SUFFIX"
    DOMAIN_KEYWORD = "DOMAIN-KEYWORD"
    DOMAIN_WILDCARD = "DOMAIN-WILDCARD"
    DOMAIN_REGEX = "DOMAIN-REGEX"
    IP_CIDR = "IP-CIDR"
    IP_CIDR6 = "IP-CIDR6"
    IP_ASN = "IP-ASN"
    GEOIP = "GEOIP"
    GEOSITE = "GEOSITE"
    DEST_PORT = "DEST-PORT"
    PROTOCOL = "PROTOCOL"
    PROCESS_NAME = "PROCESS-NAME"
    AND = "AND"
    OR = "OR"
    NOT = "NOT"
    FINAL = "FINAL"


# 外部规则方言关键字 -> 统一 IR 类型映射
RULE_TYPE_ALIASES: dict[str, RuleType] = {
    "DOMAIN": RuleType.DOMAIN,
    "DOMAIN-SUFFIX": RuleType.DOMAIN_SUFFIX,
    "DOMAIN-KEYWORD": RuleType.DOMAIN_KEYWORD,
    "DOMAIN-WILDCARD": RuleType.DOMAIN_WILDCARD,
    "DOMAIN-REGEX": RuleType.DOMAIN_REGEX,
    "IP-CIDR": RuleType.IP_CIDR,
    "IP-CIDR6": RuleType.IP_CIDR6,
    "IP-ASN": RuleType.IP_ASN,
    "GEOIP": RuleType.GEOIP,
    "GEOSITE": RuleType.GEOSITE,
    "DEST-PORT": RuleType.DEST_PORT,
    "DST-PORT": RuleType.DEST_PORT,
    "PROTOCOL": RuleType.PROTOCOL,
    "NETWORK": RuleType.PROTOCOL,
    "PROCESS-NAME": RuleType.PROCESS_NAME,
    "AND": RuleType.AND,
    "OR": RuleType.OR,
    "NOT": RuleType.NOT,
    "FINAL": RuleType.FINAL,
    "MATCH": RuleType.FINAL,
}

# Egern YAML 键名 -> 统一 IR 类型映射
EGERN_TYPE_ALIASES: dict[str, RuleType] = {
    "domain": RuleType.DOMAIN,
    "domain_suffix": RuleType.DOMAIN_SUFFIX,
    "domain_keyword": RuleType.DOMAIN_KEYWORD,
    "domain_wildcard": RuleType.DOMAIN_WILDCARD,
    "domain_regex": RuleType.DOMAIN_REGEX,
    "ip_cidr": RuleType.IP_CIDR,
    "ip_cidr6": RuleType.IP_CIDR6,
    "ip_asn": RuleType.IP_ASN,
    "asn": RuleType.IP_ASN,
    "geoip": RuleType.GEOIP,
    "dest_port": RuleType.DEST_PORT,
    "protocol": RuleType.PROTOCOL,
    "process_name": RuleType.PROCESS_NAME,
    "and": RuleType.AND,
    "or": RuleType.OR,
    "not": RuleType.NOT,
    "default": RuleType.FINAL,
}

KNOWN_RULE_OPTIONS: frozenset[str] = frozenset(
    {
        "no-resolve",
        "extended-matching",
        "pre-matching",
        "force-remote-dns",
        "no-alert",
        "update-interval",
    }
)

COMPOUND_TYPES: frozenset[RuleType] = frozenset(
    {RuleType.AND, RuleType.OR, RuleType.NOT}
)
IP_BASED_TYPES: frozenset[RuleType] = frozenset(
    {RuleType.IP_CIDR, RuleType.IP_CIDR6, RuleType.IP_ASN, RuleType.GEOIP}
)
DOMAIN_TYPES: frozenset[RuleType] = frozenset(
    {
        RuleType.DOMAIN,
        RuleType.DOMAIN_SUFFIX,
        RuleType.DOMAIN_KEYWORD,
        RuleType.DOMAIN_WILDCARD,
        RuleType.DOMAIN_REGEX,
    }
)

_ONLY_RE = re.compile(r"\bonly:([A-Za-z0-9_,-]+)")
_IGNORE_RE = re.compile(r"\blint:ignore=([A-Za-z0-9_,-]+)")


@dataclass(frozen=True)
class SourceLoc:
    """规则源码定位。"""

    file: str
    line: int
    module: str = ""
    tier: int = 0


@dataclass(frozen=True)
class RuleIR:
    """不可变分流规则中间表示。"""

    rule_type: RuleType
    value: str
    policy: str | None = None
    options: tuple[str, ...] = ()
    children: tuple[RuleIR, ...] = ()
    loc: SourceLoc = field(default_factory=lambda: SourceLoc("<memory>", 0, "", 0))
    only_targets: frozenset[str] = field(default_factory=frozenset)
    lint_ignore: frozenset[str] = field(default_factory=frozenset)

    def with_policy(self, policy: str | None) -> RuleIR:
        return RuleIR(
            rule_type=self.rule_type,
            value=self.value,
            policy=policy,
            options=self.options,
            children=self.children,
            loc=self.loc,
            only_targets=self.only_targets,
            lint_ignore=self.lint_ignore,
        )

    def with_meta(
        self,
        *,
        loc: SourceLoc | None = None,
        only_targets: frozenset[str] | None = None,
        lint_ignore: frozenset[str] | None = None,
    ) -> RuleIR:
        return RuleIR(
            rule_type=self.rule_type,
            value=self.value,
            policy=self.policy,
            options=self.options,
            children=self.children,
            loc=loc if loc is not None else self.loc,
            only_targets=only_targets if only_targets is not None else self.only_targets,
            lint_ignore=lint_ignore if lint_ignore is not None else self.lint_ignore,
        )

    def signature(self) -> tuple[Any, ...]:
        """返回用于去重/冲突判定的规范化结构签名（不含策略名）。"""
        if self.rule_type in COMPOUND_TYPES:
            return (self.rule_type.value, tuple(c.signature() for c in self.children))
        return (self.rule_type.value, self.value)


@dataclass(frozen=True)
class Diagnostic:
    """编译期校验与方言门禁诊断信息。"""

    level: str  # "ERROR" | "WARN"
    code: str
    message: str
    loc: SourceLoc
    related_loc: SourceLoc | None = None


def normalize_domain(value: str) -> str:
    """规范化域名：全小写并去除首尾空白与首尾点。"""
    return value.strip().lower().strip(".")


def normalize_value(rule_type: RuleType, raw_value: str) -> str:
    """按规则类型规范化值字段。"""
    v = raw_value.strip()
    if rule_type in (
        RuleType.DOMAIN,
        RuleType.DOMAIN_SUFFIX,
        RuleType.DOMAIN_KEYWORD,
        RuleType.DOMAIN_WILDCARD,
    ):
        return normalize_domain(v)
    if rule_type == RuleType.GEOIP:
        return v.upper()
    if rule_type == RuleType.GEOSITE:
        return v.lower()
    if rule_type == RuleType.PROTOCOL:
        return v.upper()
    if rule_type in (RuleType.IP_CIDR, RuleType.IP_CIDR6):
        return v.lower()
    # DOMAIN-REGEX / PROCESS-NAME / DEST-PORT / IP-ASN 保持原样（仅去首尾空白）
    return v


def extract_directives(comment: str) -> tuple[frozenset[str], frozenset[str]]:
    """从注释文本提取 only:c1,c2 与 lint:ignore=CODE1,CODE2 注解。"""
    only_targets: set[str] = set()
    lint_ignore: set[str] = set()
    for m in _ONLY_RE.finditer(comment):
        for token in m.group(1).split(","):
            t = token.strip()
            if t:
                only_targets.add(t)
    for m in _IGNORE_RE.finditer(comment):
        for token in m.group(1).split(","):
            t = token.strip()
            if t:
                lint_ignore.add(t)
    return frozenset(only_targets), frozenset(lint_ignore)


def _has_closing_quote(text: str, start: int, quote: str) -> bool:
    """检查从 start 起是否存在未转义的闭合引号。"""
    escaped = False
    for ch in text[start:]:
        if escaped:
            escaped = False
            continue
        if ch == "\\":
            escaped = True
            continue
        if ch == quote:
            return True
    return False


def _strip_outer_quotes(val: str) -> str:
    """剥离成对首尾引号（保留正则反斜杠转义，仅还原同种引号转义）。"""
    if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
        q = val[0]
        return val[1:-1].replace(f"\\{q}", q)
    return val


def split_inline_comment(line: str) -> tuple[str, str]:
    """分离行主体与行尾 `# ...` 注释（保护引号、字符集 `[]`、量词 `{}` 及无前导空白的 `#`）。"""
    in_quote: str | None = None
    in_bracket = False
    brace_depth = 0
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\":
            escaped = True
            continue
        if in_quote:
            if ch == in_quote:
                in_quote = None
            continue
        if in_bracket:
            if ch == "]":
                in_bracket = False
            continue
        if ch in ('"', "'") and _has_closing_quote(line, idx + 1, ch):
            in_quote = ch
            continue
        if ch == "[":
            in_bracket = True
            continue
        if ch == "{":
            brace_depth += 1
            continue
        if ch == "}" and brace_depth > 0:
            brace_depth -= 1
            continue
        if ch == "#" and brace_depth == 0 and (idx == 0 or line[idx - 1].isspace()):
            return line[:idx].rstrip(), line[idx + 1 :].strip()
    return line.rstrip(), ""


def split_top_level(expr: str, sep: str = ",") -> list[str]:
    """按顶层分隔符切分表达式，忽略 `()`、`[]`、`{}`、引号及反斜杠转义内的分隔符。"""
    parts: list[str] = []
    buf: list[str] = []
    in_quote: str | None = None
    in_bracket = False
    paren_depth = 0
    brace_depth = 0
    escaped = False

    for idx, ch in enumerate(expr):
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if ch == "\\":
            buf.append(ch)
            escaped = True
            continue
        if in_quote:
            buf.append(ch)
            if ch == in_quote:
                in_quote = None
            continue
        if in_bracket:
            buf.append(ch)
            if ch == "]":
                in_bracket = False
            continue
        if ch in ('"', "'") and _has_closing_quote(expr, idx + 1, ch):
            in_quote = ch
            buf.append(ch)
            continue
        if ch == "[":
            in_bracket = True
            buf.append(ch)
            continue
        if ch == "(":
            paren_depth += 1
            buf.append(ch)
        elif ch == ")":
            paren_depth -= 1
            if paren_depth < 0:
                raise ValueError(f"括号不匹配: {expr}")
            buf.append(ch)
        elif ch == "{":
            brace_depth += 1
            buf.append(ch)
        elif ch == "}" and brace_depth > 0:
            brace_depth -= 1
            buf.append(ch)
        elif ch == sep and paren_depth == 0 and brace_depth == 0:
            parts.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)

    parts.append("".join(buf).strip())
    if paren_depth != 0:
        raise ValueError(f"括号不匹配: {expr}")
    return parts


def parse_rule_line(
    raw_line: str,
    *,
    loc: SourceLoc,
    has_policy: bool = False,
    default_policy: str | None = None,
    inherited_only: frozenset[str] = frozenset(),
    inherited_ignore: frozenset[str] = frozenset(),
) -> RuleIR:
    """解析单条 classical 格式规则（含递归 AND/OR/NOT 与行尾注解）。"""
    body, comment = split_inline_comment(raw_line)
    body = body.strip()
    if not body:
        raise ValueError("空规则行")

    inline_only, inline_ignore = extract_directives(comment)
    only_targets = inherited_only | inline_only
    lint_ignore = inherited_ignore | inline_ignore

    return _parse_rule_body(
        body,
        loc=loc,
        has_policy=has_policy,
        default_policy=default_policy,
        only_targets=only_targets,
        lint_ignore=lint_ignore,
    )


def _parse_rule_body(
    body: str,
    *,
    loc: SourceLoc,
    has_policy: bool,
    default_policy: str | None,
    only_targets: frozenset[str],
    lint_ignore: frozenset[str],
) -> RuleIR:
    parts = split_top_level(body, ",")
    raw_type = parts[0].strip().upper()
    rule_type = RULE_TYPE_ALIASES.get(raw_type)
    if rule_type is None:
        raise ValueError(f"不支持的规则类型 '{parts[0]}': {body}")

    # FINAL / MATCH
    if rule_type == RuleType.FINAL:
        if has_policy:
            if len(parts) < 2 or not parts[1]:
                raise ValueError(f"{raw_type} 规则缺少策略名: {body}")
            policy = _strip_outer_quotes(parts[1].strip())
        else:
            policy = (
                _strip_outer_quotes(parts[1].strip())
                if len(parts) >= 2 and parts[1]
                else default_policy
            )
        return RuleIR(
            rule_type=RuleType.FINAL,
            value="",
            policy=policy,
            options=(),
            children=(),
            loc=loc,
            only_targets=only_targets,
            lint_ignore=lint_ignore,
        )

    # 复合逻辑规则 AND / OR / NOT
    if rule_type in COMPOUND_TYPES:
        if len(parts) < 2:
            raise ValueError(f"逻辑规则 {raw_type} 缺少子条件: {body}")
        group_expr = parts[1].strip()
        if not (group_expr.startswith("(") and group_expr.endswith(")")):
            raise ValueError(f"逻辑规则 {raw_type} 子条件必须使用括号包裹: {body}")

        inner = group_expr[1:-1].strip()
        raw_children = split_top_level(inner, ",")
        children: list[RuleIR] = []
        for child_expr in raw_children:
            c = child_expr.strip()
            if not (c.startswith("(") and c.endswith(")")):
                raise ValueError(f"逻辑规则 {raw_type} 子项必须使用括号包裹: {child_expr}")
            child_ir = _parse_rule_body(
                c[1:-1].strip(),
                loc=loc,
                has_policy=False,
                default_policy=None,
                only_targets=only_targets,
                lint_ignore=lint_ignore,
            )
            children.append(child_ir)

        policy: str | None = default_policy
        raw_options: list[str] = []
        if has_policy:
            if len(parts) < 3 or not parts[2]:
                raise ValueError(f"逻辑规则 {raw_type} 缺少策略名: {body}")
            policy = _strip_outer_quotes(parts[2].strip())
            raw_options = [p.strip().lower() for p in parts[3:] if p.strip()]
        else:
            raw_options = [p.strip().lower() for p in parts[2:] if p.strip()]

        return RuleIR(
            rule_type=rule_type,
            value="",
            policy=policy,
            options=tuple(raw_options),
            children=tuple(children),
            loc=loc,
            only_targets=only_targets,
            lint_ignore=lint_ignore,
        )

    # 普通原子规则
    if len(parts) < 2 or not parts[1]:
        raise ValueError(f"规则 {raw_type} 缺少匹配值: {body}")

    val = normalize_value(rule_type, _strip_outer_quotes(parts[1].strip()))
    policy = default_policy
    raw_options = []

    if has_policy:
        if len(parts) < 3 or not parts[2]:
            raise ValueError(f"规则 {raw_type} 缺少策略名: {body}")
        policy = _strip_outer_quotes(parts[2].strip())
        raw_options = [p.strip().lower() for p in parts[3:] if p.strip()]
    else:
        for opt in parts[2:]:
            opt_clean = opt.strip().lower()
            if not opt_clean:
                continue
            raw_options.append(opt_clean)

    return RuleIR(
        rule_type=rule_type,
        value=val,
        policy=policy,
        options=tuple(raw_options),
        children=(),
        loc=loc,
        only_targets=only_targets,
        lint_ignore=lint_ignore,
    )


def parse_list_file(
    path: Path,
    *,
    root: Path | None = None,
    module: str = "",
    tier: int = 0,
    has_policy: bool = False,
    default_policy: str | None = None,
    reject_inline_policy: bool = False,
) -> tuple[list[RuleIR], list[Diagnostic]]:
    """解析 .list 纯规则或完整策略规则文件，支持行尾及前导注释注解。"""
    rel_file = str(path.relative_to(root)) if root and path.is_relative_to(root) else str(path)
    rules: list[RuleIR] = []
    diags: list[Diagnostic] = []

    pending_only: frozenset[str] = frozenset()
    pending_ignore: frozenset[str] = frozenset()

    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        stripped = raw.strip()
        if not stripped:
            pending_only = frozenset()
            pending_ignore = frozenset()
            continue
        if stripped.startswith("#") or stripped.startswith(";"):
            c_only, c_ignore = extract_directives(stripped[1:])
            if c_only or c_ignore:
                pending_only = pending_only | c_only
                pending_ignore = pending_ignore | c_ignore
            continue

        loc = SourceLoc(file=rel_file, line=lineno, module=module, tier=tier)
        try:
            rule = parse_rule_line(
                raw,
                loc=loc,
                has_policy=has_policy,
                default_policy=default_policy,
                inherited_only=pending_only,
                inherited_ignore=pending_ignore,
            )
            if reject_inline_policy and not has_policy:
                bad_opts = [o for o in rule.options if o not in KNOWN_RULE_OPTIONS]
                if bad_opts:
                    diags.append(
                        Diagnostic(
                            level="ERROR",
                            code="E004_BAD_VALUE",
                            message=(
                                f"纯规则源不允许包含策略名或未知参数 {bad_opts}: {stripped}"
                            ),
                            loc=loc,
                        )
                    )
                    pending_only = frozenset()
                    pending_ignore = frozenset()
                    continue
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


class _LineTrackedLoader(yaml.SafeLoader):
    """记录 YAML 节点源码行号的轻量 SafeLoader。"""


def _load_yaml_node_lines(text: str) -> yaml.Node | None:
    return yaml.compose(text, Loader=_LineTrackedLoader)


def _extract_directives_from_yaml_lines(
    raw_lines: list[str], lineno: int
) -> tuple[frozenset[str], frozenset[str]]:
    """提取 YAML 某一行行尾以及紧邻上方注释行上的 only/lint:ignore 注解。"""
    only_targets: set[str] = set()
    lint_ignore: set[str] = set()

    if 1 <= lineno <= len(raw_lines):
        _, inline_comment = split_inline_comment(raw_lines[lineno - 1])
        o, i = extract_directives(inline_comment)
        only_targets.update(o)
        lint_ignore.update(i)

    # 向上检查紧邻的纯注释指令行
    cur = lineno - 2
    while cur >= 0:
        s = raw_lines[cur].strip()
        if not s:
            break
        if s.startswith("#"):
            o, i = extract_directives(s[1:])
            if o or i:
                only_targets.update(o)
                lint_ignore.update(i)
                cur -= 1
                continue
            break
        break

    return frozenset(only_targets), frozenset(lint_ignore)


def _parse_egern_dict_rule(
    entry: dict[str, Any],
    *,
    loc: SourceLoc,
    default_policy: str | None,
    only_targets: frozenset[str],
    lint_ignore: frozenset[str],
) -> RuleIR:
    if len(entry) != 1:
        raise ValueError(f"Egern 规则对象必须仅包含单个规则类型键: {entry}")
    raw_key, body = next(iter(entry.items()))
    rule_type = EGERN_TYPE_ALIASES.get(str(raw_key).lower())
    if rule_type is None:
        raise ValueError(f"不支持的 Egern YAML 规则类型 '{raw_key}'")
    if not isinstance(body, dict):
        raise ValueError(f"Egern 规则 '{raw_key}' 内容必须为映射对象")

    policy = body.get("policy", default_policy)
    opts: list[str] = []
    if body.get("no_resolve") is True:
        opts.append("no-resolve")

    if rule_type == RuleType.FINAL:
        return RuleIR(
            rule_type=RuleType.FINAL,
            value="",
            policy=str(policy) if policy is not None else None,
            options=(),
            children=(),
            loc=loc,
            only_targets=only_targets,
            lint_ignore=lint_ignore,
        )

    if rule_type in COMPOUND_TYPES:
        raw_match = body.get("match")
        if isinstance(raw_match, dict):
            raw_children = [raw_match]
        elif isinstance(raw_match, list):
            raw_children = raw_match
        else:
            raise ValueError(f"Egern 逻辑规则 '{raw_key}' 缺少 match 子项")
        children = tuple(
            _parse_egern_dict_rule(
                c,
                loc=loc,
                default_policy=None,
                only_targets=only_targets,
                lint_ignore=lint_ignore,
            )
            for c in raw_children
        )
        return RuleIR(
            rule_type=rule_type,
            value="",
            policy=str(policy) if policy is not None else None,
            options=tuple(opts),
            children=children,
            loc=loc,
            only_targets=only_targets,
            lint_ignore=lint_ignore,
        )

    match_val = body.get("match")
    if match_val is None:
        raise ValueError(f"Egern 规则 '{raw_key}' 缺少 match 字段")
    return RuleIR(
        rule_type=rule_type,
        value=normalize_value(rule_type, str(match_val)),
        policy=str(policy) if policy is not None else None,
        options=tuple(opts),
        children=(),
        loc=loc,
        only_targets=only_targets,
        lint_ignore=lint_ignore,
    )


def parse_yaml_rules_file(
    path: Path,
    *,
    root: Path | None = None,
    module: str = "",
    tier: int = 0,
    has_policy: bool = False,
    default_policy: str | None = None,
) -> tuple[list[RuleIR], list[Diagnostic]]:
    """解析 .yaml 规则源（支持 Clash payload: / rules: / +rules: 及 Egern YAML 规则列表）。"""
    rel_file = str(path.relative_to(root)) if root and path.is_relative_to(root) else str(path)
    text = path.read_text(encoding="utf-8")
    raw_lines = text.splitlines()
    root_node = _load_yaml_node_lines(text)

    rules: list[RuleIR] = []
    diags: list[Diagnostic] = []
    if root_node is None:
        return rules, diags

    seq_node: yaml.SequenceNode | None = None
    if isinstance(root_node, yaml.SequenceNode):
        seq_node = root_node
    elif isinstance(root_node, yaml.MappingNode):
        for k_node, v_node in root_node.value:
            if k_node.value in ("payload", "rules", "+rules") and isinstance(
                v_node, yaml.SequenceNode
            ):
                seq_node = v_node
                break

    if seq_node is None:
        return rules, diags

    loader = yaml.SafeLoader(text)
    try:
        for item_node in seq_node.value:
            lineno = item_node.start_mark.line + 1
            loc = SourceLoc(file=rel_file, line=lineno, module=module, tier=tier)
            only_targets, lint_ignore = _extract_directives_from_yaml_lines(
                raw_lines, lineno
            )
            item_val = loader.construct_object(item_node, deep=True)
            try:
                if isinstance(item_val, str):
                    rule = parse_rule_line(
                        item_val,
                        loc=loc,
                        has_policy=has_policy,
                        default_policy=default_policy,
                        inherited_only=only_targets,
                        inherited_ignore=lint_ignore,
                    )
                elif isinstance(item_val, dict):
                    rule = _parse_egern_dict_rule(
                        item_val,
                        loc=loc,
                        default_policy=default_policy,
                        only_targets=only_targets,
                        lint_ignore=lint_ignore,
                    )
                else:
                    raise ValueError(f"不支持的 YAML 规则条目类型: {type(item_val).__name__}")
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
    finally:
        loader.dispose()

    return rules, diags


def parse_yaml_string_list_items(
    path: Path,
    key_path: tuple[str, ...],
    *,
    root: Path | None = None,
) -> list[tuple[str, int, frozenset[str], frozenset[str]]]:
    """从 YAML 配置文件按嵌套键读取字符串列表，并附带源码行号与注解。"""
    text = path.read_text(encoding="utf-8")
    raw_lines = text.splitlines()
    node = _load_yaml_node_lines(text)
    if not isinstance(node, yaml.MappingNode):
        return []

    cur: yaml.Node | None = node
    for key in key_path:
        if not isinstance(cur, yaml.MappingNode):
            return []
        found = None
        for k_node, v_node in cur.value:
            if k_node.value == key:
                found = v_node
                break
        if found is None:
            return []
        cur = found

    if not isinstance(cur, yaml.SequenceNode):
        return []

    loader = yaml.SafeLoader(text)
    result: list[tuple[str, int, frozenset[str], frozenset[str]]] = []
    try:
        for item_node in cur.value:
            lineno = item_node.start_mark.line + 1
            val = loader.construct_object(item_node, deep=True)
            only_targets, lint_ignore = _extract_directives_from_yaml_lines(
                raw_lines, lineno
            )
            result.append((str(val), lineno, only_targets, lint_ignore))
    finally:
        loader.dispose()
    return result


def domain_pattern_to_ir(
    pattern: str,
    *,
    policy: str,
    loc: SourceLoc,
    only_targets: frozenset[str] = frozenset(),
    lint_ignore: frozenset[str] = frozenset(),
) -> RuleIR:
    """将 security-source.yaml 中的域名模式（*.example.com / example.com）转为 RuleIR。"""
    p = pattern.strip()
    if p.startswith("*.") and "*" not in p[2:]:
        return RuleIR(
            rule_type=RuleType.DOMAIN_SUFFIX,
            value=normalize_domain(p[2:]),
            policy=policy,
            loc=loc,
            only_targets=only_targets,
            lint_ignore=lint_ignore,
        )
    if "*" in p or "?" in p:
        return RuleIR(
            rule_type=RuleType.DOMAIN_WILDCARD,
            value=normalize_domain(p),
            policy=policy,
            loc=loc,
            only_targets=only_targets,
            lint_ignore=lint_ignore,
        )
    return RuleIR(
        rule_type=RuleType.DOMAIN,
        value=normalize_domain(p),
        policy=policy,
        loc=loc,
        only_targets=only_targets,
        lint_ignore=lint_ignore,
    )


# 外部规则源中可能出现但离线模拟器不求值的合法 classical 规则关键字（计入有效行数但不崩溃）
_EXTENDED_CLASSICAL_TYPES: frozenset[str] = frozenset(
    {
        "USER-AGENT",
        "URL-REGEX",
        "PROCESS-PATH",
        "PROCESS-PATH-REGEX",
        "PROCESS-PATH-WILDCARD",
        "PROCESS-NAME-REGEX",
        "PROCESS-NAME-WILDCARD",
        "SRC-IP-CIDR",
        "SRC-GEOIP",
        "SRC-IP-ASN",
        "SRC-IP-SUFFIX",
        "SRC-PORT",
        "IN-PORT",
        "IN-TYPE",
        "IN-USER",
        "IN-NAME",
        "IP-SUFFIX",
        "RULE-SET",
        "SUB-RULE",
        "UID",
        "DSCP",
    }
)

_DOMAIN_SET_LINE_RE = re.compile(r"^[A-Za-z0-9+*?._-]+$")


def _parse_single_upstream_entry(
    raw_entry: str,
    *,
    loc: SourceLoc,
    policy: str | None,
    default_ip_options: tuple[str, ...],
) -> tuple[RuleIR | None, str | None]:
    """解析单条上游规则项，返回 (RuleIR | None, kind)。

    kind 取值：
      - "classical" / "classical-extended"
      - "ipcidr-list"
      - "domain-set"
      - None（无法识别）
    """
    entry = raw_entry.strip()
    if not entry:
        return None, None
    # 去除行尾注释
    entry_body, _ = split_inline_comment(entry)
    entry_body = entry_body.strip()
    if not entry_body:
        return None, None

    # 1. Classical 格式（包含逗号，首段为已知规则类型）
    if "," in entry_body:
        first_tok = entry_body.split(",", 1)[0].strip().upper()
        if first_tok in RULE_TYPE_ALIASES:
            try:
                rule = parse_rule_line(
                    entry_body,
                    loc=loc,
                    has_policy=False,
                    default_policy=policy,
                )
                return rule, "classical"
            except ValueError:
                return None, None
        if first_tok in _EXTENDED_CLASSICAL_TYPES:
            return None, "classical-extended"
        return None, None

    # 2. 纯 IP / IP-CIDR 列表（例如 17.0.0.0/8、2400::/32、1.2.3.4）
    try:
        net = ipaddress.ip_network(entry_body, strict=False)
        rt = RuleType.IP_CIDR6 if net.version == 6 else RuleType.IP_CIDR
        return (
            RuleIR(
                rule_type=rt,
                value=str(net),
                policy=policy,
                options=default_ip_options,
                loc=loc,
            ),
            "ipcidr-list",
        )
    except ValueError:
        pass

    # 3. Domain-set 纯域名列表（+.example.com / .example.com / *.example.com / example.com）
    if _DOMAIN_SET_LINE_RE.match(entry_body) and ("." in entry_body or entry_body.startswith("+.")):
        if entry_body.startswith("+."):
            dom = normalize_domain(entry_body[2:])
            if dom:
                return (
                    RuleIR(
                        rule_type=RuleType.DOMAIN_SUFFIX,
                        value=dom,
                        policy=policy,
                        loc=loc,
                    ),
                    "domain-set",
                )
        elif entry_body.startswith("."):
            dom = normalize_domain(entry_body[1:])
            if dom:
                return (
                    RuleIR(
                        rule_type=RuleType.DOMAIN_SUFFIX,
                        value=dom,
                        policy=policy,
                        loc=loc,
                    ),
                    "domain-set",
                )
        elif "*" in entry_body or "?" in entry_body:
            return (
                RuleIR(
                    rule_type=RuleType.DOMAIN_WILDCARD,
                    value=normalize_domain(entry_body),
                    policy=policy,
                    loc=loc,
                ),
                "domain-set",
            )
        else:
            dom = normalize_domain(entry_body)
            if dom:
                return (
                    RuleIR(
                        rule_type=RuleType.DOMAIN,
                        value=dom,
                        policy=policy,
                        loc=loc,
                    ),
                    "domain-set",
                )

    return None, None


def parse_upstream_content_detailed(
    text: str,
    *,
    source_name: str,
    policy: str | None = None,
    tier: int = 0,
    default_ip_options: tuple[str, ...] = (),
) -> tuple[list[RuleIR], str, int, list[tuple[int, str]]]:
    """解析外部上游规则集并返回 `(rules, detected_format, total_valid_rules, unrecognized_lines)`。

    - 全文件扫描所有非空非注释行，记录任何无法解析的脏行/截断 HTML 行 `(lineno, snippet)`；
    - 忠实保留上游 Classical 中是否携带 `no-resolve`，以便巡检器与在线回归捕获真实 DNS 泄漏。
    """
    raw_lines = text.splitlines()
    first_active = ""
    for line in raw_lines:
        s = line.strip()
        if s and not s.startswith("#") and not s.startswith(";"):
            first_active = s
            break

    rules: list[RuleIR] = []
    valid_count = 0
    kinds_seen: set[str] = set()
    unrecognized: list[tuple[int, str]] = []

    # 尝试识别 Clash YAML payload: 格式
    if first_active.startswith("payload:"):
        try:
            doc = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            return [], "unknown", 0, [(1, f"invalid yaml payload: {exc}")]
        if isinstance(doc, dict) and isinstance(doc.get("payload"), list):
            for idx, item in enumerate(doc["payload"], 1):
                if not isinstance(item, str):
                    unrecognized.append((idx, repr(item)[:120]))
                    continue
                loc = SourceLoc(
                    file=source_name, line=idx, module="upstream-online", tier=tier
                )
                rule, kind = _parse_single_upstream_entry(
                    item,
                    loc=loc,
                    policy=policy,
                    default_ip_options=default_ip_options,
                )
                if kind is not None:
                    valid_count += 1
                    kinds_seen.add("classical" if kind == "classical-extended" else kind)
                else:
                    unrecognized.append((idx, item[:120]))
                if rule is not None:
                    rules.append(rule)
            return rules, "yaml-payload", valid_count, unrecognized

    # 逐行解析 Classical / Domain-set / 纯 IP-CIDR
    for lineno, raw in enumerate(raw_lines, 1):
        s = raw.strip()
        if not s or s.startswith("#") or s.startswith(";"):
            continue
        loc = SourceLoc(
            file=source_name, line=lineno, module="upstream-online", tier=tier
        )
        rule, kind = _parse_single_upstream_entry(
            s,
            loc=loc,
            policy=policy,
            default_ip_options=default_ip_options,
        )
        if kind is not None:
            valid_count += 1
            kinds_seen.add("classical" if kind == "classical-extended" else kind)
        else:
            unrecognized.append((lineno, s[:120]))
        if rule is not None:
            rules.append(rule)

    if not kinds_seen:
        detected_format = "unknown"
    elif len(kinds_seen) == 1:
        detected_format = next(iter(kinds_seen))
    else:
        detected_format = "mixed"

    return rules, detected_format, valid_count, unrecognized


def parse_upstream_content(
    text: str,
    *,
    source_name: str,
    policy: str | None = None,
    tier: int = 0,
    default_ip_options: tuple[str, ...] = (),
) -> tuple[list[RuleIR], str, int]:
    """兼容接口：返回 `(rules, detected_format, total_valid_rules)`。"""
    rules, detected_format, valid_count, _ = parse_upstream_content_detailed(
        text,
        source_name=source_name,
        policy=policy,
        tier=tier,
        default_ip_options=default_ip_options,
    )
    return rules, detected_format, valid_count

