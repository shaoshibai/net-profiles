#!/usr/bin/env python3
"""离线 5 级分流匹配引擎：严格模拟 no-resolve 延迟 DNS 解析语义与跨客户端覆写汇编。"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import sys
from typing import Any
import yaml

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from build_modules import (  # noqa: E402
    APNS_RULES_FILE,
    ROOT,
    SOURCE_FILE,
    TOWER_INI_FILE,
    TOWER_TMPL_FILE,
    _TIER0_HEADER_RE,
    _TIER_HEADER_RE,
    _TIER_TAG_RE,
    compile_pipeline,
    render_synced_tower_ini,
)
from ir import (  # noqa: E402
    RuleIR,
    RuleType,
    SourceLoc,
    extract_directives,
    normalize_domain,
    parse_list_file,
    parse_rule_line,
    parse_upstream_content,
)
from profile import (  # noqa: E402
    DEFAULT_PROFILE_FILE,
    ProfileConfig,
    ProfileValidationError,
    load_profile,
)

DEFAULT_STUBS_FILE = ROOT / "tests" / "upstream_stubs.yaml"
DEFAULT_UPSTREAM_CACHE = ROOT / ".cache" / "upstream"


@dataclass(frozen=True)
class ProbeRequest:
    """单次模拟探测请求。"""

    host: str | None = None
    dst_ip: str | None = None
    dst_port: int = 443
    protocol: str = "tcp"
    process_name: str | None = None


@dataclass
class MockEnv:
    """离线确定性模拟环境（DNS / GeoIP / ASN / GeoSite）。"""

    dns: dict[str, list[str] | str] = field(default_factory=dict)
    geoip: dict[str, str] = field(default_factory=dict)
    asn: dict[str, int] = field(default_factory=dict)
    geosite: dict[str, list[str]] = field(default_factory=dict)

    def resolve_dns(self, host: str) -> list[str]:
        norm = normalize_domain(host)
        val = self.dns.get(norm)
        if val is None:
            # 支持通配 DNS stub（例如 *.example.com）
            for k, v in self.dns.items():
                kl = k.lower()
                if kl.startswith("*.") and (norm == kl[2:] or norm.endswith("." + kl[2:])):
                    val = v
                    break
        if val is None:
            return []
        if isinstance(val, str):
            return [val]
        return list(val)

    def lookup_geoip(self, ip_str: str) -> str | None:
        if ip_str in self.geoip:
            return self.geoip[ip_str].upper()
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            return None
        for key, cc in self.geoip.items():
            if "/" not in key:
                continue
            try:
                net = ipaddress.ip_network(key, strict=False)
                if ip_obj.version == net.version and ip_obj in net:
                    return cc.upper()
            except ValueError:
                continue
        return None

    def lookup_asn(self, ip_str: str) -> int | None:
        if ip_str in self.asn:
            return int(self.asn[ip_str])
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            return None
        for key, asn_val in self.asn.items():
            if "/" not in key:
                continue
            try:
                net = ipaddress.ip_network(key, strict=False)
                if ip_obj.version == net.version and ip_obj in net:
                    return int(asn_val)
            except ValueError:
                continue
        return None

    def matches_geosite(self, tag: str, host: str | None) -> bool:
        if not host:
            return False
        norm = normalize_domain(host)
        entries = self.geosite.get(tag.lower(), [])
        for entry in entries:
            e = normalize_domain(entry)
            if not e:
                continue
            if norm == e or norm.endswith("." + e):
                return True
        return False


@dataclass(frozen=True)
class TraceEvent:
    """分流匹配轨迹事件。"""

    event_type: str  # "DNS_RESOLVE" | "SKIP_NO_RESOLVE" | "MATCH"
    rule: RuleIR
    detail: str = ""


@dataclass(frozen=True)
class MatchResult:
    """分流模拟结果（含命中的策略、规则源码定位、是否触发 DNS 解析及肇事规则）。"""

    policy: str
    matched_rule: RuleIR | None
    tier: int
    dns_resolved: bool
    resolved_ips: tuple[str, ...]
    dns_trigger_rule: RuleIR | None
    trace: tuple[TraceEvent, ...]


def _match_port(port_spec: str, dst_port: int) -> bool:
    for token in port_spec.split("/"):
        t = token.strip()
        if "-" in t:
            s, e = t.split("-", 1)
            if int(s) <= dst_port <= int(e):
                return True
        elif t.isdigit() and int(t) == dst_port:
            return True
    return False


def _compile_wildcard(pattern: str) -> re.Pattern[str]:
    escaped = re.escape(pattern)
    regex = "^" + escaped.replace(r"\*", ".*").replace(r"\?", ".") + "$"
    return re.compile(regex)


class RoutingSimulator:
    """按首条命中（First-Match）原则执行严格 no-resolve 语义的离线/在线分流模拟器。"""

    def __init__(self, rules: list[RuleIR], env: MockEnv) -> None:
        self.rules = rules
        self.env = env
        self._net_cache: dict[str, ipaddress.IPv4Network | ipaddress.IPv6Network | None] = {}
        self._wildcard_cache: dict[str, re.Pattern[str]] = {}
        self._regex_cache: dict[str, re.Pattern[str] | None] = {}
        self._precompile(rules)

    def _precompile(self, rules: list[RuleIR]) -> None:
        for rule in rules:
            rt = rule.rule_type
            val = rule.value
            if rt in (RuleType.IP_CIDR, RuleType.IP_CIDR6):
                if val not in self._net_cache:
                    try:
                        self._net_cache[val] = ipaddress.ip_network(val, strict=False)
                    except ValueError:
                        self._net_cache[val] = None
            elif rt == RuleType.DOMAIN_WILDCARD:
                if val not in self._wildcard_cache:
                    self._wildcard_cache[val] = _compile_wildcard(val)
            elif rt == RuleType.DOMAIN_REGEX:
                if val not in self._regex_cache:
                    try:
                        self._regex_cache[val] = re.compile(val)
                    except re.error:
                        self._regex_cache[val] = None
            if rule.children:
                self._precompile(list(rule.children))

    def match(self, req: ProbeRequest) -> MatchResult:
        norm_host = normalize_domain(req.host) if req.host else None
        current_ips: list[str] = [req.dst_ip] if req.dst_ip else []
        parsed_ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
        if current_ips:
            try:
                parsed_ips = [ipaddress.ip_address(current_ips[0])]
            except ValueError:
                parsed_ips = []
        dns_resolved = False
        dns_trigger_rule: RuleIR | None = None
        trace: list[TraceEvent] = []

        def ensure_ips(rule: RuleIR, top_rule: RuleIR) -> list[str]:
            nonlocal current_ips, parsed_ips, dns_resolved, dns_trigger_rule
            if current_ips:
                # 已有 IP（纯 IP 连接或前序规则已触发解析并缓存），直接复用
                return current_ips
            if "no-resolve" in rule.options:
                trace.append(
                    TraceEvent(
                        event_type="SKIP_NO_RESOLVE",
                        rule=top_rule,
                        detail=f"skip {rule.rule_type.value},{rule.value} (no-resolve)",
                    )
                )
                return []
            if not norm_host:
                return []
            resolved = self.env.resolve_dns(norm_host)
            dns_resolved = True
            if dns_trigger_rule is None:
                dns_trigger_rule = top_rule
            trace.append(
                TraceEvent(
                    event_type="DNS_RESOLVE",
                    rule=top_rule,
                    detail=f"resolved {norm_host} -> {resolved}",
                )
            )
            current_ips = resolved
            parsed_ips = []
            for ip_s in resolved:
                try:
                    parsed_ips.append(ipaddress.ip_address(ip_s))
                except ValueError:
                    continue
            return current_ips

        net_cache = self._net_cache
        wc_cache = self._wildcard_cache
        rx_cache = self._regex_cache

        def eval_rule(rule: RuleIR, top_rule: RuleIR) -> bool:
            rt = rule.rule_type
            val = rule.value

            if rt == RuleType.DOMAIN_SUFFIX:
                return norm_host is not None and (
                    norm_host == val or norm_host.endswith("." + val)
                )
            if rt == RuleType.DOMAIN:
                return norm_host is not None and norm_host == val
            if rt == RuleType.DOMAIN_KEYWORD:
                return norm_host is not None and val in norm_host
            if rt == RuleType.DOMAIN_WILDCARD:
                if norm_host is None:
                    return False
                pat = wc_cache.get(val)
                if pat is None:
                    pat = _compile_wildcard(val)
                    wc_cache[val] = pat
                return pat.match(norm_host) is not None
            if rt == RuleType.DOMAIN_REGEX:
                if norm_host is None:
                    return False
                pat = rx_cache.get(val)
                return pat is not None and pat.search(norm_host) is not None
            if rt == RuleType.FINAL:
                return True
            if rt == RuleType.AND:
                return all(eval_rule(c, top_rule) for c in rule.children)
            if rt == RuleType.OR:
                return any(eval_rule(c, top_rule) for c in rule.children)
            if rt == RuleType.NOT:
                return len(rule.children) == 1 and not eval_rule(
                    rule.children[0], top_rule
                )
            if rt == RuleType.GEOSITE:
                return self.env.matches_geosite(val, norm_host)
            if rt == RuleType.DEST_PORT:
                return _match_port(val, req.dst_port)
            if rt == RuleType.PROTOCOL:
                return req.protocol.upper() == val.upper()
            if rt == RuleType.PROCESS_NAME:
                return req.process_name is not None and req.process_name == val

            if rt in (RuleType.IP_CIDR, RuleType.IP_CIDR6):
                ips = ensure_ips(rule, top_rule)
                if not ips:
                    return False
                net = net_cache.get(val)
                if net is None:
                    return False
                net_ver = net.version
                for ip_obj in parsed_ips:
                    if ip_obj.version == net_ver and ip_obj in net:
                        return True
                return False

            if rt == RuleType.GEOIP:
                ips = ensure_ips(rule, top_rule)
                for ip_str in ips:
                    cc = self.env.lookup_geoip(ip_str)
                    if cc is not None and cc == val.upper():
                        return True
                return False

            if rt == RuleType.IP_ASN:
                ips = ensure_ips(rule, top_rule)
                target_asn = int(val)
                for ip_str in ips:
                    asn_val = self.env.lookup_asn(ip_str)
                    if asn_val is not None and asn_val == target_asn:
                        return True
                return False

            return False

        for rule in self.rules:
            if eval_rule(rule, rule):
                trace.append(
                    TraceEvent(
                        event_type="MATCH",
                        rule=rule,
                        detail=f"policy={rule.policy}",
                    )
                )
                return MatchResult(
                    policy=rule.policy or "DIRECT",
                    matched_rule=rule,
                    tier=rule.loc.tier,
                    dns_resolved=dns_resolved,
                    resolved_ips=tuple(current_ips),
                    dns_trigger_rule=dns_trigger_rule,
                    trace=tuple(trace),
                )

        return MatchResult(
            policy="DIRECT",
            matched_rule=None,
            tier=99,
            dns_resolved=dns_resolved,
            resolved_ips=tuple(current_ips),
            dns_trigger_rule=dns_trigger_rule,
            trace=tuple(trace),
        )


def _load_upstream_stubs(stubs_path: Path) -> dict[str, list[tuple[str, int]]]:
    """读取 tests/upstream_stubs.yaml 并保留每个 URL 样本的行号映射。"""
    text = stubs_path.read_text(encoding="utf-8")
    data = yaml.safe_load(text) or {}
    raw_sources: dict[str, list[str]] = data.get("sources", {})
    raw_lines = text.splitlines()

    # 为每条样本定位大致源码行号，便于排错诊断
    result: dict[str, list[tuple[str, int]]] = {}
    url_line_map: dict[str, int] = {}
    for lineno, line in enumerate(raw_lines, 1):
        for url in raw_sources:
            if url in line and url not in url_line_map:
                url_line_map[url] = lineno

    for url, entries in raw_sources.items():
        base_line = url_line_map.get(url, 1)
        result[url] = [(str(entry), base_line + idx + 1) for idx, entry in enumerate(entries or [])]
    return result


# 进程内缓存：避免在 6 端矩阵回归时重复解析同一份 3 万+行的真实上游缓存或聚合桶文件
_ONLINE_PARSE_CACHE: dict[tuple[str, int, str, int], list[RuleIR]] = {}
_BUNDLE_PARSE_CACHE: dict[tuple[str, int, str, int], list[RuleIR]] = {}


def _load_upstream_cached_rules(
    url: str,
    cache_dir: Path,
    index_map: dict[str, Any],
    *,
    policy: str,
    tier: int,
) -> list[RuleIR]:
    """从 --upstream-cache 目录加载指定 URL 的真实下载快照并解析为 RuleIR。"""
    entry = index_map.get(url)
    if isinstance(entry, dict) and entry.get("file"):
        cached_path = cache_dir / str(entry["file"])
    else:
        url_hash = hashlib.sha256(url.encode("utf-8")).hexdigest()
        cached_path = cache_dir / f"{url_hash}.txt"

    if not cached_path.exists():
        raise FileNotFoundError(
            f"在线模式缺少上游缓存文件（{url}）：未找到 {cached_path}\n"
            f"请先执行 python3 scripts/check_upstream.py --cache-dir {cache_dir}"
        )

    mtime_ns = cached_path.stat().st_mtime_ns
    cache_key = (str(cached_path), mtime_ns, policy, tier)
    if cache_key in _ONLINE_PARSE_CACHE:
        return _ONLINE_PARSE_CACHE[cache_key]

    text = cached_path.read_text(encoding="utf-8", errors="replace")
    short_name = f"upstream-cache/{url.rsplit('/', 1)[-1]}"
    parsed, _, _ = parse_upstream_content(
        text,
        source_name=short_name,
        policy=policy,
        tier=tier,
    )
    _ONLINE_PARSE_CACHE[cache_key] = parsed
    return parsed


def _load_bundled_ruleset(
    url: str,
    bundle_dir: Path,
    *,
    policy: str,
    tier: int,
) -> list[RuleIR]:
    """从 --bundle-dir 目录按桶文件名加载预聚合 rulesets/*.list 并解析为 RuleIR。"""
    fname = url.split("?", 1)[0].rstrip("/").rsplit("/", 1)[-1]
    bucket_path = bundle_dir / fname
    if not bucket_path.is_file():
        raise FileNotFoundError(
            f"聚合模式缺少规则桶文件（{url}）：未找到 {bucket_path}\n"
            f"请先执行 python3 scripts/bundle_upstreams.py --out-dir {bundle_dir}"
        )

    mtime_ns = bucket_path.stat().st_mtime_ns
    cache_key = (str(bucket_path), mtime_ns, policy, tier)
    if cache_key in _BUNDLE_PARSE_CACHE:
        return _BUNDLE_PARSE_CACHE[cache_key]

    text = bucket_path.read_text(encoding="utf-8", errors="replace")
    parsed, _, _ = parse_upstream_content(
        text,
        source_name=f"rulesets/{fname}",
        policy=policy,
        tier=tier,
    )
    _BUNDLE_PARSE_CACHE[cache_key] = parsed
    return parsed


def assemble_rules_from_tower_ini(
    ini_path: Path | str | None = None,
    *,
    profile: ProfileConfig | None = None,
    profile_path: Path | str = DEFAULT_PROFILE_FILE,
    mode: str = "stub",
    client: str | None = None,
    stubs_path: Path | str = DEFAULT_STUBS_FILE,
    upstream_cache: Path | str = DEFAULT_UPSTREAM_CACHE,
    bundle_dir: Path | str | None = None,
    root: Path = ROOT,
) -> list[RuleIR]:
    """基于 active Profile 从 subconverter/tower-main.ini.tmpl（或指定 INI）按 5 级结构汇编可执行规则流。

    - profile / profile_path：指定当前生效的个人拓扑配置（默认 profile.yaml），在内存中渲染
      subconverter/tower-main.ini.tmpl 与各端前置模块，确保 Fork Profile 模拟的是真实渲染后的规则流；
    - mode="stub"：外部远程规则集（20 源）从 tests/upstream_stubs.yaml 加载离线确定性样本；
    - mode="online"：外部远程规则集（20 源）从 upstream_cache（如 .cache/upstream）加载真实上游快照；
    - mode="bundle"：渲染 release_bundle 聚合版 INI（16 桶）并从 bundle_dir 加载预聚合 rulesets/*.list；
    - client 指定具体运行端（如 surge / egern / shadowrocket / stash / mihomo / mihomo_desktop）时，
      会自动前置该端经方言门禁编译出的模块规则（apns-guard / QUIC 拦截 / 桌面进程直连），
      真实复现各端运行时规则叠加顺序。
    """
    stubs_file = Path(stubs_path)
    cache_dir = Path(upstream_cache)
    resolved_bundle_dir = Path(bundle_dir) if bundle_dir is not None else None
    if mode not in ("stub", "online", "bundle"):
        raise ValueError(
            f"仅支持 mode='stub' / 'online' / 'bundle'，收到 mode='{mode}'"
        )
    if mode == "bundle" and resolved_bundle_dir is None:
        raise ValueError("mode='bundle' 必须显式指定 bundle_dir（指向 rulesets/ 目录）")

    if profile is None:
        loaded_profile, _ = load_profile(profile_path, root=root, raise_on_error=True)
        assert loaded_profile is not None
        profile = loaded_profile

    stubs = _load_upstream_stubs(stubs_file) if mode == "stub" else {}
    index_map: dict[str, Any] = {}
    if mode == "online":
        idx_file = cache_dir / "index.json"
        if idx_file.exists():
            idx_doc = json.loads(idx_file.read_text(encoding="utf-8"))
            index_map = idx_doc.get("urls", {})

    rel_stubs = (
        str(stubs_file.relative_to(root))
        if stubs_file.is_relative_to(root)
        else str(stubs_file)
    )

    compiled = compile_pipeline(
        profile=profile,
        source_file=SOURCE_FILE,
        apns_file=APNS_RULES_FILE,
        tower_tmpl_file=TOWER_TMPL_FILE,
        root=root,
    )
    prof_errors = [
        d for d in compiled["diagnostics"] if d.code == "E007_PROFILE_INVALID"
    ]
    if prof_errors:
        raise ProfileValidationError(prof_errors)

    # 判断使用内存渲染的 tower-main.ini.tmpl 还是外部显式指定的自定义 INI 文件
    use_rendered_template = True
    explicit_ini: Path | None = None
    if ini_path is not None:
        explicit_ini = Path(ini_path)
        if not explicit_ini.is_absolute():
            explicit_ini = root / explicit_ini
        if explicit_ini.resolve() not in (
            TOWER_INI_FILE.resolve(),
            TOWER_TMPL_FILE.resolve(),
        ):
            use_rendered_template = False

    if use_rendered_template:
        if mode == "bundle":
            ini_text = render_synced_tower_ini(
                compiled["rendered_tower_base"],
                compiled["lowered"]["subconverter"]["apns"],
                compiled["lowered"]["subconverter"]["synced_direct"],
                compiled["lowered"]["subconverter"]["extra_proxy"],
                tmpl_text=compiled["tower_tmpl_text"],
                profile=profile,
                upstream_mode="release_bundle",
            )
        else:
            ini_text = render_synced_tower_ini(
                compiled["rendered_tower_base"],
                compiled["lowered"]["subconverter"]["apns"],
                compiled["lowered"]["subconverter"]["synced_direct"],
                compiled["lowered"]["subconverter"]["extra_proxy"],
                tmpl_text=compiled["tower_tmpl_text"],
                profile=profile,
                upstream_mode="direct",
                upstream_cdn="raw",
            )
        rel_ini = (
            str(TOWER_TMPL_FILE.relative_to(root))
            if TOWER_TMPL_FILE.is_relative_to(root)
            else str(TOWER_TMPL_FILE)
        )
    else:
        assert explicit_ini is not None
        raw_ini_text = explicit_ini.read_text(encoding="utf-8")
        rel_ini = (
            str(explicit_ini.relative_to(root))
            if explicit_ini.is_relative_to(root)
            else str(explicit_ini)
        )
        if "${policy." in raw_ini_text:
            ini_text, tmpl_diags = profile.render_template(
                raw_ini_text, template_file=rel_ini
            )
            if tmpl_diags:
                raise ProfileValidationError(tmpl_diags)
        else:
            ini_text = raw_ini_text

    assembled: list[RuleIR] = []

    # 1. 若指定客户端，按各端真实加载顺序前置模块/覆写规则
    if client is not None:
        if client not in compiled["lowered"]:
            raise KeyError(f"不支持的模拟客户端: '{client}'")
        client_lowered = compiled["lowered"][client]
        # 顺序与 desktop-override.js / 移动端模块挂载一致：APNs 守卫 → QUIC 拦截 → 桌面进程直连
        for group_key in ("apns", "quic", "process"):
            for lowered_rule in client_lowered.get(group_key, []):
                assembled.append(lowered_rule.source)

    # 2. 按渲染后 tower-main.ini 真实自上而下顺序展开规则
    current_tier = 0
    pending_only: frozenset[str] = frozenset()
    pending_ignore: frozenset[str] = frozenset()

    for lineno, raw in enumerate(ini_text.splitlines(), 1):
        stripped = raw.strip()
        if not stripped:
            pending_only = frozenset()
            pending_ignore = frozenset()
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
        policy, target = rest.split(",", 1)
        policy = policy.strip()
        target = target.strip()

        if target.startswith("[]"):
            loc = SourceLoc(
                file=rel_ini, line=lineno, module="tower-main", tier=current_tier
            )
            rule = parse_rule_line(
                target[2:],
                loc=loc,
                has_policy=False,
                default_policy=policy,
                inherited_only=pending_only,
                inherited_ignore=pending_ignore,
            )
            if not rule.only_targets or client is None or client in rule.only_targets:
                assembled.append(rule)
        elif target.startswith("http://") or target.startswith("https://"):
            if mode == "stub":
                if target not in stubs:
                    raise KeyError(
                        f"离线 Stub 缺失外部规则源（{rel_ini}:{lineno}）：{target}\n"
                        f"请在 {rel_stubs} 的 sources 中补充该 URL 的离线代表样本。"
                    )
                for sample_line, sample_lineno in stubs[target]:
                    loc = SourceLoc(
                        file=f"{rel_stubs} ({target.rsplit('/', 1)[-1]})",
                        line=sample_lineno,
                        module="upstream-stub",
                        tier=current_tier,
                    )
                    rule = parse_rule_line(
                        sample_line,
                        loc=loc,
                        has_policy=False,
                        default_policy=policy,
                    )
                    if not rule.only_targets or client is None or client in rule.only_targets:
                        assembled.append(rule)
            elif mode == "online":
                online_rules = _load_upstream_cached_rules(
                    target,
                    cache_dir,
                    index_map,
                    policy=policy,
                    tier=current_tier,
                )
                assembled.extend(online_rules)
            else:
                assert resolved_bundle_dir is not None
                bundled_rules = _load_bundled_ruleset(
                    target,
                    resolved_bundle_dir,
                    policy=policy,
                    tier=current_tier,
                )
                for rule in bundled_rules:
                    if not rule.only_targets or client is None or client in rule.only_targets:
                        assembled.append(rule)
        else:
            local_path = (root / target).resolve()
            if not local_path.exists():
                raise FileNotFoundError(
                    f"tower-main.ini:{lineno} 引用的本地规则文件不存在: {target}"
                )
            local_rules, local_diags = parse_list_file(
                local_path,
                root=root,
                module="local-ruleset",
                tier=current_tier,
                has_policy=False,
                default_policy=policy,
            )
            if local_diags:
                raise ValueError(f"解析本地规则集失败 {target}: {local_diags[0].message}")
            for rule in local_rules:
                if not rule.only_targets or client is None or client in rule.only_targets:
                    assembled.append(rule)

        pending_only = frozenset()
        pending_ignore = frozenset()

    return assembled
