#!/usr/bin/env python3
"""纯离线、100% 确定性的上游规则分桶规划器与 URL 重写引擎（严禁发起任何网络请求）。"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re
import sys

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from ir import (  # noqa: E402
    COMPOUND_TYPES,
    RuleIR,
    RuleType,
    parse_upstream_content_detailed,
    split_inline_comment,
)
from profile import (  # noqa: E402
    ProfileConfig,
    raw_github_url_to_jsdelivr,
    strip_git_ref_prefix,
)

_TIER0_HEADER_RE = re.compile(r"^;\s*=+\s*前置基础")
_TIER_HEADER_RE = re.compile(r"^;\s*=+\s*第\s*(\d+)\s*级")
_TIER_TAG_RE = re.compile(r"@tier:(\d+)")
_POLICY_PLACEHOLDER_RE = re.compile(r"^\$\{policy\.([A-Za-z0-9_]+)\}$")

DERIVED_DIRECT_DNS_FILENAME = "tier5-direct-dns.list"
STATIC_RULESET_FILENAMES: frozenset[str] = frozenset({"private-relay.list"})

# F-07: 从 domestic.txt / tier5-direct.list 提级至第 2 级（apple.list 之上）的 23 条国内 Apple OTA / 应用下载 CDN
APPLE_OTA_CDN_RULES: tuple[str, ...] = (
    "DOMAIN-SUFFIX,adcdownload.apple.com",
    "DOMAIN-SUFFIX,aod.itunes.apple.com",
    "DOMAIN-SUFFIX,appldnld.apple.com",
    "DOMAIN-SUFFIX,appldnld.g.aaplimg.com",
    "DOMAIN-SUFFIX,cds-cdn.v.aaplimg.com",
    "DOMAIN-SUFFIX,cds.apple.com",
    "DOMAIN-SUFFIX,cdsassets.apple.com",
    "DOMAIN-SUFFIX,devstreaming-cdn.apple.com",
    "DOMAIN-SUFFIX,download.developer.apple.com",
    "DOMAIN-SUFFIX,iosapps.itunes.apple.com",
    "DOMAIN-SUFFIX,iosapps.itunes.g.aaplimg.com",
    "DOMAIN-SUFFIX,lcdn-locator.apple.com",
    "DOMAIN-SUFFIX,mesu.apple.com",
    "DOMAIN-SUFFIX,mvod.itunes.apple.com",
    "DOMAIN-SUFFIX,oscdn.apple.com",
    "DOMAIN-SUFFIX,osxapps.itunes.apple.com",
    "DOMAIN-SUFFIX,osxapps.itunes.g.aaplimg.com",
    "DOMAIN-SUFFIX,streamingaudio.itunes.apple.com",
    "DOMAIN-SUFFIX,swcdn.apple.com",
    "DOMAIN-SUFFIX,swcdn.g.aaplimg.com",
    "DOMAIN-SUFFIX,swdist.apple.com",
    "DOMAIN-SUFFIX,updates-http.cdn-apple.com",
    "DOMAIN-SUFFIX,updates.cdn-apple.com",
)

# F-06: global.txt 中与国内高频服务混用的 11 个单标签 TLD（剥离后交由下层国内直连 / GEOIP,CN / FINAL 精确判定）
STRIPPED_GLOBAL_MIXED_TLDS: frozenset[str] = frozenset(
    {"hk", "fm", "ai", "tv", "me", "io", "co", "cc", "im", "la", "so"}
)

# F-06: 明确保留的纯海外国别 TLD，避免因 direct.txt 中个别站点同后缀被误删导致 example.jp / shop.uk 失去前置代理
PROTECTED_OVERSEAS_CCTLDS: frozenset[str] = frozenset(
    {"jp", "uk", "de", "fr", "tw", "kr", "au"}
)


@dataclass(frozen=True)
class UpstreamBucket:
    """确定性的上游聚合桶描述（严格保序，绝不跨层级或跨策略组/内联规则合并）。"""

    bucket_id: str  # 如 "tier2-direct" / "tier3-netflix" / "tier3-proxy-cdn-global"
    filename: str  # 如 "tier2-direct.list"
    tier: int
    policy_key: str  # 如 "direct" / "netflix" / "proxy"（非占位符时为归一化 slug）
    policy_expr: str  # 模板中的原始策略表达式，如 "${policy.direct}"
    line_numbers: tuple[int, ...]  # 在 tower-main.ini.tmpl 中占据的 1-indexed 行号
    source_urls: tuple[str, ...]  # 严格保序的原始上游 URL 列表
    source_labels: tuple[str, ...]  # 简短可读标签，如 ("non_ip/apple_cn.txt", ...)

    def rel_path(self, ruleset_dir: str = "rulesets") -> str:
        d = ruleset_dir.strip("/") or "rulesets"
        return f"{d}/{self.filename}"


def _short_source_label(url: str) -> str:
    cleaned = url.split("?", 1)[0].rstrip("/")
    parts = cleaned.split("/")
    if len(parts) >= 2:
        return f"{parts[-2]}/{parts[-1]}"
    return parts[-1]


def _slugify_ascii(text: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return s or "group"


def _url_stem_slug(url: str) -> str:
    name = url.split("?", 1)[0].rstrip("/").rsplit("/", 1)[-1]
    stem = name.rsplit(".", 1)[0] if "." in name else name
    return _slugify_ascii(stem)


def _extract_policy_key(policy_expr: str) -> str:
    m = _POLICY_PLACEHOLDER_RE.match(policy_expr.strip())
    if m:
        return m.group(1)
    return _slugify_ascii(policy_expr)


def _parse_tier_comment(stripped: str, current_tier: int) -> int:
    tag_m = _TIER_TAG_RE.search(stripped)
    if tag_m:
        return int(tag_m.group(1))
    if _TIER0_HEADER_RE.search(stripped):
        return 0
    hdr_m = _TIER_HEADER_RE.search(stripped)
    if hdr_m:
        return int(hdr_m.group(1))
    return current_tier


def plan_upstream_buckets(tmpl_text: str) -> list[UpstreamBucket]:
    """扫描 tower-main.ini.tmpl 规划确定性保序聚合桶。

    聚合不变量（严格零语义偏移）：
      1. 仅合并**同层级（tier）、同策略表达式（policy_expr）**且**中间无任何内联或其他 ruleset= 穿插**的相邻外部源；
      2. 命名规则全小写 ASCII 且确定性唯一：
         - 若某 `(tier, policy_key)` 全模板仅出现 1 个桶：`tier{tier}-{policy_slug}.list`；
         - 若出现多个桶（如 Tier 3 两处分散的 `proxy`）：附加来源文件 stem（<=2 源拼接，>2 源取首源 + `-bundle`），若仍碰撞则补数字序号。
    """
    raw_runs: list[dict[str, object]] = []
    current_tier = 0
    active_run: dict[str, object] | None = None

    def _flush() -> None:
        nonlocal active_run
        if active_run is not None:
            raw_runs.append(active_run)
            active_run = None

    for lineno, raw in enumerate(tmpl_text.splitlines(), 1):
        stripped = raw.strip()
        if not stripped:
            continue
        if stripped.startswith(";") or stripped.startswith("#"):
            new_tier = _parse_tier_comment(stripped, current_tier)
            if new_tier != current_tier:
                _flush()
                current_tier = new_tier
            continue
        if not stripped.startswith("ruleset="):
            _flush()
            continue

        rest = stripped[len("ruleset=") :]
        if "," not in rest:
            _flush()
            continue
        policy_expr, target = rest.split(",", 1)
        policy_expr = policy_expr.strip()
        target = target.strip()

        is_external = target.startswith("http://") or target.startswith("https://")
        if not is_external:
            # 任何内联或本地 ruleset= 均强制打断当前相邻桶，防止越权合并破坏优先级
            _flush()
            continue

        if (
            active_run is not None
            and active_run["tier"] == current_tier
            and active_run["policy_expr"] == policy_expr
        ):
            active_run["lines"].append(lineno)  # type: ignore[attr-defined]
            active_run["urls"].append(target)  # type: ignore[attr-defined]
        else:
            _flush()
            active_run = {
                "tier": current_tier,
                "policy_expr": policy_expr,
                "policy_key": _extract_policy_key(policy_expr),
                "lines": [lineno],
                "urls": [target],
            }

    _flush()

    # 统计每个 (tier, policy_slug) 出现次数，决定是否需要可读消歧后缀
    base_counts: dict[tuple[int, str], int] = {}
    for run in raw_runs:
        key = (int(run["tier"]), _slugify_ascii(str(run["policy_key"])))
        base_counts[key] = base_counts.get(key, 0) + 1

    used_ids: set[str] = set()
    buckets: list[UpstreamBucket] = []

    for run in raw_runs:
        tier = int(run["tier"])
        policy_expr = str(run["policy_expr"])
        policy_key = str(run["policy_key"])
        policy_slug = _slugify_ascii(policy_key)
        lines = tuple(int(x) for x in run["lines"])  # type: ignore[attr-defined]
        urls = tuple(str(x) for x in run["urls"])  # type: ignore[attr-defined]
        labels = tuple(_short_source_label(u) for u in urls)

        base_id = f"tier{tier}-{policy_slug}"
        if base_counts[(tier, policy_slug)] == 1:
            candidate = base_id
        else:
            stems = [_url_stem_slug(u) for u in urls]
            if len(stems) <= 2:
                hint = "-".join(stems)
            else:
                hint = f"{stems[0]}-bundle"
            candidate = f"{base_id}-{hint}"

        bucket_id = candidate
        suffix = 2
        while bucket_id in used_ids:
            bucket_id = f"{candidate}-{suffix}"
            suffix += 1
        used_ids.add(bucket_id)

        buckets.append(
            UpstreamBucket(
                bucket_id=bucket_id,
                filename=f"{bucket_id}.list",
                tier=tier,
                policy_key=policy_key,
                policy_expr=policy_expr,
                line_numbers=lines,
                source_urls=urls,
                source_labels=labels,
            )
        )

    return buckets


def resolve_bucket_url(
    bucket: UpstreamBucket,
    profile: ProfileConfig,
    *,
    cdn: str | None = None,
    release_ref: str | None = None,
) -> str:
    """根据 ProfileConfig 与可选覆盖参数推导聚合桶的确定性下载 URL。"""
    eff_cdn = cdn or profile.upstream.cdn
    eff_ref = strip_git_ref_prefix(release_ref or profile.upstream.release_ref)
    rel_path = bucket.rel_path(profile.upstream.ruleset_dir)
    return profile.repo.asset_url(rel_path, ref=eff_ref, cdn=eff_cdn)


def rewrite_tower_upstreams(
    rendered_tower_text: str,
    tmpl_text: str,
    profile: ProfileConfig,
    *,
    mode: str | None = None,
    cdn: str | None = None,
    release_ref: str | None = None,
) -> tuple[str, list[UpstreamBucket]]:
    """根据 upstream.mode 与 upstream.cdn 离线重写渲染后 tower-main.ini 的外部 ruleset= 行。

    - mode="direct" + cdn="raw": 保持 20 条原始上游 URL 不变；
    - mode="direct" + cdn="jsdelivr": 保持 20 条原始上游，但将所有 raw.githubusercontent.com（含 refs/heads/）转为 cdn.jsdelivr.net；
    - mode="release_bundle" + cdn="jsdelivr"|"raw": 将相邻同层同组外部源折叠为 16 个托管桶 URL，绝不改动内联规则、注释与策略组。
    """
    eff_mode = mode or profile.upstream.mode
    eff_cdn = cdn or profile.upstream.cdn
    eff_ref = strip_git_ref_prefix(release_ref or profile.upstream.release_ref)
    buckets = plan_upstream_buckets(tmpl_text)

    if eff_mode == "direct":
        if eff_cdn == "raw":
            return rendered_tower_text, buckets
        out_lines: list[str] = []
        for raw in rendered_tower_text.splitlines():
            s = raw.strip()
            if s.startswith("ruleset=") and "," in s[len("ruleset=") :]:
                policy, target = s[len("ruleset=") :].split(",", 1)
                t = target.strip()
                if t.startswith("https://raw.githubusercontent.com/"):
                    out_lines.append(
                        f"ruleset={policy.strip()},{raw_github_url_to_jsdelivr(t)}"
                    )
                    continue
            out_lines.append(raw)
        suffix = "\n" if rendered_tower_text.endswith("\n") else ""
        return "\n".join(out_lines) + suffix, buckets

    # mode == "release_bundle"
    # 按行号索引每个桶的首行与后续被折叠行（rendered_tower_base 与 tmpl_text 严格 1:1 行号对齐）
    # 注意：经 replace_sync_block 与 extra_proxy 注入后行号可能整体平移，因此按 (tier, policy, source_urls) 顺序精确匹配运行块！
    bucket_iter = iter(buckets)
    next_bucket = next(bucket_iter, None)

    out_lines = []
    lines = rendered_tower_text.splitlines()
    idx = 0
    n = len(lines)

    while idx < n:
        raw = lines[idx]
        s = raw.strip()
        if (
            next_bucket is not None
            and s.startswith("ruleset=")
            and "," in s[len("ruleset=") :]
        ):
            policy, target = s[len("ruleset=") :].split(",", 1)
            t = target.strip()
            expected_urls = next_bucket.source_urls
            if t == expected_urls[0]:
                # 校验连续接下来的 len(expected_urls) 条 ruleset= 行严格匹配本桶（跳过可能的空行/注释但不跨越其他规则）
                matched_indices: list[int] = [idx]
                scan = idx + 1
                expected_pos = 1
                while expected_pos < len(expected_urls) and scan < n:
                    s2 = lines[scan].strip()
                    if not s2 or s2.startswith(";") or s2.startswith("#"):
                        scan += 1
                        continue
                    if s2.startswith("ruleset=") and "," in s2[len("ruleset=") :]:
                        p2, t2 = s2[len("ruleset=") :].split(",", 1)
                        if p2.strip() == policy.strip() and t2.strip() == expected_urls[expected_pos]:
                            matched_indices.append(scan)
                            expected_pos += 1
                            scan += 1
                            continue
                    break

                if expected_pos == len(expected_urls):
                    bucket_url = resolve_bucket_url(
                        next_bucket, profile, cdn=eff_cdn, release_ref=eff_ref
                    )
                    out_lines.append(f"ruleset={policy.strip()},{bucket_url}")
                    idx = matched_indices[-1] + 1
                    next_bucket = next(bucket_iter, None)
                    continue

        out_lines.append(raw)
        idx += 1

    if next_bucket is not None:
        raise RuntimeError(
            f"rewrite_tower_upstreams 未能在渲染模板中定位全部聚合桶（首个未命中桶: {next_bucket.bucket_id}）"
        )

    suffix = "\n" if rendered_tower_text.endswith("\n") else ""
    return "\n".join(out_lines) + suffix, buckets


def _format_rule_ir_classical(rule: RuleIR) -> str:
    """将标准 RuleIR 确定性序列化为无策略名 Classical 规则行（保留 no-resolve 等合法选项）。"""
    if rule.rule_type == RuleType.FINAL:
        return "FINAL"
    if rule.rule_type in COMPOUND_TYPES:
        inner = ",".join(f"({_format_rule_ir_classical(c)})" for c in rule.children)
        parts = [rule.rule_type.value, f"({inner})"]
        parts.extend(rule.options)
        return ",".join(parts)
    parts = [rule.rule_type.value, rule.value]
    parts.extend(rule.options)
    return ",".join(parts)


def clean_and_dedup_upstream_texts(
    named_texts: list[tuple[str, str]],
) -> tuple[list[str], int]:
    """对同桶内多份已通过熔断校验的上游文本执行确定性清洗与保序去重。

    - 剔除所有空行、注释行与行尾注释；
    - 规范化 Classical 规则格式，严格保留原有顺序与 `,no-resolve` 等合法参数；
    - 返回 `(cleaned_lines, dropped_duplicates)`。
    """
    seen: set[str] = set()
    cleaned: list[str] = []
    dropped_dups = 0

    for source_name, text in named_texts:
        rules, fmt, valid_count, unrecognized = parse_upstream_content_detailed(
            text, source_name=source_name
        )
        if unrecognized:
            ln, snip = unrecognized[0]
            raise ValueError(
                f"清洗阶段检出未识别脏行 {source_name}:{ln}: {snip!r}"
            )
        if valid_count == 0:
            raise ValueError(f"清洗阶段检出 0 条有效规则: {source_name}")

        if len(rules) == valid_count:
            # 全部为标准 RuleIR（包括全部 20 个现行上游及 yaml-payload/domain-set/ipcidr-list 归一化结果）
            for r in rules:
                line = _format_rule_ir_classical(r)
                if line in seen:
                    dropped_dups += 1
                    continue
                seen.add(line)
                cleaned.append(line)
        else:
            # 若存在 _EXTENDED_CLASSICAL_TYPES 规则（如 URL-REGEX/USER-AGENT），按原行顺序清洗并保序保留
            rule_by_line = {r.loc.line: r for r in rules}
            for lineno, raw in enumerate(text.splitlines(), 1):
                s = raw.strip()
                if not s or s.startswith("#") or s.startswith(";"):
                    continue
                if lineno in rule_by_line:
                    line = _format_rule_ir_classical(rule_by_line[lineno])
                else:
                    body, _ = split_inline_comment(s)
                    line = body.strip()
                    if not line:
                        continue
                if line in seen:
                    dropped_dups += 1
                    continue
                seen.add(line)
                cleaned.append(line)

    return cleaned, dropped_dups


def expected_bundled_ruleset_filenames(tmpl_text: str) -> list[str]:
    """返回基于模板规划的全部预聚合与同源派生规则桶文件名（含 Egern DNS 专用纯域名子集）。"""
    buckets = plan_upstream_buckets(tmpl_text)
    names = [b.filename for b in buckets]
    if "tier5-direct.list" in names and DERIVED_DIRECT_DNS_FILENAME not in names:
        names.append(DERIVED_DIRECT_DNS_FILENAME)
    return sorted(names)


def expected_bundled_ruleset_paths(
    tmpl_text: str, ruleset_dir: str = "rulesets"
) -> set[str]:
    """返回预聚合与同源派生规则桶的相对路径集合（供 CI manifest 校验）。"""
    d = ruleset_dir.strip("/") or "rulesets"
    return {f"{d}/{fname}" for fname in expected_bundled_ruleset_filenames(tmpl_text)}


def extract_pure_domain_dns_lines(lines: list[str]) -> list[str]:
    """从清洗后的 classical 规则流中提取仅含 DOMAIN / DOMAIN-SUFFIX 的纯域名行（保序去重）。

    用于为 Egern dns.forward proxy_rule_set 生成纯净国内域名表（剥离 PROCESS-NAME /
    DOMAIN-KEYWORD / DOMAIN-WILDCARD / IP-* 等非纯域名条目）。
    """
    seen: set[str] = set()
    pure: list[str] = []
    for raw in lines:
        s = raw.strip()
        if not s or "," not in s:
            continue
        rtype, rest = s.split(",", 1)
        rtype_u = rtype.strip().upper()
        if rtype_u not in ("DOMAIN", "DOMAIN-SUFFIX"):
            continue
        val = rest.split(",", 1)[0].strip().lower().strip(".")
        if not val:
            continue
        normalized = f"{rtype_u},{val}"
        if normalized not in seen:
            seen.add(normalized)
            pure.append(normalized)
    return pure


def promote_apple_ota_rules(
    tier2_lines: list[str],
    tier5_direct_lines: list[str],
) -> tuple[list[str], list[str], int]:
    """F-07: 从 tier5-direct.list 剥离被 apple.list 遮蔽的 23 条 Apple OTA CDN，并保序提级合入 tier2-direct.list。"""
    ota_set = {r.lower() for r in APPLE_OTA_CDN_RULES}
    cleaned_tier5: list[str] = []
    removed = 0
    for line in tier5_direct_lines:
        if line.strip().lower() in ota_set:
            removed += 1
            continue
        cleaned_tier5.append(line)

    tier2_seen = {line.strip().lower() for line in tier2_lines}
    updated_tier2 = list(tier2_lines)
    for rule in APPLE_OTA_CDN_RULES:
        if rule.lower() not in tier2_seen:
            tier2_seen.add(rule.lower())
            updated_tier2.append(rule)

    return updated_tier2, cleaned_tier5, removed


def strip_global_shadowing_tlds(
    lines: list[str],
    *,
    direct_lines: list[str],
) -> tuple[list[str], list[str]]:
    """F-06: 从含 global.txt 的代理桶中剥离 11 个高频混用单标签 TLD 及与国内直连冲突的非保护 TLD。

    显式保留 PROTECTED_OVERSEAS_CCTLDS（jp/uk/de/fr/tw/kr/au）以确保 example.jp / shop.uk 等继续命中代理。
    返回 `(filtered_lines, sorted_stripped_tlds)`。
    """
    direct_tlds: set[str] = set()
    for raw in direct_lines:
        s = raw.strip()
        if "," not in s:
            continue
        rtype, rest = s.split(",", 1)
        if rtype.strip().upper() not in ("DOMAIN", "DOMAIN-SUFFIX"):
            continue
        host = rest.split(",", 1)[0].strip().lower().strip(".")
        if host:
            direct_tlds.add(host.rsplit(".", 1)[-1])

    tlds_to_strip = (
        STRIPPED_GLOBAL_MIXED_TLDS | (direct_tlds - PROTECTED_OVERSEAS_CCTLDS)
    ) - PROTECTED_OVERSEAS_CCTLDS

    filtered: list[str] = []
    stripped_found: set[str] = set()
    for line in lines:
        s = line.strip()
        if "," in s:
            rtype, rest = s.split(",", 1)
            if rtype.strip().upper() == "DOMAIN-SUFFIX":
                val = rest.split(",", 1)[0].strip().lower().strip(".")
                if val and "." not in val and val in tlds_to_strip:
                    stripped_found.add(val)
                    continue
        filtered.append(line)

    return filtered, sorted(stripped_found)

