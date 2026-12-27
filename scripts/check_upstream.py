#!/usr/bin/env python3
"""上游 20 源三层漂移巡检器：传输/HTML 污染熔断 → 体量波动熔断 → 在线 240 组语义回归联动。"""

from __future__ import annotations

import argparse
from collections.abc import Callable, Mapping
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import random
import sys
import threading
import time
from typing import Any
import urllib.error
from urllib.parse import urlparse
import urllib.request

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from build_modules import ROOT, TOWER_TMPL_FILE  # noqa: E402
from ir import IP_BASED_TYPES, RuleIR, parse_upstream_content_detailed  # noqa: E402
from profile import DEFAULT_PROFILE_FILE, raw_github_url_to_jsdelivr  # noqa: E402
from router_sim import DEFAULT_UPSTREAM_CACHE  # noqa: E402
import test_routing  # noqa: E402

DEFAULT_BASELINE_FILE = ROOT / "tests" / "upstream_baseline.json"
DEFAULT_CASES_FILE = ROOT / "tests" / "routing_cases.yaml"

# 使用 curl UA 避免 ruleset.skk.moe 对默认 Python-urllib UA 返回 403
HTTP_USER_AGENT = "curl/8.7.1"
DEFAULT_TIMEOUT = 20
DEFAULT_RETRIES = 3
DEFAULT_BACKOFF_BASE = 1.0
DEFAULT_MAX_BACKOFF = 16.0
DEFAULT_MAX_DROP_RATIO = 0.30
DEFAULT_MAX_SPIKE_RATIO = 0.50
DEFAULT_MIN_ABS_DELTA = 5
DEFAULT_SMALL_SOURCE_THRESHOLD = 50
DEFAULT_SMALL_MIN_ABS_DELTA = 10

# 仅瞬时限流/网关故障允许退避重试与（针对 raw.githubusercontent.com 的）受控镜像回退；404/410/403 严禁回退
TRANSIENT_HTTP_CODES: frozenset[int] = frozenset({429, 502, 503, 504})
# 按主机名限制并发连接数，避免 raw.githubusercontent.com 触发 Fastly Backend.max_conn reached
PER_HOST_CONCURRENCY: dict[str, int] = {"raw.githubusercontent.com": 2}
DEFAULT_HOST_CONCURRENCY = 4

CONTAMINATION_SIGNATURES: tuple[str, ...] = (
    "<!doctype",
    "<html",
    "<head",
    "<title",
    "<body",
    "just a moment",
    "attention required",
    "access denied",
    "cloudflare ray id",
    "cf-browser-verification",
    "__cf_chl_",
    "checking your browser",
    "enable javascript and cookies",
    "403 forbidden",
    "404 not found",
    "502 bad gateway",
    "503 service unavailable",
)


class HostConcurrencyLimiter:
    """按目标主机名限制并发 HTTP 请求数（默认限制 raw.githubusercontent.com <= 2）。"""

    def __init__(
        self,
        limits: Mapping[str, int] | None = None,
        *,
        default_limit: int = DEFAULT_HOST_CONCURRENCY,
    ) -> None:
        raw_limits = limits if limits is not None else PER_HOST_CONCURRENCY
        self._limits = {k.lower(): max(1, int(v)) for k, v in raw_limits.items()}
        self._default_limit = max(1, int(default_limit))
        self._lock = threading.Lock()
        self._sems: dict[str, threading.BoundedSemaphore] = {}

    def limit_for(self, host: str) -> int:
        return self._limits.get(host.lower(), self._default_limit)

    def acquire_for_url(self, url: str) -> threading.BoundedSemaphore:
        host = (urlparse(url).hostname or "").lower()
        with self._lock:
            sem = self._sems.get(host)
            if sem is None:
                sem = threading.BoundedSemaphore(self.limit_for(host))
                self._sems[host] = sem
        sem.acquire()
        return sem


DEFAULT_HOST_LIMITER = HostConcurrencyLimiter()


def resolve_mirror_url(url: str) -> str | None:
    """仅对 raw.githubusercontent.com 生成同路径 jsDelivr 镜像链接，其余域名一律返回 None。"""
    host = (urlparse(url).hostname or "").lower()
    if host != "raw.githubusercontent.com":
        return None
    mirror = raw_github_url_to_jsdelivr(url)
    return mirror if mirror != url else None


def _compute_backoff_delay(
    attempt: int,
    *,
    backoff_base: float = DEFAULT_BACKOFF_BASE,
    max_backoff: float = DEFAULT_MAX_BACKOFF,
    retry_after: str | None = None,
) -> float:
    """计算带正向随机抖动（0 ~ 50%）的指数退避时长。"""
    base_delay = min(max_backoff, max(0.0, backoff_base) * (2**attempt))
    if retry_after:
        try:
            ra_val = float(retry_after.strip())
            if ra_val > 0:
                base_delay = min(max_backoff, max(base_delay, ra_val))
        except ValueError:
            pass
    jitter = random.uniform(0.0, base_delay * 0.5)
    return min(max_backoff, base_delay + jitter)


@dataclass
class UpstreamCheckResult:
    url: str
    short_name: str
    http_status: int | None
    error: str | None
    fmt: str
    valid_rules: int
    parsed_ir_rules: int
    sha256: str
    cache_file: str | None
    baseline_rules: int | None = None
    delta_ratio: float | None = None
    unrecognized_lines: int = 0
    status: str = "OK"  # "OK" | "DRIFT" | "CRITICAL"
    reason: str = ""
    used_mirror: bool = False
    mirror_url: str | None = None


def extract_upstream_urls(ini_path: Path) -> list[str]:
    """从 subconverter/tower-main.ini 提取全部外部 http(s):// ruleset= URL（去重保序）。"""
    seen: set[str] = set()
    urls: list[str] = []
    for raw in ini_path.read_text(encoding="utf-8").splitlines():
        s = raw.strip()
        if not s or s.startswith(";") or s.startswith("#"):
            continue
        if not s.startswith("ruleset="):
            continue
        rest = s[len("ruleset=") :]
        if "," not in rest:
            continue
        _, target = rest.split(",", 1)
        target = target.strip()
        if target.startswith("http://") or target.startswith("https://"):
            if target not in seen:
                seen.add(target)
                urls.append(target)
    return urls


def short_label(url: str) -> str:
    """将完整上游 URL 缩短为可读标签（保留最后两段路径以便区分 non_ip/ip）。"""
    cleaned = url.split("?", 1)[0].rstrip("/")
    parts = cleaned.split("/")
    if len(parts) >= 2:
        return f"{parts[-2]}/{parts[-1]}"
    return parts[-1]


def detect_contamination(raw_bytes: bytes) -> str | None:
    """检查响应前 512 字节是否含 HTML / Cloudflare WAF / 错误页污染特征。

    注意：避免对合法规则中的 `DOMAIN,cp4.cloudflare.com` 等域名条目误报，
    对 Cloudflare 挑战页采用 `<html`/`cf-`/`cloudflare ray id`/`just a moment` 等精准特征判定。
    >512B 之后的截断 HTML / 乱码行由 parse_upstream_content_detailed 的全文件 unrecognized_lines == 0 严格拦截。
    """
    head = raw_bytes[:512].decode("utf-8", errors="ignore").lower()
    for sig in CONTAMINATION_SIGNATURES:
        if sig in head:
            return sig
    return None


def _audit_upstream_no_resolve(
    url: str, label: str, rules: list[RuleIR]
) -> str | None:
    """对上游规则执行 E003_NO_RESOLVE 门禁：

    - non_ip/* 与 geosite/* 源若夹带任何不带 no-resolve 的 IP/GEOIP/ASN 规则，立即熔断；
    - ip/* 源必须包含 IP 规则且 100% 携带 no-resolve，漏任意 1 条立即熔断。
    """
    ip_rule_count = 0

    def _walk(items: list[RuleIR] | tuple[RuleIR, ...]) -> str | None:
        nonlocal ip_rule_count
        for r in items:
            if r.children:
                err = _walk(r.children)
                if err is not None:
                    return err
            if r.rule_type in IP_BASED_TYPES:
                ip_rule_count += 1
                if "no-resolve" not in r.options:
                    return (
                        f"E003_NO_RESOLVE: {r.rule_type.value},{r.value} missing no-resolve "
                        f"at {label}:{r.loc.line}"
                    )
        return None

    walk_err = _walk(rules)
    if walk_err is not None:
        return walk_err

    is_ip_source = "/ip/" in url or label.startswith("ip/")
    if is_ip_source and ip_rule_count == 0:
        return f"ip/* source {label} contains 0 IP-CIDR/ASN/GEOIP rules"
    return None


def validate_upstream_bytes(
    url: str,
    body: bytes,
    *,
    http_status: int | None = 200,
    cache_dir: Path | None = None,
    write_cache: bool = True,
) -> UpstreamCheckResult:
    """对已获取的上游规则字节流执行完整第 1 层熔断校验（空响应、HTML 污染、全文件语法、no-resolve 审计）。"""
    label = short_label(url)
    url_hash = hashlib.sha256(url.encode("utf-8")).hexdigest()
    cache_name = f"{url_hash}.txt"

    if http_status is not None and http_status != 200:
        return UpstreamCheckResult(
            url=url,
            short_name=label,
            http_status=http_status,
            error=f"HTTP {http_status}",
            fmt="-",
            valid_rules=0,
            parsed_ir_rules=0,
            sha256="",
            cache_file=None,
            status="CRITICAL",
            reason=f"unexpected HTTP status {http_status}",
        )

    if not body or not body.strip():
        return UpstreamCheckResult(
            url=url,
            short_name=label,
            http_status=http_status,
            error="empty body",
            fmt="-",
            valid_rules=0,
            parsed_ir_rules=0,
            sha256="",
            cache_file=None,
            status="CRITICAL",
            reason="response body is empty",
        )

    bad_sig = detect_contamination(body)
    if bad_sig is not None:
        return UpstreamCheckResult(
            url=url,
            short_name=label,
            http_status=http_status,
            error=f"contaminated ({bad_sig})",
            fmt="html/error",
            valid_rules=0,
            parsed_ir_rules=0,
            sha256=hashlib.sha256(body).hexdigest(),
            cache_file=None,
            status="CRITICAL",
            reason=f"HTML/error contamination detected: '{bad_sig}'",
        )

    text = body.decode("utf-8", errors="replace")
    parsed_rules, detected_fmt, valid_count, unrecognized = (
        parse_upstream_content_detailed(text, source_name=label)
    )
    body_sha = hashlib.sha256(body).hexdigest()

    if unrecognized:
        first_line, first_txt = unrecognized[0]
        return UpstreamCheckResult(
            url=url,
            short_name=label,
            http_status=http_status,
            error=f"{len(unrecognized)} unrecognized line(s)",
            fmt=detected_fmt,
            valid_rules=valid_count,
            parsed_ir_rules=len(parsed_rules),
            sha256=body_sha,
            cache_file=None,
            unrecognized_lines=len(unrecognized),
            status="CRITICAL",
            reason=(
                f"unrecognized/corrupted content ({len(unrecognized)} line(s), "
                f"first at L{first_line}: {first_txt!r})"
            ),
        )

    if valid_count == 0:
        return UpstreamCheckResult(
            url=url,
            short_name=label,
            http_status=http_status,
            error="0 valid rules",
            fmt=detected_fmt,
            valid_rules=0,
            parsed_ir_rules=0,
            sha256=body_sha,
            cache_file=None,
            status="CRITICAL",
            reason="parsed 0 valid rules",
        )

    no_resolve_err = _audit_upstream_no_resolve(url, label, parsed_rules)
    if no_resolve_err is not None:
        return UpstreamCheckResult(
            url=url,
            short_name=label,
            http_status=http_status,
            error="missing no-resolve",
            fmt=detected_fmt,
            valid_rules=valid_count,
            parsed_ir_rules=len(parsed_rules),
            sha256=body_sha,
            cache_file=None,
            status="CRITICAL",
            reason=no_resolve_err,
        )

    written_cache: str | None = None
    if write_cache and cache_dir is not None:
        (cache_dir / cache_name).write_bytes(body)
        written_cache = cache_name

    return UpstreamCheckResult(
        url=url,
        short_name=label,
        http_status=http_status,
        error=None,
        fmt=detected_fmt,
        valid_rules=valid_count,
        parsed_ir_rules=len(parsed_rules),
        sha256=body_sha,
        cache_file=written_cache,
        unrecognized_lines=0,
        status="OK",
        reason="",
    )


def _http_get_with_retry(
    target_url: str,
    *,
    timeout: int,
    retries: int,
    backoff_base: float,
    host_limiter: HostConcurrencyLimiter,
    sleep_fn: Callable[[float], None],
) -> tuple[int | None, bytes | None, str | None]:
    """按主机并发限流执行 HTTP GET，仅对瞬时故障（429/502/503/504 与连接/读取超时）做指数退避重试。"""
    last_err: str | None = None
    http_status: int | None = None

    for attempt in range(retries + 1):
        req = urllib.request.Request(
            target_url,
            headers={
                "User-Agent": HTTP_USER_AGENT,
                "Accept": "*/*",
            },
        )
        retry_after: str | None = None
        retryable = False
        sem = host_limiter.acquire_for_url(target_url)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                http_status = getattr(resp, "status", resp.getcode())
                body = resp.read()
                if http_status == 200:
                    return 200, body, None
                last_err = f"HTTP {http_status}"
                retryable = http_status in TRANSIENT_HTTP_CODES
                if resp.headers is not None:
                    retry_after = resp.headers.get("Retry-After")
        except urllib.error.HTTPError as exc:
            http_status = exc.code
            last_err = f"HTTP {exc.code}: {exc.reason}"
            retryable = exc.code in TRANSIENT_HTTP_CODES
            if exc.headers is not None:
                retry_after = exc.headers.get("Retry-After")
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            http_status = None
            last_err = f"network error: {exc}"
            retryable = True
        finally:
            sem.release()

        # 非瞬时 HTTP 错误（如 404/410/403）立即终止，零无谓重试
        if not retryable:
            break
        if attempt < retries:
            delay = _compute_backoff_delay(
                attempt,
                backoff_base=backoff_base,
                retry_after=retry_after,
            )
            sleep_fn(delay)

    return http_status, None, last_err


def fetch_and_parse_one(
    url: str,
    cache_dir: Path,
    *,
    timeout: int = DEFAULT_TIMEOUT,
    retries: int = DEFAULT_RETRIES,
    backoff_base: float = DEFAULT_BACKOFF_BASE,
    host_limiter: HostConcurrencyLimiter | None = None,
    mirror_resolver: Callable[[str], str | None] = resolve_mirror_url,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> UpstreamCheckResult:
    """抓取单个上游 URL（按域名并发限流 + 瞬时故障指数退避 + 受控 jsDelivr 镜像回退），执行完整第 1 层熔断校验并写入缓存。"""
    label = short_label(url)
    limiter = host_limiter if host_limiter is not None else DEFAULT_HOST_LIMITER

    http_status, body, last_err = _http_get_with_retry(
        url,
        timeout=timeout,
        retries=retries,
        backoff_base=backoff_base,
        host_limiter=limiter,
        sleep_fn=sleep_fn,
    )

    if last_err is not None or body is None:
        # 受控镜像回退红线：仅当主源耗尽全部退避重试后仍返回瞬时 429/502/503/504 时才允许回退镜像；
        # 遇到 HTTP 404/410/403 等非瞬时状态码严禁回退，防止 CDN 缓存掩盖上游删库或改名。
        if http_status in TRANSIENT_HTTP_CODES:
            mirror_url = mirror_resolver(url)
            if mirror_url:
                print(
                    f"[FALLBACK_MIRROR] {label}: primary returned HTTP {http_status} "
                    f"after {retries + 1} attempt(s); falling back to {mirror_url}"
                )
                m_status, m_body, m_err = _http_get_with_retry(
                    mirror_url,
                    timeout=timeout,
                    retries=min(retries, 2),
                    backoff_base=backoff_base,
                    host_limiter=limiter,
                    sleep_fn=sleep_fn,
                )
                if m_err is not None or m_body is None:
                    return UpstreamCheckResult(
                        url=url,
                        short_name=label,
                        http_status=m_status if m_status is not None else http_status,
                        error=m_err or "mirror empty response",
                        fmt="-",
                        valid_rules=0,
                        parsed_ir_rules=0,
                        sha256="",
                        cache_file=None,
                        status="CRITICAL",
                        reason=(
                            f"primary {last_err}; mirror fallback ({mirror_url}) failed: "
                            f"{m_err or 'empty response'}"
                        ),
                        used_mirror=True,
                        mirror_url=mirror_url,
                    )

                mirror_res = validate_upstream_bytes(
                    url,
                    m_body,
                    http_status=m_status,
                    cache_dir=cache_dir,
                    write_cache=True,
                )
                mirror_res.used_mirror = True
                mirror_res.mirror_url = mirror_url
                if mirror_res.status != "OK":
                    mirror_res.reason = (
                        f"mirror fallback ({mirror_url}) rejected: {mirror_res.reason}"
                    )
                return mirror_res

        return UpstreamCheckResult(
            url=url,
            short_name=label,
            http_status=http_status,
            error=last_err or "empty response",
            fmt="-",
            valid_rules=0,
            parsed_ir_rules=0,
            sha256="",
            cache_file=None,
            status="CRITICAL",
            reason=last_err or "download failed",
        )

    return validate_upstream_bytes(
        url,
        body,
        http_status=http_status,
        cache_dir=cache_dir,
        write_cache=True,
    )


def evaluate_against_baseline(
    results: list[UpstreamCheckResult],
    baseline_doc: dict[str, Any],
) -> None:
    """第 2 层：对照 tests/upstream_baseline.json 执行格式一致性、最小行数与涨跌比例熔断。"""
    sources = baseline_doc.get("sources", {})
    for res in results:
        if res.status == "CRITICAL":
            continue
        base = sources.get(res.url)
        if not isinstance(base, dict):
            res.status = "DRIFT"
            res.reason = "URL missing from upstream_baseline.json (run --init-baseline to register)"
            continue

        expected_fmt = base.get("format")
        if expected_fmt and res.fmt != expected_fmt:
            res.status = "CRITICAL"
            res.reason = (
                f"format mismatch: expected '{expected_fmt}', got '{res.fmt}'"
            )
            continue

        if res.unrecognized_lines > 0:
            res.status = "CRITICAL"
            res.reason = f"unrecognized_lines={res.unrecognized_lines} > 0"
            continue

        base_rules = int(base.get("valid_rules", 0))
        min_rules = int(base.get("min_rules", 1))
        max_drop = float(base.get("max_drop_ratio", DEFAULT_MAX_DROP_RATIO))
        max_spike = float(base.get("max_spike_ratio", DEFAULT_MAX_SPIKE_RATIO))
        default_min_delta = (
            DEFAULT_SMALL_MIN_ABS_DELTA
            if base_rules < DEFAULT_SMALL_SOURCE_THRESHOLD
            else DEFAULT_MIN_ABS_DELTA
        )
        min_abs_delta = int(base.get("min_abs_delta", default_min_delta))

        res.baseline_rules = base_rules
        if base_rules > 0:
            res.delta_ratio = (res.valid_rules - base_rules) / base_rules

        # 硬底线 CRITICAL 熔断无条件生效，不受 min_abs_delta 豁免
        if res.valid_rules < min_rules:
            res.status = "CRITICAL"
            res.reason = f"valid_rules={res.valid_rules} < min_rules={min_rules}"
            continue

        if base_rules > 0:
            abs_delta = abs(res.valid_rules - base_rules)
            drop_ratio = (base_rules - res.valid_rules) / base_rules
            spike_ratio = (res.valid_rules - base_rules) / base_rules
            if abs_delta >= min_abs_delta and drop_ratio > max_drop:
                res.status = "DRIFT"
                res.reason = (
                    f"volume dropped {drop_ratio:.1%} > max_drop_ratio {max_drop:.0%} "
                    f"(delta=-{abs_delta} >= {min_abs_delta}, {base_rules} -> {res.valid_rules})"
                )
            elif abs_delta >= min_abs_delta and spike_ratio > max_spike:
                res.status = "DRIFT"
                res.reason = (
                    f"volume spiked +{spike_ratio:.1%} > max_spike_ratio {max_spike:.0%} "
                    f"(delta=+{abs_delta} >= {min_abs_delta}, {base_rules} -> {res.valid_rules})"
                )


def write_baseline_file(
    results: list[UpstreamCheckResult], baseline_path: Path
) -> None:
    """仅在显式传入 --init-baseline 时写入 tests/upstream_baseline.json。"""
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    sources: dict[str, dict[str, Any]] = {}
    for res in results:
        min_rules = max(1, int(res.valid_rules * 0.4))
        min_abs_delta = (
            DEFAULT_SMALL_MIN_ABS_DELTA
            if res.valid_rules < DEFAULT_SMALL_SOURCE_THRESHOLD
            else DEFAULT_MIN_ABS_DELTA
        )
        sources[res.url] = {
            "short_name": res.short_name,
            "format": res.fmt,
            "valid_rules": res.valid_rules,
            "sha256": res.sha256,
            "min_rules": min_rules,
            "min_abs_delta": min_abs_delta,
            "max_drop_ratio": DEFAULT_MAX_DROP_RATIO,
            "max_spike_ratio": DEFAULT_MAX_SPIKE_RATIO,
            "last_checked": now_utc,
        }
    doc = {
        "schema_version": 1,
        "generated_at_utc": now_utc,
        "sources": sources,
    }
    baseline_path.parent.mkdir(parents=True, exist_ok=True)
    baseline_path.write_text(
        json.dumps(doc, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    print(f"Baseline:  wrote {baseline_path} ({len(sources)} upstream sources)")


def render_markdown_report(
    results: list[UpstreamCheckResult],
    *,
    init_mode: bool = False,
) -> str:
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    ok_cnt = sum(1 for r in results if r.status == "OK")
    drift_cnt = sum(1 for r in results if r.status == "DRIFT")
    crit_cnt = sum(1 for r in results if r.status == "CRITICAL")

    icon_map = {"OK": "✅ OK", "DRIFT": "⚠️ DRIFT", "CRITICAL": "🚨 CRITICAL"}

    lines = [
        "## 上游规则源健康巡检报告",
        "",
        f"- 巡检时间：`{now_utc}`",
        f"- 汇总：**{ok_cnt}/{len(results)} OK** · **{drift_cnt} DRIFT** · **{crit_cnt} CRITICAL**"
        + ("（`--init-baseline` 初始化模式）" if init_mode else ""),
        "",
        "| 上游规则源 | HTTP | 格式 | 当前条数 | 基线条数 | 变化率 | 状态 |",
        "| :--- | :---: | :---: | ---: | ---: | ---: | :---: |",
    ]

    for r in results:
        http_s = str(r.http_status) if r.http_status is not None else "ERR"
        if r.used_mirror:
            http_s = f"{http_s} (mirror)"
        base_s = str(r.baseline_rules) if r.baseline_rules is not None else "-"
        if r.delta_ratio is None:
            delta_s = "-"
        else:
            delta_s = f"{r.delta_ratio:+.1%}"
        status_s = icon_map.get(r.status, r.status)
        lines.append(
            f"| `{r.short_name}` | {http_s} | `{r.fmt}` | {r.valid_rules} | {base_s} | {delta_s} | {status_s} |"
        )

    alerts = [r for r in results if r.status != "OK"]
    if alerts:
        lines.append("")
        lines.append("### 异常明细")
        for r in alerts:
            lines.append(f"- **{r.status}** `{r.short_name}` (`{r.url}`): {r.reason}")

    return "\n".join(lines) + "\n"


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="上游 20 源三层漂移巡检（传输/污染熔断 → 体量基线熔断 → 在线回归联动）"
    )
    parser.add_argument(
        "--profile",
        type=Path,
        default=DEFAULT_PROFILE_FILE,
        help="个人拓扑配置文件路径（默认 profile.yaml，联动 --run-routing-tests 时透传）",
    )
    parser.add_argument(
        "--ini",
        type=Path,
        default=TOWER_TMPL_FILE,
        help="读取原始上游 URL 的模板/INI 路径（默认 subconverter/tower-main.ini.tmpl）",
    )
    parser.add_argument(
        "--cache-dir",
        type=Path,
        default=DEFAULT_UPSTREAM_CACHE,
        help="真实上游快照缓存目录（默认 .cache/upstream）",
    )
    parser.add_argument(
        "--baseline",
        type=Path,
        default=DEFAULT_BASELINE_FILE,
        help="体量基线 JSON 文件路径（默认 tests/upstream_baseline.json）",
    )
    parser.add_argument(
        "--init-baseline",
        action="store_true",
        help="显式生成/刷新 upstream_baseline.json（正常巡检绝不覆写基线）",
    )
    parser.add_argument(
        "--run-routing-tests",
        action="store_true",
        help="第 3 层联动：下载缓存后立即执行 test_routing.py --mode online",
    )
    parser.add_argument(
        "--cases",
        type=Path,
        default=DEFAULT_CASES_FILE,
        help="联动在线回归使用的测试用例路径（默认 tests/routing_cases.yaml）",
    )
    parser.add_argument(
        "--markdown-summary",
        type=Path,
        default=None,
        help="将 Markdown 巡检报告写入指定路径（供 GITHUB_STEP_SUMMARY / Issue 告警使用）",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=6,
        help="并发拉取线程数（默认 6）",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=DEFAULT_TIMEOUT,
        help="单源 HTTP 超时秒数（默认 20）",
    )
    return parser.parse_args(argv)


def _resolve(path: Path) -> Path:
    return path if path.is_absolute() else ROOT / path


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    profile_path = _resolve(args.profile)
    ini_path = _resolve(args.ini)
    cache_dir = _resolve(args.cache_dir)
    baseline_path = _resolve(args.baseline)
    cases_path = _resolve(args.cases)

    cache_dir.mkdir(parents=True, exist_ok=True)
    urls = extract_upstream_urls(ini_path)
    if not urls:
        print(f"ERROR: 未从 {ini_path} 提取到任何外部 ruleset URL", file=sys.stderr)
        return 1

    # 并发抓取全部上游，结果按 tower-main.ini 原序排列
    by_url: dict[str, UpstreamCheckResult] = {}
    with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        futs = {
            pool.submit(
                fetch_and_parse_one, url, cache_dir, timeout=args.timeout
            ): url
            for url in urls
        }
        for fut in as_completed(futs):
            res = fut.result()
            by_url[res.url] = res

    results = [by_url[u] for u in urls]

    # 写出缓存索引 index.json
    index_doc = {
        "fetched_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "urls": {
            r.url: {
                "short_name": r.short_name,
                "file": r.cache_file,
                "http_status": r.http_status,
                "sha256": r.sha256,
                "format": r.fmt,
                "valid_rules": r.valid_rules,
                "status": r.status,
                "used_mirror": r.used_mirror,
            }
            for r in results
        },
    }
    (cache_dir / "index.json").write_text(
        json.dumps(index_doc, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )

    layer1_critical = [r for r in results if r.status == "CRITICAL"]

    if args.init_baseline:
        if layer1_critical:
            for r in layer1_critical:
                print(f"[CRITICAL] {r.short_name}: {r.reason}", file=sys.stderr)
            print("ERROR: 存在第 1 层熔断，拒绝生成不完整基线。", file=sys.stderr)
            return 1
        write_baseline_file(results, baseline_path)
    else:
        if not baseline_path.exists():
            print(
                f"ERROR: 未找到基线文件 {baseline_path}，请先执行 --init-baseline 生成。",
                file=sys.stderr,
            )
            return 1
        baseline_doc = json.loads(baseline_path.read_text(encoding="utf-8"))
        evaluate_against_baseline(results, baseline_doc)

    # 精简终端输出
    ok_cnt = sum(1 for r in results if r.status == "OK")
    drift_cnt = sum(1 for r in results if r.status == "DRIFT")
    crit_cnt = sum(1 for r in results if r.status == "CRITICAL")

    for r in results:
        delta_s = f" ({r.delta_ratio:+.1%})" if r.delta_ratio is not None else ""
        mirror_s = " [FALLBACK_MIRROR]" if r.used_mirror else ""
        note = f" - {r.reason}" if r.reason else ""
        print(
            f"[{r.status:8s}] {r.short_name:34s} http={r.http_status} "
            f"fmt={r.fmt:12s} rules={r.valid_rules:6d}{delta_s}{mirror_s}{note}"
        )
    print(
        f"Upstream check summary: {ok_cnt}/{len(results)} OK, "
        f"{drift_cnt} DRIFT, {crit_cnt} CRITICAL"
    )

    report_md = render_markdown_report(results, init_mode=args.init_baseline)
    if args.markdown_summary is not None:
        md_path = _resolve(args.markdown_summary)
        md_path.parent.mkdir(parents=True, exist_ok=True)
        md_path.write_text(report_md, encoding="utf-8", newline="\n")

    exit_code = 1 if (drift_cnt > 0 or crit_cnt > 0) else 0

    # 第 3 层：在线语义回归联动
    if args.run_routing_tests:
        if layer1_critical:
            print(
                "SKIP Layer 3 routing tests: 存在缺失/污染上游源，无法组装完整在线规则流。",
                file=sys.stderr,
            )
            return 1
        routing_ec = test_routing.main(
            [
                "--profile",
                str(profile_path),
                "--cases",
                str(cases_path),
                "--mode",
                "online",
                "--upstream-cache",
                str(cache_dir),
                "--ini",
                str(ini_path),
            ]
        )
        if routing_ec != 0:
            exit_code = 1

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
