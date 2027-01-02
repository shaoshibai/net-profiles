#!/usr/bin/env python3
"""独立联网上游预聚合引擎：复用全套熔断门禁，保序清洗去重并原子输出 rulesets/*.list 与 manifest.json。"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from build_modules import ROOT, TOWER_TMPL_FILE, finalize_manifest  # noqa: E402
from check_upstream import (  # noqa: E402
    DEFAULT_BASELINE_FILE,
    DEFAULT_RETRIES,
    DEFAULT_TIMEOUT,
    UpstreamCheckResult,
    evaluate_against_baseline,
    fetch_and_parse_one,
    render_markdown_report,
    short_label,
    validate_upstream_bytes,
)
from router_sim import (  # noqa: E402
    DEFAULT_STUBS_FILE,
    DEFAULT_UPSTREAM_CACHE,
    _load_upstream_stubs,
)
from upstream_plan import (  # noqa: E402
    DERIVED_DIRECT_DNS_FILENAME,
    STATIC_RULESET_FILENAMES,
    UpstreamBucket,
    clean_and_dedup_upstream_texts,
    extract_pure_domain_dns_lines,
    plan_upstream_buckets,
    promote_apple_ota_rules,
    strip_global_shadowing_tlds,
)


def _resolve(path: Path) -> Path:
    return path if path.is_absolute() else ROOT / path


def _ordered_unique_urls(buckets: list[UpstreamBucket]) -> list[str]:
    seen: set[str] = set()
    urls: list[str] = []
    for b in buckets:
        for u in b.source_urls:
            if u not in seen:
                seen.add(u)
                urls.append(u)
    return urls


def _load_upstreams_online(
    urls: list[str],
    cache_dir: Path,
    *,
    workers: int,
    timeout: int,
    retries: int,
) -> tuple[list[UpstreamCheckResult], dict[str, str]]:
    cache_dir.mkdir(parents=True, exist_ok=True)
    by_url: dict[str, UpstreamCheckResult] = {}
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        futs = {
            pool.submit(
                fetch_and_parse_one,
                url,
                cache_dir,
                timeout=timeout,
                retries=retries,
            ): url
            for url in urls
        }
        for fut in as_completed(futs):
            res = fut.result()
            by_url[res.url] = res

    results = [by_url[u] for u in urls]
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

    texts: dict[str, str] = {}
    for r in results:
        if r.status == "OK" and r.cache_file:
            texts[r.url] = (cache_dir / r.cache_file).read_text(
                encoding="utf-8", errors="replace"
            )
    return results, texts


def _load_upstreams_from_cache(
    urls: list[str],
    cache_dir: Path,
) -> tuple[list[UpstreamCheckResult], dict[str, str]]:
    index_map: dict[str, Any] = {}
    idx_file = cache_dir / "index.json"
    if idx_file.exists():
        try:
            index_map = json.loads(idx_file.read_text(encoding="utf-8")).get("urls", {})
        except (OSError, json.JSONDecodeError):
            index_map = {}

    results: list[UpstreamCheckResult] = []
    texts: dict[str, str] = {}
    for url in urls:
        label = short_label(url)
        entry = index_map.get(url)
        if isinstance(entry, dict) and entry.get("file"):
            p = cache_dir / str(entry["file"])
        else:
            p = cache_dir / f"{hashlib.sha256(url.encode('utf-8')).hexdigest()}.txt"

        if not p.is_file():
            results.append(
                UpstreamCheckResult(
                    url=url,
                    short_name=label,
                    http_status=None,
                    error="cache file missing",
                    fmt="-",
                    valid_rules=0,
                    parsed_ir_rules=0,
                    sha256="",
                    cache_file=None,
                    status="CRITICAL",
                    reason=f"cached file not found: {p}",
                )
            )
            continue

        raw_bytes = p.read_bytes()
        res = validate_upstream_bytes(
            url, raw_bytes, http_status=200, cache_dir=None, write_cache=False
        )
        res.cache_file = p.name
        results.append(res)
        if res.status == "OK":
            texts[url] = raw_bytes.decode("utf-8", errors="replace")

    return results, texts


def _load_upstreams_from_stub(
    urls: list[str],
    stubs_path: Path,
) -> tuple[list[UpstreamCheckResult], dict[str, str]]:
    stubs = _load_upstream_stubs(stubs_path)
    results: list[UpstreamCheckResult] = []
    texts: dict[str, str] = {}
    for url in urls:
        label = short_label(url)
        entries = stubs.get(url)
        if not entries:
            results.append(
                UpstreamCheckResult(
                    url=url,
                    short_name=label,
                    http_status=200,
                    error="missing in stubs",
                    fmt="-",
                    valid_rules=0,
                    parsed_ir_rules=0,
                    sha256="",
                    cache_file=None,
                    status="CRITICAL",
                    reason=f"URL missing or empty in stub file: {stubs_path}",
                )
            )
            continue

        text = "\n".join(line for line, _ in entries) + "\n"
        raw_bytes = text.encode("utf-8")
        res = validate_upstream_bytes(
            url, raw_bytes, http_status=200, cache_dir=None, write_cache=False
        )
        results.append(res)
        if res.status == "OK":
            texts[url] = text

    return results, texts


def render_bundle_markdown(
    results: list[UpstreamCheckResult],
    bundle_meta: dict[str, Any] | None,
) -> str:
    md = render_markdown_report(results)
    if bundle_meta is None:
        return md

    lines = [
        md.rstrip("\n"),
        "",
        "### 预聚合规则桶编译摘要（`rulesets/*.list`）",
        "",
        f"- 原始上游源：`{bundle_meta['total_upstream_sources']}` -> 托管聚合桶：`{bundle_meta['total_buckets']}`（去重移除 `{bundle_meta['total_dropped_duplicates']}` 条重复项，总计 `{bundle_meta['total_rules']}` 条规则）",
        "",
        "| 规则桶文件 | 层级 | 逻辑策略 | 合并上游数 | 清洗后条数 | 去重 | SHA-256（前 12 位） |",
        "| :--- | :---: | :--- | :---: | ---: | ---: | :--- |",
    ]
    for fname, info in bundle_meta["buckets"].items():
        lines.append(
            f"| `rulesets/{fname}` | Tier {info['tier']} | `{info['policy_key']}` "
            f"| {len(info['sources'])} | {info['rule_count']} | {info['dropped_duplicates']} "
            f"| `{info['sha256'][:12]}` |"
        )
    return "\n".join(lines) + "\n"


def bundle_upstreams(
    *,
    tmpl_path: Path = TOWER_TMPL_FILE,
    out_dir: Path,
    baseline_path: Path = DEFAULT_BASELINE_FILE,
    cache_dir: Path = DEFAULT_UPSTREAM_CACHE,
    from_cache: Path | None = None,
    offline_stub: Path | None = None,
    dist_dir: Path | None = None,
    markdown_summary: Path | None = None,
    workers: int = 6,
    timeout: int = DEFAULT_TIMEOUT,
    retries: int = DEFAULT_RETRIES,
) -> tuple[int, dict[str, Any] | None]:
    """执行事务性上游预聚合：全量熔断校验 + 内存清洗通过后，才原子写出到 out_dir。"""
    if not tmpl_path.is_file():
        print(f"ERROR: 未找到塔台模板文件: {tmpl_path}", file=sys.stderr)
        return 1, None

    tmpl_text = tmpl_path.read_text(encoding="utf-8")
    buckets = plan_upstream_buckets(tmpl_text)
    if not buckets:
        print(f"ERROR: 未从 {tmpl_path} 解析到任何外部上游规则源", file=sys.stderr)
        return 1, None

    urls = _ordered_unique_urls(buckets)

    if offline_stub is not None:
        source_mode = "offline_stub"
        results, raw_texts = _load_upstreams_from_stub(urls, offline_stub)
    elif from_cache is not None:
        source_mode = "from_cache"
        results, raw_texts = _load_upstreams_from_cache(urls, from_cache)
    else:
        source_mode = "online"
        results, raw_texts = _load_upstreams_online(
            urls,
            cache_dir,
            workers=workers,
            timeout=timeout,
            retries=retries,
        )

    # 在线与缓存模式均强制执行第 2 层基线格式与体量熔断
    if source_mode != "offline_stub":
        if not baseline_path.is_file():
            print(
                f"ERROR: 未找到上游基线文件 {baseline_path}，拒绝聚合未验源。",
                file=sys.stderr,
            )
            return 1, None
        baseline_doc = json.loads(baseline_path.read_text(encoding="utf-8"))
        evaluate_against_baseline(results, baseline_doc)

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

    # 熔断硬门禁：任一上游非 OK，严禁写入任何目标产物（保留既有健康目录零变动）
    if drift_cnt > 0 or crit_cnt > 0:
        if markdown_summary is not None:
            markdown_summary.parent.mkdir(parents=True, exist_ok=True)
            markdown_summary.write_text(
                render_bundle_markdown(results, None),
                encoding="utf-8",
                newline="\n",
            )
        print(
            f"ABORT: 上游熔断触发 ({ok_cnt}/{len(results)} OK, "
            f"{drift_cnt} DRIFT, {crit_cnt} CRITICAL) — 拒绝写出任何聚合产物到 {out_dir}",
            file=sys.stderr,
        )
        return 1, None

    # 阶段 2：全量内存清洗、跨桶语义修正与同源派生（任何异常均在落盘前中止）
    compiled_files: dict[str, bytes] = {}
    buckets_meta: dict[str, dict[str, Any]] = {}
    total_rules = 0
    total_dups = 0
    stripped_global_tlds: list[str] = []
    promoted_ota_count = 0

    try:
        bucket_lines: dict[str, list[str]] = {}
        bucket_dups: dict[str, int] = {}
        for b in buckets:
            named_texts = [(short_label(u), raw_texts[u]) for u in b.source_urls]
            cleaned_lines, dropped_dups = clean_and_dedup_upstream_texts(named_texts)
            if not cleaned_lines:
                raise ValueError(f"聚合桶 {b.filename} 清洗后为空")
            bucket_lines[b.filename] = cleaned_lines
            bucket_dups[b.filename] = dropped_dups

        # 保存提级前的 tier5-direct.list 完整快照，供 Egern 纯域名 DNS 派生与 global.txt 冲突 TLD 扫描复用
        tier5_direct_snapshot = list(bucket_lines.get("tier5-direct.list", []))

        # F-07: 将 tier5-direct.list 中被 apple.list 遮蔽的 23 条 Apple OTA / 应用下载 CDN 提级至 tier2-direct.list
        if "tier2-direct.list" in bucket_lines and "tier5-direct.list" in bucket_lines:
            updated_t2, updated_t5, promoted_ota_count = promote_apple_ota_rules(
                bucket_lines["tier2-direct.list"],
                bucket_lines["tier5-direct.list"],
            )
            bucket_lines["tier2-direct.list"] = updated_t2
            bucket_lines["tier5-direct.list"] = updated_t5

        # F-06: 从含 non_ip/global.txt 的代理桶剥离 11 个高频混用 TLD 与非保护冲突 TLD（保留 jp/uk/de/fr/tw/kr/au）
        bucket_stripped_tlds: dict[str, list[str]] = {}
        for b in buckets:
            if any(u.endswith("/non_ip/global.txt") for u in b.source_urls):
                filtered_lines, stripped = strip_global_shadowing_tlds(
                    bucket_lines[b.filename],
                    direct_lines=tier5_direct_snapshot,
                )
                if not filtered_lines:
                    raise ValueError(f"聚合桶 {b.filename} 剥离混用 TLD 后为空")
                bucket_lines[b.filename] = filtered_lines
                bucket_stripped_tlds[b.filename] = stripped
                stripped_global_tlds.extend(stripped)

        for b in buckets:
            cleaned_lines = bucket_lines[b.filename]
            dropped_dups = bucket_dups[b.filename]
            if not cleaned_lines:
                raise ValueError(f"聚合桶 {b.filename} 清洗后为空")
            payload = ("\n".join(cleaned_lines) + "\n").encode("utf-8")
            sha = hashlib.sha256(payload).hexdigest()
            compiled_files[b.filename] = payload
            total_rules += len(cleaned_lines)
            total_dups += dropped_dups
            meta_entry: dict[str, Any] = {
                "bucket_id": b.bucket_id,
                "tier": b.tier,
                "policy_key": b.policy_key,
                "rule_count": len(cleaned_lines),
                "dropped_duplicates": dropped_dups,
                "bytes": len(payload),
                "sha256": sha,
                "sources": list(b.source_labels),
                "source_urls": list(b.source_urls),
            }
            if b.filename in bucket_stripped_tlds:
                meta_entry["stripped_tlds"] = bucket_stripped_tlds[b.filename]
            buckets_meta[b.filename] = meta_entry

        # F-09: 同源派生专供 Egern dns.forward 的纯域名表（仅含 DOMAIN / DOMAIN-SUFFIX，零 PROCESS-NAME/KEYWORD/WILDCARD）
        if tier5_direct_snapshot:
            dns_lines = extract_pure_domain_dns_lines(tier5_direct_snapshot)
            if not dns_lines:
                raise ValueError(f"同源派生 {DERIVED_DIRECT_DNS_FILENAME} 后为空")
            dns_payload = ("\n".join(dns_lines) + "\n").encode("utf-8")
            dns_sha = hashlib.sha256(dns_payload).hexdigest()
            compiled_files[DERIVED_DIRECT_DNS_FILENAME] = dns_payload
            total_rules += len(dns_lines)
            buckets_meta[DERIVED_DIRECT_DNS_FILENAME] = {
                "bucket_id": DERIVED_DIRECT_DNS_FILENAME.removesuffix(".list"),
                "tier": 5,
                "policy_key": "direct",
                "rule_count": len(dns_lines),
                "dropped_duplicates": len(tier5_direct_snapshot) - len(dns_lines),
                "bytes": len(dns_payload),
                "sha256": dns_sha,
                "sources": ["derived:tier5-direct.list (DOMAIN/DOMAIN-SUFFIX only)"],
                "source_urls": [],
            }
    except Exception as exc:  # noqa: BLE001
        print(
            f"ABORT: 清洗聚合桶阶段失败（{exc}）— 拒绝写出任何产物到 {out_dir}",
            file=sys.stderr,
        )
        return 1, None

    # 阶段 3：原子暂存写入与替换（确保无半成品覆盖）
    out_dir.parent.mkdir(parents=True, exist_ok=True)
    staging_dir = Path(
        tempfile.mkdtemp(prefix=".rulesets-staging-", dir=str(out_dir.parent))
    )
    try:
        for fname, payload in compiled_files.items():
            staged_path = staging_dir / fname
            staged_path.write_bytes(payload)
            if staged_path.stat().st_size == 0:
                raise RuntimeError(f"暂存文件为空: {staged_path}")

        out_dir.mkdir(parents=True, exist_ok=True)
        expected_names = set(compiled_files.keys())
        for fname in sorted(expected_names):
            os.replace(staging_dir / fname, out_dir / fname)

        # 清理目录中不再属于本次规划的过时 .list 文件（保留静态独立规则集如 private-relay.list）
        keep_names = expected_names | set(STATIC_RULESET_FILENAMES)
        for existing in list(out_dir.glob("*.list")):
            if existing.name not in keep_names:
                existing.unlink()
    finally:
        shutil.rmtree(staging_dir, ignore_errors=True)

    bundle_meta: dict[str, Any] = {
        "schema_version": 1,
        "mode": source_mode,
        "total_upstream_sources": len(urls),
        "total_buckets": len(buckets_meta),
        "total_rules": total_rules,
        "total_dropped_duplicates": total_dups,
        "promoted_apple_ota_rules": promoted_ota_count,
        "stripped_global_tlds": sorted(set(stripped_global_tlds)),
        "buckets": buckets_meta,
    }

    print(
        f"Bundled:   {len(buckets_meta)} ruleset files ({len(buckets)} upstream buckets"
        f"{' + 1 derived DNS' if DERIVED_DIRECT_DNS_FILENAME in compiled_files else ''}) "
        f"from {len(urls)} upstreams -> {out_dir} "
        f"(rules={total_rules}, deduped={total_dups}, stripped_tlds={sorted(set(stripped_global_tlds))}, mode={source_mode})"
    )

    if dist_dir is not None:
        dist_dir.mkdir(parents=True, exist_ok=True)
        meta_path = dist_dir / ".bundle-meta.json"
        meta_path.write_text(
            json.dumps(bundle_meta, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        finalize_manifest(dist_dir)

    if markdown_summary is not None:
        markdown_summary.parent.mkdir(parents=True, exist_ok=True)
        markdown_summary.write_text(
            render_bundle_markdown(results, bundle_meta),
            encoding="utf-8",
            newline="\n",
        )

    return 0, bundle_meta


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="上游规则集熔断拉取与保序预聚合引擎（输出 rulesets/*.list）"
    )
    parser.add_argument(
        "--tmpl",
        type=Path,
        default=TOWER_TMPL_FILE,
        help="塔台模板路径（默认 subconverter/tower-main.ini.tmpl）",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        required=True,
        help="聚合规则桶输出目录（例如 dist/rulesets）",
    )
    parser.add_argument(
        "--baseline",
        type=Path,
        default=DEFAULT_BASELINE_FILE,
        help="上游体量与格式基线 JSON（默认 tests/upstream_baseline.json）",
    )
    parser.add_argument(
        "--cache-dir",
        type=Path,
        default=DEFAULT_UPSTREAM_CACHE,
        help="在线模式原始快照缓存目录（默认 .cache/upstream）",
    )
    parser.add_argument(
        "--from-cache",
        type=Path,
        default=None,
        help="从本地缓存目录读取原始快照并执行完整熔断校验（不发起 HTTP 请求）",
    )
    parser.add_argument(
        "--offline-stub",
        nargs="?",
        const=str(DEFAULT_STUBS_FILE),
        default=None,
        help="离线模式：从 upstream_stubs.yaml 聚合确定性测试桶（零网络请求）",
    )
    parser.add_argument(
        "--dist-dir",
        type=Path,
        default=None,
        help="可选：发布根目录（自动写入 .bundle-meta.json 并刷新 manifest.json）",
    )
    parser.add_argument(
        "--markdown-summary",
        type=Path,
        default=None,
        help="可选：输出上游健康与聚合桶摘要 Markdown 路径",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=6,
        help="在线并发抓取线程数（默认 6）",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=DEFAULT_TIMEOUT,
        help="单源 HTTP 超时秒数（默认 20）",
    )
    parser.add_argument(
        "--retries",
        type=int,
        default=DEFAULT_RETRIES,
        help="单源 HTTP 瞬时故障指数退避重试次数（默认 3）",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    tmpl_path = _resolve(args.tmpl)
    out_dir = _resolve(args.out_dir)
    baseline_path = _resolve(args.baseline)
    cache_dir = _resolve(args.cache_dir)
    from_cache = _resolve(args.from_cache) if args.from_cache is not None else None
    offline_stub = (
        _resolve(Path(args.offline_stub)) if args.offline_stub is not None else None
    )
    dist_dir = _resolve(args.dist_dir) if args.dist_dir is not None else None
    markdown_summary = (
        _resolve(args.markdown_summary) if args.markdown_summary is not None else None
    )

    ec, _ = bundle_upstreams(
        tmpl_path=tmpl_path,
        out_dir=out_dir,
        baseline_path=baseline_path,
        cache_dir=cache_dir,
        from_cache=from_cache,
        offline_stub=offline_stub,
        dist_dir=dist_dir,
        markdown_summary=markdown_summary,
        workers=args.workers,
        timeout=args.timeout,
        retries=args.retries,
    )
    return ec


if __name__ == "__main__":
    raise SystemExit(main())
