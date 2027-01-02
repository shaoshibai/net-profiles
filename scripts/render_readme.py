#!/usr/bin/env python3
"""确定性 README 锚点自动渲染器（零时间戳、零 Commit SHA、100% 幂等）。"""

from __future__ import annotations

import argparse
import difflib
import os
from pathlib import Path
import sys
from typing import Any
import yaml

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from build_modules import (  # noqa: E402
    ROOT,
    collect_artifact_metadata,
    format_diagnostic,
)
from dialects import RUNTIME_CLIENTS  # noqa: E402
from profile import DEFAULT_PROFILE_FILE, ProfileConfig, load_profile  # noqa: E402

DEFAULT_README_FILE = ROOT / "README.md"
DEFAULT_CASES_FILE = ROOT / "tests" / "routing_cases.yaml"

STATS_START = "<!-- AUTO-GEN:STATS:START -->"
STATS_END = "<!-- AUTO-GEN:STATS:END -->"
ARTIFACTS_START = "<!-- AUTO-GEN:ARTIFACTS:START -->"
ARTIFACTS_END = "<!-- AUTO-GEN:ARTIFACTS:END -->"


def _load_regression_counts(cases_path: Path) -> tuple[int, int, int]:
    """从 tests/routing_cases.yaml 统计确定性离线回归断言数量。"""
    spec = yaml.safe_load(cases_path.read_text(encoding="utf-8")) or {}
    cases = spec.get("cases", [])
    clients = spec.get("default_clients", list(RUNTIME_CLIENTS))
    n_cases = len(cases)
    n_clients = len(clients)
    return n_cases, n_clients, n_cases * n_clients


def _replace_anchor_block(
    content: str,
    start_marker: str,
    end_marker: str,
    body: str,
    *,
    readme_label: str,
) -> str:
    start_idx = content.find(start_marker)
    end_idx = content.find(end_marker)
    if start_idx == -1 or end_idx == -1 or end_idx < start_idx:
        raise ValueError(
            f"{readme_label} 缺少或损坏受控锚点区间: {start_marker} ... {end_marker}"
        )
    before = content[: start_idx + len(start_marker)]
    after = content[end_idx:]
    clean_body = body.strip("\n")
    return f"{before}\n{clean_body}\n{after}"


def render_stats_block(
    profile: ProfileConfig,
    meta: dict[str, Any],
    *,
    case_count: int,
    client_count: int,
    assertion_count: int,
) -> str:
    """渲染 AUTO-GEN:STATS 确定性摘要（严禁包含时间戳、日期或 Commit SHA）。"""
    mrs_count = len(meta["mrs_artifacts"])
    u_mode = meta["upstream_mode"]
    u_cdn = meta["upstream_cdn"]
    u_orig = meta["upstream_original_count"]
    u_buckets = meta["upstream_bucket_count"]
    u_dir = meta["upstream_ruleset_dir"]
    derived_cnt = len(meta.get("derived_rulesets", []))
    derived_suffix = f" + `{derived_cnt}` 份同源派生纯域名 DNS 表" if derived_cnt else ""
    if u_mode == "release_bundle" and u_cdn == "jsdelivr":
        upstream_desc = (
            f"`{u_mode}` + `{u_cdn}`（`{u_orig}` 源保序预聚合为 `{u_buckets}` 个托管规则桶{derived_suffix} "
            f"`{u_dir}/*.list`，经 jsDelivr 零 GitHub Raw 并发）"
        )
    else:
        upstream_desc = (
            f"`{u_mode}` + `{u_cdn}`（`{u_orig}` 原始上游 / `{u_buckets}` 确定性桶{derived_suffix}，"
            "由 `profile.yaml` 的 `upstream` 块控制）"
        )
    lines = [
        "| 工程指标 | 当前基线（确定性统计） |",
        "| :--- | :--- |",
        f"| **验证通过 IR 规则总数** | `{meta['ir_rule_count']}` 条（严格语义校验 + 跨客户端方言门禁通过） |",
        f"| **支持目标客户端** | `{meta['target_count']}` 端（共 `{meta['module_count']}` 份客户端模块 + `{mrs_count}` 份 Mihomo `.mrs` 二进制规则集） |",
        f"| **上游规则分发模式** | {upstream_desc} |",
        f"| **离线回归断言总数** | `{assertion_count}` 组（`{case_count}` cases × `{client_count}` clients，`--mode stub`） |",
        f"| **当前主订阅通道** | `{meta['subscribe_ref']}`（仓库 `{profile.repo.slug}`，由 `profile.yaml` 的 `repo.subscribe_ref` 控制） |",
    ]
    return "\n".join(lines)


def render_artifacts_block(
    profile: ProfileConfig,
    meta: dict[str, Any],
    *,
    assertion_count: int = 0,
) -> str:
    """渲染 AUTO-GEN:ARTIFACTS 三张结构化产物索引表。"""
    apns_policy = profile.policy("apns")
    subscribe_ref = meta["subscribe_ref"]
    u_mode = meta["upstream_mode"]
    u_cdn = meta["upstream_cdn"]
    u_rel_ref = meta["upstream_release_ref"]
    u_dir = meta["upstream_ruleset_dir"]
    u_orig = meta["upstream_original_count"]
    u_buckets = meta["upstream_bucket_count"]
    derived_rulesets = meta.get("derived_rulesets", [])

    lines: list[str] = [
        "### 1. 全端模块与远程配置索引",
        "",
        f"> 当前主订阅通道：`{subscribe_ref}`（修改 `profile.yaml` 的 `repo.subscribe_ref` 并重跑 `render_readme.py` 即可统一切流）。"
        f"独立 APNs 守卫默认指向主配置 `{apns_policy}`；挂载至第三方机场配置（无该策略组）时请按各端提示改为 `PROXY`。"
        "iCloud 私密转送（`private-relay-guard`）为**可选启用模块**（仅 enable 双跳模式，未挂载时零副作用）。",
        "",
        "| 目标 / 客户端 | 产物文件与用途 | 规则数 | Raw 订阅链接 | 导入顺序与兼容提示 |",
        "| :--- | :--- | :---: | :--- | :--- |",
    ]

    for core in meta["core_artifacts"]:
        rc = f"`{core['rule_count']}` 条" if core.get("rule_count") is not None else "—"
        url_cell = f"`{core['subscribe_url']}`"
        if core["path"] in ("subconverter/tower-main.ini", "rulesets/private-relay.list") and core.get("jsdelivr_url"):
            url_cell += f"<br>CDN: `{core['jsdelivr_url']}`"
        lines.append(
            f"| **{core['label']}** "
            f"| `{core['path']}`<br>{core['role']} "
            f"| {rc} "
            f"| {url_cell} "
            f"| {core['import_note']} |"
        )

    for client in meta["client_artifacts"]:
        label = client["label"]
        import_note = client["import_note"]
        for idx, f_spec in enumerate(client["files"]):
            rc = (
                f"`{f_spec['rule_count']}` 条"
                if f_spec.get("rule_count") is not None
                else "DNS/配置"
            )
            if f_spec.get("import_note"):
                note = str(f_spec["import_note"])
            else:
                note = (
                    import_note
                    if idx == 0
                    else "挂载在对应安全底座之后；独立挂第三方机场时按上方说明调整 APNs 策略名"
                )
            lines.append(
                f"| **{label}** "
                f"| `{f_spec['path']}`<br>{f_spec['role']} "
                f"| {rc} "
                f"| `{f_spec['subscribe_url']}` "
                f"| {note} |"
            )

    lines.extend(
        [
            "",
            "### 2. Mihomo `.mrs` 二进制规则集索引",
            "",
            "> 以下 `.mrs` 二进制规则集固定从独立 `release` 分支分发（**合入 `main` 首次发布后生效**）；"
            "仅包含 `domain` / `ipcidr` 可二值化条目，残余 `AND` / `PROCESS-NAME` 等复合规则继续由对应覆写模块或 `desktop-override.js` 承接。",
            "",
            "| 二进制规则集 | behavior | 条目数 | 使用提示（搭配 `no-resolve` 与覆写） | Raw 下载链接（固定 `release` 分支） |",
            "| :--- | :---: | :---: | :--- | :--- |",
        ]
    )

    for mrs in meta["mrs_artifacts"]:
        lines.append(
            f"| `{mrs['path']}` "
            f"| `{mrs['behavior']}` "
            f"| `{mrs['rule_count']}` 条 "
            f"| {mrs['usage_note']} "
            f"| `{mrs['release_url']}` |"
        )

    derived_note = (
        f" + `{len(derived_rulesets)}` 份同源派生纯域名 DNS 表"
        if derived_rulesets
        else ""
    )
    regression_desc = f"{assertion_count} 组" if assertion_count else "全量"
    lines.extend(
        [
            "",
            f"### 3. CI 预聚合上游规则桶索引（`{u_dir}/*.list`）",
            "",
            f"> 为彻底消除 Egern 等客户端导入模板时并发直连 `raw.githubusercontent.com` 触发 429/503 频控，"
            f"CI 在 `main` 发布及每日定时巡检中对全部 `{u_orig}` 个外部上游源执行三层熔断校验（传输/HTML 污染、格式一致性、体量漂移、`no-resolve` 审计及 {regression_desc}等效性回归），"
            f"严格保序清洗去重后原子托管为 `{u_buckets}` 个独立规则桶{derived_note}至 `{u_rel_ref}` 分支（当前 `profile.yaml` 配置：`mode={u_mode}`, `cdn={u_cdn}`）。",
            ">",
            f"> **Fork 首次发布说明**：Fork 用户修改 `profile.yaml` 并首次推送 `main` 后，GitHub Actions（`publish-release`）会自动建立 `{u_rel_ref}` 分支及全部 `{u_dir}/*.list`；"
            '在首次建立 `release` 分支前如需立即试用，可临时将 `profile.yaml` 中 `upstream` 设为 `mode: "direct"` + `cdn: "jsdelivr"` 过渡。',
            "",
            f"| 规则桶文件 | 层级 | 目标策略组 | 合并上游源 | 托管下载链接（`{u_rel_ref}` 分支 / `{u_cdn}`） |",
            "| :--- | :---: | :--- | :--- | :--- |",
        ]
    )

    for b in meta["upstream_buckets"]:
        srcs = " + ".join(f"`{lbl}`" for lbl in b["source_labels"])
        lines.append(
            f"| `{b['path']}` "
            f"| Tier {b['tier']} "
            f"| `{b['policy_name']}` "
            f"| {srcs} "
            f"| `{b['release_url']}` |"
        )

    for d in derived_rulesets:
        srcs = " + ".join(f"`{lbl}`" for lbl in d["source_labels"])
        lines.append(
            f"| `{d['path']}` "
            f"| Tier {d['tier']} "
            f"| `{d['policy_name']}` "
            f"| {srcs} "
            f"| `{d['release_url']}` |"
        )

    return "\n".join(lines)


def render_readme_content(
    readme_text: str,
    profile: ProfileConfig,
    *,
    cases_path: Path = DEFAULT_CASES_FILE,
    root: Path = ROOT,
    readme_label: str = "README.md",
) -> str:
    """在内存渲染更新两个受控锚点后的完整 README 文本。"""
    meta = collect_artifact_metadata(profile, root=root)
    case_count, client_count, assertion_count = _load_regression_counts(cases_path)

    stats_body = render_stats_block(
        profile,
        meta,
        case_count=case_count,
        client_count=client_count,
        assertion_count=assertion_count,
    )
    artifacts_body = render_artifacts_block(
        profile, meta, assertion_count=assertion_count
    )

    updated = _replace_anchor_block(
        readme_text,
        STATS_START,
        STATS_END,
        stats_body,
        readme_label=readme_label,
    )
    updated = _replace_anchor_block(
        updated,
        ARTIFACTS_START,
        ARTIFACTS_END,
        artifacts_body,
        readme_label=readme_label,
    )
    return updated


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="确定性 README 受控锚点渲染与同步门禁（零时间戳、100% 幂等）"
    )
    parser.add_argument(
        "--profile",
        type=Path,
        default=DEFAULT_PROFILE_FILE,
        help="个人拓扑配置文件路径（默认 profile.yaml）",
    )
    parser.add_argument(
        "--readme",
        type=Path,
        default=DEFAULT_README_FILE,
        help="目标 README.md 路径（默认 README.md）",
    )
    parser.add_argument(
        "--cases",
        type=Path,
        default=DEFAULT_CASES_FILE,
        help="用于统计确定性回归断言数的测试用例 YAML（默认 tests/routing_cases.yaml）",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--write",
        action="store_true",
        help="原地更新 README.md 中受控锚点区间（100% 保留锚点外人工撰写内容）",
    )
    mode.add_argument(
        "--check",
        action="store_true",
        help="仅校验 README.md 是否与 profile.yaml 及构建元数据同步（不一致打印 diff 并返回 1）",
    )
    return parser.parse_args(argv)


def _resolve(path: Path) -> Path:
    return path if path.is_absolute() else ROOT / path


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    gh_actions = os.environ.get("GITHUB_ACTIONS") == "true"

    profile_path = _resolve(args.profile)
    readme_path = _resolve(args.readme)
    cases_path = _resolve(args.cases)
    rel_readme = (
        str(readme_path.relative_to(ROOT))
        if readme_path.is_relative_to(ROOT)
        else str(readme_path)
    )

    profile, prof_diags = load_profile(
        profile_path, root=ROOT, raise_on_error=False
    )
    if prof_diags or profile is None:
        for d in prof_diags:
            print(format_diagnostic(d, github_actions=gh_actions), file=sys.stderr)
        return 1

    if not readme_path.exists():
        print(f"ERROR: 未找到目标文件: {rel_readme}", file=sys.stderr)
        return 1

    current = readme_path.read_text(encoding="utf-8")
    try:
        rendered = render_readme_content(
            current,
            profile,
            cases_path=cases_path,
            root=ROOT,
            readme_label=rel_readme,
        )
    except (ValueError, RuntimeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.write:
        if current == rendered:
            print(f"README up-to-date: {rel_readme} (0 bytes changed)")
        else:
            readme_path.write_text(rendered, encoding="utf-8", newline="\n")
            print(f"README updated:    {rel_readme}")
        return 0

    # 默认与 --check 模式：严格字节级一致性校验
    if current == rendered:
        print(f"README sync check PASSED: {rel_readme} (profile={profile.repo.slug})")
        return 0

    diff = "".join(
        difflib.unified_diff(
            current.splitlines(keepends=True),
            rendered.splitlines(keepends=True),
            fromfile=f"a/{rel_readme}",
            tofile=f"b/{rel_readme}",
        )
    )
    print(diff, file=sys.stderr, end="")
    print(
        f"README sync check FAILED: {rel_readme} 与当前 profile.yaml / 构建产物不同步，"
        "请运行 `python3 scripts/render_readme.py --write` 更新。",
        file=sys.stderr,
    )
    if gh_actions:
        print(
            f"::error file={rel_readme},title=README_OUT_OF_SYNC::"
            "README.md 受控锚点区间与当前构建元数据不同步，请运行 python3 scripts/render_readme.py --write",
            file=sys.stderr,
        )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
