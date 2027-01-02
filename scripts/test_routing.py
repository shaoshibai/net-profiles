#!/usr/bin/env python3
"""声明式 5 级分流回归测试执行器。"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import sys
from typing import Any
import yaml

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from build_modules import ROOT, format_diagnostic  # noqa: E402
from dialects import RUNTIME_CLIENTS  # noqa: E402
from profile import (  # noqa: E402
    DEFAULT_PROFILE_FILE,
    ProfileConfig,
    ProfileValidationError,
    load_profile,
)
from router_sim import (  # noqa: E402
    DEFAULT_STUBS_FILE,
    DEFAULT_UPSTREAM_CACHE,
    MatchResult,
    MockEnv,
    ProbeRequest,
    RoutingSimulator,
    assemble_rules_from_tower_ini,
)


def _format_rule_loc(result: MatchResult) -> str:
    if result.matched_rule is None:
        return "<none>"
    r = result.matched_rule
    val = f",{r.value}" if r.value else ""
    return f"{r.loc.file}:{r.loc.line} ({r.rule_type.value}{val} -> {r.policy}, tier={r.loc.tier})"


def _resolve_expectation(
    expect: dict[str, Any],
    profile: ProfileConfig,
) -> dict[str, Any]:
    if "policy" not in expect:
        return expect
    resolved = dict(expect)
    resolved["policy"] = profile.resolve_policy_ref(str(expect["policy"]))
    return resolved


def _check_expectation(
    expect: dict[str, Any],
    result: MatchResult,
) -> list[str]:
    failures: list[str] = []

    if "policy" in expect and result.policy != expect["policy"]:
        failures.append(
            f"policy mismatch: expected={expect['policy']!r}, actual={result.policy!r}"
        )
    if "tier" in expect and result.tier != int(expect["tier"]):
        failures.append(
            f"tier mismatch: expected={expect['tier']}, actual={result.tier}"
        )
    if "max_tier" in expect and result.tier > int(expect["max_tier"]):
        failures.append(
            f"max_tier violated: expected<={expect['max_tier']}, actual={result.tier}"
        )
    if "min_tier" in expect and result.tier < int(expect["min_tier"]):
        failures.append(
            f"min_tier violated: expected>={expect['min_tier']}, actual={result.tier}"
        )
    if "dns_resolved" in expect and result.dns_resolved != bool(expect["dns_resolved"]):
        failures.append(
            f"dns_resolved mismatch: expected={bool(expect['dns_resolved'])}, actual={result.dns_resolved}"
        )
    if "matched_type" in expect:
        actual_type = result.matched_rule.rule_type.value if result.matched_rule else None
        if actual_type != expect["matched_type"]:
            failures.append(
                f"matched_type mismatch: expected={expect['matched_type']!r}, actual={actual_type!r}"
            )

    return failures


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="5 级分流声明式回归测试")
    parser.add_argument(
        "--profile",
        default=str(DEFAULT_PROFILE_FILE.relative_to(ROOT)),
        help="个人拓扑配置文件路径（默认 profile.yaml）",
    )
    parser.add_argument(
        "--cases",
        default="tests/routing_cases.yaml",
        help="声明式黄金测试用例 YAML 路径",
    )
    parser.add_argument(
        "--mode",
        default="stub",
        choices=("stub", "online", "bundle"),
        help="外部规则集加载模式（stub 离线 20 源样本 / online 真实 20 源快照 / bundle 预聚合 16 桶 rulesets/*.list）",
    )
    parser.add_argument(
        "--upstream-cache",
        default=str(DEFAULT_UPSTREAM_CACHE.relative_to(ROOT)),
        help="online 模式读取上游真实快照的缓存目录（默认 .cache/upstream）",
    )
    parser.add_argument(
        "--bundle-dir",
        default=None,
        help="bundle 模式读取预聚合 rulesets/*.list 的目录（如 dist/rulesets）",
    )
    parser.add_argument(
        "--ini",
        default=None,
        help="可选：显式指定外部 tower-main.ini 路径（默认基于 --profile 内存渲染 tower-main.ini.tmpl）",
    )
    parser.add_argument(
        "--stubs",
        default=str(DEFAULT_STUBS_FILE.relative_to(ROOT)),
        help="upstream_stubs.yaml 路径",
    )
    parser.add_argument(
        "--client",
        action="append",
        help="仅测试指定客户端（可重复传参；默认测试用例文件声明的全部客户端）",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="打印每条用例在各端的命中详情",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    gh_actions = os.environ.get("GITHUB_ACTIONS") == "true"

    profile_path = Path(args.profile)
    if not profile_path.is_absolute():
        profile_path = ROOT / profile_path
    cases_path = Path(args.cases)
    if not cases_path.is_absolute():
        cases_path = ROOT / cases_path
    ini_path: Path | None = None
    if args.ini is not None:
        ini_path = Path(args.ini)
        if not ini_path.is_absolute():
            ini_path = ROOT / ini_path
    stubs_path = Path(args.stubs)
    if not stubs_path.is_absolute():
        stubs_path = ROOT / stubs_path
    upstream_cache = Path(args.upstream_cache)
    if not upstream_cache.is_absolute():
        upstream_cache = ROOT / upstream_cache
    bundle_dir: Path | None = None
    if args.bundle_dir is not None:
        bundle_dir = Path(args.bundle_dir)
        if not bundle_dir.is_absolute():
            bundle_dir = ROOT / bundle_dir
    if args.mode == "bundle" and bundle_dir is None:
        print("ERROR: --mode bundle 需要配合 --bundle-dir <rulesets目录>", file=sys.stderr)
        return 1

    profile, prof_diags = load_profile(
        profile_path, root=ROOT, raise_on_error=False
    )
    if prof_diags or profile is None:
        for d in prof_diags:
            print(format_diagnostic(d, github_actions=gh_actions), file=sys.stderr)
        return 1

    spec = yaml.safe_load(cases_path.read_text(encoding="utf-8"))
    env_cfg = spec.get("mock_env", {})
    env = MockEnv(
        dns=env_cfg.get("dns", {}),
        geoip=env_cfg.get("geoip", {}),
        asn=env_cfg.get("asn", {}),
        geosite=env_cfg.get("geosite", {}),
    )

    clients: list[str] = (
        args.client
        if args.client
        else list(spec.get("default_clients", RUNTIME_CLIENTS))
    )
    cases: list[dict[str, Any]] = spec.get("cases", [])

    # 为每个客户端构建一次模拟器，避免重复解析
    simulators: dict[str, RoutingSimulator] = {}
    try:
        for client in clients:
            rules = assemble_rules_from_tower_ini(
                ini_path,
                profile=profile,
                mode=args.mode,
                client=client,
                stubs_path=stubs_path,
                upstream_cache=upstream_cache,
                bundle_dir=bundle_dir,
                root=ROOT,
            )
            simulators[client] = RoutingSimulator(rules, env)
    except ProfileValidationError as exc:
        for d in exc.diagnostics:
            print(format_diagnostic(d, github_actions=gh_actions), file=sys.stderr)
        return 1

    total_runs = 0
    failed_runs = 0

    for case in cases:
        case_name = case["name"]
        p = case["probe"]
        probe = ProbeRequest(
            host=p.get("host"),
            dst_ip=p.get("dst_ip"),
            dst_port=int(p.get("dst_port", 443)),
            protocol=str(p.get("protocol", "tcp")),
            process_name=p.get("process_name"),
        )
        base_expect: dict[str, Any] = case.get("expect", {})
        per_mode_expect: dict[str, dict[str, Any]] = case.get("expect_by_mode", {})
        if args.mode in per_mode_expect:
            base_expect = {**base_expect, **per_mode_expect[args.mode]}
        per_client_expect: dict[str, dict[str, Any]] = case.get("expect_by_client", {})

        for client in clients:
            total_runs += 1
            raw_expect = per_client_expect.get(client, base_expect)
            try:
                expect = _resolve_expectation(raw_expect, profile)
            except KeyError as exc:
                print(
                    f"[ERROR] E007_PROFILE_INVALID case={case_name} client={client}: {exc}",
                    file=sys.stderr,
                )
                return 1
            result = simulators[client].match(probe)
            failures = _check_expectation(expect, result)

            if failures:
                failed_runs += 1
                msg_lines = [
                    f"[FAIL] client={client} case={case_name}",
                    f"  probe:  host={probe.host} dst_ip={probe.dst_ip} port={probe.dst_port} proto={probe.protocol} proc={probe.process_name}",
                    f"  reason: {'; '.join(failures)}",
                    f"  actual: policy={result.policy!r}, tier={result.tier}, dns_resolved={result.dns_resolved}",
                    f"  hit:    {_format_rule_loc(result)}",
                ]
                if (
                    expect.get("dns_resolved") is False
                    and result.dns_resolved
                    and result.dns_trigger_rule is not None
                ):
                    culprit = result.dns_trigger_rule
                    c_val = f",{culprit.value}" if culprit.value else ""
                    msg_lines.append(
                        f"  dns_culprit: {culprit.loc.file}:{culprit.loc.line} "
                        f"({culprit.rule_type.value}{c_val} -> {culprit.policy}, tier={culprit.loc.tier})"
                    )
                print("\n".join(msg_lines), file=sys.stderr)
                if gh_actions:
                    rel_cases = (
                        str(cases_path.relative_to(ROOT))
                        if cases_path.is_relative_to(ROOT)
                        else str(cases_path)
                    )
                    summary = f"client={client} case={case_name}: {'; '.join(failures)} | hit={_format_rule_loc(result)}"
                    print(f"::error file={rel_cases},title=ROUTING_TEST_FAIL::{summary}", file=sys.stderr)
            elif args.verbose:
                print(
                    f"[PASS] client={client:14s} case={case_name:48s} -> "
                    f"{result.policy} (tier={result.tier}, dns={result.dns_resolved}) @ {_format_rule_loc(result)}"
                )

    passed_runs = total_runs - failed_runs
    print(
        f"Routing regression summary: {passed_runs}/{total_runs} PASS "
        f"({len(cases)} cases x {len(clients)} clients, mode={args.mode}, profile={profile.repo.slug})"
    )
    return 1 if failed_runs else 0


if __name__ == "__main__":
    raise SystemExit(main())
