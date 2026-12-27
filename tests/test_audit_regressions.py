#!/usr/bin/env python3
"""审计修复与破坏性边界回归测试集（覆盖 Batch 1 ~ Batch 4 全部盲区）。"""

from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import time
import unittest
import yaml

ROOT = Path(__file__).resolve().parent.parent
SCRIPT_DIR = ROOT / "scripts"
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from compile_mrs import compile_mrs_directory  # noqa: E402
from dialects import (  # noqa: E402
    lower_rule_for_client,
    render_classical,
    render_egern_yaml,
)
from ir import (  # noqa: E402
    RuleIR,
    RuleType,
    SourceLoc,
    parse_rule_line,
    parse_yaml_rules_file,
)
from validator import validate_rules  # noqa: E402


class Batch1ParserDialectValidatorTests(unittest.TestCase):
    """Batch 1: 解析器防截断、方言降级与校验器索引优化回归。"""

    def test_domain_regex_with_quantifier_braces_and_hash_and_quotes(self) -> None:
        loc = SourceLoc(file="test.list", line=1, module="test", tier=3)

        # 1. {m,n} 量词不应被逗号切裂
        r1 = parse_rule_line(
            r"DOMAIN-REGEX,^stun[0-9]{1,2}\.example\.com$,DIRECT",
            loc=loc,
            has_policy=True,
        )
        self.assertEqual(r1.rule_type, RuleType.DOMAIN_REGEX)
        self.assertEqual(r1.value, r"^stun[0-9]{1,2}\.example\.com$")
        self.assertEqual(r1.policy, "DIRECT")

        # 2. 正则内部无前导空白的 # 不应被截断为注释，而行尾带空白的 # only: 仍正常生效
        r2 = parse_rule_line(
            r"DOMAIN-REGEX,^foo#bar[a-z#]{2,4}\.example\.com$ # only:mihomo",
            loc=loc,
            has_policy=False,
            default_policy="PROXY",
        )
        self.assertEqual(r2.rule_type, RuleType.DOMAIN_REGEX)
        self.assertEqual(r2.value, r"^foo#bar[a-z#]{2,4}\.example\.com$")
        self.assertEqual(r2.only_targets, frozenset({"mihomo"}))

        # 3. 引号包裹含逗号的正则与转义括号不应崩溃
        r3 = parse_rule_line(
            r'DOMAIN-REGEX,"^foo(a,b)?\.example\.com$",PROXY',
            loc=loc,
            has_policy=True,
        )
        self.assertEqual(r3.value, r"^foo(a,b)?\.example\.com$")
        self.assertEqual(r3.policy, "PROXY")

        diags = validate_rules([r1, r2, r3])
        self.assertEqual([d for d in diags if d.level == "ERROR"], [])

    def test_surge_rejects_domain_regex(self) -> None:
        loc = SourceLoc(file="test.list", line=2, module="test", tier=3)
        rule = parse_rule_line(
            r"DOMAIN-REGEX,^stun[0-9]{1,2}\.example\.com$,DIRECT",
            loc=loc,
            has_policy=True,
        )
        lowered, diags = lower_rule_for_client(rule, "surge")
        self.assertIsNone(lowered)
        self.assertTrue(any(d.code == "E005_DIALECT_UNSUPPORTED" for d in diags))

        # Mihomo 正常支持 DOMAIN-REGEX
        m_lowered, m_diags = lower_rule_for_client(rule, "mihomo")
        self.assertIsNotNone(m_lowered)
        self.assertEqual(m_diags, [])

    def test_egern_ip_asn_and_final_default_rendering(self) -> None:
        loc = SourceLoc(file="test.list", line=3, module="test", tier=3)
        asn_rule = parse_rule_line(
            "IP-ASN,13335,PROXY,no-resolve", loc=loc, has_policy=True
        )
        final_rule = parse_rule_line("FINAL,PROXY", loc=loc, has_policy=True)

        l_asn, d1 = lower_rule_for_client(asn_rule, "egern")
        l_final, d2 = lower_rule_for_client(final_rule, "egern")
        self.assertEqual(d1, [])
        self.assertEqual(d2, [])
        assert l_asn is not None and l_final is not None

        self.assertEqual(l_asn.emitted_type, "asn")
        self.assertEqual(l_final.emitted_type, "default")

        yaml_doc = "rules:\n" + "\n".join(
            [render_egern_yaml(l_asn), render_egern_yaml(l_final)]
        )
        parsed_doc = yaml.safe_load(yaml_doc)
        self.assertIn("asn", parsed_doc["rules"][0])
        self.assertNotIn("ip_asn", parsed_doc["rules"][0])
        self.assertIn("default", parsed_doc["rules"][1])
        self.assertNotIn("match", parsed_doc["rules"][1]["default"])
        self.assertEqual(parsed_doc["rules"][1]["default"]["policy"], "PROXY")

        # 确认 Egern YAML 解析器可反向无损读回 asn 与 default
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "egern_rules.yaml"
            p.write_text(yaml_doc, encoding="utf-8")
            roundtrip_rules, r_diags = parse_yaml_rules_file(p, has_policy=True)
            self.assertEqual(r_diags, [])
            self.assertEqual(roundtrip_rules[0].rule_type, RuleType.IP_ASN)
            self.assertEqual(roundtrip_rules[1].rule_type, RuleType.FINAL)
            self.assertEqual(roundtrip_rules[1].policy, "PROXY")

    def test_multi_port_dest_port_lowering_across_clients(self) -> None:
        loc = SourceLoc(file="test.list", line=4, module="test", tier=3)
        top_port = parse_rule_line("DEST-PORT,80/443,PROXY", loc=loc, has_policy=True)
        nested_port = parse_rule_line(
            "AND,((DOMAIN-SUFFIX,example.com),(DEST-PORT,80/443)),PROXY",
            loc=loc,
            has_policy=True,
        )

        # Surge & Shadowrocket: 拆分为 OR,((DEST-PORT,80),(DEST-PORT,443))
        for client in ("surge", "shadowrocket"):
            l_top, diags = lower_rule_for_client(top_port, client)
            self.assertEqual(diags, [])
            assert l_top is not None
            rendered = render_classical(l_top)
            self.assertEqual(rendered, "OR,((DEST-PORT,80),(DEST-PORT,443)),PROXY")

            l_nested, n_diags = lower_rule_for_client(nested_port, client)
            self.assertEqual(n_diags, [])
            assert l_nested is not None
            self.assertEqual(
                render_classical(l_nested),
                "AND,((DOMAIN-SUFFIX,example.com),(OR,((DEST-PORT,80),(DEST-PORT,443)))),PROXY",
            )

        # Egern: 拆分为 - or: 子规则列表
        l_egern, e_diags = lower_rule_for_client(top_port, "egern")
        self.assertEqual(e_diags, [])
        assert l_egern is not None
        egern_obj = yaml.safe_load("rules:\n" + render_egern_yaml(l_egern))
        self.assertIn("or", egern_obj["rules"][0])
        self.assertEqual(len(egern_obj["rules"][0]["or"]["match"]), 2)

        # Mihomo & Stash: 保留原生 DST-PORT,80/443,PROXY
        for client in ("mihomo", "stash"):
            l_clash, c_diags = lower_rule_for_client(top_port, client)
            self.assertEqual(c_diags, [])
            assert l_clash is not None
            self.assertEqual(render_classical(l_clash), "DST-PORT,80/443,PROXY")

    def test_validate_rules_indexed_performance_and_accuracy(self) -> None:
        rules: list[RuleIR] = []
        # 构造 5000 条后缀规则 + 1000 条 IPv4 CIDR 规则 + 明确的覆盖探针
        for i in range(5000):
            rules.append(
                RuleIR(
                    rule_type=RuleType.DOMAIN_SUFFIX,
                    value=f"dom{i}.bench-test.invalid",
                    policy="PROXY",
                    loc=SourceLoc("bench.list", i + 1, "bench", 3),
                )
            )
        for i in range(1000):
            b1 = 100 + (i // 256)
            b2 = i % 256
            rules.append(
                RuleIR(
                    rule_type=RuleType.IP_CIDR,
                    value=f"{b1}.{b2}.0.0/16",
                    policy="PROXY",
                    options=("no-resolve",),
                    loc=SourceLoc("bench_ip.list", i + 1, "bench", 4),
                )
            )
        # 探针 1：域名死规则（被 dom42.bench-test.invalid 覆盖且策略不同）
        rules.append(
            RuleIR(
                rule_type=RuleType.DOMAIN,
                value="api.dom42.bench-test.invalid",
                policy="DIRECT",
                loc=SourceLoc("probe.list", 1, "bench", 3),
            )
        )
        # 探针 2：CIDR 死规则（被 100.10.0.0/16 覆盖且策略不同）
        rules.append(
            RuleIR(
                rule_type=RuleType.IP_CIDR,
                value="100.10.8.0/24",
                policy="DIRECT",
                options=("no-resolve",),
                loc=SourceLoc("probe.list", 2, "bench", 4),
            )
        )

        t0 = time.perf_counter()
        diags = validate_rules(rules)
        elapsed = time.perf_counter() - t0

        dead_diags = [d for d in diags if d.code == "E002_DEAD_RULE"]
        self.assertEqual(len(dead_diags), 2)
        self.assertEqual(dead_diags[0].related_loc, SourceLoc("bench.list", 43, "bench", 3))
        self.assertEqual(dead_diags[1].related_loc, SourceLoc("bench_ip.list", 11, "bench", 4))
        self.assertLess(elapsed, 1.0, f"validate_rules 耗时过长: {elapsed:.2f}s")

    def test_compile_mrs_empty_dir_and_readme_heading(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            src_dir = Path(tmp) / "empty-src"
            out_dir = Path(tmp) / "empty-out"
            src_dir.mkdir()
            compiled = compile_mrs_directory(src_dir, out_dir, sys.executable)
            self.assertEqual(compiled, [])

        readme_text = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertNotIn("##四、", readme_text)
        self.assertIn("## 四、", readme_text)


class Batch2SecurityBaseRoutingTemplateTests(unittest.TestCase):
    """Batch 2: Stash/Egern/Mihomo 安全底座、Captive/IPv6、机器锚点、隐形字符与 YAML/JS 转义。"""

    def test_stash_base_dns_follow_rule_proxy_nameserver_and_replace_directives(self) -> None:
        from build_modules import build_stash, compile_pipeline

        res = compile_pipeline()
        stash_text = build_stash(
            res["cfg"], res["lowered"]["stash"]["quic"], res["profile"]
        )
        self.assertIn("default-nameserver: #!replace", stash_text)
        self.assertIn("nameserver: #!replace", stash_text)

        doc = yaml.safe_load(stash_text)
        self.assertIs(doc["dns"]["follow-rule"], True)
        self.assertEqual(
            doc["dns"]["proxy-server-nameserver"], res["cfg"]["dns"]["cn_doh"]
        )
        self.assertIn("+.cmbchina.com", doc["dns"]["fake-ip-filter"])
        self.assertNotIn("*.cmbchina.com", doc["dns"]["fake-ip-filter"])

    def test_mihomo_fake_ip_filter_and_egern_dns_forward_and_captive_sync(self) -> None:
        from build_modules import (
            build_egern,
            build_mihomo_dns_dict,
            build_mrs_rule_sets,
            compile_pipeline,
        )
        from dialects import bucket_rules_for_mrs

        res = compile_pipeline()
        mihomo_dns = build_mihomo_dns_dict(res["cfg"])
        self.assertIn("+.cmbchina.com", mihomo_dns["fake-ip-filter"])
        self.assertIn("+.gov.cn", mihomo_dns["fake-ip-filter"])
        self.assertIn("time.*.com", mihomo_dns["fake-ip-filter"])
        self.assertNotIn("*.cmbchina.com", mihomo_dns["fake-ip-filter"])

        egern_doc = yaml.safe_load(build_egern(res["cfg"], res["profile"]))
        self.assertIn("captive.apple.com", egern_doc["bypass_tunnel_proxy"])
        self.assertIn(
            "connectivitycheck.gstatic.com", egern_doc["bypass_tunnel_proxy"]
        )

        fwd_entries = egern_doc["dns"]["forward"]
        suffix_matches = {
            e["domain_suffix"]["match"]
            for e in fwd_entries
            if "domain_suffix" in e
        }
        wildcard_matches = {
            e["domain_wildcard"]["match"]
            for e in fwd_entries
            if "domain_wildcard" in e
        }
        self.assertIn("cmbchina.com", suffix_matches)
        self.assertIn("push.apple.com", suffix_matches)
        self.assertNotIn("*.cmbchina.com", wildcard_matches)
        self.assertIn("time.*.com", wildcard_matches)

        mrs_sets = build_mrs_rule_sets(res)
        sec_buckets = bucket_rules_for_mrs(mrs_sets["security-direct"])
        self.assertIn("captive.apple.com", sec_buckets.domain)
        self.assertIn("connectivitycheck.gstatic.com", sec_buckets.domain)
        self.assertIn("fc00::/7", sec_buckets.ipcidr)
        self.assertIn("fe80::/10", sec_buckets.ipcidr)

    def test_template_machine_tier_anchors_and_zero_fe0f_and_default_group_order(self) -> None:
        import re as _re
        from build_modules import (
            compile_pipeline,
            parse_tower_ini_text_inline_ir,
            render_synced_tower_ini,
        )

        tmpl_text = (ROOT / "subconverter" / "tower-main.ini.tmpl").read_text(
            encoding="utf-8"
        )
        for t in range(6):
            self.assertIn(f"@tier:{t}", tmpl_text)

        # 确认默认 AI 服务与核心账号组开箱不锁死自建 REJECT 首位，金融支付保留自建首位硬隔离
        self.assertIn(
            "custom_proxy_group=${policy.finance}`select`[]${policy.private_node}`",
            tmpl_text,
        )
        self.assertIn(
            "custom_proxy_group=${policy.core_account}`select`[]${policy.proxy}`[]${policy.private_node}`",
            tmpl_text,
        )
        self.assertIn(
            "custom_proxy_group=${policy.ai}`select`[]${policy.region_us}`[]${policy.private_node}`",
            tmpl_text,
        )

        # 确认去除全部中文标题仅保留 @tier:N 后，规则层级与 extra_proxy 注入位置 100% 不变
        res = compile_pipeline()
        english_only = _re.sub(
            r"^;\s*=+.*(@tier:\d+).*$",
            r"; ==== \1 English Header ====",
            res["rendered_tower_base"],
            flags=_re.MULTILINE,
        )
        ir_orig, _ = parse_tower_ini_text_inline_ir(
            res["rendered_tower_base"],
            source_label="orig",
            apns_rules=res["apns_pure_ir"],
            synced_direct_rules=res["synced_direct_ir"],
        )
        ir_eng, _ = parse_tower_ini_text_inline_ir(
            english_only,
            source_label="eng",
            apns_rules=res["apns_pure_ir"],
            synced_direct_rules=res["synced_direct_ir"],
        )
        self.assertEqual(
            [(r.rule_type, r.value, r.loc.tier) for r in ir_orig],
            [(r.rule_type, r.value, r.loc.tier) for r in ir_eng],
        )

        # 确认额外代理扩展在纯英文 @tier:4 模板下依然注入在 @tier:4 之前而非文件末尾
        extra_probe = parse_rule_line(
            "DOMAIN,ext-probe.example.com,PROXY",
            loc=SourceLoc("ext.list", 1, "ext", 3),
            has_policy=True,
        )
        from dialects import lower_rules_for_client

        l_ext, _ = lower_rules_for_client([extra_probe], "subconverter")
        synced_eng = render_synced_tower_ini(
            english_only,
            res["lowered"]["subconverter"]["apns"],
            res["lowered"]["subconverter"]["synced_direct"],
            l_ext,
        )
        self.assertLess(
            synced_eng.index("ext-probe.example.com"),
            synced_eng.index("@tier:4"),
        )

        # 确认死字段 apns_policy_name 已删除，且全仓配置与产物零 U+FE0F
        sec_text = (ROOT / "source" / "security-source.yaml").read_text(encoding="utf-8")
        self.assertNotIn("apns_policy_name", sec_text)

        for check_path in [
            ROOT / "profile.yaml",
            ROOT / "README.md",
            ROOT / "subconverter" / "tower-main.ini",
            *sorted((ROOT / "modules").rglob("*")),
        ]:
            if check_path.is_file():
                self.assertNotIn(
                    "\ufe0f",
                    check_path.read_text(encoding="utf-8"),
                    f"{check_path} 仍残留 U+FE0F 变体选择符",
                )


class Batch3And4UpstreamPoisoningTests(unittest.TestCase):
    """Batch 3 & 4 (Items 11 & 14): 上游三合一投毒熔断与小规模源阈值测试。"""

    def _serve_once(self, payload: bytes) -> tuple[str, "threading.Thread", "object"]:
        from http.server import BaseHTTPRequestHandler, HTTPServer
        import threading

        class _Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, fmt: str, *args: object) -> None:
                return

        httpd = HTTPServer(("127.0.0.1", 0), _Handler)
        port = httpd.server_address[1]
        t = threading.Thread(target=httpd.handle_request, daemon=True)
        t.start()
        return f"http://127.0.0.1:{port}", t, httpd

    def test_upstream_poisoning_beyond_512b_html_format_swap_and_missing_no_resolve(self) -> None:
        from check_upstream import (
            evaluate_against_baseline,
            fetch_and_parse_one,
            write_baseline_file,
        )

        with tempfile.TemporaryDirectory() as tmp:
            cache_dir = Path(tmp) / "cache"
            cache_dir.mkdir()

            # 1. >512B 合法注释 + 规则后半段夹带 <html>502</html> 截断污染 -> 必须触发 CRITICAL
            long_header = ("# " + ("valid-upstream-header-padding-" * 25) + "\n").encode(
                "utf-8"
            )
            self.assertGreater(len(long_header), 600)
            mid_html_payload = (
                long_header
                + b"DOMAIN-SUFFIX,example1.com\nDOMAIN-SUFFIX,example2.com\n<html>502 Bad Gateway</html>\n"
            )
            base_url, t1, s1 = self._serve_once(mid_html_payload)
            try:
                res_html = fetch_and_parse_one(
                    f"{base_url}/Clash/non_ip/cdn.txt", cache_dir, retries=0
                )
            finally:
                t1.join(timeout=2)
                s1.server_close()
            self.assertEqual(
                res_html.status,
                "CRITICAL",
                f">512B 后半段 HTML 污染未被拦截: {res_html}",
            )

            # 2. classical -> domain-set 格式静默偷换（条数完全不变） -> 必须触发 CRITICAL
            domain_set_payload = "\n".join(
                f".dom{i}.netflix-test.com" for i in range(28)
            ).encode("utf-8")
            base_url2, t2, s2 = self._serve_once(domain_set_payload)
            swap_url = f"{base_url2}/classical/netflix.list"
            try:
                res_swap = fetch_and_parse_one(swap_url, cache_dir, retries=0)
            finally:
                t2.join(timeout=2)
                s2.server_close()
            self.assertEqual(res_swap.fmt, "domain-set")
            evaluate_against_baseline(
                [res_swap],
                {
                    "sources": {
                        swap_url: {
                            "short_name": "classical/netflix.list",
                            "format": "classical",
                            "valid_rules": 28,
                            "min_rules": 11,
                            "min_abs_delta": 10,
                            "max_drop_ratio": 0.30,
                            "max_spike_ratio": 0.50,
                        }
                    }
                },
            )
            self.assertEqual(res_swap.status, "CRITICAL")
            self.assertIn("format", res_swap.reason.lower())

            # 3. ip/telegram.txt 漏 1 条 no-resolve -> 必须触发 CRITICAL
            ip_leak_payload = (
                "IP-CIDR,91.108.4.0/22,no-resolve\n"
                "IP-CIDR,91.108.8.0/22\n"
                "IP-CIDR,149.154.160.0/20,no-resolve\n"
            ).encode("utf-8")
            base_url3, t3, s3 = self._serve_once(ip_leak_payload)
            try:
                res_ip = fetch_and_parse_one(
                    f"{base_url3}/Clash/ip/telegram.txt", cache_dir, retries=0
                )
            finally:
                t3.join(timeout=2)
                s3.server_close()
            self.assertEqual(res_ip.status, "CRITICAL")
            self.assertIn("no-resolve", res_ip.reason)

            # 4. non_ip/* 混入不带 no-resolve 的 IP 规则 -> 必须触发 CRITICAL
            non_ip_leak_payload = (
                "DOMAIN-SUFFIX,cdnjs.cloudflare.com\n"
                "IP-CIDR,198.51.100.0/24\n"
            ).encode("utf-8")
            base_url4, t4, s4 = self._serve_once(non_ip_leak_payload)
            try:
                res_non_ip = fetch_and_parse_one(
                    f"{base_url4}/Clash/non_ip/cdn.txt", cache_dir, retries=0
                )
            finally:
                t4.join(timeout=2)
                s4.server_close()
            self.assertEqual(res_non_ip.status, "CRITICAL")
            self.assertIn("no-resolve", res_non_ip.reason)

            # 5. 小规模源 (<50 条，如 onedrive.list 19 -> 11) 不误熔断，跌破 min_rules 仍 CRITICAL
            from check_upstream import UpstreamCheckResult

            small_init = UpstreamCheckResult(
                url="https://example.invalid/classical/onedrive.list",
                short_name="classical/onedrive.list",
                http_status=200,
                error=None,
                fmt="classical",
                valid_rules=19,
                parsed_ir_rules=19,
                sha256="a" * 64,
                cache_file="x.txt",
            )
            base_file = Path(tmp) / "baseline.json"
            write_baseline_file([small_init], base_file)
            base_doc = yaml.safe_load(base_file.read_text(encoding="utf-8"))

            small_cur = UpstreamCheckResult(
                url="https://example.invalid/classical/onedrive.list",
                short_name="classical/onedrive.list",
                http_status=200,
                error=None,
                fmt="classical",
                valid_rules=11,
                parsed_ir_rules=11,
                sha256="b" * 64,
                cache_file="x.txt",
            )
            evaluate_against_baseline([small_cur], base_doc)
            self.assertEqual(small_cur.status, "OK")

            small_crit = UpstreamCheckResult(
                url="https://example.invalid/classical/onedrive.list",
                short_name="classical/onedrive.list",
                http_status=200,
                error=None,
                fmt="classical",
                valid_rules=2,
                parsed_ir_rules=2,
                sha256="c" * 64,
                cache_file="x.txt",
            )
            evaluate_against_baseline([small_crit], base_doc)
            self.assertEqual(small_crit.status, "CRITICAL")


class Batch3And4ProfileInjectionAndCIPipelineTests(unittest.TestCase):
    """Batch 3 & 4 (Items 12 & 13): 畸形/特殊字符 profile.yaml 注入、动态冒烟配置、Fork 扫描与 CI 门禁审计。"""

    def test_special_char_profile_injection_yaml_js_smoke_and_fork_scan(self) -> None:
        import json
        import shutil
        import subprocess
        import build_modules
        from build_modules import render_mihomo_smoke_config
        from profile import load_profile, verify_fork_isolation

        base_prof_doc = yaml.safe_load(
            (ROOT / "profile.yaml").read_text(encoding="utf-8")
        )
        # 注入测试：desc 含 `: ` 与换行注入、policies.apns 含 `$` / `&` / `"`、repo.name 为 "rules"
        malicious_desc = "弱网底座: evil_map: true\ninjected_top_key: [1, 2, 3]"
        tricky_apns = 'APNs"$&guard'
        base_prof_doc["repo"]["name"] = "rules"
        base_prof_doc["policies"]["apns"] = tricky_apns
        base_prof_doc["modules"]["security"]["desc"] = malicious_desc
        for c_key in list(base_prof_doc["modules"]["security"].get("overrides", {})):
            base_prof_doc["modules"]["security"]["overrides"][c_key]["desc"] = (
                malicious_desc
            )
        base_prof_doc["modules"]["apns"]["desc"] = malicious_desc
        for c_key in list(base_prof_doc["modules"]["apns"].get("overrides", {})):
            base_prof_doc["modules"]["apns"]["overrides"][c_key]["desc"] = (
                malicious_desc
            )

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            inj_prof_file = tmp_path / "injected_profile.yaml"
            inj_prof_file.write_text(
                yaml.safe_dump(base_prof_doc, allow_unicode=True, sort_keys=False),
                encoding="utf-8",
            )
            inj_dist = tmp_path / "inj-dist"
            ec = build_modules.main(
                [
                    "--profile",
                    str(inj_prof_file),
                    "--dist-dir",
                    str(inj_dist),
                    "--release-ref",
                    "release",
                    "--strict",
                ]
            )
            self.assertEqual(ec, 0)

            # 1. YAML safe_load 100% 通过且无顶层键注入逃逸
            for rel_yaml in (
                "modules/egern/security-base.yaml",
                "modules/egern/apns-guard.yaml",
                "modules/stash/security-base.stoverride",
                "modules/stash/apns-guard.stoverride",
                "modules/mihomo/security-override.yaml",
                "modules/mihomo/apns-guard.yaml",
            ):
                doc = yaml.safe_load((inj_dist / rel_yaml).read_text(encoding="utf-8"))
                self.assertIsInstance(doc, dict)
                self.assertNotIn("injected_top_key", doc, f"{rel_yaml} 发生换行注入逃逸")

            egern_apns = yaml.safe_load(
                (inj_dist / "modules/egern/apns-guard.yaml").read_text(encoding="utf-8")
            )
            self.assertEqual(
                egern_apns["compat_arguments"]["APNS_POLICY"], tricky_apns
            )

            # 2. JS 语法检查 (node --check) 与 VM 运行验证 $& 不腐化策略名
            js_file = inj_dist / "modules/mihomo/desktop-override.js"
            node_bin = shutil.which("node")
            self.assertIsNotNone(node_bin, "测试环境需提供 node")
            chk = subprocess.run(
                [node_bin, "--check", str(js_file)],
                capture_output=True,
                text=True,
                encoding="utf-8",
            )
            self.assertEqual(chk.returncode, 0, f"node --check 失败: {chk.stderr}")

            vm_out = subprocess.check_output(
                [
                    node_bin,
                    "-e",
                    (
                        'const fs=require("fs"),vm=require("vm");'
                        "const ctx={};vm.createContext(ctx);"
                        f"vm.runInContext(fs.readFileSync({json.dumps(str(js_file))},'utf8'),ctx);"
                        "const out=ctx.main({'proxy-groups':[],rules:['MATCH,DIRECT']});"
                        "console.log(JSON.stringify(out.rules));"
                    ),
                ],
                text=True,
                encoding="utf-8",
            )
            emitted_rules = json.loads(vm_out)
            self.assertIn(f"DOMAIN-SUFFIX,push.apple.com,{tricky_apns}", emitted_rules)

            # 3. 动态生成 mihomo_smoke_config 并验证 YAML 合法性与策略组精确对齐
            inj_profile, _ = load_profile(inj_prof_file, raise_on_error=True)
            assert inj_profile is not None
            smoke_yaml = render_mihomo_smoke_config(inj_profile)
            smoke_doc = yaml.safe_load(smoke_yaml)
            group_names = {g["name"] for g in smoke_doc["proxy-groups"]}
            self.assertIn(tricky_apns, group_names)

            fork_profile, _ = load_profile(
                ROOT / "tests/fixtures/fork_profile.yaml", raise_on_error=True
            )
            assert fork_profile is not None
            fork_smoke_doc = yaml.safe_load(render_mihomo_smoke_config(fork_profile))
            fork_group_names = {g["name"] for g in fork_smoke_doc["proxy-groups"]}
            # BUILT-IN DIRECT 绝不能被重复定义为 proxy-group 名称
            self.assertNotIn("DIRECT", fork_group_names)
            self.assertIn("APNS", fork_group_names)

            # 4. Fork 扫描：当默认 profile 的 repo.name 为 "rules" 时，扫描 fork 产物必须 0 误报通过
            fork_dist = tmp_path / "fork-dist"
            ec_fork = build_modules.main(
                [
                    "--profile",
                    str(ROOT / "tests/fixtures/fork_profile.yaml"),
                    "--dist-dir",
                    str(fork_dist),
                    "--release-ref",
                    "release",
                    "--strict",
                ]
            )
            self.assertEqual(ec_fork, 0)
            leaks = verify_fork_isolation(fork_dist, inj_profile, fork_profile)
            self.assertEqual(leaks, [], f"repo.name='rules' 触发误报: {leaks}")

            # 反向确认：若真泄漏了默认仓库 slug，扫描器必须精准检出
            (fork_dist / "subconverter/tower-main.ini").write_text(
                (fork_dist / "subconverter/tower-main.ini").read_text(encoding="utf-8")
                + f"\n; leaked https://raw.githubusercontent.com/{inj_profile.repo.slug}/main/x.list\n",
                encoding="utf-8",
            )
            real_leaks = verify_fork_isolation(fork_dist, inj_profile, fork_profile)
            self.assertTrue(len(real_leaks) > 0, "真实仓库 slug 泄漏未被检出")

    def test_github_workflows_ci_deadlock_token_pinning_and_issue_fallback(self) -> None:
        build_wf_text = (ROOT / ".github/workflows/build-modules.yml").read_text(
            encoding="utf-8"
        )
        watch_wf_text = (ROOT / ".github/workflows/upstream-watch.yml").read_text(
            encoding="utf-8"
        )
        build_wf = yaml.safe_load(build_wf_text)
        watch_wf = yaml.safe_load(watch_wf_text)
        self.assertIsInstance(build_wf, dict)
        self.assertIsInstance(watch_wf, dict)

        jobs = build_wf["jobs"]
        # 1. publish-release 必须严格串行依赖 gate-and-build 与 sync-main-compat，且显式检出回写后的 synced_sha
        pub_needs = jobs["publish-release"]["needs"]
        if isinstance(pub_needs, str):
            pub_needs = [pub_needs]
        self.assertEqual(set(pub_needs), {"gate-and-build", "sync-main-compat"})

        pub_checkout_steps = [
            s
            for s in jobs["publish-release"]["steps"]
            if str(s.get("uses", "")).startswith("actions/checkout@")
        ]
        self.assertEqual(
            len(pub_checkout_steps),
            1,
            "publish-release 必须包含显式 actions/checkout 步骤",
        )
        self.assertEqual(
            pub_checkout_steps[0].get("with", {}).get("ref"),
            "${{ needs.sync-main-compat.outputs.synced_sha }}",
        )

        # 2. sync-main-compat 必须显式检出 main 并同时同步 build_modules.py 与 render_readme.py --write
        sync_checkout = jobs["sync-main-compat"]["steps"][0]
        self.assertEqual(sync_checkout.get("with", {}).get("ref"), "main")
        sync_scripts = "\n".join(
            s.get("run", "") for s in jobs["sync-main-compat"]["steps"]
        )
        self.assertIn("scripts/build_modules.py", sync_scripts)
        self.assertIn("scripts/render_readme.py", sync_scripts)
        self.assertIn("--write", sync_scripts)

        # 3. 禁止将 GH_TOKEN 明文拼入 git remote URL，且锁定 Mihomo Linux amd64 版本 + 官方 SHA-256 校验
        self.assertNotIn("x-access-token:${GH_TOKEN}@", build_wf_text)
        self.assertIn("extraheader", build_wf_text)
        self.assertNotIn("releases/latest", build_wf_text)
        self.assertIn('MIHOMO_VERSION="v1.19.36"', build_wf_text)
        self.assertIn(
            "mihomo-linux-amd64-compatible-${MIHOMO_VERSION}.gz", build_wf_text
        )
        self.assertIn(
            "fd5dffb1d8b3a9428fc63b42dc31c7620165cb46a76e0fe313eb1d41ef4d0f69",
            build_wf_text,
        )
        self.assertIn("sha256sum -c", build_wf_text)

        # 4. upstream-watch.yml 兼容禁用 Issues 并使用 printf + --body-file 修复字面量 \n\n
        self.assertNotIn("--body ", watch_wf_text)
        self.assertIn("--body-file recovery_body.md", watch_wf_text)
        self.assertIn("printf ", watch_wf_text)
        self.assertIn("ISSUES_AVAILABLE", watch_wf_text)

    def test_end_to_end_check_upstream_cli_exit_code_and_disk_artifacts(self) -> None:
        import hashlib
        from http.server import BaseHTTPRequestHandler, HTTPServer
        import threading
        import check_upstream

        # 1. 端到端 CLI 验证：check_upstream.main 遇到投毒必须返回非 0，且绝不篡改 baseline 文件
        poison_body = (
            ("# " + ("padding-comment-" * 40) + "\n").encode("utf-8")
            + b"DOMAIN-SUFFIX,ok.example.com\n<html>502</html>\n"
        )

        class _H(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                self.send_response(200)
                self.send_header("Content-Length", str(len(poison_body)))
                self.end_headers()
                self.wfile.write(poison_body)

            def log_message(self, fmt: str, *args: object) -> None:
                return

        httpd = HTTPServer(("127.0.0.1", 0), _H)
        port = httpd.server_address[1]
        mock_url = f"http://127.0.0.1:{port}/Clash/non_ip/mock.txt"
        t = threading.Thread(target=httpd.handle_request, daemon=True)
        t.start()

        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            ini_f = tmp_p / "mock.ini"
            ini_f.write_text(f"[custom]\nruleset=PROXY,{mock_url}\n", encoding="utf-8")
            base_f = tmp_p / "base.json"
            base_content = (
                '{"schema_version":1,"sources":{"'
                + mock_url
                + '":{"short_name":"non_ip/mock.txt","format":"classical","valid_rules":10,"min_rules":3,"min_abs_delta":10}}}\n'
            )
            base_f.write_text(base_content, encoding="utf-8")
            sha_before = hashlib.sha256(base_f.read_bytes()).hexdigest()

            try:
                ec = check_upstream.main(
                    [
                        "--ini",
                        str(ini_f),
                        "--cache-dir",
                        str(tmp_p / "cache"),
                        "--baseline",
                        str(base_f),
                    ]
                )
            finally:
                t.join(timeout=2)
                httpd.server_close()

            self.assertNotEqual(ec, 0)
            self.assertEqual(
                hashlib.sha256(base_f.read_bytes()).hexdigest(),
                sha_before,
                "check_upstream 异常时不应覆写 baseline.json",
            )

        # 2. 磁盘已生成全端安全底座产物一致性断言（Item 15）
        stash_disk = (ROOT / "modules/stash/security-base.stoverride").read_text(
            encoding="utf-8"
        )
        self.assertIn("default-nameserver: #!replace", stash_disk)
        self.assertIn("nameserver: #!replace", stash_disk)
        stash_doc = yaml.safe_load(stash_disk)
        self.assertIs(stash_doc["dns"]["follow-rule"], True)
        self.assertIn("+.cmbchina.com", stash_doc["dns"]["fake-ip-filter"])

        mihomo_doc = yaml.safe_load(
            (ROOT / "modules/mihomo/security-override.yaml").read_text(encoding="utf-8")
        )
        self.assertIn("+.cmbchina.com", mihomo_doc["dns"]["fake-ip-filter"])

        egern_doc = yaml.safe_load(
            (ROOT / "modules/egern/security-base.yaml").read_text(encoding="utf-8")
        )
        self.assertIn(
            "connectivitycheck.gstatic.com", egern_doc["bypass_tunnel_proxy"]
        )
        self.assertTrue(
            any(
                e.get("domain_suffix", {}).get("match") == "cmbchina.com"
                for e in egern_doc["dns"]["forward"]
            )
        )


if __name__ == "__main__":
    unittest.main()
