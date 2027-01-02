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

    def test_egern_apple_dns_alignment_cloudkit_real_ip_and_lan_bypass(self) -> None:
        egern_doc = yaml.safe_load(
            (ROOT / "modules/egern/security-base.yaml").read_text(encoding="utf-8")
        )
        fwd = egern_doc["dns"]["forward"]

        def _find_fwd(match_val: str, upstream: str) -> int:
            for idx, entry in enumerate(fwd):
                for rtype in ("domain", "domain_suffix", "domain_wildcard"):
                    if (
                        rtype in entry
                        and entry[rtype].get("match") == match_val
                        and entry[rtype].get("value") == upstream
                    ):
                        return idx
            self.fail(f"dns.forward 未找到 {match_val} -> {upstream}")

        apple_cn_idx = _find_fwd("apple.com", "cn_doh")
        icloud_cn_idx = _find_fwd("icloud.com", "cn_doh")
        captive_sys_idx = _find_fwd("captive.apple.com", "system")
        self.assertLess(captive_sys_idx, apple_cn_idx)

        # 确认 apple.com 使用 domain_suffix 指向 cn_doh
        self.assertEqual(
            fwd[apple_cn_idx],
            {"domain_suffix": {"match": "apple.com", "value": "cn_doh"}},
        )

        # 明确走代理的 APNs / AI 中继 / Private Relay 专用域必须位于 apple.com 与 icloud.com (cn_doh) 之前
        required_top_proxy = (
            "push.apple.com",
            "push-apple.com.akadns.net",
            "apple-relay.apple.com",
            "apple-relay.cloudflare.com",
            "apple-relay.fastly-edge.com",
            "mask.icloud.com",
            "mask-h2.icloud.com",
            "mask-api.icloud.com",
            "mask.apple-dns.net",
            "mask-t.apple-dns.net",
            "oblivious.icloud.com",
        )
        top_limit = min(apple_cn_idx, icloud_cn_idx)
        for dom in required_top_proxy:
            idx = _find_fwd(dom, "proxy_doh")
            self.assertLess(
                idx,
                top_limit,
                f"{dom} -> proxy_doh (idx={idx}) 必须位于 apple.com/icloud.com cn_doh (idx={top_limit}) 之前",
            )

        # 严禁将 gspe1-ssl.ls.apple.com 或默认直连的普通 Apple 服务放入顶部 proxy_doh
        top_proxy_matches = {
            entry[rtype]["match"]
            for entry in fwd[:top_limit]
            for rtype in ("domain", "domain_suffix", "domain_wildcard")
            if rtype in entry and entry[rtype].get("value") == "proxy_doh"
        }
        for forbidden_top in (
            "gspe1-ssl.ls.apple.com",
            "tv.apple.com",
            "news.apple.com",
        ):
            self.assertNotIn(forbidden_top, top_proxy_matches)

        # CloudKit / iCloud 内容域精准进入 real_ip_domains，严禁包含泛化 icloud.com / *.icloud.com 或 gspe1-ssl.ls.apple.com
        real_ip = egern_doc["real_ip_domains"]
        for expected_real in (
            "api.apple-cloudkit.com",
            "apple-cloudkit.com",
            "*.apple-cloudkit.com",
            "ckdatabasews.icloud.com",
            "icloud-content.com",
            "*.icloud-content.com",
        ):
            self.assertIn(expected_real, real_ip)
        for forbidden_real in (
            "icloud.com",
            "*.icloud.com",
            "+.icloud.com",
            "gspe1-ssl.ls.apple.com",
        ):
            self.assertNotIn(forbidden_real, real_ip)

        # 同步校验 Mihomo / Stash fake-ip-filter 同样严禁包含泛化 icloud.com 或 gspe1-ssl.ls.apple.com
        for rel_path in (
            "modules/mihomo/security-override.yaml",
            "modules/stash/security-base.stoverride",
        ):
            doc = yaml.safe_load((ROOT / rel_path).read_text(encoding="utf-8"))
            fip = doc["dns"]["fake-ip-filter"]
            self.assertIn("api.apple-cloudkit.com", fip)
            self.assertIn("ckdatabasews.icloud.com", fip)
            self.assertIn("+.icloud-content.com", fip)
            for forbidden_real in (
                "icloud.com",
                "*.icloud.com",
                "+.icloud.com",
                "gspe1-ssl.ls.apple.com",
            ):
                self.assertNotIn(forbidden_real, fip)

        # Egern bypass_tunnel_proxy 包含 RFC 私网网段与局域网域名，无重复项且不排除 APNs
        bypass = egern_doc["bypass_tunnel_proxy"]
        self.assertEqual(len(bypass), len(set(bypass)))
        for expected_lan in (
            "127.0.0.1",
            "192.168.0.0/16",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "100.64.0.0/10",
            "::1/128",
            "fc00::/7",
            "fe80::/10",
            "localhost",
            "*.lan",
            "*.local",
            "*.internal",
            "*.home.arpa",
        ):
            self.assertIn(expected_lan, bypass)
        self.assertNotIn("17.0.0.0/8", bypass)
        self.assertNotIn("*.push.apple.com", bypass)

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
                "modules/egern/private-relay-guard.yaml",
                "modules/stash/security-base.stoverride",
                "modules/stash/apns-guard.stoverride",
                "modules/stash/private-relay-guard.stoverride",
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
            # F-05：移除内置保留字特判后，fork_profile 全 4 组完整输出且不含内核保留字
            self.assertEqual(len(fork_smoke_doc["proxy-groups"]), 4)
            self.assertNotIn("DIRECT", fork_group_names)
            self.assertNotIn("FINAL", fork_group_names)
            self.assertEqual(
                fork_group_names, {"APNS", "PROXY", "GLOBAL_DIRECT", "CATCH_ALL"}
            )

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
        build_wf_path = ROOT / ".github/workflows/build-modules.yml"
        watch_wf_path = ROOT / ".github/workflows/upstream-watch.yml"
        self.assertTrue(build_wf_path.is_file())
        self.assertFalse(
            watch_wf_path.exists(),
            "冗余工作流 .github/workflows/upstream-watch.yml 应已合并清理",
        )

        build_wf_text = build_wf_path.read_text(encoding="utf-8")
        build_wf = yaml.safe_load(build_wf_text)
        self.assertIsInstance(build_wf, dict)

        jobs = build_wf["jobs"]
        # 1. 已切单轨 release 且 protect-main 禁直推：移除 sync-main-compat，严禁任何直推 refs/heads/main 的 git push
        self.assertNotIn("sync-main-compat", jobs)
        self.assertNotIn("refs/heads/main", "\n".join(
            s.get("run", "")
            for job in jobs.values()
            for s in job.get("steps", [])
            if "git push" in str(s.get("run", "")) or "push " in str(s.get("run", ""))
        ))

        # 2. gate-and-build 全事件严格执行 --check-sync 与 render_readme.py --check，且 schedule/refresh_release 跳过防二次下载 Mihomo
        gate_job = jobs["gate-and-build"]
        self.assertIn("github.event_name != 'schedule'", str(gate_job.get("if", "")))
        sync_steps = [
            s
            for s in gate_job["steps"]
            if "--check-sync" in str(s.get("run", ""))
            or "render_readme.py" in str(s.get("run", ""))
        ]
        self.assertEqual(len(sync_steps), 2)
        for st in sync_steps:
            self.assertNotIn("if", st, "只读同步门禁应对所有 gate-and-build 事件生效")

        # 3. publish-release 严格串行依赖 gate-and-build，显式检出 ${{ github.sha }}
        pub_needs = jobs["publish-release"]["needs"]
        if isinstance(pub_needs, str):
            pub_needs = [pub_needs]
        self.assertEqual(set(pub_needs), {"gate-and-build"})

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
            "${{ github.sha }}",
        )

        # 4. 禁止将 GH_TOKEN 明文拼入 git remote URL，且锁定 Mihomo Linux amd64 版本 + 官方 SHA-256 校验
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

        # 5. refresh-release-upstreams 兼容禁用 Issues、使用 printf + --body-file，且恢复正常后自动关闭 upstream-drift Issue
        ref_runs = "\n".join(
            s.get("run", "") for s in jobs["refresh-release-upstreams"]["steps"]
        )
        self.assertNotIn("--body ", ref_runs)
        self.assertIn("--body-file /tmp/recovery_body.md", ref_runs)
        self.assertIn("gh issue close", ref_runs)
        self.assertIn("printf ", ref_runs)
        self.assertIn("ISSUES_AVAILABLE", ref_runs)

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


class UpstreamBundlingAndCDNTests(unittest.TestCase):
    """CI 预聚合上游规则桶：全量路由等效性、熔断防投毒零覆写、mode×cdn 矩阵与 CI 闭环断言。"""

    def test_exact_probe_equivalence_and_pr2b_bundle_transforms(self) -> None:
        import bundle_upstreams
        from dialects import RUNTIME_CLIENTS
        from profile import load_profile
        from router_sim import (
            MockEnv,
            ProbeRequest,
            RoutingSimulator,
            assemble_rules_from_tower_ini,
        )
        import test_routing
        from upstream_plan import (
            APPLE_OTA_CDN_RULES,
            DERIVED_DIRECT_DNS_FILENAME,
            expected_bundled_ruleset_filenames,
            plan_upstream_buckets,
        )

        tmpl_text = (ROOT / "subconverter/tower-main.ini.tmpl").read_text(
            encoding="utf-8"
        )
        buckets = plan_upstream_buckets(tmpl_text)
        self.assertEqual(len(buckets), 15)
        self.assertEqual(sum(len(b.source_urls) for b in buckets), 19)

        profile, diags = load_profile(ROOT / "profile.yaml", raise_on_error=True)
        self.assertEqual(diags, [])
        assert profile is not None

        cases_doc = yaml.safe_load(
            (ROOT / "tests/routing_cases.yaml").read_text(encoding="utf-8")
        )
        env_cfg = cases_doc.get("mock_env", {})
        env = MockEnv(
            dns=env_cfg.get("dns", {}),
            geoip=env_cfg.get("geoip", {}),
            asn=env_cfg.get("asn", {}),
            geosite=env_cfg.get("geosite", {}),
        )
        cases = cases_doc["cases"]
        clients = list(cases_doc.get("default_clients", RUNTIME_CLIENTS))
        expected_total = len(cases) * len(clients)
        self.assertGreaterEqual(expected_total, 360)

        with tempfile.TemporaryDirectory() as tmp:
            bundle_dir = Path(tmp) / "rulesets"
            ec = bundle_upstreams.main(
                [
                    "--tmpl",
                    str(ROOT / "subconverter/tower-main.ini.tmpl"),
                    "--offline-stub",
                    str(ROOT / "tests/upstream_stubs.yaml"),
                    "--out-dir",
                    str(bundle_dir),
                ]
            )
            self.assertEqual(ec, 0)

            produced_files = sorted(p.name for p in bundle_dir.glob("*.list"))
            expected_files = expected_bundled_ruleset_filenames(tmpl_text)
            self.assertEqual(produced_files, expected_files)
            self.assertIn(DERIVED_DIRECT_DNS_FILENAME, produced_files)
            for fname in produced_files:
                raw_bytes = (bundle_dir / fname).read_bytes()
                self.assertGreater(len(raw_bytes), 0)
                self.assertNotIn(b"\r", raw_bytes, f"{fname} 含非 LF 换行符")

            # F-09: tier5-direct-dns.list 仅含纯 DOMAIN / DOMAIN-SUFFIX（零 PROCESS-NAME/KEYWORD/WILDCARD）
            dns_lines = (bundle_dir / DERIVED_DIRECT_DNS_FILENAME).read_text(
                encoding="utf-8"
            ).splitlines()
            self.assertTrue(len(dns_lines) > 0)
            for line in dns_lines:
                rtype = line.split(",", 1)[0]
                self.assertIn(
                    rtype,
                    ("DOMAIN", "DOMAIN-SUFFIX"),
                    f"{DERIVED_DIRECT_DNS_FILENAME} 混入非纯域名规则: {line}",
                )
            self.assertIn("DOMAIN-SUFFIX,updates.cdn-apple.com", dns_lines)

            # F-07: 23 条 Apple OTA CDN 全部提级合入 tier2-direct.list，且已从 tier5-direct.list 清除
            t2_lines = set(
                (bundle_dir / "tier2-direct.list").read_text(encoding="utf-8").splitlines()
            )
            t5_direct_lines = set(
                (bundle_dir / "tier5-direct.list").read_text(encoding="utf-8").splitlines()
            )
            for ota_rule in APPLE_OTA_CDN_RULES:
                self.assertIn(ota_rule, t2_lines)
                self.assertNotIn(ota_rule, t5_direct_lines)

            # F-06: tier5-proxy.list 剥离混用单标签 TLD（hk/fm/ai），明确保留纯海外 ccTLD（jp/uk）
            t5_proxy_lines = set(
                (bundle_dir / "tier5-proxy.list").read_text(encoding="utf-8").splitlines()
            )
            for stripped in ("DOMAIN-SUFFIX,hk", "DOMAIN-SUFFIX,fm", "DOMAIN-SUFFIX,ai"):
                self.assertNotIn(stripped, t5_proxy_lines)
            for preserved in ("DOMAIN-SUFFIX,jp", "DOMAIN-SUFFIX,uk"):
                self.assertIn(preserved, t5_proxy_lines)

            # 1. CLI 全量黄金回归 PASS（bundle 模式）
            cli_ec = test_routing.main(
                [
                    "--cases",
                    str(ROOT / "tests/routing_cases.yaml"),
                    "--mode",
                    "bundle",
                    "--bundle-dir",
                    str(bundle_dir),
                ]
            )
            self.assertEqual(cli_ec, 0)

            # 2. 逐探针严格比对 19 源原始流 vs 15 桶聚合流（含实际落盘 tower-main.ini）
            checked = 0
            key_probes_verified: set[str] = set()
            for client in clients:
                sim_raw = RoutingSimulator(
                    assemble_rules_from_tower_ini(
                        profile=profile, mode="stub", client=client, root=ROOT
                    ),
                    env,
                )
                sim_bundle = RoutingSimulator(
                    assemble_rules_from_tower_ini(
                        ini_path=ROOT / "subconverter/tower-main.ini",
                        profile=profile,
                        mode="bundle",
                        client=client,
                        bundle_dir=bundle_dir,
                        root=ROOT,
                    ),
                    env,
                )
                for case in cases:
                    p = case["probe"]
                    req = ProbeRequest(
                        host=p.get("host"),
                        dst_ip=p.get("dst_ip"),
                        dst_port=int(p.get("dst_port", 443)),
                        protocol=str(p.get("protocol", "tcp")),
                        process_name=p.get("process_name"),
                    )
                    r_raw = sim_raw.match(req)
                    r_bun = sim_bundle.match(req)
                    if "expect_by_mode" in case:
                        # 构建期 TLD 剥离有意改变 01.ai 去向：raw 命中 global.txt (.ai) 走代理，bundle 落入 GEOIP,CN 直连
                        self.assertEqual(r_raw.policy, profile.policy("proxy"))
                        self.assertEqual(r_bun.policy, profile.policy("direct"))
                        self.assertTrue(r_bun.dns_resolved)
                        assert r_bun.matched_rule is not None
                        self.assertEqual(r_bun.matched_rule.rule_type, RuleType.GEOIP)
                    else:
                        self.assertEqual(
                            (r_bun.policy, r_bun.tier, r_bun.dns_resolved),
                            (r_raw.policy, r_raw.tier, r_raw.dns_resolved),
                            f"等效性偏移 client={client} case={case['name']}: "
                            f"raw={(r_raw.policy, r_raw.tier, r_raw.dns_resolved)} vs "
                            f"bundle={(r_bun.policy, r_bun.tier, r_bun.dns_resolved)}",
                        )
                    checked += 1
                    if req.host in (
                        "www.fast.com",
                        "cdn-assets.azureedge.net",
                        "copilot.github.com",
                        "connectivitycheck.gstatic.com",
                        "gspe1-ssl.ls.apple.com",
                        "updates.cdn-apple.com",
                        "iosapps.itunes.apple.com",
                        "jd.hk",
                        "douban.fm",
                        "local.adguard.org",
                        "01.ai",
                        "example.jp",
                        "shop.uk",
                    ):
                        key_probes_verified.add(req.host)
                    if req.dst_ip == "fe80::1":
                        key_probes_verified.add("fe80::1")

            self.assertEqual(checked, expected_total)
            self.assertEqual(
                key_probes_verified,
                {
                    "www.fast.com",
                    "cdn-assets.azureedge.net",
                    "copilot.github.com",
                    "connectivitycheck.gstatic.com",
                    "fe80::1",
                    "gspe1-ssl.ls.apple.com",
                    "updates.cdn-apple.com",
                    "iosapps.itunes.apple.com",
                    "jd.hk",
                    "douban.fm",
                    "local.adguard.org",
                    "01.ai",
                    "example.jp",
                    "shop.uk",
                },
            )

    def test_bundle_upstreams_circuit_breaker_poisoning_and_atomic_no_overwrite(
        self,
    ) -> None:
        from http.server import BaseHTTPRequestHandler, HTTPServer
        import json
        import threading
        import bundle_upstreams

        scenarios: list[tuple[str, str, int, bytes, dict[str, object]]] = [
            (
                "http_503",
                "/Clash/non_ip/netflix.txt",
                503,
                b"Service Temporarily Unavailable",
                {"format": "classical", "valid_rules": 10, "min_rules": 3},
            ),
            (
                "mid_file_html_beyond_512b",
                "/Clash/non_ip/cdn.txt",
                200,
                ("# " + ("valid-header-pad-" * 35) + "\n").encode("utf-8")
                + b"DOMAIN-SUFFIX,ok1.example.com\nDOMAIN-SUFFIX,ok2.example.com\n<html>502 Bad Gateway</html>\n",
                {"format": "classical", "valid_rules": 2, "min_rules": 1},
            ),
            (
                "format_swap_domain_set",
                "/classical/netflix.list",
                200,
                "\n".join(f".dom{i}.netflix-swap.invalid" for i in range(12)).encode(
                    "utf-8"
                ),
                {"format": "classical", "valid_rules": 12, "min_rules": 4},
            ),
            (
                "ip_missing_no_resolve",
                "/Clash/ip/telegram.txt",
                200,
                b"IP-CIDR,91.108.4.0/22,no-resolve\nIP-CIDR,91.108.8.0/22\nIP-CIDR,149.154.160.0/20,no-resolve\n",
                {"format": "classical", "valid_rules": 3, "min_rules": 1},
            ),
        ]

        healthy_body = (
            b"# healthy source\n"
            b"DOMAIN-SUFFIX,apple-cn.example.com\n"
            b"DOMAIN-SUFFIX,msft-cdn.example.com\n"
        )

        for name, bad_path, bad_status, bad_body, bad_base in scenarios:
            with self.subTest(scenario=name):
                routes = {
                    "/Clash/non_ip/apple_cn.txt": (200, healthy_body),
                    bad_path: (bad_status, bad_body),
                }

                class _MultiHandler(BaseHTTPRequestHandler):
                    def do_GET(self) -> None:  # noqa: N802
                        status, payload = routes.get(self.path, (404, b"not found"))
                        self.send_response(status)
                        self.send_header("Content-Type", "text/plain; charset=utf-8")
                        self.send_header("Content-Length", str(len(payload)))
                        self.end_headers()
                        self.wfile.write(payload)

                    def log_message(self, fmt: str, *args: object) -> None:
                        return

                httpd = HTTPServer(("127.0.0.1", 0), _MultiHandler)
                port = httpd.server_address[1]
                srv_thread = threading.Thread(
                    target=httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
                )
                srv_thread.start()

                try:
                    with tempfile.TemporaryDirectory() as tmp:
                        tmp_p = Path(tmp)
                        ok_url = f"http://127.0.0.1:{port}/Clash/non_ip/apple_cn.txt"
                        bad_url = f"http://127.0.0.1:{port}{bad_path}"
                        tmpl_f = tmp_p / "mock.tmpl"
                        tmpl_f.write_text(
                            "[custom]\n"
                            "; ==================== @tier:2 Direct ====================\n"
                            f"ruleset=${{policy.direct}},{ok_url}\n"
                            "; ==================== @tier:3 Proxy ====================\n"
                            f"ruleset=${{policy.proxy}},{bad_url}\n",
                            encoding="utf-8",
                        )
                        base_f = tmp_p / "baseline.json"
                        base_doc = {
                            "schema_version": 1,
                            "sources": {
                                ok_url: {
                                    "short_name": "non_ip/apple_cn.txt",
                                    "format": "classical",
                                    "valid_rules": 2,
                                    "min_rules": 1,
                                    "min_abs_delta": 10,
                                },
                                bad_url: {
                                    "short_name": bad_path.lstrip("/"),
                                    "min_abs_delta": 10,
                                    **bad_base,
                                },
                            },
                        }
                        base_f.write_text(
                            json.dumps(base_doc, indent=2), encoding="utf-8"
                        )

                        # 场景 A：空目标目录在熔断时必须 0 文件写入
                        empty_out = tmp_p / "fresh-rulesets"
                        ec1 = bundle_upstreams.main(
                            [
                                "--tmpl",
                                str(tmpl_f),
                                "--out-dir",
                                str(empty_out),
                                "--cache-dir",
                                str(tmp_p / "cache1"),
                                "--baseline",
                                str(base_f),
                                "--retries",
                                "0",
                                "--workers",
                                "2",
                            ]
                        )
                        self.assertNotEqual(ec1, 0, f"{name} 未触发非零退出码")
                        self.assertFalse(
                            empty_out.exists() and any(empty_out.iterdir()),
                            f"{name} 熔断后仍向空目标目录写入了半成品",
                        )

                        # 场景 B：既有健康目录在熔断时必须字节级保持原样不被覆写
                        existing_out = tmp_p / "existing-rulesets"
                        existing_out.mkdir()
                        sentinel_file = existing_out / "tier2-direct.list"
                        sentinel_bytes = b"DOMAIN-SUFFIX,known-good-sentinel.example.com\n"
                        sentinel_file.write_bytes(sentinel_bytes)

                        ec2 = bundle_upstreams.main(
                            [
                                "--tmpl",
                                str(tmpl_f),
                                "--out-dir",
                                str(existing_out),
                                "--cache-dir",
                                str(tmp_p / "cache2"),
                                "--baseline",
                                str(base_f),
                                "--retries",
                                "0",
                                "--workers",
                                "2",
                            ]
                        )
                        self.assertNotEqual(ec2, 0)
                        self.assertEqual(
                            sentinel_file.read_bytes(),
                            sentinel_bytes,
                            f"{name} 熔断时破坏了既有健康规则桶",
                        )
                        self.assertEqual(
                            [p.name for p in existing_out.iterdir()],
                            ["tier2-direct.list"],
                        )
                finally:
                    httpd.shutdown()
                    srv_thread.join(timeout=2)
                    httpd.server_close()

        # 额外校验 --from-cache 模式：投毒缓存文件同样被 Layer 1 熔断且拒绝产出
        with tempfile.TemporaryDirectory() as tmp:
            import hashlib

            tmp_p = Path(tmp)
            u_ok = "https://example.invalid/Clash/non_ip/ok.txt"
            u_ip = "https://example.invalid/Clash/ip/telegram.txt"
            tmpl_f = tmp_p / "cache.tmpl"
            tmpl_f.write_text(
                "[custom]\n"
                "; ==================== @tier:2 Direct ====================\n"
                f"ruleset=${{policy.direct}},{u_ok}\n"
                "; ==================== @tier:5 Telegram ====================\n"
                f"ruleset=${{policy.telegram}},{u_ip}\n",
                encoding="utf-8",
            )
            cdir = tmp_p / "cache"
            cdir.mkdir()
            (cdir / f"{hashlib.sha256(u_ok.encode()).hexdigest()}.txt").write_bytes(
                healthy_body
            )
            (cdir / f"{hashlib.sha256(u_ip.encode()).hexdigest()}.txt").write_bytes(
                b"IP-CIDR,91.108.4.0/22\n"
            )
            base_f = tmp_p / "base.json"
            base_f.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "sources": {
                            u_ok: {
                                "short_name": "non_ip/ok.txt",
                                "format": "classical",
                                "valid_rules": 2,
                                "min_rules": 1,
                                "min_abs_delta": 10,
                            },
                            u_ip: {
                                "short_name": "ip/telegram.txt",
                                "format": "classical",
                                "valid_rules": 1,
                                "min_rules": 1,
                                "min_abs_delta": 10,
                            },
                        },
                    }
                ),
                encoding="utf-8",
            )
            cache_out = tmp_p / "cache-out"
            ec_c = bundle_upstreams.main(
                [
                    "--tmpl",
                    str(tmpl_f),
                    "--from-cache",
                    str(cdir),
                    "--baseline",
                    str(base_f),
                    "--out-dir",
                    str(cache_out),
                ]
            )
            self.assertNotEqual(ec_c, 0)
            self.assertFalse(cache_out.exists() and any(cache_out.iterdir()))

    def test_upstream_mode_cdn_matrix_refs_stripping_backward_compat_and_manifest(
        self,
    ) -> None:
        import ast
        import json
        import build_modules
        import bundle_upstreams
        from profile import (
            load_profile,
            raw_github_url_to_jsdelivr,
            strip_git_ref_prefix,
        )
        from upstream_plan import rewrite_tower_upstreams

        # 1. refs/heads/ 与 refs/tags/ 剥离 + jsDelivr URL 转换
        self.assertEqual(strip_git_ref_prefix("refs/heads/main"), "main")
        self.assertEqual(strip_git_ref_prefix("refs/tags/v2026.12.27"), "v2026.12.27")
        self.assertEqual(
            raw_github_url_to_jsdelivr(
                "https://raw.githubusercontent.com/shaoshibai/net-profiles/refs/heads/main/subconverter/tower-main.ini"
            ),
            "https://cdn.jsdelivr.net/gh/shaoshibai/net-profiles@main/subconverter/tower-main.ini",
        )
        self.assertEqual(
            raw_github_url_to_jsdelivr(
                "https://raw.githubusercontent.com/org/repo/refs/tags/v1.0.0/rules/test.list"
            ),
            "https://cdn.jsdelivr.net/gh/org/repo@v1.0.0/rules/test.list",
        )
        self.assertEqual(
            raw_github_url_to_jsdelivr(
                "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/classical/steam@cn.list"
            ),
            "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/classical/steam@cn.list",
        )
        self.assertEqual(
            raw_github_url_to_jsdelivr("https://ruleset.skk.moe/Clash/non_ip/cdn.txt"),
            "https://ruleset.skk.moe/Clash/non_ip/cdn.txt",
        )

        # 2. 向后兼容：fork_profile.yaml 缺失 upstream 块时 0 报错并回退默认 release_bundle + jsdelivr
        fork_raw = yaml.safe_load(
            (ROOT / "tests/fixtures/fork_profile.yaml").read_text(encoding="utf-8")
        )
        self.assertNotIn("upstream", fork_raw)
        fork_prof, fork_diags = load_profile(
            ROOT / "tests/fixtures/fork_profile.yaml", raise_on_error=False
        )
        self.assertEqual(fork_diags, [])
        assert fork_prof is not None
        self.assertEqual(fork_prof.upstream.mode, "release_bundle")
        self.assertEqual(fork_prof.upstream.cdn, "jsdelivr")
        self.assertEqual(fork_prof.upstream.release_ref, "release")
        self.assertEqual(fork_prof.upstream.ruleset_dir, "rulesets")

        # 3. 非法 upstream 配置必须触发 E007_PROFILE_INVALID
        base_doc = yaml.safe_load((ROOT / "profile.yaml").read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            for bad_patch in (
                {"mode": "invalid_mode", "cdn": "jsdelivr"},
                {"mode": "release_bundle", "cdn": "invalid_cdn"},
                {"mode": "release_bundle", "cdn": "jsdelivr", "release_ref": "../evil"},
                {"mode": "release_bundle", "cdn": "jsdelivr", "ruleset_dir": "../escape"},
            ):
                bad_doc = dict(base_doc)
                bad_doc["upstream"] = bad_patch
                bad_f = tmp_p / "bad_profile.yaml"
                bad_f.write_text(
                    yaml.safe_dump(bad_doc, allow_unicode=True), encoding="utf-8"
                )
                cfg, diags = load_profile(bad_f, raise_on_error=False)
                self.assertIsNone(cfg)
                self.assertTrue(
                    any(d.code == "E007_PROFILE_INVALID" for d in diags),
                    f"非法 upstream={bad_patch} 未触发 E007_PROFILE_INVALID",
                )

            # 4. 四种 mode × cdn 组合全覆盖验证
            prof, _ = load_profile(ROOT / "profile.yaml", raise_on_error=True)
            assert prof is not None
            tmpl_text = (ROOT / "subconverter/tower-main.ini.tmpl").read_text(
                encoding="utf-8"
            )
            rendered_base, r_diags = prof.render_template(tmpl_text)
            self.assertEqual(r_diags, [])

            expected_matrix = {
                ("release_bundle", "jsdelivr"): (15, 0, 15, 0),
                ("release_bundle", "raw"): (15, 15, 0, 0),
                ("direct", "jsdelivr"): (19, 0, 9, 10),
                ("direct", "raw"): (19, 9, 0, 10),
            }
            for (mode, cdn), (exp_ext, exp_raw, exp_jsd, exp_skk) in expected_matrix.items():
                rewritten, _ = rewrite_tower_upstreams(
                    rendered_base, tmpl_text, prof, mode=mode, cdn=cdn
                )
                ext = [
                    l
                    for l in rewritten.splitlines()
                    if l.startswith("ruleset=") and (",http://" in l or ",https://" in l)
                ]
                self.assertEqual(len(ext), exp_ext, f"mode={mode}, cdn={cdn}")
                self.assertEqual(
                    sum(1 for l in ext if "raw.githubusercontent.com" in l), exp_raw
                )
                self.assertEqual(
                    sum(1 for l in ext if "cdn.jsdelivr.net" in l), exp_jsd
                )
                self.assertEqual(
                    sum(1 for l in ext if "ruleset.skk.moe" in l), exp_skk
                )

            # 5. dist/ + bundle_upstreams + manifest.json 集成校验
            dist_dir = tmp_p / "dist"
            ec_b = build_modules.main(
                [
                    "--dist-dir",
                    str(dist_dir),
                    "--release-ref",
                    "release-canary",
                    "--strict",
                ]
            )
            self.assertEqual(ec_b, 0)
            dist_ini = (dist_dir / "subconverter/tower-main.ini").read_text(
                encoding="utf-8"
            )
            self.assertIn(
                "https://cdn.jsdelivr.net/gh/shaoshibai/net-profiles@release-canary/rulesets/tier2-direct.list",
                dist_ini,
            )
            self.assertNotIn("@release/", dist_ini)

            dist_egern = (dist_dir / "modules/egern/security-base.yaml").read_text(
                encoding="utf-8"
            )
            self.assertIn(
                "https://cdn.jsdelivr.net/gh/shaoshibai/net-profiles@release-canary/rulesets/tier5-direct-dns.list",
                dist_egern,
            )
            self.assertNotIn("ruleset.skk.moe", dist_egern)

            ec_u = bundle_upstreams.main(
                [
                    "--tmpl",
                    str(ROOT / "subconverter/tower-main.ini.tmpl"),
                    "--offline-stub",
                    str(ROOT / "tests/upstream_stubs.yaml"),
                    "--out-dir",
                    str(dist_dir / "rulesets"),
                    "--dist-dir",
                    str(dist_dir),
                ]
            )
            self.assertEqual(ec_u, 0)
            manifest = json.loads(
                (dist_dir / "manifest.json").read_text(encoding="utf-8")
            )
            bundled_entries = [
                a for a in manifest["artifacts"] if a["category"] == "bundled_ruleset"
            ]
            # 15 个预聚合上游桶 + 1 份同源派生 tier5-direct-dns.list = 16
            self.assertEqual(len(bundled_entries), 16)
            for item in bundled_entries:
                self.assertGreater(item["rule_count"], 0)
                self.assertGreater(item["bytes"], 0)
                self.assertTrue(item.get("sources"))
            # 静态独立规则集 rulesets/private-relay.list 不得被 bundle_upstreams 清理，且 category 为 ruleset
            pr_entries = [
                a for a in manifest["artifacts"] if a["path"] == "rulesets/private-relay.list"
            ]
            self.assertEqual(len(pr_entries), 1)
            self.assertEqual(pr_entries[0]["category"], "ruleset")
            self.assertEqual(pr_entries[0]["rule_count"], 7)
            self.assertTrue((dist_dir / "rulesets/private-relay.list").is_file())
            self.assertFalse(
                any(".bundle-meta.json" in a["path"] for a in manifest["artifacts"])
            )

        # 6. build_modules.py / upstream_plan.py / profile.py 必须零网络依赖（100% 离线确定性）
        for rel_py in (
            "scripts/build_modules.py",
            "scripts/upstream_plan.py",
            "scripts/profile.py",
        ):
            tree = ast.parse((ROOT / rel_py).read_text(encoding="utf-8"))
            imported: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    imported.update(a.name.split(".")[0] for a in node.names)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    imported.add(node.module.split(".")[0])
            self.assertEqual(
                imported & {"urllib", "http", "socket", "ssl", "requests", "httpx"},
                set(),
                f"{rel_py} 不允许引入网络模块",
            )

    def test_ci_workflows_bundle_publish_scheduled_refresh_and_watch_isolation(
        self,
    ) -> None:
        build_wf_text = (ROOT / ".github/workflows/build-modules.yml").read_text(
            encoding="utf-8"
        )
        self.assertFalse(
            (ROOT / ".github/workflows/upstream-watch.yml").exists(),
            "upstream-watch.yml 应已合并至 build-modules.yml 并清理",
        )
        self.assertTrue(
            (ROOT / "AGENTS.md").is_file(),
            "仓库根目录必须存在 AGENTS.md 工程护栏文档",
        )
        build_wf = yaml.safe_load(build_wf_text)

        # PyYAML 1.1 将顶层 `on:` 解析为布尔键 True
        on_block = build_wf.get("on", build_wf.get(True, {}))
        self.assertIn("schedule", on_block)
        self.assertIn("refresh_release", on_block["workflow_dispatch"]["inputs"])

        # 顶层并发锁不可改动
        self.assertEqual(
            build_wf["concurrency"]["group"], "${{ github.workflow }}-${{ github.ref }}"
        )
        self.assertEqual(
            build_wf["concurrency"]["cancel-in-progress"],
            "${{ github.ref != 'refs/heads/main' }}",
        )

        # 严禁硬编码桶数 == 16、废弃静态夹具或过时魔法数字，统一使用 SSOT 动态对账（--verify-dist）
        self.assertNotIn("== 16", build_wf_text)
        self.assertNotIn("mihomo_smoke_config.yaml", build_wf_text)
        self.assertNotIn("288 组", build_wf_text)
        self.assertNotIn("288-case", build_wf_text)
        self.assertNotIn("20 源", build_wf_text)
        gate_runs = "\n".join(
            s.get("run", "") for s in build_wf["jobs"]["gate-and-build"]["steps"]
        )
        self.assertIn("plan_upstream_buckets", gate_runs)
        self.assertIn("--verify-dist dist", gate_runs)
        self.assertIn("--emit-airport-smoke", gate_runs)
        self.assertIn("--profile tests/fixtures/fork_profile.yaml", gate_runs)
        self.assertIn("--emit-mihomo-smoke /tmp/mihomo-fork-smoke.yaml", gate_runs)

        # publish-release 接入 bundle_upstreams + --mode bundle + --verify-dist 动态对账，仅 main 发布创建日期 Tag
        pub_runs = "\n".join(
            s.get("run", "") for s in build_wf["jobs"]["publish-release"]["steps"]
        )
        self.assertIn("scripts/bundle_upstreams.py", pub_runs)
        self.assertIn("--mode bundle", pub_runs)
        self.assertIn("--verify-dist /tmp/release-dist", pub_runs)
        self.assertIn("--expect-bundled-upstreams", pub_runs)
        self.assertIn("--expect-commit", pub_runs)
        self.assertIn("git tag -a", pub_runs)

        # refresh-release-upstreams 独立于 gate-and-build（免重复下载 Mihomo）、严禁打 Tag、支持增量跳过与恢复自动关 Issue、绝不直推 main
        ref_job = build_wf["jobs"]["refresh-release-upstreams"]
        self.assertNotIn("needs", ref_job)
        self.assertIn("github.ref == 'refs/heads/main'", ref_job["if"])
        ref_runs = "\n".join(s.get("run", "") for s in ref_job["steps"])
        self.assertIn("scripts/bundle_upstreams.py", ref_runs)
        self.assertIn("--mode online", ref_runs)
        self.assertIn("--mode bundle", ref_runs)
        self.assertIn("--verify-dist /tmp/release-dist", ref_runs)
        self.assertIn("--expect-bundled-upstreams", ref_runs)
        self.assertIn("skipping release branch push", ref_runs)
        self.assertIn("gh issue close", ref_runs)
        self.assertNotIn("git tag", ref_runs)
        self.assertNotIn("refs/tags/", ref_runs)
        self.assertNotIn("refs/heads/main", ref_runs)

    def test_ci_workflows_inline_python_snippets_are_valid_ast(self) -> None:
        """校验全部工作流中每一处内联 `python3 -c` 代码块均能通过 Python AST 解析（防止跳过 job 潜伏语法错误）。"""
        import ast
        import re
        import textwrap

        wf_files = sorted((ROOT / ".github/workflows").glob("*.yml"))
        self.assertEqual([p.name for p in wf_files], ["build-modules.yml"])

        checked_blocks = 0
        for wf_path in wf_files:
            rel_wf = str(wf_path.relative_to(ROOT))
            wf = yaml.safe_load(wf_path.read_text(encoding="utf-8"))
            for job_name, job in wf.get("jobs", {}).items():
                for step_idx, step in enumerate(job.get("steps", []), 1):
                    run_script = step.get("run", "")
                    if not isinstance(run_script, str) or "python3" not in run_script:
                        continue
                    step_name = step.get("name", f"step#{step_idx}")

                    # Bash 单引号 '...' 逐字节透传（绝不剥离反斜杠，真实还原 Python 收到的源码）
                    for m in re.finditer(
                        r"python3\s+-c\s+'([^']*)'", run_script, re.DOTALL
                    ):
                        code = textwrap.dedent(m.group(1))
                        checked_blocks += 1
                        try:
                            ast.parse(code)
                        except SyntaxError as exc:
                            self.fail(
                                f"{rel_wf} [{job_name} / {step_name}] 内联 python3 -c '...' 语法错误: {exc}"
                            )

                    # Bash 双引号 "..." 仅还原双引号内的转义引号与反斜杠
                    for m in re.finditer(
                        r'python3\s+-c\s+"((?:\\.|[^"\\])*)"', run_script, re.DOTALL
                    ):
                        raw_dq = m.group(1).replace('\\"', '"').replace("\\\\", "\\")
                        code = textwrap.dedent(raw_dq)
                        checked_blocks += 1
                        try:
                            ast.parse(code)
                        except SyntaxError as exc:
                            self.fail(
                                f'{rel_wf} [{job_name} / {step_name}] 内联 python3 -c "..." 语法错误: {exc}'
                            )

        # F-12 将 3 处重复内联 manifest/YAML 脚本收口到 build_modules.py --verify-dist 后，仍保留 5 处精简内联块
        self.assertGreaterEqual(
            checked_blocks,
            5,
            f"工作流内联 python3 -c 扫描数量异常偏低: {checked_blocks}",
        )


class UpstreamResilienceAndMirrorFallbackTests(unittest.TestCase):
    """方案 B 抗 503 加固：按域名并发限流、指数退避+抖动、受控 jsDelivr 镜像回退红线与镜像投毒熔断。"""

    def test_default_host_limits_and_mirror_resolver_scope(self) -> None:
        from check_upstream import (
            DEFAULT_HOST_LIMITER,
            PER_HOST_CONCURRENCY,
            TRANSIENT_HTTP_CODES,
            resolve_mirror_url,
        )

        # raw.githubusercontent.com 并发上限 <= 2
        self.assertIn("raw.githubusercontent.com", PER_HOST_CONCURRENCY)
        self.assertLessEqual(PER_HOST_CONCURRENCY["raw.githubusercontent.com"], 2)
        self.assertEqual(
            DEFAULT_HOST_LIMITER.limit_for("raw.githubusercontent.com"),
            PER_HOST_CONCURRENCY["raw.githubusercontent.com"],
        )
        # 瞬时可重试状态码集合精确匹配
        self.assertEqual(TRANSIENT_HTTP_CODES, frozenset({429, 502, 503, 504}))

        # 仅 raw.githubusercontent.com 允许推导 jsDelivr 镜像，非 GitHub 域名返回 None
        self.assertEqual(
            resolve_mirror_url(
                "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/classical/spotify.list"
            ),
            "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/classical/spotify.list",
        )
        self.assertIsNone(
            resolve_mirror_url("https://ruleset.skk.moe/Clash/non_ip/cdn.txt")
        )

    def test_503_exponential_backoff_and_controlled_mirror_fallback_succeeds(self) -> None:
        from contextlib import redirect_stdout
        from http.server import BaseHTTPRequestHandler, HTTPServer
        import io
        import threading
        from check_upstream import evaluate_against_baseline, fetch_and_parse_one

        primary_hits = 0
        mirror_hits = 0
        healthy_rules = (
            b"DOMAIN-SUFFIX,spotify.com\n"
            b"DOMAIN-SUFFIX,scdn.co\n"
            b"DOMAIN-SUFFIX,spotilocal.com\n"
        )

        class _Primary503(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                nonlocal primary_hits
                primary_hits += 1
                body = b"Backend.max_conn reached"
                self.send_response(503)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, fmt: str, *args: object) -> None:
                return

        class _Mirror200(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                nonlocal mirror_hits
                mirror_hits += 1
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(healthy_rules)))
                self.end_headers()
                self.wfile.write(healthy_rules)

            def log_message(self, fmt: str, *args: object) -> None:
                return

        p_srv = HTTPServer(("127.0.0.1", 0), _Primary503)
        m_srv = HTTPServer(("127.0.0.1", 0), _Mirror200)
        p_url = f"http://127.0.0.1:{p_srv.server_address[1]}/classical/spotify.list"
        m_url = f"http://127.0.0.1:{m_srv.server_address[1]}/classical/spotify.list"
        t1 = threading.Thread(target=p_srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        t2 = threading.Thread(target=m_srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        t1.start()
        t2.start()

        sleeps: list[float] = []
        buf = io.StringIO()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                cache_dir = Path(tmp) / "cache"
                cache_dir.mkdir()
                with redirect_stdout(buf):
                    res = fetch_and_parse_one(
                        p_url,
                        cache_dir,
                        retries=3,
                        backoff_base=1.0,
                        mirror_resolver=lambda u: m_url if u == p_url else None,
                        sleep_fn=sleeps.append,
                    )

                # 主源应经历 1 次首次请求 + 3 次指数退避重试 = 4 次
                self.assertEqual(primary_hits, 4)
                self.assertEqual(len(sleeps), 3)
                # 指数退避基数 1, 2, 4 且带正向抖动（[1.0, 1.5], [2.0, 3.0], [4.0, 6.0]）
                self.assertTrue(1.0 <= sleeps[0] <= 1.5, f"unexpected sleep[0]={sleeps[0]}")
                self.assertTrue(2.0 <= sleeps[1] <= 3.0, f"unexpected sleep[1]={sleeps[1]}")
                self.assertTrue(4.0 <= sleeps[2] <= 6.0, f"unexpected sleep[2]={sleeps[2]}")

                # 回退镜像命中 1 次并显式打印 FALLBACK_MIRROR
                self.assertEqual(mirror_hits, 1)
                self.assertIn("FALLBACK_MIRROR", buf.getvalue())
                self.assertEqual(res.status, "OK")
                self.assertTrue(res.used_mirror)
                self.assertEqual(res.mirror_url, m_url)
                self.assertEqual(res.valid_rules, 3)
                self.assertIsNotNone(res.cache_file)
                self.assertTrue((cache_dir / str(res.cache_file)).is_file())

                # 回退内容仍需正常通过第 2 层基线评估
                evaluate_against_baseline(
                    [res],
                    {
                        "sources": {
                            p_url: {
                                "short_name": "classical/spotify.list",
                                "format": "classical",
                                "valid_rules": 3,
                                "min_rules": 1,
                                "min_abs_delta": 10,
                            }
                        }
                    },
                )
                self.assertEqual(res.status, "OK")
        finally:
            p_srv.shutdown()
            m_srv.shutdown()
            t1.join(timeout=2)
            t2.join(timeout=2)
            p_srv.server_close()
            m_srv.server_close()

    def test_404_410_403_never_retry_and_never_fallback_to_mirror(self) -> None:
        from contextlib import redirect_stdout
        from http.server import BaseHTTPRequestHandler, HTTPServer
        import io
        import threading
        from check_upstream import fetch_and_parse_one

        for bad_code in (404, 410, 403):
            with self.subTest(http_status=bad_code):
                primary_hits = 0
                mirror_hits = 0

                class _PrimaryPermErr(BaseHTTPRequestHandler):
                    def do_GET(self) -> None:  # noqa: N802
                        nonlocal primary_hits
                        primary_hits += 1
                        body = b"Not Found / Forbidden"
                        self.send_response(bad_code)
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)

                    def log_message(self, fmt: str, *args: object) -> None:
                        return

                class _Mirror200(BaseHTTPRequestHandler):
                    def do_GET(self) -> None:  # noqa: N802
                        nonlocal mirror_hits
                        mirror_hits += 1
                        body = b"DOMAIN-SUFFIX,stale-cached.example.com\n"
                        self.send_response(200)
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)

                    def log_message(self, fmt: str, *args: object) -> None:
                        return

                p_srv = HTTPServer(("127.0.0.1", 0), _PrimaryPermErr)
                m_srv = HTTPServer(("127.0.0.1", 0), _Mirror200)
                p_url = f"http://127.0.0.1:{p_srv.server_address[1]}/classical/renamed.list"
                m_url = f"http://127.0.0.1:{m_srv.server_address[1]}/classical/renamed.list"
                t1 = threading.Thread(target=p_srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
                t2 = threading.Thread(target=m_srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
                t1.start()
                t2.start()

                sleeps: list[float] = []
                buf = io.StringIO()
                try:
                    with tempfile.TemporaryDirectory() as tmp:
                        cache_dir = Path(tmp) / "cache"
                        cache_dir.mkdir()
                        with redirect_stdout(buf):
                            res = fetch_and_parse_one(
                                p_url,
                                cache_dir,
                                retries=3,
                                backoff_base=1.0,
                                mirror_resolver=lambda u: m_url if u == p_url else None,
                                sleep_fn=sleeps.append,
                            )

                        # 404/410/403 必须立即熔断：0 次重试、0 次休眠、0 次访问镜像、无 FALLBACK_MIRROR 日志
                        self.assertEqual(primary_hits, 1)
                        self.assertEqual(sleeps, [])
                        self.assertEqual(mirror_hits, 0)
                        self.assertNotIn("FALLBACK_MIRROR", buf.getvalue())
                        self.assertEqual(res.status, "CRITICAL")
                        self.assertEqual(res.http_status, bad_code)
                        self.assertFalse(res.used_mirror)
                        self.assertIsNone(res.cache_file)
                finally:
                    p_srv.shutdown()
                    m_srv.shutdown()
                    t1.join(timeout=2)
                    t2.join(timeout=2)
                    p_srv.server_close()
                    m_srv.server_close()

    def test_poisoned_mirror_fallback_still_triggers_circuit_breaker(self) -> None:
        from contextlib import redirect_stdout
        from http.server import BaseHTTPRequestHandler, HTTPServer
        import io
        import threading
        from check_upstream import fetch_and_parse_one

        poison_cases = [
            (
                "mirror_mid_file_html",
                "/Clash/non_ip/cdn.txt",
                ("# " + ("valid-header-pad-" * 35) + "\n").encode("utf-8")
                + b"DOMAIN-SUFFIX,ok.example.com\n<html>502 Bad Gateway</html>\n",
            ),
            (
                "mirror_ip_missing_no_resolve",
                "/Clash/ip/telegram.txt",
                b"IP-CIDR,91.108.4.0/22,no-resolve\nIP-CIDR,91.108.8.0/22\n",
            ),
        ]

        for name, path_suffix, bad_payload in poison_cases:
            with self.subTest(case=name):
                class _Primary503(BaseHTTPRequestHandler):
                    def do_GET(self) -> None:  # noqa: N802
                        self.send_response(503)
                        self.send_header("Content-Length", "11")
                        self.end_headers()
                        self.wfile.write(b"503 backend")

                    def log_message(self, fmt: str, *args: object) -> None:
                        return

                class _MirrorPoison(BaseHTTPRequestHandler):
                    def do_GET(self) -> None:  # noqa: N802
                        self.send_response(200)
                        self.send_header("Content-Length", str(len(bad_payload)))
                        self.end_headers()
                        self.wfile.write(bad_payload)

                    def log_message(self, fmt: str, *args: object) -> None:
                        return

                p_srv = HTTPServer(("127.0.0.1", 0), _Primary503)
                m_srv = HTTPServer(("127.0.0.1", 0), _MirrorPoison)
                p_url = f"http://127.0.0.1:{p_srv.server_address[1]}{path_suffix}"
                m_url = f"http://127.0.0.1:{m_srv.server_address[1]}{path_suffix}"
                t1 = threading.Thread(target=p_srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
                t2 = threading.Thread(target=m_srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
                t1.start()
                t2.start()

                buf = io.StringIO()
                try:
                    with tempfile.TemporaryDirectory() as tmp:
                        cache_dir = Path(tmp) / "cache"
                        cache_dir.mkdir()
                        with redirect_stdout(buf):
                            res = fetch_and_parse_one(
                                p_url,
                                cache_dir,
                                retries=2,
                                backoff_base=0.01,
                                mirror_resolver=lambda u: m_url if u == p_url else None,
                                sleep_fn=lambda _: None,
                            )

                        self.assertIn("FALLBACK_MIRROR", buf.getvalue())
                        self.assertEqual(res.status, "CRITICAL")
                        self.assertTrue(res.used_mirror)
                        self.assertIsNone(res.cache_file)
                        self.assertEqual(list(cache_dir.iterdir()), [])
                finally:
                    p_srv.shutdown()
                    m_srv.shutdown()
                    t1.join(timeout=2)
                    t2.join(timeout=2)
                    p_srv.server_close()
                    m_srv.server_close()

    def test_per_host_concurrency_limiter_caps_in_flight_requests(self) -> None:
        from concurrent.futures import ThreadPoolExecutor
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        import threading
        from check_upstream import HostConcurrencyLimiter, fetch_and_parse_one

        lock = threading.Lock()
        in_flight = 0
        max_in_flight = 0

        class _SlowHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                nonlocal in_flight, max_in_flight
                with lock:
                    in_flight += 1
                    if in_flight > max_in_flight:
                        max_in_flight = in_flight
                try:
                    time.sleep(0.08)
                    body = b"DOMAIN-SUFFIX,ok.example.com\n"
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                finally:
                    with lock:
                        in_flight -= 1

            def log_message(self, fmt: str, *args: object) -> None:
                return

        srv = ThreadingHTTPServer(("127.0.0.1", 0), _SlowHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        t.start()

        limiter = HostConcurrencyLimiter({"127.0.0.1": 2})
        try:
            with tempfile.TemporaryDirectory() as tmp:
                cache_dir = Path(tmp) / "cache"
                cache_dir.mkdir()
                urls = [f"http://127.0.0.1:{port}/classical/src{i}.list" for i in range(6)]
                with ThreadPoolExecutor(max_workers=6) as pool:
                    results = list(
                        pool.map(
                            lambda u: fetch_and_parse_one(
                                u,
                                cache_dir,
                                retries=0,
                                host_limiter=limiter,
                            ),
                            urls,
                        )
                    )
                self.assertTrue(all(r.status == "OK" for r in results))
                self.assertLessEqual(
                    max_in_flight,
                    2,
                    f"按域名并发限流未生效: max_in_flight={max_in_flight} > 2",
                )
        finally:
            srv.shutdown()
            t.join(timeout=2)
            srv.server_close()


class PR2bStructuralInvariantsTests(unittest.TestCase):
    """PR-2b 确定性结构修复门禁：F-09 Egern DNS 去硬编码、F-02 Private Relay 双层启用守卫、F-06 TLD 清理、F-07 Apple OTA 提级。"""

    def test_egern_dns_no_third_party_skk_and_points_to_derived_pure_domain_list(self) -> None:
        sec_src = (ROOT / "source/security-source.yaml").read_text(encoding="utf-8")
        self.assertNotIn("egern_domestic_ruleset", sec_src)
        self.assertNotIn("ruleset.skk.moe", sec_src)

        egern_text = (ROOT / "modules/egern/security-base.yaml").read_text(
            encoding="utf-8"
        )
        self.assertNotIn("ruleset.skk.moe", egern_text)
        egern_doc = yaml.safe_load(egern_text)
        rule_sets = [
            e["proxy_rule_set"]
            for e in egern_doc["dns"]["forward"]
            if "proxy_rule_set" in e
        ]
        self.assertEqual(len(rule_sets), 1)
        self.assertEqual(rule_sets[0]["value"], "cn_doh")
        self.assertTrue(
            rule_sets[0]["match"].endswith("@release/rulesets/tier5-direct-dns.list"),
            f"Egern DNS proxy_rule_set 应指向 @release/rulesets/tier5-direct-dns.list，实际: {rule_sets[0]['match']}",
        )

    def test_private_relay_dual_layer_artifacts_enable_only_and_desktop_excluded(self) -> None:
        from build_modules import build_mrs_rule_sets, compile_pipeline
        from dialects import bucket_rules_for_mrs

        expected_domains = (
            "gspe1-ssl.ls.apple.com",
            "mask.icloud.com",
            "mask-h2.icloud.com",
            "mask-api.icloud.com",
            "mask.apple-dns.net",
            "mask-t.apple-dns.net",
            "oblivious.icloud.com",
        )

        # 1. 主模板与产物彻底移除 apple_intelligence.txt，绝不把 gspe1-ssl.ls.apple.com 放入 AI 组
        for rel_ini in ("subconverter/tower-main.ini.tmpl", "subconverter/tower-main.ini"):
            txt = (ROOT / rel_ini).read_text(encoding="utf-8")
            self.assertNotIn("apple_intelligence.txt", txt)
            self.assertNotIn("gspe1-ssl.ls.apple.com", txt)
            for ai_dom in (
                "[]DOMAIN,cp4.cloudflare.com",
                "[]DOMAIN,apple-relay.apple.com",
                "[]DOMAIN,apple-relay.cloudflare.com",
                "[]DOMAIN,apple-relay.fastly-edge.com",
            ):
                self.assertIn(ai_dom, txt)

        # 2. 纯规则源 rulesets/private-relay.list（7 条无策略名 DOMAIN，严禁 REJECT）
        pr_list_lines = [
            l.strip()
            for l in (ROOT / "rulesets/private-relay.list")
            .read_text(encoding="utf-8")
            .splitlines()
            if l.strip() and not l.strip().startswith("#")
        ]
        self.assertEqual(pr_list_lines, [f"DOMAIN,{d}" for d in expected_domains])
        self.assertFalse(any("REJECT" in l for l in pr_list_lines))

        # 3. Egern private-relay-guard.yaml：含 compat_arguments + 顶部 mask.icloud.com UDP:443 拒连回退 + 7 条 domain（零域名级 REJECT）
        egern_pr = yaml.safe_load(
            (ROOT / "modules/egern/private-relay-guard.yaml").read_text(encoding="utf-8")
        )
        self.assertIn("PRIVATE_RELAY_POLICY", egern_pr["compat_arguments"])
        rules = egern_pr["rules"]
        self.assertEqual(len(rules), 8)
        first = rules[0]
        self.assertIn("and", first)
        self.assertEqual(first["and"]["policy"], "REJECT")
        self.assertEqual(
            first["and"]["match"],
            [
                {"domain": {"match": "mask.icloud.com"}},
                {"protocol": {"match": "udp"}},
                {"dest_port": {"match": "443"}},
            ],
        )
        domain_rules = rules[1:]
        self.assertEqual(
            [r["domain"]["match"] for r in domain_rules], list(expected_domains)
        )
        for r in domain_rules:
            self.assertEqual(r["domain"]["policy"], "{{{PRIVATE_RELAY_POLICY}}}")
            self.assertNotEqual(r["domain"]["policy"], "REJECT")

        # 4. Surge / Stash / Shadowrocket 三个可选模块均含 7 条纯 DOMAIN（零域名级 REJECT，Shadowrocket 严禁含 AND）
        surge_txt = (ROOT / "modules/surge/private-relay-guard.sgmodule").read_text(
            encoding="utf-8"
        )
        self.assertIn("#!arguments=PRIVATE_RELAY_POLICY:", surge_txt)
        surge_rules = [
            l.strip()
            for l in surge_txt.splitlines()
            if l.strip().startswith("DOMAIN,")
        ]
        self.assertEqual(
            surge_rules,
            [f"DOMAIN,{d},{{{{{{PRIVATE_RELAY_POLICY}}}}}}" for d in expected_domains],
        )

        stash_doc = yaml.safe_load(
            (ROOT / "modules/stash/private-relay-guard.stoverride").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(len(stash_doc["rules"]), 7)
        for dom, rule in zip(expected_domains, stash_doc["rules"]):
            self.assertTrue(rule.startswith(f"DOMAIN,{dom},"))
            self.assertNotIn("REJECT", rule)

        sr_txt = (ROOT / "modules/shadowrocket/private-relay-guard.module").read_text(
            encoding="utf-8"
        )
        sr_rule_lines = [
            l.strip()
            for l in sr_txt.splitlines()
            if l.strip() and not l.strip().startswith("#") and l.strip() != "[Rule]"
        ]
        self.assertEqual(len(sr_rule_lines), 7)
        for dom, line in zip(expected_domains, sr_rule_lines):
            self.assertTrue(line.startswith(f"DOMAIN,{dom},"))
            self.assertFalse(line.startswith("AND,"), "Shadowrocket 严禁写入 AND 规则")
            self.assertNotIn("REJECT", line)

        # 5. 严禁把 private-relay 注入桌面通用覆写 desktop-override.js，且无无人使用的 block 模块
        desktop_js = (ROOT / "modules/mihomo/desktop-override.js").read_text(
            encoding="utf-8"
        )
        self.assertNotIn("mask.icloud.com", desktop_js)
        self.assertNotIn("gspe1-ssl.ls.apple.com", desktop_js)
        self.assertNotIn("private-relay", desktop_js)
        self.assertEqual(list((ROOT / "modules").rglob("*private-relay-block*")), [])

        # 6. Mihomo .mrs 分桶包含 private-relay (7 条 domain，0 ipcidr)
        res = compile_pipeline()
        mrs_sets = build_mrs_rule_sets(res)
        self.assertIn("private-relay", mrs_sets)
        pr_bucket = bucket_rules_for_mrs(mrs_sets["private-relay"])
        self.assertEqual(pr_bucket.domain, tuple(sorted(expected_domains)))
        self.assertEqual(pr_bucket.ipcidr, ())

    def test_private_relay_negative_reject_policy_blocked_and_apns_frozen(self) -> None:
        from build_modules import load_private_relay_ir
        from profile import load_profile

        prof, _ = load_profile(ROOT / "profile.yaml", raise_on_error=True)
        assert prof is not None

        with tempfile.TemporaryDirectory() as tmp:
            bad_src = Path(tmp) / "private-relay.yaml"
            bad_src.write_text(
                'default_policy_key: "region_us"\n'
                "reject_domains:\n"
                '  - "mask.icloud.com"\n'
                "region_probe:\n"
                '  - "gspe1-ssl.ls.apple.com"\n'
                "relay_endpoints:\n"
                '  - "mask.icloud.com"\n',
                encoding="utf-8",
            )
            _, _, _, diags = load_private_relay_ir(bad_src, profile=prof, root=Path(tmp))
            self.assertTrue(
                any(d.code == "E007_INVARIANT" for d in diags),
                "非法 reject_domains 未触发 E007_INVARIANT 阻断",
            )

        # APNs 冻结区 7 条纯规则零破坏校验
        apns_lines = [
            l.strip()
            for l in (ROOT / "rules/apns.list").read_text(encoding="utf-8").splitlines()
            if l.strip() and not l.strip().startswith("#")
        ]
        self.assertEqual(len(apns_lines), 7)
        self.assertFalse(any("443" in l for l in apns_lines))


class PR3DebtCleanupTests(unittest.TestCase):
    """PR-3 工程债清账回归测试：F-05 保留字/环路拦截、F-10 纯机场缺节点兜底、F-12 废弃夹具/SSOT 对账与 AGENTS.md。"""

    def test_f05_reserved_keywords_duplicate_policies_and_group_cycles_blocked(
        self,
    ) -> None:
        import json
        from build_modules import render_mihomo_smoke_config
        from profile import (
            RESERVED_POLICY_NAMES,
            load_profile,
            validate_custom_proxy_groups,
        )

        # 1. render_mihomo_smoke_config 源码中不再存在 _MIHOMO_BUILTIN_POLICIES 掩盖特判
        bm_src = (ROOT / "scripts/build_modules.py").read_text(encoding="utf-8")
        self.assertNotIn("_MIHOMO_BUILTIN_POLICIES", bm_src)

        base_raw = yaml.safe_load((ROOT / "profile.yaml").read_text(encoding="utf-8"))

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)

            # 2. 每一个内核保留字（含大小写变体）混入 policies 均须触发 E007_PROFILE_INVALID
            probe_words = sorted(RESERVED_POLICY_NAMES) + ["direct", "final", "reject-drop"]
            for word in probe_words:
                mutated = json.loads(json.dumps(base_raw))
                mutated["policies"]["direct"] = word
                pfile = tmp_path / f"prof_{word.lower().replace('-', '_')}.yaml"
                pfile.write_text(
                    yaml.safe_dump(mutated, allow_unicode=True, sort_keys=False),
                    encoding="utf-8",
                )
                cfg, diags = load_profile(pfile, root=ROOT, raise_on_error=False)
                self.assertIsNone(cfg, f"保留字 {word!r} 未被 load_profile 阻断")
                self.assertTrue(
                    any(d.code == "E007_PROFILE_INVALID" and "保留字" in d.message for d in diags),
                    f"保留字 {word!r} 缺少 E007_PROFILE_INVALID 保留字告警: {diags}",
                )

            # 3. 不同策略键复用相同策略组名（不区分大小写）须触发 E007_PROFILE_INVALID
            dup_raw = json.loads(json.dumps(base_raw))
            dup_raw["policies"]["youtube"] = "STREAM_SAME"
            dup_raw["policies"]["netflix"] = "stream_same"
            dup_file = tmp_path / "prof_dup.yaml"
            dup_file.write_text(
                yaml.safe_dump(dup_raw, allow_unicode=True, sort_keys=False),
                encoding="utf-8",
            )
            dup_cfg, dup_diags = load_profile(dup_file, root=ROOT, raise_on_error=False)
            self.assertIsNone(dup_cfg)
            self.assertTrue(
                any(d.code == "E007_PROFILE_INVALID" and "重复" in d.message for d in dup_diags),
                f"重复策略组名未触发阻断: {dup_diags}",
            )

        # 4. custom_proxy_group= 直接环路、间接 3 节点环路、悬空引用与保留字组名均须编译期报错
        direct_loop = "custom_proxy_group=LOOP`select`[]LOOP`[]DIRECT\n"
        diags_loop = validate_custom_proxy_groups(direct_loop)
        self.assertTrue(
            any(d.code == "E007_PROFILE_INVALID" and "自引用环路" in d.message for d in diags_loop),
            f"直接环路未检出: {diags_loop}",
        )

        indirect_loop = (
            "custom_proxy_group=GRP_A`select`[]GRP_B\n"
            "custom_proxy_group=GRP_B`select`[]GRP_C\n"
            "custom_proxy_group=GRP_C`select`[]GRP_A\n"
        )
        diags_indirect = validate_custom_proxy_groups(indirect_loop)
        self.assertTrue(
            any(
                d.code == "E007_PROFILE_INVALID" and "自引用环路" in d.message
                for d in diags_indirect
            ),
            f"间接三节点环路未检出: {diags_indirect}",
        )

        dangling = "custom_proxy_group=GRP_A`select`[]MISSING_TARGET\n"
        diags_dangling = validate_custom_proxy_groups(dangling)
        self.assertTrue(
            any(
                d.code == "E007_PROFILE_INVALID" and "未定义的下游策略组" in d.message
                for d in diags_dangling
            ),
            f"悬空策略组引用未检出: {diags_dangling}",
        )

        reserved_grp = (
            "custom_proxy_group=PROXY`select`[]DIRECT\n"
            "custom_proxy_group=DIRECT`select`[]DIRECT`[]PROXY\n"
        )
        diags_res = validate_custom_proxy_groups(reserved_grp)
        self.assertTrue(
            any(d.code == "E007_PROFILE_INVALID" and "内核保留字" in d.message for d in diags_res),
            f"保留字策略组定义未检出: {diags_res}",
        )

        # 5. 正向：默认 profile 与 fork_profile 无特判均完整输出 4 组且 0 诊断
        for prof_rel in ("profile.yaml", "tests/fixtures/fork_profile.yaml"):
            prof, diags = load_profile(ROOT / prof_rel, root=ROOT, raise_on_error=True)
            assert prof is not None
            self.assertEqual(diags, [])
            smoke_doc = yaml.safe_load(render_mihomo_smoke_config(prof))
            self.assertEqual(len(smoke_doc["proxy-groups"]), 4)
            names = [g["name"] for g in smoke_doc["proxy-groups"]]
            self.assertEqual(len(names), len(set(names)))
            for n in names:
                self.assertNotIn(n.upper(), RESERVED_POLICY_NAMES)

    def test_f10_pure_airport_and_missing_region_fallbacks_all_32_groups(self) -> None:
        from build_modules import (
            render_mihomo_airport_smoke_config,
            render_tower_template,
        )
        from profile import (
            expand_custom_proxy_groups_to_mihomo,
            load_profile,
            parse_custom_proxy_groups,
            validate_custom_proxy_groups,
        )

        prof, _ = load_profile(ROOT / "profile.yaml", root=ROOT, raise_on_error=True)
        assert prof is not None
        rendered, tmpl_diags = render_tower_template(prof, root=ROOT)
        self.assertEqual(tmpl_diags, [])
        self.assertEqual(validate_custom_proxy_groups(rendered), [])

        specs = parse_custom_proxy_groups(rendered)
        self.assertEqual(len(specs), 32, "32 策略组数量必须严格冻结")

        def resolve_first_leaf(
            by_name: dict[str, list[str]], start: str
        ) -> str:
            cur = start
            visited: set[str] = set()
            while cur in by_name:
                self.assertNotIn(cur, visited, f"策略组默认链出现环路: {cur}")
                visited.add(cur)
                members = by_name[cur]
                self.assertGreater(len(members), 0, f"策略组 {cur!r} 退化为空集合")
                cur = members[0]
            return cur

        # 场景 1：完整节点订阅（正常模式行为 100% 不变）
        full_nodes = [
            "APNs-Private-01",
            "US-LA-01",
            "JP-TYO-01",
            "HK-01",
            "TW-TPE-01",
            "SG-01",
            "KR-01",
            "DE-FRA-01",
        ]
        full_groups = expand_custom_proxy_groups_to_mihomo(rendered, full_nodes)
        full_map = {g["name"]: g["proxies"] for g in full_groups}
        self.assertEqual(resolve_first_leaf(full_map, prof.policy("apns")), "APNs-Private-01")
        self.assertEqual(resolve_first_leaf(full_map, prof.policy("private_node")), "APNs-Private-01")
        self.assertEqual(resolve_first_leaf(full_map, prof.policy("finance")), "APNs-Private-01")
        self.assertEqual(resolve_first_leaf(full_map, prof.policy("region_us")), "US-LA-01")
        self.assertEqual(resolve_first_leaf(full_map, prof.policy("region_tw")), "TW-TPE-01")
        self.assertEqual(resolve_first_leaf(full_map, prof.policy("region_jp")), "JP-TYO-01")
        self.assertEqual(resolve_first_leaf(full_map, prof.policy("region_hk")), "HK-01")
        self.assertEqual(resolve_first_leaf(full_map, prof.policy("region_sg")), "SG-01")
        self.assertEqual(resolve_first_leaf(full_map, prof.policy("region_kr")), "KR-01")
        self.assertEqual(resolve_first_leaf(full_map, prof.policy("region_other")), "DE-FRA-01")
        # manual 首项仍为真实节点，DIRECT 仅在末尾作极端防空兜底
        self.assertEqual(full_map[prof.policy("manual")][0], "APNs-Private-01")
        self.assertEqual(full_map[prof.policy("manual")][-1], "DIRECT")

        # 场景 2：最小纯机场单节点（无自建、无任何地区关键字）
        min_groups = expand_custom_proxy_groups_to_mihomo(rendered, ["Airport-Generic-01"])
        min_map = {g["name"]: g["proxies"] for g in min_groups}
        self.assertEqual(len(min_groups), 32)
        for name, proxies in min_map.items():
            self.assertGreaterEqual(len(proxies), 1, f"纯机场单节点场景空策略组: {name}")
        # private_node / finance 必须保持 REJECT 硬隔离，绝不偷跑商业机场
        self.assertEqual(min_map[prof.policy("private_node")], ["REJECT"])
        self.assertEqual(resolve_first_leaf(min_map, prof.policy("finance")), "REJECT")
        # region_tw / region_us 具备 region_jp -> manual 两级显式兜底
        self.assertEqual(
            min_map[prof.policy("region_tw")],
            [prof.policy("region_jp"), prof.policy("manual")],
        )
        self.assertEqual(
            min_map[prof.policy("region_us")],
            [prof.policy("region_jp"), prof.policy("manual")],
        )
        # 全部常规业务与地区组均平滑回落到 Airport-Generic-01
        for pkey in (
            "proxy",
            "fallback",
            "manual",
            "apns",
            "ai",
            "core_account",
            "region_hk",
            "region_jp",
            "region_tw",
            "region_sg",
            "region_us",
            "region_kr",
            "region_other",
            "youtube",
            "tiktok",
            "netflix",
            "disney",
            "spotify",
            "telegram",
            "final",
        ):
            self.assertEqual(
                resolve_first_leaf(min_map, prof.policy(pkey)),
                "Airport-Generic-01",
                f"纯机场单节点下 {pkey} 兜底结果异常",
            )

        # 场景 3：仅港节点纯机场（缺失日/美/台/新/韩/自建）
        hk_groups = expand_custom_proxy_groups_to_mihomo(rendered, ["HK-01"])
        hk_map = {g["name"]: g["proxies"] for g in hk_groups}
        for name, proxies in hk_map.items():
            self.assertGreaterEqual(len(proxies), 1, f"仅港节点场景空策略组: {name}")
        self.assertEqual(resolve_first_leaf(hk_map, prof.policy("region_hk")), "HK-01")
        self.assertEqual(resolve_first_leaf(hk_map, prof.policy("region_us")), "HK-01")
        self.assertEqual(resolve_first_leaf(hk_map, prof.policy("region_tw")), "HK-01")
        self.assertEqual(resolve_first_leaf(hk_map, prof.policy("private_node")), "REJECT")

        # 场景 4：极端退化订阅（所有节点名均命中过滤关键词，正则命中 0 节点）
        degen_groups = expand_custom_proxy_groups_to_mihomo(rendered, ["官网通知 剩余流量"])
        degen_map = {g["name"]: g["proxies"] for g in degen_groups}
        for name, proxies in degen_map.items():
            self.assertGreaterEqual(len(proxies), 1, f"0 节点命中退化场景空策略组: {name}")
        self.assertEqual(degen_map[prof.policy("manual")], ["DIRECT"])
        self.assertEqual(resolve_first_leaf(degen_map, prof.policy("proxy")), "DIRECT")
        self.assertEqual(resolve_first_leaf(degen_map, prof.policy("private_node")), "REJECT")

        # 场景 5：render_mihomo_airport_smoke_config 产出合法 32 组配置供 mihomo -t 验证
        airport_yaml = render_mihomo_airport_smoke_config(prof, root=ROOT)
        airport_doc = yaml.safe_load(airport_yaml)
        self.assertEqual(len(airport_doc["proxy-groups"]), 32)
        all_valid_targets = (
            {g["name"] for g in airport_doc["proxy-groups"]}
            | {p["name"] for p in airport_doc["proxies"]}
            | {"DIRECT", "REJECT", "REJECT-DROP", "PASS"}
        )
        for g in airport_doc["proxy-groups"]:
            self.assertGreaterEqual(len(g["proxies"]), 1)
            for member in g["proxies"]:
                self.assertIn(member, all_valid_targets)

    def test_f12_dead_fixture_removed_ssot_dist_verifier_and_agents_guardrails(
        self,
    ) -> None:
        import build_modules
        import bundle_upstreams
        from build_modules import verify_dist_directory
        from profile import load_profile

        # 1. 废弃静态夹具已彻底清理
        self.assertFalse((ROOT / "tests/mihomo_smoke_config.yaml").exists())
        gitignore_txt = (ROOT / ".gitignore").read_text(encoding="utf-8")
        self.assertNotIn("mihomo_smoke_config.yaml", gitignore_txt)

        # 2. verify_dist_directory 正向与负向破坏校验
        prof, _ = load_profile(ROOT / "profile.yaml", root=ROOT, raise_on_error=True)
        assert prof is not None
        with tempfile.TemporaryDirectory() as tmp:
            dist_dir = Path(tmp) / "dist"
            ec_build = build_modules.main(
                [
                    "--profile",
                    str(ROOT / "profile.yaml"),
                    "--dist-dir",
                    str(dist_dir),
                    "--release-ref",
                    "release",
                    "--strict",
                ]
            )
            self.assertEqual(ec_build, 0)
            ec_bundle = bundle_upstreams.main(
                [
                    "--tmpl",
                    str(ROOT / "subconverter/tower-main.ini.tmpl"),
                    "--offline-stub",
                    str(ROOT / "tests/upstream_stubs.yaml"),
                    "--out-dir",
                    str(dist_dir / "rulesets"),
                    "--dist-dir",
                    str(dist_dir),
                ]
            )
            self.assertEqual(ec_bundle, 0)
            (dist_dir / ".bundle-meta.json").unlink(missing_ok=True)

            errs_ok = verify_dist_directory(
                dist_dir,
                profile=prof,
                expect_bundled_upstreams=True,
                expect_mrs=False,
                root=ROOT,
            )
            self.assertEqual(errs_ok, [], f"正常 dist 校验意外失败: {errs_ok}")

            # 负向 A：expected_sha 不匹配
            errs_sha = verify_dist_directory(
                dist_dir,
                profile=prof,
                expected_sha="0000000000000000000000000000000000000000",
                expect_bundled_upstreams=True,
                expect_mrs=False,
                root=ROOT,
            )
            self.assertTrue(any("source_commit" in e for e in errs_sha))

            # 负向 B：篡改文件内容导致 SHA-256 与字节数漂移
            apns_copy = dist_dir / "rules/apns.list"
            orig_apns = apns_copy.read_bytes()
            apns_copy.write_bytes(orig_apns + b"\n# tampered\n")
            errs_tamper = verify_dist_directory(
                dist_dir,
                profile=prof,
                expect_bundled_upstreams=True,
                expect_mrs=False,
                root=ROOT,
            )
            self.assertTrue(any("rules/apns.list" in e for e in errs_tamper))
            apns_copy.write_bytes(orig_apns)

            # 负向 C：删除必备产物 rulesets/private-relay.list
            (dist_dir / "rulesets/private-relay.list").unlink()
            errs_missing = verify_dist_directory(
                dist_dir,
                profile=prof,
                expect_bundled_upstreams=True,
                expect_mrs=False,
                root=ROOT,
            )
            self.assertTrue(any("rulesets/private-relay.list" in e for e in errs_missing))

        # 3. AGENTS.md 覆盖 PR-1 / PR-2a / PR-2b / PR-3 全部最新护栏
        agents_txt = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
        for needle in (
            "protect-main",
            "source/private-relay.yaml",
            "rulesets/private-relay.list",
            "tier5-direct-dns.list",
            "private-relay-guard",
            "desktop-override.js",
            "--verify-dist",
            "内核保留字",
            "[]REJECT",
        ):
            self.assertIn(needle, agents_txt, f"AGENTS.md 缺少关键护栏项: {needle}")


if __name__ == "__main__":
    unittest.main()
