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


if __name__ == "__main__":
    unittest.main()
