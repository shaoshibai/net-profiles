#!/usr/bin/env python3
"""profile.yaml 强校验加载器与不可变拓扑配置模型（错误码 E007_PROFILE_INVALID）。"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import re
import sys
from typing import Any, Mapping
import yaml

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from dialects import RUNTIME_CLIENTS  # noqa: E402
from ir import Diagnostic, SourceLoc  # noqa: E402

ROOT = SCRIPT_DIR.parent
DEFAULT_PROFILE_FILE = ROOT / "profile.yaml"

SUPPORTED_PROFILE_VERSION = 1

# 模板与构建器强依赖的全部 32 个逻辑策略键
REQUIRED_POLICY_KEYS: tuple[str, ...] = (
    # 19 个 ruleset= 核心分流策略组
    "direct",
    "proxy",
    "apns",
    "ai",
    "finance",
    "core_account",
    "domestic_media",
    "youtube",
    "tiktok",
    "netflix",
    "disney",
    "spotify",
    "global_media",
    "steam",
    "apple",
    "microsoft",
    "telegram",
    "speedtest",
    "final",
    # 13 个 custom_proxy_group= 底层节点与选线组
    "private_node",
    "fallback",
    "manual",
    "carrier_ct",
    "carrier_cu",
    "carrier_5g",
    "region_hk",
    "region_jp",
    "region_tw",
    "region_sg",
    "region_us",
    "region_kr",
    "region_other",
)

REQUIRED_MODULE_KEYS: tuple[str, ...] = ("security", "apns")

_TEMPLATE_POLICY_RE = re.compile(r"\$\{policy\.([A-Za-z0-9_]+)\}")
_UNRESOLVED_PLACEHOLDER_RE = re.compile(r"\$\{policy\.[^}]*\}")


@dataclass(frozen=True)
class RepoConfig:
    owner: str
    name: str
    source_ref: str
    subscribe_ref: str
    raw_base: str

    @property
    def slug(self) -> str:
        return f"{self.owner}/{self.name}"

    def raw_url(self, rel_path: str, *, ref: str | None = None) -> str:
        chosen_ref = (ref or self.subscribe_ref).strip("/")
        base = self.raw_base.format(
            owner=self.owner, name=self.name, ref=chosen_ref
        ).rstrip("/")
        return f"{base}/{rel_path.lstrip('/')}"


@dataclass(frozen=True)
class ModuleOverrideMeta:
    name: str | None = None
    desc: str | None = None
    author: str | None = None


@dataclass(frozen=True)
class ModuleMeta:
    key: str
    enabled: bool
    name: str
    desc: str
    author: str
    homepage: str
    overrides: Mapping[str, ModuleOverrideMeta] = field(default_factory=dict)

    def resolve_for(self, client: str) -> tuple[str, str, str]:
        """返回面向指定客户端的 (name, desc, author)。"""
        ov = self.overrides.get(client)
        if ov is None:
            return self.name, self.desc, self.author
        return (
            ov.name if ov.name is not None else self.name,
            ov.desc if ov.desc is not None else self.desc,
            ov.author if ov.author is not None else self.author,
        )


@dataclass(frozen=True)
class TargetConfig:
    id: str
    label: str
    import_note: str


@dataclass(frozen=True)
class ExtensionsConfig:
    extra_direct_files: tuple[str, ...] = ()
    extra_proxy_files: tuple[str, ...] = ()


@dataclass(frozen=True)
class ProfileConfig:
    """不可变个人拓扑配置对象。"""

    version: int
    path: Path
    repo: RepoConfig
    policies: Mapping[str, str]
    modules: Mapping[str, ModuleMeta]
    targets: tuple[TargetConfig, ...]
    extensions: ExtensionsConfig

    def policy(self, key: str) -> str:
        if key not in self.policies:
            raise KeyError(f"Profile 缺少逻辑策略键 '{key}'")
        return self.policies[key]

    def resolve_policy_ref(self, ref_or_literal: str) -> str:
        """解析 '@<policy_key>' 逻辑引用，或原样返回字面量策略名（向后兼容）。"""
        if ref_or_literal.startswith("@"):
            key = ref_or_literal[1:]
            return self.policy(key)
        return ref_or_literal

    def module_meta(self, module_key: str, client: str) -> tuple[str, str, str]:
        return self.modules[module_key].resolve_for(client)

    def build_self_raw_url_regex(self) -> re.Pattern[str]:
        """基于 repo.owner 与 repo.name 动态构造指向本仓库自身的 GitHub Raw URL 正则。"""
        slug = re.escape(self.repo.slug)
        # 匹配当前 source_ref / subscribe_ref / main / ai-sandbox 分支段，绝不误伤第三方仓库
        refs = sorted(
            {
                self.repo.source_ref.strip("/"),
                self.repo.subscribe_ref.strip("/"),
                "main",
                "ai-sandbox",
            }
        )
        ref_alt = "|".join(re.escape(r) for r in refs if r)
        return re.compile(
            rf"(https://raw\.githubusercontent\.com/{slug}/)"
            rf"(?:refs/heads/)?(?:{ref_alt})/"
        )

    def rewrite_self_raw_urls(
        self, content: str, release_ref: str | None
    ) -> tuple[str, int]:
        """仅重写指向本仓库自身的 GitHub Raw URL 分支段（/main/ -> /<release_ref>/）。"""
        if not release_ref:
            return content, 0
        ref = release_ref.strip("/")
        pattern = self.build_self_raw_url_regex()
        return pattern.subn(rf"\g<1>{ref}/", content)

    def render_template(
        self, template_text: str, *, template_file: str = "subconverter/tower-main.ini.tmpl"
    ) -> tuple[str, list[Diagnostic]]:
        """将模板中的 ${policy.<key>} 替换为真实策略组名，存在未解析占位符时返回 E007_PROFILE_INVALID。"""
        diags: list[Diagnostic] = []
        out_lines: list[str] = []

        for lineno, line in enumerate(template_text.splitlines(), 1):
            def _sub(match: re.Match[str]) -> str:
                key = match.group(1)
                if key in self.policies:
                    return self.policies[key]
                diags.append(
                    Diagnostic(
                        level="ERROR",
                        code="E007_PROFILE_INVALID",
                        message=f"模板引用了未定义的逻辑策略键 '${{policy.{key}}}'",
                        loc=SourceLoc(file=template_file, line=lineno, module="profile", tier=0),
                    )
                )
                return match.group(0)

            rendered = _TEMPLATE_POLICY_RE.sub(_sub, line)
            # 兜底检测畸形或残留占位符（如 ${policy.} / ${policy.foo-bar}）
            for leftover in _UNRESOLVED_PLACEHOLDER_RE.finditer(rendered):
                token = leftover.group(0)
                if not any(token in d.message and d.loc.line == lineno for d in diags):
                    diags.append(
                        Diagnostic(
                            level="ERROR",
                            code="E007_PROFILE_INVALID",
                            message=f"模板存在未解析的策略占位符 '{token}'",
                            loc=SourceLoc(file=template_file, line=lineno, module="profile", tier=0),
                        )
                    )
            out_lines.append(rendered)

        suffix = "\n" if template_text.endswith("\n") else ""
        return "\n".join(out_lines) + suffix, diags


class ProfileValidationError(ValueError):
    """Profile Schema 校验失败异常，携带结构化 Diagnostic 列表。"""

    def __init__(self, diagnostics: list[Diagnostic]) -> None:
        self.diagnostics = diagnostics
        summary = "; ".join(f"{d.code} {d.loc.file}:{d.loc.line} - {d.message}" for d in diagnostics)
        super().__init__(summary)


def _err(rel_file: str, msg: str, line: int = 1) -> Diagnostic:
    return Diagnostic(
        level="ERROR",
        code="E007_PROFILE_INVALID",
        message=msg,
        loc=SourceLoc(file=rel_file, line=line, module="profile", tier=0),
    )


def _is_non_empty_str(val: Any) -> bool:
    return isinstance(val, str) and bool(val.strip())


def load_profile(
    path: Path | str = DEFAULT_PROFILE_FILE,
    *,
    root: Path = ROOT,
    raise_on_error: bool = True,
) -> tuple[ProfileConfig | None, list[Diagnostic]]:
    """加载并严格校验 profile.yaml，返回 `(ProfileConfig | None, diagnostics)`。"""
    p = Path(path)
    if not p.is_absolute():
        p = root / p
    rel_file = str(p.relative_to(root)) if p.is_relative_to(root) else str(p)
    diags: list[Diagnostic] = []

    if not p.exists():
        diags.append(_err(rel_file, f"未找到 Profile 配置文件: {rel_file}"))
        if raise_on_error:
            raise ProfileValidationError(diags)
        return None, diags

    try:
        raw = yaml.safe_load(p.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        diags.append(_err(rel_file, f"YAML 解析失败: {exc}"))
        if raise_on_error:
            raise ProfileValidationError(diags)
        return None, diags

    if not isinstance(raw, dict):
        diags.append(_err(rel_file, "profile.yaml 顶层必须为 YAML 映射对象"))
        if raise_on_error:
            raise ProfileValidationError(diags)
        return None, diags

    # 1. version 校验
    version = raw.get("version")
    if version != SUPPORTED_PROFILE_VERSION:
        diags.append(
            _err(
                rel_file,
                f"不支持的 profile version={version!r}（仅支持 version: {SUPPORTED_PROFILE_VERSION}）",
            )
        )

    # 2. repo 校验
    repo_raw = raw.get("repo")
    repo_cfg: RepoConfig | None = None
    if not isinstance(repo_raw, dict):
        diags.append(_err(rel_file, "缺少必填块 'repo'"))
    else:
        for req_field in ("owner", "name", "source_ref", "subscribe_ref", "raw_base"):
            if not _is_non_empty_str(repo_raw.get(req_field)):
                diags.append(_err(rel_file, f"repo.{req_field} 必须为非空字符串"))
        if not diags:
            raw_base = str(repo_raw["raw_base"]).strip()
            try:
                raw_base.format(
                    owner=str(repo_raw["owner"]).strip(),
                    name=str(repo_raw["name"]).strip(),
                    ref=str(repo_raw["subscribe_ref"]).strip(),
                )
            except (KeyError, ValueError) as exc:
                diags.append(_err(rel_file, f"repo.raw_base 模板格式非法: {exc}"))
            else:
                repo_cfg = RepoConfig(
                    owner=str(repo_raw["owner"]).strip(),
                    name=str(repo_raw["name"]).strip(),
                    source_ref=str(repo_raw["source_ref"]).strip(),
                    subscribe_ref=str(repo_raw["subscribe_ref"]).strip(),
                    raw_base=raw_base,
                )

    # 3. policies 完整性校验
    policies_raw = raw.get("policies")
    policies_map: dict[str, str] = {}
    if not isinstance(policies_raw, dict):
        diags.append(_err(rel_file, "缺少必填块 'policies'"))
    else:
        for k, v in policies_raw.items():
            if not _is_non_empty_str(k) or not _is_non_empty_str(v):
                diags.append(_err(rel_file, f"policies.{k!r} 键值必须为非空字符串"))
            else:
                policies_map[str(k).strip()] = str(v).strip()
        missing_keys = [k for k in REQUIRED_POLICY_KEYS if k not in policies_map]
        if missing_keys:
            diags.append(
                _err(
                    rel_file,
                    f"policies 缺少构建器/模板必需的逻辑策略键: {', '.join(missing_keys)}",
                )
            )

    # 4. modules 校验
    modules_raw = raw.get("modules")
    modules_map: dict[str, ModuleMeta] = {}
    if not isinstance(modules_raw, dict):
        diags.append(_err(rel_file, "缺少必填块 'modules'"))
    else:
        for mkey in REQUIRED_MODULE_KEYS:
            mval = modules_raw.get(mkey)
            if not isinstance(mval, dict):
                diags.append(_err(rel_file, f"modules 缺少必需模块配置 '{mkey}'"))
                continue
            enabled = mval.get("enabled", True)
            if not isinstance(enabled, bool):
                diags.append(_err(rel_file, f"modules.{mkey}.enabled 必须为布尔值"))
                continue
            for mf in ("name", "desc", "homepage"):
                if not _is_non_empty_str(mval.get(mf)):
                    diags.append(_err(rel_file, f"modules.{mkey}.{mf} 必须为非空字符串"))
            author = str(mval.get("author", "Custom")).strip() or "Custom"
            overrides_map: dict[str, ModuleOverrideMeta] = {}
            ov_raw = mval.get("overrides", {})
            if ov_raw is not None:
                if not isinstance(ov_raw, dict):
                    diags.append(_err(rel_file, f"modules.{mkey}.overrides 必须为映射对象"))
                else:
                    for c_id, c_ov in ov_raw.items():
                        if c_id not in RUNTIME_CLIENTS:
                            diags.append(
                                _err(
                                    rel_file,
                                    f"modules.{mkey}.overrides 包含未知客户端 '{c_id}'（合法值：{list(RUNTIME_CLIENTS)}）",
                                )
                            )
                            continue
                        if not isinstance(c_ov, dict):
                            diags.append(
                                _err(rel_file, f"modules.{mkey}.overrides.{c_id} 必须为映射对象")
                            )
                            continue
                        overrides_map[c_id] = ModuleOverrideMeta(
                            name=str(c_ov["name"]).strip() if "name" in c_ov else None,
                            desc=str(c_ov["desc"]).strip() if "desc" in c_ov else None,
                            author=str(c_ov["author"]).strip() if "author" in c_ov else None,
                        )
            modules_map[mkey] = ModuleMeta(
                key=mkey,
                enabled=enabled,
                name=str(mval.get("name", "")).strip(),
                desc=str(mval.get("desc", "")).strip(),
                author=author,
                homepage=str(mval.get("homepage", "")).strip(),
                overrides=overrides_map,
            )

    # 5. targets 合法性校验
    targets_raw = raw.get("targets")
    targets_list: list[TargetConfig] = []
    if not isinstance(targets_raw, list) or not targets_raw:
        diags.append(_err(rel_file, "targets 必须为非空列表"))
    else:
        seen_tids: set[str] = set()
        for idx, item in enumerate(targets_raw):
            if not isinstance(item, dict):
                diags.append(_err(rel_file, f"targets[{idx}] 必须为映射对象"))
                continue
            tid = item.get("id")
            label = item.get("label")
            note = item.get("import_note")
            if not _is_non_empty_str(tid):
                diags.append(_err(rel_file, f"targets[{idx}].id 必须为非空字符串"))
                continue
            tid = str(tid).strip()
            if tid not in RUNTIME_CLIENTS:
                diags.append(
                    _err(
                        rel_file,
                        f"targets[{idx}].id='{tid}' 不在受支持运行端列表中（允许：{list(RUNTIME_CLIENTS)}）",
                    )
                )
                continue
            if tid in seen_tids:
                diags.append(_err(rel_file, f"targets 中存在重复客户端 id='{tid}'"))
                continue
            seen_tids.add(tid)
            if not _is_non_empty_str(label):
                diags.append(_err(rel_file, f"targets[{idx}].label 必须为非空字符串"))
            if not _is_non_empty_str(note):
                diags.append(_err(rel_file, f"targets[{idx}].import_note 必须为非空字符串"))
            targets_list.append(
                TargetConfig(
                    id=tid,
                    label=str(label or "").strip(),
                    import_note=str(note or "").strip(),
                )
            )

    # 6. extensions 校验（若声明了附加规则文件，校验文件真实存在）
    ext_raw = raw.get("extensions", {})
    extra_direct: list[str] = []
    extra_proxy: list[str] = []
    if ext_raw is None:
        ext_raw = {}
    if not isinstance(ext_raw, dict):
        diags.append(_err(rel_file, "extensions 必须为映射对象"))
    else:
        for field_name, bucket in (
            ("extra_direct_files", extra_direct),
            ("extra_proxy_files", extra_proxy),
        ):
            files_val = ext_raw.get(field_name, [])
            if files_val is None:
                files_val = []
            if not isinstance(files_val, list):
                diags.append(_err(rel_file, f"extensions.{field_name} 必须为文件路径列表"))
                continue
            for f_item in files_val:
                if not _is_non_empty_str(f_item):
                    diags.append(_err(rel_file, f"extensions.{field_name} 中存在空路径"))
                    continue
                f_str = str(f_item).strip()
                f_path = Path(f_str)
                resolved = f_path if f_path.is_absolute() else root / f_path
                if not resolved.is_file():
                    diags.append(
                        _err(
                            rel_file,
                            f"extensions.{field_name} 引用的文件不存在: {f_str}",
                        )
                    )
                else:
                    bucket.append(f_str)

    if diags:
        if raise_on_error:
            raise ProfileValidationError(diags)
        return None, diags

    assert repo_cfg is not None
    cfg = ProfileConfig(
        version=int(version),
        path=p,
        repo=repo_cfg,
        policies=policies_map,
        modules=modules_map,
        targets=tuple(targets_list),
        extensions=ExtensionsConfig(
            extra_direct_files=tuple(extra_direct),
            extra_proxy_files=tuple(extra_proxy),
        ),
    )
    return cfg, []


def verify_fork_isolation(
    dist_dir: Path,
    default_profile: ProfileConfig,
    fork_profile: ProfileConfig,
) -> list[str]:
    """校验 Fork 渲染产物彻底脱敏：仅包含 Fork 目标标识，不含默认仓库 slug、个人非 ASCII 策略名或 U+FE0F。

    注意：使用组合串 `owner/name`（`repo.slug`）及 `github.com/<owner>/` 匹配仓库标识，
    避免当 `repo.name` 取 `"rules"` 等常见单词时对 `rules/apns.list` 或 `+rules:` 产生子串误报。
    """
    errors: list[str] = []
    if not dist_dir.is_dir():
        return [f"Fork 构建目录不存在: {dist_dir}"]

    fork_policy_values = set(fork_profile.policies.values())
    forbidden_tokens: list[str] = []
    if default_profile.repo.slug != fork_profile.repo.slug:
        forbidden_tokens.append(default_profile.repo.slug)
    if default_profile.repo.owner != fork_profile.repo.owner:
        forbidden_tokens.append(f"github.com/{default_profile.repo.owner}/")
        forbidden_tokens.append(f"githubusercontent.com/{default_profile.repo.owner}/")

    for val in default_profile.policies.values():
        if not val.isascii() and val not in fork_policy_values:
            forbidden_tokens.append(val)

    fork_apns = fork_profile.policy("apns")
    saw_fork_apns = False
    checked_files = 0

    for p in sorted(dist_dir.rglob("*")):
        if not p.is_file() or p.suffix == ".mrs":
            continue
        checked_files += 1
        text = p.read_text(encoding="utf-8", errors="ignore")
        rel = p.relative_to(dist_dir).as_posix()
        if fork_apns in text:
            saw_fork_apns = True
        if "\ufe0f" in text:
            errors.append(f"{rel} 残留隐形变体选择符 U+FE0F")
        for tok in forbidden_tokens:
            if tok in text:
                errors.append(f"{rel} 残留默认个人标识 {tok!r}")

    if checked_files == 0:
        errors.append(f"{dist_dir} 内未找到任何可扫描的文本产物")
    elif not saw_fork_apns:
        errors.append(
            f"{dist_dir} 产物中未检出 Fork 目标 APNs 策略标识 {fork_apns!r}"
        )

    return errors

