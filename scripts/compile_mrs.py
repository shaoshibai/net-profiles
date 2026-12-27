#!/usr/bin/env python3
"""调用官方 mihomo convert-ruleset 将 .mrs-src 下的 *-domain.txt / *-ipcidr.txt 编译为二进制 .mrs 规则集。"""

from __future__ import annotations

import argparse
from pathlib import Path
import shutil
import subprocess
import sys

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from build_modules import ROOT, finalize_manifest  # noqa: E402


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="使用官方 mihomo 二进制编译 domain / ipcidr 二进制 .mrs 规则集"
    )
    parser.add_argument(
        "--src-dir",
        type=Path,
        required=True,
        help="包含 *-domain.txt / *-ipcidr.txt 的中间源目录（如 dist/.mrs-src）",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        required=True,
        help="输出 .mrs 二进制目录（如 dist/mrs）",
    )
    parser.add_argument(
        "--mihomo-bin",
        default="mihomo",
        help="mihomo 可执行文件路径（默认在 PATH 中查找 mihomo）",
    )
    parser.add_argument(
        "--dist-dir",
        type=Path,
        default=None,
        help="若指定，则在编译完成后刷新 <dist-dir>/manifest.json 写入 .mrs 字节大小与 sha256",
    )
    return parser.parse_args(argv)


def _resolve_path(p: Path) -> Path:
    return p if p.is_absolute() else ROOT / p


def compile_mrs_directory(
    src_dir: Path,
    out_dir: Path,
    mihomo_bin: str,
) -> list[Path]:
    resolved_bin = shutil.which(mihomo_bin) or (
        mihomo_bin if Path(mihomo_bin).is_file() else None
    )
    if not resolved_bin:
        raise FileNotFoundError(f"未找到可执行 mihomo 二进制: {mihomo_bin}")

    if not src_dir.is_dir():
        raise FileNotFoundError(f"未找到 .mrs 中间源目录: {src_dir}")

    out_dir.mkdir(parents=True, exist_ok=True)
    txt_files = sorted(src_dir.glob("*.txt"))
    if not txt_files:
        print(f"WARN: {src_dir} 中没有任何待编译的 .txt 文件，跳过 .mrs 编译")
        return []

    compiled: list[Path] = []
    for txt_path in txt_files:
        stem = txt_path.stem
        if stem.endswith("-domain"):
            behavior = "domain"
        elif stem.endswith("-ipcidr"):
            behavior = "ipcidr"
        else:
            raise ValueError(
                f"无法根据文件名识别 behavior（需以 -domain.txt 或 -ipcidr.txt 结尾）: {txt_path.name}"
            )

        out_path = out_dir / f"{stem}.mrs"
        cmd = [
            resolved_bin,
            "convert-ruleset",
            behavior,
            "text",
            str(txt_path),
            str(out_path),
        ]
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout).strip()
            raise RuntimeError(
                f"编译 {txt_path.name} 失败 (exit={proc.returncode}): {detail}"
            )
        if not out_path.exists() or out_path.stat().st_size == 0:
            raise RuntimeError(f"编译产物为空或缺失: {out_path}")

        size = out_path.stat().st_size
        print(f"MRS built: {out_path.name} ({behavior}, {size} bytes)")
        compiled.append(out_path)

    return compiled


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    src_dir = _resolve_path(args.src_dir)
    out_dir = _resolve_path(args.out_dir)

    compiled = compile_mrs_directory(src_dir, out_dir, args.mihomo_bin)
    print(f"Compiled {len(compiled)} .mrs ruleset(s) -> {out_dir}")

    if args.dist_dir is not None:
        dist_dir = _resolve_path(args.dist_dir)
        meta_path = src_dir / "meta.json"
        finalize_manifest(
            dist_dir, mrs_meta_path=meta_path if meta_path.exists() else None
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
