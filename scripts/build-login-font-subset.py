#!/usr/bin/env python3
"""重建登录页自托管 Noto Serif SC 子集（D57-C：品牌字形自托管，不走第三方字体）。

字符集来源（单一真相 = 登录页实际文案，不手维护字符清单）：
  - ASCII 可打印区（0x20-0x7E）：品牌拉丁名与英文文案
  - admin/src/pages/tenant-login-copy.ts 全部字符串字面量中的非 ASCII 字符
  - admin/index.html 静态壳文案中的非 ASCII 字符（与 zh copy 镜像，防御性覆盖）

用法：python3 scripts/build-login-font-subset.py <源字体路径>
输出：admin/public/fonts/noto-serif-sc-login.woff2
"""
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
COPY_TS = ROOT / "admin/src/pages/tenant-login-copy.ts"
SHELL_HTML = ROOT / "admin/index.html"
OUT = ROOT / "admin/public/fonts/noto-serif-sc-login.woff2"


def collect_text() -> str:
    chars = set(chr(c) for c in range(0x20, 0x7F))
    for path in (COPY_TS, SHELL_HTML):
        content = path.read_text(encoding="utf-8")
        for ch in content:
            if ord(ch) > 0x7F and not ch.isspace():
                chars.add(ch)
    # 品牌名随语言：zh 吉吉 / en Jiji（Latin 已由 ASCII 区覆盖，这里显式补 CJK 品牌字）
    chars.add("吉")
    return "".join(sorted(chars))


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit("usage: build-login-font-subset.py <source-font-ttf>")
    source = sys.argv[1]
    # 登录页 serif 只用 font-weight:600；变量字体先实例化为静态 wght=600，
    # 否则 variation store 随子集保留，体积放大六倍（150KiB → ~25KiB）。
    from fontTools import varLib
    from fontTools.varLib.instancer import instantiateVariableFont
    from fontTools.ttLib import TTFont as _TTFont

    font = _TTFont(source)
    if "fvar" in font:
        instantiateVariableFont(font, {"wght": 600}, inplace=True)
        static_path = "/tmp/notoserifsc-wght600.ttf"
        font.save(static_path)
        source = static_path
    text = collect_text()
    print(f"subset charset: {len(text)} chars")
    subprocess.run(
        [
            "pyftsubset", source,
            f"--text={text}",
            "--flavor=woff2",
            "--output-file=" + str(OUT),
            "--layout-features=*",
            "--no-hinting",
        ],
        check=True,
    )
    # 校验：品牌字与登录页关键文案必须全部覆盖
    from fontTools.ttLib import TTFont

    cmap = TTFont(OUT).getBestCmap()
    required = "吉身份认证一次登录畅行工作区欢迎回来Jj"
    missing = [ch for ch in required if ord(ch) not in cmap]
    if missing:
        sys.exit(f"subset missing required glyphs: {missing}")
    size_kib = OUT.stat().st_size / 1024
    print(f"ok: {OUT} ({size_kib:.1f} KiB), required glyphs covered")
    # D59-Y：体积上限断言——当前 82KiB +10% 余量。子集只覆盖品牌名与登录页固定文案用字；
    # 超限说明文案膨胀或字符集扫描范围失控，必须先裁剪而非放宽上限。
    SIZE_LIMIT_KIB = 90
    if size_kib > SIZE_LIMIT_KIB:
        sys.exit(f"subset size {size_kib:.1f} KiB exceeds limit {SIZE_LIMIT_KIB} KiB")
    # 两个切片来自同一个已审核的源字体；主字体更新时首屏子集同步生成。
    subprocess.run([sys.executable, str(ROOT / "scripts/build-login-first-font.py")], check=True)


if __name__ == "__main__":
    main()
