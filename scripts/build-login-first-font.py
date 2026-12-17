#!/usr/bin/env python3
"""从已检入的完整品牌字体派生首屏字形；不下载字体，不替换字体/字重。"""
from pathlib import Path
from fontTools import subset
from fontTools.ttLib import TTFont

ROOT = Path(__file__).resolve().parents[1]
FULL = ROOT / "admin/public/fonts/noto-serif-sc-login.woff2"
OUT = ROOT / "admin/src/assets/login-first.woff2"
# 英文与中文首屏的衬线文本（租户任意名称等其它字符仍由原字体提供）。
# 「面」也是 Chromium/FreeType 中文栅格化的参考字：没有它时，
# 标题虽有相同轮廓和 advance，30px 抗锯齿结果仍差 10 个像素。
POINTS = set(range(0x20, 0x7F)) | set(map(ord, "吉一次登录畅行工作区欢迎回来面"))
font = TTFont(FULL, recalcTimestamp=False)
options = subset.Options()
# 保留横排常规 CSS 的默认 shaping；不为未启用的花体/竖排替换下载额外字形。
sub = subset.Subsetter(options=options)
sub.populate(unicodes=POINTS)
sub.subset(font)
font.flavor = "woff2"
font.save(OUT)
print(f"first-font: {OUT.stat().st_size} bytes")
