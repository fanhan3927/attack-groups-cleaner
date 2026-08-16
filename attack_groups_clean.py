#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
attack_groups 数据预处理脚本
================================================

功能：
  1. 读取当前目录 attack_groups.csv（utf-8-sig 编码），列：序号, APT组织名称, 网址, 描述, Use用法；
  2. 对「描述」和「Use用法」两列做文本清洗：
       - 去除 HTML 残留标签（<xxx> 及实体如 &amp;、&nbsp;）；
       - 去除 \r、\n、\t 等控制空白，将连续空白规范为单个空格；
  3. 删除 5 列全部为空的记录（含全空格字符串）；
  4. 按「APT组织名称 + 网址」去重，保留首条记录；
  5. 结果保存为 attack_groups_clean.csv（utf-8-sig 编码），保留原列顺序；
  6. 全程异常捕获 + 中文打印提示，便于排查文件路径或编码错误。

依赖：pandas（pip install pandas）

用法：
  python attack_groups_clean.py
"""

import html
import re
import sys

import pandas as pd

# 列名容错匹配：优先精确列名，其次按关键词模糊匹配
COLUMNS = {
    "name": "APT组织名称",
    "url": "网址",
    "desc": "描述",     # 关键词：含“描述”
    "use": "Use用法",   # 关键词：含 “use”（不区分大小写）
}
TEXT_COLUMNS = ["描述", "Use用法"]  # 需要文本清洗的列

INPUT_FILE = "attack_groups.csv"
OUTPUT_FILE = "attack_groups_clean.csv"


def setup_console_encoding() -> None:
    """Windows 控制台默认 GBK，强制 stdout/stderr 使用 UTF-8，避免中文提示乱码。"""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def clean_text(value) -> str:
    """清洗单个文本值：

    1) 空值（NaN/None）-> 空字符串；
    2) 去除 HTML 残留标签（<...>），用空格替代避免相邻词粘连；
    3) 反转义 HTML 实体（&amp; -> & 等）；
    4) 去除 \r\n、制表符等控制空白；
    5) 连续空白规范为单个空格并去首尾。
    """
    if value is None:
        return ""
    if isinstance(value, float) and pd.isna(value):
        return ""

    text = str(value)

    # 1) HTML 残留标签：<xxx> / </xxx> / <xxx .../> 等（按需替换为空格）
    text = re.sub(r"<[^>]*>", " ", text)
    # 2) HTML 实体反转义
    text = html.unescape(text)
    # 3) 换行/回车/制表符等控制空白统一转为空格
    text = re.sub(r"[\r\n\t\f\v]", " ", text)
    # 4) 连续空白（含全角空格、NBSP）规范为单个空格，并去除首尾空白
    text = re.sub(r"\s+", " ", text).strip()

    return text


def resolve_columns(df: pd.DataFrame) -> None:
    """按精确名或关键词定位 描述 / Use用法 两列；找不到时给出明确报错。

    修改全局 TEXT_COLUMNS 为实际匹配到的列名。
    """
    global TEXT_COLUMNS
    actual = []
    for target in TEXT_COLUMNS:
        if target in df.columns:
            actual.append(target)
            continue
        # 关键词模糊匹配（描述：含“描述”；Use：含 “use” 不区分大小写）
        keyword = "描述" if "描述" in target else "use"
        matches = [c for c in df.columns if keyword.lower() in str(c).lower()]
        if matches:
            actual.append(matches[0])
            print(f"[提示] 未找到列「{target}」，已按关键词匹配到「{matches[0]}」。")
        else:
            raise ValueError(
                f"无法定位文本清洗列「{target}」。实际列名为：{list(df.columns)}"
            )
    TEXT_COLUMNS = actual


def main() -> None:
    setup_console_encoding()
    print(f"==== 开始清洗：{INPUT_FILE} ====")

    # ------------------------------------------------------------------ 读取
    try:
        df = pd.read_csv(INPUT_FILE, encoding="utf-8-sig", dtype=str)
    except FileNotFoundError:
        print(f"[错误] 未找到文件「{INPUT_FILE}」，请确认脚本与 CSV 在同一目录。")
        sys.exit(1)
    except UnicodeDecodeError as exc:
        print(f"[错误] 文件编码不是 utf-8(-sig)，解码失败：{exc}")
        print("[提示] 可尝试将 read_csv 的 encoding 改为 'gbk' 或 'utf-8' 后排查。")
        sys.exit(1)
    except pd.errors.ParserError as exc:
        print(f"[错误] CSV 解析失败（分隔符/引号问题）：{exc}")
        sys.exit(1)
    except Exception as exc:
        print(f"[错误] 读取文件时发生未知异常：{exc!r}")
        sys.exit(1)

    if df.empty:
        print("[警告] 输入文件没有任何数据行，直接写出空结果。")
        df.to_csv(OUTPUT_FILE, index=False, encoding="utf-8-sig")
        print(f"==== 完成：已生成空文件 {OUTPUT_FILE} ====")
        return

    print(f"[信息] 读取成功：{len(df)} 行 × {len(df.columns)} 列")
    print(f"[信息] 列名：{list(df.columns)}")
    raw_count = len(df)

    # ------------------------------------------------------------------ 清洗
    try:
        resolve_columns(df)
        for col in TEXT_COLUMNS:
            df[col] = df[col].map(clean_text)
    except Exception as exc:
        print(f"[错误] 文本清洗失败：{exc!r}")
        sys.exit(1)

    # ------------------------------ 删除 5 列全部为空的记录
    all_cols = list(df.columns)
    # pd.isna 同时覆盖 None / NaN / pd.NA（pandas 2.0+ 默认缺失值）/ NaT
    empty_mask = df[all_cols].apply(
        lambda row: all(pd.isna(v) or str(v).strip() == "" for v in row),
        axis=1,
    )
    empty_count = int(empty_mask.sum())
    df = df[~empty_mask]
    if empty_count:
        print(f"[信息] 删除 5 列全部为空的记录：{empty_count} 条。")

    # ------------------------------ 按 APT组织名称 + 网址 去重，保留首条
    try:
        dup_count = int(df.duplicated(subset=[COLUMNS["name"], COLUMNS["url"]], keep="first").sum())
        df = df.drop_duplicates(subset=[COLUMNS["name"], COLUMNS["url"]], keep="first")
        if dup_count:
            print(f"[信息] 按「{COLUMNS['name']} + {COLUMNS['url']}」去重：删除 {dup_count} 条重复记录。")
    except KeyError as exc:
        print(f"[错误] 去重所需的列不存在：{exc}")
        print(f"[提示] 实际列名为：{list(df.columns)}")
        sys.exit(1)

    # ------------------------------------------------------------------ 写出
    try:
        df.to_csv(OUTPUT_FILE, index=False, encoding="utf-8-sig")
    except OSError as exc:
        print(f"[错误] 无法写入「{OUTPUT_FILE}」（可能被占用或无权限）：{exc}")
        sys.exit(1)
    except Exception as exc:
        print(f"[错误] 写出文件时发生未知异常：{exc!r}")
        sys.exit(1)

    # ------------------------------------------------------------------ 汇总
    print(f"==== 清洗完成：{OUTPUT_FILE} ====")
    print(f"  原始记录数  ：{raw_count}")
    print(f"  删除空记录数：{empty_count}")
    print(f"  删除重复数  ：{dup_count}")
    print(f"  保留记录数  ：{len(df)}")
    print(f"  列顺序      ：{list(df.columns)}")


if __name__ == "__main__":
    main()
