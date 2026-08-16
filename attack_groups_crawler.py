#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MITRE ATT&CK APT 组织威胁情报采集脚本
================================================

功能：
  1. 采集 https://attack.mitre.org/groups/<GID>/ 组织页面（仅限指定 ID 列表）；
  2. 从 <h1> 标题区提取 APT 组织名称；
  3. 从 div.description-body 提取"描述"正文（不存在时回退 #description）；
  4. 在 div#techniques-used 中定位表格，读取最后一列（表头为 "Use"）内容并合并为一段文本；
  5. 结果写入 attack_groups.csv（utf-8 编码），列为：
     序号, APT组织名称, 网址, 描述, Use用法；
  6. 对网络异常 / 结构缺失页面做异常捕获与日志记录（log.txt），不中断其他组织的采集。

依赖：
  pip install requests beautifulsoup4

用法：
  python attack_groups_crawler.py
"""

import csv
import logging
import re
import sys
import time

import requests
from bs4 import BeautifulSoup

# Windows 控制台默认 GBK，强制 stdout 使用 UTF-8 避免中文日志乱码
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

# ---------------------------------------------------------------------------
# 配置区
# ---------------------------------------------------------------------------
BASE_URL = "https://attack.mitre.org/groups/"

# 仅采集以下 ID（按需求给定顺序）
GROUP_IDS = [
    "G0050", "G0007", "G0016", "G0013", "G0064",
    "G0067", "G0087", "G1002", "G0098", "G0012",
]

HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
}

TIMEOUT = 30            # 单次请求超时（秒）
MAX_RETRIES = 3         # 单页最大重试次数
RETRY_DELAY = 2         # 重试基础等待（秒），按尝试次数递增

CSV_FILE = "attack_groups.csv"
LOG_FILE = "log.txt"

CSV_FIELDS = ["序号", "APT组织名称", "网址", "描述", "Use用法"]

# ---------------------------------------------------------------------------
# 日志：同时写入 log.txt 与控制台
# ---------------------------------------------------------------------------
logger = logging.getLogger("attack_crawler")
logger.setLevel(logging.INFO)
_fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s")

_file_handler = logging.FileHandler(LOG_FILE, mode="w", encoding="utf-8")
_file_handler.setFormatter(_fmt)
logger.addHandler(_file_handler)

_stream_handler = logging.StreamHandler(sys.stdout)
_stream_handler.setFormatter(_fmt)
logger.addHandler(_stream_handler)


# ---------------------------------------------------------------------------
# 工具函数
# ---------------------------------------------------------------------------
def clean_text(text: str) -> str:
    """压缩空白字符（换行/制表/连续空格 -> 单个空格），返回干净的单行文本。"""
    return re.sub(r"\s+", " ", (text or "")).strip()


def fetch_html(url: str):
    """带重试的页面抓取；全部失败时返回 None。"""
    for attempt in range(1, MAX_RETRIES + 1):
        try:
            resp = requests.get(url, headers=HEADERS, timeout=TIMEOUT)
            resp.raise_for_status()
            return resp.text
        except requests.RequestException as exc:
            logger.warning("[%s] 第 %d/%d 次请求失败: %s",
                           url, attempt, MAX_RETRIES, exc)
            if attempt < MAX_RETRIES:
                time.sleep(RETRY_DELAY * attempt)
    logger.error("[%s] 请求最终失败，该组织数据置空", url)
    return None


def extract_name(soup: BeautifulSoup) -> str:
    """从 <h1> 标题区获取 APT 组织名称。"""
    h1 = soup.find("h1")
    if h1 is None:
        return ""
    return clean_text(h1.get_text(" ", strip=True))


def extract_description(soup: BeautifulSoup) -> str:
    """提取描述正文：优先 div.description-body，回退 #description。"""
    node = soup.select_one("div.description-body")
    if node is None:
        node = soup.select_one("#description")
    if node is None:
        return ""
    return clean_text(node.get_text(" ", strip=True))


def extract_uses(soup: BeautifulSoup) -> str:
    """定位 Techniques Used 表格，读取 'Use' 列（最后一列）并合并为一段文本。

    表格定位策略（兼容官网新旧结构）：
      1) div#techniques-used 内的表格（旧版结构）；
      2) table.techniques-used（当前官网结构，位于 h2#techniques 之后）；
      3) h2#techniques 标题之后的第一个表格。

    列定位：Use 始终是数据行的最后一列
      （旧结构 ID/Name/Use；新结构 Domain/ID/子ID/Name/Use 亦如此，
       表头 ID 带 colspan=2 而数据行拆成两个 td，按表头索引会错位，
       故统一按"最后一列"取值）。
    """
    # 1) 旧结构：div#techniques-used 内的表格
    container = soup.select_one("#techniques-used")
    table = container.find("table") if container is not None else None

    # 2) 当前官网结构：带 techniques-used 类的表格
    if table is None:
        table = soup.select_one("table.techniques-used")

    # 3) 兜底：h2#techniques 标题之后的第一个表格
    if table is None:
        heading = soup.select_one("#techniques")
        if heading is not None:
            table = heading.find_next("table")

    if table is None:
        return ""

    uses = []
    for row in table.find_all("tr"):
        cells = row.find_all("td")
        if not cells:  # 跳过表头行（th）与空行
            continue
        text = clean_text(cells[-1].get_text(" ", strip=True))
        if text:
            uses.append(text)

    return " ".join(uses)


def parse_group_page(html: str) -> dict:
    """解析单个组织页，返回 {name, description, use}。"""
    soup = BeautifulSoup(html, "html.parser")
    return {
        "name": extract_name(soup),
        "description": extract_description(soup),
        "use": extract_uses(soup),
    }


# ---------------------------------------------------------------------------
# 主流程
# ---------------------------------------------------------------------------
def main() -> None:
    logger.info("==== 开始采集 %d 个 MITRE ATT&CK 组织 ====", len(GROUP_IDS))

    rows = []
    for index, gid in enumerate(GROUP_IDS, start=1):
        url = BASE_URL + gid + "/"
        logger.info("[%d/%d] 正在采集 %s", index, len(GROUP_IDS), url)

        # 每条记录对应一个 APT 组织；网络/解析失败时保留占位行，保证数据完整
        record = {"序号": index, "APT组织名称": "", "网址": url, "描述": "", "Use用法": ""}
        try:
            html = fetch_html(url)
            if html is None:
                record["APT组织名称"] = "(采集失败: %s)" % gid
                rows.append(record)
                continue

            data = parse_group_page(html)
            if not data["name"]:
                logger.warning("[%s] 页面缺少 <h1>，网页结构可能已变更", url)
            if not data["description"]:
                logger.warning("[%s] 未找到描述区块 (div.description-body / #description)", url)
            if not data["use"]:
                logger.warning("[%s] 未定位到 Techniques Used 表格或 Use 列为空", url)

            record.update({
                "APT组织名称": data["name"],
                "描述": data["description"],
                "Use用法": data["use"],
            })
            rows.append(record)
            logger.info("[%s] 完成: %s（描述 %d 字符, Use %d 字符）",
                        url, data["name"], len(data["description"]), len(data["use"]))
        except Exception as exc:  # 兜底：任何解析异常都不中断整体采集
            logger.exception("[%s] 解析异常: %s", url, exc)
            record["APT组织名称"] = "(解析失败: %s)" % gid
            rows.append(record)

    # 写出 CSV（utf-8 编码，newline="" 避免 Windows 下出现空行）
    with open(CSV_FILE, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_FIELDS)
        writer.writeheader()
        writer.writerows(rows)

    logger.info("==== 采集结束：共 %d 条记录，已写入 %s（%s） ====",
                len(rows), CSV_FILE, LOG_FILE)


if __name__ == "__main__":
    main()
