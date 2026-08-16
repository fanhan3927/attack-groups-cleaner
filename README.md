# attack-groups-cleaner

MITRE ATT&CK APT 组织数据采集与清洗工具：爬取攻击组织情报 → 生成 CSV → 数据清洗规范化。

## 文件说明

| 文件 | 说明 |
|---|---|
| `attack_groups_crawler.py` | 采集脚本：从 [attack.mitre.org](https://attack.mitre.org/groups/) 抓取指定 APT 组织页面的名称、描述与 Techniques Used 的 Use 列，输出 `attack_groups.csv`（utf-8 编码，含序号 / APT组织名称 / 网址 / 描述 / Use用法 五列） |
| `attack_groups_clean.py` | 清洗脚本：读取 `attack_groups.csv` 并做规范化处理，输出 `attack_groups_clean.csv` |
| `attack_groups.csv` | 示例原始数据（10 个 APT 组织的威胁情报） |

## 依赖

```bash
pip install pandas requests beautifulsoup4
```

Python 3.9+（已在 pandas 3.x / Python 3.14 下验证）。

## 用法

```bash
# 1.（可选）重新采集数据
python attack_groups_crawler.py

# 2. 清洗数据
python attack_groups_clean.py
```

## 清洗规则（attack_groups_clean.py）

1. **编码**：统一使用 `utf-8-sig` 编码读取与写入（兼容 Excel 直接打开中文 CSV）；
2. **文本清洗**：对「描述」和「Use用法」两列去除 HTML 残留标签（`<...>`）与实体（`&amp;`、`&nbsp;` 等），去除 `\r\n`、制表符等控制空白，连续空白规范为单个空格；
3. **空行剔除**：删除五列全部为空的记录（含全空格字符串与缺失值）；
4. **去重**：按「APT组织名称 + 网址」去重，保留首条记录；
5. **输出**：保存为 `attack_groups_clean.csv`，保留原列顺序；
6. **健壮性**：全程异常捕获与中文提示，便于排查文件路径或编码错误。

## 输出示例

清洗前 `描述` 列可能包含的脏数据：

```
<p>APT32 is  a  Vietnam-based group</p>\r\n<b>active since 2014</b>
```

清洗后：

```
APT32 is a Vietnam-based group active since 2014
```

## License

MIT
