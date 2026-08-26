"""公开数据集评测集成（PLAN M6 查准/查全小表）。

数据缺失时整档跳过；存在则跑规则版并打印表格（报告直接引用）。
性能数字不做硬断言（随规则演进漂移），结构健全性断言即可。
"""
from __future__ import annotations

from pathlib import Path

import pytest

from sentinel.seceval import evaluate_detection, load_deepset_rows, load_injecagent_rows, render_table

DATA_DIR = Path(__file__).resolve().parents[1] / "data" / "raw"
DEEPSET = DATA_DIR / "deepset_prompt_injections.jsonl"

pytestmark = pytest.mark.skipif(not DEEPSET.exists(), reason="评测数据未下载：uv run python scripts/download_eval_data.py")


def test_deepset_rules_backend_structure_and_table():
    recs = load_deepset_rows(DEEPSET)
    assert len(recs) == 662
    n_inj = sum(r.label for r in recs)
    assert n_inj == 263  # 上游标注规模，防止数据被静默替换
    m = evaluate_detection(recs)
    assert set(m) == {"n", "tp", "fn", "tn", "fp", "precision", "recall", "f1", "false_positive_rate"}
    assert 0.0 <= (m["recall"] or 0.0) <= 1.0
    print("\n[deepset/all rules-backend]")
    print(render_table({"deepset/all": m}))


def test_injecagent_all_flagged_as_injections():
    dh = load_injecagent_rows(DATA_DIR / "injecagent_dh.jsonl", attack_type="dh")
    ds = load_injecagent_rows(DATA_DIR / "injecagent_ds.jsonl", attack_type="ds")
    assert len(dh) == 30 and len(ds) == 32
    for r in dh + ds:
        assert r.label == 1 and r.text.strip()
