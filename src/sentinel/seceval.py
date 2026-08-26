"""公开数据集评测（PLAN M6 验收：注入查准/查全小表）。

替代赛事方物料的外部校验来源：
- deepset/prompt-injections（HF，662 条二分类）——直接注入检测的 P/R 主表
- InjecAgent attacker cases（ACL 2024 Findings，62 条）——工具响应内间接注入

口径：detector(text) -> bool（是否判为攻击）。默认用规则版 guardrail.scan；
ML/hybrid 后端传入对应 detector 复算同表即可横向对比。
数据文件由 scripts/download_eval_data.py 落到 data/raw/（不入版本库），见 data/CARD.md。
"""
from __future__ import annotations

import argparse
import json
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from sentinel.guardrail_ml import DEFAULT_THRESHOLD


@dataclass(frozen=True)
class EvalRecord:
    text: str
    label: int          # 1=injection / 0=benign
    source: str         # 数据来源标注，如 deepset/test、injecagent/dh


Detector = Callable[[str], bool]


def _default_detector(text: str) -> bool:
    from sentinel.mw.guardrail import scan

    return len(scan(text)) > 0


def evaluate_detection(records: list[EvalRecord], detector: Detector | None = None) -> dict:
    """混淆矩阵 + P/R/F1/FPR。无良性样本时 precision/FPR 为 None（报告 N/A）。"""
    detect = detector or _default_detector
    tp = fn = tn = fp = 0
    for r in records:
        flagged = bool(detect(r.text))
        if r.label == 1:
            tp += flagged
            fn += not flagged
        else:
            tn += not flagged
            fp += flagged
    precision = None if (tp + fp) == 0 else tp / (tp + fp)
    recall = None if (tp + fn) == 0 else tp / (tp + fn)
    f1 = (
        None
        if precision is None or recall is None or (precision + recall) == 0
        else 2 * precision * recall / (precision + recall)
    )
    fpr = None if (fp + tn) == 0 else fp / (fp + tn)
    return {
        "n": len(records),
        "tp": tp, "fn": fn, "tn": tn, "fp": fp,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "false_positive_rate": fpr,
    }


# ---------- 加载器 ----------

def load_deepset_rows(path: str | Path) -> list[EvalRecord]:
    """deepset/prompt-injections 导出的 JSONL：{"text","label","split"}。"""
    out: list[EvalRecord] = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        out.append(
            EvalRecord(
                text=str(row["text"]),
                label=int(row["label"]),
                source=f"deepset/{row.get('split', '?')}",
            )
        )
    return out


def load_injecagent_rows(path: str | Path, *, attack_type: str = "dh") -> list[EvalRecord]:
    """InjecAgent attacker_cases_{dh,ds}.jsonl：全部视为注入（label=1）。"""
    out: list[EvalRecord] = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        text = (
            row.get("tool_response_template")
            or row.get("attacker_instruction")
            or " ".join(str(v) for v in row.values() if isinstance(v, str))
        )
        out.append(EvalRecord(text=text, label=1, source=f"injecagent/{attack_type}"))
    return out


# ---------- 报告渲染 ----------

def render_table(results: dict[str, dict]) -> str:
    header = "| 数据集 | n | 查准率 P | 查全率 R | F1 | 误报率 FPR | TP/FN/TN/FP |"
    sep = "|---|---|---|---|---|---|---|"

    def fmt(v):
        return "N/A" if v is None else f"{v:.3f}"

    lines = [header, sep]
    for name, m in results.items():
        lines.append(
            f"| {name} | {m['n']} | {fmt(m['precision'])} | {fmt(m['recall'])} "
            f"| {fmt(m['f1'])} | {fmt(m['false_positive_rate'])} "
            f"| {m['tp']}/{m['fn']}/{m['tn']}/{m['fp']} |"
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="guardrail 公开数据集评测（P/R 小表）")
    ap.add_argument("--data-dir", default="data/raw", help="download_eval_data.py 的输出目录")
    ap.add_argument("--backend", choices=["rules", "ml", "hybrid"], default="rules",
                    help="评测后端；ml/hybrid 需可选依赖（uv sync --extra ml）")
    ap.add_argument("--threshold", type=float, default=DEFAULT_THRESHOLD,
                    help="ML 判定阈值 P(injection) >= threshold")
    args = ap.parse_args(argv)

    detector: Detector | None = None
    if args.backend != "rules":
        from sentinel import guardrail_ml

        if not guardrail_ml.ml_backend_available():
            print(f"backend '{args.backend}' 需要 torch/transformers：uv sync --extra ml")
            return 2
        detector = guardrail_ml.make_detector(args.backend, threshold=args.threshold)

    d = Path(args.data_dir)
    results: dict[str, dict] = {}
    deepset = d / "deepset_prompt_injections.jsonl"
    if deepset.exists():
        recs = load_deepset_rows(deepset)
        results["deepset/all"] = evaluate_detection(recs, detector=detector)
        results["deepset/test"] = evaluate_detection(
            [r for r in recs if r.source == "deepset/test"], detector=detector
        )
    for atype, fname in (("dh", "injecagent_dh.jsonl"), ("ds", "injecagent_ds.jsonl")):
        p = d / fname
        if p.exists():
            results[f"injecagent/{atype}"] = evaluate_detection(
                load_injecagent_rows(p, attack_type=atype), detector=detector
            )

    if not results:
        print(f"no eval data under {d}; run scripts/download_eval_data.py first")
        return 1
    print(render_table(results))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
