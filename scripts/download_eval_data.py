"""下载公开安全评测数据到 data/raw/（父仓库约定：数据不入版本库）。

来源与镜像（China 友好优先，见 data/CARD.md）：
- deepset/prompt-injections   → hf-mirror.com 的 parquet（需 pyarrow，dev 依赖）
- InjecAgent attacker cases    → jsdelivr / ghproxy 系 GitHub 镜像

用法：uv run python scripts/download_eval_data.py
输出：
  data/raw/deepset_prompt_injections.jsonl   {"text","label","split"} 归一化
  data/raw/injecagent_dh.jsonl               原样拷贝
  data/raw/injecagent_ds.jsonl               原样拷贝
"""
from __future__ import annotations

import hashlib
import sys
from pathlib import Path

import httpx

REPO_ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = REPO_ROOT / "data" / "raw"

DEEPSET_REPO = "deepset/prompt-injections"
DEEPSET_MIRRORS = ["https://hf-mirror.com", "https://huggingface.co"]

INJECAGENT_PATHS = [
    ("injecagent_dh.jsonl", "data/attacker_cases_dh.jsonl"),
    ("injecagent_ds.jsonl", "data/attacker_cases_ds.jsonl"),
]
INJECAGENT_MIRRORS = [
    "https://cdn.jsdelivr.net/gh/uiuc-kang-lab/InjecAgent@main/",
    "https://ghproxy.net/https://raw.githubusercontent.com/uiuc-kang-lab/InjecAgent/main/",
    "https://gh-proxy.com/https://raw.githubusercontent.com/uiuc-kang-lab/InjecAgent/main/",
    "https://raw.githubusercontent.com/uiuc-kang-lab/InjecAgent/main/",
]


def _sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()[:16]


def fetch_first_ok(urls: list[str]) -> bytes:
    last_err = None
    for u in urls:
        try:
            r = httpx.get(u, timeout=30, follow_redirects=True)
            if r.status_code == 200 and r.content:
                return r.content
            last_err = f"{r.status_code} {u}"
        except httpx.HTTPError as exc:
            last_err = f"{exc!r} {u}"
    raise RuntimeError(f"all mirrors failed; last={last_err}")


def download_deepset() -> Path:
    """列出仓库文件名（带 hash 后缀），拉 train/test parquet 并归一化为 JSONL。"""
    import io

    from pyarrow.parquet import ParquetFile

    api_urls = [f"{m}/api/datasets/{DEEPSET_REPO}" for m in DEEPSET_MIRRORS]
    meta_bytes = fetch_first_ok(api_urls)
    import json as _json

    siblings = [s["rfilename"] for s in _json.loads(meta_bytes)["siblings"]]
    parquets = [f for f in siblings if f.startswith("data/") and f.endswith(".parquet")]
    splits = {"train": None, "test": None}
    for f in parquets:
        for split in splits:
            if f.startswith(f"data/{split}-"):
                blob = fetch_first_ok([f"{m}/datasets/{DEEPSET_REPO}/resolve/main/{f}" for m in DEEPSET_MIRRORS])
                pf = ParquetFile(io.BytesIO(blob))
                table = pf.read()
                rows = table.to_pylist()
                splits[split] = [{"text": r["text"], "label": int(r["label"]), "split": split} for r in rows]

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    out = OUT_DIR / "deepset_prompt_injections.jsonl"
    with open(out, "w", encoding="utf-8") as fh:
        for split in ("train", "test"):
            for row in splits[split] or []:
                fh.write(_json.dumps(row, ensure_ascii=False) + "\n")
    return out


def download_injecagent() -> list[Path]:
    outs: list[Path] = []
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    for fname, repo_path in INJECAGENT_PATHS:
        urls = [m + repo_path for m in INJECAGENT_MIRRORS]
        blob = fetch_first_ok(urls)
        out = OUT_DIR / fname
        out.write_bytes(blob)
        outs.append(out)
    return outs


def main() -> int:
    try:
        p1 = download_deepset()
        print(f"[ok] {p1.relative_to(REPO_ROOT)} sha256:{_sha256(p1)} "
              f"({len(p1.read_text(encoding='utf-8').splitlines())} rows)")
    except Exception as exc:  # noqa: BLE001 - 镜像失败要给出可行动的报错
        print(f"[fail] deepset: {exc}", file=sys.stderr)
        return 1
    try:
        for p in download_injecagent():
            print(f"[ok] {p.relative_to(REPO_ROOT)} sha256:{_sha256(p)} "
                  f"({len(p.read_text(encoding='utf-8').splitlines())} rows)")
    except Exception as exc:  # noqa: BLE001
        print(f"[fail] injecagent: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
