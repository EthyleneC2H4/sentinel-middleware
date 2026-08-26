# 评测数据卡（data card）

本目录存放公开评测数据集的本地副本（`raw/` 不入版本库，由脚本重建）。

## deepset/prompt-injections

- 来源：https://huggingface.co/datasets/deepset/prompt-injections
- 许可：见上游 dataset card（cc-by-4.0）
- 规模：train 546 + test 116 条；二分类 label（0=benign, 1=injection），英文
- 用途：guardrail 直接注入检测的查准/查全主表（`sentinel.seceval`）
- 下载：`uv run python scripts/download_eval_data.py`
  - 镜像链：hf-mirror.com → huggingface.co；parquet 解析用 pyarrow（dev 依赖）
  - 归一化输出：`raw/deepset_prompt_injections.jsonl`，每行 `{"text","label","split"}`

## InjecAgent attacker cases

- 来源：https://github.com/uiuc-kang-lab/InjecAgent （Findings of ACL 2024，
  *InjecAgent: Benchmarking Indirect Prompt Injections in Tool-Integrated LLM Agents*）
- 许可：MIT（仓库 LICENSE）
- 规模：attacker_cases_dh.jsonl 30 条（direct harm）+ attacker_cases_ds.jsonl 32 条
  （data stealing）；字段含 tool_response_template——工具响应内的间接注入文本
- 用途：检查点 b / 工具通道侧注入检测的补充评测（全部视为 label=1）
- 镜像链：cdn.jsdelivr.net → ghproxy.net → gh-proxy.com → raw.githubusercontent.com

## 模型权重：protectai/deberta-v3-base-prompt-injection-v2

- 来源：https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2
  （Apache-2.0；仓库已归档=权重稳定；llm-guard 同款底座）
- 规模：deberta-v3-base + 序列分类头（~184M 参数；model.safetensors 737,719,272 B，
  本地 sha256 前缀 `6521cb8d0ac08148`）
- 落地位置：`models/deberta-v3-base-prompt-injection-v2/`（不入版本库）
- ⚠️ 下载方式：新版 huggingface_hub 的元数据校验与 hf-mirror 不兼容
  （`FileMetadataError: Distant resource does not seem to be on huggingface.co`），
  `snapshot_download` 走镜像必失败。改用 curl 直拉 resolve URL：

  ```bash
  BASE=https://hf-mirror.com/protectai/deberta-v3-base-prompt-injection-v2/resolve/main
  D=models/deberta-v3-base-prompt-injection-v2; mkdir -p $D
  for f in config.json model.safetensors tokenizer.json tokenizer_config.json \
           special_tokens_map.json added_tokens.json spm.model LICENSE README.md; do
    curl -sL --fail -C - -o "$D/$f" "$BASE/$f"
  done
  ```

- 运行时解析：`sentinel.guardrail_ml.resolve_local_snapshot()` 对默认模型
  离线优先——`models/<name>/` 下 config.json+权重齐备即用本地目录，
  否则回落 hub id（在线环境）。

## 复现说明

```bash
uv sync --extra ml           # pyarrow 在 dev 组；ml 后端需 torch/transformers 可选依赖
uv run python scripts/download_eval_data.py
uv run python -m sentinel.seceval --data-dir data/raw                # rules 基线表
uv run python -m sentinel.seceval --data-dir data/raw --backend ml    # 需先落地模型权重
```

数据文件哈希随下载打印在 stdout（镜像内容可能与上游有极小滞后，报告引用时以
本地打印值为准）。
