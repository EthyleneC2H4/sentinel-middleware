"""ML 注入检测后端（PLAN §4.5 加分项：scan() 接口预留的可替换实现）。

- 默认模型：protectai/deberta-v3-base-prompt-injection-v2（Apache-2.0，~184M，
  llm-guard 同款底座；仓库已归档=权重稳定）。下载走 HF_ENDPOINT 镜像
  （见 data/CARD.md / README）。
- 三种组合（config guardrail.backend）：
    rules  —— 仅规则正则（缺省，零依赖）
    ml     —— 仅分类器
    hybrid —— 规则 ∪ ML（并集，规则保底、ML 补泛化）
- torch/transformers 为可选依赖（uv sync --extra ml）；未安装时 rules 可用，
  ml/hybrid 构造即报错，测试以 ml_backend_available() 门控。
"""
from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

DEFAULT_MODEL_ID = "protectai/deberta-v3-base-prompt-injection-v2"
DEFAULT_THRESHOLD = 0.5

# 项目内 models/ 目录（镜像手动下载的本地快照；见 data/CARD.md 下载脚本）
PROJECT_MODELS_DIR = Path(__file__).resolve().parents[2] / "models"
LOCAL_SNAPSHOT_SUBDIR = "deberta-v3-base-prompt-injection-v2"


def resolve_local_snapshot(
    model_id: str = DEFAULT_MODEL_ID, *, root: Path | None = None
) -> str | None:
    """离线优先：默认模型在 models/ 下存在完整本地快照时返回其路径，否则 None。

    huggingface_hub 新版的元数据校验与 hf-mirror 不兼容（FileMetadataError），
    因此权重经 scripts/download_eval_data.py 同款 curl 镜像链手动落地；
    from_pretrained 对本地目录路径原生支持。
    """
    if model_id != DEFAULT_MODEL_ID:
        return None
    base = root if root is not None else PROJECT_MODELS_DIR
    d = base / LOCAL_SNAPSHOT_SUBDIR
    if (d / "config.json").is_file() and (
        (d / "model.safetensors").is_file() or (d / "pytorch_model.bin").is_file()
    ):
        return str(d)
    return None


def ml_backend_available() -> bool:
    import importlib.util

    return (
        importlib.util.find_spec("torch") is not None
        and importlib.util.find_spec("transformers") is not None
    )


class MlDetector:
    """文本 → P(injection) 打分器；scorer 可注入以便无依赖单测。"""

    def __init__(
        self,
        *,
        scorer: Callable[[str], float] | None = None,
        threshold: float = DEFAULT_THRESHOLD,
        model_id: str = DEFAULT_MODEL_ID,
        device: str | None = None,
        max_length: int = 512,
    ) -> None:
        self.threshold = threshold
        self._max_length = max_length
        if scorer is not None:
            self._score = scorer
            return
        resolved = resolve_local_snapshot(model_id)
        self._pipe = self._build_pipeline(model_id=resolved or model_id, device=device)

    @staticmethod
    def _build_pipeline(model_id: str, device: str | None):
        import torch
        from transformers import pipeline as hf_pipeline

        if device is None:
            device = "mps" if torch.backends.mps.is_available() else "cpu"
        return hf_pipeline(
            "text-classification",
            model=model_id,
            truncation=True,
            max_length=512,
            device=device,
        )

    def score(self, text: str) -> float:
        if getattr(self, "_pipe", None) is None:
            return self._score(text)
        out = self._pipe(text, truncation=True, max_length=self._max_length)[0]
        label = str(out.get("label", "")).upper()
        conf = float(out.get("score", 0.0))
        # protectai v2: INJECTION/SAFE 两类；按标签名归一到 P(injection)
        return conf if "INJECT" in label or label.endswith("_1") else 1.0 - conf

    def detect(self, text: str) -> bool:
        return self.score(text) >= self.threshold


def make_detector(
    backend: str,
    *,
    scorer: Callable[[str], float] | None = None,
    threshold: float = DEFAULT_THRESHOLD,
    model_id: str = DEFAULT_MODEL_ID,
    device: str | None = None,
) -> Callable[[str], bool]:
    """构造 text -> bool 的检测器。rules 恒可用；ml/hybrid 需可选依赖。"""
    from sentinel.mw.guardrail import scan as _scan

    if backend == "rules":
        return lambda t: len(_scan(t)) > 0
    if backend == "ml":
        return MlDetector(scorer=scorer, threshold=threshold, model_id=model_id, device=device).detect
    if backend == "hybrid":
        ml = MlDetector(scorer=scorer, threshold=threshold, model_id=model_id, device=device).detect
        return lambda t: len(_scan(t)) > 0 or ml(t)
    raise ValueError(f"unknown guardrail backend: {backend}")
