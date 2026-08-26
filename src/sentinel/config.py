"""配置加载（YAML + pydantic 校验）与 profile 门禁。

门禁规则（PLAN.md §2 / 附录 B）：bench profile 仅在环境变量 SENTINEL_BENCH=1 时生效，
防止消融配置被误当生产部署。
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, ValidationError


class ConfigError(Exception):
    pass


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class AuthConfig(_Strict):
    db_path: str = "data/auth.db"
    jwt_secret_env: str = "SENTINEL_JWT_SECRET"
    jwt_ttl_hours: int = 24
    enabled: bool = True


class RatelimitConfig(_Strict):
    enabled: bool = True
    requests_per_minute: int = 60
    burst: int = 20


class BudgetConfig(_Strict):
    enabled: bool = True
    default_daily_token_budget: int = 200_000


class GuardrailConfig(_Strict):
    enabled: bool = True
    mode: Literal["block", "monitor"] = "block"
    backend: Literal["rules", "ml", "hybrid"] = "rules"
    ml_threshold: float = 0.5
    ml_model_id: str = "protectai/deberta-v3-base-prompt-injection-v2"


class AuditConfig(_Strict):
    path: str = "data/audit.jsonl"
    anchor_path: str = "data/audit.anchors"
    anchor_every: int = 100
    fsync_interval_ms: int = 50
    preview_bytes: int = 512
    enabled: bool = True


class LLMConfig(_Strict):
    base_url: str = "https://api.deepseek.com/v1"
    model: str = "deepseek-chat"
    api_key_env: str = "DEEPSEEK_API_KEY"
    max_iterations: int = 8


class SandboxConfig(_Strict):
    backend: Literal["restricted_subprocess", "docker"] = "restricted_subprocess"
    default_timeout_s: float = 10
    default_mem_mb: int = 256
    workspace_root: str = "data/sandbox-workspaces"
    docker_image: str = "python:3.12-slim"


class SeedKey(_Strict):
    user: str
    key: str
    allowlist: list[str] = ["calc"]
    requests_per_minute: int | None = None
    daily_token_budget: int | None = None


class SeedUser(_Strict):
    name: str


class SeedTenant(_Strict):
    name: str
    users: list[SeedUser] = []
    keys: list[SeedKey] = []


class ObservabilityConfig(_Strict):
    enabled: bool = False
    service_name: str = "sentinel"
    otlp_endpoint: str | None = None   # 如 http://localhost:4318/v1/traces；停机不阻塞请求


class SentinelConfig(_Strict):
    profile: Literal["prod", "bench"] = "prod"
    auth: AuthConfig = AuthConfig()
    ratelimit: RatelimitConfig = RatelimitConfig()
    budget: BudgetConfig = BudgetConfig()
    guardrail: GuardrailConfig = GuardrailConfig()
    audit: AuditConfig = AuditConfig()
    llm: LLMConfig = LLMConfig()
    sandbox: SandboxConfig = SandboxConfig()
    observability: ObservabilityConfig = ObservabilityConfig()
    tenants: list[SeedTenant] = []


def load_config(path: str | Path) -> SentinelConfig:
    path = Path(path)
    try:
        raw: dict[str, Any] = yaml.safe_load(path.read_text()) or {}
    except FileNotFoundError as exc:
        raise ConfigError(f"config file not found: {path}") from exc
    except yaml.YAMLError as exc:
        raise ConfigError(f"invalid yaml in {path}: {exc}") from exc

    try:
        cfg = SentinelConfig.model_validate(raw)
    except ValidationError as exc:
        raise ConfigError(str(exc)) from exc

    if cfg.profile == "bench" and os.environ.get("SENTINEL_BENCH") != "1":
        raise ConfigError(
            "bench profile requires environment variable SENTINEL_BENCH=1 "
            "(guard against shipping ablation config as production)"
        )
    return cfg
