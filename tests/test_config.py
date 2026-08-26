"""配置加载与 profile 门禁。"""
import textwrap

import pytest

from sentinel.config import ConfigError, load_config


PROD_YAML = textwrap.dedent("""
    profile: prod
    auth:
      db_path: /tmp/s-test-auth.db
      jwt_secret_env: SENTINEL_JWT_SECRET
      jwt_ttl_hours: 24
    ratelimit:
      enabled: true
      requests_per_minute: 60
      burst: 20
    budget:
      enabled: true
      default_daily_token_budget: 1000
    guardrail:
      enabled: true
      mode: block
    audit:
      path: /tmp/s-test-audit.jsonl
      anchor_path: /tmp/s-test-audit.anchors
      anchor_every: 100
      fsync_interval_ms: 50
      preview_bytes: 512
    llm:
      base_url: http://127.0.0.1:9/v1
      model: mock
      api_key_env: X
      max_iterations: 8
    sandbox:
      backend: restricted_subprocess
      default_timeout_s: 10
      default_mem_mb: 256
      workspace_root: /tmp/s-ws
      docker_image: python:3.12-slim
    tenants: []
""")

BENCH_YAML = PROD_YAML.replace("profile: prod", "profile: bench")


def _write(tmp_path, content):
    p = tmp_path / "sentinel.yaml"
    p.write_text(content)
    return str(p)


def test_load_prod_config_fields(tmp_path):
    cfg = load_config(_write(tmp_path, PROD_YAML))
    assert cfg.profile == "prod"
    assert cfg.ratelimit.requests_per_minute == 60
    assert cfg.audit.anchor_every == 100
    assert cfg.sandbox.backend == "restricted_subprocess"


def test_bench_profile_requires_env_gate(tmp_path, monkeypatch):
    """bench 配置在无 SENTINEL_BENCH=1 时必须拒绝加载（防误用）。"""
    monkeypatch.delenv("SENTINEL_BENCH", raising=False)
    with pytest.raises(ConfigError, match="SENTINEL_BENCH"):
        load_config(_write(tmp_path, BENCH_YAML))


def test_bench_profile_loads_with_env_gate(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINEL_BENCH", "1")
    cfg = load_config(_write(tmp_path, BENCH_YAML))
    assert cfg.profile == "bench"


def test_unknown_field_rejected(tmp_path):
    bad = PROD_YAML + "\n  bogus_key: 1\n"
    with pytest.raises(ConfigError):
        load_config(_write(tmp_path, bad))
