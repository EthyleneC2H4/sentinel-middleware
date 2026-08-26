"""凭证管理 CLI：python -m sentinel.admin（PLAN §4.1 签发入口）。"""
import json

from sentinel.admin import main
from sentinel.auth import AuthStore
from sentinel.config import load_config


def _config(tmp_path):
    cfg_path = tmp_path / "cfg.yaml"
    cfg_path.write_text(
        f"""
profile: prod
auth:
  db_path: {tmp_path}/auth.db
tenants:
  - name: seeded
    users:
      - name: root
    keys:
      - user: root
        key: sk-seeded-0000000000000000000000000000000
        allowlist: [calc]
"""
    )
    return str(cfg_path)


def test_seed_and_create_key_roundtrip(tmp_path, capsys):
    cfg_file = _config(tmp_path)
    # 首次运行：种子租户入库，随后签发新 key
    assert main(["--config", cfg_file, "create-key", "seeded", "root", "--tool", "calc", "--tool", "search"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["key"].startswith("sk-")
    assert sorted(out["allowlist"]) == ["calc", "search"]

    cfg = load_config(cfg_file)
    store = AuthStore(cfg.auth.db_path).init()
    ident = store.verify_key(out["key"])
    assert ident is not None and ident.allowlist == {"calc", "search"}


def test_revoke_and_list(tmp_path, capsys):
    cfg_file = _config(tmp_path)
    main(["--config", cfg_file, "create-key", "seeded", "root"])
    raw = json.loads(capsys.readouterr().out)["key"]

    assert main(["--config", cfg_file, "revoke-key", raw]) == 0
    capsys.readouterr()
    assert main(["--config", cfg_file, "revoke-key", raw]) == 1  # 重复吊销报错
    capsys.readouterr()

    main(["--config", cfg_file, "list-keys"])
    rows = json.loads(capsys.readouterr().out)
    assert any(r["revoked_at"] is not None for r in rows)
