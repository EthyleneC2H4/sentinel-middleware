"""认证与授权（PLAN.md §4.1）。

凭证模型：静态 sk-… API-Key（高熵随机串 → SHA-256 哈希入 SQLite，无需 argon2id）
签发短期 JWT（HS256）；JWT 的 jti 绑定签发它的 key_hash——吊销 key 立即连带失效其 JWT。
RBAC 判定点：require_tool() 在工具调用前检查 key.tool_allowlist。
"""
from __future__ import annotations

import json
import secrets
import sqlite3
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

import jwt as pyjwt

from sentinel.errors import ApiError


def generate_api_key() -> str:
    return "sk-" + secrets.token_urlsafe(24)


def key_digest(raw_key: str) -> str:
    import hashlib

    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class Identity:
    tenant: str
    user: str
    key_hash: str
    allowlist: frozenset[str] = field(default_factory=frozenset)
    requests_per_minute: int | None = None
    daily_token_budget: int | None = None

    def may_use(self, tool: str) -> bool:
        return tool in self.allowlist


def require_tool(identity: Identity, tool: str) -> None:
    """RBAC 判定点：拒绝时抛 authz.denied（403），由调用方写审计事件。"""
    if not identity.may_use(tool):
        raise ApiError("authz.denied", f"tool '{tool}' not in allowlist for this key")


_SCHEMA = """
CREATE TABLE IF NOT EXISTS tenants(
  name TEXT PRIMARY KEY,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS users(
  tenant TEXT NOT NULL REFERENCES tenants(name),
  name TEXT NOT NULL,
  created_at TEXT NOT NULL,
  PRIMARY KEY(tenant, name)
);
CREATE TABLE IF NOT EXISTS api_keys(
  key_hash TEXT PRIMARY KEY,
  tenant TEXT NOT NULL REFERENCES tenants(name),
  user TEXT NOT NULL,
  allowlist TEXT NOT NULL,
  requests_per_minute INTEGER,
  daily_token_budget INTEGER,
  created_at TEXT NOT NULL,
  revoked_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_keys_owner ON api_keys(tenant, user);
"""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class AuthStore:
    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self._write: sqlite3.Connection | None = None
        self._read: sqlite3.Connection | None = None

    def init(self) -> "AuthStore":
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        # PLAN §4.1：WAL + busy_timeout；读/写连接分离，写事务只留预算扣减与 key 管理
        self._write = sqlite3.connect(self.db_path, check_same_thread=False)
        self._read = sqlite3.connect(self.db_path, check_same_thread=False)
        for conn in (self._write, self._read):
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA busy_timeout=5000")
        self._write.executescript(_SCHEMA)
        self._write.commit()
        return self

    def close(self) -> None:
        for conn in (self._write, self._read):
            if conn is not None:
                conn.close()

    # ---------- 管理操作（admin CLI / 种子数据） ----------

    def create_tenant(self, name: str) -> None:
        self._write.execute("INSERT OR IGNORE INTO tenants VALUES(?,?)", (name, _now()))
        self._write.commit()

    def create_user(self, tenant: str, name: str) -> None:
        try:
            self._write.execute("INSERT INTO users VALUES(?,?,?)", (tenant, name, _now()))
            self._write.commit()
        except sqlite3.IntegrityError as exc:
            raise ValueError(f"user {tenant}/{name} missing tenant or already exists") from exc

    def create_key(
        self,
        tenant: str,
        user: str,
        *,
        allowlist: list[str],
        requests_per_minute: int | None = None,
        daily_token_budget: int | None = None,
        raw_key: str | None = None,
    ) -> str:
        """签发 key；返回唯一一次可见的明文。"""
        raw = raw_key or generate_api_key()
        self._write.execute(
            "INSERT INTO api_keys VALUES(?,?,?,?,?,?,?,NULL)",
            (key_digest(raw), tenant, user, json.dumps(sorted(set(allowlist))), requests_per_minute, daily_token_budget, _now()),
        )
        self._write.commit()
        return raw

    def revoke_key(self, raw_key: str) -> bool:
        cur = self._write.execute(
            "UPDATE api_keys SET revoked_at=? WHERE key_hash=? AND revoked_at IS NULL",
            (_now(), key_digest(raw_key)),
        )
        self._write.commit()
        return cur.rowcount > 0

    def list_keys(self, tenant: str | None = None) -> list[dict]:
        sql = "SELECT tenant,user,allowlist,requests_per_minute,daily_token_budget,created_at,revoked_at,key_hash FROM api_keys"
        params: tuple = ()
        if tenant is not None:
            sql += " WHERE tenant=?"
            params = (tenant,)
        rows = self._read.execute(sql + " ORDER BY created_at", params).fetchall()
        return [
            {
                "tenant": r[0],
                "user": r[1],
                "allowlist": json.loads(r[2]),
                "rpm": r[3],
                "daily_budget": r[4],
                "created_at": r[5],
                "revoked_at": r[6],
                "key_hash": r[7][:12] + "…",
            }
            for r in rows
        ]

    # ---------- 验证路径 ----------

    def verify_key(self, raw_key: str) -> Identity | None:
        row = self._read.execute(
            "SELECT tenant,user,allowlist,requests_per_minute,daily_token_budget FROM api_keys "
            "WHERE key_hash=? AND revoked_at IS NULL",
            (key_digest(raw_key),),
        ).fetchone()
        if row is None:
            return None
        return Identity(row[0], row[1], key_digest(raw_key), frozenset(json.loads(row[2])), row[3], row[4])

    # ---------- JWT ----------

    def issue_jwt_for(self, identity: Identity, *, secret: str, ttl_hours: float) -> str:
        return encode_jwt(identity, secret=secret, ttl_hours=ttl_hours)

    def verify_jwt(self, token: str, *, secret: str, store: "AuthStore") -> Identity | None:
        try:
            claims = pyjwt.decode(token, secret, algorithms=["HS256"])
        except pyjwt.PyJWTError:
            return None
        # jti 必须对应一个未吊销的 key —— RBAC/配额以 DB 当前值为准
        row = self._read.execute(
            "SELECT tenant,user,allowlist,requests_per_minute,daily_token_budget FROM api_keys "
            "WHERE key_hash=? AND revoked_at IS NULL",
            (claims.get("jti", ""),),
        ).fetchone()
        if row is None:
            return None
        return Identity(row[0], row[1], claims["jti"], frozenset(json.loads(row[2])), row[3], row[4])


def encode_jwt(identity: Identity, *, secret: str, ttl_hours: float) -> str:
    now = datetime.now(timezone.utc)
    claims = {
        "sub": identity.user,
        "tenant": identity.tenant,
        "jti": identity.key_hash,  # 绑定签发 key：吊销连带失效
        "iat": now,
        "exp": now + timedelta(hours=ttl_hours),
    }
    return pyjwt.encode(claims, secret, algorithm="HS256")


def issue_jwt(identity: Identity, *, ttl_hours: float, secret: str) -> str:
    """模块级便捷函数（测试/CLI 用）。"""
    return encode_jwt(identity, secret=secret, ttl_hours=ttl_hours)


def seed_from_config(store: AuthStore, cfg) -> list[str]:
    """按 config.tenants 种子数据建租户/用户/key（幂等，可重复运行）。"""
    seeded: list[str] = []
    for tenant in cfg.tenants:
        store.create_tenant(tenant.name)  # INSERT OR IGNORE
        for u in tenant.users:
            try:
                store.create_user(tenant.name, u.name)
            except ValueError:
                pass  # 已存在：种子以配置为准，幂等跳过
        for k in tenant.keys:
            if k.user not in {u.name for u in tenant.users}:
                try:
                    store.create_user(tenant.name, k.user)
                except ValueError:
                    pass
            existing = store.verify_key(k.key)
            if existing is None:
                # 配置里带明文 demo key：直接以该明文入库（仅限演示租户）
                store.create_key(
                    tenant.name,
                    k.user,
                    allowlist=k.allowlist,
                    requests_per_minute=k.requests_per_minute,
                    daily_token_budget=k.daily_token_budget,
                    raw_key=k.key,
                )
            seeded.append(k.key)
    return seeded


def new_trace_id() -> str:
    return uuid.uuid4().hex
