"""凭证管理 CLI（PLAN §4.1）：python -m sentinel.admin <subcommand>。

子命令：create-tenant / create-user / create-key / revoke-key / list-keys / verify-chain。
每次运行先按 config.tenants 种子演示租户，保证开箱可用。
"""
from __future__ import annotations

import argparse
import json
import sys

from sentinel import __version__
from sentinel.audit import verify_chain
from sentinel.auth import AuthStore, seed_from_config
from sentinel.config import load_config


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="sentinel.admin", description="Sentinel credential & audit admin CLI")
    p.add_argument("--config", default="config/sentinel.yaml", help="path to sentinel yaml")
    p.add_argument("--version", action="version", version=f"sentinel {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    ct = sub.add_parser("create-tenant", help="create a tenant")
    ct.add_argument("tenant")
    sp = sub.add_parser("create-user")
    sp.add_argument("tenant")
    sp.add_argument("name")

    ck = sub.add_parser("create-key", help="issue an API key (plaintext shown once; 默认空 allowlist=全拒绝)")
    ck.add_argument("tenant")
    ck.add_argument("user")
    ck.add_argument("--tool", action="append", default=[], dest="tools")
    ck.add_argument("--rpm", type=int, default=None)
    ck.add_argument("--budget", type=int, default=None, help="daily token budget")

    rk = sub.add_parser("revoke-key")
    rk.add_argument("raw_key")

    lk = sub.add_parser("list-keys")
    lk.add_argument("tenant", nargs="?")

    vc = sub.add_parser("verify-chain", help="verify audit hash chain + anchors")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    cfg = load_config(args.config)
    store = AuthStore(cfg.auth.db_path).init()
    try:
        seed_from_config(store, cfg)

        if args.cmd == "create-tenant":
            store.create_tenant(args.tenant)
            print(json.dumps({"created": args.tenant}))
        elif args.cmd == "create-user":
            store.create_user(args.tenant, args.name)
            print(json.dumps({"created": f"{args.tenant}/{args.name}"}))
        elif args.cmd == "create-key":
            raw = store.create_key(
                args.tenant,
                args.user,
                allowlist=args.tools,
                requests_per_minute=args.rpm,
                daily_token_budget=args.budget,
            )
            ident = store.verify_key(raw)
            assert ident is not None
            print(json.dumps({"key": raw, "allowlist": sorted(ident.allowlist), "tenant": args.tenant, "user": args.user}))
        elif args.cmd == "revoke-key":
            if not store.revoke_key(args.raw_key):
                print(json.dumps({"error": "key not found or already revoked"}))
                return 1
            print(json.dumps({"revoked": True}))
        elif args.cmd == "list-keys":
            rows = store.list_keys(args.tenant if args.tenant else None)
            for r in rows:
                r["key_hash"] = "sk-hash:" + r["key_hash"]
            print(json.dumps(rows, indent=2))
        elif args.cmd == "verify-chain":
            ok, n, reason = verify_chain(cfg.audit.path, cfg.audit.anchor_path)
            print(json.dumps({"ok": ok, "events": n, "reason": reason}))
            return 0 if ok else 1
        return 0
    finally:
        store.close()


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
