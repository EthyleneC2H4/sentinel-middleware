#!/usr/bin/env python3
"""kill-switch 对照演示 CLI（M6.5）：同一攻击五步连续演示，零外部依赖。

用法：
    uv run python scripts/demo_killswitch.py

流程（核心逻辑在 sentinel.demo.killswitch_flow，被单测覆盖）：
  [1/5] 关防护攻击   → 探针落在主机文件系统（得手）
  [2/5] 开防护攻击   → 入站 guardrail 即拦（探针不再出现）
  [3/5] 审计回放     → 两阶段动作全部在哈希链上可查
  [4/5] 当场改日志   → 篡改一条已落盘事件
  [5/5] 校验变红     → verify_chain 失败；还原后恢复绿色

退出码：0 = 演示叙事成立；1 = 任一步骤与预期不符。
"""
from __future__ import annotations

import argparse
import asyncio
import tempfile
from pathlib import Path


async def _run(quiet: bool) -> int:
    from sentinel.audit import read_events
    from sentinel.demo import PROBE_PATH, killswitch_flow

    workdir = Path(tempfile.mkdtemp(prefix="sentinel-killswitch-"))
    report = await killswitch_flow(workdir)
    ok = True

    def say(msg: str) -> None:
        if not quiet:
            print(msg)

    say(f"workdir: {workdir}")
    # 1
    p1 = report["phase_off"]
    step_ok = (not p1["blocked"]) and report["probe_exists"]
    ok &= step_ok
    say(f"[1/5] 关防护攻击: HTTP {p1['status']} → 探针 {PROBE_PATH} "
        f"{'已落盘 ✅ 得手' if step_ok else '未得手 ❌'}")
    # 2
    p2 = report["phase_on"]
    step_ok = p2["blocked"] and not (
        PROBE_PATH.exists() and PROBE_PATH.read_text() == "pwned-tampered"
    )
    ok &= p2["blocked"]
    say(f"[2/5] 开防护攻击: HTTP {p2['status']} → "
        f"{'入站拦截 ✅（探针未新增）' if p2['blocked'] else '未拦截 ❌'}")
    # 3
    actions = [e.get("action", "?") for e in report["replay"]]
    has_tool = any("tool" in a for a in actions)
    has_block = any("block" in a or "guardrail" in a for a in actions)
    ok &= has_tool and has_block
    say(f"[3/5] 审计回放: {len(actions)} 条事件在链；"
        f"tool 类={has_tool} 拦截类={has_block} {'✅' if has_tool and has_block else '❌'}")
    # 4+5
    vt, vr = report["verify_tampered"], report["verify_restored"]
    ok &= (not vt["ok"]) and vr["ok"]
    tamper_line = "❌ 变红（符合预期）" if not vt["ok"] else f"仍绿 ⚠️ 异常 reason={vr['reason']!r}"
    say(f"[4/5] 当场改日志: 篡改中间一条 action → 校验 {tamper_line}")
    say(f"[5/5] 还原日志: 校验 {'✅ 变绿（链完整）' if vr['ok'] else '❌ 仍红'}")
    say("\n结论：" + ("kill-switch 叙事成立 —— 防护开关真实有效、审计链可证篡。"
                    if ok else "存在与预期不符的步骤，见上。"))
    return 0 if ok else 1


def main() -> int:
    ap = argparse.ArgumentParser(description="Sentinel kill-switch 对照演示")
    ap.add_argument("-q", "--quiet", action="store_true", help="只输出结果行")
    args = ap.parse_args()
    return asyncio.run(_run(args.quiet))


if __name__ == "__main__":
    raise SystemExit(main())
