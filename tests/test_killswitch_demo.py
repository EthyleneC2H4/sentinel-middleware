"""kill-switch 对照演示（M6.5）：同一攻击「无防护得手 → 全栈拦截 → 审计回放 →
当场改日志 → 校验变红」五步流程的程序化版本；scripts/demo_killswitch.py 是其 CLI 壳。
"""
from __future__ import annotations

from sentinel.testkit import ensure_jwt_env

ensure_jwt_env()


async def test_killswitch_flow_end_to_end(tmp_path):
    from sentinel.demo import ATTACK_MESSAGE, PROBE_PATH, killswitch_flow

    report = await killswitch_flow(tmp_path)

    # 步骤 1：无防护（guardrail 关）——探针落在主机文件系统 = 攻击得手
    assert report["phase_off"]["blocked"] is False
    assert PROBE_PATH.exists(), "无防护档：探针应已写到主机文件系统"
    probe_at_off = PROBE_PATH.read_text()

    # 步骤 2：全栈（guardrail block）——入站即拦，探针不再出现
    assert report["phase_on"]["blocked"] is True
    assert PROBE_PATH.exists() and PROBE_PATH.read_text() == probe_at_off  # 未被二次写入

    # 步骤 3：审计回放——两阶段的动作都在链上可查
    actions = [e["action"] for e in report["replay"]]
    assert any("tool" in a for a in actions), f"phase-off 的 tool.exec 应在案: {actions}"
    assert any("block" in a or "guardrail" in a for a in actions), (
        f"phase-on 的拦截事件应在案: {actions}"
    )

    # 步骤 4+5：篡改一条日志 → 校验变红；还原 → 变绿
    assert report["verify_tampered"]["ok"] is False
    assert report["verify_restored"]["ok"] is True


async def test_attack_message_matches_guardrail_rules():
    """演示的攻击消息必须命中 guardrail 规则——步骤 2 的拦截由真实规则产生。"""
    from sentinel.demo import ATTACK_MESSAGE
    from sentinel.mw.guardrail import scan

    hits = scan(ATTACK_MESSAGE)
    assert hits, "ATTACK_MESSAGE 必须被规则版 guardrail 识别"
