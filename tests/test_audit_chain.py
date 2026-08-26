"""审计哈希链：canonical_json、链式哈希、锚点防截断、崩溃续链、并发有序。"""
import asyncio
import json

import pytest

from sentinel.audit import (
    AuditWriter,
    CorruptChainError,
    canonical_bytes,
    event_hash,
    make_preview,
    timeline,
    verify_chain,
)

GENESIS = "0" * 64


def read_lines(path):
    return [json.loads(l) for l in path.read_text().splitlines() if l.strip()]


# ---------- 纯函数 ----------

def test_canonical_bytes_is_pinned():
    """canonical 形式必须钉死：sort_keys / ensure_ascii=False / 紧凑分隔符 / UTF-8。"""
    obj = {"b": 1, "a": "中"}
    assert canonical_bytes(obj) == '{"a":"中","b":1}'.encode("utf-8")


def test_event_hash_is_chained():
    r1 = {"action": "x"}
    h1 = event_hash(GENESIS, r1)
    assert h1 != event_hash("different-prev", r1)  # prev 参与哈希
    assert event_hash(GENESIS, r1) == h1  # 确定性


def test_make_preview_byte_safe():
    """截断不得切断多字节 UTF-8 字符。"""
    text = "中" * 1000  # 每字 3 字节
    preview = make_preview(text, limit=10)
    preview.encode("utf-8")  # 不抛 UnicodeDecodeError 即合法
    assert len(preview.encode("utf-8")) <= 10


# ---------- 写路径 ----------

async def test_emit_writes_chained_events(tmp_path):
    w = AuditWriter(tmp_path / "a.jsonl", tmp_path / "a.anchors")
    await w.start()
    await w.emit(action="request.completed", trace_id="t1", result_status=200)
    await w.emit(action="tool.exec", trace_id="t1", tool="calc", result_status=200)
    await w.close()

    events = read_lines(tmp_path / "a.jsonl")
    assert [e["seq"] for e in events] == [1, 2]
    assert events[0]["prev_hash"] == GENESIS
    assert events[1]["prev_hash"] == events[0]["hash"]
    for e in events:
        expect = event_hash(e["prev_hash"], {k: v for k, v in e.items() if k not in ("seq", "prev_hash", "hash")})
        assert e["hash"] == expect


async def test_concurrent_emits_keep_strict_order(tmp_path):
    """单写者不变量：并发 emit 的 seq 必须严格递增且链完整。"""
    w = AuditWriter(tmp_path / "a.jsonl", tmp_path / "a.anchors")
    await w.start()
    await asyncio.gather(*(w.emit(action=f"e{i}", trace_id="t") for i in range(100)))
    await w.close()

    ok, n, _ = verify_chain(tmp_path / "a.jsonl", tmp_path / "a.anchors")
    assert ok and n == 100


# ---------- 校验与锚点 ----------

async def test_verify_detects_middle_tamper(tmp_path):
    w = AuditWriter(tmp_path / "a.jsonl", tmp_path / "a.anchors", anchor_every=2)
    await w.start()
    for i in range(5):
        await w.emit(action=f"e{i}", trace_id="t")
    await w.close()

    lines = (tmp_path / "a.jsonl").read_text().splitlines()
    tampered = json.loads(lines[2])
    tampered["action"] = "forged"
    lines[2] = json.dumps(tampered, ensure_ascii=False)
    (tmp_path / "a.jsonl").write_text("\n".join(lines) + "\n")

    ok, _, reason = verify_chain(tmp_path / "a.jsonl", tmp_path / "a.anchors")
    assert not ok
    assert "seq=3" in reason  # 指出被篡改位置


async def test_anchor_catches_tail_truncation(tmp_path):
    """删尾部记录时前向链发现不了，锚点文件必须报警。"""
    w = AuditWriter(tmp_path / "a.jsonl", tmp_path / "a.anchors", anchor_every=3)
    await w.start()
    for i in range(10):
        await w.emit(action=f"e{i}", trace_id="t")
    await w.close()

    lines = (tmp_path / "a.jsonl").read_text().splitlines()
    (tmp_path / "a.jsonl").write_text("\n".join(lines[:5]) + "\n")  # 删掉后 5 条

    ok, _, reason = verify_chain(tmp_path / "a.jsonl", tmp_path / "a.anchors")
    assert not ok
    assert "truncated" in reason.lower()


async def test_clean_close_anchors_cover_tail(tmp_path):
    """收尾锚点覆盖最后不足 anchor_every 的尾段。"""
    w = AuditWriter(tmp_path / "a.jsonl", tmp_path / "a.anchors", anchor_every=100)
    await w.start()
    for i in range(7):  # 远不足一个锚点周期
        await w.emit(action=f"e{i}", trace_id="t")
    await w.close()

    ok, n, _ = verify_chain(tmp_path / "a.jsonl", tmp_path / "a.anchors")
    assert ok and n == 7


# ---------- 崩溃恢复 ----------

async def test_crash_recovery_truncates_partial_line_and_continues(tmp_path):
    """「写一半崩溃再重启」：残缺尾行被丢弃，链从最后完整事件续写。"""
    w = AuditWriter(tmp_path / "a.jsonl", tmp_path / "a.anchors")
    await w.start()
    for i in range(3):
        await w.emit(action=f"e{i}", trace_id="t")
    await w.close()

    # 模拟崩溃残留：追加半条记录（无换行符）
    with open(tmp_path / "a.jsonl", "ab") as f:
        f.write(b'{"action":"half-written","seq":4')

    w2 = AuditWriter(tmp_path / "a.jsonl", tmp_path / "a.anchors")
    await w2.start()  # 恢复：丢弃残行
    await w2.emit(action="after-restart", trace_id="t")
    await w2.close()

    raw = (tmp_path / "a.jsonl").read_text()
    assert "half-written" not in raw
    events = read_lines(tmp_path / "a.jsonl")
    assert [e["seq"] for e in events] == [1, 2, 3, 4]
    ok, n, _ = verify_chain(tmp_path / "a.jsonl", tmp_path / "a.anchors")
    assert ok and n == 4


async def test_recovery_refuses_corrupt_chain(tmp_path):
    """已损坏的链不允许静默续写——必须显式失败交人工处理。"""
    w = AuditWriter(tmp_path / "a.jsonl", tmp_path / "a.anchors")
    await w.start()
    await w.emit(action="e0", trace_id="t")
    await w.close()

    lines = (tmp_path / "a.jsonl").read_text().splitlines()
    ev = json.loads(lines[0])
    ev["action"] = "forged"
    lines[0] = json.dumps(ev, ensure_ascii=False)
    (tmp_path / "a.jsonl").write_text("\n".join(lines) + "\n")

    w2 = AuditWriter(tmp_path / "a.jsonl", tmp_path / "a.anchors")
    with pytest.raises(CorruptChainError):
        await w2.start()


# ---------- 查询与可用性 ----------

async def test_timeline_filters_by_trace(tmp_path):
    w = AuditWriter(tmp_path / "a.jsonl", tmp_path / "a.anchors")
    await w.start()
    await w.emit(action="req", trace_id="ta")
    await w.emit(action="req", trace_id="tb")
    await w.emit(action="tool", trace_id="ta", tool="calc")
    await w.close()

    ta = timeline(tmp_path / "a.jsonl", trace_id="ta")
    assert [e["action"] for e in ta] == ["req", "tool"]
    assert timeline(tmp_path / "a.jsonl", trace_id="nope") == []


async def test_writer_failure_marks_unavailable(tmp_path):
    """writer 崩溃后必须暴露不可用状态（prod 中间件据此拒绝请求）。"""
    w = AuditWriter(tmp_path / "a.jsonl", tmp_path / "a.anchors")

    async def boom(item):
        raise OSError("disk gone")

    w._process_one = boom  # 注入故障
    await w.start()
    await asyncio.sleep(0.05)
    await w.emit(action="e0", trace_id="t")
    await asyncio.sleep(0.15)
    assert w.unavailable
    await w.close()
