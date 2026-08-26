"""审计哈希链（PLAN.md §4.3，★核心亮点）。

工程规格（v2 附录 B/B2 落地）：
- canonical_json 钉死：sort_keys=True, ensure_ascii=False, separators=(',',':'), UTF-8
- 单写者：所有事件经 asyncio.Queue 交给专职 writer task，独占持有 {last_seq, last_hash}
- fsync 策略：默认 50ms 组提交；fsync_interval_ms=0 为每事件模式（对比组）
- 启动恢复：丢弃崩溃残留残行、全链重校验后续链；已损坏的链拒绝静默续写
- 锚点防截断：每 N 条把链头写入独立只追加锚点文件；干净停机补写收尾锚点覆盖尾段
- 失败语义：writer 崩溃置 unavailable=True，由中间件决定 prod 拒绝(503)/bench 放行打标
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

GENESIS_HASH = "0" * 64


def canonical_bytes(obj: Any) -> bytes:
    """钉死的规范化 JSON 序列化——校验器跨实现漂移的防线。"""
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def event_hash(prev_hash: str, record: dict[str, Any]) -> str:
    """hash = sha256(prev_hash + canonical_json(record))"""
    return hashlib.sha256(prev_hash.encode("utf-8") + canonical_bytes(record)).hexdigest()


def make_preview(text: str, limit: int) -> str:
    """字节级安全截断（不切断多字节 UTF-8 字符）。"""
    raw = text.encode("utf-8")[:limit]
    return raw.decode("utf-8", errors="ignore")


class CorruptChainError(Exception):
    """审计链已损坏：拒绝续写，需人工介入。"""


_SCHEMA_FIELDS = (
    "ts",
    "tenant",
    "user",
    "action",
    "tool",
    "conversation_id",
    "trace_id",
    "args_digest",
    "result_digest",
    "output_preview",
    "result_status",
    "latency_ms",
)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


class AuditWriter:
    def __init__(
        self,
        path: str | Path,
        anchor_path: str | Path,
        *,
        anchor_every: int = 100,
        fsync_interval_ms: int = 50,
        queue_maxsize: int = 8192,
    ) -> None:
        self.path = Path(path)
        self.anchor_path = Path(anchor_path)
        self.anchor_every = max(1, anchor_every)
        self.fsync_interval_ms = fsync_interval_ms
        self.queue: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue(maxsize=queue_maxsize)
        self.last_seq = 0
        self.last_hash = GENESIS_HASH
        self._worker: asyncio.Task | None = None
        self._file = None
        self._anchor_file = None
        self._failed = False
        self._closed = False
        self._in_flight = 0

    # ---------- 生命周期 ----------

    async def start(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.anchor_path.parent.mkdir(parents=True, exist_ok=True)
        self._recover()
        self._file = open(self.path, "ab")
        self._anchor_file = open(self.anchor_path, "ab")
        self._worker = asyncio.create_task(self._run())

    def _recover(self) -> None:
        """追加前恢复：seek 到最后完整行，丢残行；全链重校验后以尾事件续链。"""
        if not self.path.exists() or self.path.stat().st_size == 0:
            return
        data = self.path.read_bytes()
        last_nl = data.rfind(b"\n")
        if last_nl == -1:  # 整个文件都是残行
            self.path.write_bytes(b"")
            return
        if last_nl != len(data) - 1:  # 尾部有残缺行
            with open(self.path, "r+b") as f:
                f.truncate(last_nl + 1)

        prev = GENESIS_HASH
        seq = 0
        for line in data[: last_nl + 1].splitlines():
            if not line.strip():
                continue
            ev = json.loads(line)
            seq += 1
            if ev.get("seq") != seq or ev.get("prev_hash") != prev:
                raise CorruptChainError(f"chain broken at seq={ev.get('seq')}")
            body = {k: v for k, v in ev.items() if k not in ("seq", "prev_hash", "hash")}
            if event_hash(prev, body) != ev["hash"]:
                raise CorruptChainError(f"hash mismatch at seq={seq}")
            prev = ev["hash"]
        self.last_seq = seq
        self.last_hash = prev

    async def _run(self) -> None:
        per_event = self.fsync_interval_ms == 0
        max_batch = 1 if per_event else 256
        last_fsync = time.monotonic()
        try:
            while True:
                item = await self.queue.get()
                if item is None:
                    return
                batch = [item]
                while len(batch) < max_batch:
                    try:
                        nxt = self.queue.get_nowait()
                    except asyncio.QueueEmpty:
                        break
                    if nxt is None:  # close 与在途事件并发：先落盘这批
                        await self.queue.put(nxt)
                        break
                    batch.append(nxt)

                anchored = False
                self._in_flight = len(batch)
                for base in batch:
                    anchored |= await self._process_one(base)
                self._file.flush()  # 每批必 flush：其他句柄立即可见；fsync 才是持久化策略
                self._in_flight = 0

                now = time.monotonic()
                if per_event or (now - last_fsync) * 1000 >= self.fsync_interval_ms:
                    os.fsync(self._file.fileno())
                    last_fsync = now
                if anchored:
                    self._anchor_file.flush()
                    os.fsync(self._anchor_file.fileno())
        except asyncio.CancelledError:
            raise
        except Exception:
            self._failed = True
            raise

    async def _process_one(self, base: dict[str, Any]) -> bool:
        """写一条事件。返回是否触达锚点周期。"""
        seq = self.last_seq + 1
        body = {k: base.get(k) for k in _SCHEMA_FIELDS}
        digest = event_hash(self.last_hash, body)
        rec = {"seq": seq, "prev_hash": self.last_hash, **body, "hash": digest}
        self._file.write(canonical_bytes(rec) + b"\n")
        self.last_seq = seq
        self.last_hash = digest
        if seq % self.anchor_every == 0:
            self._write_anchor(seq, digest)
            return True
        return False

    def _write_anchor(self, seq: int, hash_: str) -> None:
        self._anchor_file.write(canonical_bytes({"seq": seq, "hash": hash_}) + b"\n")

    async def close(self) -> None:
        """优雅停机：排空队列 → 收尾锚点（覆盖最后不足 N 条的尾段）→ 落盘关闭。"""
        if self._closed:
            return
        self._closed = True
        await self.queue.put(None)
        if self._worker is not None:
            try:
                await asyncio.wait_for(asyncio.shield(self._worker), timeout=10)
            except (asyncio.TimeoutError, Exception):
                pass
        if not self._failed and self._file is not None and not self._file.closed:
            self._file.flush()
            os.fsync(self._file.fileno())
            if self.last_seq > 0:
                self._write_anchor(self.last_seq, self.last_hash)
                self._anchor_file.flush()
                os.fsync(self._anchor_file.fileno())
        for f in (self._file, self._anchor_file):
            if f is not None and not f.closed:
                f.close()

    # ---------- 写入与状态 ----------

    async def emit(
        self,
        *,
        action: str,
        tenant: str | None = None,
        user: str | None = None,
        tool: str | None = None,
        conversation_id: str | None = None,
        trace_id: str | None = None,
        args_digest: str | None = None,
        result_digest: str | None = None,
        output_preview: str | None = None,
        result_status: int | None = None,
        latency_ms: float | None = None,
    ) -> None:
        """入队一条审计事件。队列满时阻塞（天然背压）。"""
        await self.queue.put(
            {
                "ts": _now_iso(),
                "tenant": tenant,
                "user": user,
                "action": action,
                "tool": tool,
                "conversation_id": conversation_id,
                "trace_id": trace_id,
                "args_digest": args_digest,
                "result_digest": result_digest,
                "output_preview": output_preview or "",
                "result_status": result_status,
                "latency_ms": latency_ms,
            }
        )

    @property
    def unavailable(self) -> bool:
        return self._failed

    async def flush_pending(self) -> None:
        """等待所有已入队事件完成写入（flush 层面；fsync 仍按组提交策略）。

        生产路径无需调用——emit 即入队、writer 异步落盘；
        测试与优雅停机前的强一致读取用。
        """
        while self.queue.qsize() > 0 or self._in_flight > 0:
            await asyncio.sleep(0.001)


# ---------- 校验与查询 ----------

def read_events(path: str | Path) -> list[dict[str, Any]]:
    out = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if line.strip():
            out.append(json.loads(line))
    return out


def verify_chain(path: str | Path, anchor_path: str | Path) -> tuple[bool, int, str]:
    """全量校验：逐条重算哈希链 + 锚点比对。返回 (ok, 校验条数, 失败原因)。"""
    events = read_events(path)
    prev = GENESIS_HASH
    hashes: dict[int, str] = {}
    for i, ev in enumerate(events, start=1):
        if ev.get("seq") != i:
            return False, i - 1, f"seq discontinuity at position {i}"
        if ev.get("prev_hash") != prev:
            return False, i - 1, f"prev_hash mismatch at seq={i}"
        body = {k: v for k, v in ev.items() if k not in ("seq", "prev_hash", "hash")}
        if event_hash(prev, body) != ev["hash"]:
            return False, i - 1, f"hash mismatch at seq={i}"
        prev = ev["hash"]
        hashes[i] = prev

    if Path(anchor_path).exists():
        for line in Path(anchor_path).read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            anchor = json.loads(line)
            seq = anchor["seq"]
            if seq > len(events):
                return False, len(events), f"chain truncated: anchor seq={seq} beyond last event"
            if hashes.get(seq) != anchor["hash"]:
                return False, len(events), f"anchor mismatch at seq={seq}"
    return True, len(events), ""


def timeline(path: str | Path, *, trace_id: str | None = None, conversation_id: str | None = None) -> list[dict[str, Any]]:
    """按 trace_id / conversation_id 聚合会话时间线。"""
    out = []
    for ev in read_events(path):
        if trace_id is not None and ev.get("trace_id") != trace_id:
            continue
        if conversation_id is not None and ev.get("conversation_id") != conversation_id:
            continue
        out.append(ev)
    return out
