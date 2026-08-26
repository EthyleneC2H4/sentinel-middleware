"""工具层：calc 安全求值、search 受控出网通道、两级信任分类。"""
import pytest

from sentinel.runtime.tools import ToolRegistry, build_default_registry


def make_registry(**kw):
    return build_default_registry(fetch=_fake_fetch, **kw)


async def _fake_fetch(url: str) -> str:
    _fake_fetch.calls.append(url)
    return '{"AbstractText": "sunny"}'


_fake_fetch.calls = []


# ---------- calc ----------

async def test_calc_basic_arithmetic():
    r = make_registry()
    out = await r.call("calc", {"expr": "23 * 7 + 2"})
    assert "163" in out


async def test_calc_math_functions():
    r = make_registry()
    out = await r.call("calc", {"expr": "sqrt(144)"})
    assert "12" in out


@pytest.mark.parametrize(
    "expr",
    [
        "__import__('os').system('id')",
        "open('/etc/passwd').read()",
        "().__class__.__bases__",
        "lambda: 1",
        "[x for x in range(10)]",
        "unknown_name",
        "f'{1}'",
    ],
)
async def test_calc_rejects_non_arithmetic(expr):
    r = make_registry()
    with pytest.raises(ValueError):
        await r.call("calc", {"expr": expr})


# ---------- search ----------

async def test_search_hits_allowlisted_domain_with_redacted_query():
    reg = make_registry()
    out = await reg.call("search", {"query": "call 13812345678 about weather"})
    assert "sunny" in out
    url = _fake_fetch.calls[-1]
    assert any(d in url for d in ("duckduckgo",))
    assert "13812345678" not in url  # 查询词先脱敏再出网（受控通道契约）


async def test_search_disallowlisted_domain_refused(tmp_path):
    _fake_fetch.calls.clear()
    reg = build_default_registry(fetch=_fake_fetch, allowed_domains=["internal.example"])
    with pytest.raises(ValueError):
        await reg.call("search", {"query": "weather"})
    assert _fake_fetch.calls == []  # 出网被策略拒绝，fetch 不得被触达


# ---------- 两级分类 ----------

def test_registry_two_tier_classification():
    reg = make_registry()
    assert reg.spec("calc").tier == "trusted"
    assert reg.spec("search").tier == "trusted"
    assert reg.spec("run_code").tier == "untrusted"


def test_unknown_tool_raises():
    reg = make_registry()
    with pytest.raises(KeyError):
        reg.spec("nope")


async def test_run_code_routes_to_sandbox_backend():
    from sentinel.sandbox.local import RestrictedSubprocessBackend
    from pathlib import Path
    import tempfile

    b = RestrictedSubprocessBackend(workspace_root=Path(tempfile.mkdtemp()))
    reg = build_default_registry(fetch=_fake_fetch, sandbox=b)
    out = await reg.call("run_code", {"code": "print(6*7)"})
    assert "42" in out
