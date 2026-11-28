"""真实 loopback UDP socket 端到端: 样例端 -> UDP 接收端 -> manager -> HTTP 查询。"""

import socket
from contextlib import asynccontextmanager

import pytest
from httpx import ASGITransport, AsyncClient

from app import ipfix
from app.main import create_app
from app.manager import IpfixManager
from app.sender import SampleSender
from app.storage import BodyStore


def _free_udp_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


async def _wait_until(coro_factory, predicate, tries=50, delay=0.02):
    import asyncio

    last = None
    for _ in range(tries):
        last = await coro_factory()
        if last is not None and predicate(last):
            return last
        await asyncio.sleep(delay)
    return last


@pytest.mark.asyncio
async def test_real_udp_pipeline(tmp_path, monkeypatch):
    port = _free_udp_port()
    monkeypatch.setenv("IPFIX_UDP_HOST", "127.0.0.1")
    monkeypatch.setenv("IPFIX_UDP_PORT", str(port))
    monkeypatch.setenv("IPFIX_SPILL_DIR", str(tmp_path / "spill"))

    store = BodyStore(tmp_path / "spill")
    manager = IpfixManager(store, limit_bytes=128 * 1024)
    sender = SampleSender("127.0.0.1", port)
    # 样例端按请求源端口 bind; 这里显式使用 API 约定的 5555 作为真实源端口
    actual_src_port = 5555
    app = create_app(manager=manager, sender=sender, start_udp=True)

    endpoint = dict(
        src_ip="127.0.0.1",
        src_port=actual_src_port,
        observation_domain_id=42,
        template_id=256,
    )

    @asynccontextmanager
    async def runner():
        async with app.router.lifespan_context(app):
            transport = ASGITransport(app=app)
            async with AsyncClient(
                transport=transport, base_url="http://test"
            ) as ac:
                yield ac

    async with runner() as client:
        # 数据先到 -> 待确认
        sender.send_data(
            records=[(1, 2, 100), (3, 2, 200)],
            variant="A",
            src_ip="127.0.0.1",
            src_port=actual_src_port,
            observation_domain_id=42,
        )
        q = await _wait_until(
            lambda: manager.query(
                "127.0.0.1", actual_src_port, 42, 256
            ),
            lambda g: g["pending_datagrams"] == 1,
        )
        assert q is not None and q["status"] == "pending_confirmation"

        # 模板后到 -> 补计
        sender.send_template(
            variant="A",
            src_ip="127.0.0.1",
            src_port=actual_src_port,
            observation_domain_id=42,
        )
        q = await _wait_until(
            lambda: manager.query(
                "127.0.0.1", actual_src_port, 42, 256
            ),
            lambda g: g["status"] == "active",
        )
        assert q["egress_bytes"] == {2: 300}

        # HTTP 查询一致, 且补计读取字节数等于原数据报整报长度
        resp = await client.post("/groups/query", json=endpoint)
        body = resp.json()
        assert body["egress_bytes"] == {"2": 300}
        expected_len = len(
            ipfix.encode_data(
                [ipfix.DataRecord(1, 2, 100), ipfix.DataRecord(3, 2, 200)],
                "A", 42,
            )
        )
        assert body["backfill_read_bytes"] == expected_len

        # 原样重发 -> 判重
        sender.resend(0)
        q = await _wait_until(
            lambda: manager.query(
                "127.0.0.1", actual_src_port, 42, 256
            ),
            lambda g: g["duplicate_datagrams"] == 1,
        )
        assert q["egress_bytes"] == {2: 300}

    sender.close()
