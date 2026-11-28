"""端到端冒烟: FastAPI 接口全链路。

样例端用直投 sender (不经过真实 socket) 保证测试确定性;
真实 UDP socket 通路由 tests/test_udp_e2e.py 单独覆盖。
"""

import socket
from contextlib import asynccontextmanager

import pytest
from httpx import ASGITransport, AsyncClient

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


class DirectSender(SampleSender):
    """样例端直投 manager, 不经过 UDP socket。"""

    def __init__(self, manager: IpfixManager):
        super().__init__("127.0.0.1", 4739)
        self._manager = manager

    def _send(self, payload, src_ip, src_port, kind, note="",
              observation_domain_id=0, template_id=0):
        import asyncio

        loop = asyncio.get_running_loop()
        loop.create_task(
            self._manager.handle_datagram(payload, src_ip, src_port)
        )
        item = {
            "kind": kind,
            "src_ip": src_ip,
            "src_port": src_port,
            "observation_domain_id": observation_domain_id,
            "template_id": template_id,
            "bytes": len(payload),
            "note": note,
            "payload_hex": payload.hex(),
            "sent_at": 0,
        }
        self.sent.append(item)
        if len(self.sent) > 64:
            self.sent = self.sent[-64:]
        return item


@pytest.fixture
async def harness(tmp_path, monkeypatch):
    monkeypatch.setenv("IPFIX_SPILL_DIR", str(tmp_path / "spill"))
    store = BodyStore(tmp_path / "spill", mem_spill_threshold=4096)
    manager = IpfixManager(store, limit_bytes=128 * 1024)
    sender = DirectSender(manager)
    app = create_app(manager=manager, sender=sender, start_udp=False)

    @asynccontextmanager
    async def runner():
        async with app.router.lifespan_context(app):
            transport = ASGITransport(app=app)
            async with AsyncClient(
                transport=transport, base_url="http://test"
            ) as ac:
                yield ac, manager, sender

    async with runner() as value:
        yield value


ENDPOINT = dict(
    src_ip="127.0.0.1",
    src_port=5555,
    observation_domain_id=42,
    template_id=256,
)


async def test_full_flow_via_http(harness):
    client, _manager, _sender = harness

    # 1) 数据先到 -> 待确认
    resp = await client.post(
        "/samples/data",
        json={**ENDPOINT, "variant": "A", "count": 3,
              "ingress": 1, "egress": 2, "octets": 100},
    )
    assert resp.status_code == 200
    group = resp.json()["group"]
    assert group["status"] == "pending_confirmation"
    assert group["egress_bytes"] == {}
    assert group["pending_datagrams"] == 1

    # 2) 模板后到 -> 补计
    resp = await client.post(
        "/samples/template", json={**ENDPOINT, "variant": "A"}
    )
    group = resp.json()["group"]
    assert group["status"] == "active"
    assert group["egress_bytes"] == {"2": 300}
    assert group["backfill_read_bytes"] > 0

    # 3) 原样重发数据报 -> 判重不累加
    resp = await client.post("/samples/resend", json={"index": 0})
    assert resp.status_code == 200
    group = resp.json()["group"]
    assert group["duplicate_datagrams"] == 1
    assert group["egress_bytes"] == {"2": 300}


async def test_scenario_data_first_then_template(harness):
    client, _m, _s = harness
    resp = await client.post(
        "/samples/scenario",
        json={**ENDPOINT, "order": "data_first", "count": 2,
              "ingress": 1, "egress": 7, "octets": 50, "delay_ms": 0},
    )
    group = resp.json()["group"]
    assert group["status"] == "active"
    assert group["egress_bytes"] == {"7": 100}
    assert len(resp.json()["sent"]) == 2


async def test_over_limit_scenario_via_http(harness):
    client, manager, _sender = harness
    await client.post("/admin/limit", json={"limit_bytes": 32})

    resp = await client.post(
        "/samples/data",
        json={**ENDPOINT, "src_port": 6000,
              "variant": "A", "count": 1, "octets": 10},
    )
    result = resp.json()
    # 36 字节报文超过 32 字节预算 -> 当份丢弃
    assert result["group"]["over_limit_drops"] == 1
    assert result["group"]["incomplete"] is True

    resp = await client.get("/status")
    budget = resp.json()["global_budget"]
    assert budget["limit_bytes"] == 32
    assert budget["peak_bytes"] == 0  # 分配失败不抬高占用

    await client.post("/admin/reset")
    resp = await client.get("/status")
    assert resp.json()["group_count"] == 0
