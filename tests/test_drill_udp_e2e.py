"""丢包演练真实 loopback UDP 端到端:

暂扣原包模拟链路丢包 -> 按 UDP 实收查缺号 -> 限额补发 -> 补齐;
覆盖序号回绕、在途拒绝、已收但缺模板/超限不算链路丢包。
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


@pytest.fixture
async def harness(tmp_path, monkeypatch):
    port = _free_udp_port()
    monkeypatch.setenv("IPFIX_UDP_HOST", "127.0.0.1")
    monkeypatch.setenv("IPFIX_UDP_PORT", str(port))
    monkeypatch.setenv("IPFIX_SPILL_DIR", str(tmp_path / "spill"))

    store = BodyStore(tmp_path / "spill")
    manager = IpfixManager(store, limit_bytes=128 * 1024)
    sender = SampleSender("127.0.0.1", port)
    app = create_app(manager=manager, sender=sender, start_udp=True)

    @asynccontextmanager
    async def runner():
        async with app.router.lifespan_context(app):
            transport = ASGITransport(app=app)
            async with AsyncClient(
                transport=transport, base_url="http://test"
            ) as ac:
                yield ac, manager

    async with runner() as value:
        yield value


async def _group(client, src_port, odid, tid):
    resp = await client.post(
        "/groups/query",
        json={
            "src_ip": "127.0.0.1",
            "src_port": src_port,
            "observation_domain_id": odid,
            "template_id": tid,
        },
    )
    return resp.json()


async def test_budgeted_fill_rounds_over_real_udp(harness):
    client, _manager = harness

    # 4 份数据报全部暂扣: 模拟整段链路丢包
    resp = await client.post(
        "/drills",
        json={
            "observation_domain_id": 77,
            "start_sequence": 1000,
            "withhold": [0, 1, 2, 3],
            "packets": [
                {"template_id": 256, "variant": "A", "records": 1},  # 36B
                {"template_id": 256, "variant": "A", "records": 5},  # 100B
                {"template_id": 257, "variant": "B", "records": 3},  # 68B
                {"template_id": 256, "variant": "A", "records": 2},  # 52B
            ],
        },
    )
    assert resp.status_code == 201
    drill = resp.json()
    drill_id = drill["drill_id"]
    # 序号按记录数递增, 换模板 (257/B) 不重置
    assert [p["first_sequence"] for p in drill["packets"]] == [1000, 1001, 1006, 1009]
    assert drill["end_sequence"] == 1011
    assert drill["src_port"] != 0  # 独立源端口

    # 缺号区间: 1000..1010 共 11 个
    resp = await client.get(f"/drills/{drill_id}/missing")
    assert resp.json()["missing"] == [
        {"start": 1000, "end": 1010, "records": 11, "wrapped": False}
    ]

    # 限额补发: 预算 120B -> 最多补 5 条, {p1}=100B 优于 {p2,p3}=120B
    resp = await client.post(f"/drills/{drill_id}/fill", json={"budget_bytes": 120})
    body = resp.json()
    assert [s["index"] for s in body["selected"]] == [1]
    assert body["bytes_sent"] == 100
    assert body["records_to_fill"] == 5
    assert body["in_flight"] is True
    # 补发的包经 UDP 实收 -> 当前缺号缩小 (响应内为 flush 后的缺号)
    assert body["missing"] == [
        {"start": 1000, "end": 1000, "records": 1, "wrapped": False},
        {"start": 1006, "end": 1010, "records": 5, "wrapped": False},
    ]

    # 同一演练已有补发在途 -> 拒绝新一轮
    resp = await client.post(f"/drills/{drill_id}/fill", json={"budget_bytes": 1000})
    assert resp.status_code == 409

    # 结束在途轮次: 本轮 1 包已到达
    resp = await client.post(f"/drills/{drill_id}/fill/complete")
    assert resp.status_code == 200
    assert resp.json()["completed"]["arrived_packets"] == 1

    # 第二轮: 预算 200B 装下剩余全部 (36+68+52=156B, 6 条)
    resp = await client.post(f"/drills/{drill_id}/fill", json={"budget_bytes": 200})
    body = resp.json()
    assert [s["index"] for s in body["selected"]] == [0, 2, 3]
    assert body["bytes_sent"] == 156
    resp = await client.post(f"/drills/{drill_id}/fill/complete")
    assert resp.json()["missing"] == []

    # 无缺失 -> 新一轮空选且不进入在途
    resp = await client.post(f"/drills/{drill_id}/fill", json={"budget_bytes": 200})
    body = resp.json()
    assert body["selected"] == [] and body["in_flight"] is False

    # 出口计数同步补齐: tid256 共 8 条 * 100B, tid257 共 3 条 * 100B
    port = drill["src_port"]
    assert (await _group(client, port, 77, 256))["egress_bytes"] == {"2": 800}
    assert (await _group(client, port, 77, 257))["egress_bytes"] == {"2": 300}


async def test_sequence_wraparound_over_real_udp(harness):
    client, _manager = harness

    resp = await client.post(
        "/drills",
        json={
            "observation_domain_id": 78,
            "start_sequence": 4294967295,  # 2^32 - 1
            "withhold": [0, 1],
            "packets": [
                {"template_id": 256, "variant": "A", "records": 1},
                {"template_id": 257, "variant": "B", "records": 3},
                {"template_id": 256, "variant": "A", "records": 2},
            ],
        },
    )
    assert resp.status_code == 201
    drill = resp.json()
    drill_id = drill["drill_id"]
    # 回绕后接着编号, 换模板不重置: 4294967295 -> 0 -> 3
    assert [p["first_sequence"] for p in drill["packets"]] == [4294967295, 0, 3]
    assert drill["end_sequence"] == 5
    # 未暂扣的包 2 已实收
    assert drill["packets"][2]["received"] is True

    # 缺号区间跨过 2^32 回绕点: 4294967295, 0, 1, 2
    resp = await client.get(f"/drills/{drill_id}/missing")
    assert resp.json()["missing"] == [
        {"start": 4294967295, "end": 2, "records": 4, "wrapped": True}
    ]

    # 一轮补齐 (36B + 68B = 104B)
    resp = await client.post(f"/drills/{drill_id}/fill", json={"budget_bytes": 1000})
    body = resp.json()
    assert [s["index"] for s in body["selected"]] == [0, 1]
    assert body["bytes_sent"] == 104
    resp = await client.post(f"/drills/{drill_id}/fill/complete")
    assert resp.json()["missing"] == []


async def test_received_but_pending_or_over_limit_not_link_loss(harness):
    client, _manager = harness

    # 缺模板: 数据报实收 -> 待确认, 但不算链路丢包
    resp = await client.post(
        "/drills",
        json={
            "observation_domain_id": 79,
            "start_sequence": 0,
            "send_templates": False,
            "packets": [{"template_id": 256, "variant": "A", "records": 2}],
        },
    )
    drill = resp.json()
    resp = await client.get(f"/drills/{drill['drill_id']}/missing")
    assert resp.json()["missing"] == []
    group = await _group(client, drill["src_port"], 79, 256)
    assert group["status"] == "pending_confirmation"
    assert group["pending_datagrams"] == 1

    # 超本机缓存限额: 数据报实收后被丢弃, 同样不算链路丢包
    await client.post("/admin/limit", json={"limit_bytes": 40})
    resp = await client.post(
        "/drills",
        json={
            "observation_domain_id": 80,
            "start_sequence": 0,
            "send_templates": False,
            "packets": [{"template_id": 256, "variant": "A", "records": 2}],
        },
    )
    drill = resp.json()
    resp = await client.get(f"/drills/{drill['drill_id']}/missing")
    assert resp.json()["missing"] == []
    group = await _group(client, drill["src_port"], 80, 256)
    assert group["over_limit_drops"] == 1
    assert group["incomplete"] is True
    await client.post("/admin/limit", json={"limit_bytes": 131072})


async def test_drill_validation_and_lifecycle(harness):
    client, _manager = harness

    base = {"observation_domain_id": 90, "start_sequence": 0}
    # 超过 24 份
    resp = await client.post(
        "/drills",
        json={
            **base,
            "packets": [
                {"template_id": 256, "variant": "A", "records": 1}
            ] * 25,
        },
    )
    assert resp.status_code == 422
    # 同号模板 A/B 变体冲突
    resp = await client.post(
        "/drills",
        json={
            **base,
            "packets": [
                {"template_id": 256, "variant": "A", "records": 1},
                {"template_id": 256, "variant": "B", "records": 1},
            ],
        },
    )
    assert resp.status_code == 422
    # withhold 越界
    resp = await client.post(
        "/drills",
        json={
            **base,
            "withhold": [3],
            "packets": [{"template_id": 256, "variant": "A", "records": 1}],
        },
    )
    assert resp.status_code == 422
    # 起始序号超 32 位
    resp = await client.post(
        "/drills",
        json={
            "observation_domain_id": 90,
            "start_sequence": 4294967296,
            "packets": [{"template_id": 256, "variant": "A", "records": 1}],
        },
    )
    assert resp.status_code == 422

    # 未知演练 404; 无在途时结束轮次 409
    assert (await client.get("/drills/nope/missing")).status_code == 404
    resp = await client.post(
        "/drills",
        json={**base, "packets": [{"template_id": 256, "variant": "A", "records": 1}]},
    )
    drill_id = resp.json()["drill_id"]
    assert (
        await client.post(f"/drills/{drill_id}/fill/complete")
    ).status_code == 409

    # 删除后 404, 列表收缩
    assert (await client.delete(f"/drills/{drill_id}")).status_code == 200
    assert (await client.get(f"/drills/{drill_id}")).status_code == 404
