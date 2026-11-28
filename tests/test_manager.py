"""管理器语义: 待确认/补计、重发去重、预算超限、分组隔离。"""

import asyncio

from app import ipfix
from app.manager import (
    ACTIVE_STATUS,
    PENDING_STATUS,
    IpfixManager,
)

SRC = ("127.0.0.1", 5000)
ODID = 1
TID = 256


def _data(records, variant="A", odid=ODID, tid=TID):
    return ipfix.encode_data(records, variant, odid, template_id=tid)


def _template(variant="A", odid=ODID, tid=TID):
    return ipfix.encode_template(variant, odid, template_id=tid)


async def _send(manager: IpfixManager, raw: bytes, src=SRC):
    return await manager.handle_datagram(raw, src[0], src[1])


async def _query(manager: IpfixManager, src=SRC, odid=ODID, tid=TID):
    return await manager.query(src[0], src[1], odid, tid)


async def test_template_late_pending_then_backfill_by_egress(manager):
    r1 = await _send(manager, _data([(1, 2, 1000), (1, 3, 500)]))
    r2 = await _send(manager, _data([(1, 2, 250)]))
    assert r1["pending"] and r2["pending"]

    q = await _query(manager)
    # 待确认: 显式区别于"出口无流量"
    assert q["status"] == PENDING_STATUS
    assert q["egress_bytes"] == {}
    assert q["pending_datagrams"] == 2
    assert q["pending_bytes"] > 0

    await _send(manager, _template("A"))
    q = await _query(manager)
    assert q["status"] == ACTIVE_STATUS
    assert q["egress_bytes"] == {2: 1250, 3: 500}
    assert q["pending_datagrams"] == 0
    assert q["over_limit_drops"] == 0
    # 补计时实际读取的原报文字节数 = 两份数据报整报长度
    expected = (
        len(_data([(1, 2, 1000), (1, 3, 500)]))
        + len(_data([(1, 2, 250)]))
    )
    assert q["backfill_read_bytes"] == expected
    # 补计完成后待确认预算归零
    assert manager.budget.current_bytes == 0


async def test_template_late_variant_b_uses_correct_offsets(manager):
    # 模板 B: egress 在前; 解码后仍应按真实出接口聚合
    await _send(manager, _data([(7, 8, 300), (9, 8, 400)], variant="B"))
    await _send(manager, _template("B"))
    q = await _query(manager)
    assert q["template_variant"] == "B"
    assert q["egress_bytes"] == {8: 700}


async def test_resend_identical_datagram_is_idempotent(manager):
    raw = _data([(1, 2, 1000)])
    await _send(manager, raw)
    await _send(manager, raw)  # 模板到达前原样重发
    q = await _query(manager)
    assert q["pending_datagrams"] == 1
    assert q["duplicate_datagrams"] == 1

    await _send(manager, _template("A"))
    await _send(manager, raw)  # 模板到达后再原样重发同一份
    q = await _query(manager)
    assert q["egress_bytes"] == {2: 1000}
    assert q["duplicate_datagrams"] == 2
    # data_datagrams 只统计非重复数据报; 重发计入 duplicate_datagrams
    assert q["data_datagrams"] == 1
    assert q["total_datagrams"] == 4  # 数据 + 重复 + 模板 + 模板后重复


async def test_over_limit_drops_only_current_and_marks_incomplete(manager):
    await manager.set_limit(64)  # 极小预算: 一份数据报 (36 字节) 都放不下第二份
    first = _data([(1, 2, 1000)])
    second = _data([(1, 3, 2000)])
    r1 = await _send(manager, first)
    r2 = await _send(manager, second)
    assert r1["pending"] is True
    assert r2["accepted"] is False and r2["reason"] == "over_limit_dropped"

    q = await _query(manager)
    assert q["over_limit_drops"] == 1
    assert q["incomplete"] is True
    assert q["pending_datagrams"] == 1  # 超限的当份未入库

    # 预算恢复后模板到达: 仅存量报文被补计, 丢弃份不复活
    await manager.set_limit(128 * 1024)
    await _send(manager, _template("A"))
    q = await _query(manager)
    assert q["egress_bytes"] == {2: 1000}
    assert q["over_limit_drops"] == 1
    assert q["incomplete"] is True
    assert manager.budget.current_bytes == 0


async def test_four_thousand_records_fit_128kib_and_backfill(manager):
    # 4000 条相同入/出接口记录, 16 字节/条
    raw = _data([(1, 2, 10)] * 4000)
    assert len(raw) == 16 + 4 + 4000 * 16  # 64020
    r = await _send(manager, raw)
    assert r["pending"] is True
    assert manager.budget.peak_bytes <= 128 * 1024

    await _send(manager, _template("A"))
    q = await _query(manager)
    assert q["egress_bytes"] == {2: 4000 * 10}
    assert q["backfill_read_bytes"] == len(raw)
    # 峰值含正文 + 暂算 (4000 条工作记录 + 1 个出口槽)
    assert manager.budget.peak_bytes >= len(raw) + 4000 * 16 + 32
    assert manager.budget.peak_bytes <= 128 * 1024
    assert manager.budget.current_bytes == 0


async def test_groups_are_isolated_and_other_group_keeps_working(manager):
    g2 = ("127.0.0.1", 5001)
    # 组 1 挂起
    await _send(manager, _data([(1, 2, 1000)]), src=SRC)
    # 组 2 模板先到, 正常计入
    await _send(manager, _template("A", odid=2), src=g2)
    await _send(manager, _data([(1, 9, 700)], odid=2), src=g2)

    q1 = await _query(manager, src=SRC, odid=ODID)
    q2 = await _query(manager, src=g2, odid=2)
    assert q1["status"] == PENDING_STATUS and q1["egress_bytes"] == {}
    assert q2["status"] == ACTIVE_STATUS and q2["egress_bytes"] == {9: 700}

    # 组 1 补计不影响组 2
    await _send(manager, _template("A"))
    q1, q2 = await asyncio.gather(
        _query(manager, src=SRC, odid=ODID),
        _query(manager, src=g2, odid=2),
    )
    assert q1["egress_bytes"] == {2: 1000}
    assert q2["egress_bytes"] == {9: 700}


async def test_backfill_snapshot_is_all_or_nothing(manager):
    # 5 份各不相同的挂起报文 (字节不同才不会被判重) + 模板到达期间并发查询:
    # 只能见到补计前空表或补计后全量
    for i in range(5):
        await _send(manager, _data([(1, 2, 100 + i)]))

    seen: list[dict] = []

    async def reader():
        for _ in range(200):
            q = await _query(manager)
            seen.append((q["status"], dict(q["egress_bytes"]), q["pending_datagrams"]))
            await asyncio.sleep(0)

    async def backfiller():
        await asyncio.sleep(0)
        await _send(manager, _template("A"))

    await asyncio.gather(reader(), backfiller())
    valid = [
        (PENDING_STATUS, {}, 5),
        (ACTIVE_STATUS, {2: 500 + sum(range(5))}, 0),
    ]
    assert all(snapshot in valid for snapshot in seen)
    assert (ACTIVE_STATUS, {2: 500 + sum(range(5))}, 0) in seen


async def test_malformed_and_template_conflict_are_rejected(manager):
    await _send(manager, b"\x00" * 10)
    assert manager.malformed_datagrams == 1
    await _send(manager, _template("A"))
    # 同组模板固定: 换成 B 变体属于冲突
    await _send(manager, _template("B"))
    assert manager.malformed_datagrams == 2
    q = await _query(manager)
    assert q["template_variant"] == "A"
