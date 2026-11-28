"""丢包演练单元测试: 序号计划/回绕、缺号区间、限额补发求解器、在途轮次。"""

import random

import pytest

from app import ipfix
from app.drills import (
    SEQ_SPACE,
    DrillConflict,
    DrillNotFound,
    DrillRegistry,
    DrillValidation,
    FillCandidate,
    FillInFlight,
    NoFillInFlight,
    PacketSpec,
    select_fill_packets,
)

TARGET = ("127.0.0.1", 9)  # 无接收端: UDP 发出即弃, 到达用 track_datagram 模拟


def _registry() -> DrillRegistry:
    return DrillRegistry(*TARGET)


def _spec(records, template_id=256, variant="A"):
    return PacketSpec(template_id=template_id, variant=variant, records=records)


# --------------------------------------------------------------------------- #
# 序号计划
# --------------------------------------------------------------------------- #


def test_sequence_plan_wraps_and_templates_hold_no_sequence():
    reg = _registry()
    drill = reg.create(
        observation_domain_id=7,
        start_sequence=SEQ_SPACE - 2,  # 4294967294
        packets=[_spec(3), _spec(2, template_id=257, variant="B"), _spec(4)],
    )
    p0, p1, p2 = drill.packets
    # 序号按记录数递增, 模 2^32 回绕后续编, 换模板不重置
    assert p0.first_sequence == SEQ_SPACE - 2
    assert p1.first_sequence == 1
    assert p2.first_sequence == 3
    assert drill.end_sequence == 7
    assert p0.wrapped is True and p1.wrapped is False
    # 模板报文不占号: 每个模板号一份, 序号字段 = 当前计数器值但不消耗
    assert len(drill.templates) == 2
    for template in drill.templates:
        info = ipfix.peek_header(template.payload)
        assert info is not None and info.record_count is None
        assert info.sequence == SEQ_SPACE - 2
    # 数据报头序号与计划一致
    assert ipfix.peek_header(p2.payload).sequence == 3
    reg.reset_all()


def test_independent_source_port_per_drill():
    reg = _registry()
    d1 = reg.create(observation_domain_id=1, start_sequence=0, packets=[_spec(1)])
    d2 = reg.create(observation_domain_id=1, start_sequence=0, packets=[_spec(1)])
    assert d1.src_port != 0 and d2.src_port != 0
    assert d1.src_port != d2.src_port  # 各自独立源端口
    reg.reset_all()


# --------------------------------------------------------------------------- #
# 缺号区间
# --------------------------------------------------------------------------- #


def test_missing_intervals_merge_split_and_wrap():
    reg = _registry()
    drill = reg.create(
        observation_domain_id=8,
        start_sequence=100,
        packets=[_spec(2), _spec(2), _spec(2)],
        withhold=[0, 1, 2],
    )
    # 全部未到: 相邻段合并为一个区间
    assert drill.missing_intervals() == [
        {"start": 100, "end": 105, "records": 6, "wrapped": False}
    ]
    # 中间的包实收: 区间分裂
    reg.track_datagram(drill.packets[1].payload, drill.src_ip, drill.src_port)
    assert drill.missing_intervals() == [
        {"start": 100, "end": 101, "records": 2, "wrapped": False},
        {"start": 104, "end": 105, "records": 2, "wrapped": False},
    ]
    reg.reset_all()


def test_missing_interval_wraps_across_seq_space():
    reg = _registry()
    drill = reg.create(
        observation_domain_id=8,
        start_sequence=SEQ_SPACE - 1,  # 4294967295
        packets=[_spec(3)],
        withhold=[0],
    )
    # 缺号区间跨过 2^32 回绕点: 4294967295, 0, 1
    assert drill.missing_intervals() == [
        {"start": SEQ_SPACE - 1, "end": 1, "records": 3, "wrapped": True}
    ]
    reg.track_datagram(drill.packets[0].payload, drill.src_ip, drill.src_port)
    assert drill.missing_intervals() == []
    reg.reset_all()


def test_track_counts_duplicates_and_unexpected():
    reg = _registry()
    drill = reg.create(
        observation_domain_id=11, start_sequence=0, packets=[_spec(1)], withhold=[0]
    )
    # 不属于计划的报文
    other = ipfix.encode_data([(1, 2, 100)], "A", 11, template_id=256, sequence=999)
    reg.track_datagram(other, drill.src_ip, drill.src_port)
    assert drill.unexpected_datagrams == 1
    # 模板报文不占号也不登记
    reg.track_datagram(drill.templates[0].payload, drill.src_ip, drill.src_port)
    assert drill.tracked_datagrams == 0
    assert drill.unexpected_datagrams == 1
    # 重复到达
    reg.track_datagram(drill.packets[0].payload, drill.src_ip, drill.src_port)
    reg.track_datagram(drill.packets[0].payload, drill.src_ip, drill.src_port)
    assert drill.tracked_datagrams == 2
    assert drill.duplicate_arrivals == 1
    reg.reset_all()


async def test_received_but_pending_or_over_limit_not_link_loss(manager):
    """已收到却缺模板 / 超本机缓存限额的报文不算链路丢包。"""
    reg = _registry()
    # 缺模板: 数据报实收后进入待确认, 但不算链路丢包
    drill = reg.create(
        observation_domain_id=9,
        start_sequence=0,
        send_templates=False,
        packets=[_spec(2)],
    )
    raw = drill.packets[0].payload
    reg.track_datagram(raw, drill.src_ip, drill.src_port)  # 采集端先按实收登记
    result = await manager.handle_datagram(raw, drill.src_ip, drill.src_port)
    assert result["pending"] is True  # 缺模板 -> 待确认
    assert drill.missing_intervals() == []

    # 超本机缓存限额: 数据报实收后被丢弃, 同样不算链路丢包
    drill2 = reg.create(
        observation_domain_id=10,
        start_sequence=0,
        send_templates=False,
        packets=[_spec(2)],
    )
    await manager.set_limit(1)
    raw2 = drill2.packets[0].payload
    reg.track_datagram(raw2, drill2.src_ip, drill2.src_port)
    result = await manager.handle_datagram(raw2, drill2.src_ip, drill2.src_port)
    assert result["accepted"] is False
    assert result["reason"] == "over_limit_dropped"
    assert drill2.missing_intervals() == []
    reg.reset_all()


# --------------------------------------------------------------------------- #
# 限额补发求解器
# --------------------------------------------------------------------------- #


def _brute_force(items, budget):
    """穷举参照 (仅测试用): 返回 (最多记录数, 该最优下的最小字节数)。"""
    best_value, best_weight = 0, 0
    for mask in range(1 << len(items)):
        weight = sum(items[i][0] for i in range(len(items)) if mask >> i & 1)
        if weight > budget:
            continue
        value = sum(items[i][1] for i in range(len(items)) if mask >> i & 1)
        if value > best_value or (value == best_value and weight < best_weight):
            best_value, best_weight = value, weight
    return best_value, best_weight


def test_solver_matches_brute_force_on_random_cases():
    rng = random.Random(20261128)
    for _ in range(300):
        n = rng.randint(0, 12)
        items = [(rng.randint(1, 100), rng.randint(1, 10), i) for i in range(n)]
        budget = rng.randint(0, 300)
        candidates = [
            FillCandidate(index=i, weight=w, value=v) for w, v, i in items
        ]
        chosen = select_fill_packets(candidates, budget)
        weight = sum(items[i][0] for i in chosen)
        value = sum(items[i][1] for i in chosen)
        assert weight <= budget
        assert (value, weight) == _brute_force(items, budget)


def test_solver_huge_budget_without_byte_table():
    # 预算 10^15: 逐字节建表的解法在此必然卡死/爆内存; 中间相遇瞬间返回全部
    candidates = [FillCandidate(i, 36 + 16 * i, 1 + i) for i in range(24)]
    assert select_fill_packets(candidates, 10**15) == list(range(24))


def test_solver_tiebreak_prefers_fewer_bytes_and_is_deterministic():
    # p0: 36B/1条, p1: 100B/5条, p2: 68B/3条, p3: 52B/2条
    candidates = [
        FillCandidate(0, 36, 1),
        FillCandidate(1, 100, 5),
        FillCandidate(2, 68, 3),
        FillCandidate(3, 52, 2),
    ]
    # 预算 120: 最多补 5 条, {p1}=100B 与 {p2,p3}=120B 并列 -> 取字节更小的 {p1}
    assert select_fill_packets(candidates, 120) == [1]
    # 预算 156: {p1,p3} = 7 条 / 152B 最优
    assert select_fill_packets(candidates, 156) == [1, 3]
    # 确定性: 同输入同输出
    assert select_fill_packets(candidates, 156) == [1, 3]
    # 边界
    assert select_fill_packets(candidates, 35) == []
    assert select_fill_packets(candidates, 36) == [0]
    assert select_fill_packets(candidates, 0) == []
    assert select_fill_packets([], 100) == []


# --------------------------------------------------------------------------- #
# 补发轮次
# --------------------------------------------------------------------------- #


def test_fill_rounds_in_flight_and_unarrived_retry():
    reg = _registry()
    drill = reg.create(
        observation_domain_id=5,
        start_sequence=100,
        packets=[_spec(3), _spec(2)],
        withhold=[0, 1],
    )
    # 模拟包 0 实收 (包 1 仍缺)
    reg.track_datagram(drill.packets[0].payload, drill.src_ip, drill.src_port)
    assert drill.missing_intervals() == [
        {"start": 103, "end": 104, "records": 2, "wrapped": False}
    ]

    # 预算不足 -> 空选, 不进入在途
    result = drill.fill(10)
    assert result["selected"] == [] and result["in_flight"] is False
    assert result["bytes_sent"] == 0

    # 预算足够 -> 补发暂扣包, 进入在途
    result = drill.fill(1000)
    assert result["in_flight"] is True
    assert result["bytes_sent"] == drill.packets[1].size
    assert [s["index"] for s in result["selected"]] == [1]

    # 在途 -> 拒绝新一轮
    with pytest.raises(FillInFlight):
        drill.fill(1000)

    # 结束轮次 (无接收端, 补发的包未到达)
    round_info = drill.complete_fill()
    assert round_info.no == 1 and round_info.arrived_packets == 0
    with pytest.raises(NoFillInFlight):
        drill.complete_fill()

    # 未到的包下轮仍可补
    result = drill.fill(1000)
    assert [s["index"] for s in result["selected"]] == [1]
    drill.complete_fill()

    # 包 1 终于实收 -> 无候选, 不再补发
    reg.track_datagram(drill.packets[1].payload, drill.src_ip, drill.src_port)
    result = drill.fill(1000)
    assert result["candidates"] == 0 and result["selected"] == []
    assert drill.missing_intervals() == []
    reg.reset_all()


# --------------------------------------------------------------------------- #
# 校验与冲突
# --------------------------------------------------------------------------- #


def test_plan_validation():
    reg = _registry()
    with pytest.raises(DrillValidation):  # 超过 24 份
        reg.create(
            observation_domain_id=1, start_sequence=0, packets=[_spec(1)] * 25
        )
    with pytest.raises(DrillValidation):  # 同号模板 A/B 变体冲突
        reg.create(
            observation_domain_id=1,
            start_sequence=0,
            packets=[_spec(1), _spec(1, variant="B")],
        )
    with pytest.raises(DrillValidation):  # withhold 越界
        reg.create(
            observation_domain_id=1, start_sequence=0, packets=[_spec(1)],
            withhold=[1],
        )
    with pytest.raises(DrillValidation):  # withhold 重复
        reg.create(
            observation_domain_id=1, start_sequence=0, packets=[_spec(1)],
            withhold=[0, 0],
        )
    with pytest.raises(DrillValidation):  # 起始序号超 32 位
        reg.create(
            observation_domain_id=1, start_sequence=SEQ_SPACE, packets=[_spec(1)]
        )
    reg.reset_all()


def test_duplicate_endpoint_rejected():
    reg = _registry()
    drill = reg.create(observation_domain_id=1, start_sequence=0, packets=[_spec(1)])
    with pytest.raises(DrillConflict):
        reg.create(
            observation_domain_id=2,
            start_sequence=0,
            src_port=drill.src_port,  # 同一源端口无法再绑
            packets=[_spec(1)],
        )
    reg.reset_all()


def test_delete_and_unknown_drill():
    reg = _registry()
    drill = reg.create(observation_domain_id=1, start_sequence=0, packets=[_spec(1)])
    reg.delete(drill.id)
    with pytest.raises(DrillNotFound):
        reg.get(drill.id)
    with pytest.raises(DrillNotFound):
        reg.delete(drill.id)
