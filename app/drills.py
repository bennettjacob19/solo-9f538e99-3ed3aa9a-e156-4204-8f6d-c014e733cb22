"""链路丢包演练与限额补发。

语义约定:
  * 每个演练 (drill) 绑定独立 UDP 源端口实发: 观察域 + 32 位起始序号 +
    至多 24 份单集合数据报 (模板号 / A/B 变体 / 记录数)。
  * 序号按记录数递增, 模 2^32 回绕后续编, 换模板不重置, 模板报文不占号
    (模板报文头中的序号字段填当前计数器值, 但不消耗序号)。
  * 创建时可暂扣 (withhold) 指定数据报模拟链路丢包。
  * 采集端在任何业务处理之前按 UDP 实收登记到达: 已收到却缺模板或超出
    本机缓存限额的报文仍算到达, 不算链路丢包, 也不进入补发候选。
  * 补发: 每轮给定 UDP 净荷总字节上限, 从派发时尚未到达的原包中精确选出
    能补回最多缺号 (记录数) 的组合, 用原端口原字节补发; 同一演练已有补发
    在途时拒绝新一轮, 由网管显式结束在途轮次 (UDP 无 ACK, 在途窗口由
    网管确认缺号查询结果后关闭)。未到的包下轮仍可补。
  * 求解器: 中间相遇 (meet-in-the-middle) 精确背包, 不按预算逐字节建表,
    也不穷举全部 2^24 组合 (见 select_fill_packets 注释)。
"""

from __future__ import annotations

import bisect
import socket
import time
import uuid
from dataclasses import dataclass, field

from . import ipfix

SEQ_SPACE = 1 << 32  # 32 位序号空间

MAX_PACKETS = 24                 # 每场演练至多 24 份数据报
MAX_RECORDS_PER_PACKET = 4092    # 单集合报文: 20 + 16N <= 65507 (UDP 净荷上限)
MAX_DRILLS = 16                  # 同时存活的演练上限 (每演练持有原包字节)

# 演练数据报的记录内容固定 (演示用, 确定可预期): (ingress, egress, octets)
DRILL_RECORD = (1, 2, 100)


class DrillError(Exception):
    """演练相关错误基类。"""


class DrillNotFound(DrillError):
    """演练不存在。"""


class DrillConflict(DrillError):
    """资源冲突: 端点已被占用 / 演练数量超限。"""


class DrillValidation(DrillError):
    """演练计划不合法。"""


class FillInFlight(DrillError):
    """同一演练已有补发在途。"""


class NoFillInFlight(DrillError):
    """当前没有在途补发轮可结束。"""


def seq_add(seq: int, n: int) -> int:
    """序号前进 n 个记录, 模 2^32 回绕后续编。"""

    return (seq + n) % SEQ_SPACE


def _interval(start: int, records: int) -> dict:
    """缺号区间: [start, end] 闭区间 (序号模 2^32), wrapped 表示跨过回绕点。"""

    return {
        "start": start,
        "end": seq_add(start, records - 1),
        "records": records,
        "wrapped": start + records > SEQ_SPACE,
    }


# --------------------------------------------------------------------------- #
# 限额补发求解器
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class FillCandidate:
    index: int   # 原包在演练计划中的下标
    weight: int  # UDP 净荷字节数
    value: int   # 可补回的缺号数 (该包记录数)


def select_fill_packets(candidates: list[FillCandidate], budget_bytes: int) -> list[int]:
    """在字节预算内精确选出能补回最多缺号的原包组合, 返回其下标 (升序)。

    中间相遇 (meet-in-the-middle):
      * 不按预算逐字节建表 —— 预算可以是任意大的整数, 全程没有以字节为
        下标的数组;
      * 不穷举全部 2^n 组合 —— 把 n<=24 个候选拆成两半, 各枚举 2^(n/2)
        个子集 (n=24 时各 4096 个), 对左半按重量排序并做优势剪枝
        (重量不减时价值严格递增才保留), 右半每个子集二分查找左半最优
        配对, 复杂度 O(n * 2^(n/2))。

    目标: 先最大化补回记录数, 并列时取实发字节数更小的组合 (确定性)。
    """

    items = [
        (c.weight, c.value, c.index)
        for c in candidates
        if c.value > 0 and 0 < c.weight <= budget_bytes
    ]
    if not items or budget_bytes <= 0:
        return []
    half = len(items) // 2
    left, right = items[:half], items[half:]

    def _subsets(part: list[tuple[int, int, int]]) -> list[tuple[int, int, int]]:
        out = [(0, 0, 0)]  # (重量, 价值, 位掩码)
        for bit, (w, v, _idx) in enumerate(part):
            out += [(ow + w, ov + v, om | (1 << bit)) for ow, ov, om in out]
        return out

    # 左半: 排序 + 优势剪枝后, weights 与 values 均严格递增
    left_subs = sorted(_subsets(left), key=lambda t: (t[0], -t[1]))
    weights: list[int] = []
    values: list[int] = []
    masks: list[int] = []
    best_so_far = -1
    for w, v, m in left_subs:
        if v > best_so_far:
            weights.append(w)
            values.append(v)
            masks.append(m)
            best_so_far = v

    best_value, best_weight = 0, 0
    best_lmask = best_rmask = 0
    for w2, v2, m2 in _subsets(right):
        if w2 > budget_bytes:
            continue
        i = bisect.bisect_right(weights, budget_bytes - w2) - 1
        w1, v1, m1 = (weights[i], values[i], masks[i]) if i >= 0 else (0, 0, 0)
        value, weight = v1 + v2, w1 + w2
        if value > best_value or (value == best_value and weight < best_weight):
            best_value, best_weight = value, weight
            best_lmask, best_rmask = m1, m2

    chosen = [idx for bit, (_w, _v, idx) in enumerate(left) if best_lmask >> bit & 1]
    chosen += [idx for bit, (_w, _v, idx) in enumerate(right) if best_rmask >> bit & 1]
    return sorted(chosen)


# --------------------------------------------------------------------------- #
# 演练计划与状态
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class PacketSpec:
    template_id: int
    variant: str  # "A" / "B"
    records: int


@dataclass
class PlannedPacket:
    index: int
    template_id: int
    variant: str
    records: int
    first_sequence: int
    payload: bytes          # 原包字节, 补发时原样重发
    withheld: bool = False  # 创建时暂扣 (模拟链路丢包)
    send_count: int = 0
    arrivals: int = 0       # 采集端按 UDP 实收登记的到达次数

    @property
    def received(self) -> bool:
        return self.arrivals > 0

    @property
    def size(self) -> int:
        return len(self.payload)

    @property
    def last_sequence(self) -> int:
        return seq_add(self.first_sequence, self.records - 1)

    @property
    def wrapped(self) -> bool:
        return self.first_sequence + self.records > SEQ_SPACE

    def summary(self) -> dict:
        return {
            "index": self.index,
            "template_id": self.template_id,
            "variant": self.variant,
            "records": self.records,
            "first_sequence": self.first_sequence,
            "last_sequence": self.last_sequence,
            "wrapped": self.wrapped,
            "bytes": self.size,
            "withheld": self.withheld,
            "send_count": self.send_count,
            "received": self.received,
            "arrivals": self.arrivals,
        }


@dataclass
class TemplateSend:
    template_id: int
    variant: str
    payload: bytes
    send_count: int = 0

    def summary(self) -> dict:
        return {
            "template_id": self.template_id,
            "variant": self.variant,
            "bytes": len(self.payload),
            "send_count": self.send_count,
        }


@dataclass
class FillRound:
    no: int
    packet_indices: list[int]
    bytes_sent: int
    records: int
    dispatched_at: float
    completed_at: float | None = None
    arrived_packets: int = 0  # 结束轮次时统计: 本轮补发中已到达的包数

    def summary(self) -> dict:
        return {
            "round": self.no,
            "packet_indices": self.packet_indices,
            "bytes_sent": self.bytes_sent,
            "records": self.records,
            "dispatched_at": self.dispatched_at,
            "completed_at": self.completed_at,
            "arrived_packets": self.arrived_packets,
        }


def _validate_specs(specs: list[PacketSpec]) -> None:
    if not 1 <= len(specs) <= MAX_PACKETS:
        raise DrillValidation(
            f"数据报份数须在 1..{MAX_PACKETS} 之间, 实际 {len(specs)}"
        )
    variants: dict[int, str] = {}
    for spec in specs:
        if not 256 <= spec.template_id <= 65535:
            raise DrillValidation(f"模板号须在 256..65535, 实际 {spec.template_id}")
        if spec.variant not in ("A", "B"):
            raise DrillValidation(f"未知模板变体 {spec.variant!r}, 仅支持 A/B")
        if not 1 <= spec.records <= MAX_RECORDS_PER_PACKET:
            raise DrillValidation(
                f"记录数须在 1..{MAX_RECORDS_PER_PACKET}, 实际 {spec.records}"
            )
        prev = variants.setdefault(spec.template_id, spec.variant)
        if prev != spec.variant:
            raise DrillValidation(
                f"模板 {spec.template_id} 的 A/B 变体不一致 ({prev}/{spec.variant})"
            )


class Drill:
    """一场丢包演练: 独立源端口 + 发送计划 + 到达登记 + 补发轮次。"""

    def __init__(
        self,
        drill_id: str,
        target: tuple[str, int],
        *,
        observation_domain_id: int,
        start_sequence: int,
        src_ip: str,
        src_port: int,
        send_templates: bool,
        specs: list[PacketSpec],
        withhold: list[int],
    ):
        _validate_specs(specs)
        withhold_set = set(withhold)
        if len(withhold_set) != len(withhold) or any(
            not 0 <= i < len(specs) for i in withhold_set
        ):
            raise DrillValidation("withhold 含重复或越界的数据报下标")
        if not 0 <= start_sequence < SEQ_SPACE:
            raise DrillValidation("起始序号须为 32 位无符号整数")

        self.id = drill_id
        self.target = target
        self.observation_domain_id = observation_domain_id
        self.start_sequence = start_sequence
        self.src_ip = src_ip
        self.send_templates = send_templates
        self.created_at = time.time()

        # 独立 UDP 源端口 (0 = 内核分配, 分配后读回实际端口)
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            self._sock.bind((src_ip, src_port))
        except OSError as exc:
            self._sock.close()
            raise DrillConflict(
                f"独立源端口绑定失败 {src_ip}:{src_port}: {exc}"
            ) from exc
        self.src_port: int = self._sock.getsockname()[1]

        # 数据报计划: 序号按记录数递增, 模 2^32 回绕后续编, 换模板不重置
        export_time = int(time.time())
        seq = start_sequence
        self.packets: list[PlannedPacket] = []
        for i, spec in enumerate(specs):
            payload = ipfix.encode_data(
                [DRILL_RECORD] * spec.records,
                spec.variant,
                observation_domain_id,
                template_id=spec.template_id,
                export_time=export_time,
                sequence=seq,
            )
            self.packets.append(
                PlannedPacket(
                    index=i,
                    template_id=spec.template_id,
                    variant=spec.variant,
                    records=spec.records,
                    first_sequence=seq,
                    payload=payload,
                    withheld=i in withhold_set,
                )
            )
            seq = seq_add(seq, spec.records)
        self.end_sequence = seq  # 下一个可用序号 (本演练未占用)
        self.withhold = sorted(withhold_set)

        # 模板报文: 每个模板号一份, 序号为当前计数器值 (模板报文不占号)
        variants: dict[int, str] = {}
        for spec in specs:
            variants.setdefault(spec.template_id, spec.variant)
        self.templates = [
            TemplateSend(
                template_id=tid,
                variant=variant,
                payload=ipfix.encode_template(
                    variant,
                    observation_domain_id,
                    template_id=tid,
                    export_time=export_time,
                    sequence=start_sequence,
                ),
            )
            for tid, variant in variants.items()
        ]

        self.tracked_datagrams = 0     # 命中计划包的实收报文数
        self.unexpected_datagrams = 0  # 本端点上不属于计划的实收报文数
        self.duplicate_arrivals = 0    # 已到达包再次实收 (补发重复等)
        self.in_flight: FillRound | None = None
        self.rounds: list[FillRound] = []

    # ------------------------------------------------------------------ #
    # 发送
    # ------------------------------------------------------------------ #

    def _send(self, payload: bytes) -> None:
        self._sock.sendto(payload, self.target)

    def send_initial(self) -> None:
        """按计划实发: 先模板 (可关), 再逐份数据报 (暂扣的跳过)。"""

        if self.send_templates:
            for template in self.templates:
                self._send(template.payload)
                template.send_count += 1
        for packet in self.packets:
            if not packet.withheld:
                self._send(packet.payload)
                packet.send_count += 1

    def close(self) -> None:
        self._sock.close()

    # ------------------------------------------------------------------ #
    # 到达登记 (采集端按 UDP 实收调用, 先于缺模板/预算等业务处理)
    # ------------------------------------------------------------------ #

    def track(self, sequence: int, template_id: int, records: int) -> bool:
        for packet in self.packets:
            if (
                packet.first_sequence == sequence
                and packet.template_id == template_id
                and packet.records == records
            ):
                if packet.arrivals:
                    self.duplicate_arrivals += 1
                packet.arrivals += 1
                self.tracked_datagrams += 1
                return True
        self.unexpected_datagrams += 1
        return False

    # ------------------------------------------------------------------ #
    # 缺号查询
    # ------------------------------------------------------------------ #

    def missing_intervals(self) -> list[dict]:
        """按 UDP 实收计算缺号区间: 计划中未到达包的序号段, 相邻段合并。"""

        intervals: list[dict] = []
        start: int | None = None
        total = 0
        for packet in self.packets:
            if packet.received:
                if total:
                    intervals.append(_interval(start, total))  # type: ignore[arg-type]
                    total = 0
            else:
                if not total:
                    start = packet.first_sequence
                total += packet.records
        if total:
            intervals.append(_interval(start, total))  # type: ignore[arg-type]
        return intervals

    # ------------------------------------------------------------------ #
    # 限额补发
    # ------------------------------------------------------------------ #

    def fill(self, budget_bytes: int) -> dict:
        """一轮补发: 在字节预算内精确选出补回最多缺号的未到原包并实发。"""

        if self.in_flight is not None:
            raise FillInFlight(
                f"演练 {self.id} 第 {self.in_flight.no} 轮补发仍在途, "
                "请先调用 fill/complete 结束该轮"
            )
        # 派发时尚未到达的原包才是候选 (已收但缺模板/超限的不算链路丢包)
        candidates = [
            FillCandidate(packet.index, packet.size, packet.records)
            for packet in self.packets
            if not packet.received
        ]
        missing_at_dispatch = self.missing_intervals()
        chosen = select_fill_packets(candidates, budget_bytes)

        selected: list[PlannedPacket] = []
        for index in chosen:
            packet = self.packets[index]
            self._send(packet.payload)  # 原端口原字节补发
            packet.send_count += 1
            selected.append(packet)

        round_info: FillRound | None = None
        if selected:
            round_info = FillRound(
                no=len(self.rounds) + 1,
                packet_indices=[p.index for p in selected],
                bytes_sent=sum(p.size for p in selected),
                records=sum(p.records for p in selected),
                dispatched_at=time.time(),
            )
            self.in_flight = round_info

        return {
            "round": round_info.no if round_info else None,
            "in_flight": round_info is not None,
            "budget_bytes": budget_bytes,
            "candidates": len(candidates),
            "selected": [p.summary() for p in selected],
            "bytes_sent": round_info.bytes_sent if round_info else 0,
            "records_to_fill": round_info.records if round_info else 0,
            "missing_at_dispatch": missing_at_dispatch,
        }

    def complete_fill(self) -> FillRound:
        """结束在途补发轮 (网管确认缺号查询结果后调用)。"""

        if self.in_flight is None:
            raise NoFillInFlight(f"演练 {self.id} 当前没有在途补发轮")
        round_info = self.in_flight
        round_info.completed_at = time.time()
        round_info.arrived_packets = sum(
            1 for i in round_info.packet_indices if self.packets[i].received
        )
        self.rounds.append(round_info)
        self.in_flight = None
        return round_info

    # ------------------------------------------------------------------ #
    # 展示
    # ------------------------------------------------------------------ #

    def detail(self) -> dict:
        missing = self.missing_intervals()
        received = sum(1 for p in self.packets if p.received)
        return {
            "drill_id": self.id,
            "observation_domain_id": self.observation_domain_id,
            "start_sequence": self.start_sequence,
            "end_sequence": self.end_sequence,
            "src_ip": self.src_ip,
            "src_port": self.src_port,
            "target": f"{self.target[0]}:{self.target[1]}",
            "send_templates": self.send_templates,
            "withhold": self.withhold,
            "templates": [t.summary() for t in self.templates],
            "packets": [p.summary() for p in self.packets],
            "totals": {
                "packets": len(self.packets),
                "records": sum(p.records for p in self.packets),
                "received_packets": received,
                "missing_packets": len(self.packets) - received,
                "missing_records": sum(i["records"] for i in missing),
            },
            "missing": missing,
            "fill": {
                "in_flight": self.in_flight.summary() if self.in_flight else None,
                "rounds_completed": len(self.rounds),
                "rounds": [r.summary() for r in self.rounds],
            },
            "stats": {
                "tracked_datagrams": self.tracked_datagrams,
                "unexpected_datagrams": self.unexpected_datagrams,
                "duplicate_arrivals": self.duplicate_arrivals,
            },
            "created_at": self.created_at,
        }


# --------------------------------------------------------------------------- #
# 演练注册表
# --------------------------------------------------------------------------- #


class DrillRegistry:
    """管理全部演练, 并接收采集端「按 UDP 实收」的到达登记。"""

    def __init__(
        self,
        target_host: str = "127.0.0.1",
        target_port: int = 4739,
        max_drills: int = MAX_DRILLS,
    ):
        self._target = (target_host, target_port)
        self._max_drills = max_drills
        self._drills: dict[str, Drill] = {}
        self._by_endpoint: dict[tuple[str, int, int], str] = {}

    def create(
        self,
        *,
        observation_domain_id: int,
        start_sequence: int,
        src_ip: str = "127.0.0.1",
        src_port: int = 0,
        send_templates: bool = True,
        packets: list[PacketSpec],
        withhold: list[int] | None = None,
    ) -> Drill:
        if len(self._drills) >= self._max_drills:
            raise DrillConflict(f"演练数量已达上限 {self._max_drills}")
        drill = Drill(
            uuid.uuid4().hex[:12],
            self._target,
            observation_domain_id=observation_domain_id,
            start_sequence=start_sequence,
            src_ip=src_ip,
            src_port=src_port,
            send_templates=send_templates,
            specs=list(packets),
            withhold=list(withhold or []),
        )
        key = (drill.src_ip, drill.src_port, drill.observation_domain_id)
        if key in self._by_endpoint:
            drill.close()
            raise DrillConflict(
                f"端点 {key[0]}:{key[1]} 观察域 {key[2]} 已有演练"
            )
        self._drills[drill.id] = drill
        self._by_endpoint[key] = drill.id
        try:
            drill.send_initial()
        except Exception:
            self._drills.pop(drill.id, None)
            self._by_endpoint.pop(key, None)
            drill.close()
            raise
        return drill

    def get(self, drill_id: str) -> Drill:
        drill = self._drills.get(drill_id)
        if drill is None:
            raise DrillNotFound(f"演练 {drill_id} 不存在")
        return drill

    def delete(self, drill_id: str) -> Drill:
        drill = self.get(drill_id)
        self._drills.pop(drill.id, None)
        self._by_endpoint.pop(
            (drill.src_ip, drill.src_port, drill.observation_domain_id), None
        )
        drill.close()
        return drill

    def reset_all(self) -> None:
        for drill in self._drills.values():
            drill.close()
        self._drills.clear()
        self._by_endpoint.clear()

    def list(self) -> list[dict]:
        return [drill.detail() for drill in self._drills.values()]

    def track_datagram(self, data: bytes, src_ip: str, src_port: int) -> None:
        """采集端入口: 按 UDP 实收登记到达 (先于缺模板/预算等业务处理)。

        已收到却缺模板或超出本机缓存限额的报文在这里已登记为到达,
        因此不算链路丢包, 也不会进入补发候选。
        """

        info = ipfix.peek_header(data)
        if info is None or info.record_count is None:
            return  # 畸形或模板报文 (模板报文不占号)
        drill_id = self._by_endpoint.get(
            (src_ip, src_port, info.observation_domain_id)
        )
        if drill_id is None:
            return
        drill = self._drills.get(drill_id)
        if drill is not None:
            drill.track(info.sequence, info.set_id, info.record_count)
