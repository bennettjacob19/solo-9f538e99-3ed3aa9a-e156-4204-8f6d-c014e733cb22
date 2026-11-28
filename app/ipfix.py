"""IPFIX v10 编解码。

约束 (按题目):
  * 每份 UDP 报文只携带一个集合 (一个模板集合或一个数据集合)。
  * 两种模板仅交换 ingress/egress 字段顺序, 均为 4 字节, 末尾流量字节数为 8 字节:
        模板 A: ingressInterface(10,4) -> egressInterface(14,4) -> octetDeltaCount(2,8)
        模板 B: egressInterface(14,4) -> ingressInterface(10,4) -> octetDeltaCount(2,8)
  * 每条数据记录固定 16 字节, 按对应模板的字段顺序排列。
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

IPFIX_VERSION = 10
HEADER_LEN = 16
SET_HEADER_LEN = 4
TEMPLATE_SET_ID = 2
TEMPLATE_RECORD_HEADER_LEN = 4  # template id + field count
FIELD_SPEC_LEN = 4

# 信息单元: (信息单元号, 字段长度)
FIELD_INGRESS = (10, 4)
FIELD_EGRESS = (14, 4)
FIELD_OCTETS = (2, 8)

# 模板变体: 名称 -> 字段顺序
TEMPLATE_FIELDS: dict[str, list[tuple[int, int]]] = {
    "A": [FIELD_INGRESS, FIELD_EGRESS, FIELD_OCTETS],
    "B": [FIELD_EGRESS, FIELD_INGRESS, FIELD_OCTETS],
}
DEFAULT_TEMPLATE_ID = 256
RECORD_LEN = 16  # 4 + 4 + 8


class IpfixError(ValueError):
    """报文格式不符合本演示约定。"""


@dataclass(frozen=True)
class Template:
    template_id: int
    variant: str  # "A" / "B"
    # 字段信息单元号的顺序
    fields: tuple[tuple[int, int], ...]

    @property
    def record_len(self) -> int:
        return sum(length for _, length in self.fields)

    def offset_of(self, ie_id: int) -> int:
        offset = 0
        for ident, length in self.fields:
            if ident == ie_id:
                return offset
            offset += length
        raise IpfixError(f"模板 {self.template_id} 缺少信息单元 {ie_id}")


@dataclass(frozen=True)
class DataRecord:
    ingress: int
    egress: int
    octets: int


@dataclass(frozen=True)
class ParsedMessage:
    kind: str  # "template" / "data"
    observation_domain_id: int
    template_id: int
    template: Template | None = None
    records: tuple[DataRecord, ...] = ()


# --------------------------------------------------------------------------- #
# 编码
# --------------------------------------------------------------------------- #


def build_template(variant: str, template_id: int = DEFAULT_TEMPLATE_ID) -> Template:
    try:
        fields = tuple(TEMPLATE_FIELDS[variant])
    except KeyError as exc:
        raise IpfixError(f"未知模板变体: {variant!r}, 仅支持 A/B") from exc
    return Template(template_id=template_id, variant=variant, fields=fields)


def _message_header(length: int, export_time: int, sequence: int, domain_id: int) -> bytes:
    return struct.pack("!HHIII", IPFIX_VERSION, length, export_time, sequence, domain_id)


def encode_template(
    variant: str,
    observation_domain_id: int,
    *,
    template_id: int = DEFAULT_TEMPLATE_ID,
    export_time: int = 0,
    sequence: int = 0,
) -> bytes:
    """编码一份只含一个模板集合 (一个模板记录) 的 IPFIX 报文。"""

    template = build_template(variant, template_id)
    record = struct.pack("!HH", template.template_id, len(template.fields))
    for ie_id, ie_len in template.fields:
        record += struct.pack("!HH", ie_id, ie_len)
    set_len = SET_HEADER_LEN + len(record)
    set_body = struct.pack("!HH", TEMPLATE_SET_ID, set_len) + record
    msg_len = HEADER_LEN + len(set_body)
    return _message_header(msg_len, export_time, sequence, observation_domain_id) + set_body


def encode_data(
    records: list[DataRecord] | list[tuple[int, int, int]],
    variant: str,
    observation_domain_id: int,
    *,
    template_id: int = DEFAULT_TEMPLATE_ID,
    export_time: int = 0,
    sequence: int = 0,
) -> bytes:
    """编码一份只含一个数据集合的 IPFIX 报文。

    records 元素按 (ingress, egress, octets) 给出, 编码顺序由模板变体决定。
    """

    if not records:
        raise IpfixError("数据集合至少需要一条记录")
    template = build_template(variant, template_id)
    ingress_off = template.offset_of(FIELD_INGRESS[0])
    egress_off = template.offset_of(FIELD_EGRESS[0])
    octets_off = template.offset_of(FIELD_OCTETS[0])

    body = bytearray()
    for rec in records:
        if isinstance(rec, DataRecord):
            ingress, egress, octets = rec.ingress, rec.egress, rec.octets
        else:
            ingress, egress, octets = rec
        wire = bytearray(template.record_len)
        struct.pack_into("!I", wire, ingress_off, ingress)
        struct.pack_into("!I", wire, egress_off, egress)
        struct.pack_into("!Q", wire, octets_off, octets)
        body.extend(wire)

    set_len = SET_HEADER_LEN + len(body)
    prefix = struct.pack("!HH", template_id, set_len)
    msg_len = HEADER_LEN + set_len
    return (
        _message_header(msg_len, export_time, sequence, observation_domain_id)
        + prefix
        + bytes(body)
    )


# --------------------------------------------------------------------------- #
# 解码
# --------------------------------------------------------------------------- #


def _parse_template_record(payload: bytes, template_id: int) -> Template:
    if len(payload) != 3 * FIELD_SPEC_LEN:
        raise IpfixError("本演示模板固定含 3 个信息单元")
    fields: list[tuple[int, int]] = []
    for i in range(3):
        ie_id, ie_len = struct.unpack_from("!HH", payload, i * FIELD_SPEC_LEN)
        fields.append((ie_id, ie_len))
    sig = tuple(fields)
    variant = next(
        (name for name, ordered in TEMPLATE_FIELDS.items() if tuple(ordered) == sig),
        None,
    )
    if variant is None:
        raise IpfixError(f"模板 {template_id} 字段顺序不符合 A/B 任一约定: {fields}")
    return Template(template_id=template_id, variant=variant, fields=sig)


def parse_message(data: bytes) -> ParsedMessage:
    """解析一份符合本演示约定的 IPFIX 报文。"""

    if len(data) < HEADER_LEN:
        raise IpfixError("报文短于 IPFIX 头 (16 字节)")
    version, msg_len, _export_time, _sequence, domain_id = struct.unpack_from(
        "!HHIII", data, 0
    )
    if version != IPFIX_VERSION:
        raise IpfixError(f"不是 IPFIX v10 报文: version={version}")
    if msg_len != len(data):
        raise IpfixError(f"报文头长度 {msg_len} 与实际字节数 {len(data)} 不一致")
    if len(data) < HEADER_LEN + SET_HEADER_LEN:
        raise IpfixError("报文缺少集合头")

    set_id, set_len = struct.unpack_from("!HH", data, HEADER_LEN)
    if set_len != len(data) - HEADER_LEN:
        raise IpfixError("集合长度与报文长度不一致 (每报只允许一个集合)")
    set_payload = data[HEADER_LEN + SET_HEADER_LEN : HEADER_LEN + set_len]

    if set_id == TEMPLATE_SET_ID:
        if len(set_payload) < TEMPLATE_RECORD_HEADER_LEN:
            raise IpfixError("模板集合内容过短")
        template_id, field_count = struct.unpack_from("!HH", set_payload, 0)
        if field_count != 3:
            raise IpfixError("本演示模板固定含 3 个字段")
        template = _parse_template_record(
            set_payload[TEMPLATE_RECORD_HEADER_LEN:], template_id
        )
        if len(set_payload) != TEMPLATE_RECORD_HEADER_LEN + 3 * FIELD_SPEC_LEN:
            raise IpfixError("每报只允许一个模板记录")
        return ParsedMessage(
            kind="template",
            observation_domain_id=domain_id,
            template_id=template_id,
            template=template,
        )

    # 数据集合: set_id 即模板号
    if set_id < 256:
        raise IpfixError(f"数据集合的集合 ID 应为模板号 (>=256), 实际 {set_id}")
    if len(set_payload) == 0 or len(set_payload) % RECORD_LEN != 0:
        raise IpfixError(
            f"数据集合长度 {len(set_payload)} 不是记录长度 {RECORD_LEN} 的整数倍"
        )
    return ParsedMessage(
        kind="data",
        observation_domain_id=domain_id,
        template_id=set_id,
        records=(),  # 待模板到达后再按模板解析
    )


def parse_records(raw_set_payload: bytes, template: Template) -> tuple[DataRecord, ...]:
    """模板到达后, 用模板解析数据集合正文。"""

    if template.record_len != RECORD_LEN:
        raise IpfixError("记录长度应为 16 字节")
    ingress_off = template.offset_of(FIELD_INGRESS[0])
    egress_off = template.offset_of(FIELD_EGRESS[0])
    octets_off = template.offset_of(FIELD_OCTETS[0])
    count = len(raw_set_payload) // RECORD_LEN
    records: list[DataRecord] = []
    for i in range(count):
        base = i * RECORD_LEN
        ingress = struct.unpack_from("!I", raw_set_payload, base + ingress_off)[0]
        egress = struct.unpack_from("!I", raw_set_payload, base + egress_off)[0]
        octets = struct.unpack_from("!Q", raw_set_payload, base + octets_off)[0]
        records.append(DataRecord(ingress=ingress, egress=egress, octets=octets))
    return tuple(records)


def set_payload_of(data: bytes) -> bytes:
    """取出数据集合的正文 (去掉 IPFIX 头与集合头), 供补计时原样读取。"""

    set_id, set_len = struct.unpack_from("!HH", data, HEADER_LEN)
    if set_id < 256:
        raise IpfixError("该报文不是数据集合")
    return data[HEADER_LEN + SET_HEADER_LEN : HEADER_LEN + set_len]


@dataclass(frozen=True)
class HeaderInfo:
    """IPFIX 头 + 集合头的轻量解析结果 (供接收端按 UDP 实收登记序号)。"""

    sequence: int
    observation_domain_id: int
    set_id: int
    record_count: int | None  # 数据集合的记录数; 模板集合为 None (模板报文不占号)


def peek_header(data: bytes) -> HeaderInfo | None:
    """不抛异常地解析 IPFIX 头与集合头; 不符合本演示约定时返回 None。

    与 parse_message 的区别: 这里只取序号/观察域/集合号/记录数,
    供接收端在任何业务处理 (缺模板挂起、预算超限丢弃) 之前按实收登记。
    """

    if len(data) < HEADER_LEN + SET_HEADER_LEN:
        return None
    version, msg_len, _export_time, sequence, domain_id = struct.unpack_from(
        "!HHIII", data, 0
    )
    if version != IPFIX_VERSION or msg_len != len(data):
        return None
    set_id, set_len = struct.unpack_from("!HH", data, HEADER_LEN)
    if set_len != len(data) - HEADER_LEN:
        return None
    if set_id == TEMPLATE_SET_ID:
        return HeaderInfo(sequence, domain_id, set_id, None)
    if set_id < 256:
        return None
    body = set_len - SET_HEADER_LEN
    if body <= 0 or body % RECORD_LEN != 0:
        return None
    return HeaderInfo(sequence, domain_id, set_id, body // RECORD_LEN)
