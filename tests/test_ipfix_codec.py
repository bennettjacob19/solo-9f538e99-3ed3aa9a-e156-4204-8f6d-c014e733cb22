"""IPFIX 编解码自测: 两种模板字段顺序、每报一个集合、记录 16 字节。"""

import pytest

from app import ipfix


def test_template_a_wire_layout():
    raw = ipfix.encode_template("A", observation_domain_id=7)
    assert len(raw) == 16 + 4 + 4 + 12  # 头 + 集合头 + 模板记录头 + 3 字段
    parsed = ipfix.parse_message(raw)
    assert parsed.kind == "template"
    assert parsed.template_id == 256
    assert parsed.observation_domain_id == 7
    assert [ie for ie, _ in parsed.template.fields] == [10, 14, 2]


def test_template_b_swaps_ingress_egress():
    raw = ipfix.encode_template("B", observation_domain_id=1, template_id=300)
    parsed = ipfix.parse_message(raw)
    assert parsed.template.variant == "B"
    assert [ie for ie, _ in parsed.template.fields] == [14, 10, 2]
    assert parsed.template_id == 300


def test_data_roundtrip_variant_a():
    records = [(11, 22, 1000), (33, 44, 2000)]
    raw = ipfix.encode_data(records, "A", observation_domain_id=7)
    msg = ipfix.parse_message(raw)
    assert msg.kind == "data" and msg.template_id == 256
    # 每报只含一个集合, 数据集合长度 = 2 * 16
    assert len(ipfix.set_payload_of(raw)) == 32
    template = ipfix.build_template("A")
    decoded = ipfix.parse_records(ipfix.set_payload_of(raw), template)
    assert decoded == (ipfix.DataRecord(11, 22, 1000), ipfix.DataRecord(33, 44, 2000))


def test_data_roundtrip_variant_b_field_order_only():
    records = [(11, 22, 1000)]
    raw = ipfix.encode_data(records, "B", observation_domain_id=7)
    template = ipfix.build_template("B")
    decoded = ipfix.parse_records(ipfix.set_payload_of(raw), template)
    assert decoded[0] == ipfix.DataRecord(11, 22, 1000)
    # 变体 B 的线格式前 4 字节是 egress=22, 而变体 A 前 4 字节是 ingress=11
    payload = ipfix.set_payload_of(raw)
    assert int.from_bytes(payload[0:4], "big") == 22


def test_rejects_multi_set_and_bad_length():
    raw = ipfix.encode_template("A", observation_domain_id=1)
    with pytest.raises(ipfix.IpfixError):
        ipfix.parse_message(raw + b"\x00" * 8)  # 长度对不上
    with pytest.raises(ipfix.IpfixError):
        ipfix.parse_message(raw[:10])
