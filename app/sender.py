"""/docs 控制的本地样例发包端: 向 UDP 接收端发送模板/数据报文。

支持:
  * 调换模板与数据的发送顺序 (模板迟到 / 模板先到);
  * 原样重发同一报文 (重发时字节完全一致, 供接收端哈希去重);
  * 每个 (源 IP, 源端口) 维护独立 socket 与 IPFIX 序列号,
    API 传入的 src_port 即真实 UDP 源端口 (分组键可预测)。
"""

from __future__ import annotations

import socket
import time

from . import ipfix
from .ipfix import DataRecord


class SampleSender:
    def __init__(self, target_host: str = "127.0.0.1", target_port: int = 4739):
        self.target = (target_host, target_port)
        # 按 (源 IP, 源端口) 复用 socket; 源端口 0 表示由内核分配
        self._sockets: dict[tuple[str, int], socket.socket] = {}
        # 已发送报文留痕, 便于"原样重发"
        self.sent: list[dict] = []
        self._seq: dict[tuple[str, int], int] = {}

    def close(self) -> None:
        for sock in self._sockets.values():
            sock.close()
        self._sockets.clear()

    def _socket_for(self, src_ip: str, src_port: int) -> socket.socket:
        key = (src_ip, src_port)
        sock = self._sockets.get(key)
        if sock is None:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            # 显式 bind: src_port>0 时样例端口固定且与 API 参数一致;
            # src_port=0 时由内核分配临时端口
            sock.bind((src_ip, src_port))
            self._sockets[key] = sock
        return sock

    def source_port_of(self, src_ip: str, src_port: int) -> int:
        return self._socket_for(src_ip, src_port).getsockname()[1]

    def _next_seq(self, src_ip: str, src_port: int) -> int:
        key = (src_ip, src_port)
        seq = self._seq.get(key, 0)
        self._seq[key] = seq + 1
        return seq

    def _send(
        self,
        payload: bytes,
        src_ip: str,
        src_port: int,
        kind: str,
        note: str = "",
        observation_domain_id: int = 0,
        template_id: int = 0,
    ) -> dict:
        sock = self._socket_for(src_ip, src_port)
        sock.sendto(payload, self.target)
        actual_src_port = sock.getsockname()[1]
        item = {
            "kind": kind,
            "src_ip": src_ip,
            "src_port": actual_src_port,
            "observation_domain_id": observation_domain_id,
            "template_id": template_id,
            "bytes": len(payload),
            "note": note,
            "payload_hex": payload.hex(),
            "sent_at": time.time(),
        }
        self.sent.append(item)
        # 仅保留最近 64 份, 避免演示接口自身无限涨内存
        if len(self.sent) > 64:
            self.sent = self.sent[-64:]
        return item

    def send_template(
        self,
        *,
        variant: str,
        src_ip: str,
        src_port: int,
        observation_domain_id: int,
        template_id: int = ipfix.DEFAULT_TEMPLATE_ID,
    ) -> dict:
        seq = self._next_seq(src_ip, src_port)
        payload = ipfix.encode_template(
            variant,
            observation_domain_id,
            template_id=template_id,
            export_time=int(time.time()),
            sequence=seq,
        )
        return self._send(
            payload,
            src_ip,
            src_port,
            "template",
            f"模板 {variant} (tid={template_id})",
            observation_domain_id,
            template_id,
        )

    def send_data(
        self,
        *,
        records: list[tuple[int, int, int]],
        variant: str,
        src_ip: str,
        src_port: int,
        observation_domain_id: int,
        template_id: int = ipfix.DEFAULT_TEMPLATE_ID,
        note: str = "",
    ) -> dict:
        seq = self._next_seq(src_ip, src_port)
        payload = ipfix.encode_data(
            [DataRecord(*r) for r in records],
            variant,
            observation_domain_id,
            template_id=template_id,
            export_time=int(time.time()),
            sequence=seq,
        )
        return self._send(
            payload,
            src_ip,
            src_port,
            "data",
            note or f"数据 {len(records)} 条",
            observation_domain_id,
            template_id,
        )

    def resend(self, index: int) -> dict:
        """按发送留痕的下标原样重发 (字节不变, 接收端应判重不累加)。"""

        if not self.sent:
            raise IndexError("尚无已发送报文")
        normalized = index if index >= 0 else len(self.sent) + index
        if not 0 <= normalized < len(self.sent):
            raise IndexError(f"下标 {index} 超出已发送报文范围 [0, {len(self.sent) - 1}]")
        origin = self.sent[normalized]
        payload = bytes.fromhex(origin["payload_hex"])
        # 用留痕里的真实源端口复用同一 socket, 确保字节与来源都一致
        item = self._send(
            payload,
            origin["src_ip"],
            origin["src_port"],
            origin["kind"],
            f"原样重发 #{normalized}",
            origin["observation_domain_id"],
            origin["template_id"],
        )
        item["resend_of"] = normalized
        return item
