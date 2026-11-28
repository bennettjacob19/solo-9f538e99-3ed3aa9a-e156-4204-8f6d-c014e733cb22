"""基于 asyncio DatagramProtocol 的 UDP 接收端。"""

from __future__ import annotations

import asyncio
import logging
import socket
from collections.abc import Callable

from .manager import IpfixManager

logger = logging.getLogger("ipfix.receiver")


class IpfixDatagramProtocol(asyncio.DatagramProtocol):
    def __init__(
        self,
        on_datagram: Callable[[bytes, str, int], "asyncio.Future"],
        on_raw: Callable[[bytes, str, int], None] | None = None,
    ):
        self._on_datagram = on_datagram
        # 实收登记回调 (同步, 在业务处理之前): 丢包演练按 UDP 实收标记到达
        self._on_raw = on_raw
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.DatagramTransport) -> None:
        self.transport = transport
        sock = transport.get_extra_info("socket")
        logger.info("UDP 接收端已启动: %s", sock.getsockname())

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        src_ip, src_port = addr[0], addr[1]
        if self._on_raw is not None:
            try:
                self._on_raw(data, src_ip, src_port)
            except Exception:
                logger.exception("实收登记回调失败, 来自 %s 的报文", addr)
        try:
            # 协程内部自带组锁与全局锁, 直接投递到事件循环
            asyncio.create_task(self._on_datagram(data, src_ip, src_port))
        except RuntimeError:
            logger.exception("事件循环已关闭, 丢弃来自 %s 的报文", addr)

    def error_received(self, exc: Exception) -> None:
        logger.warning("UDP socket 错误: %s", exc)


async def start_udp_receiver(
    manager: IpfixManager,
    host: str = "127.0.0.1",
    port: int = 4739,
    on_raw: Callable[[bytes, str, int], None] | None = None,
) -> tuple[asyncio.DatagramTransport, IpfixDatagramProtocol]:
    loop = asyncio.get_running_loop()
    protocol = IpfixDatagramProtocol(manager.handle_datagram, on_raw=on_raw)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.setblocking(False)
    sock.bind((host, port))
    transport, _ = await loop.create_datagram_endpoint(
        lambda: protocol, sock=sock
    )
    return transport, protocol
