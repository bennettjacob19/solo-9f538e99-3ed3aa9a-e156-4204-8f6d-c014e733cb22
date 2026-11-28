"""FastAPI 排障 API。

在 /docs (Swagger UI) 上即可控制本地样例端经 UDP 发包, 调换模板/数据顺序、
重发报文, 并查询分组状态与全局预算; 亦可创建丢包演练 (独立源端口实发、
暂扣原包模拟丢包), 按 UDP 实收查询缺号区间, 并在字节预算内限额补发。
"""

from __future__ import annotations

import asyncio
import os
from contextlib import asynccontextmanager
from typing import Literal

from fastapi import FastAPI, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from . import ipfix
from .drills import (
    DrillConflict,
    DrillNotFound,
    DrillRegistry,
    DrillValidation,
    FillInFlight,
    NoFillInFlight,
    PacketSpec,
)
from .manager import IpfixManager
from .receiver import start_udp_receiver
from .sender import SampleSender
from .storage import BodyStore, default_spill_dir

Variant = Literal["A", "B"]


# --------------------------------------------------------------------------- #
# 请求模型
# --------------------------------------------------------------------------- #


class Endpoint(BaseModel):
    src_ip: str = "127.0.0.1"
    src_port: int = Field(ge=1, le=65535)
    observation_domain_id: int = Field(ge=0)
    template_id: int = Field(default=ipfix.DEFAULT_TEMPLATE_ID, ge=256, le=65535)


class TemplateSend(Endpoint):
    variant: Variant


class RecordIn(BaseModel):
    ingress: int = Field(ge=0, le=0xFFFFFFFF)
    egress: int = Field(ge=0, le=0xFFFFFFFF)
    octets: int = Field(ge=0, le=0xFFFFFFFFFFFFFFFF)


class DataSend(Endpoint):
    variant: Variant
    records: list[RecordIn] = Field(default_factory=list)
    count: int = Field(default=1, ge=1, le=20000)
    ingress: int = Field(default=1, ge=0, le=0xFFFFFFFF)
    egress: int = Field(default=2, ge=0, le=0xFFFFFFFF)
    octets: int = Field(default=1000, ge=0, le=0xFFFFFFFFFFFFFFFF)


class ScenarioSend(Endpoint):
    variant: Variant = "A"
    order: Literal["data_first", "template_first"] = "data_first"
    count: int = Field(default=1, ge=1, le=20000)
    ingress: int = 1
    egress: int = 2
    octets: int = 1000
    delay_ms: int = Field(default=200, ge=0, le=60000)


class ResendRequest(BaseModel):
    index: int = Field(description="已发送报文留痕下标, -1 表示最近一份")


class LimitRequest(BaseModel):
    limit_bytes: int = Field(ge=0)


class DrillPacketIn(BaseModel):
    template_id: int = Field(ge=256, le=65535)
    variant: Variant
    records: int = Field(
        ge=1, le=4092, description="记录数; 单集合报文上限 (65507-20)//16"
    )


class DrillCreate(BaseModel):
    observation_domain_id: int = Field(ge=0, le=0xFFFFFFFF)
    start_sequence: int = Field(ge=0, le=0xFFFFFFFF, description="32 位起始序号")
    src_ip: str = "127.0.0.1"
    src_port: int = Field(
        default=0, ge=0, le=65535, description="独立 UDP 源端口, 0=内核自动分配"
    )
    send_templates: bool = Field(
        default=True, description="是否先发模板报文 (模板报文不占号)"
    )
    withhold: list[int] = Field(
        default_factory=list, description="暂扣的数据报下标 (模拟链路丢包)"
    )
    packets: list[DrillPacketIn] = Field(
        min_length=1, max_length=24, description="至多 24 份单集合数据报"
    )


class FillRequest(BaseModel):
    budget_bytes: int = Field(
        ge=0, description="本轮补发的 UDP 净荷总字节上限"
    )


# --------------------------------------------------------------------------- #
# 应用装配
# --------------------------------------------------------------------------- #


def create_app(
    manager: IpfixManager | None = None,
    sender: SampleSender | None = None,
    drills: DrillRegistry | None = None,
    start_udp: bool = True,
) -> FastAPI:
    udp_host = os.getenv("IPFIX_UDP_HOST", "127.0.0.1")
    udp_port = int(os.getenv("IPFIX_UDP_PORT", "4739"))
    limit = int(os.getenv("IPFIX_PENDING_LIMIT", str(128 * 1024)))
    spill_dir = os.getenv("IPFIX_SPILL_DIR", default_spill_dir())
    spill_threshold = int(os.getenv("IPFIX_SPILL_THRESHOLD", "4096"))

    if manager is None:
        store = BodyStore(spill_dir, mem_spill_threshold=spill_threshold)
        manager = IpfixManager(store, limit_bytes=limit)
    if sender is None:
        sender = SampleSender(udp_host, udp_port)
    if drills is None:
        drills = DrillRegistry(udp_host, udp_port)
    state: dict[str, object] = {
        "transport": None,
        "spill_dir": spill_dir,
        "udp": (udp_host, udp_port),
    }

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        if start_udp:
            transport, _protocol = await start_udp_receiver(
                manager, udp_host, udp_port, on_raw=drills.track_datagram
            )
            state["transport"] = transport
        try:
            yield
        finally:
            transport = state.get("transport")
            if transport is not None:
                transport.close()  # type: ignore[union-attr]
            drills.reset_all()
            sender.close()

    app = FastAPI(
        title="IPFIX 排障 API",
        description=(
            "本地样例端经 UDP 发送 IPFIX v10 报文 (每报一个集合), "
            "演示模板迟到时的待确认/补计、原样重发去重、全局字节预算超限丢弃; "
            "丢包演练: 独立源端口实发、暂扣原包模拟链路丢包、按 UDP 实收查询缺号、"
            "字节预算内限额补发。"
        ),
        version="1.1.0",
        lifespan=lifespan,
    )

    # ------------------------------------------------------------------ #
    # 演练错误 -> HTTP 状态码
    # ------------------------------------------------------------------ #

    @app.exception_handler(DrillNotFound)
    async def _drill_not_found(_req, exc):
        return JSONResponse(status_code=404, content={"detail": str(exc)})

    @app.exception_handler(DrillValidation)
    async def _drill_invalid(_req, exc):
        return JSONResponse(status_code=422, content={"detail": str(exc)})

    @app.exception_handler(DrillConflict)
    @app.exception_handler(FillInFlight)
    @app.exception_handler(NoFillInFlight)
    async def _drill_conflict(_req, exc):
        return JSONResponse(status_code=409, content={"detail": str(exc)})

    # ------------------------------------------------------------------ #
    # 工具
    # ------------------------------------------------------------------ #

    async def _flush() -> None:
        # 让 loopback UDP 报文被事件循环接收并处理完; 短轮询兼顾确定性与延迟
        for _ in range(20):
            await asyncio.sleep(0.01)

    def _records(body: DataSend) -> list[tuple[int, int, int]]:
        if body.records:
            return [(r.ingress, r.egress, r.octets) for r in body.records]
        return [(body.ingress, body.egress, body.octets)] * body.count

    async def _query_or_404(body: Endpoint) -> dict:
        result = await manager.query(
            body.src_ip, body.src_port, body.observation_domain_id, body.template_id
        )
        if result is None:
            raise HTTPException(status_code=404, detail="该分组尚无任何报文")
        return result

    # ------------------------------------------------------------------ #
    # 发包控制 (样例端)
    # ------------------------------------------------------------------ #

    @app.post("/samples/template", tags=["样例发包"])
    async def send_template(body: TemplateSend) -> dict:
        item = sender.send_template(
            variant=body.variant,
            src_ip=body.src_ip,
            src_port=body.src_port,
            observation_domain_id=body.observation_domain_id,
            template_id=body.template_id,
        )
        await _flush()
        return {"sent": item, "group": await _query_or_404(body)}

    @app.post("/samples/data", tags=["样例发包"])
    async def send_data(body: DataSend) -> dict:
        item = sender.send_data(
            records=_records(body),
            variant=body.variant,
            src_ip=body.src_ip,
            src_port=body.src_port,
            observation_domain_id=body.observation_domain_id,
            template_id=body.template_id,
        )
        await _flush()
        result = await manager.query(
            body.src_ip, body.src_port, body.observation_domain_id, body.template_id
        )
        return {"sent": item, "group": result}

    @app.post("/samples/scenario", tags=["样例发包"])
    async def send_scenario(body: ScenarioSend) -> dict:
        records = [(body.ingress, body.egress, body.octets)] * body.count
        sent: list[dict] = []

        def _send_data() -> dict:
            return sender.send_data(
                records=records,
                variant=body.variant,
                src_ip=body.src_ip,
                src_port=body.src_port,
                observation_domain_id=body.observation_domain_id,
                template_id=body.template_id,
                note=f"场景: {body.order}, {body.count} 条记录",
            )

        def _send_template() -> dict:
            return sender.send_template(
                variant=body.variant,
                src_ip=body.src_ip,
                src_port=body.src_port,
                observation_domain_id=body.observation_domain_id,
                template_id=body.template_id,
            )

        if body.order == "data_first":
            sent.append(_send_data())
            await _flush()
            await asyncio.sleep(body.delay_ms / 1000)
            sent.append(_send_template())
        else:
            sent.append(_send_template())
            await _flush()
            await asyncio.sleep(body.delay_ms / 1000)
            sent.append(_send_data())
        await _flush()
        return {"order": body.order, "sent": sent, "group": await _query_or_404(body)}

    @app.post("/samples/resend", tags=["样例发包"])
    async def resend(body: ResendRequest) -> dict:
        try:
            item = sender.resend(body.index)
        except IndexError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        await _flush()
        group = await manager.query(
            item["src_ip"],
            item["src_port"],
            item["observation_domain_id"],
            item["template_id"],
        )
        return {"sent": item, "group": group}

    @app.get("/samples/sent", tags=["样例发包"])
    def list_sent() -> dict:
        return {"count": len(sender.sent), "sent": sender.sent}

    # ------------------------------------------------------------------ #
    # 查询
    # ------------------------------------------------------------------ #

    @app.post("/groups/query", tags=["查询"])
    async def query_group(body: Endpoint) -> dict:
        return await _query_or_404(body)

    @app.get("/groups", tags=["查询"])
    def list_groups() -> dict:
        return manager.snapshot()

    @app.get("/status", tags=["查询"])
    def status() -> dict:
        return {
            "udp_listen": state["udp"],
            "spill_dir": state["spill_dir"],
            "active_drills": len(drills.list()),
            **manager.snapshot(),
        }

    # ------------------------------------------------------------------ #
    # 丢包演练 + 限额补发
    # ------------------------------------------------------------------ #

    @app.post("/drills", tags=["丢包演练"], status_code=201)
    async def create_drill(body: DrillCreate) -> dict:
        """创建丢包演练: 独立源端口实发, 可暂扣指定数据报模拟链路丢包。

        序号按记录数递增 (模 2^32 回绕后续编), 换模板不重置, 模板报文不占号。
        """
        drill = drills.create(
            observation_domain_id=body.observation_domain_id,
            start_sequence=body.start_sequence,
            src_ip=body.src_ip,
            src_port=body.src_port,
            send_templates=body.send_templates,
            packets=[
                PacketSpec(
                    template_id=p.template_id, variant=p.variant, records=p.records
                )
                for p in body.packets
            ],
            withhold=body.withhold,
        )
        await _flush()
        return drill.detail()

    @app.get("/drills", tags=["丢包演练"])
    def list_drills() -> dict:
        return {"count": len(drills.list()), "drills": drills.list()}

    @app.get("/drills/{drill_id}", tags=["丢包演练"])
    def drill_detail(drill_id: str) -> dict:
        return drills.get(drill_id).detail()

    @app.get("/drills/{drill_id}/missing", tags=["丢包演练"])
    def drill_missing(drill_id: str) -> dict:
        """采集端按 UDP 实收计算的缺号区间 (已收但缺模板/超限的不算丢包)。"""
        drill = drills.get(drill_id)
        missing = drill.missing_intervals()
        return {
            "drill_id": drill.id,
            "observation_domain_id": drill.observation_domain_id,
            "src_ip": drill.src_ip,
            "src_port": drill.src_port,
            "missing": missing,
            "missing_records": sum(i["records"] for i in missing),
            "fill_in_flight": drill.in_flight is not None,
        }

    @app.post("/drills/{drill_id}/fill", tags=["丢包演练"])
    async def drill_fill(drill_id: str, body: FillRequest) -> dict:
        """限额补发一轮: 在字节预算内精确选出补回最多缺号的未到原包, 原端口补发。

        同一演练已有补发在途时拒绝 (409); 返回实发字节数与当前缺号,
        未到的包下轮仍可补。
        """
        drill = drills.get(drill_id)
        result = drill.fill(body.budget_bytes)
        await _flush()
        result["missing"] = drill.missing_intervals()
        result["drill_id"] = drill.id
        return result

    @app.post("/drills/{drill_id}/fill/complete", tags=["丢包演练"])
    async def drill_fill_complete(drill_id: str) -> dict:
        """结束在途补发轮 (网管确认缺号查询结果后调用), 之后可发起新一轮。"""
        drill = drills.get(drill_id)
        round_info = drill.complete_fill()
        await _flush()
        return {
            "drill_id": drill.id,
            "completed": round_info.summary(),
            "missing": drill.missing_intervals(),
            "fill_in_flight": False,
        }

    @app.delete("/drills/{drill_id}", tags=["丢包演练"])
    def delete_drill(drill_id: str) -> dict:
        drill = drills.delete(drill_id)
        return {"deleted": True, "drill_id": drill.id}

    # ------------------------------------------------------------------ #
    # 管理
    # ------------------------------------------------------------------ #

    @app.post("/admin/limit", tags=["管理"])
    async def set_limit(body: LimitRequest) -> dict:
        await manager.set_limit(body.limit_bytes)
        return manager.budget.snapshot()

    @app.post("/admin/reset", tags=["管理"])
    async def reset() -> dict:
        await manager.reset()
        sender.sent.clear()
        drills.reset_all()
        return {"reset": True, **manager.snapshot()}

    @app.get("/", include_in_schema=False)
    def root() -> dict:
        return {"docs": "/docs", "openapi": "/openapi.json"}

    return app


app = create_app()
