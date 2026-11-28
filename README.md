# IPFIX 模板迟到排障 API

FastAPI + 原生 asyncio UDP 接收端，演示 **IPFIX 数据报先到、模板后到** 时的排障语义：
网管需要分清「出口无流量」与「流量尚未计入（待确认）」。

在 Swagger UI（`/docs`）上即可控制本地样例端经 UDP 发包，调换模板/数据发送顺序、
原样重发，并查询每个分组的补计结果与全局字节预算。

## 1. 协议约定

- IPFIX v10（RFC 7011 子集），**每份 UDP 报文只携带一个集合**（一个模板集合或一个数据集合）。
- 两种模板仅交换入/出接口字段顺序，接口字段各占 4 字节，末尾流量字节数占 8 字节，每条记录固定 16 字节：
  - 模板 A：`ingressInterface(IE=10,4B)` → `egressInterface(IE=14,4B)` → `octetDeltaCount(IE=2,8B)`
  - 模板 B：`egressInterface(IE=14,4B)` → `ingressInterface(IE=10,4B)` → `octetDeltaCount(IE=2,8B)`
- 模板集合 ID=2；数据集合的集合 ID 即模板号（≥256）。

## 2. 核心语义

| 主题 | 行为 |
| --- | --- |
| 分组隔离 | 按 `(源 IP, 源端口, 观察域 ID, 模板号)` 隔离；同组模板固定（A/B 冲突按畸形处理） |
| 缺模板 | 数据报正文进入「待确认」存储，不产生出口计数；查询显式返回 `pending_confirmation`，区别于出口无流量 |
| 模板到达补计 | 组锁 + 全局预算锁内串行补计，按**出接口**累加 `octetDeltaCount`；补计期间同组查询只能看到补计前或补计后的完整快照（原子提交） |
| 原样重发 | 按整份 UDP 净荷 SHA-256 去重；已收数据报重发不累加，无论发生在补计前还是补计后 |
| 全局字节预算 | 待确认正文（内存 + 临时盘）与补计暂算结果统一计入同一上限（默认 128 KiB）；超限**只丢当份报文**，并标记本组 `incomplete=true`，其他组照常收发 |
| 存储分层 | 小正文驻留内存，超过阈值（默认 4 KiB）落临时盘；compose 用 tmpfs 挂载，不落容器可写层 |
| 其他组不受影响 | 补计只锁本组与预算锁；其他组查询、收发不阻塞（仅在预算锁上短暂排队） |

补计暂算记账口径：每份报文解析出 N 条工作记录占 `16N` 字节，每个新出口计数槽占 32 字节。

## 3. 目录结构

```
app/
  ipfix.py     # IPFIX 编解码（每报一个集合，两种模板）
  storage.py   # 待确认正文存储（内存 + 临时盘）
  manager.py   # 分组状态机、全局字节预算、缺模板挂起与原子补计
  receiver.py  # asyncio UDP 接收端
  sender.py    # /docs 控制的本地样例发包端（按源端口复用 socket，支持原样重发）
  main.py      # FastAPI 排障 API
tests/         # 协议、管理器、HTTP、真实 UDP 端到端测试
```

## 4. 启动

### Docker Compose（推荐）

```bash
docker compose up --build
# API / Swagger:  http://localhost:8000/docs
# UDP 接收端:      localhost:4739/udp（容器内样例端走 loopback）
```

### 本地直接运行

```bash
pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8000
# 打开 http://127.0.0.1:8000/docs
```

环境变量：`IPFIX_UDP_HOST` / `IPFIX_UDP_PORT` / `IPFIX_PENDING_LIMIT` /
`IPFIX_SPILL_DIR` / `IPFIX_SPILL_THRESHOLD`。

## 5. 主要接口（均在 /docs 可试）

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| POST | `/samples/template` | 发送模板（A/B） |
| POST | `/samples/data` | 发送数据集合（内联记录或批量生成） |
| POST | `/samples/scenario` | 一键场景：`data_first`（模板迟到）/ `template_first`，可设延迟 |
| POST | `/samples/resend` | 按下标原样重发已发送报文（字节不变） |
| GET  | `/samples/sent` | 已发送报文留痕（含 hex 净荷） |
| POST | `/groups/query` | 按四元组查询单组结果 |
| GET  | `/groups` | 全部分组 + 全局预算快照 |
| GET  | `/status` | 服务状态、预算、内存/盘占用、峰值 |
| POST | `/admin/limit` | 调整全局字节上限 |
| POST | `/admin/reset` | 清空分组与预算 |

查询返回字段包含：各出口字节数 `egress_bytes`、超限丢包数 `over_limit_drops`、
占用峰值 `global_budget.peak_bytes`、补计实际读取的原报文字节数 `backfill_read_bytes`，
以及 `status` / `status_text` / `incomplete` / `pending_*` 等。

## 6. 实测结果（本机 uvicorn 实跑）

### 6.1 模板迟到

1. 数据先到（2 条记录，出口 22，各 1000 字节）→ `status=pending_confirmation`，
   `egress_bytes={}`，预算占用 52 字节，`status_text` 明确提示「待确认…不等于出口无流量」。
2. 模板后到 → 自动补计：`egress_bytes={"22": 2000}`，`backfill_read_bytes=52`，
   pending 清空，预算归零。
3. 原样重发该数据报 → `duplicate_datagrams=1`，出口字节仍为 2000（不累加）。

### 6.2 超限丢弃（预算临时调到 100 字节，单份数据报 52 字节）

1. 组 A 第一份入库（占用 52）；第二份会使累计超 100 → **仅当份被丢弃**，
   组 A `over_limit_drops=1`、`incomplete=true`、pending 仍为 1。
2. 同刻组 B 模板先到、正常计入 `egress_bytes={"66":777}`，证明只影响超限本组。
3. 预算恢复到 128 KiB 后组 A 补模板：存量报文正常补计 `{"33":200}`，
   丢弃份不复活，`incomplete` 保持 true。

### 6.3 4000 条记录（相同入/出接口，128 KiB 限额）

- 单份数据报 64020 字节（16B 头 + 4B 集合头 + 4000×16B），超 4 KiB 阈值落临时盘：
  落盘后 `memory_bytes=0, disk_bytes=64020`。
- 补计后出口 99 累计 40000 字节，`backfill_read_bytes=64020`。
- **占用峰值 128052 字节 ≤ 131072（128 KiB），仍能补齐**；补计结束预算归零、临时盘文件清空。

### 6.4 两种模板与顺序

- 模板 B（egress 在前）与模板 A 对同一批数据解析出的出口语义一致（出口 8 → 150）。
- `template_first` 场景从不进入 pending，`backfill_read_bytes=0`，直接 active。

## 7. 测试

```bash
pytest -q
# 17 passed: 协议编解码 / 管理器语义(待确认·补计·去重·超限·隔离·快照原子性) /
#            HTTP 全链路 / 真实 loopback UDP 端到端
```

## 8. 已知限制与未完成项

- 仅实现题目所需的固定 3 字段、定长 16B 记录、每报一个集合；不支持可变长 IE、
  选项模板、多集合/多模板报文，遇到不符合约定的报文计入 `malformed_datagrams` 并丢弃。
- 样例端与接收端设计为同机 loopback；跨主机的 NAT/分片、UDP 报文大于路径 MTU 的情况未处理。
- 补计期间持有全局预算锁，超大批量（远大于 4000 条）补计时其他组的新待确认分配会短暂排队；
  当前锁内无磁盘 IO（落盘读取在进入临界区前完成），延迟可控但未做上限压测。
- 重启进程后内存与 tmpfs 中的待确认状态不持久化（题目未要求持久化）。
- Docker 镜像在当前沙箱无 Docker 守护进程，仅校验了 compose 语法，未实跑构建。
