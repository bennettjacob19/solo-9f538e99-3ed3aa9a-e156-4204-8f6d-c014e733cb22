"""IPFIX 模板迟到排障演示服务。

模块划分:
  ipfix    - IPFIX v10 报文/模板/数据集的编解码 (每报一个集合)
  storage  - 待确认正文存储 (内存 + 临时盘)
  manager  - 分组状态、全局字节预算、补计逻辑
  receiver - UDP 接收端
  sender   - /docs 控制的本地样例发包端
  main     - FastAPI 排障 API
"""

__all__ = ["ipfix", "storage", "manager", "receiver", "sender", "main"]
