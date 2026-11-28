FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app

# 临时盘目录; compose 中以 tmpfs 挂载, 待确认落盘正文不进容器可写层
ENV IPFIX_SPILL_DIR=/var/spill/ipfix \
    IPFIX_UDP_HOST=0.0.0.0 \
    IPFIX_UDP_PORT=4739

EXPOSE 8000/udp 8000/tcp 4739/udp

HEALTHCHECK --interval=10s --timeout=3s --retries=5 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/status', timeout=2)" || exit 1

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
