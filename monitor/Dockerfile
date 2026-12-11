FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY monitor.py .

# 修正（権限層・監視層）：監視コンテナも専用の非 root ユーザーで動かし、各サイトの private/（0700/0600）を読めないようにする
RUN useradd --uid 10010 --no-create-home --shell /usr/sbin/nologin lab_monitor
USER 10010

CMD ["python3", "/app/monitor.py"]
