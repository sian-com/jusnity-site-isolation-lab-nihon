FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY app.py .

# 修正（権限層）：サイトAのプログラムは専用の非 root ユーザーで動かす。
# 公開ファイル（public/）は基盤側（root）が所有し、このユーザーは書き込めない。
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin lab_site_a
USER 10001

EXPOSE 8000
CMD ["python3", "/app/app.py"]
