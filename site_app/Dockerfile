FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY app.py .

# 脆弱性（main）：サイトのプログラムが root のまま動き、公開ファイルも書き換えられる
EXPOSE 8000
CMD ["python3", "/app/app.py"]
