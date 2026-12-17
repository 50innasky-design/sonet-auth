FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    DB_PATH=/data/sonet_auth.db

WORKDIR /app
COPY server.py .

RUN mkdir -p /data

EXPOSE 8080
CMD ["python", "server.py"]
