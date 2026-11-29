FROM python:3.12-alpine

WORKDIR /app
RUN pip install --no-cache-dir aiohttp==3.11.18 segno==1.6.1

COPY app.py /app/app.py
RUN mkdir -p /data/files

ENV DATA_DIR=/data
ENV HTTP_BIND=127.0.0.1
ENV HTTP_PORT=8080

CMD ["python", "-u", "/app/app.py"]
