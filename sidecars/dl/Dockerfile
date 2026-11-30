FROM python:3.12-alpine
RUN apk add --no-cache ffmpeg ca-certificates nodejs
WORKDIR /app
RUN pip install --no-cache-dir aiohttp==3.11.18 "yt-dlp[default]" segno==1.6.1
COPY app.py /app/app.py
RUN mkdir -p /data/files /data/tmp
EXPOSE 8085
CMD ["python", "-u", "/app/app.py"]
