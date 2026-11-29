FROM python:3.12-alpine

WORKDIR /app
RUN apk add --no-cache \
      ffmpeg \
      imagemagick \
      imagemagick-heic \
      imagemagick-webp \
      imagemagick-pdf \
      imagemagick-svg \
      librsvg \
      potrace \
      ttf-dejavu \
      poppler-utils \
      ghostscript \
      qpdf \
    && pip install --no-cache-dir aiohttp==3.11.18

COPY app.py /app/app.py
RUN mkdir -p /data/outputs /data/tmp

ENV DATA_DIR=/data
ENV HTTP_BIND=127.0.0.1
ENV HTTP_PORT=3000

CMD ["python", "-u", "/app/app.py"]
