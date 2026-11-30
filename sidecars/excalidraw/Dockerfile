FROM excalidraw/excalidraw:latest
ARG WS_SERVER_URL=https://draw.shhiroi.me
RUN find /usr/share/nginx/html/assets -name 'index-*.js' -exec sed -i "s|https://oss-collab.excalidraw.com|${WS_SERVER_URL}|g" {} +
