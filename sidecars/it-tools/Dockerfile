FROM ghcr.io/corentinth/it-tools:latest
COPY custom-qr.js /usr/share/nginx/html/custom-qr.js
RUN sed -i 's|</body>|<script src="/custom-qr.js" defer></script></body>|' /usr/share/nginx/html/index.html
