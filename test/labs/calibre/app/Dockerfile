# calibre's content server at the version given (its release tarball), with
# a library holding one empty book.
FROM debian:bookworm-slim
ARG CALIBRE=7.16.0
ARG TARGETARCH
RUN set -ex \
    && apt-get update && apt-get install -y --no-install-recommends ca-certificates curl xz-utils \
       libegl1 libopengl0 libgl1 libxkbcommon0 libfontconfig1 libglib2.0-0 libnss3 libxcomposite1 libxdamage1 \
       libxrandr2 libxtst6 libxkbfile1 libdbus-1-3 \
    && rm -rf /var/lib/apt/lists/* \
    && arch=$([ "$TARGETARCH" = "arm64" ] && echo arm64 || echo x86_64) \
    && mkdir -p /opt/calibre \
    && curl -fsSL "https://download.calibre-ebook.com/${CALIBRE}/calibre-${CALIBRE}-${arch}.txz" | tar -xJ -C /opt/calibre \
    && QT_QPA_PLATFORM=offscreen /opt/calibre/calibredb add --empty --title "Lab book" --with-library /library
ENV QT_QPA_PLATFORM=offscreen
EXPOSE 8080
CMD ["/opt/calibre/calibre-server", "--listen-on", "0.0.0.0", "--port", "8080", "/library"]
