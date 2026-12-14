FROM alpine:3.20
RUN apk add --no-cache x11vnc xvfb
CMD ["sh", "-c", "Xvfb :0 -screen 0 800x600x16 & sleep 1; exec x11vnc -display :0 -forever -nopw -rfbport 5900"]
