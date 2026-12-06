#!/bin/sh
set -e

PORT="${1:-8792}"
DIR=/opt/ciu_tools
TOKEN="${CIU_TOKEN:-kova}"

echo "[1/5] 安装依赖 (python3 / apksigner / zipalign / jre)"
apt-get update -y
apt-get install -y python3 apksigner zipalign openjdk-17-jre-headless || \
  apt-get install -y python3 apksigner zipalign default-jre-headless

echo "[2/5] 拷贝程序到 $DIR"
mkdir -p "$DIR" /tmp/ciu_work
cp -f axml.py ciu_strip.py ciu_server.py "$DIR"/
chmod 755 "$DIR"/*.py

echo "[3/5] 生成/复用签名用 keystore"
if [ ! -f "$DIR/kova.jks" ]; then
  keytool -genkeypair -keystore "$DIR/kova.jks" \
    -storepass kovapad -keypass kovapad -alias kovapad \
    -keyalg RSA -keysize 2048 -validity 10000 \
    -dname "CN=Kova Pad,O=Kova,C=CN"
fi
chmod 600 "$DIR/kova.jks"

echo "[4/5] 写 systemd 服务"
cat > /etc/systemd/system/ciu-strip.service <<EOF
[Unit]
Description=APK CloudInject stripper (ciu-strip)
After=network.target

[Service]
Type=simple
WorkingDirectory=$DIR
Environment=CIU_PORT=$PORT
Environment=CIU_TOKEN=$TOKEN
Environment=CIU_KS=$DIR/kova.jks
Environment=CIU_WORK=/tmp/ciu_work
ExecStart=/usr/bin/python3 $DIR/ciu_server.py
Restart=always
RestartSec=3
LimitNOFILE=8192

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable ciu-strip
systemctl restart ciu-strip
sleep 1
systemctl --no-pager --lines=5 status ciu-strip || true

echo "[5/5] 自检"
echo "  curl -s -o /dev/null -w '%{http_code}\\n' http://127.0.0.1:$PORT/"
echo "  上传测试: curl -sS -X POST --data-binary @/path/game.apk -H 'X-Token: $TOKEN' \\"
echo "            http://127.0.0.1:$PORT/strip -o /path/game_clean.apk"
echo "  浏览器入口: http://<服务器IP>:$PORT/   口令: $TOKEN"
echo "  如需 nginx 反代, 加："
echo "    location /ciu/ { proxy_pass http://127.0.0.1:$PORT/; client_max_body_size 400m; proxy_read_timeout 1200s; }"
echo "部署完成。"
