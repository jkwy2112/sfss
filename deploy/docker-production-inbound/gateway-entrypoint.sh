#!/bin/sh
# 区域网关容器的入口（部署包 compose.yaml 里的 green / red / admin 三个网关）。
#
# 1. 启动 nginx 并等待它：与原基线的 `nginx -g "daemon off;"` 等价，停止信号照常转给 nginx，
#    等在途传输结束再退出。
# 2. 每 30 秒从容器内部访问一次自己的 /__heartbeat：nginx 把这个请求以本网关的 mTLS 身份经蓝区
#    入口转给核心，核心据此记录“该区域网关在线”，管理台的区域健康状态读的就是这份记录。
#    这里的间隔必须与核心的 SFSSService.GATEWAY_HEARTBEAT_SECONDS 一致。
#
# 心跳只用于显示健康状态，不参与任何转发判定；心跳失败只记日志，网关照常服务。
set -u

HEARTBEAT_URL=https://127.0.0.1:8443/__heartbeat
HEARTBEAT_SECONDS=30

nginx -g 'daemon off;' &
NGINX_PID=$!
trap 'kill -TERM "$NGINX_PID" 2>/dev/null || true' TERM INT QUIT

(
    while sleep "$HEARTBEAT_SECONDS"; do
        wget -q -T 5 -O /dev/null --no-check-certificate "$HEARTBEAT_URL" 2>/dev/null \
            || echo "gateway heartbeat did not reach the core" >&2
    done
) &
HEARTBEAT_PID=$!

# nginx 是前台等待的对象：它一退出容器就退出（退出码原样带出），不会因为心跳循环而拖住。
wait "$NGINX_PID"
status=$?
kill "$HEARTBEAT_PID" 2>/dev/null || true
exit "$status"
