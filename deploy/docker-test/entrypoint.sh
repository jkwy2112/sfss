#!/bin/sh
# Blue zone runtime: sfss core on /run/sfss-inbound/sfss.sock (0660 sfss:sfss,
# nginx workers reach it through sfss group membership) behind the shipped
# mTLS nginx template. Application TCP listeners are intentionally absent.
set -eu
umask 0022

mkdir -p /run/sfss-inbound
chown sfss:sfss /run/sfss-inbound
chmod 0750 /run/sfss-inbound

mkdir -p /srv/sfss-inbound
chown -R sfss:sfss /srv/sfss-inbound
chmod 0700 /srv/sfss-inbound

runuser -u sfss -- sfss --unix-socket /run/sfss-inbound/sfss.sock &
CORE_PID=$!

i=0
until [ -S /run/sfss-inbound/sfss.sock ]; do
    i=$((i + 1))
    if [ "$i" -gt 150 ]; then
        echo "[entrypoint] sfss core did not create its socket" >&2
        exit 1
    fi
    if ! kill -0 "$CORE_PID" 2>/dev/null; then
        echo "[entrypoint] sfss core exited during startup" >&2
        exit 1
    fi
    sleep 0.2
done

nginx -t

( while kill -0 "$CORE_PID" 2>/dev/null; do sleep 2; done
  echo "[entrypoint] sfss core exited; stopping nginx" >&2
  nginx -s quit 2>/dev/null || true ) &

nginx -g 'daemon off;' &
NGINX_PID=$!
wait "$NGINX_PID"
