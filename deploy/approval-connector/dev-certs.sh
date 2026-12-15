#!/usr/bin/env bash
# 本机联调用：生成连接器要用的证书与密钥，并写出一份只适用于本机的配置。
#
#   bash dev-certs.sh [目录]            默认目录：./dev
#
# 产物（都在目录里）：
#   tls/relay-ca.crt            自签的“中继 CA”：连接器只接受它签发的客户端证书（核心），
#                               核心也只信任它签发的服务端证书（连接器的内部接口）
#   tls/internal.crt/.key       连接器内部接口的服务端证书（127.0.0.1:8443）
#   tls/public.crt/.key         处理页的服务端证书（127.0.0.1:8444，自签，浏览器会提示不受信任）
#   tls/core-client.crt/.key    核心登记通知时出示的客户端证书
#   secrets/*                   两把不同的 HMAC 密钥（0600）
#   config/dev.json             连接器配置：内部接口与处理页走 TLS；回传核心走明文且只对回环地址（allow_insecure）
#   core.env                    启动本机核心时要带上的环境变量（直接 source）
#
# 这些证书与密钥只能用于本机开发，绝不能带到生产。
set -euo pipefail
target="${1:-$(dirname "$0")/dev}"
mkdir -p "$target/tls" "$target/secrets" "$target/config" "$target/state"
chmod 700 "$target/secrets"
cd "$target"
umask 077

openssl req -x509 -newkey rsa:2048 -nodes -keyout tls/relay-ca.key -out tls/relay-ca.crt -days 30 \
  -subj "/CN=SFSS local relay CA" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" >/dev/null 2>&1
issue() {  # issue <名字> <扩展...>
  local name="$1"; shift
  printf '%s\n' "$@" > "tls/$name.ext"
  openssl req -newkey rsa:2048 -nodes -keyout "tls/$name.key" -out "tls/$name.csr" -subj "/CN=$name" >/dev/null 2>&1
  openssl x509 -req -in "tls/$name.csr" -CA tls/relay-ca.crt -CAkey tls/relay-ca.key -CAcreateserial \
    -out "tls/$name.crt" -days 30 -extfile "tls/$name.ext" >/dev/null 2>&1
  rm -f "tls/$name.csr" "tls/$name.ext"
}
issue internal "subjectAltName=IP:127.0.0.1,DNS:localhost" "keyUsage=critical,digitalSignature,keyEncipherment" "extendedKeyUsage=serverAuth"
issue public   "subjectAltName=IP:127.0.0.1,DNS:localhost" "keyUsage=critical,digitalSignature,keyEncipherment" "extendedKeyUsage=serverAuth"
issue core-client "keyUsage=critical,digitalSignature" "extendedKeyUsage=clientAuth"
head -c 48 /dev/urandom | base64 | tr -d '=+/' | cut -c1-43 > secrets/approval-submit-hmac
head -c 48 /dev/urandom | base64 | tr -d '=+/' | cut -c1-43 > secrets/approval-callback-hmac
# 邮件口令文件的占位：核心只有在口令文件就绪时才会把带处理链接的通知登记到连接器。本机没有邮件服务器，
# 邮件本身发不出去（会留在“未送到的通知”里等重试），但处理链接照常可用。
printf 'local-placeholder-not-a-real-password\n' > secrets/smtp-password
chmod 600 secrets/*

absolute="$(pwd)"
cat > config/dev.json <<EOF
{
  "state_path": "$absolute/state/state.db",
  "allow_insecure": true,
  "internal": {
    "host": "127.0.0.1", "port": 8443,
    "cert": "$absolute/tls/internal.crt", "key": "$absolute/tls/internal.key",
    "client_ca": "$absolute/tls/relay-ca.crt"
  },
  "public": {
    "host": "127.0.0.1", "port": 8444,
    "cert": "$absolute/tls/public.crt", "key": "$absolute/tls/public.key",
    "url": "https://127.0.0.1:8444"
  },
  "core": {
    "callback_url": "http://127.0.0.1:8080/v1/integrations/approval-connector/callback",
    "ca": "$absolute/tls/relay-ca.crt",
    "submit_hmac_key_file": "$absolute/secrets/approval-submit-hmac",
    "callback_hmac_key_file": "$absolute/secrets/approval-callback-hmac"
  }
}
EOF
# 核心进程默认的信任库：系统证书库 + 本地 CA。只为让核心信任本机邮件接收器的证书（dev-smtp-sink.py）。
system_bundle="$(python3 -c 'import ssl; print(ssl.get_default_verify_paths().cafile or "")')"
[ -f /etc/ssl/certs/ca-certificates.crt ] && system_bundle=/etc/ssl/certs/ca-certificates.crt
if [ -n "$system_bundle" ] && [ -f "$system_bundle" ]; then cat "$system_bundle" tls/relay-ca.crt > ca-bundle.pem; else cat tls/relay-ca.crt > ca-bundle.pem; fi
chmod 644 ca-bundle.pem
cat > core.env <<EOF
# 启动本机核心（python3 -m sfss.server --port 8080）前先 source 这个文件：核心据此找到连接器。
export SFSS_APPROVAL_RELAY_URL="https://127.0.0.1:8443/v1/notifications"
export SFSS_APPROVAL_RELAY_CA_FILE="$absolute/tls/relay-ca.crt"
export SFSS_APPROVAL_RELAY_CLIENT_CERT="$absolute/tls/core-client.crt"
export SFSS_APPROVAL_RELAY_CLIENT_KEY="$absolute/tls/core-client.key"
export SFSS_APPROVAL_RELAY_SUBMIT_HMAC_KEY_FILE="$absolute/secrets/approval-submit-hmac"
export SFSS_APPROVAL_RELAY_CALLBACK_HMAC_KEY_FILE="$absolute/secrets/approval-callback-hmac"
export SFSS_SMTP_PASSWORD_FILE="$absolute/secrets/smtp-password"
export SSL_CERT_FILE="$absolute/ca-bundle.pem"
EOF
chmod 600 core.env config/dev.json
cat <<EOF
已生成：$absolute
  1) 启动连接器：  python3 -m sfss_approval_connector --config $absolute/config/dev.json run
                   （在 deploy/approval-connector 目录下执行；要先 pip 安装 websocket-client / lark-oapi 才能用对应的 IM 渠道）
  2) 启动核心：    source $absolute/core.env 后照常启动 python3.14 -m sfss.server --port 8080
  3) （看邮件用）    python3 dev-smtp-sink.py --cert $absolute/tls/public.crt --key $absolute/tls/public.key --spool $absolute/mailbox
                   管理台「审批流程」里邮件服务器填 127.0.0.1:2625（STARTTLS，账号留空），处理页地址填 https://127.0.0.1:8444
配置里没有 wecom / feishu 段：要用真实 IM 渠道，按 README 把它们加进 config/dev.json。
EOF
