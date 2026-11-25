# 方案B专用：管理 vhost 与蓝核同机，回环代理到本机 8443。
# 与独立网关的 sfss-in-admin-proxy.inc 唯一差异：proxy_pass 指向 127.0.0.1:8443，
# SNI 与证书校验名仍为 blue-in-sfss.internal；客户端证书 CN 必须精确为
# sfss-admin-gateway（蓝核按 CN 推导 zone=admin）。
# 放置：blue-in 主机 /etc/nginx/sfss-in-admin-onblue-proxy.inc。
limit_req zone=sfss_admin_api burst=30 nodelay;
proxy_pass https://127.0.0.1:8443;
proxy_ssl_server_name on;
proxy_ssl_name blue-in-sfss.internal;
proxy_ssl_certificate /etc/sfss/tls/admin-gateway-client.pem;
proxy_ssl_certificate_key /etc/sfss/tls/admin-gateway-client-key.pem;
proxy_ssl_trusted_certificate /etc/sfss/tls/blue-ca.pem;
proxy_ssl_crl /etc/sfss/tls/blue-ca.crl.pem;
proxy_ssl_verify on;
proxy_ssl_verify_depth 2;
proxy_http_version 1.1;
proxy_buffering off;
proxy_read_timeout 300s;
proxy_send_timeout 300s;
proxy_set_header Host blue-in-sfss.internal;
proxy_set_header X-Forwarded-Host $server_name:$server_port;
proxy_set_header X-SFSS-Zone "";
proxy_set_header X-Forwarded-For $remote_addr;
proxy_set_header X-Forwarded-Proto https;
proxy_set_header X-Request-ID $request_id;
proxy_set_header Connection "";
