#!/usr/bin/env bash
# SFSS V1 入站生产部署总入口：从裸机到部署完成。
#
# 用法:
#   ./stack.sh --env <answers.env> <command> [options]
#
# 阶段（按顺序）:
#   check-host      只读体检：应答文件、操作系统、Docker、目录、端口、DNS、时间同步、部署输入
#   bootstrap       安装 Docker Engine 与 Compose，创建部署目录（需要 root，可重复执行）
#   certs request   生成 AD CS 证书的私钥与 CSR，并产出提交用的 Windows 批处理与说明
#   certs import    校验 AD CS 签发的证书并安装（--inbox <目录>）
#   pki init        生成内部 mTLS 证书（蓝区入口 + 三个区域网关）
#   deploy          首次部署：锁定镜像、prepare、build、initialize、预检、启动、验证
#   verify          部署后验证
# 运行维护:
#   status | start | stop | backup | export-audit | restore-drill | renew | pki rotate | admin-password | smtp-password
#   revoke-local-password --username <账号> | access-policy | set-access-policy（仅 root；网络访问白名单）
#   upgrade-release（仅 root；更换发布包而不重置数据）
#
# 参数说明见 answers.production.env.example 与 PRODUCTION-DEPLOY.md；逐命令帮助: ./stack.sh --help
set -euo pipefail
exec python3 "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/stack.py" "$@"
