#!/usr/bin/env bash
# 独立部署的 Keycloak：从裸机到可用的身份服务。
#
# 用法:
#   ./keycloak.sh --env <keycloak.env> <command> [options]
#
# 阶段（按顺序）:
#   check-host      只读体检：应答文件、操作系统、Docker、目录、端口、DNS、口令文件
#   bootstrap       安装 Docker Engine 与 Compose，创建部署目录（需要 root，可重复执行）
#   certs request   生成 AD CS 证书的本机私钥与 CSR，并产出提交用的 Windows 批处理与说明
#   certs import    校验 AD CS 签发的证书并安装（--inbox <目录>）
#   deploy          首次部署：锁定镜像、预构建 Keycloak 镜像、初始化数据目录、启动、验证
#   sfss-client     为 SFSS 创建 OIDC 客户端并导出客户端密钥
# 运行维护:
#   verify | status | start | stop | backup
#
# 参数说明见 keycloak.env.example 与 README.md；逐命令帮助: ./keycloak.sh --help
#
# 本脚本与 SFSS 部署包共用上一级目录的 deploy_common.py；分发时请带上整个 deploy/ 目录。
set -euo pipefail
exec python3 "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/keycloak.py" "$@"
