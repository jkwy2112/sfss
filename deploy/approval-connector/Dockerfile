# SFSS 审批连接器镜像：部署在能访问企业微信 / 飞书的出网区。只主动外连 IM 平台，不对公网提供任何入站服务
# （处理页监听是可选的，见 compose.yaml）。除 Python 标准库外只有两个可选的 IM SDK；根文件系统运行时只读。
# 交付时把 BASE_IMAGE 换成经批准的锁定摘要：--build-arg BASE_IMAGE=python:3.12-slim@sha256:...
ARG BASE_IMAGE=python:3.12-slim
FROM ${BASE_IMAGE}
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
# websocket-client：企业微信智能机器人的长连接；lark-oapi：飞书长连接与发消息
RUN pip install "websocket-client==1.8.0" "lark-oapi==1.9.0" \
 && useradd --uid 10001 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin connector \
 && mkdir -p /opt/sfss-approval-connector/sfss_approval_connector/channels /var/lib/sfss-approval-connector \
 && chown connector:connector /var/lib/sfss-approval-connector
WORKDIR /opt/sfss-approval-connector
COPY --chown=0:0 --chmod=0444 sfss_approval_connector/__init__.py sfss_approval_connector/__main__.py \
     sfss_approval_connector/config.py sfss_approval_connector/core_client.py sfss_approval_connector/page.py \
     sfss_approval_connector/protocol.py sfss_approval_connector/server.py sfss_approval_connector/service.py \
     sfss_approval_connector/store.py sfss_approval_connector/
COPY --chown=0:0 --chmod=0444 sfss_approval_connector/channels/base.py sfss_approval_connector/channels/feishu.py \
     sfss_approval_connector/channels/wecom.py sfss_approval_connector/channels/__init__.py sfss_approval_connector/channels/
USER connector
EXPOSE 8443 8444
# 存活信号：调度线程每秒碰一次 heartbeat；超过 30 秒没动说明进程卡住了（内部接口要 mTLS，探针不进去）
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 CMD ["python", "-c", \
  "import os,sys,time; sys.exit(0 if time.time()-os.stat('/var/lib/sfss-approval-connector/heartbeat').st_mtime < 30 else 1)"]
ENTRYPOINT ["python", "-m", "sfss_approval_connector", "--config", "/etc/sfss-approval-connector/config.json"]
CMD ["run"]
