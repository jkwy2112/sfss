# V1 入站单机：发布方制包与运维收件

## 发布方（可访问批准的软件源）

在与目标机相同的 OS/CPU 容器平台上，用有 Docker 权限的发布账号和批准的 Git 提交制作发布包。
下面以 Bash 执行；先把 `REV` 设置为审核通过的提交号，`OUT` 设置为**尚不存在**的绝对目录。

```bash
set -euo pipefail
mkdir -m 700 "$OUT"
git archive --prefix=sfss/ --format=tar.gz -o "$OUT/source.tar.gz" "${REV:?}"
work=$(mktemp -d)
tar -xzf "$OUT/source.tar.gz" -C "$work"
cd "$work/sfss/deploy/docker-production-inbound"
cp answers.production.env.example "$work/build.env"
chmod 600 "$work/build.env"
```

编辑 `build.env`：填正式 `SFSS_RELEASE_ID`、明确的 `PYTHON_IMAGE_SOURCE`、`NGINX_IMAGE_SOURCE`、
`CLAMAV_IMAGE_SOURCE`、可选 `S3_IMAGE_SOURCE`；不使用 S3 时清除其镜像来源并选 `local`。
三个 `HOST_*_DIR` 指向构建机上仓库外的专用空目录；下例约定 `HOST_STATE_DIR=$work/state`
（在应答文件中写展开后的绝对路径）。不需要生产客户端密钥、证书或生产数据。锁定、构建并导出：

```bash
./manage.sh --env "$work/build.env" lock-images
./manage.sh --env "$work/build.env" build
cp "$work/state/config/images.lock.json" "$OUT/images.lock.json"
python3 - "$OUT" <<'PY'
import json, pathlib, subprocess, sys
out = pathlib.Path(sys.argv[1])
lock = json.loads((out / "images.lock.json").read_text())
ids = sorted({value for key, value in lock.items() if key.endswith("_IMAGE_ID")})
subprocess.run(["docker", "save", "-o", str(out / "images.tar"), *ids], check=True)
PY
(cd "$OUT" && sha256sum source.tar.gz images.lock.json images.tar > SHA256SUMS)
```

如果目标主机没有 Docker，还须另附目标 Ubuntu 版本及架构的 `.deb` 安装集（含所有依赖），将这些文件也纳入
发布签名/摘要清单。在同一平台的干净验收机上按下节装包、走完部署及上传用例后再签发。随包提供版本号、架构、
镜像及漏洞审查、测试记录和已填写非秘密项的目标应答模板。通过**独立受控渠道**下发批准的 `SHA256SUMS` 摘要；
仅有与归档一起拷贝的一张哈希表不能证明来源。身份团队和 PKI 另交付密钥文件、信任包、证书审批渠道。

## 运维（目标主机，无需在线构建）

以 root 将发布物放入 `/root/sfss-release`，从独立发布记录取得 `SUMS_SHA256`。在新的解包目录执行：

```bash
set -euo pipefail
cd /root/sfss-release
printf '%s  SHA256SUMS\n' "${SUMS_SHA256:?}" | sha256sum --check --strict
sha256sum --check --strict SHA256SUMS
LOCK_SHA256=$(sha256sum images.lock.json | cut -d' ' -f1)
mkdir -m 700 /opt/sfss-release
tar -xzf source.tar.gz -C /opt/sfss-release
cd /opt/sfss-release/sfss/deploy/docker-production-inbound
install -m 600 answers.production.env.example /root/sfss-answers.env
```

按[主手册](PRODUCTION-DEPLOY.md)填写应答：版本和镜像来源与制包记录一致，现场目录、IP、OIDC 与证书用目标环境值。
已有应答文件时保留原件，不重复执行 `install`。裸机设 `DOCKER_INSTALL_MODE=offline` 并设置 `OFFLINE_PACKAGE_DIR`
为已验签的 `.deb` 目录（有批准的 Ubuntu 软件源也可选 `distro`）。完成 `bootstrap` 与 `check-host` 后：

```bash
docker load --input /root/sfss-release/images.tar
```

继续主手册的 `certs request/import`、`pki init`，然后执行带 `--image-lock` 与 `--expected-sha256 "$LOCK_SHA256"`
的 `deploy`。更换终端后须重新验证发布摘要并设置变量。导入路径按**镜像 ID**逐一检查，允许 `docker load` 不保留
registry digest；不匹配时不会开始 `prepare`。不要用重新拉取浮动标签、修改锁文件或跳过预检来处理失败。

## 签收条件

目标机的 `verify`、管理网段登录和主手册第 8 步的实际绿红区传输必须分别留证。按变更窗口导出审计、
做停机备份和恢复演练，再 `start` 并重新 `verify`；使用 S3 时另备份和恢复对象存储。将证据与发布摘要、
恢复耗时、遗留项及责任人一起归档，由业务、运维、安全按 `docs/PRODUCTION_ACCEPTANCE.md` 签字后才放行。
