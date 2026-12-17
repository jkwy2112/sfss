"""Fail before the application touches an unprepared data tree; never repair it."""
import os
from pathlib import Path
import stat
import sys

# 容器内的目录随部署方向变化（/srv/sfss-<方向>、/run/sfss-<方向>、/run/credentials/sfss-<方向>）；
# 与 manage.py 的 direction_profile 一致。缺省为入站。双向（bidirectional）是单核心承载两个方向：
# 核心要求套接字直接位于 /run/sfss，数据与秘密目录同样不带方向后缀。
MODE = os.environ.get("SFSS_DEPLOYMENT_MODE", "inbound")
SUFFIX = "" if MODE == "bidirectional" else f"-{MODE}"


def validate_tree(root, require_database=True):
    if root.is_symlink() or not root.is_dir():
        raise ValueError("data directory must be explicitly prepared")
    if require_database and not (root / "sfss.db").is_file():
        raise ValueError("database must be explicitly initialized offline")
    for path in [root, *root.rglob("*")]:
        info = path.lstat()
        if not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
            raise ValueError(f"unsupported data entry: {path}")
        if (info.st_uid, info.st_gid) != (10001, 10001):
            raise ValueError(f"data ownership differs from 10001:10001: {path}")
        if (stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) != 0o700) or info.st_mode & 0o077:
            raise ValueError(f"unsafe data permissions: {path}")
    secret_dir = Path(f"/run/credentials/sfss{SUFFIX}")
    info = secret_dir.lstat()
    if not stat.S_ISDIR(info.st_mode) or (info.st_uid, info.st_gid) != (10001, 10001) or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError("secret directory must be 10001:10001 mode0700")
    for path in secret_dir.iterdir():
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or (info.st_uid, info.st_gid) != (10001,10001) or stat.S_IMODE(info.st_mode) not in (0o400,0o600):
            raise ValueError(f"unsafe secret ownership or mode: {path}")
    socket_dir = Path(f"/run/sfss{SUFFIX}")
    info = socket_dir.lstat()
    if not stat.S_ISDIR(info.st_mode) or (info.st_uid, info.st_gid) != (10001, 10001) or stat.S_IMODE(info.st_mode) != 0o750:
        raise ValueError("socket directory must be explicitly prepared as 10001:10001 mode0750")


if __name__ == "__main__":
    os.umask(0o077)
    try:
        validate_tree(Path(os.environ.get("SFSS_DATA_DIR", f"/srv/sfss{SUFFIX}")))
    except (OSError, ValueError) as exc:
        sys.exit(str(exc))
    os.execvp("python", ["python", "-m", "sfss.server", "--unix-socket", f"/run/sfss{SUFFIX}/core.sock"])
