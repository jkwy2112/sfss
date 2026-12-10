"""Read and validate the explicitly deployed ClamAV file-count policy."""
import re
from pathlib import Path

MAX_FILES_UPPER_BOUND = 200000


def validate_max_files(value):
    if type(value) is not int or not 1 <= value <= MAX_FILES_UPPER_BOUND:
        raise ValueError('ClamAV MaxFiles must be an integer between 1 and 200000')
    return value


def read_max_files(path):
    source = Path(path)
    if not path or not source.is_absolute() or source.is_symlink() or not source.is_file() or source.stat().st_size > 1024 * 1024:
        raise ValueError('deployed ClamAV configuration is unavailable')
    matches = re.findall(r'^\s*MaxFiles\s+(\d+)\s*(?:#.*)?$', source.read_text(), re.MULTILINE)
    if len(matches) != 1:
        raise ValueError('deployed ClamAV configuration must contain exactly one MaxFiles directive')
    return validate_max_files(int(matches[0]))


def required_scanner_errors(settings, names: str) -> list:
    """生产模式对扫描器组合的强制要求——启动校验、管理台保存、服务启动、离线预检共用这一条判定。

    病毒扫描是这套系统放行文件的前提，所以默认必须包含 ClamAV、不得包含 mock。只有部署在应答文件里
    明确允许（SFSS_ALLOW_CLAMAV_DISABLE，属于封存配置，只能在主机上改）时，管理台才可以把 ClamAV 从组合里
    去掉；mock 在生产中始终禁止；至少要有一个扫描器（没有任何扫描的放行不接受）。
    """
    if settings.environment != "production":
        return []
    wanted = {name.strip() for name in (names or "").split(",") if name.strip()}
    errors = []
    if "mock" in wanted:
        errors.append("production scanners must exclude mock")
    if not wanted:
        errors.append("at least one scanner is required")
    if wanted and "clamav" not in wanted and not settings.allow_clamav_disable:
        errors.append("production scanners must include clamav; switching virus scanning off from the console "
                      "requires SFSS_ALLOW_CLAMAV_DISABLE in the deployment answers")
    return errors


def pending_policy_errors(settings, store):
    value = store.get_config('clamav_max_files', '')
    if not value:
        return []
    try:
        desired = validate_max_files(int(value))
        current = read_max_files(settings.clamav_config_file)
    except (OSError, ValueError):
        return ['ClamAV file-count policy is unavailable or invalid']
    return [] if desired == current else ['ClamAV file-count policy is pending deployment and scanner restart']
