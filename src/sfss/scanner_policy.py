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
