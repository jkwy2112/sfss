# LDAP sync credential file

LDAP user authentication and the scheduled LDAP user sync use separate credentials. The sync bind password is supplied only by the service environment as `SFSS_LDAP_SYNC_BIND_PASSWORD_FILE`; the Web administrator page cannot select a path or send a password.

The configured path must be absolute, outside the resolved SFSS data directory, and reachable without symlink components. It must point to a regular file owned by the SFSS service account with exactly mode `0400` or `0600`; group/other bits and setuid/setgid/sticky bits are rejected. The file is limited to 1024 bytes, must contain a non-empty UTF-8 password, and may have one trailing newline. SFSS opens each path component without following links, then reads a bounded amount through the final file descriptor. Configuration load, startup validation, sync, and status reads all enforce these checks. A credential under the data directory is rejected because database backups include that tree. The API reports only whether a usable file is configured. Production binds the startup-loaded password digest into the configuration fingerprint and checks the file for runtime drift; replace the file through change control, update the expected fingerprint, run preflight, and restart.

For systemd deployments, have the approved secret manager create a separate password file for each SFSS instance, for example `/run/credentials/sfss-inbound/ldap-sync-bind-password` and `/run/credentials/sfss-outbound/ldap-sync-bind-password`. Set ownership to the SFSS service account and mode `0600`, then add this environment setting to that instance's environment file:

```sh
SFSS_LDAP_SYNC_BIND_PASSWORD_FILE=/run/credentials/sfss-inbound/ldap-sync-bind-password
```

The sync stays disabled until its URI, base DN, bind DN, and other directory settings are saved by an administrator. A sync run with a missing or unsafe file fails closed and never falls back to the database. Keep the secret file outside the normal SQLite backup; the database backup contains configuration and sync run status only.

## Clear a legacy database value

Schema v3 databases may have a non-empty `ldap_sync_state.bind_secret` from the earlier Web-managed implementation. SFSS exposes only a boolean `legacy_credentials_present` status and blocks LDAP sync while that value remains. It never returns the stored password, copies it to the credential file, or clears it automatically. The schema column remains for v3 compatibility, but new code never writes it.

Use this offline procedure for each database. It deliberately does not retrieve or migrate the legacy value. Rotate/reset the AD bind account password through the organization's identity process, install the new value into the protected credential file, and confirm its permissions before clearing the old database value.

1. Stop the matching SFSS service and confirm it is stopped. Prevent concurrent service or administrator writes during this procedure.
2. Make and verify the normal protected database backup. Treat any pre-existing backup that may contain the old database value as sensitive credential material under the organization's retention and access rules.
3. Configure `SFSS_LDAP_SYNC_BIND_PASSWORD_FILE` and create the private file described above. Do not place a copy in the SQLite data directory.
4. From the project virtual environment, run the following with the exact data directory. It acquires the runtime lock, runs read-only data and audit-chain verification before opening a mutable Store, checks for presence without selecting the secret, and appends an audit event in the same transaction that clears the field:

```sh
PYTHONPATH=src python3 - <<'PY'
from pathlib import Path
from sfss.db import Store
from sfss.ldap_sync import legacy_ldap_secret_present
from sfss.operations import acquire_runtime_lock, verify_data

root = Path("/srv/sfss-inbound").resolve()
database = root / "sfss.db"
lock = acquire_runtime_lock(root)
try:
    verify_data(root)
    store = Store(database)
    if not legacy_ldap_secret_present(store):
        print("No legacy LDAP sync credential is present.")
    else:
        store.transaction_audited(
            (("UPDATE ldap_sync_state SET bind_secret='' WHERE id=1 AND bind_secret!=''", ()),),
            audit={
                "request_id": "offline-clear-legacy-ldap-sync-credential",
                "actor": "offline-maintenance",
                "action": "maintenance.ldap_sync.legacy_credential_cleared",
                "object_id": None,
                "outcome": "success",
                "source_zone": "maintenance",
                "remote_addr": "local",
                "details": {"legacy_credential_present": True, "credential_value_cleared": True},
            },
        )
        store.verify_audit_chain()
        if legacy_ldap_secret_present(store):
            raise SystemExit("Legacy LDAP sync credential remains; keep service stopped and investigate.")
        print("Legacy LDAP sync credential cleared and audited.")
finally:
    lock.close()
PY
```

5. Verify the audit chain, fingerprint, and preflight while the service is still stopped. Then start the service and confirm the LDAP sync status reports `legacy_credentials_present: false` and `bind_password_set: true` before running a sync.

Do not run this procedure against a live service, print the value for backup/transfer, or treat copying the database value to a new file as a migration. If the account cannot be rotated, keep sync blocked and coordinate an approved credential reset.
