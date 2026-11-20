# V2 signed approval relay adapter

This is a development adapter for a separately trusted relay, independent of the
v1 WeCom callback. It does not submit enterprise approval requests, validate
Tencent events, load production keys, or authenticate network certificates.
Production enterprise submission and relay identity/key provisioning remain
unimplemented and require external acceptance.

Apply `004_approval_relay.sql` after 001/002 (003 remains the human-session
migration). The migration adds immutable request, receipt and nonce ledgers and
makes decisions immutable. Ordinary upload/release/download roles must receive
SELECT only on provenance; INSERT belongs only to the trusted approval runtime.
The migration revokes PUBLIC privileges but does not provision deployment roles.
A database administrator able to insert forged receipts or disable triggers is
outside the adapter's trust boundary.

## Trusted registration

Construct `ApprovalService(connect, relay_id=..., callback_key=...)` with a fixed
safe relay ID and a callback HMAC secret of at least 32 characters. An internal,
already trusted submission adapter calls
`register_request(transfer_id, external_approval_id)` only after obtaining a real
enterprise request mapping. There is no public registration route. The method
checks pending_approval, current authorization, TTL and complete historical scan
evidence; it atomically seals the server-generated request ID, external mapping,
artifact/hash/route/policy/transfer revision and registration audit. Exact
registration retries reuse that mapping; changing it conflicts.

This registration method itself performs no network submission and does not
prove that an enterprise request was created. Tests supply a fake trusted relay
mapping. Without configured integration and an internally registered request,
approval policies stay pending_approval and callbacks cannot manufacture a
request. A later submit worker must use a durable transfer idempotency key and
retain unknown timeout outcomes rather than assume enterprise creation failed.

## Callback

The optional `create_app` parameters `approval_service` and
`resolve_approval_relay` enable `POST /v2/integrations/approval/callback`. The
resolver must return the configured relay ID from an authenticated server-side
transport context; client headers are not a resolver. Missing resolver/service/
key returns 503. A wrong relay returns 401. This endpoint has its own relay trust
boundary and does not treat browser bearer/cookie credentials as relay identity.

Headers are single-valued `X-SFSS-Approval-Timestamp`,
`X-SFSS-Approval-Nonce` and `X-SFSS-Approval-Signature`. Require one Content-Length,
reject transfer encoding, read at most 16 KiB, then verify lowercase HMAC-SHA256
with a constant-time comparison over `timestamp + "\n" + nonce + "\n" + raw body`.
The timestamp window is configurable from 30 to 900 seconds (default 300).
Verification precedes JSON parsing; duplicate JSON keys and additional fields
are rejected. No raw body, HMAC secret, signature or comment enters audit/logs.

The exact JSON fields are:

```json
{
  "event_id": "relay-event-id",
  "request_id": "server-generated-registration-id",
  "approval_id": "registered-enterprise-id",
  "transfer_id": "transfer-id",
  "sha256": "64-lowercase-hex",
  "source_zone_id": "office",
  "destination_zone_id": "lab",
  "policy_id": "historical-policy-id",
  "expected_revision": 3,
  "approver_subject": "external-subject-from-trusted-relay",
  "decision": "approved",
  "comment": "up to 1000 characters"
}
```

Only approved/rejected are accepted. The signed external subject maps to an
existing enabled human principal with a current channel approve grant, distinct
from the owner. It is never used as an arbitrary database principal ID. Owner
send/receive, zones/channel, historical policy, artifact, complete scan evidence,
TTL and registered revision are rechecked in the decision transaction.

## Transaction and replay

Sorted transaction advisory locks serialize relay/event and relay/nonce keys,
including collisions across different transfers. Lock the approval job before
sorted zones and sorted owner/approver principals, then transfer, channel/grants/
policy, artifact/evidence and request/receipt. This avoids owner/approver lock
inversions. Current authorization remains locked through commit, so a channel
disable that commits first prevents a decision; a decision holding SHARE commits
before a blocked disable. Expiry is checked again after provenance lock waits.

Receipt, nonce, revision-1 decision, transfer state, approval-job completion,
release job/Outbox and decision audit commit together. Approval creates only
pending_release, never reads/copies files or directly publishes downloads.
Rejection creates rejected and no release task. The approval job created by scan
is a pending external-decision marker; callbacks consume it atomically. No
approval worker/lease claimant is provided in this phase.

An exact signed event retry can reuse its nonce or use a fresh nonce/timestamp,
returns duplicate after current authorization checks, and does not add another
decision, release task or audit. Ledger entries retain raw-body SHA-256 only.
Changed bytes for an existing nonce/event return 409. A new opposite event after
a final decision cannot flip it. Expired or unauthorized retries are denied even
if originally processed. Failed audit/transaction rolls back all replay markers,
so the same callback can be retried after recovery.

Release and download require an immutable approved decision joined to its
registered request and trusted receipt, with full transfer/artifact/hash/route/
policy binding and a distinct approver. Standalone manually inserted approved
rows cannot authorize either path. Historical approval authorization is recorded
at decision time; owner/channel authorization remains live. Existing installations
without migration 004 continue to reject approval-required release/download.

## Development validation

`test_pg_approvals.py` runs real PostgreSQL, LocalBlobStore, upload, test scanner,
signed test relay, release and target download. It checks signature and framing
failure, identity/grants/binding, concurrency/replay, rejection, immutable
provenance, audit rollback, historical policy and missing configuration. It does
not verify production mTLS, AD/OIDC, a real WeCom submission or Tencent callbacks.

```sh
PYTHONPATH=src:tests /tmp/sfss-v2-venv/bin/python -m unittest test_pg_approvals -q
```
