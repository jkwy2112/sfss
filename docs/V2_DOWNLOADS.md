# V2 released-object downloads

`DownloadService(connect, storage)` may be injected into `api_v2.create_app`
with `download_service=`. It exposes `GET /v2/transfers/{id}/content` for the
transfer owner using a current destination-zone human session. Authentication
and the trusted ingress resolver remain injected adapters; this does not add
production mTLS, AD login, or a malware scanner. An unconfigured service returns
503. Range requests are rejected with 400; HEAD is not implemented.

Each request rechecks the gateway, principal, both zones, channel, current
receive grant, immutable transfer bindings, released state, and expiry. The
historical policy must have complete passing scanner evidence bound to the
same transfer, artifact, digest and policy. Approval-required policies remain
closed until an approval runtime exists. Another owner's transfer, a transfer
in another destination zone, and an unknown ID return the same 404. Other
policy denials return 403; storage/integrity failures return a safe 503.

The DB reference must identify a private `released/<UUID>` object. Before any
successful headers, the service verifies the full size and SHA-256 of an open
file, then streams from that same descriptor. It checks descriptor identity
again after waiting for final authorization locks and bounds streaming to the
verified length. The storage root must be private to the service UID; a
privileged same-UID writer can still alter an inode between checks. No local
path or internal reference is returned. Responses use application/octet-stream,
no-store, nosniff, Content-Length and a fixed ASCII fallback attachment name
plus a percent-encoded UTF-8 filename.

The pure ASGI request boundary forwards the real response-start send without
an intermediate buffering middleware. Final authorization holds row locks
(including channel SHARE) through a bounded `send(http.response.start)`;
channel disable therefore cannot commit before an already authorized response
starts. The authorization audit commits after that send and before any body.
A commit failure can leave a client seeing 200 headers, but emits no body and
aborts the response without sending a second start. A server or proxy that
buffers headers can change when a client observes them; the ordering guarantee
is at the application's outer ASGI send boundary.

Database locks are released before body streaming. An already started response
may finish after a channel is disabled. Completion and interruption are audited
in independent transactions; these audit attempts are best effort after bytes
have left the process, with safe error logging on failure. `download.completed`
means the ASGI body sends returned, not that the remote client persisted the
file. Authorization audit persistence is required before any body.

`tests/test_api_v2_downloads.py` uses disposable PostgreSQL 16.2, real sessions,
real files and HTTP/ASGI requests. The test scanner and pinned ingress resolver
are explicit test adapters. It covers upload → scan → release → destination
download, denial cases, integrity changes, real outer-send locking, deferred
commit failure and safe headers. It does not claim production authentication,
real antivirus acceptance, proxy behavior or network delivery confirmation.
