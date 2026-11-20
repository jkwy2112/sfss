"""PostgreSQL v2 job leases. Requires migration 001, not used by the v1 queue.

The connection factory returns a fresh psycopg connection. Production adapters
must give it a restricted runtime role. File preparation happens outside these
transactions; publish callbacks make database mutations only.
"""
from dataclasses import dataclass
import uuid


class LeaseLost(Exception):
    pass


@dataclass(frozen=True)
class Lease:
    id: str
    transfer_id: str
    kind: str
    owner: str
    generation: int


class PostgresJobs:
    def __init__(self, connect, *, lease_seconds=60):
        if not 1 <= lease_seconds <= 3600:
            raise ValueError('lease_seconds must be between 1 and 3600')
        self.connect = connect
        self.lease_seconds = lease_seconds

    @staticmethod
    def enqueue(db, *, transfer_id, kind, idempotency_key, max_attempts=3):
        """Call inside the business transaction; job and outbox share its fate."""
        if kind not in {'scan', 'approval', 'release', 'cleanup'} or not idempotency_key or max_attempts < 1:
            raise ValueError('invalid job specification')
        job_id = str(uuid.uuid4())
        with db.transaction():
            row = db.execute("""INSERT INTO sfss_v2.job
                (id,transfer_id,kind,idempotency_key,state,max_attempts)
                VALUES (%s,%s,%s,%s,'pending',%s)
                ON CONFLICT (idempotency_key) DO NOTHING RETURNING id""",
                (job_id, transfer_id, kind, idempotency_key, max_attempts)).fetchone()
            if row is None:
                previous = db.execute("""SELECT id,transfer_id,kind,max_attempts
                    FROM sfss_v2.job WHERE idempotency_key=%s""", (idempotency_key,)).fetchone()
                if previous is None or previous[1:] != (transfer_id, kind, max_attempts):
                    raise ValueError('idempotency key conflicts with an existing job')
                return previous[0]
            db.execute("""INSERT INTO sfss_v2.outbox(id,job_id,event_type)
                VALUES (%s,%s,'job.created')""", (str(uuid.uuid4()), job_id))
            return job_id

    def claim(self, kind):
        if kind not in {'scan', 'approval', 'release', 'cleanup'}:
            raise ValueError('unknown job kind')
        owner = str(uuid.uuid4())
        with self.connect() as db, db.transaction():
            # Exhausted crashed workers must not remain running forever.
            db.execute("""UPDATE sfss_v2.job SET state='failed',lease_owner=NULL,lease_until=NULL
                WHERE kind=%s AND state='running' AND lease_until<=clock_timestamp()
                    AND attempts>=max_attempts""", (kind,))
            row = db.execute("""WITH candidate AS (
                SELECT id FROM sfss_v2.job WHERE kind=%s AND attempts<max_attempts
                    AND ((state='pending' AND available_at<=clock_timestamp())
                      OR (state='running' AND lease_until<=clock_timestamp()))
                ORDER BY available_at,id FOR UPDATE SKIP LOCKED LIMIT 1
            ) UPDATE sfss_v2.job j SET state='running',attempts=attempts+1,
                generation=generation+1,lease_owner=%s,
                lease_until=clock_timestamp()+make_interval(secs=>%s)
                FROM candidate c WHERE j.id=c.id
                RETURNING j.id,j.transfer_id,j.kind,j.generation""",
                (kind, owner, self.lease_seconds)).fetchone()
            return Lease(row[0], row[1], row[2], owner, row[3]) if row else None

    @staticmethod
    def _identity(lease):
        return lease.id, lease.owner, lease.generation

    def renew(self, lease):
        with self.connect() as db, db.transaction():
            return db.execute("""UPDATE sfss_v2.job
                SET lease_until=clock_timestamp()+make_interval(secs=>%s)
                WHERE id=%s AND lease_owner=%s AND generation=%s AND state='running'
                    AND lease_until>clock_timestamp()""",
                (self.lease_seconds, *self._identity(lease))).rowcount == 1

    def complete(self, lease, publish):
        """Commit database publication and ack atomically, or roll both back.

        publish(connection) must recheck channel/user/scan/approval authorization
        with row locks. A valid lease alone does not authorize file release.
        """
        with self.connect() as db, db.transaction():
            row = db.execute("""SELECT id FROM sfss_v2.job
                WHERE id=%s AND lease_owner=%s AND generation=%s AND state='running'
                    AND lease_until>clock_timestamp() FOR UPDATE""",
                self._identity(lease)).fetchone()
            if not row:
                raise LeaseLost('worker lease is no longer valid')
            publish(db)
            changed = db.execute("""UPDATE sfss_v2.job
                SET state='succeeded',lease_owner=NULL,lease_until=NULL
                WHERE id=%s AND lease_owner=%s AND generation=%s AND state='running'
                    AND lease_until>clock_timestamp()""", self._identity(lease)).rowcount
            if changed != 1:
                raise LeaseLost('worker lease expired before commit')

    def retry(self, lease, *, delay_seconds=10):
        if not 0 <= delay_seconds <= 86400:
            raise ValueError('retry delay out of range')
        with self.connect() as db, db.transaction():
            return db.execute("""UPDATE sfss_v2.job SET
                state=CASE WHEN attempts>=max_attempts THEN 'failed' ELSE 'pending' END,
                available_at=clock_timestamp()+make_interval(secs=>%s),
                lease_owner=NULL,lease_until=NULL
                WHERE id=%s AND lease_owner=%s AND generation=%s AND state='running'
                    AND lease_until>clock_timestamp()""",
                (delay_seconds, *self._identity(lease))).rowcount == 1
