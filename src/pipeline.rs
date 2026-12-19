use crate::p4_protocol::{self, As2Mdn, P4Error, VerifiedAs2Envelope};
use crate::{
    BrokerDelivery, BrokerReceiver, ConsumeOutcome, OutboxMessage, RawStore,
    capacity_trace::{
        ApplyTimeline, CapacityRun, CapacityTrace, IngressTiming, LocalRawLoadTimeline,
        RawStoreSpan, ReceiptEvidenceTiming, WorkerApplyTiming, WorkerCommitWriter,
        WorkerGapTiming,
    },
    domain, raw,
};
use postgres::{Client, Config, NoTls, Transaction};
use serde::{Deserialize, Serialize};
use std::{
    io,
    path::Path,
    time::{Duration, Instant, SystemTime},
};
use thiserror::Error;

#[cfg(feature = "p3-pitr-fixture")]
#[path = "../exercises/p3-pitr/fixture.rs"]
pub(crate) mod p3_pitr;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Tenant {
    A,
    B,
}

impl Tenant {
    pub fn role(self) -> &'static str {
        match self {
            Self::A => "edi_tenant_a",
            Self::B => "edi_tenant_b",
        }
    }
}

#[derive(Debug, Error)]
pub enum Error {
    #[error(transparent)]
    InvalidOrder(#[from] domain::DomainError),
    #[error(transparent)]
    InvalidInterchange(#[from] P4Error),
    #[error("invalid operation input")]
    InvalidInput,
    #[error("the operation is not authorized for this tenant")]
    WrongTenant,
    #[error("the raw object does not match the stored receipt")]
    RawMismatch,
    #[error("local raw storage operation failed")]
    Storage(#[from] io::Error),
    #[error("remote raw storage operation failed")]
    RawBackend,
    #[error("PostgreSQL operation failed")]
    Database(#[from] postgres::Error),
    #[cfg(feature = "horizondb")]
    #[error("HorizonDB TLS configuration is invalid")]
    HorizonDbTls,
    #[cfg(feature = "horizondb")]
    #[error("HorizonDB managed identity could not provide an access token")]
    HorizonDbCredential,
    #[cfg(feature = "horizondb")]
    #[error("HorizonDB connection failed")]
    HorizonDbConnection,
    #[error("canonical order serialization failed")]
    Serialization(#[from] serde_json::Error),
    #[error("the claim is expired or has been replaced")]
    StaleClaim,
    #[error(
        "the R12 benchmark inbox index edi.r12_inbox_ready is missing, invalid, or differs from migration 0002_r12_ready_inbox.sql"
    )]
    CapacityIndex,
    #[error("invalid R12 worker plan: {0}")]
    CapacityPlan(#[source] io::Error),
    #[error("an R12 synthetic order was rejected")]
    CapacityRejected,
    #[error("R12 worker evidence failed: {0}")]
    CapacityEvidence(#[source] io::Error),
    #[error("the broker event has no corresponding outbox entry")]
    MissingEvent,
    #[error("invalid broker message")]
    InvalidBrokerMessage,
    #[error("broker operation did not confirm success")]
    BrokerTransport,
    #[error("the delivery is not in the expected state")]
    DeliveryState,
    #[error("invalid delivery ID")]
    InvalidDeliveryId,
    #[error("unknown delivery")]
    UnknownDelivery,
    #[error("the acknowledgment contradicts an existing result")]
    AckConflict,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Receipt {
    Stored,
    Duplicate,
    Quarantined,
}

#[derive(Debug)]
pub struct Claim {
    tenant: Tenant,
    key: String,
    hash: String,
    fence: i64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Event {
    pub(crate) tenant: Tenant,
    pub(crate) key: String,
}

#[must_use = "settle the attempt or explicitly record it as interrupted"]
pub struct Delivery {
    tenant: Tenant,
    key: String,
    delivery_id: String,
    payload: Vec<u8>,
}

impl Delivery {
    pub fn delivery_id(&self) -> &str {
        &self.delivery_id
    }

    pub fn payload(&self) -> &[u8] {
        &self.payload
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Transport {
    Confirmed,
    Uncertain,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Acknowledgment {
    Functional,
    Business,
}

pub struct Session {
    tenant: Tenant,
    db: Client,
}

impl Session {
    /// Connects only to the local Unix socket and fixed lab database, never to an Azure endpoint.
    pub fn connect(socket: &Path, tenant: Tenant) -> Result<Self, Error> {
        let db = Config::new()
            .host_path(socket)
            .user(tenant.role())
            .dbname("edi_local")
            .connect(NoTls)?;
        Self::authorize(db, tenant)
    }

    pub(crate) fn authorize(mut db: Client, tenant: Tenant) -> Result<Self, Error> {
        let row = db.query_one("SELECT session_user::text, current_user::text", &[])?;
        if row.try_get::<_, &str>(0)? != tenant.role()
            || row.try_get::<_, &str>(1)? != tenant.role()
        {
            return Err(Error::WrongTenant);
        }
        Ok(Self { tenant, db })
    }

    fn tx(&mut self) -> Result<Transaction<'_>, Error> {
        let mut tx = self.db.transaction()?;
        tx.query_one(
            "SELECT set_config('edi.tenant_id', $1, true)",
            &[&self.tenant.role()],
        )?;
        Ok(tx)
    }

    fn ensure_tenant(&self, tenant: Tenant) -> Result<(), Error> {
        if self.tenant != tenant {
            return Err(Error::WrongTenant);
        }
        Ok(())
    }

    pub fn receive(&mut self, root: &Path, bytes: &[u8]) -> Result<Receipt, Error> {
        self.receive_with_store(root, bytes)
    }

    pub fn receive_with_store(
        &mut self,
        store: &(impl RawStore + ?Sized),
        bytes: &[u8],
    ) -> Result<Receipt, Error> {
        self.receive_order_with_trace(store, bytes, None)
            .map(|(receipt, _)| receipt)
    }

    pub fn receive_with_capacity_trace(
        &mut self,
        store: &(impl RawStore + ?Sized),
        bytes: &[u8],
        trace: &CapacityTrace,
        timing: IngressTiming,
    ) -> Result<(Receipt, Option<ReceiptEvidenceTiming>), Error> {
        self.receive_order_with_trace(store, bytes, Some((trace, timing)))
    }

    fn receive_order_with_trace(
        &mut self,
        store: &(impl RawStore + ?Sized),
        bytes: &[u8],
        trace: Option<(&CapacityTrace, IngressTiming)>,
    ) -> Result<(Receipt, Option<ReceiptEvidenceTiming>), Error> {
        let order = domain::parse_order(bytes)?;
        let hash = raw::digest(bytes);
        self.receive_order_with_store(store, bytes, &order.message_key, &hash, trace)
    }

    /// Returns a positive unsigned disposition only after the exact wire bytes and
    /// the tenant-scoped receipt have committed. A quarantined conflict has no positive MDN.
    pub fn receive_verified_as2(
        &mut self,
        store: &(impl RawStore + ?Sized),
        envelope: &VerifiedAs2Envelope<'_>,
    ) -> Result<(Receipt, Option<As2Mdn>), Error> {
        self.ensure_tenant(envelope.tenant())?;
        if envelope.agreement_id() != "order-v1" {
            return Err(Error::InvalidInput);
        }
        let (receipt, _) = self.receive_order_with_store(
            store,
            envelope.raw_wire_bytes(),
            &envelope.order().message_key,
            envelope.wire_sha256(),
            None,
        )?;
        Ok((
            receipt,
            (receipt != Receipt::Quarantined).then(|| envelope.committed_disposition()),
        ))
    }

    fn receive_order_with_store(
        &mut self,
        store: &(impl RawStore + ?Sized),
        bytes: &[u8],
        message_key: &str,
        hash: &str,
        trace: Option<(&CapacityTrace, IngressTiming)>,
    ) -> Result<(Receipt, Option<ReceiptEvidenceTiming>), Error> {
        let trace = trace.filter(|(trace, _)| trace.matches(message_key));
        let raw_span = if trace.is_some() {
            let start = Instant::now();
            let local = store.store_for_capacity(self.tenant, hash, bytes)?;
            Some(RawStoreSpan {
                start,
                end: Instant::now(),
                local,
            })
        } else {
            store.store(self.tenant, hash, bytes)?;
            None
        };
        let tenant = self.tenant.role();
        let mut tx = self.tx()?;
        let inserted = tx.execute(
            "INSERT INTO edi.inbox (tenant_id, agreement_id, message_key, raw_hash)
             VALUES ($1, 'order-v1', $2, $3) ON CONFLICT DO NOTHING",
            &[&tenant, &message_key, &hash],
        )?;
        let result = if inserted == 1 {
            audit(&mut tx, tenant, message_key, "received")?;
            Receipt::Stored
        } else {
            let existing: String = tx
                .query_one(
                    "SELECT raw_hash FROM edi.inbox
                     WHERE tenant_id=$1 AND agreement_id='order-v1' AND message_key=$2",
                    &[&tenant, &message_key],
                )?
                .get(0);
            if existing == hash {
                Receipt::Duplicate
            } else {
                tx.execute(
                    "INSERT INTO edi.dedup_conflict (tenant_id, agreement_id, message_key, observed_hash)
                     VALUES ($1, 'order-v1', $2, $3) ON CONFLICT DO NOTHING",
                    &[&tenant, &message_key, &hash],
                )?;
                Receipt::Quarantined
            }
        };
        tx.commit()?;
        let mut evidence = None;
        if result == Receipt::Stored
            && let Some(((trace, timing), raw_span)) = trace.zip(raw_span)
        {
            match trace.receipt(
                self.tenant,
                message_key,
                hash,
                bytes.len(),
                timing,
                raw_span,
            ) {
                Ok(timing) => evidence = Some(timing),
                Err(error) => eprintln!("R12 receipt evidence write failed after commit: {error}"),
            }
        }
        Ok((result, evidence))
    }

    pub fn claim(&mut self, key: &str, lease: Duration) -> Result<Option<Claim>, Error> {
        let millis = lease.as_millis();
        if !domain::valid_key(key) || !(1..=60_000).contains(&millis) {
            return Err(Error::InvalidInput);
        }
        let millis = i64::try_from(millis).map_err(|_| Error::InvalidInput)?;
        let tenant = self.tenant;
        let mut tx = self.tx()?;
        let claim = tx
            .query_opt(
                "UPDATE edi.inbox SET state='leased', fence=fence+1,
                    lease_until=clock_timestamp() + $3::bigint * interval '1 millisecond'
                 WHERE tenant_id=$1 AND agreement_id='order-v1' AND message_key=$2
                   AND (state='pending' OR (state='leased' AND lease_until <= clock_timestamp()))
                 RETURNING fence, raw_hash",
                &[&tenant.role(), &key, &millis],
            )?
            .map(|r| Claim {
                tenant,
                key: key.to_owned(),
                fence: r.get(0),
                hash: r.get(1),
            });
        tx.commit()?;
        Ok(claim)
    }

    /// Returns true if an order was applied; false for another message claiming the same order ID.
    pub fn apply(&mut self, root: &Path, claim: &Claim) -> Result<bool, Error> {
        self.apply_with_store(root, claim)
    }

    pub fn apply_with_capacity_trace(
        &mut self,
        store: &(impl RawStore + ?Sized),
        claim: &Claim,
        trace: &CapacityTrace,
    ) -> Result<bool, Error> {
        let applied = self.apply_with_store(store, claim)?;
        if applied
            && trace.matches(&claim.key)
            && let Err(error) = trace.commit(claim.tenant, &claim.key, &claim.hash, None)
        {
            eprintln!("R12 apply evidence write failed after commit: {error}");
        }
        Ok(applied)
    }

    /// Process a single synthetic driver cohort on one tenant connection until the budget
    /// expires. A claim already started may finish after the budget.
    pub fn drain_capacity_driver(
        &mut self,
        store: &(impl RawStore + ?Sized),
        trace: &CapacityTrace,
        plan: &CapacityRun,
        driver_id: &str,
        budget: Duration,
    ) -> Result<u64, Error> {
        // PostgreSQL 17's non-pretty deparse of migration 0002_r12_ready_inbox.sql.
        const READY_INDEX: &str = concat!(
            "CREATE INDEX r12_inbox_ready ON edi.inbox USING btree ",
            "(tenant_id, message_key COLLATE \"C\") WHERE ",
            "((agreement_id = 'order-v1'::text) AND ",
            "(state = ANY (ARRAY['pending'::text, 'leased'::text])))",
        );

        if budget.is_zero() || budget > Duration::from_secs(3_900) {
            return Err(Error::InvalidInput);
        }
        let (lower, upper) = plan
            .claim_bounds(trace, self.tenant, driver_id)
            .map_err(Error::CapacityPlan)?;
        let mut preflight = self.db.transaction()?;
        preflight.batch_execute("SET LOCAL search_path = pg_catalog")?;
        let indexed: bool = preflight
            .query_one(
                "SELECT EXISTS (
                SELECT 1 FROM pg_catalog.pg_index
                WHERE indexrelid = pg_catalog.to_regclass('edi.r12_inbox_ready')
                  AND indrelid = pg_catalog.to_regclass('edi.inbox')
                  AND indisvalid AND indisready AND indislive
                  AND pg_catalog.pg_get_indexdef(indexrelid) = $1
             )",
                &[&READY_INDEX],
            )?
            .get(0);
        preflight.commit()?;
        if !indexed {
            return Err(Error::CapacityIndex);
        }
        trace
            .with_commit_writer(|writer| {
                self.drain_claim_range(store, writer, &lower, &upper, budget)
            })
            .map_err(Error::CapacityEvidence)?
    }

    fn drain_claim_range(
        &mut self,
        store: &(impl RawStore + ?Sized),
        writer: WorkerCommitWriter<'_>,
        lower: &str,
        upper: &str,
        budget: Duration,
    ) -> Result<u64, Error> {
        const LEASE_MS: i64 = 30_000;
        const POLL_INTERVAL: Duration = Duration::from_millis(25);
        let deadline = Instant::now() + budget;
        let mut applied = 0;
        let mut since_previous: Option<WorkerGapTiming> = None;
        while Instant::now() < deadline {
            let tenant = self.tenant;
            let started_at = SystemTime::now();
            let claim_started = Instant::now();
            let mut tx = self.tx()?;
            let claim = tx
                .query_opt(
                    "WITH candidate AS (
                    SELECT message_key FROM edi.inbox
                    WHERE tenant_id=$1 AND agreement_id='order-v1'
                      AND state IN ('pending','leased')
                      AND (state='pending' OR lease_until <= clock_timestamp())
                      AND message_key COLLATE \"C\" BETWEEN $2 AND $3
                      AND length(message_key) = length($2)
                      AND right(message_key, 7) ~ '^[0-9]{7}$'
                    ORDER BY message_key COLLATE \"C\"
                    LIMIT 1 FOR UPDATE SKIP LOCKED
                 )
                 UPDATE edi.inbox AS inbox SET state='leased', fence=fence+1,
                    lease_until=clock_timestamp() + $4::bigint * interval '1 millisecond'
                 FROM candidate WHERE inbox.tenant_id=$1 AND inbox.agreement_id='order-v1'
                    AND inbox.message_key=candidate.message_key
                 RETURNING inbox.message_key, inbox.fence, inbox.raw_hash",
                    &[&tenant.role(), &lower, &upper, &LEASE_MS],
                )?
                .map(|row| Claim {
                    tenant,
                    key: row.get(0),
                    fence: row.get(1),
                    hash: row.get(2),
                });
            let claim_committing = Instant::now();
            tx.commit()?;
            let claimed = Instant::now();
            let Some(claim) = claim else {
                std::thread::sleep(
                    POLL_INTERVAL.min(deadline.saturating_duration_since(Instant::now())),
                );
                if let Some(gap) = &mut since_previous {
                    gap.record_empty(claim_started, claimed, Instant::now())
                        .map_err(Error::CapacityEvidence)?;
                }
                continue;
            };
            let (order_applied, apply) = self.apply_order(
                &claim,
                |tenant, hash| store.load_for_capacity(tenant, hash),
                Instant::now,
            )?;
            if !order_applied {
                return Err(Error::CapacityRejected);
            }
            let evidence_started = Instant::now();
            writer
                .commit(
                    tenant,
                    &claim.key,
                    &claim.hash,
                    WorkerApplyTiming {
                        started_at,
                        claim_started,
                        claim_committing,
                        claimed,
                        apply,
                        since_previous,
                    },
                )
                .map_err(Error::CapacityEvidence)?;
            since_previous = Some(WorkerGapTiming::new(evidence_started, Instant::now()));
            applied += 1;
        }
        Ok(applied)
    }

    #[cfg(all(feature = "horizondb", feature = "azure-blob"))]
    pub fn claim_and_apply_with_store(
        &mut self,
        store: &(impl RawStore + ?Sized),
        key: &str,
        lease: Duration,
    ) -> Result<Option<bool>, Error> {
        self.claim(key, lease)?
            .map(|claim| self.apply_with_store(store, &claim))
            .transpose()
    }

    pub fn apply_with_store(
        &mut self,
        store: &(impl RawStore + ?Sized),
        claim: &Claim,
    ) -> Result<bool, Error> {
        self.apply_order(
            claim,
            |tenant, hash| store.load(tenant, hash).map(|bytes| (bytes, None)),
            || (),
        )
        .map(|(applied, _)| applied)
    }

    fn apply_order<T>(
        &mut self,
        claim: &Claim,
        load: impl FnOnce(Tenant, &str) -> Result<(Vec<u8>, Option<LocalRawLoadTimeline<T>>), Error>,
        stamp: impl Fn() -> T,
    ) -> Result<(bool, ApplyTimeline<T>), Error> {
        self.ensure_tenant(claim.tenant)?;
        let (bytes, local_raw_load) = load(claim.tenant, &claim.hash)?;
        let loaded = stamp();
        if bytes.len() > domain::MAX_ENVELOPE_BYTES || raw::digest(&bytes) != claim.hash {
            return Err(Error::RawMismatch);
        }
        let order = match p4_protocol::interchange_format(&bytes) {
            Some(parse) => parse(&bytes)?,
            None => domain::parse_order(&bytes)?,
        };
        if order.message_key != claim.key {
            return Err(Error::RawMismatch);
        }
        let payload = serde_json::to_vec(&order)?;
        let tenant = self.tenant.role();
        let prepared = stamp();
        let mut tx = self.tx()?;
        let locked = tx.query_opt(
            "SELECT 1 FROM edi.inbox
             WHERE tenant_id=$1 AND agreement_id='order-v1' AND message_key=$2
               AND state='leased' AND fence=$3 AND lease_until > clock_timestamp()
             FOR UPDATE",
            &[&tenant, &claim.key, &claim.fence],
        )?;
        if locked.is_none() {
            tx.rollback()?;
            return Err(Error::StaleClaim);
        }
        let applied = tx.execute(
            "INSERT INTO edi.orders (tenant_id, agreement_id, order_id, message_key, quantity,
                unit_price_minor, total_minor, currency)
             VALUES ($1, 'order-v1', $2, $3, $4, $5, $6, $7)
             ON CONFLICT (tenant_id, agreement_id, order_id) DO NOTHING",
            &[
                &tenant,
                &order.order_id,
                &claim.key,
                &order.quantity,
                &order.unit_price_minor,
                &order.total_minor,
                &order.currency,
            ],
        )? == 1;
        if applied {
            tx.execute(
                "INSERT INTO edi.effect_ledger (tenant_id, agreement_id, message_key, effect_type, business_key)
                 VALUES ($1, 'order-v1', $2, 'create_order', $3)",
                &[&tenant, &claim.key, &order.order_id],
            )?;
            tx.execute(
                "INSERT INTO edi.outbox (tenant_id, agreement_id, message_key, payload)
                 VALUES ($1, 'order-v1', $2, $3)",
                &[&tenant, &claim.key, &payload],
            )?;
        }
        let state = if applied { "applied" } else { "rejected" };
        audit(&mut tx, tenant, &claim.key, state)?;
        let changed = tx.execute(
            "UPDATE edi.inbox SET state=$4, lease_until=NULL
             WHERE tenant_id=$1 AND agreement_id='order-v1' AND message_key=$2
               AND state='leased' AND fence=$3 AND lease_until > clock_timestamp()",
            &[&tenant, &claim.key, &claim.fence, &state],
        )?;
        if changed != 1 {
            tx.rollback()?;
            return Err(Error::StaleClaim);
        }
        let committing = stamp();
        tx.commit()?;
        Ok((
            applied,
            ApplyTimeline {
                loaded,
                prepared,
                committing,
                local_raw_load,
            },
        ))
    }

    /// `send` must return success only after the broker accepts the message.
    pub fn publish(
        &mut self,
        key: &str,
        send: impl FnOnce(&OutboxMessage) -> Result<(), Error>,
    ) -> Result<bool, Error> {
        let Some(event) = self.event_to_publish(key)? else {
            return Ok(false);
        };
        send(&OutboxMessage::encode(&event)?)?;
        self.mark_published(&event)?;
        Ok(true)
    }

    /// Relays up to `limit` pending events (1–32) in message key order for this tenant.
    /// `send` must confirm broker acceptance. This is at-least-once: an unconfirmed send
    /// or publish mark can cause the same message ID to be sent on a later call. Concurrent
    /// relays can also send the same ID.
    /// The first error stops the batch without retrying or undoing prior marks.
    pub fn relay_outbox(
        &mut self,
        limit: u16,
        mut send: impl FnMut(&OutboxMessage) -> Result<(), Error>,
    ) -> Result<usize, Error> {
        if !(1..=32).contains(&limit) {
            return Err(Error::InvalidInput);
        }
        let tenant = self.tenant.role();
        let keys = {
            let mut tx = self.tx()?;
            let rows = tx.query(
                "SELECT message_key FROM edi.outbox
                 WHERE tenant_id=$1 AND agreement_id='order-v1' AND NOT published
                 ORDER BY message_key COLLATE \"C\" LIMIT $2",
                &[&tenant, &i64::from(limit)],
            )?;
            tx.commit()?;
            rows.into_iter()
                .map(|row| row.get::<_, String>(0))
                .collect::<Vec<_>>()
        };
        let mut published = 0;
        for key in keys {
            if self.publish(&key, &mut send)? {
                published += 1;
            }
        }
        Ok(published)
    }

    /// The receiver supplies the broker ID and body from this tenant's Peek-Lock queue.
    /// Completion is attempted only after the consumer transaction commits.
    pub fn consume_message(
        &mut self,
        message_id: &str,
        body: &[u8],
        complete: impl FnOnce() -> Result<(), Error>,
    ) -> Result<bool, Error> {
        let event = OutboxMessage::decode(self.tenant, message_id, body)?;
        let created = self.consume(&event)?;
        complete()?;
        Ok(created)
    }

    /// Receives and settles at most one delivery. Only malformed or foreign envelopes are
    /// dead-lettered; valid deliveries complete after commit, even if already consumed.
    /// Receive, database and settlement errors propagate without another settlement attempt.
    pub fn receive_from_broker(
        &mut self,
        broker: &mut impl BrokerReceiver,
    ) -> Result<ConsumeOutcome, Error> {
        let event = match broker.receive()? {
            None => return Ok(ConsumeOutcome::Empty),
            Some(BrokerDelivery::Malformed) => None,
            Some(BrokerDelivery::Envelope { message_id, body }) => {
                match OutboxMessage::decode(self.tenant, &message_id, &body) {
                    Ok(event) => Some(event),
                    Err(Error::InvalidBrokerMessage | Error::WrongTenant) => None,
                    Err(error) => return Err(error),
                }
            }
        };
        let Some(event) = event else {
            broker.dead_letter()?;
            return Ok(ConsumeOutcome::DeadLettered);
        };
        let created = self.consume(&event)?;
        broker.complete()?;
        Ok(if created {
            ConsumeOutcome::Created
        } else {
            ConsumeOutcome::Duplicate
        })
    }

    pub fn event_to_publish(&mut self, key: &str) -> Result<Option<Event>, Error> {
        if !domain::valid_key(key) {
            return Err(Error::InvalidInput);
        }
        let tenant = self.tenant;
        let mut tx = self.tx()?;
        let found = tx.query_opt(
            "SELECT 1 FROM edi.outbox
             WHERE tenant_id=$1 AND agreement_id='order-v1' AND message_key=$2 AND NOT published",
            &[&tenant.role(), &key],
        )?;
        tx.commit()?;
        Ok(found.map(|_| Event {
            tenant,
            key: key.to_owned(),
        }))
    }

    /// Call only after the broker accepts the event. Publishing twice can produce the same event.
    pub fn mark_published(&mut self, event: &Event) -> Result<(), Error> {
        self.ensure_tenant(event.tenant)?;
        let mut tx = self.tx()?;
        let updated = tx.execute(
            "UPDATE edi.outbox SET published=true
             WHERE tenant_id=$1 AND agreement_id='order-v1' AND message_key=$2",
            &[&event.tenant.role(), &event.key],
        )?;
        if updated != 1 {
            return Err(Error::MissingEvent);
        }
        tx.commit()?;
        Ok(())
    }

    /// Broker completion belongs after this transaction commits, including duplicate consumption.
    pub fn consume(&mut self, event: &Event) -> Result<bool, Error> {
        self.ensure_tenant(event.tenant)?;
        let tenant = event.tenant.role();
        let mut tx = self.tx()?;
        if tx
            .query_opt(
                "SELECT 1 FROM edi.outbox
             WHERE tenant_id=$1 AND agreement_id='order-v1' AND message_key=$2",
                &[&tenant, &event.key],
            )?
            .is_none()
        {
            return Err(Error::MissingEvent);
        }
        let created = tx.execute(
            "INSERT INTO edi.consumer_ledger (tenant_id, agreement_id, message_key, consumer)
             VALUES ($1, 'order-v1', $2, 'delivery') ON CONFLICT DO NOTHING",
            &[&tenant, &event.key],
        )? == 1;
        if created {
            tx.execute(
                "INSERT INTO edi.delivery (tenant_id, agreement_id, message_key)
                 VALUES ($1, 'order-v1', $2)",
                &[&tenant, &event.key],
            )?;
        }
        tx.commit()?;
        Ok(created)
    }

    /// Persists the only allowed attempt before exposing its ID and payload to the sender.
    pub fn start_delivery(&mut self, key: &str) -> Result<Option<Delivery>, Error> {
        if !domain::valid_key(key) {
            return Err(Error::InvalidInput);
        }
        let tenant = self.tenant;
        let mut tx = self.tx()?;
        let updated = tx.execute(
            "UPDATE edi.delivery SET state='sending'
             WHERE tenant_id=$1 AND agreement_id='order-v1' AND message_key=$2 AND state='queued'",
            &[&tenant.role(), &key],
        )?;
        let delivery = if updated == 0 {
            None
        } else {
            let delivery_id = tx
                .query_one(
                    "INSERT INTO edi.delivery_attempt (tenant_id, agreement_id, message_key)
                     VALUES ($1, 'order-v1', $2) RETURNING delivery_id::text",
                    &[&tenant.role(), &key],
                )?
                .get(0);
            let payload = tx
                .query_one(
                    "SELECT payload FROM edi.outbox
                     WHERE tenant_id=$1 AND agreement_id='order-v1' AND message_key=$2",
                    &[&tenant.role(), &key],
                )?
                .get(0);
            Some(Delivery {
                tenant,
                key: key.to_owned(),
                delivery_id,
                payload,
            })
        };
        tx.commit()?;
        Ok(delivery)
    }

    pub fn finish_delivery(&mut self, delivery: Delivery, outcome: Transport) -> Result<(), Error> {
        self.ensure_tenant(delivery.tenant)?;
        let tenant = delivery.tenant.role();
        let state = match outcome {
            Transport::Confirmed => "transport_confirmed",
            Transport::Uncertain => "unknown",
        };
        let mut tx = self.tx()?;
        let changed = tx.execute(
            "UPDATE edi.delivery SET state=$3
             WHERE tenant_id=$1 AND agreement_id='order-v1' AND message_key=$2 AND state='sending'",
            &[&tenant, &delivery.key, &state],
        )?;
        if changed != 1 {
            return Err(Error::DeliveryState);
        }
        if outcome == Transport::Confirmed {
            ack(&mut tx, tenant, &delivery.key, "transport", true)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Operator action after confirming the old sender has stopped. Never queues a retry.
    pub fn mark_interrupted(&mut self, key: &str) -> Result<bool, Error> {
        if !domain::valid_key(key) {
            return Err(Error::InvalidInput);
        }
        let tenant = self.tenant.role();
        let mut tx = self.tx()?;
        let changed = tx.execute(
            "UPDATE edi.delivery SET state='unknown'
             WHERE tenant_id=$1 AND agreement_id='order-v1' AND message_key=$2 AND state='sending'",
            &[&tenant, &key],
        )?;
        tx.commit()?;
        Ok(changed == 1)
    }

    pub fn record_ack(
        &mut self,
        delivery_id: &str,
        kind: Acknowledgment,
        accepted: bool,
    ) -> Result<(), Error> {
        if !valid_delivery_id(delivery_id) {
            return Err(Error::InvalidDeliveryId);
        }
        let tenant = self.tenant.role();
        let mut tx = self.tx()?;
        let attempt = tx
            .query_opt(
                "SELECT message_key FROM edi.delivery_attempt
                 WHERE tenant_id=$1 AND agreement_id='order-v1' AND delivery_id=$2::text::uuid",
                &[&tenant, &delivery_id],
            )?
            .ok_or(Error::UnknownDelivery)?;
        let key = attempt.get(0);
        let kind = match kind {
            Acknowledgment::Functional => "functional",
            Acknowledgment::Business => "business",
        };
        ack(&mut tx, tenant, key, kind, accepted)?;
        tx.commit()?;
        Ok(())
    }
}

fn valid_delivery_id(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => matches!(byte, b'0'..=b'9' | b'a'..=b'f'),
        })
}

fn audit(tx: &mut Transaction<'_>, tenant: &str, key: &str, event: &str) -> Result<(), Error> {
    tx.execute(
        "INSERT INTO edi.audit (tenant_id, agreement_id, message_key, event)
         VALUES ($1, 'order-v1', $2, $3)",
        &[&tenant, &key, &event],
    )?;
    Ok(())
}

fn ack(
    tx: &mut Transaction<'_>,
    tenant: &str,
    key: &str,
    kind: &str,
    accepted: bool,
) -> Result<(), Error> {
    let rows = tx.execute(
        "INSERT INTO edi.ack (tenant_id, agreement_id, message_key, kind, accepted)
         VALUES ($1, 'order-v1', $2, $3, $4) ON CONFLICT DO NOTHING",
        &[&tenant, &key, &kind, &accepted],
    )?;
    if rows == 0 {
        let previous: bool = tx
            .query_one(
                "SELECT accepted FROM edi.ack
             WHERE tenant_id=$1 AND agreement_id='order-v1' AND message_key=$2 AND kind=$3",
                &[&tenant, &key, &kind],
            )?
            .get(0);
        if previous != accepted {
            return Err(Error::AckConflict);
        }
    }
    Ok(())
}
