-- Explicit opt-in for an isolated R12 benchmark database; run outside a transaction.
-- The R12 worker verifies the installed definition before claiming any orders.
\set ON_ERROR_STOP on

SET search_path = pg_catalog;

CREATE INDEX CONCURRENTLY r12_inbox_ready
    ON edi.inbox (tenant_id, message_key COLLATE "C")
    WHERE agreement_id = 'order-v1' AND state IN ('pending', 'leased');
