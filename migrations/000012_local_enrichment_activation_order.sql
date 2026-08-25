-- Local dataset activation is process-independent. A singleton database order
-- serializes different content digests, while identical content reuses the
-- current order. Mutable locally derived rows retain the order that produced
-- them so an older process cannot replace newer enrichment after lock waits.
CREATE TABLE local_enrichment_activation_state (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    activation_order bigint NOT NULL DEFAULT 0 CHECK (activation_order >= 0),
    dataset_digest text NOT NULL DEFAULT ''
        CHECK (dataset_digest = '' OR dataset_digest ~ '^[0-9a-f]{64}$'),
    activated_at timestamptz NOT NULL DEFAULT now()
);

INSERT INTO local_enrichment_activation_state(singleton, activation_order, dataset_digest)
VALUES(true, 0, '');

ALTER TABLE flow_enrichments
    ADD COLUMN local_enrichment_activation bigint NOT NULL DEFAULT 0
    CHECK (local_enrichment_activation >= 0);

ALTER TABLE assets
    ADD COLUMN local_oui_activation bigint NOT NULL DEFAULT 0
    CHECK (local_oui_activation >= 0);

ALTER TABLE domain_attribution_evidence
    ADD COLUMN managed_psl_activation bigint NOT NULL DEFAULT 0
    CHECK (managed_psl_activation >= 0);
