-- Historical re-enrichment must be able to prove which endpoint and which
-- local dataset produced mutable context. Legacy rows deliberately remain
-- unknown rather than inferring provenance that was never persisted.

ALTER TABLE flow_enrichments
    ADD COLUMN enrichment_endpoint_ip inet;

ALTER TABLE assets
    ADD COLUMN vendor_source text NOT NULL DEFAULT 'unknown'
    CHECK (vendor_source IN ('unknown','observation','local-oui','operator'));

CREATE INDEX assets_local_oui_vendor_idx
    ON assets (id)
    WHERE vendor_source='local-oui';

-- Flow search reconstruction is performed once per bounded re-enrichment row.
-- Match the exact sensor/transport/endpoint/time predicates so unrelated
-- retained observations and fingerprints are not rescanned for every flow.
CREATE INDEX observations_search_tuple_time_idx
    ON observations (sensor_id, lower(transport), source_ip, destination_ip, observed_at DESC, event_id DESC)
    WHERE source_ip IS NOT NULL AND destination_ip IS NOT NULL;

-- JA4 rows aggregate an observed interval rather than one timestamp. A
-- last_seen-ordered B-tree can jump past old rows, but a historical flow would
-- still walk every newer row on the same endpoint tuple before applying the
-- first_seen upper bound. Index the endpoint tuple and closed observation range
-- together so both sides of the overlap are enforced by the index.
CREATE INDEX ja4_search_tuple_interval_idx
    ON ja4_observations USING gist (
        source_ip inet_ops,
        destination_ip inet_ops,
        tstzrange(first_seen, last_seen, '[]')
    );

-- Flow pages need both an exact distinct-domain count (capped at nine for the
-- public 8+ state) and the eight strongest unique-domain rows.  Retaining all
-- evidence is intentional, so keep a bounded one-row head for each flow/domain
-- instead of regrouping an arbitrarily long evidence history on every read.
CREATE INDEX domain_attribution_flow_domain_best_idx
    ON domain_attribution_evidence
        (flow_id, normalized_domain, selected DESC, confidence DESC, flow_time DESC, id DESC)
    WHERE flow_id IS NOT NULL;

CREATE INDEX domain_attribution_flow_selected_direct_idx
    ON domain_attribution_evidence (flow_id)
    WHERE flow_id IS NOT NULL AND selected AND attribution_source <> 'client-scoped-dns';

CREATE INDEX domain_attribution_flow_selected_dns_idx
    ON domain_attribution_evidence (flow_id)
    WHERE flow_id IS NOT NULL AND selected AND attribution_source = 'client-scoped-dns';

CREATE TABLE flow_domain_attribution_heads (
    flow_id text NOT NULL REFERENCES flows(id) ON DELETE CASCADE,
    normalized_domain text NOT NULL,
    evidence_id text NOT NULL,
    selected boolean NOT NULL,
    confidence double precision NOT NULL,
    flow_time timestamptz NOT NULL,
    PRIMARY KEY (flow_id, normalized_domain)
);

CREATE INDEX flow_domain_attribution_heads_priority_idx
    ON flow_domain_attribution_heads
        (flow_id, selected DESC, confidence DESC, flow_time DESC, evidence_id DESC);

INSERT INTO flow_domain_attribution_heads(
    flow_id, normalized_domain, evidence_id, selected, confidence, flow_time)
SELECT DISTINCT ON (flow_id, normalized_domain)
    flow_id, normalized_domain, id, selected, confidence, flow_time
FROM domain_attribution_evidence
WHERE flow_id IS NOT NULL
ORDER BY flow_id, normalized_domain, selected DESC, confidence DESC, flow_time DESC, id DESC;

CREATE FUNCTION upsert_flow_domain_attribution_head(
    candidate_flow_id text,
    candidate_domain text,
    candidate_evidence_id text,
    candidate_selected boolean,
    candidate_confidence double precision,
    candidate_flow_time timestamptz
) RETURNS void LANGUAGE sql AS $$
    INSERT INTO flow_domain_attribution_heads(
        flow_id, normalized_domain, evidence_id, selected, confidence, flow_time)
    VALUES(candidate_flow_id, candidate_domain, candidate_evidence_id,
        candidate_selected, candidate_confidence, candidate_flow_time)
    ON CONFLICT(flow_id, normalized_domain) DO UPDATE SET
        evidence_id=EXCLUDED.evidence_id,
        selected=EXCLUDED.selected,
        confidence=EXCLUDED.confidence,
        flow_time=EXCLUDED.flow_time
    WHERE (EXCLUDED.selected::integer, EXCLUDED.confidence, EXCLUDED.flow_time, EXCLUDED.evidence_id)
        > (flow_domain_attribution_heads.selected::integer,
            flow_domain_attribution_heads.confidence,
            flow_domain_attribution_heads.flow_time,
            flow_domain_attribution_heads.evidence_id)
$$;

CREATE FUNCTION refresh_flow_domain_attribution_head(
    candidate_flow_id text,
    candidate_domain text
) RETURNS void LANGUAGE sql AS $$
    SELECT upsert_flow_domain_attribution_head(
        d.flow_id, d.normalized_domain, d.id, d.selected, d.confidence, d.flow_time)
    FROM domain_attribution_evidence d
    WHERE d.flow_id=candidate_flow_id AND d.normalized_domain=candidate_domain
    ORDER BY d.selected DESC, d.confidence DESC, d.flow_time DESC, d.id DESC
    LIMIT 1
$$;

CREATE FUNCTION maintain_flow_domain_attribution_head() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
	IF TG_OP = 'DELETE' THEN
        DELETE FROM flow_domain_attribution_heads
        WHERE flow_id=OLD.flow_id AND normalized_domain=OLD.normalized_domain
            AND evidence_id=OLD.id;
        IF FOUND AND OLD.flow_id IS NOT NULL THEN
            PERFORM refresh_flow_domain_attribution_head(OLD.flow_id, OLD.normalized_domain);
        END IF;
		RETURN OLD;
	END IF;

	IF TG_OP = 'UPDATE'
		AND (OLD.flow_id, OLD.normalized_domain, OLD.selected, OLD.confidence, OLD.flow_time, OLD.id)
			IS NOT DISTINCT FROM
			(NEW.flow_id, NEW.normalized_domain, NEW.selected, NEW.confidence, NEW.flow_time, NEW.id)
	THEN
		RETURN NEW;
	END IF;

	IF TG_OP = 'UPDATE' AND OLD.flow_id IS NOT NULL
        AND (OLD.flow_id, OLD.normalized_domain, OLD.selected, OLD.confidence, OLD.flow_time, OLD.id)
            IS DISTINCT FROM
            (NEW.flow_id, NEW.normalized_domain, NEW.selected, NEW.confidence, NEW.flow_time, NEW.id)
    THEN
        DELETE FROM flow_domain_attribution_heads
        WHERE flow_id=OLD.flow_id AND normalized_domain=OLD.normalized_domain
            AND evidence_id=OLD.id;
        IF FOUND THEN
            PERFORM refresh_flow_domain_attribution_head(OLD.flow_id, OLD.normalized_domain);
        END IF;
    END IF;

    IF NEW.flow_id IS NOT NULL THEN
        PERFORM upsert_flow_domain_attribution_head(
            NEW.flow_id, NEW.normalized_domain, NEW.id,
            NEW.selected, NEW.confidence, NEW.flow_time);
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER domain_attribution_head_maintenance
AFTER INSERT OR UPDATE OF flow_id, normalized_domain, selected, confidence, flow_time OR DELETE
ON domain_attribution_evidence
FOR EACH ROW EXECUTE FUNCTION maintain_flow_domain_attribution_head();
