-- Suppression changes select only investigations whose bounded evidence can
-- contain the exact scope/value identity. These indexes keep that selection
-- independent of unrelated retained investigation history.
CREATE INDEX investigation_evidence_detection_investigation_idx
    ON investigation_evidence (detection_id, investigation_id)
    WHERE detection_id IS NOT NULL;

CREATE INDEX detections_suppression_rule_idx
    ON detections (left(rule_id, 1024), id);

CREATE INDEX detections_suppression_asset_rule_idx
    ON detections ((COALESCE(asset_id, '')), left(rule_id, 1024), id);

-- PostgreSQL's one-argument btrim only recognizes ASCII space, while the live
-- suppression evaluator uses Go strings.TrimSpace. Keep every expression index
-- and targeted recomputation predicate on the same Unicode White Space set.
CREATE FUNCTION overwatch_trim_space(candidate text)
RETURNS text
LANGUAGE sql
IMMUTABLE
PARALLEL SAFE
STRICT
AS $$
    SELECT btrim(candidate, E' \t\n\v\f\r' || U&'\0085\00A0\1680\2000\2001\2002\2003\2004\2005\2006\2007\2008\2009\200A\2028\2029\202F\205F\3000')
$$;

-- Keep the indexed asset-destination identity aligned with the candidates used
-- by live suppression matching. Raw and normalized variants are both retained:
-- the former covers bounded non-domain subjects, while the latter covers
-- case/trailing-dot domain normalization and canonical inet text.
CREATE FUNCTION overwatch_suppression_asset_destination_candidates(candidate_asset text, candidate_metadata jsonb)
RETURNS text[]
LANGUAGE plpgsql
IMMUTABLE
PARALLEL SAFE
AS $$
DECLARE
    field_name text;
    source_value text;
    raw_value text;
    normalized_value text;
    parsed_address inet;
    variant text;
    combined text;
    base_values text[];
    variants text[];
    candidates text[] := ARRAY[]::text[];
    primary_selected boolean := false;
    -- Keep this local because PostgreSQL ANALYZE may evaluate the expression
    -- in a parallel worker whose search_path does not include an isolated test
    -- schema. The direct expression indexes resolve overwatch_trim_space by OID.
    trim_characters text := E' \t\n\v\f\r' || U&'\0085\00A0\1680\2000\2001\2002\2003\2004\2005\2006\2007\2008\2009\200A\2028\2029\202F\205F\3000';
BEGIN
    candidate_asset := btrim(COALESCE(candidate_asset, ''), trim_characters);
    IF candidate_asset = '' OR octet_length(candidate_asset) > 1024
        OR candidate_metadata IS NULL OR jsonb_typeof(candidate_metadata) <> 'object' THEN
        RETURN candidates;
    END IF;

    FOREACH field_name IN ARRAY ARRAY['destination_domain', 'registrable_domain', 'destination_ip', 'subject'] LOOP
        IF jsonb_typeof(candidate_metadata->field_name) IS DISTINCT FROM 'string' THEN
            CONTINUE;
        END IF;
        source_value := candidate_metadata->>field_name;
        raw_value := btrim(source_value, trim_characters);
        IF raw_value = '' THEN
            CONTINUE;
        END IF;

        -- The first non-empty metadata destination is bounded to 512 Unicode
        -- code points before live candidate construction. Keep that value in
        -- addition to the full field-specific candidate.
        base_values := ARRAY[raw_value];
        IF NOT primary_selected THEN
            base_values := array_append(base_values, btrim(left(source_value, 512), trim_characters));
            primary_selected := true;
        END IF;

        variants := ARRAY[]::text[];
        FOREACH raw_value IN ARRAY base_values LOOP
            IF raw_value = '' THEN
                CONTINUE;
            END IF;
            variants := array_append(variants, raw_value);
            normalized_value := lower(raw_value);
            IF right(normalized_value, 1) = '.' THEN
                normalized_value := left(normalized_value, char_length(normalized_value) - 1);
            END IF;
            variants := array_append(variants, normalized_value);
            -- netip.ParseAddr rejects prefixes, canonicalizes IPv6 text, and
            -- Unmap converts IPv4-mapped IPv6 to its IPv4 identity.
            IF strpos(raw_value, '/') = 0 THEN
                BEGIN
                    parsed_address := raw_value::inet;
                    variants := array_append(variants, host(parsed_address));
                    IF masklen(parsed_address) = 128
                        AND parsed_address <<= '::ffff:0.0.0.0/96'::inet THEN
                        variants := array_append(variants, host(
                            '0.0.0.0'::inet + (parsed_address - '::ffff:0.0.0.0'::inet)
                        ));
                    END IF;
                EXCEPTION WHEN invalid_text_representation OR numeric_value_out_of_range THEN
                    NULL;
                END;
            END IF;
        END LOOP;

        FOREACH variant IN ARRAY variants LOOP
            combined := candidate_asset || '|' || variant;
            IF variant <> '' AND octet_length(combined) <= 1024
                AND NOT candidates @> ARRAY[combined] THEN
                candidates := array_append(candidates, combined);
            END IF;
        END LOOP;
    END LOOP;
    RETURN candidates;
END;
$$;

CREATE INDEX detections_suppression_asset_destination_idx
    ON detections USING gin ((overwatch_suppression_asset_destination_candidates(asset_id, metadata)));

CREATE INDEX detections_suppression_destination_ip_idx
    ON detections ((CASE
        WHEN jsonb_typeof(metadata->'destination_ip') = 'string'
            AND overwatch_trim_space(metadata->>'destination_ip') <> ''
            THEN CASE WHEN octet_length(metadata->>'destination_ip') <= 1024
                THEN metadata->>'destination_ip' ELSE '' END
        WHEN jsonb_typeof(metadata->'destination_domain') = 'string'
            AND overwatch_trim_space(metadata->>'destination_domain') <> ''
            THEN CASE WHEN octet_length(left(metadata->>'destination_domain', 512)) <= 1024
                THEN left(metadata->>'destination_domain', 512) ELSE '' END
        WHEN jsonb_typeof(metadata->'registrable_domain') = 'string'
            AND overwatch_trim_space(metadata->>'registrable_domain') <> ''
            THEN CASE WHEN octet_length(left(metadata->>'registrable_domain', 512)) <= 1024
                THEN left(metadata->>'registrable_domain', 512) ELSE '' END
        WHEN jsonb_typeof(metadata->'subject') = 'string'
            AND overwatch_trim_space(metadata->>'subject') <> ''
            THEN CASE WHEN octet_length(left(metadata->>'subject', 512)) <= 1024
                THEN left(metadata->>'subject', 512) ELSE '' END
        ELSE ''
    END), id);

CREATE INDEX detections_suppression_registrable_domain_idx
    ON detections ((CASE
        WHEN jsonb_typeof(metadata->'registrable_domain') = 'string'
            AND overwatch_trim_space(metadata->>'registrable_domain') <> ''
            THEN CASE WHEN octet_length(metadata->>'registrable_domain') <= 1024
                THEN metadata->>'registrable_domain' ELSE '' END
        WHEN jsonb_typeof(metadata->'destination_domain') = 'string'
            AND overwatch_trim_space(metadata->>'destination_domain') <> ''
            THEN CASE WHEN octet_length(metadata->>'destination_domain') <= 1024
                THEN metadata->>'destination_domain' ELSE '' END
        ELSE ''
    END), id);

CREATE INDEX detections_suppression_asn_idx
    ON detections (left(COALESCE(metadata->>'destination_asn', ''), 1024), id);

CREATE INDEX detections_suppression_ja4_idx
    ON detections ((CASE
        WHEN jsonb_typeof(metadata->'ja4') = 'string'
            AND octet_length(metadata->>'ja4') <= 1024
            THEN metadata->>'ja4'
        ELSE ''
    END), id);

CREATE INDEX suppressions_expiration_id_idx
    ON suppressions (expires_at, id)
    WHERE enabled AND expires_at IS NOT NULL;
