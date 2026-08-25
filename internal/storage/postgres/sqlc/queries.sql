-- name: SearchEntries :many
WITH parsed_query AS (
    SELECT to_tsquery('simple', string_agg(quote_literal(lexeme) || ':*', ' & ' ORDER BY lexeme)) AS value
    FROM unnest(tsvector_to_array(to_tsvector('simple', sqlc.arg(query)::text))) AS parsed(lexeme)
)
SELECT resource_type, resource_id, title, subtitle, route, occurred_at
FROM search_entries CROSS JOIN parsed_query
WHERE parsed_query.value IS NOT NULL AND search_vector @@ parsed_query.value
ORDER BY ts_rank(search_vector, parsed_query.value) DESC,
         occurred_at DESC NULLS LAST,
         resource_type,
         resource_id
LIMIT sqlc.arg(result_limit)::integer;

-- name: ListEnrichmentDatasets :many
SELECT name, dataset_type, source, local_path, format, version, checksum,
       downloaded_at, imported_at, last_validated_at, last_update_attempt,
       last_error, expires_at, record_count, valid
FROM enrichment_datasets
ORDER BY name;

-- name: ActiveOperatorSessionCount :one
SELECT count(*)::bigint
FROM operator_sessions
WHERE revoked_at IS NULL AND expires_at > sqlc.arg(now_at)::timestamptz;
