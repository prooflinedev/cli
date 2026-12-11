-- Run as a fixed statement in customer CI with search_path = pg_catalog.
-- System relations and storage-size functions supply the entire projection.
WITH RECURSIVE relations AS (
    SELECT c.oid, n.nspname AS schema_name, c.relname AS table_name, c.relkind, c.relispartition
    FROM pg_catalog.pg_class c
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    WHERE c.relkind IN ('r', 'p', 'm')
      AND c.relpersistence <> 't'
      AND n.nspname <> 'information_schema'
      AND n.nspname !~ '^pg_'
),
partition_members AS (
    SELECT r.oid AS table_oid, i.inhrelid AS member_oid
    FROM relations r
    JOIN pg_catalog.pg_inherits i ON i.inhparent = r.oid
    WHERE r.relkind = 'p'
    UNION ALL
    SELECT p.table_oid, i.inhrelid
    FROM partition_members p
    JOIN pg_catalog.pg_inherits i ON i.inhparent = p.member_oid
),
-- A partitioned parent has no storage. The total is unknown if any of its
-- leaves has no local size or no row estimate.
storage_members AS (
    SELECT r.oid AS table_oid, r.oid AS member_oid
    FROM relations r WHERE r.relkind <> 'p'
    UNION ALL
    SELECT p.table_oid, p.member_oid
    FROM partition_members p
    JOIN pg_catalog.pg_class c ON c.oid = p.member_oid
    WHERE c.relkind <> 'p'
),
member_estimates AS (
    SELECT m.table_oid,
           CASE WHEN c.relkind IN ('r', 'm') AND c.reltuples >= 0
                THEN greatest(c.reltuples::bigint, s.n_live_tup)
                -- A heap page has a 24-byte header. Each tuple needs at least
                -- 24 aligned bytes and a 4-byte line pointer (MaxHeapTuplesPerPage).
                WHEN c.reltuples < 0 AND c.relkind IN ('r', 'm')
                     AND c.relam = (SELECT oid FROM pg_catalog.pg_am WHERE amname = 'heap')
                THEN (pg_catalog.pg_relation_size(c.oid::regclass, 'main') / layout.block_size)
                     * ((layout.block_size - 24) / 28) END AS rows,
           CASE WHEN c.relkind IN ('r', 'm')
                THEN pg_catalog.pg_total_relation_size(c.oid::regclass) END AS bytes
    FROM storage_members m
    JOIN pg_catalog.pg_class c ON c.oid = m.member_oid
    LEFT JOIN pg_catalog.pg_stat_user_tables s ON s.relid = c.oid
    CROSS JOIN (SELECT pg_catalog.current_setting('block_size')::integer AS block_size) layout
),
estimates AS (
    SELECT table_oid,
           CASE WHEN count(rows) = count(*) THEN sum(rows)::bigint END AS estimated_rows,
           CASE WHEN count(bytes) = count(*) THEN sum(bytes)::bigint END AS estimated_bytes
    FROM member_estimates
    GROUP BY table_oid
),
table_metadata AS (
    SELECT r.schema_name, r.table_name, r.relkind = 'p' AS partitioned,
           r.relkind = 'm' AS materialized_view,
           (EXISTS (SELECT 1 FROM pg_catalog.pg_inherits i WHERE i.inhrelid = r.oid)
            OR EXISTS (SELECT 1 FROM pg_catalog.pg_inherits i WHERE i.inhparent = r.oid)) AS has_inheritance,
           -- An interrupted concurrent detach leaves a catalog link that only FINALIZE
           -- can complete. Earlier servers do not have the inhdetachpending column.
           CASE WHEN (to_jsonb(i) ->> 'inhdetachpending')::boolean THEN NULL
                ELSE jsonb_build_object(
                    'parent', CASE WHEN parent.oid IS NOT NULL THEN
                        jsonb_build_object('schema_name', parent_ns.nspname, 'table_name', parent.relname)
                    END,
                    'default_partition', CASE WHEN def.oid IS NOT NULL THEN
                        jsonb_build_object('schema_name', def_ns.nspname, 'table_name', def.relname)
                    END
                ) END AS partition_topology,
           -- A missing group means the partition tree has no storage leaves.
           -- A present group can still have an unknown estimate.
           CASE WHEN r.relkind = 'p' AND e.table_oid IS NULL THEN 0
                ELSE e.estimated_rows END AS estimated_rows,
           CASE WHEN r.relkind = 'p' AND e.table_oid IS NULL THEN 0
                ELSE e.estimated_bytes END AS estimated_bytes,
           coalesce((
               SELECT jsonb_agg(jsonb_build_object(
                   'name', a.attname,
                   'data_type', pg_catalog.format_type(a.atttypid, a.atttypmod),
                   -- PostgreSQL 18 sets attnotnull for a NOT VALID not-null
                   -- constraint too, which rows may still violate.
                   'nullable', NOT a.attnotnull OR EXISTS (
                       SELECT 1 FROM pg_catalog.pg_constraint n
                       WHERE n.conrelid = a.attrelid AND n.contype = 'n'
                         AND n.conkey = ARRAY[a.attnum] AND NOT n.convalidated
                   )
               ) ORDER BY a.attnum)
               FROM pg_catalog.pg_attribute a
               WHERE a.attrelid = r.oid AND a.attnum > 0 AND NOT a.attisdropped
           ), '[]'::jsonb) AS columns,
           coalesce((
               SELECT jsonb_agg(jsonb_build_object(
                   'name', i.relname,
                   'method', am.amname,
                   'columns', cols.names,
                   'key_column_count', x.indnkeyatts,
                   'unique', x.indisunique,
                   'partial', x.indpred IS NOT NULL,
                   'valid', x.indisvalid,
                   'constraint_owned', dependencies.owned,
                   'foreign_key_referenced', dependencies.foreign_key_referenced,
                   'attached_to_parent', EXISTS (
                       SELECT 1 FROM pg_catalog.pg_inherits parent
                       WHERE parent.inhrelid = x.indexrelid
                   ),
                   'attachment_sorting_checked', true,
                   'attachable', CASE WHEN x.indisunique AND x.indisvalid AND am.amname = 'btree'
                       AND x.indexprs IS NULL AND x.indpred IS NULL
                       AND 0 = ALL (x.indoption::smallint[])
                       AND r.relkind = 'r' AND NOT dependencies.owned
                       -- PostgreSQL omits the opclass and collation from the full
                       -- definition only for the column's defaults. Opclass options
                       -- also decorate a key. INCLUDE and storage options follow ')'.
                       THEN pg_catalog.starts_with(pg_catalog.pg_get_indexdef(i.oid),
                           pg_catalog.format('CREATE UNIQUE INDEX %I ON %I.%I USING %I (%s)',
                               i.relname, r.schema_name, r.table_name, am.amname, cols.plain_keys))
                       ELSE false END
               ) ORDER BY i.relname)
               FROM pg_catalog.pg_index x
               JOIN pg_catalog.pg_class i ON i.oid = x.indexrelid
               JOIN pg_catalog.pg_am am ON am.oid = i.relam
               CROSS JOIN LATERAL (
                   SELECT jsonb_agg(a.attname ORDER BY key.position) AS names,
                          string_agg(pg_catalog.quote_ident(a.attname), ', ' ORDER BY key.position)
                              FILTER (WHERE key.position <= x.indnkeyatts) AS plain_keys
                   FROM unnest(x.indkey::smallint[]) WITH ORDINALITY AS key(number, position)
                   LEFT JOIN pg_catalog.pg_attribute a ON a.attrelid = r.oid AND a.attnum = key.number
               ) cols
               CROSS JOIN LATERAL (
                   SELECT coalesce(bool_or(k.contype IN ('p', 'u', 'x')), false) AS owned,
                          coalesce(bool_or(k.contype = 'f'), false) AS foreign_key_referenced
                   FROM pg_catalog.pg_constraint k
                   WHERE k.conindid = x.indexrelid
               ) dependencies
               WHERE x.indrelid = r.oid
           ), '[]'::jsonb) AS indexes,
           coalesce((
               SELECT jsonb_agg(jsonb_build_object(
                   'name', k.conname,
                   'kind', k.contype::text,
                   'columns', coalesce((
                       SELECT jsonb_agg(a.attname ORDER BY key.position)
                       FROM unnest(k.conkey) WITH ORDINALITY AS key(number, position)
                       JOIN pg_catalog.pg_attribute a ON a.attrelid = k.conrelid AND a.attnum = key.number
                   ), '[]'::jsonb),
                   'validated', k.convalidated,
                   -- Only whether the check is exactly `column IS NOT NULL` on its
                   -- one column; the expression itself stays out of the snapshot.
                   'not_null_check', k.contype = 'c' AND coalesce((
                       SELECT pg_catalog.pg_get_constraintdef(k.oid) IN (
                                  pg_catalog.format('CHECK ((%s IS NOT NULL))', pg_catalog.quote_ident(a.attname)),
                                  pg_catalog.format('CHECK ((%s IS NOT NULL)) NOT VALID', pg_catalog.quote_ident(a.attname)))
                       FROM pg_catalog.pg_attribute a
                       WHERE pg_catalog.cardinality(k.conkey) = 1
                         AND a.attrelid = k.conrelid AND a.attnum = k.conkey[1]
                   ), false),
                   'references', CASE WHEN k.contype = 'f' THEN jsonb_build_object(
                       'schema_name', target_schema.nspname,
                       'table_name', target.relname,
                       'columns', (
                           SELECT jsonb_agg(a.attname ORDER BY key.position)
                           FROM unnest(k.confkey) WITH ORDINALITY AS key(number, position)
                           JOIN pg_catalog.pg_attribute a ON a.attrelid = k.confrelid AND a.attnum = key.number
                       )
                   ) END
               ) ORDER BY k.conname)
               FROM pg_catalog.pg_constraint k
               LEFT JOIN pg_catalog.pg_class target ON target.oid = k.confrelid
               LEFT JOIN pg_catalog.pg_namespace target_schema ON target_schema.oid = target.relnamespace
               WHERE k.conrelid = r.oid
           ), '[]'::jsonb) AS constraints
    FROM relations r
    LEFT JOIN estimates e ON e.table_oid = r.oid
    LEFT JOIN pg_catalog.pg_inherits i ON r.relispartition AND i.inhrelid = r.oid
    LEFT JOIN pg_catalog.pg_class parent ON parent.oid = i.inhparent
    LEFT JOIN pg_catalog.pg_namespace parent_ns ON parent_ns.oid = parent.relnamespace
    LEFT JOIN pg_catalog.pg_partitioned_table pt ON pt.partrelid = r.oid
    LEFT JOIN pg_catalog.pg_class def ON def.oid = pt.partdefid
    LEFT JOIN pg_catalog.pg_namespace def_ns ON def_ns.oid = def.relnamespace
)
SELECT jsonb_build_object(
    'complete', true,
    'observed_at_ms', (extract(epoch FROM statement_timestamp()) * 1000)::bigint,
    'connection_limits', jsonb_build_object(
        'max_connections', current_setting('max_connections')::integer,
        'reserved_connections', current_setting('superuser_reserved_connections')::integer
            + coalesce(current_setting('reserved_connections', true)::integer, 0)
            + coalesce(nullif(current_setting('rds.rds_superuser_reserved_connections', true), '')::integer, 0)
            + coalesce(nullif(current_setting('rds.rds_reserved_connections', true), '')::integer, 0)
    ),
    'tables', coalesce(jsonb_agg(to_jsonb(t) ORDER BY t.schema_name, t.table_name), '[]'::jsonb)
)
FROM table_metadata t;
