-- A synthetic database for the postgres-catalog capture test. The reader role
-- may use the schema but read none of its rows, so a capture it runs reads the
-- system catalogs alone. Every sentinel literal must stay out of the snapshot.
-- Run in an empty database with psql -v reader=ROLE -v password=PASSWORD.
\set ON_ERROR_STOP on
SET client_encoding = 'UTF8';
CREATE ROLE :"reader" LOGIN PASSWORD :'password';
CREATE SCHEMA synthetic_catalog;
CREATE TABLE synthetic_catalog.orders (id bigint PRIMARY KEY, payload text NOT NULL);
CREATE UNIQUE INDEX attachable_orders ON synthetic_catalog.orders (payload);
CREATE INDEX expression_orders ON synthetic_catalog.orders ((payload || 'sentinel-index-expression'))
  WHERE payload <> 'sentinel-index-predicate';
ALTER TABLE synthetic_catalog.orders ADD CONSTRAINT payload_check
  CHECK (payload <> 'sentinel-check-expression');
CREATE TABLE synthetic_catalog.child (
    order_id bigint REFERENCES synthetic_catalog.orders (id),
    order_payload text REFERENCES synthetic_catalog.orders (payload)
);
INSERT INTO synthetic_catalog.orders VALUES (1, 'sentinel-user-row-outside-catalog');
CREATE TABLE synthetic_catalog.timeline (event_id integer) PARTITION BY RANGE (event_id);
CREATE TABLE synthetic_catalog.timeline_early PARTITION OF synthetic_catalog.timeline
  FOR VALUES FROM (0) TO (1000);
INSERT INTO synthetic_catalog.timeline VALUES (1);
-- A name that a LATIN1 client receives as bytes that are not UTF-8.
CREATE TABLE synthetic_catalog."commandé" (id integer);
ANALYZE synthetic_catalog.orders;
ANALYZE synthetic_catalog.timeline_early;
GRANT USAGE ON SCHEMA synthetic_catalog TO :"reader";
