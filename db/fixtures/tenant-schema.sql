-- Included by customer-fixtures.sql with :tenant (database) and :drift (boolean) set.
\connect :tenant
SET ROLE sn_fixture_owner;
CREATE SCHEMA IF NOT EXISTS shop;

CREATE TABLE IF NOT EXISTS shop.customers (
    id         bigint PRIMARY KEY,
    email      text NOT NULL UNIQUE,
    name       text NOT NULL,
    region     text NOT NULL,
    tag        text,
    note       text,
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS shop.orders (
    id          bigint PRIMARY KEY,
    customer_id bigint NOT NULL REFERENCES shop.customers (id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    status      text NOT NULL,
    total       numeric(10,2) NOT NULL,
    tag         text
);
CREATE TABLE IF NOT EXISTS shop.order_items (
    order_id     bigint NOT NULL REFERENCES shop.orders (id) ON UPDATE CASCADE,
    line_no      integer NOT NULL,
    product_code text NOT NULL,
    quantity     integer NOT NULL CHECK (quantity > 0),
    PRIMARY KEY (order_id, line_no)
);
CREATE TABLE IF NOT EXISTS shop.customer_notes (
    id          bigint PRIMARY KEY,
    customer_id bigint NOT NULL,
    body        text NOT NULL
);
CREATE TABLE IF NOT EXISTS shop.event_log (
    at      timestamptz NOT NULL DEFAULT now(),
    message text NOT NULL
);
CREATE OR REPLACE VIEW shop.customer_order_totals AS
    SELECT c.id AS customer_id, count(o.id) AS orders, coalesce(sum(o.total), 0) AS total
    FROM shop.customers c LEFT JOIN shop.orders o ON o.customer_id = c.id GROUP BY c.id;

\if :drift
CREATE TABLE IF NOT EXISTS shop.products (
    code    text PRIMARY KEY,
    price   numeric(12,2) NOT NULL,
    payload jsonb
);
ALTER TABLE shop.customers ADD COLUMN IF NOT EXISTS loyalty_tier text;
\else
CREATE TABLE IF NOT EXISTS shop.products (
    code    text PRIMARY KEY,
    price   numeric(10,2) NOT NULL,
    payload jsonb
);
CREATE INDEX IF NOT EXISTS orders_status_idx ON shop.orders (status);
\endif

INSERT INTO shop.customers (id, email, name, region)
SELECT i, format('customer%s@example.test', i), format('Customer %s', i), CASE WHEN i % 2 = 1 THEN 'eu' ELSE 'us' END
FROM generate_series(1, 50) AS i
ON CONFLICT DO NOTHING;
INSERT INTO shop.orders (id, customer_id, status, total)
SELECT i, 1 + (i % 50), CASE WHEN i % 3 = 0 THEN 'shipped' ELSE 'open' END, (i * 7.5)::numeric(10,2)
FROM generate_series(1, 100) AS i
ON CONFLICT DO NOTHING;
INSERT INTO shop.order_items (order_id, line_no, product_code, quantity)
SELECT 1 + (i % 100), 1 + (i / 100), format('P%s', 1 + i % 20), 1 + i % 5
FROM generate_series(0, 199) AS i
ON CONFLICT DO NOTHING;
INSERT INTO shop.products (code, price)
SELECT format('P%s', i), (i * 3.25)::numeric(10,2) FROM generate_series(1, 20) AS i
ON CONFLICT DO NOTHING;
INSERT INTO shop.customer_notes (id, customer_id, body)
SELECT i, 1 + (i % 50), 'synthetic note' FROM generate_series(1, 30) AS i
ON CONFLICT DO NOTHING;
INSERT INTO shop.event_log (message)
SELECT 'synthetic event' WHERE NOT EXISTS (SELECT 1 FROM shop.event_log);

GRANT CONNECT ON DATABASE :"tenant" TO sn_fixture_app;
GRANT USAGE ON SCHEMA shop TO sn_fixture_app;
GRANT SELECT, UPDATE ON ALL TABLES IN SCHEMA shop TO sn_fixture_app;
RESET ROLE;
