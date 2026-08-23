-- Preserve the observed initiator/responder orientation separately from the
-- canonical bidirectional key. Existing rows cannot recover that orientation
-- perfectly, so they are explicitly marked inferred.
ALTER TABLE flows ADD COLUMN initiator_ip inet;
ALTER TABLE flows ADD COLUMN initiator_port integer;
ALTER TABLE flows ADD COLUMN responder_ip inet;
ALTER TABLE flows ADD COLUMN responder_port integer;
ALTER TABLE flows ADD COLUMN initiator_inferred boolean NOT NULL DEFAULT true;

UPDATE flows
SET initiator_ip = source_ip,
    initiator_port = source_port,
    responder_ip = destination_ip,
    responder_port = destination_port;

ALTER TABLE flows ALTER COLUMN initiator_ip SET NOT NULL;
ALTER TABLE flows ALTER COLUMN initiator_port SET NOT NULL;
ALTER TABLE flows ALTER COLUMN responder_ip SET NOT NULL;
ALTER TABLE flows ALTER COLUMN responder_port SET NOT NULL;
ALTER TABLE flows ADD CONSTRAINT flows_initiator_port_check CHECK (initiator_port BETWEEN 0 AND 65535);
ALTER TABLE flows ADD CONSTRAINT flows_responder_port_check CHECK (responder_port BETWEEN 0 AND 65535);

CREATE INDEX flows_initiator_time_idx ON flows (initiator_ip, last_seen DESC);
CREATE INDEX flows_responder_time_idx ON flows (responder_ip, last_seen DESC);

UPDATE assets SET device_type=CASE
    WHEN lower(display_name) LIKE '%gateway%' OR lower(display_name) LIKE '%router%' THEN 'gateway'
    WHEN lower(display_name) LIKE '%iphone%' OR lower(display_name) LIKE '%android%' OR lower(display_name) LIKE '%phone%' THEN 'phone'
    WHEN lower(display_name) LIKE '%light%' OR lower(display_name) LIKE '%bulb%' THEN 'light'
    WHEN lower(display_name) LIKE '%server%' OR lower(display_name) LIKE '%nas%' THEN 'server'
    WHEN lower(display_name) LIKE '%laptop%' OR lower(display_name) LIKE '%macbook%' OR lower(display_name) LIKE '%mbp%' THEN 'laptop'
    ELSE device_type
END
WHERE device_type='unknown';
