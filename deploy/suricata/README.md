# Overwatch Suricata profile

`overwatch-eve.yaml` is a metadata-only Suricata 8+ override. It enables the
EVE records consumed by Overwatch (`alert`, `flow`, `dns`, `tls`, `quic`,
`anomaly`, `stats`, `dhcp`, and metadata-only `fileinfo`), Community Flow IDs,
and JA3/JA4 generation where the installed Suricata build supports it.
Alert packet/payload logging, anomaly packet headers, TLS certificate bodies and
chains, and file storage are deliberately disabled. The `files` logger emits
`event_type=fileinfo`; it retains only bounded metadata and a SHA-256 digest.

Include the override after the packaged configuration and validate the merged
result before capture:

```sh
suricata -T -c /etc/suricata/suricata.yaml --include /etc/suricata/overwatch-eve.yaml
```

Feature names can vary across Suricata maintenance releases. Treat a failed
`-T` check as a configuration incompatibility; do not remove privacy controls
just to make validation pass. Confirm the resulting EVE file contains no packet
or payload fields before production use.

Install `logrotate-overwatch` under the host's logrotate configuration after
confirming the local Suricata user, group, log path, and PID path. It caps the
active EVE file at 64 MiB, retains seven compressed rotations, renames the
active file, and sends Suricata SIGHUP to reopen the stable path. The supplied
hook rejects PID 0/1, a missing process, and a `/proc/<pid>/exe` that is not the
Suricata executable; adjust the PID path to the verified local service path
before installation. This follows Suricata's documented external-rotation
model and avoids the inherent copytruncate loss window.

`update-et-open.sh` is an explicit, idempotent operator workflow for enabling
ET Open and applying `et-open-disable.conf`. It never runs from Overwatch server
or sensor startup and uses `--no-reload`, leaving validation and activation to
the operator. Its data and output directories can be changed with
`SURICATA_UPDATE_DATA_DIR` and `SURICATA_RULE_OUTPUT_DIR`.

`--suricata` reads the supplied EVE file as a bounded import and exits.
`--suricata-follow` is a long-running reader with an atomic durable checkpoint;
it drains a renamed inode, waits for complete lines, detects same-inode
truncation, and resumes an uncompressed rotated sibling after restart. Run it
against the stable active path and keep `delaycompress` enabled so an interrupted
rotation remains recoverable. Checkpoints advance only after events cross the
sensor's durable spool boundary; a crash can replay the last acknowledged
chunk, and event IDs make that replay idempotent. Suricata alert evidence feeds
investigation correlation and may still be a false positive. Community ID is a
cross-source pivot rather than a unique database key, and JA4 is fingerprint
context rather than proof of application identity.

If the bounded malformed-record quarantine is full or unavailable, the
follower fails closed before advancing the affected checkpoint. Repair the
quarantine/spool state and restart; the record will be retried.
