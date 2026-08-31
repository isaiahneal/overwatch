# Security Policy

Overwatch handles sensitive network and host metadata. Please report security
problems privately and avoid attaching production captures, credentials, local
certificates, or unredacted logs.

## Supported versions

| Version               | Security fixes |
| --------------------- | -------------- |
| Current `main`        | Yes            |
| Latest v1.3.x release | Yes            |
| v1.2.x and earlier    | No             |

Upgrade to the latest supported release before reporting an issue that may
already be fixed. Release and upgrade notes are available under
[`docs/releases`](docs/releases) and in the [upgrade guide](docs/operations/upgrade.md).

## Reporting a vulnerability

Do not open a public issue.

Email [isaiah@isaiahneal.ai](mailto:isaiah@isaiahneal.ai) with the subject
`Overwatch security report`.

Include, when available:

- the affected version or commit;
- operating system and deployment shape;
- a concise description of the impact;
- minimal reproduction steps or a proof of concept;
- whether authentication, TLS, network scope, or retained evidence is involved;
- suggested mitigations;
- whether and when you intend to disclose the issue.

Redact sensor tokens, passwords, session cookies, certificate private keys,
public IPs, MAC addresses, hostnames, payloads, and any other data that identifies
a real network. A deterministic fixture is preferred.

The maintainer will acknowledge the report, validate the affected boundary,
coordinate a fix and release when warranted, and agree on disclosure timing.

## Security-sensitive areas

Reports are especially useful for:

- bypasses of operator authentication, CSRF, origin, TLS, or session controls;
- exposure of credentials, payloads, private network evidence, or owner-only
  session state;
- escapes from private/authorized scan scope or command-argument boundaries;
- unbounded parsers, request bodies, queues, storage, or adversarial resource
  consumption;
- migration or storage behavior that breaks evidence integrity or auditability;
- update, import, or enrichment paths that accept untrusted content unsafely.

Known product limitations—such as host-local visibility gaps, approximate GeoIP,
shared-infrastructure attribution ambiguity, encrypted DNS/ECH blind spots, and
the intentionally local single-operator model—are documented in
[known limitations](docs/operations/known-limitations.md). Those limitations are
not vulnerabilities unless the implementation contradicts the documented
boundary.

## Research and disclosure

Only test systems and networks you own or are explicitly authorized to assess.
Do not degrade service, access another person's data, retain sensitive material,
or use a finding beyond what is necessary to demonstrate it. Good-faith reports
that respect these constraints will be handled constructively.
