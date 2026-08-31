# Support

Overwatch is a single-operator home-lab project. Support is provided on a
best-effort basis through the repository.

## Start here

- [Installation](docs/operations/installation.md)
- [Troubleshooting](docs/operations/troubleshooting.md)
- [Known limitations](docs/operations/known-limitations.md)
- [Development setup](docs/operations/development.md)
- [API and authentication](docs/api/README.md)

Run the built-in diagnostic before opening an issue:

```bash
overwatch --json doctor
overwatch config validate
overwatch sensor status
```

## Ask for help

Use the [bug report form](https://github.com/isaiahneal/overwatch/issues/new?template=bug_report.yml)
for a reproducible failure or the
[feature request form](https://github.com/isaiahneal/overwatch/issues/new?template=feature_request.yml)
for a proposed product change.

Include the Overwatch version, operating system, deployment shape, expected and
observed behavior, minimal reproduction steps, and the smallest redacted log or
diagnostic excerpt that demonstrates the problem. State clearly when privileged
capture, physical hardware, or live-LAN behavior has not been verified.

Never post passwords, sensor tokens, session cookies, private keys, real packet
captures, unredacted public IPs, MAC addresses, or hostnames. Report suspected
vulnerabilities through [SECURITY.md](SECURITY.md), not an issue.

## Scope

Overwatch does not support public-internet exposure, internet-wide scanning,
multi-user IAM, remote mTLS sensors, native AF_PACKET/eBPF capture, or definitive
application or actor attribution. Questions that depend on those deferred paths
may be closed or redirected to a feature proposal.
