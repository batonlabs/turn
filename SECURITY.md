# Security

## Reporting a vulnerability

Please report security problems privately, through GitHub: on this
repository's **Security** tab, choose **Report a vulnerability**. Don't
open a public issue.

We aim to acknowledge a report within three working days, and to fix
it, or say what we will do, within 30 days. We credit reporters in the
release notes unless they prefer otherwise.

## Supported versions

Fixes go into the latest release only. Until 1.0, there are no backports
to earlier ones.

## Dependencies

CI checks every dependency against the RustSec advisory database on
every push and once a day (see [`deny.toml`](deny.toml)), and
Dependabot opens pull requests for security updates as soon as they
are published.
