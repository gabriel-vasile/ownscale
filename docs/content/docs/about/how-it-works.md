---
title: How Ownscale works
weight: 50
---

Ownscale runs as two containers:

- **Caddy** terminates TLS on ports 80 and 443 and forwards every request to
  Ownscale. You can use [your own reverse
  proxy]({{< relref "/docs/self-hosting/byorp.md" >}}) instead.
- **Ownscale** is a single process that serves:
  - the console and its API, at `console.<BASE_DOMAIN>`;
  - one Headscale instance per organization, at `<org>.<BASE_DOMAIN>`,
    which Tailscale clients use as their login server;
  - funnels, at `<subdomain>-<org>.<CONTENT_DOMAIN>` (the
    [content domain](/docs/self-hosting/content-domain/));
  - this documentation, at `<BASE_DOMAIN>`.

Traffic between devices never goes through Ownscale: they talk WireGuard to
each other directly.

## Data

Everything lives in SQLite databases under `OWNSCALE_DATA_DIR`: one for
Ownscale and one per organization. With `OWNSCALE_BACKUP_*` set, each is
replicated continuously to a remote location (like S3, Azure Blob Storage,
or an FTP server). See
[`osa restore`]({{< relref "/docs/reference/osa-cli.md#restore" >}}).

### What isn't in the database

A few things are kept elsewhere, so a backup doesn't cover them:

| Data | Where | If lost |
| --- | --- | --- |
| Login in progress: passkey ceremonies, and OpenID Connect requests, codes and tokens issued by Ownscale's OIDC provider | Memory | Lost on every restart. Users in the middle of signing in must start over, and apps that signed in with Ownscale's OIDC provider are signed out when their refresh token stops working. |
| OIDC provider signing key (`oidc_signing_key.pem`) | `OWNSCALE_DATA_DIR` | A new key is generated. Tokens signed with the old key stop being valid, so apps using the OIDC provider must sign in again. |
| Funnel node state (`<organization directory>/funnel-tsnet`) | `OWNSCALE_DATA_DIR` | The organization's funnel node joins its tailnet as a new device. Funnels work again after the first request, and the old device entry can be deleted. |
| TLS certificates | Caddy's `caddy-data` volume | Caddy requests new ones, which counts against the Let's Encrypt rate limits. |

Back up `OWNSCALE_DATA_DIR` and `caddy-data` along with the replicated
databases if you want to avoid these. Each organization's Headscale noise key
is in the database, so devices keep working after a restore.
