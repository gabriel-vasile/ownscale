---
title: Host organizations
weight: 80
---

One Ownscale server can host many organizations. Each one has its own tailnet,
users, access control policy and Headscale instance. Use this to give each
team, client or family its own network from one server, or to keep everyone
on a server in a single organization.

## How organizations work

Organizations are isolated: devices in one can't reach devices in another,
and each account belongs to exactly one organization. An account joins an
organization in one of two ways:

- **Signing in without an invitation** creates a new organization, and the
  account becomes its owner.
- **Signing in through an invitation link** adds the account to the
  organization that issued the invitation, with the role chosen when it was
  created. Owners and admins create invitations on
  [Invitations](/console/invitations).

Each organization has two URLs:

- **Login server**: `https://<org>.<BASE_DOMAIN>`. Tailscale clients use it
  to sign in. Its subdomain is generated when the organization is created.
  The [User Settings](/console/user-settings) page shows it.
- **Content URL**: funnels are served from
  `https://<subdomain>-<org>.<CONTENT_DOMAIN>`. See
  [Content domain](/docs/self-hosting/content-domain/).

## Host many organizations

The default settings allow anyone who can sign in to create an organization.
This suits a server that's shared by several teams or clients, where each
one is managed by its own owner. The following settings in `.env` help keep
such a server in check:

| Setting | Purpose |
| --- | --- |
| `OWNSCALE_MAX_ORGS` | Caps how many organizations can exist. Once the cap is reached, signing in without an invitation is refused. |
| `CONTENT_DOMAIN` | Serves funnels from a separate domain, so content published by one organization can't make requests as the console. Recommended when you don't trust every organization. |

The login providers you enable decide who can sign in. Each provider adds a
button to the sign-in page, and passkeys always work. See
[`example.env`](https://github.com/gabriel-vasile/ownscale/blob/master/example.env)
for details on every setting.

To list or delete organizations from the server, use
[`make osa organization`]({{< relref "/docs/reference/osa-cli.md#organization" >}}).

## Keep everyone in one organization

For a company, a home lab or a family, everyone usually belongs in the same
tailnet. Ownscale can't move users into an existing organization on its own,
so the server has to be limited to one organization.

Set `OWNSCALE_MAX_ORGS=1` in `.env` and run `make up`. The first person to
sign in creates the organization and becomes its owner. Everyone else must
sign in through an invitation; signing in without one is refused with a
message telling them to ask an admin for an invitation.

> [!WARNING]
> Sign in yourself right after installing, before you share the console's
> URL. Otherwise the first visitor becomes the owner of the only
> organization.

### Devices without a user

Servers, containers and CI runners don't need their own account. Register
them in the organization with a pre-auth key; see
[Servers, containers and CI]({{< relref "servers.md" >}}).

## Users in the wrong organization

An account can't move between organizations. If someone signed in without
an invitation and got their own organization:

{{% steps %}}

### Delete the account

The user opens [User Settings](/console/user-settings) and chooses
**Delete account**. Because they're the only member of the organization they
created, that organization is deleted too. Server operators can do the same
with `make osa user delete <user_id>` and
`make osa organization delete <subdomain>`.

### Invite them again

Create an invitation on [Invitations](/console/invitations) and send them
the link. Signing in through it adds them to your organization.

{{% /steps %}}

Devices registered in the old organization must sign in again with your
organization's login server.
