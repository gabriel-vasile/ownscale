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
organization in one of three ways:

- **Signing in through an invitation link** adds the account to the
  organization that issued the invitation, with the role chosen when it was
  created. Owners and admins create invitations on
  [Invitations](/console/invitations).
- **Signing in with a company account** joins the organization that turned on
  [auto-join](#auto-join) for that company, once an admin approves it.
- **Signing in otherwise** creates a new organization, and the account
  becomes its owner.

Each organization has two URLs:

- **Login server**: `https://<org>.<BASE_DOMAIN>`. Tailscale clients use it
  to sign in. Its subdomain is generated when the organization is created,
  and can be [changed](#login-server) until the first device joins.
  The [User Settings](/console/user-settings) page shows it.
- **Content URL**: funnels are served from
  `https://<subdomain>-<org>.<CONTENT_DOMAIN>`. See
  [Content domain](/docs/self-hosting/content-domain/).

## Login server

An owner or admin can replace the generated login server with a friendlier
name. While the tailnet has no devices, [Devices](/console/devices) opens a
dialog that offers it on every visit. **Dismiss** hides the dialog in that
browser until you log out and log back in.

Devices remember the URL they joined with and can't learn a new one, so the
login server is fixed once the first device joins.

- The old URL stops working right away, and another organization can take it.
- Pre-auth keys keep working, but commands and scripts that pass the old
  `--login-server` must be updated.
- The tailnet name and all settings stay the same.

The console offers the rename once. Names are 4 to 20 lowercase letters and
digits. Names that resemble ownscale's own pages are refused, so a login
server can't pass for a sign-in page: for example `console`, `myconsole`,
`c0nsole`, `login…` or `auth…`.

## Suspend and restore users

An owner or admin can suspend a user on [Users](/console/users), for example
while they are on leave or when they leave the company:

- Their devices are logged out, so they can't reach anything on the tailnet.
- They can't use the console, sign in on a device or delete their account.
- Their pre-auth keys are revoked, and their unused invite links are deleted.

Suspending briefly restarts the organization's login server, so anyone signing
in a device at that moment has to start again. If it reports that their devices
couldn't be logged out, **Restore** them and **Suspend** them again.

**Restore** lets them sign in again, which they need to do on each device.
Revoked keys and deleted invites don't come back, so create new ones. A device that had key expiry
turned off needs it turned off again.

- **Tagged devices keep working**, because they belong to the tag rather than
  to a user.
- **A device shared with another user keeps working for that user.** Only the
  suspended user is logged out of it.
- **The owner can't be suspended.** Transfer ownership first.

To suspend people automatically when they leave your company, [sync with your
directory]({{< relref "directory-sync.md" >}}).

## Auto-join

Auto-join lets colleagues sign in without an invitation and land in your
organization instead of creating their own. An owner or admin turns it on
from [Invitations](/console/invitations). It works only for the company of the
organization's owner, which comes from how the owner signs in:

| Login | Company |
| --- | --- |
| Google | The Google Workspace domain. Personal Gmail accounts never match. |
| Microsoft | The domain of the work or school account's sign-in name, when the company verified it with Microsoft. Personal accounts and `onmicrosoft.com` domains never match. |
| SSO (OIDC) | The email domain, when the provider marks the email as verified. Public email domains such as `gmail.com` never match. |

The first time a colleague signs in, Ownscale shows them your organization's
login server and its owner's name and email address. They choose **Request to
join** or **Create my own organization**; no account exists until they do.

People who ask to join start as members waiting for approval: they can't use
the console or register devices until an owner or admin chooses
**Approve** on [Users](/console/users). **Reject** deletes their account.
With [directory sync]({{< relref "directory-sync.md" >}}), people your directory
lists are members already, and get neither the choice nor the wait.

Someone waiting for approval can change their mind with **Delete my account**,
which also withdraws their request. They get the same choice when they next
sign in.

### Limitations

- **Only company logins.** GitHub, passkey and personal Microsoft accounts
  can't turn auto-join on or join through it; invite them instead.
- **Each login provider is separate.** Turning it on for Google doesn't let in
  Microsoft accounts at the same domain. An admin who signs in with Microsoft
  has to turn it on for those.
- **The owner needs a company login.** An organization owned by a personal
  account, such as `gmail.com`, or by a GitHub or passkey account
  can't use auto-join, even if an admin has a company login. Transfer
  ownership to someone with a company login first.
- **Transferring ownership can turn it off.** Auto-join stays on only if the
  new owner is at the same company. Members who already joined stay.
- **Public domains emails can't auto-join.** Ownscale has a list of public and
  disposable email domains. A new user from one of these domains will not
  auto-join existing organizations.
- **One company, one organization.** An admin can turn it on only while signed
  in with a login at the owner's company, and each company can auto-join only
  one organization.
- **Sign in again after upgrading.** Owners and admins who signed in before
  auto-join supported their login must sign in once more before the option
  appears.
- **One account per login.** Someone who signs in with Google and then with
  SSO gets two separate accounts.
- **A domain isn't a team.** Everyone at the company is offered the same
  organization. Use invitations, or **Create my own organization**, for teams
  that need their own tailnet.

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
sign in through an invitation or [auto-join](#auto-join); signing in
otherwise is refused with a message telling them to ask an admin for an
invitation.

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
an invitation and got their own organization (turning on
[auto-join](#auto-join) prevents this for company accounts):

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
