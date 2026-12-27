---
title: Sync with your directory
weight: 90
---

Directory sync connects your company's identity provider to your organization
so that people who leave the company lose access without anyone
having to remember it:

- **People your directory lists join without waiting for approval.** They still
  choose to join when they first sign in; the directory creates no accounts.
- **People it deactivates are [suspended]({{< relref
  "organizations.md#suspend-and-restore-users" >}}).** Their devices stop
  working, and they can't sign in.
- **People it activates again are restored**, unless an admin also suspended
  them.
- **People who left can't join**, even through auto-join.

The directory never deletes members or devices. After someone leaves for good,
remove them on [Users](/console/users).

It works with [Google Workspace](#google-workspace) and
[GitHub](#github), and through SCIM with
[Microsoft Entra ID](#microsoft-entra-id) and [Okta](#okta). Any other identity provider that
speaks SCIM 2.0 should work if it's also this server's SSO provider and sends the
user's OIDC `sub` as `externalId`.

Except for GitHub, turn on [auto-join]({{< relref "organizations.md#auto-join" >}})
first. An organization can connect one directory.

## Google Workspace

1. If you run this server yourself, [prepare the Google
   project](#prepare-the-google-project) first.
2. Under **Directory sync** on [Invitations](/console/invitations), choose
   **Connect Google Workspace**.
3. Sign in with a Google account that may read your company's users, such as a
   super admin or a user management admin, and give access. Ownscale can only
   read the users.

Ownscale reads the directory every hour. **Sync now** reads it right away.
Suspended, archived and deleted Google accounts count as people who left.

If Google can't be read, the console says why and nobody is suspended. When
the admin who connected it leaves or loses their rights, choose **Reconnect**
with another admin's account.

### Prepare the Google project

In the Google Cloud project whose client ID is
`OWNSCALE_AUTH_GOOGLE_CLIENT_ID`:

1. Turn on the **Admin SDK API**.
2. Add a second redirect URI to the OAuth client:
   `https://console.<BASE_DOMAIN>/api/directory/google/callback`.
3. Add the scope
   `https://www.googleapis.com/auth/admin.directory.user.readonly` to the
   consent screen.

If only your own company uses the server, set the consent screen's audience to
**Internal**. An **External** app needs [Google's
verification](https://support.google.com/cloud/answer/13463073) for this scope.
Until then Google warns admins, and while the app is in **Testing** its access
ends after 7 days.

The access is stored encrypted with a key made from
`OWNSCALE_AUTH_SESSION_SECRET`. After changing that secret, choose
**Reconnect**.

## GitHub

Connecting a GitHub organization turns on auto-join and directory sync
together. Your organization's owner must sign in with GitHub and be a member of
the GitHub organization.

1. If you run this server yourself, [register the GitHub
   App](#register-the-github-app) first.
2. Under **Auto-join** on [Invitations](/console/invitations), enter the GitHub
   organization's name and choose **Connect GitHub**.
3. If GitHub asks, install the app on that organization. Ownscale can only read
   its members.
4. Sign in with a GitHub account that owns the GitHub organization.

GitHub differs from other directories in two ways:

- **New people still wait for approval**, because GitHub organizations often
  include people from outside the company.
- **Someone in several connected GitHub organizations chooses** which one to
  join.

GitHub tells Ownscale right away when someone leaves, and Ownscale also checks
every hour in case that message was lost. **Sync now** checks right away. If the
app is uninstalled, the console says so and nobody is suspended.

To disconnect it, turn auto-join off.

### Register the GitHub App

An OAuth app is enough for signing in, but auto-join needs a [GitHub
App](https://github.com/settings/apps/new). People who already signed in
through an OAuth app keep their accounts after you switch.

1. Add two callback URLs:
   - `https://console.<BASE_DOMAIN>/auth/github/callback`
   - `https://console.<BASE_DOMAIN>/api/directory/github/callback`
2. Leave **Request user authorization (OAuth) during installation** off, and set
   the setup URL to
   `https://console.<BASE_DOMAIN>/api/directory/github/installed`.
3. Turn on the webhook, with the URL
   `https://console.<BASE_DOMAIN>/api/directory/github/webhook` and a long random
   secret.
4. Under **Permissions**, set the organization permission **Members** and the
   account permission **Email addresses** to **Read-only**.
5. Subscribe to the **Organization** event.
6. To let other companies on your server connect too, allow installing it on any
   account.
7. After creating the app, open its **Webhook** settings and check that the
   content type is `application/json`.
8. Create a client secret and a private key. Put the key file in Ownscale's data
   directory, where Ownscale can read it, and set:

```bash
OWNSCALE_AUTH_GITHUB_CLIENT_ID=<the app's client ID>
OWNSCALE_AUTH_GITHUB_CLIENT_SECRET=<client secret>
OWNSCALE_AUTH_GITHUB_APP_PRIVATE_KEY_PATH=<key file name>
OWNSCALE_AUTH_GITHUB_APP_WEBHOOK_SECRET=<webhook secret>
```

## SCIM

After turning on auto-join for Microsoft or SSO accounts, choose **Create SCIM token** under **Directory sync** on
[Invitations](/console/invitations), and copy the SCIM URL and the token. The
token is shown once; **Replace token** makes a new one.

### Microsoft Entra ID

1. In the Entra admin center, open **Enterprise applications**, and create an
   application that isn't in the gallery.
2. Under **Provisioning**, set the mode to **Automatic**. Enter the SCIM URL as
   the tenant URL and the token as the secret token, and test the connection.
3. Under **Mappings**, turn off provisioning for groups.
4. In the mapping for users, change the source of `externalId` from
   `mailNickname` to `objectId`. **Without this, nobody is matched**, and nobody
   is suspended.
5. Assign the people or groups who may use Ownscale, and start provisioning.

Entra syncs about every 40 minutes. Use **Provision on demand** to apply a change
right away.

### Okta

This works only if this server's SSO provider is the same Okta organization.

1. Add **SCIM 2.0 Test App (OAuth Bearer Token)** from the app catalog.
2. Under **Provisioning**, enter the SCIM URL as the base URL and the token as the
   bearer token, and test the credentials.
3. Turn on **Create Users**, **Update User Attributes** and **Deactivate Users**.
4. Assign the people or groups who may use Ownscale.

## Limitations

- **New Google accounts may wait up to an hour.** Someone who joins before the
  next sync waits for approval until then.
- **GitHub changes can take up to an hour** if GitHub's message about them
  doesn't arrive.
- **Members are matched by their ID at the provider, not by email address.**
  The console lists every member the directory doesn't cover.
- **The owner is never suspended.** The console warns you if the directory
  says the owner has left, so that you can transfer ownership.
- **Tagged devices keep working** after the person who added them leaves.
- **Groups aren't synced.** Manage roles and policy groups in Ownscale.
- **Disconnecting keeps leavers suspended.** An admin can then restore them. Turning
  auto-join off, or transferring ownership to another company, disconnects the
  directory too.
