---
title: Sync with your directory
weight: 90
---

Directory sync connects your company's identity provider to your organization
through SCIM, so that people who leave the company lose access without anyone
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

It works with Microsoft Entra ID and with Okta. Any other identity provider that
speaks SCIM 2.0 should work if it's also this server's SSO provider and sends the
user's OIDC `sub` as `externalId`.

## Before you start

Turn on [auto-join]({{< relref "organizations.md#auto-join" >}}) for Microsoft
or SSO accounts. Then choose **Create SCIM token** under **Directory sync** on
[Invitations](/console/invitations), and copy the SCIM URL and the token. The
token is shown once; **Replace token** makes a new one.

## Microsoft Entra ID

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

## Okta

This works only if this server's SSO provider is the same Okta organization.

1. Add **SCIM 2.0 Test App (OAuth Bearer Token)** from the app catalog.
2. Under **Provisioning**, enter the SCIM URL as the base URL and the token as the
   bearer token, and test the credentials.
3. Turn on **Create Users**, **Update User Attributes** and **Deactivate Users**.
4. Assign the people or groups who may use Ownscale.

## Limitations

- **Members are matched by their ID at the provider, not by email address.**
  The console lists every member the directory doesn't cover.
- **The owner is never suspended.** The console warns you if the directory
  says the owner has left, so that you can transfer ownership.
- **Tagged devices keep working** after the person who added them leaves.
- **Groups aren't synced.** Manage roles and policy groups in Ownscale.
- **Disconnecting keeps leavers suspended.** An admin can then restore them. Turning
  auto-join off, or transferring ownership to another company, disconnects the
  directory too.
