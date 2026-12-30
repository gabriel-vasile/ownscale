---
title: Sync with your directory
weight: 90
---

Directory sync connects Okta or Microsoft Entra ID to your organization through
SCIM, so that people get access when they start and lose it when they leave:

- **People your directory lists become members right away**, without an
  invitation or approval. Until they first sign in, [Users](/console/users)
  shows that they haven't.
- **People it deactivates or deletes are [suspended]({{< relref
  "organizations.md#suspend-and-restore-users" >}}).** Their devices are logged
  out, and they can't use Ownscale.
- **People it activates again are restored**, unless an admin also suspended
  them. They need to sign in again on each device.
- **Existing members it lists keep their account**, role and devices. Those
  waiting for approval are approved.

The directory never deletes members or devices. After someone leaves for good,
remove them on [Users](/console/users). To remove someone who hasn't left,
unassign them in your directory first.

## Before you start

Turn on [auto-join]({{< relref "organizations.md#auto-join" >}}) for the login
your directory's people use:

- **Okta** must be an SSO provider of this server.
- **Entra** works with **Sign in with Microsoft**, not with Entra set up as an SSO
  provider, which identifies people by a different ID.

Then choose **Create SCIM token** under **Directory sync** on
[Invitations](/console/invitations), and copy the SCIM URL and the token. The
token is shown once; **Replace token** makes a new one.

## Okta

1. Add **SCIM 2.0 Test App (OAuth Bearer Token)** from the app catalog.
2. Under **Provisioning**, enter the SCIM URL as the base URL and the token as the
   bearer token, and test the credentials.
3. Turn on **Create Users**, **Update User Attributes** and **Deactivate Users**.
4. Assign the people or groups who may use Ownscale.

## Microsoft Entra ID

1. In the [Entra admin center](https://entra.microsoft.com), under **Enterprise
   apps**, create your own application that isn't in the gallery.
2. Under **Provisioning**, enter the SCIM URL as the tenant URL and the token as
   the secret token, and test the connection. Keep the `?aadOptscim062020` at the
   end of the URL, which makes Entra follow the SCIM standard.
3. In the attribute mappings for users, map `objectId` to `externalId`. Entra maps
   `mailNickname` by default, which Ownscale refuses.
4. Turn off the mapping for groups.
5. Assign the people or groups who may use Ownscale, and start provisioning.

Entra syncs about every 40 minutes. To suspend someone sooner, use **Provision on
demand**, or suspend them on [Users](/console/users).

## Limitations

- **Suspending someone in Okta doesn't suspend them here.** Okta reports only
  people who are deactivated or no longer assigned to the app. Entra also reports
  people whose sign-in is blocked.
- **People are matched by their ID in the directory, not by email address.** The
  console lists every member the directory doesn't cover.
- **People need to match your auto-join rule.** With Okta, that takes an email
  address at its domain. With Entra, any account of the same company matches,
  except guests. Someone who signs in with another one doesn't get the account
  the directory made for them. It's deleted, and they start as if it never
  existed.
- **People who already have an account in another organization aren't added.** The
  directory shows an error for them until they delete that account.
- **Names and email addresses come from the login**, each time someone signs in.
  Changing them in the directory alone has no effect here.
- **The owner can't be deactivated.** The directory shows an error, and the owner keeps
  access. Transfer ownership, then retry in the directory or suspend the previous
  owner on [Users](/console/users). Do this before the owner leaves: only they
  can transfer ownership.
- **Suspending briefly restarts the organization's login server**, once for each
  person.
- **Tagged devices keep working** after the person who added them leaves.
- **Entra assigns groups only with a P1 or P2 license**, and ignores groups inside
  them.
- **Groups aren't synced.** Manage roles and policy groups in Ownscale.
- **Disconnecting keeps members, and leavers stay suspended.** An admin can then
  restore them. Turning auto-join off, or transferring ownership to another company, disconnects the
  directory too.
