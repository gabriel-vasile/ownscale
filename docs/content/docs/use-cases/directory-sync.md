---
title: Sync with your directory
weight: 90
---

Directory sync connects Okta, Microsoft Entra ID or Google Workspace to your
organization through SCIM, so that people get access when they start and lose it
when they leave:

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
- **Its groups can be used in the [access control policy](#groups).**

People it deletes who have never signed in are removed. The directory never
deletes devices, or members who have signed in. After someone leaves for good,
remove them on [Users](/console/users). To remove someone who hasn't left,
unassign them in your directory first.

## Before you start

Turn on [auto-join]({{< relref "organizations.md#auto-join" >}}) for the login
your directory's people use:

- **Okta** must be an SSO provider of this server.
- **Entra** works with **Sign in with Microsoft**, not with Entra set up as an SSO
  provider, which identifies people by a different ID.
- **Google Workspace** works with **Sign in with Google**.

Then choose **Create SCIM token** under **Directory sync** on
[Invitations](/console/invitations), and copy the SCIM URL and the token. The
token is shown once; **Replace token** makes a new one.

## Okta

1. Add **SCIM 2.0 Test App (OAuth Bearer Token)** from the app catalog.
2. Under **Provisioning**, enter the SCIM URL as the base URL and the token as the
   bearer token, and test the credentials.
3. Turn on **Create Users**, **Update User Attributes** and **Deactivate Users**.
4. Assign the people or groups who may use Ownscale.
5. To use [groups](#groups) in the access control policy, choose them under
   **Push Groups**. Okta pushes only members who are assigned to the app.

## Microsoft Entra ID

1. In the [Entra admin center](https://entra.microsoft.com), go to **Enterprise
   apps** > **New application** > **Create your own application**, and choose
   **Integrate any other application you don't find in the gallery**. An app made
   under **App registrations** can't provision users.
2. Under **Provisioning**, enter the SCIM URL as the tenant URL and the token as
   the secret token, and test the connection. The URL must end in
   `?aadOptscim062020`, which makes Entra follow the SCIM standard. Without it,
   people who leave aren't suspended, even though the connection test passes.
3. Under **Attribute mapping**, open the mapping for users and edit the row that
   maps `mailNickname` to `externalId`: change its source attribute to `objectId`,
   and save the mapping. Don't add a new mapping, because Entra doesn't offer
   `externalId` there while that row exists.
4. Leave the mapping for groups as it is to use [groups](#groups) in the access
   control policy, or turn it off if you don't need them.
5. Assign the people or groups who may use Ownscale. Entra sends only the groups
   assigned here.
6. Try one person with **Provision on demand**. They should appear on
   [Users](/console/users).
7. Start provisioning.

Entra syncs about every 40 minutes. To suspend someone sooner, suspend them on
[Users](/console/users), or block their sign-in in Entra and use **Provision on
demand**, which doesn't suspend people who are unassigned from the app or deleted.

### Troubleshooting

- **"Out of the box automatic provisioning is not supported"**: the app was made
  under **App registrations**. Create another one as in step 1.
- **"externalId must be the user's object ID"**: `externalId` is still mapped to
  `mailNickname`. Edit that row as in step 3, and save the mapping.

For other errors, see **Provisioning logs** in the app.

## Google Workspace

Google offers this as a beta, to some organizations only. You have it if your app
in step 2 has an **Autoprovisioning** section.

1. In the [Admin console](https://admin.google.com), as a super administrator,
   go to **Apps > Web and mobile apps** and add a custom SAML app. Ownscale
   doesn't use SAML, so the ACS URL and entity ID can be placeholders, such as
   `https://example.com`.
2. Turn the app on for the people who may use Ownscale, then choose
   **Configure auto-provisioning** under **Autoprovisioning**.
3. Enter the token as the access token and the SCIM URL as the endpoint URL.
4. Map these attributes. `externalId` isn't in Google's list: choose
   **Add mapping** and type it.

   | Google Directory attribute | App attribute |
   | --- | --- |
   | Basic Information > Username | `userName` |
   | Basic Information > Directory user ID | `externalId` |

   Other mappings are optional.
5. Under deprovisioning, choose to suspend the account in all three cases, within
   24 hours.
6. Test the connection with a made-up person, or someone who has never signed in
   to Ownscale. **Don't test with an existing member**: the test ends by deleting
   the person, which suspends them and logs out their devices. An admin can
   restore them on [Users](/console/users). The test fails with the organization's
   owner, who can't be deactivated.
7. Choose **Finish**, then set **Autoprovisioning** to **Active**.

If the test fails with `externalId is required`, check that `externalId` is mapped
from **Directory user ID**.

Google can take up to 24 hours to report that someone left. To suspend them
sooner, use [Users](/console/users).

## Groups

The groups your directory sends are listed under **Directory sync** on
[Invitations](/console/invitations). Use them in the
[access control policy](/console/access-control) by their name followed by your
company's domain:

```json
{
  "acls": [
    {
      "action": "accept",
      "src": ["group:Engineering@example.com"],
      "dst": ["tag:server:22"]
    }
  ]
}
```

Don't add them to `groups`: that section is for groups you manage in the policy,
whose names can't contain an `@`. Upper and lower case don't matter.

Rules follow the directory. Someone removed from a group there loses what its rules
allow, and so does someone who is suspended. If a group is renamed or deleted,
rules with its old name match nobody, and
[Access Control](/console/access-control) shows a warning until you change them.
It also warns if the policy's own `tests` no longer pass. Membership changes apply
either way.

## Limitations

- **Suspending someone in Okta doesn't suspend them here.** Okta reports only
  people who are deactivated or no longer assigned to the app. Entra also reports
  people whose sign-in is blocked, and Google those who are suspended.
- **People are matched by their ID in the directory, not by email address.** The
  console lists every member the directory doesn't cover.
- **People need to match your auto-join rule.** With Okta, that takes an email
  address at its domain. With Entra, any account of the same company matches,
  except guests. With Google, it takes a Workspace account at its domain. Someone
  who signs in with another one doesn't get the account the directory made for
  them. It's deleted, and they start as if it never existed.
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
- **Groups don't set roles.** Choose who is an admin on [Users](/console/users).
- **Groups with an `@` in their name, or inside another group, aren't supported.**
- **Disconnecting keeps members, and leavers stay suspended.** An admin can then
  restore them. Synced groups are deleted. Turning auto-join off, or transferring ownership to another company, disconnects the
  directory too.
