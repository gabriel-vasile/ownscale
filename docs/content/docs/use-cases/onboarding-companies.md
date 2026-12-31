---
title: Before onboarding a company
weight: 85
---

Check these before a company starts using
[auto-join]({{< relref "organizations.md#auto-join" >}}) or
[directory sync]({{< relref "directory-sync.md" >}}). The most important one is
whether its people have email addresses at more than one domain.

## Checklist

1. **Which login does the company use?** It decides how people are matched, see
   [below](#companies-with-several-domains). Okta takes one of the server's two
   [SSO providers]({{< relref "/docs/self-hosting/requirements.md#login-providers" >}}).
2. **Which domains do its people sign in with?** Ask for all of them, including
   those of subsidiaries, other countries and acquired companies.
3. **Who will own the organization?** Auto-join works for the owner's company, so
   the owner must sign in with a company account. With Okta, choose someone at
   the domain most people use.
4. **Does anyone already have an account?** Someone who already belongs to another
   organization isn't added to this one until they delete that account.
5. **With Okta, are email addresses marked as verified?** Auto-join needs the
   `email_verified` claim to be `true`.
6. **With Microsoft, can people approve new apps?** If not, they see **Need admin
   approval** until an administrator of their tenant approves Ownscale.
7. **Are there guests or contractors?** Microsoft guest accounts and personal
   accounts never match. Invite them instead.

Then try it with one person from each domain before you tell everyone.

## Companies with several domains

Take a company whose owner signs in as `bob@acme.com`, and which turned on
auto-join. Ana works there too, but signs in as `ana@acme.de`:

| Login | Does Ana match? | Why |
| --- | --- | --- |
| Okta | No | Ownscale sees only the domain of her email address, and nothing that connects it to `acme.com`. |
| Microsoft | Yes | Microsoft tells Ownscale which tenant each person belongs to, and both are in the same one. |

### Okta

People at a domain other than the owner's aren't recognized as colleagues:

- **With auto-join**, Ana isn't offered the company's organization. She gets one
  of her own.
- **With directory sync**, Okta creates an account for Ana, but it's deleted when
  she first signs in, because her login doesn't prove she's at `acme.com`. She
  gets an organization of her own, and Okta can't suspend her in the company's.

The check is there because a directory can list anyone. Without it, one company
could claim another company's people.

To bring in people at other domains, in this order:

1. [Invite]({{< relref "organizations.md" >}}) them, and have them sign in through
   the invitation.
2. Only then assign them to the Ownscale app in Okta. Directory sync keeps the
   account they already have, and can suspend it when they leave.

If most people are at other domains, this has to be done for each of them, so
plan for it before you start.

### Microsoft

When someone signs in with a work or school account, Microsoft tells Ownscale the
ID of their company's tenant. Ana's is the same as Bob's, so she matches the rule
he turned on, for both auto-join and directory sync.

This also covers people who sign in with an `onmicrosoft.com` address. Three
things to know:

- **The whole company matches**, including subsidiaries that share its Microsoft
  tenant. An admin still approves each person, unless the directory lists them.
- **Subsidiaries with a Microsoft tenant of their own don't match.** Invite their
  people, or give them their own organization.
- **Only one organization per tenant can use auto-join.** For more, have people
  join the others through invitations.

### Google Workspace

Google tells Ownscale one domain for each person, not all the domains of the
company. If the company has secondary domains, try someone from each. Invite the
people who aren't offered the organization.

[Directory sync]({{< relref "directory-sync.md#google-workspace" >}}) needs a
Google beta that not every company has. Before you promise it, ask their
administrator to check that a custom SAML app has an **Autoprovisioning** section
in the Admin console.
