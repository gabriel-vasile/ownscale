---
title: Security
weight: 65
---

Your devices encrypt their traffic to each other. The server that introduces
them is [open source](https://github.com/gabriel-vasile/ownscale), and you can
[run it yourself](/docs/self-hosting/). To tell us about a problem, see
[Report a vulnerability](#report-a-vulnerability).

## Security by design

### Devices encrypt their own traffic

Devices run the official Tailscale clients and talk to each other over
[WireGuard](https://www.wireguard.com). Each device generates its private key
and keeps it; the server only receives the public key.

### The server coordinates without carrying your traffic

Ownscale exchanges keys, policies and addresses between your devices. It knows
which devices exist and how they may connect, but traffic between them doesn't
pass through it. [Funnels](/docs/use-cases/funnels/) are the exception.

### Direct connections, with encrypted relays as a fallback

Devices connect to each other directly when they can. When a network doesn't
allow it, traffic goes through a [DERP relay](/docs/about/connectivity/),
which forwards it still encrypted and can't read it.

### One organization, one coordination server

Every organization gets its own [Headscale](https://headscale.net) instance
and database, so devices and policies aren't shared between organizations.

### Written in a memory-safe language

The Ownscale server is written in Go, which rules out many of the memory
errors behind serious vulnerabilities.

## Security features

- **Passkeys and single sign-on:** there are no Ownscale passwords to steal or
  reuse. Sign in with a passkey, OpenID Connect, Google, Microsoft or GitHub.
  Passkeys only work for accounts created with one, so someone disabled at
  their identity provider can't use a passkey to sign back in.
- **Control over who joins:** people need an invitation or
  [auto-join]({{< relref "/docs/use-cases/organizations.md#auto-join" >}}) for
  your company. [Directory sync]({{< relref "/docs/use-cases/directory-sync.md" >}})
  suspends the ones who leave it.
- **Access controls:** write [ACLs and grants](/console/access-control), and
  test them in the editor.
- **User roles:** owners and admins manage the organization; members manage
  their own devices.
- **Key expiry:** device keys expire after 180 days or when you expire them,
  and pre-auth keys have a lifetime and can be revoked.
- **Hardened web console:** HTTPS only with HSTS, a strict Content Security
  Policy, and session cookies that scripts and sibling subdomains can't
  touch.

## Privacy

We avoid collecting data. The ownscale.net instance asks for what it
needs to run your network, and no more. Most important, the data sent
between your devices is never visible to ownscale. That communication
happens always encrypted end-to-end. In most cases it is done through
a direct path between the devices and when that is not available, a
[DERP server](/docs/reference/terminology/#derp) relays encrypted,
unreadable data.

> [!TIP]
> **Use a passkey to share the least.** Signing up with a passkey takes only a
> username: no email address, no password, and no Google, Microsoft or GitHub
> account. The server stores your passkey's public key, never a secret that
> could be used to sign in as you. Add a second passkey in
> [User Settings](/console/user-settings) so that losing one device doesn't
> lock you out.

Running the service does involve metadata reaching the ownscale servers:

- **Your account:** your username or name, and when you last signed in. If you
  sign in through an identity provider, also the email address and picture
  URL it reports.
- **Your network:** your devices, their names and network addresses, and your
  settings, such as access controls, DNS and funnels.
- **Server logs:** requests to the server are logged, including the IP address
  they come from.

The documentation and the console load no analytics or third-party scripts.
You can delete your account in [User Settings](/console/user-settings), which
removes your devices and passkeys from the running service. Deleted data is
removed from backups within 30 days. This doesn't cover server logs.

Ownscale's login servers also tell Tailscale clients not to upload their logs
to Tailscale. If you [host your own](/docs/self-hosting/), your data stays on
your server and the services you connect it to.

## FAQ

{{% details title="Can the server read my traffic?" closed="true" %}}
Not the traffic between your devices: it is encrypted with keys that never
leave them. Funnel traffic is different, see below.
{{% /details %}}

{{% details title="Do I have to trust whoever runs the server?" closed="true" %}}
Yes. The coordination server tells your devices which public keys to trust, so
someone controlling it could add a device to your network or change your
access controls. Ownscale doesn't support Tailnet lock, which guards against
this. If that trust matters to you, [host your own](/docs/self-hosting/).
{{% /details %}}

{{% details title="Are funnels end-to-end encrypted?" closed="true" %}}
No. A funnel publishes a service to the internet, and its HTTPS connection
ends at the Ownscale server, which can see the requests and responses. From
there they travel to your device over WireGuard. Anyone with the address can
reach a funnel, so the service needs its own authentication.
{{% /details %}}

{{% details title="What does ownscale.net store about me?" closed="true" %}}
Your account, your devices and settings, and server logs that include IP
addresses. The [privacy section](#privacy) has the details.
{{% /details %}}

{{% details title="Which other services are involved?" closed="true" %}}
- Your identity provider, if you sign in through one.
- [DERP relays](/docs/about/connectivity/), Tailscale's by default. They see
  your devices' IP addresses, not the contents of their traffic. Owners and
  admins can choose other relays.
- Cloudflare's `1.1.1.1`, which new organizations list as a nameserver. It can
  be changed on the [DNS](/console/dns) page.
- Let's Encrypt, for certificates. Names of device certificates appear in
  public Certificate Transparency logs.
- The hosting providers the server runs on and backs up to.
- Grafana Cloud, which receives the server's metrics and logs, including IP
  addresses.
{{% /details %}}

{{% details title="Has Ownscale been audited or certified?" closed="true" %}}
No. Ownscale has had no third-party security audit and holds no certification
such as SOC 2. The code is open for anyone to review.
{{% /details %}}

## Report a vulnerability

Found a security problem? [Report it privately on
GitHub](https://github.com/gabriel-vasile/ownscale/security/advisories/new).
Please don't open a public issue.

- Report it as soon as you can, with the steps to reproduce it.
- Test only with your own accounts and devices, preferably on your own server.
- Give us time to fix it before you disclose it.

There is no bug bounty program.
