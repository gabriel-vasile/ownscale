---
title: Node types
weight: 25
---

Most devices are ordinary Tailscale clients. The ones below have a special
role, and the console's **Devices** page marks most of them with a badge. A
device can be more than one kind.

### Exit node

A device that other devices can send all of their internet traffic through.
It shows **Exit node · awaiting approval** until an admin approves it from
the device's **Edit route settings**, and **Exit node** after that. Each
device still chooses whether to use it.
See [Use an exit node]({{< relref "/docs/use-cases/exit-node.md" >}}).

### Subnet router

A device that advertises routes to a network that can't run the Tailscale
client itself, such as a home or office LAN. It shows **Subnet router ·
awaiting approval** while any of its routes waits for an admin to approve it
from **Edit route settings**, and **Subnet router** once all are approved.
The routes are listed on the device's page under **Subnets and routing**.
See [Home network]({{< relref "/docs/use-cases/home-network.md" >}}) and
[Site-to-site]({{< relref "/docs/use-cases/site-to-site.md" >}}).

### SSH node

The node your browser registers when you open **SSH** from a device's menu.
The browser runs a Tailscale client for the session and joins the tailnet as
you, so it's named `<your user>-console-ssh` and owned by you. The `ssh`
rules of the access control policy decide where it may connect.

It's registered with a single-use, ephemeral auth key that expires after
three minutes and is never stored. The node is deleted when the session
ends, or about two minutes after the browser goes away without ending it.
You don't need to remove it yourself.
See [SSH into devices]({{< relref "/docs/use-cases/ssh.md#from-the-browser" >}}).

### Agent

When a funnel is created, Ownscale creates an `ownscale-agent` Headscale
user and an `ownscale-agent` device, marked as internal resources. The
device is a Tailscale client embedded in the Ownscale server that forwards
funnel traffic into your tailnet. Removing it deletes all of the
organization's funnel routes.
See [Funnels]({{< relref "/docs/use-cases/funnels.md" >}}).

### Ephemeral device

A device registered with an ephemeral auth key. It's deleted automatically
once it logs out or has been offline for 120 seconds, which suits CI jobs and
short-lived containers. SSH nodes are ephemeral too, so they show both badges.
[Tailscale docs](https://tailscale.com/docs/features/ephemeral-nodes)

### Tagged device

A device with tags such as `tag:server`, shown as outlined badges. Tags give
it an identity separate from the user who added it, policies can target
them, and tagged devices never expire.
[Tailscale docs](https://tailscale.com/docs/features/tags)

### Expired and No expiry

**Expired** means the device's node key has expired and it must log in
again; see [the FAQ]({{< relref "/docs/faqs.md#why-does-a-device-show-expired" >}}).
**No expiry** means key expiry is disabled for the device, with its
**Disable key expiry** action or because it is tagged.
