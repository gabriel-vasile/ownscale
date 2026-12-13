<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/static/logo-dark.svg">
    <img src="docs/static/logo.svg" alt="Ownscale logo" width="96">
  </picture>
</p>

<h1 align="center">Ownscale</h1>

<p align="center">
  A self-hosted coordination server and web console for Tailscale clients.<br>
  Many tailnets, one server.
</p>

<p align="center">
  <a href="https://github.com/gabriel-vasile/ownscale/actions/workflows/ci.yml"><img src="https://github.com/gabriel-vasile/ownscale/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-BSD--3--Clause-blue" alt="License: BSD-3-Clause"></a>
</p>

<p align="center">
  <a href="https://ownscale.net/docs/">User documentation</a> ·
  <a href="https://ownscale.net/docs/self-hosting/installation/">Self-host</a> ·
  <a href="https://ownscale.net">Try it on ownscale.net</a>
</p>

---

## What is Ownscale?

Ownscale is built on [Headscale](https://github.com/juanfont/headscale)
and adds what you need to run it for more people:

- **Many tailnets, one server:** Each organization gets its own tailnet,
  backed by its own Headscale instance, login server and subdomain.
  Organizations are isolated from each other.
- **Web console:** Manage devices, users, invitations, access control, DNS,
  pre-auth keys and funnels from the browser.
- **Single sign-on and passkeys:** Sign in with any OpenID Connect provider,
  Google, Microsoft, GitHub, or a passkey.
- **Funnels:** Expose a service running on a device in your tailnet to the
  public internet.
- **Continuous backups:** Every database is replicated with
  [Litestream](https://litestream.io) to S3, Azure Blob Storage or a local
  path.
- **Tailscale features:** MagicDNS, split DNS, subnet routers, exit nodes,
  tags, ACLs and grants, Tailscale SSH, Taildrop and HTTPS certificates.

Your devices use the official Tailscale clients on Linux, macOS, Windows,
Android and iOS. Only the login server changes.

## Design goal

Ownscale shares Headscale's goal of an open-source alternative to Tailscale's
control server, and adds a way for self-hosters to run several tailnets from
the same backend and manage them through a web UI.

Ownscale implements a smaller list of features than Tailscale.
Bug fixes and stable operation are prioritised before porting
new Tailscale features. See [Limitations](https://ownscale.net/docs/reference/limitations/)
for what differs from Tailscale and from a standalone Headscale.

## Contributing

The development tools (Go, Node.js, Hugo, sqlc, golangci-lint, the Docker
client…) are pinned in [`flake.nix`](flake.nix). With
[Nix](https://nixos.org) installed, enter the dev shell with:

```sh
nix develop
```

From the nix shell, run `make help` to list the targets. The usual loop is:

```sh
make build                       # frontend, docs and Go binaries
go test ./...                    # unit tests
make dev-up BUILD=1 DETACH=1     # dev stack at ownscale.test
make e2e                         # end-to-end suites, see e2e/README.md
```

Conventions for contributors and AI agents are in [AGENTS.md](AGENTS.md).
Bug reports and pull requests are welcome.

## License

[BSD 3-Clause](LICENSE).
