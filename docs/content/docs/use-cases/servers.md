---
title: Servers, containers and CI
weight: 70
---

Devices without a browser register with a **pre-auth key** instead of
signing in.

1. On [Pre-auth Keys](/console/pre-auth-keys), choose **Create pre-auth key**:
   - **Reusable** to register many devices with one key;
   - **Ephemeral** for short-lived devices, such as CI runners and
     containers: they're removed shortly after going offline;
   - **Tag only** with ACL tags, so the devices belong to the tags rather
     than to a user.
2. Register the device:

   ```sh
   tailscale up --login-server=https://<org>.<BASE_DOMAIN> --authkey=<key>
   ```

Servers' node keys expire after 180 days like any device's, and they then
need to sign in again. To avoid that, choose **Disable key expiry** in the
device's menu on **Devices**. Devices that sign in with a tag don't expire.

## GitHub Actions

The [Tailscale GitHub Action](https://github.com/tailscale/github-action)
connects a workflow's runner to your tailnet, so jobs can reach private
devices, for example to deploy to a server or run tests against a database.
It works with Ownscale when you pass a pre-auth key and your organization's
login server. The login server can be found on the
[User Settings](/console/user-settings) page.

1. Create a pre-auth key that is **Reusable**, so every run can use it, and
   **Ephemeral**, so runners are removed once the job ends. Choose **Tag
   only** with a tag such as `tag:ci`, and allow that tag what the job needs
   in the [access control policy](/console/access-control).
2. In the GitHub repository, add the key as an Actions secret named
   `OWNSCALE_AUTHKEY`.
3. Add the action to the workflow, with your login server in `args`:

   ```yaml
   jobs:
     deploy:
       runs-on: ubuntu-latest
       steps:
         - uses: tailscale/github-action@v4
           with:
             authkey: ${{ secrets.OWNSCALE_AUTHKEY }}
             args: --login-server=https://<org>.<BASE_DOMAIN>
         - run: ssh deploy@myserver ./deploy.sh
   ```

Use `authkey` only. The action's `oauth-client-id` and `oauth-secret` inputs
rely on Tailscale's own OAuth clients, which Ownscale doesn't have. Leave
`tags` unset as well: the key's tags already apply to the runner.
