# Recorded SCIM requests

What identity providers really send. `TestSCIMRecorded` replays each file in
order.

| File | Recorded | Session |
| --- | --- | --- |
| `google.json` | 2026-12-31 | first sync, app turned off for the person, turned on again, rename |
| `google_test_button.json` | 2026-12-31 | the Test button of Google's autoprovisioning, which deletes the person at the end |
| `okta.json` | 2026-12-31 | assign, rename, unassign, assign again, deactivate the person |
| `okta_owner.json` | 2026-12-31 | assign, rename and unassign the organization's owner, who was already listed |

`status` is what Ownscale answered. `wantUsers` (how many users a lookup finds)
and `wantActive` (the person's state after the request) are added for the test.
`{id}` stands for the member's ID, which differs in each replay.

## Recording

Use a made-up person. Requests are plain HTTP between Caddy and ownscale, so
record them on the server while changing the person in the provider:

```sh
br=br-$(docker network inspect ownscale_default -f '{{slice .Id 0 12}}')
tcpdump -i "$br" -U -s0 -w scim.pcap tcp port 8080
tshark -r scim.pcap -d tcp.port==8080,http -Y 'http.request.uri contains "/scim/v2"' -T json
```

The capture has session cookies and tokens of everybody using the server:
delete it afterwards.

Before committing, replace names, email addresses, domains, passwords and the
provider's IDs with made-up ones of the same format, and leave out
`Authorization`. Edit the bodies as text: encoding them again can lose what
makes the provider different.
