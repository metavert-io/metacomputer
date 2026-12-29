# Keys made on the Mac (`metacomputer secrets mint`)

> **Status: not yet run against the real vendors.** Each adapter has run only against a stand-in of its vendor's API
> on this Mac's loopback ([What's tested, and what isn't yet](#whats-tested-and-what-isnt-yet)). Treat a mint at AWS,
> Cloudflare or Fly.io as untested until a live run passes.

Some vendors have an API that creates keys. For those, metacomputer's vault makes the key itself, on this Mac, and
puts it straight into your stores: no browser, no VM, and nothing for an agent to see. An agent asks for one with
`metacomputer secrets mint KIND --for TARGET --as NS/NAME`; the vault checks your **mint rule**, has the vendor make the
key with an **admin credential** you stored once, and sends the key to the **destinations** you defined (your key store
first). What the agent gets back is the name, the vendor's id for the key, a fingerprint, its length and its expiry.

Where a vendor has no adapter here, or no rule covers what's needed, keys a site makes go through
[capture](../SECURITY.md#keys-a-site-makes-capture) instead. The design and its threat model: SECURITY.md, "Keys made
on the Mac (mint)".

## The kinds

`metacomputer secrets mint --kinds` lists what this checkout can make. Each kind's adapter lives in its provider's
folder (`providers/<name>/mint.py`).

| Kind | What it makes | `--for` | Expires at the vendor |
| --- | --- | --- | --- |
| `aws-access-key` | an IAM user's access key (the secret, and its ID with `--id-as`) | an IAM user's name | no: the record says when it's due for rotation |
| `cloudflare-token` | an API token from a permission template you wrote | a template's name | yes |
| `fly-deploy-token` | a Fly.io deploy token for one app | the app's name | yes |

## Setting one up (your own terminal)

1. **A destination**, if you don't have one yet: where keys go, the same as for captures. For your key store's command:
   ```
   metacomputer secrets dest add keys --run /absolute/path/to/your-key-store-tool --arg set --arg '{name}' \
     --stdin value --check-arg check --check-arg '{name}'
   ```
   (`--check-arg` lets the vault ask whether a name exists, so a rule for new names only can keep its word. For
   rotations the tool must accept a replacement: give it the flag it needs, like `--arg=--force`.)
2. **The kind and its admin credential:** `metacomputer secrets mint setup KIND` (plus `--setting NAME=VALUE` or
   `--template NAME=FILE` where the kind takes them). It pins the adapter (its path and SHA-256) and the Python that
   runs it, asks for the vault passphrase, then for each part of the admin credential, typed hidden (a long token, over
   a terminal's 1,024-byte line, is read whole). The credential stays inside the vault and goes only to that adapter.
   The Python must be one only root can change: Apple's Command Line Tools' (`xcode-select --install` if you don't have
   them), which `mint setup` uses; Homebrew's, writable by your account, is refused, and so are a link of yours to
   another one and macOS's own `/usr/bin/python3`, which only starts another. After an update that changes an adapter,
   or one that gives the Command Line Tools another Python, mints are refused until you run it again with `--replace
   --keep-credential`. Setting a kind up again with another credential or settings keeps the earlier ones, inside the
   vault, for the keys made with them, so those are still rotated or revoked with what made them.
3. **A mint rule:**
   ```
   metacomputer secrets rule add mint --kind KIND --targets 'PATTERN' --names 'myapp/PATTERN' --to keys \
     [--rotate] [--lifetime 90d] [--project DIR] [--expires 90d]
   ```
   Touch ID (or `--passphrase`). `--targets` and `--names` take `*` and `?`. `--rotate` lets an agent replace a key it
   made before (the old key is deleted at the vendor once every destination has the new one). `--lifetime` is how long
   each key lasts where the vendor supports an expiry (90 days unless you say otherwise; 1 hour to 365 days); where it
   doesn't, it's when the key is due for rotation. `--project` limits it to agent sessions working in that folder.

`metacomputer secrets mint --rules` shows the kinds set up (never a credential), the rules, and every key minted
(names, ids, fingerprints, where it went, when it expires or is due). In your own terminal:
- `metacomputer secrets mint revoke NS/NAME` deletes one at the vendor and names the destinations that still hold it, or
  may (one that couldn't delete everything says what's done and what's left: run it again);
- `metacomputer secrets mint resolve NS/NAME`: when a mint got no usable answer from the vendor (a timeout, a cut
  connection), a key may exist there that the vault can't name, so the name can't be minted again until you've looked
  at the vendor (`mint --rules` says what for and when, and `secrets status` that there is one; delete any such key there)
  and run this. Nothing else ends it: after a revoke it stays listed (a rotation cut off before the answer was recorded
  gets the key it was replacing back, with its destinations). It also gives up a rotation that a destination hasn't
  taken: the new key is deleted at the vendor and the earlier one stays (`mint revoke` would end both). A destination that
  has the new key, or may, is named: put the earlier key back there, or rotate again once that store works;
- `metacomputer secrets mint retry NS/NAME` finishes a delivery or a rotation's old-key delete when no rule covers it any
  more (an agent's retry needs a rule, as a mint does);
- `metacomputer secrets rule remove ID` removes a mint rule (only you can);
- `metacomputer secrets mint remove KIND` takes a kind and its credential out of the vault, once no key made with it is
  still live.

Outside every rule a mint is refused, unless you set `metacomputer secrets capture-policy --outside-rules ask` (one
setting for captures and mints): then it asks you once, at your unlock terminal. A rotation is never asked: it needs a
rule with `--rotate`, and it replaces only the key the vault minted under that name, for the same target, into the same
destinations.

Stopping `mint` (Ctrl-C) before the vendor is asked makes no key, and takes the question away. After that the mint goes on
to its end: the command waits up to 40 seconds for what became of it, and `mint --rules` says it too.

## AWS: IAM access keys

**The least-privilege admin credential** is an IAM user of its own whose only permission is to make, list and delete
access keys for users under one path, `/metacomputer-mint/`. It can't make a key for itself (it isn't under that path),
for any other user, or do anything else in IAM. Its policy (`providers/aws/mint.py` POLICY), with your account's ID:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Sid": "MintAccessKeysForUsersUnderOnePath",
    "Effect": "Allow",
    "Action": ["iam:CreateAccessKey", "iam:ListAccessKeys", "iam:DeleteAccessKey"],
    "Resource": "arn:aws:iam::ACCOUNT_ID:user/metacomputer-mint/*"
  }]
}
```

Only `iam:CreateAccessKey`, `iam:ListAccessKeys` and `iam:DeleteAccessKey`, on users under that path. Steps, with the
AWS CLI signed in as an administrator (or the same in the IAM console):

1. `aws iam create-user --user-name metacomputer-minter` (no path: it isn't one of the users it mints for).
2. Save the policy above as `mint-policy.json` with your account's ID, then
   `aws iam put-user-policy --user-name metacomputer-minter --policy-name mint-access-keys --policy-document file://mint-policy.json`.
3. Each user an agent may make keys for goes under the path, with its own permissions:
   `aws iam create-user --user-name ci-deploy --path /metacomputer-mint/`.
4. Make the minting user's access key in the IAM console (Users, metacomputer-minter, Security credentials, Create
   access key) and type its two parts into `metacomputer secrets mint setup aws-access-key` as it asks (never into a
   chat or a file).
5. `metacomputer secrets rule add mint --kind aws-access-key --targets 'ci-*' --names 'myapp/AWS_*' --to keys`.

An agent then runs `metacomputer secrets mint aws-access-key --for ci-deploy --as myapp/AWS_SECRET_ACCESS_KEY --id-as
myapp/AWS_ACCESS_KEY_ID`. IAM allows two keys per user, so a rotation has room for the new key before the old one goes.
IAM access keys don't expire; `mint --rules` marks one past its rule's lifetime as due.

API: [CreateAccessKey](https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreateAccessKey.html),
[ListAccessKeys](https://docs.aws.amazon.com/IAM/latest/APIReference/API_ListAccessKeys.html),
[DeleteAccessKey](https://docs.aws.amazon.com/IAM/latest/APIReference/API_DeleteAccessKey.html), signed with
[Signature Version 4](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-create-signed-request.html).

## Cloudflare: API tokens from your templates

A template says what a token may do, in Cloudflare's own terms: its `policies` (and optionally a `condition`), as
Cloudflare's [token API](https://developers.cloudflare.com/api/resources/user/subresources/tokens/methods/create/) takes
them. The vault adds only a name and the expiry. For example, `dns.json`:

```json
{"policies": [{"effect": "allow",
               "resources": {"com.cloudflare.api.account.zone.ZONE_ID": "*"},
               "permission_groups": [{"id": "PERMISSION_GROUP_ID", "name": "DNS Write"}]}]}
```

`metacomputer secrets mint setup cloudflare-token --template dns=dns.json` (repeat `--template` for more; add
`--setting account_id=ACCOUNT_ID` for account-owned tokens instead of your user's). An agent names a template
(`--for dns`), never a permission.

**The admin credential can't be narrowed to "only these tokens".** Cloudflare has no permission that creates limited
tokens only: a token with "User > API Tokens > Edit" (its "Create additional tokens" template) can make a token with
anything its user may do, and one with "Account > Account API Tokens > Edit" anything in the account
([creating tokens through the API](https://developers.cloudflare.com/fundamentals/api/how-to/create-via-api/)). Narrow
it the ways Cloudflare offers:
- make it a token of a **member with only the roles the minted tokens need** (a user-owned token can't do more than
  its user can), not yours;
- give it an **IP condition** (this Mac's address) and an **expiry** of its own;
- give it no other permission.

Deleting: [DELETE /user/tokens/ID](https://developers.cloudflare.com/api/resources/user/subresources/tokens/methods/delete/)
or [the account's](https://developers.cloudflare.com/api/resources/accounts/subresources/tokens/methods/delete/).

## Fly.io: deploy tokens

A deploy token can manage and deploy one app and nothing else ([Fly.io's tokens](https://fly.io/docs/security/tokens/)).
The adapter makes one the way `fly tokens create deploy` does: Fly's GraphQL API (`createLimitedAccessToken`, profile
`deploy`, that app, an expiry), and revokes it as `fly tokens revoke` does (`deleteLimitedAccessToken`). Fly documents
these through flyctl, not as a stable API: the adapter follows flyctl's and fly-go's public source, and a change on
Fly's side shows as a refusal.

**The admin credential can't be narrowed to "only deploy tokens".** The narrowest Fly token that can make deploy tokens
is an organization's, which manages every app in it. So:
- keep the apps an agent may deploy in an **organization of their own**;
- make the admin token for that organization with an expiry: `fly tokens create org -o ORG --expiry 2160h`, and type it
  into `metacomputer secrets mint setup fly-deploy-token --setting org=ORG` as it asks (with `org`, a token is made
  only for an app in that organization).

## Fewer long-lived keys

Minting makes long-lived keys safer to handle; not having them is safer still. Where a vendor offers short-lived
credentials, prefer them:
- **Cloud access:** AWS IAM Identity Center (SSO) or IAM Roles Anywhere on your own machines, workload identity on
  Google Cloud and Azure: credentials that expire in hours, issued at sign-in.
- **GitHub:** a GitHub App (installation tokens last an hour) instead of a personal access token; fine-grained tokens
  with an expiry where a token is needed.
- **CI and deploy platforms:** OIDC from GitHub Actions (or Fly.io's own OIDC tokens) to the cloud, so the pipeline
  holds no cloud key at all.
- **SaaS to SaaS** (a webhook secret one console makes and another needs): capture it into the vault, then fill it into
  the other console, so it goes from one to the other without leaving the vault ("Capture, then fill" in the skill's
  SECRETS.md).

## What's tested, and what isn't yet

`tests/test_secret_mint.py` checks each adapter's requests against its vendor's documented shape (AWS's published
Signature Version 4 example among them) and the whole flow through a test build of the vault against stand-ins of the
three APIs on this Mac's loopback. None of the three has been run against the real vendor yet.
