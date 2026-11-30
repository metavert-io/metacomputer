# Amazon EC2 (`aws`)

For people: [docs/aws.md](../../docs/aws.md) (setup, the IAM policy, what keeps it apart, what it costs). This page is
for contributors: what's in this folder ([providers/README.md](../README.md) says what every provider's folder holds).

**Status: built and tested against a stand-in of EC2's API (`tests/test_aws.py`); not yet tested live.** It stays
marked so in docs/aws.md until a live run passes.

An hourly provider on `lib/cloud/vps.py`, with its own API facade and network layer: EC2's Query API, signed with
Signature Version 4 by Python's standard library (`ec2.py`; no SDK, no `aws` command), sent by `lib/provider_http.py`
to the region's own host.

| File | What |
|---|---|
| `adapter.py` | the API facade (`AWSAPI`: instances, the network and its gateways, each computer's security group, network ACL and subnet, the metadata service), the adapter (`AWS`: create, start, stop, delete, after the first boot, status, doctor, rates; its region for what lib/remote.py records: `REGIONAL_API`, `api_region`, `in_region`) |
| `ec2.py` | Signature Version 4, the Query API's form encoding, its XML answers read into plain values by expat (refused by its handlers at a document type or an entity) |
| `manifest.py` | its capabilities, sizes, regions, the guest operating systems it offers (`os`), credentials; `CLI`: one API host per region |
| `cli.sh` | `vm create --on aws` (size, region from `--region`, else `AWS_REGION`, else us-east-2; never a computer called `network`), the billing words, what `vm delete` deletes |
| `settings.env`, `claims.tsv` | its settings; its doc-claims rows |

**Credentials**: `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` (an IAM user's, scoped by docs/aws.md's policy;
`AWS_SESSION_TOKEN` with a temporary key), from the environment only, never `~/.aws`. `AWS_REGION`: the region `cloud`
commands look in. **What keeps it apart**, outside the guest: its own network ACL (every private range refused both
ways), its own security group (SSH in only; out everything or nothing), and its metadata service turned off at the
instance once its first boot has read its user-data. **Billing**: per second while it runs; stopped, its disk only.

## What it makes, and in what order

Per region, once: a VPC (10.79.0.0/16), its internet gateway and a route table of its own, tagged
`metacomputer=network`. Per computer, under the lock creates take: its security group first (journaled by id: what
comes after is found by its operation's tags), its network ACL and rules, its subnet (a /28) associated with both, then
the instance with the operation as its ClientToken. Every one is tagged `metacomputer=NAME` and `metacomputer-op=OP` in
the call that makes it. Teardown is the other way round, each step read by its id and tags first and done again safely.

## The seam for EC2 Mac (plan item 24)

macOS on an EC2 Mac dedicated host is a guest of its own in the manifest's `os` (with its sizes, its 24-hour minimum
rental and its billing), and the host's lifecycle (allocate, release once its 24 hours are over) its own steps here;
`vm create --on aws --os macos` refuses until then, naming the places that offer macOS computers.

## Tests

`python3 tests/test_aws.py` (a stand-in for EC2's API: no VM, no network). `python3 tests/test_cloud_adapters.py` runs
the contract every adapter passes against it, checks its manifest and that no shared code names it.

## What stays shared

The hub's guards, the vault, the handoff gate, the guest's own firewall, the transport and the secrets flow are the
framework's, not this folder's.
