# Amazon EC2 (`aws`)

For people: [docs/aws.md](../../docs/aws.md) (setup, the IAM policy, what keeps it apart, what it costs). This page is
for contributors: what's in this folder ([providers/README.md](../README.md) says what every provider's folder holds).

**Status: Ubuntu instances tested live (once: us-east-2, `t4g.medium`); EC2 Mac hosts not yet.** What docs/aws.md lists
under "Not yet tested live" is tested only against a stand-in of EC2's API (`tests/test_aws.py`).

An hourly provider on `lib/cloud/vps.py`, with its own API facade and network layer: EC2's Query API, signed with
Signature Version 4 by Python's standard library (`ec2.py`; no SDK, no `aws` command), sent by `lib/provider_http.py`
to the region's own host.

| File | What |
|---|---|
| `adapter.py` | the API facade (`AWSAPI`: instances, the network and its gateways, each computer's security group, network ACL and subnet, the metadata service), the adapter (`AWS`: create, start, stop, delete, after the first boot, status, doctor, rates; its region for what lib/remote.py records: `REGIONAL_API`, `api_region`, `in_region`) |
| `ec2.py` | Signature Version 4, the Query API's form encoding, its XML answers read into plain values by expat (refused by its handlers at a document type or an entity) |
| `manifest.py` | its capabilities, sizes, regions, the guest operating systems it offers (`os`), credentials; `CLI`: one API host per region |
| `cli.sh` | `vm create --on aws` (size, region from `--region`, else `AWS_REGION`, else us-east-2; never a computer called `network` or `dedicated-host`; `--allocate-host` and `--mac-host` refused for an instance of its own), the billing words, what `vm delete` deletes; an EC2 Mac host for `--os macos` or `--mac-host` (`pv_aws_vm_mac_host check`, then `pick` once vm create's other checks pass, `end` for a host set up for a create that failed), and the host ended after its last VM, or what keeps billing said after `--forget` (`pv_aws_host_idle`) |
| `machost.py` | EC2 Mac hosts: pick one with room or set one up (a dedicated host allocated only with `--allocate-host`, at the person's own terminal, or reused; Amazon's macOS image on it; the setup over SSH; the metadata service off), end one, release dedicated hosts past their 24 hours (`sweep`) |
| `mac-host-setup.zsh` | the setup's steps, run on the EC2 Mac over SSH (sent on stdin; never run on the controlling Mac) |
| `remote.py` | its hooks into `lib/remote.py`: `mac-host`, the sweep before a command that asks EC2, the regions its hosts' records name (`regions_here`: `cloud status` and `cloud teardown` cover them), `cloud status`/`teardown`'s dedicated hosts (and `--forget` of an allocation that never showed, or of a host that isn't found), what a VM on an EC2 Mac host bills |
| `mint.py` | keys made on the Mac (`secrets mint aws-access-key`, docs/mint.md): an IAM user's access key with IAM's Query API (ListAccessKeys, CreateAccessKey, DeleteAccessKey), its own Signature Version 4 and expat reader (one file, the standard library only: the vault pins it whole), and the minting user's least-privilege policy (`POLICY`: those three actions on users under `/metacomputer-mint/`); it answers with an outcome (created, not created, unknown when a request went and no usable answer came back) and a fixed code, never the vendor's words |
| `settings.env`, `claims.tsv` | its settings; its doc-claims rows |

**Credentials**: `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` (an IAM user's, scoped by docs/aws.md's policy;
`AWS_SESSION_TOKEN` with a temporary key), from the environment only, never `~/.aws`. `AWS_REGION`: the region `cloud`
commands work in (`status` and `teardown` cover every other one recorded here too, and what's printed for a region names
it: `AWSAPI.cloud`). **What keeps it apart**, outside the guest: its own network ACL (every private range refused both
ways), its own security group (SSH in only; out everything or nothing), and its metadata service turned off at the
instance once its first boot has read its user-data. **Billing**: per second while it runs; stopped, its disk only.

## What it makes, and in what order

Per region, once: a VPC (10.79.0.0/16), its internet gateway and a route table of its own, tagged
`metacomputer=network`. Per computer, under the lock creates take: its security group first (journaled by id: what
comes after is found by its operation's tags), its network ACL and rules, its subnet (a /28) associated with both, then
the instance with the operation and its zone as its ClientToken (the next zone that offers the size, with a subnet and
network ACL of its own, when EC2 has no room in one: `launch_in_zones`). Every one is tagged `metacomputer=NAME` and `metacomputer-op=OP` in
the call that makes it. Teardown is the other way round, each step read by its id and tags first and done again safely.

## EC2 Mac hosts

macOS is a guest of its own in the manifest's `os` (its size, `mac-m4.metal`, its 24-hour minimum rental, its billing,
the host's gateway), and `CLI["mac_host_os"]` says its computers are VMs on a Mac host this provider makes: `vm create
--on aws --os macos` (or `--mac-host`) hands over to `pv_aws_vm_mac_host`, which asks `lib/remote.py mac-host pick`
(machost.py) for a host's name; the VM is then made there through item 19's host agent, as on any Mac host
(docs/hosts.md). The host's lifecycle is machost.py's: a dedicated host tagged `metacomputer=dedicated-host`, allocated
only with `--allocate-host` at the person's own terminal (EC2 bills it 24 hours at least), reused when one is free,
released only with nothing on it and past its 24 hours (the sweep before any command that asks EC2, in every region a
record here names, and `cloud teardown aws`), and never while a setup's claim on it (`metacomputer-claim`, adapter.py
`CLAIM_TAG`) is live. One that isn't found, nor anything else recorded for it (`known_here`), may be another account's:
nothing is ended or forgotten then. Its record is
`.run-hosts/NAME/remote.json` (with the setup's process while it runs: one cut off is ended by the next pick, sweep or
end; what got no answer stays unresolved there); its settings `config/hosts/NAME.env` with `HOST_PROVIDER=aws`.

## Tests

`python3 tests/test_aws.py` (a stand-in for EC2's API: no VM, no network). `python3 tests/test_cloud_adapters.py` runs
the contract every adapter passes against it, checks its manifest and that no shared code names it.

## What stays shared

The hub's guards, the vault, the handoff gate, the guest's own firewall, the transport and the secrets flow are the
framework's, not this folder's.
