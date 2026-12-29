# Amazon EC2 (`--on aws`)

> **Status: Ubuntu instances tested live; EC2 Mac hosts not yet.** An Ubuntu computer passed a live run on 2026-12-01
> (us-east-2, `t4g.medium`): [Tested live](#tested-live). EC2 Mac hosts, and the other parts listed under
> [Not yet tested live](#not-yet-tested-live), are checked only against a stand-in of EC2's API (`tests/test_aws.py`:
> no network). Treat those as untested until a live run passes.

An Ubuntu 24.04 computer in your own AWS account, Graviton (arm64) or x86, made, started, stopped and deleted by
metacomputer through EC2's API, and reached over SSH only, as the other hourly providers' are
([docs/remote.md](remote.md)): the same desktop, the same Cua Driver, the same accounts, and your Mac stays the
controller. What's different is what keeps it apart: a network ACL on its own subnet refuses every private range,
its own security group lets in SSH only, and its instance metadata service is turned off from outside after its first
boot.

```bash
secret exec metacomputer-cloud/AWS_ACCESS_KEY_ID metacomputer-cloud/AWS_SECRET_ACCESS_KEY -- \
  metacomputer vm create ec1 --on aws [--size t4g.medium] [--region us-east-2] [--egress internet|off] [--idle-stop 15]
```

macOS computers there are VMs on an EC2 Mac dedicated host that metacomputer rents in your account and sets up as a
[Mac host you control](hosts.md), up to 2 VMs on each (macOS or Ubuntu): [macOS: an EC2 Mac host](#macos-an-ec2-mac-host).
A dedicated host is billed for 24 hours at least, so `vm create` says what it costs and allocates one only with
`--allocate-host`.

## Credentials

An IAM user's access key, from the environment of the command that needs it (`vm create`, `build`, `start`, `stop`,
`status`'s provider line, `vm delete`, `cloud ... aws`), handed over by your secrets manager for that one command:
nothing writes it to disk, puts it on a command line or prints it, and only `lib/remote.py` (the one program that talks
to EC2) gets it. metacomputer never reads `~/.aws`, a profile or a credentials file.

An access key doesn't say which account it's for, and another account's gets the same "not found" from EC2 for a computer
of yours. So an instance that isn't found is gone only while its security group or its network is still found with the
same key, or EC2 still shows the instance as ended, or your Mac saw it end; otherwise nothing is changed ([gone, or only
not found](remote.md#gone-or-only-not-found)). EC2's answer to the launch gives the account's number, which the
computer's record keeps, so what you're told then can name it.

| Variable | What |
|---|---|
| `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` | the IAM user's access key (the policy below) |
| `AWS_SESSION_TOKEN` | only with a temporary key |
| `AWS_REGION` | the region `cloud ... aws` works in, and `vm create`'s default region; us-east-2 otherwise. `cloud status aws` and `cloud teardown aws` cover every other region something recorded on your Mac was made in too, and say which each thing is in. A computer is made in its `REGION` setting's region, and every later command for it works in the one it was made in, which its record keeps |

The secret key is never sent anywhere: each request is signed with it (Signature Version 4, Python's standard library:
no SDK, no `aws` command), and the requests go only to the region's own API address, `ec2.REGION.amazonaws.com`,
over HTTPS, never following a redirect. What EC2 says in an error is printed only scrubbed: the access key's ID, the
secret, the session token and anything credential-shaped removed.

### A least-privilege policy

Give metacomputer an IAM user of its own with only this policy (for us-east-2; for another region, change the region
in it). It may read EC2 in that region, make only resources tagged `metacomputer` (tags it can set only while making
them), launch only Canonical's images into its own subnets and groups, and change or delete only what carries the
`metacomputer` tag. One action is narrowed by tag on only one of the two resources AWS checks it against. Giving a new
subnet its own network ACL (`ReplaceNetworkAclAssociation`) is authorized on the subnet and on the network ACL it still
points at. The subnet must carry the `metacomputer` tag; the ACL is the VPC's default one, which AWS makes untagged, so
that side can't be narrowed. It takes two statements, because a condition applies to every resource in its statement.
An AWS account with nothing else in that region (or one of its own, in an AWS organization) is the strongest separation.

For macOS on an EC2 Mac host, six more things in the policy below: `DescribeHosts` among the reads;
`AllocateHosts` only of a `mac-m4.metal` host tagged `metacomputer=dedicated-host` as it's allocated
(**AllocateTaggedMacHostsOnly**, and `AllocateHosts` among the creates that may tag); `CreateTags` of one tag alone,
`metacomputer-claim`, and only on a dedicated host already tagged `metacomputer=dedicated-host`
(**ClaimItsOwnDedicatedHosts**: how a setup claims a free host before it launches on it, so no other setup or sweep, on
any Mac, takes or releases it meanwhile; it can't make anything metacomputer's or change its other tags);
`ReleaseHosts` only on what carries the tag (**ChangeAndDeleteOnlyWhatItMade**); and Amazon's own images
(**LaunchAmazonImages**: `ec2:Owner` `amazon`, the
owner alias AWS documents for that condition key, which is how its macOS images are published: the Service
Authorization Reference for Amazon EC2 gives `ec2:Owner` as "amazon, aws-marketplace, or an AWS account ID", and AWS's
example policies test `"ec2:Owner": "amazon"`, https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ExamplePolicies_EC2.html;
AWS publishes no numeric owner id for its macOS images, read 2026-11-30). IAM can't narrow an
image by its name, so that statement allows any public image Amazon owns; the code launches only macOS ones
(`amzn-ec2-macos-*-arm64`, architecture `arm64_mac`, read by owner `amazon` and checked again in the answer). Placing an
instance on a dedicated host needs no statement of its own: RunInstances isn't authorized on the host resource. Leave
those six out if you don't want macOS there: nothing else uses them, and `cloud status aws` and `cloud teardown aws`
say they couldn't list dedicated hosts and go on without them.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "Read",
      "Effect": "Allow",
      "Action": [
        "ec2:DescribeAvailabilityZones",
        "ec2:DescribeInstanceTypeOfferings",
        "ec2:DescribeImages",
        "ec2:DescribeInstances",
        "ec2:DescribeVpcs",
        "ec2:DescribeSubnets",
        "ec2:DescribeSecurityGroups",
        "ec2:DescribeNetworkAcls",
        "ec2:DescribeInternetGateways",
        "ec2:DescribeRouteTables",
        "ec2:DescribeAddresses",
        "ec2:DescribeKeyPairs",
        "ec2:DescribeVolumes",
        "ec2:DescribeHosts"
      ],
      "Resource": "*",
      "Condition": {
        "StringEquals": {
          "aws:RequestedRegion": "us-east-2"
        }
      }
    },
    {
      "Sid": "MakeTheNetwork",
      "Effect": "Allow",
      "Action": [
        "ec2:CreateVpc",
        "ec2:CreateInternetGateway"
      ],
      "Resource": [
        "arn:aws:ec2:us-east-2:*:vpc/*",
        "arn:aws:ec2:us-east-2:*:internet-gateway/*"
      ],
      "Condition": {
        "StringEquals": {
          "aws:RequestTag/metacomputer": "network"
        }
      }
    },
    {
      "Sid": "MakeTaggedParts",
      "Effect": "Allow",
      "Action": [
        "ec2:CreateSecurityGroup",
        "ec2:CreateNetworkAcl",
        "ec2:CreateSubnet",
        "ec2:CreateRouteTable"
      ],
      "Resource": [
        "arn:aws:ec2:us-east-2:*:security-group/*",
        "arn:aws:ec2:us-east-2:*:network-acl/*",
        "arn:aws:ec2:us-east-2:*:subnet/*",
        "arn:aws:ec2:us-east-2:*:route-table/*"
      ],
      "Condition": {
        "Null": {
          "aws:RequestTag/metacomputer": "false"
        }
      }
    },
    {
      "Sid": "OnlyInMetacomputersNetwork",
      "Effect": "Allow",
      "Action": [
        "ec2:CreateSecurityGroup",
        "ec2:CreateNetworkAcl",
        "ec2:CreateSubnet",
        "ec2:CreateRouteTable"
      ],
      "Resource": "arn:aws:ec2:us-east-2:*:vpc/*",
      "Condition": {
        "StringEquals": {
          "aws:ResourceTag/metacomputer": "network"
        }
      }
    },
    {
      "Sid": "TagOnlyWhileMaking",
      "Effect": "Allow",
      "Action": "ec2:CreateTags",
      "Resource": "arn:aws:ec2:us-east-2:*:*/*",
      "Condition": {
        "StringEquals": {
          "ec2:CreateAction": [
            "CreateVpc",
            "CreateInternetGateway",
            "CreateSecurityGroup",
            "CreateNetworkAcl",
            "CreateSubnet",
            "CreateRouteTable",
            "RunInstances",
            "AllocateHosts"
          ]
        }
      }
    },
    {
      "Sid": "AllocateTaggedMacHostsOnly",
      "Effect": "Allow",
      "Action": "ec2:AllocateHosts",
      "Resource": "arn:aws:ec2:us-east-2:*:dedicated-host/*",
      "Condition": {
        "StringEquals": {
          "aws:RequestTag/metacomputer": "dedicated-host",
          "ec2:InstanceType": "mac-m4.metal"
        }
      }
    },
    {
      "Sid": "ClaimItsOwnDedicatedHosts",
      "Effect": "Allow",
      "Action": "ec2:CreateTags",
      "Resource": "arn:aws:ec2:us-east-2:*:dedicated-host/*",
      "Condition": {
        "StringEquals": {
          "aws:ResourceTag/metacomputer": "dedicated-host"
        },
        "ForAllValues:StringEquals": {
          "aws:TagKeys": [
            "metacomputer-claim"
          ]
        }
      }
    },
    {
      "Sid": "LaunchTagged",
      "Effect": "Allow",
      "Action": "ec2:RunInstances",
      "Resource": [
        "arn:aws:ec2:us-east-2:*:instance/*",
        "arn:aws:ec2:us-east-2:*:volume/*",
        "arn:aws:ec2:us-east-2:*:network-interface/*"
      ],
      "Condition": {
        "Null": {
          "aws:RequestTag/metacomputer": "false"
        }
      }
    },
    {
      "Sid": "LaunchIntoItsOwnSubnetAndGroup",
      "Effect": "Allow",
      "Action": "ec2:RunInstances",
      "Resource": [
        "arn:aws:ec2:us-east-2:*:subnet/*",
        "arn:aws:ec2:us-east-2:*:security-group/*"
      ],
      "Condition": {
        "Null": {
          "aws:ResourceTag/metacomputer": "false"
        }
      }
    },
    {
      "Sid": "LaunchCanonicalImagesOnly",
      "Effect": "Allow",
      "Action": "ec2:RunInstances",
      "Resource": "arn:aws:ec2:us-east-2::image/*",
      "Condition": {
        "StringEquals": {
          "ec2:Owner": "099720109477"
        }
      }
    },
    {
      "Sid": "LaunchAmazonImages",
      "Effect": "Allow",
      "Action": "ec2:RunInstances",
      "Resource": "arn:aws:ec2:us-east-2::image/*",
      "Condition": {
        "StringEquals": {
          "ec2:Owner": "amazon"
        }
      }
    },
    {
      "Sid": "ChangeAndDeleteOnlyWhatItMade",
      "Effect": "Allow",
      "Action": [
        "ec2:StartInstances",
        "ec2:StopInstances",
        "ec2:TerminateInstances",
        "ec2:ModifyInstanceMetadataOptions",
        "ec2:AuthorizeSecurityGroupIngress",
        "ec2:AuthorizeSecurityGroupEgress",
        "ec2:RevokeSecurityGroupEgress",
        "ec2:DeleteSecurityGroup",
        "ec2:CreateNetworkAclEntry",
        "ec2:DeleteNetworkAcl",
        "ec2:DeleteSubnet",
        "ec2:AttachInternetGateway",
        "ec2:DetachInternetGateway",
        "ec2:DeleteInternetGateway",
        "ec2:CreateRoute",
        "ec2:ReplaceRoute",
        "ec2:AssociateRouteTable",
        "ec2:DeleteRouteTable",
        "ec2:DeleteVpc",
        "ec2:DisassociateAddress",
        "ec2:ReleaseAddress",
        "ec2:DeleteKeyPair",
        "ec2:ReleaseHosts"
      ],
      "Resource": "arn:aws:ec2:us-east-2:*:*/*",
      "Condition": {
        "Null": {
          "aws:ResourceTag/metacomputer": "false"
        }
      }
    },
    {
      "Sid": "GiveANewSubnetItsOwnAcl",
      "Effect": "Allow",
      "Action": "ec2:ReplaceNetworkAclAssociation",
      "Resource": "arn:aws:ec2:us-east-2:*:network-acl/*"
    },
    {
      "Sid": "OnlyOnItsOwnSubnet",
      "Effect": "Allow",
      "Action": "ec2:ReplaceNetworkAclAssociation",
      "Resource": "arn:aws:ec2:us-east-2:*:subnet/*",
      "Condition": {
        "Null": {
          "aws:ResourceTag/metacomputer": "false"
        }
      }
    }
  ]
}
```

## What it makes, and what keeps it apart

**In each region, once** (`cloud setup aws`, or the first computer): one VPC of metacomputer's (10.79.0.0/16, no IPv6),
its internet gateway and a route table of its own that sends everything out through it, tagged `metacomputer=network`
(so a computer can't be called `network` there: `vm create` refuses the name). A gateway of metacomputer's left attached
to nothing (a create whose answer was lost, an attach or a delete that failed) is attached before another is made, and a
route out that points anywhere else (a gateway that's gone) is replaced. If two Macs each made a VPC at once, new
computers go into the one with the lowest id (an arbitrary choice, the same on every Mac).

**For each computer**, under the lock creates take, in this order, each tagged `metacomputer=NAME` and
`metacomputer-op=OPERATION` (the build that made it) in the call that makes it:

1. **Its own security group** (made first, journaled by its id: everything after it is found by its operation's
   tags): in, SSH (TCP 22) from anywhere and nothing else; out, everything (`EGRESS=internet`: the network ACL refuses
   the private ranges) or nothing (`EGRESS=off`; replies to SSH still go, as a security group is stateful). While it's
   set up it lets everything out for the packages; `EGRESS` applies when the setup ends.
2. **Its own network ACL**: rules 100 to 112 deny each private, shared, link-local and reserved range (10/8,
   172.16/12, 192.168/16, 100.64/10, 169.254/16, 127/8, 0/8, the documentation and benchmarking ranges, 224/3), both
   ways, then rule 200 allows the rest. A security group can only allow, so this is the layer that refuses them
   outside the guest: other computers in the VPC (its own included), your other networks, a tailnet's range.
3. **Its own subnet**, a /28 of the VPC in an availability zone that offers its size, associated with its network ACL
   and the route table, each read back, before anything is launched in it.
   When EC2 has no room for the size in that zone (`InsufficientInstanceCapacity`), the same launch is sent once more (EC2
   answers with the instance, had the first sending made one). Refused again, and with no instance under the operation's
   tag, the full zone's subnet and network ACL are deleted and the next zone that offers the size is tried, each with its
   own. With every zone full it says so, naming them, and nothing was launched.
4. **The instance**: Canonical's newest Ubuntu 24.04 image for the size's architecture (owner 099720109477), a 30 GB
   encrypted gp3 disk deleted with it, a public IPv4 address, **no key pair, no instance profile** (no AWS credentials
   in it), standard CPU credits on the t sizes (it slows down instead of billing extra), and the first-boot data every
   provider's computer gets (lib/cloud/guest.py: its host key made on your Mac and pinned before the first connection,
   no default account, its bootstrap).

**The metadata service, off from outside.** cloud-init reads a computer's first-boot data from EC2's instance metadata
service, so the instance starts with it on, IMDSv2 tokens required and a hop limit of 1 (and the guest's own firewall
refuses it to every account as soon as the bootstrap has loaded it). As soon as the first boot answers over SSH, the
build turns it off at the instance (`HttpEndpoint=disabled`) and reads that back before anything else runs in it; from
then on it doesn't answer at all, and nothing in the guest can turn it back on (it has no AWS credentials). `start`
turns it off again should someone with the account's keys have turned it back on (a stopped instance is sent the change
before it starts, as EC2 applies it at the start), and reads it back disabled and applied once the instance runs, failing
if it isn't. `metacomputer --vm NAME status --json` and `cloud doctor aws` show it.

**What isn't filtered outside.** AWS's own DNS resolver, time service and DHCP aren't filtered by network ACLs or
security groups (AWS documents it), so a computer can always reach them; its own firewall limits them to their system
accounts and ports, and root in the guest could undo that. With `EGRESS=off`, DNS queries through AWS's resolver are
the way something in the guest could still send names out. As on every provider, the provider holds the disk and what
runs: use a VM on your Mac for work you wouldn't put on AWS's machines.

## Idempotent launches, and what a failed build leaves

The launch carries the build's operation and its zone as its ClientToken: a launch whose answer was lost is sent again, and EC2
answers with the instance the first sending made, never a second one. The journal names the operation before the
launch is sent, so a launch that got no answer at all is found by its tag by the next step (the failed build's clean-up,
`vm delete`, `cloud teardown`). An instance that EC2 answered the launch with but doesn't show yet is looked for in the same
way, never taken for gone. A failed build deletes exactly what its own operation made (its instance, subnet,
network ACL and security group, and the network if it made it and nothing else uses it), each read by its id and tags
first (a subnet and network ACL of its operation's too when its security group is gone already);
`--keep-on-failure` stops its instance instead. A launch with no answer that showed nowhere when its computer was deleted
anyway (`vm delete --checked-provider`) stays listed by `cloud status aws` with the region it was made in, and `cloud
teardown aws` looks for it there, whatever `AWS_REGION` says; `--forget OP` drops it only once nothing shows there. An
entry from before regions were recorded is forgotten only when the command names its region (`AWS_REGION=REGION`).

## Sizes, regions and what it costs

| Size | Architecture | vCPU, memory | USD an hour (us-east-2, read 2026-11-30) |
|---|---|---|---|
| `t4g.medium` (the default) | arm64 (Graviton) | 2, 4 GB | 0.0336 |
| `t4g.large` | arm64 | 2, 8 GB | 0.0672 |
| `m7g.large` | arm64 | 2, 8 GB (not burstable) | 0.0816 |
| `t3.medium` | x86_64 | 2, 4 GB | 0.0416 |
| `t3.large` | x86_64 | 2, 8 GB | 0.0832 |
| `m7i.large` | x86_64 | 2, 8 GB (not burstable) | 0.1008 |

Regions: us-east-2 (the default), us-east-1, us-west-2, us-west-1, ca-central-1, eu-west-1, eu-west-2, eu-central-1,
eu-north-1, ap-northeast-1, ap-southeast-1, ap-southeast-2, ap-south-1, sa-east-1 (prices there differ).

While it runs it's billed per second (a minute at least each start), with its public IPv4 address ($0.005 an hour) and
its disk; stopped, only its 30 GB disk (about $2.40 a month). `vm create` says the rate first. The idle stop powers the
guest off after `IDLE_STOP` minutes unused, which EC2 counts as a stop: it saves money here. Only `vm delete` stops
the disk's charge.

## Using it

- `metacomputer --vm ec1 start` / `stop` (`stop --force` stops it at once), `status`, `vm delete ec1` (in your own
  terminal: it says what it deletes first).
- `metacomputer cloud status aws` lists what metacomputer has in `AWS_REGION`'s region (else us-east-2): instances,
  the network, each computer's subnet, network ACL (and whether it refuses the private ranges) and security group,
  and any key pair, Elastic IP, disk or internet gateway left tagged `metacomputer`. The same is listed, under the
  region's name (`other_regions`), for every other region something recorded on your Mac was made in: a computer of this
  checkout's, a launch that got no answer, an EC2 Mac host. `cloud doctor aws` checks the key,
  every network of metacomputer's in the region (its gateway and route out), no gateway left attached to nothing, and
  for each instance what's on it now, never what's found by its name: every security group attached to it (its own,
  and only its own: SSH only in, its egress), the network ACL associated with its subnet in its own VPC, its metadata
  service off, no instance profile. `cloud setup aws` makes the network. `cloud teardown aws` (your own terminal)
  deletes every network of metacomputer's in the region once no computer is left, with any gateway of metacomputer's
  attached to nothing and any Elastic IP tagged `metacomputer`; it refuses while a computer's security group, subnet or
  network ACL is there (`vm delete NAME` first). Then it does the same in each other region recorded here, where a
  computer that's still there only keeps its network (it's named). A region that can't be asked is said, and the command
  fails once the rest is done. When it's the one the command works in, `cloud status aws` still lists the others, and
  `cloud teardown aws` deletes no network in any: it lists what's in the others too, with the command for one alone
  (`AWS_REGION=eu-west-1 metacomputer cloud teardown aws`). Each of these is safe to run again.
- `metacomputer cloud status` (no provider) lists every place and the operating systems it offers.
- `cloud status aws` also lists metacomputer's EC2 Mac dedicated hosts (each one's state, what runs on it, when it can be
  released) and this Mac's record of the hosts it set up, each with its region; `cloud teardown aws` releases each that's
  due first, in every region recorded here, and says which it kept, where and until when.

## macOS: an EC2 Mac host

```bash
E="secret exec metacomputer-cloud/AWS_ACCESS_KEY_ID metacomputer-cloud/AWS_SECRET_ACCESS_KEY --"
$E metacomputer vm create mac1 --on aws --os macos --allocate-host     # a new host: your own terminal
$E metacomputer vm create mac2 --on aws --os macos --yes               # the same host, no new charge
$E metacomputer vm create u1 --on aws --os ubuntu --mac-host --yes     # an Ubuntu VM on a host too
metacomputer vm create u2 --on ec2-mac-1                               # or by the host's own name, as any Mac host
```

A macOS computer at Amazon EC2 is a VM on an **EC2 Mac**: a Mac mini in AWS's data center, rented whole as a
*dedicated host* (`mac-m4.metal`: Apple M4, 24 GB), with Amazon's macOS image launched on it. metacomputer sets that
instance up as a [Mac host you control](hosts.md) and makes the VM there through its host agent, exactly as on a Mac
of your own: the hub, vault, recordings and CLI stay on your Mac; the VM runs behind the host's gateway: for building
and testing your software on macOS, say. You're responsible for having the right to run each operating system you use,
macOS included: see the metavert.io [Terms of Service](https://www.metavert.io/terms-of-service), §9.5.

### What it costs: the 24-hour rule

| | USD (us-east-2 and us-east-1, AWS's on-demand list price, read 2026-11-30) |
|---|---|
| `mac-m4.metal` dedicated host | 1.23 an hour, **24 hours at least from its allocation (about 29.52)**, then by the second |
| its instance's 300 GB gp3 disk | about 0.79 a day while the instance exists |

- **The host is what's billed**, from its allocation until it's released, whatever runs on it (VMs running, stopped or
  none). EC2 won't release a Mac dedicated host before its 24 hours are over. These are estimates from AWS's list
  price; your bill is AWS's.
- **Allocating is never implied.** When no host of metacomputer's is free in the region, `vm create` says the minimum
  charge first and stops, unless you add `--allocate-host` (never implied by `--yes`), at your own terminal: a flag an
  agent can type isn't your OK to spend, so from an agent or a script it's refused, with the command to run yourself.
  A host already allocated (one this checkout set up with room left, or one of metacomputer's with nothing on it) is
  used with no new charge and no flag. `--allocate-host` and `--mac-host` are refused for an Ubuntu instance of its own
  (no `--os macos`, no `--mac-host`): they'd do nothing there.
- **Every other check comes first.** `vm create` checks all it can before a host is picked or set up: its options (a
  hosted VM's refusals, `--from`, other places' options), the name (free here and in the runner, and held for the
  create), the ports, `MCOMP_HOSTED_VM`, the guest's own check, and the new VM's settings, written and loaded once as
  they will be. Nothing is allocated or launched for a create those refuse. If the create still fails after a host was
  set up for it, before the VM's settings are written, its place there is let go of and that host is ended there and
  then (its instance terminated; its dedicated host kept until its 24 hours are over, then released), and said; unless
  another create was given a place on it meanwhile: then it's kept for that one, and said. A create that fails on a
  host that was there already only lets go of its place. (`--from` isn't taken with `--on aws`: name the host its
  approved VM is on, `--on ec2-mac-N`.)
- **No host free in a zone:** EC2 often has no Mac host free in one zone while another has one. A new host is asked
  for in each zone of the region that offers its size, in turn, moving on only when EC2 answers that it had none
  (`InsufficientHostCapacity`: nothing allocated) and a look by the operation's tag finds no host; each zone's
  request carries its own idempotency token. With every zone full, it says so, naming them: try again later, or
  another region where your quota allows (the Mac host quota is per region).
- **Up to 2 VMs a host** (a macOS VM takes about 10.4 GB of its 24 GB, and macOS runs at most 2 macOS VMs at once on a
  Mac). A third VM needs another host, so `--allocate-host` again. They're counted one pick at a time, with the place a
  pick gave a VM whose settings aren't written yet (kept for 20 minutes), so two creates at once never put three there.
  A create tried again is given its own place back, never counted against itself; `host remove` keeps a host another
  create has a place on (exit 3, saying until when).
- **Deleting the host's last VM ends its instance** (macOS and its disk; it's never stopped: EC2 scrubs a Mac after its
  instance stops or ends, up to hours on Apple silicon, without billing meanwhile) **and keeps the host until its 24
  hours are over**, saying when. `metacomputer cloud status aws` lists each dedicated host with when it can be released,
  and this Mac's record of it. **The first metacomputer command that asks EC2 after then** (`vm create --on aws`, an EC2
  computer's `start`, `stop`, `status` or `vm delete`, the last VM's delete on an EC2 Mac host, `cloud
  status|doctor|setup aws`), **or `cloud teardown aws`, releases it**, with that command's credentials and whatever
  region that command works in: the host's record keeps its own. Nothing releases it by itself in between, and past its
  24 hours it bills by the second: run `cloud teardown aws` (or one of those) once it's due. `cloud doctor aws` fails
  while one it couldn't release is due. Until then, a new macOS VM uses it again with no new charge, once EC2 has
  scrubbed it.
- **A host that keeps no VM of yours but wasn't ended goes on billing**, and so may one whose end was cut off (Ctrl-C, a
  closed terminal). It happens when the last create there failed or was killed, or the last VM was deleted without the
  credentials. Each command that asks EC2 says so, with what the host bills and `metacomputer host remove ec2-mac-N`,
  which ends it.
- A host is released only with no instance on it and once its 24 hours are over, by its id after reading it again,
  and only one tagged as metacomputer's (`metacomputer=dedicated-host`) that no setup has a live claim on (below): a
  release EC2 refuses (it answers which) leaves it for the next command. Running it again is safe.
- **A host is claimed before it's launched on.** A setup tags the dedicated host it's about to use `metacomputer-claim`
  (its operation and the time): as it's allocated, or, for a free one, with `CreateTags` of that tag alone, read back 10
  seconds later (when two setups claim at once, both read the one written last, and only its setup goes on); read again
  right before the launch. For 30 minutes from its time no other setup takes the host and no sweep releases it, on this
  Mac or another; once the instance is on it, EC2 lists the instance there, which keeps both away. A setup that ends or
  fails lets go of its claim; one cut off leaves it to lapse.
- `metacomputer host remove ec2-mac-1` ends a host this checkout made that keeps none of its computers (a setup whose
  VM build failed, say), the same way, and a setup that was cut off too, before its settings were written. When what
  the setup made can't be ended (EC2 refuses it, or doesn't answer), the command fails, says why and what may still run
  and bill, and keeps the host's record: run it again, or the next command that asks EC2 tries again.
- **A setup that's cut off** (a dropped terminal, a kill) leaves its record (`.run-hosts/NAME/remote.json`), which names
  its process (its pid, when it started, and your Mac). Once that process is gone, the next command that asks EC2, or
  `host remove NAME`, ends what it made, as for a setup that failed. While it runs, or when your Mac can't tell (another
  Mac's record), they leave it alone.
- **What got no answer stays unresolved.** An allocation or a launch whose answer was lost (each carries its operation
  in its ClientToken, so sending it again never makes a second) is looked for by its operation's tags; one that doesn't
  show stays in the record, with its region, said as what it is (a dedicated host that may have been allocated, and
  bill; an instance that may be on the host), and listed by `cloud status aws`. The next command that asks EC2, and
  `cloud teardown aws`, look again in that region: a host found is recorded (and released once its 24 hours are over),
  an instance found is terminated. A launch is settled when its dedicated host is released (EC2 releases none with an
  instance on it); an allocation that never shows is dropped only by `cloud teardown aws --forget OPERATION`, once
  nothing shows under its tags in the region it was asked for in.
- **A host that isn't found isn't taken for gone.** Another AWS account's key gets the same "not found" for a host that
  runs, and bills, in yours. So a host of this checkout's is gone only once a command here released it, which its record
  says from then on, or while something else recorded for it (its dedicated host or its instance, which EC2 shows for a
  while after they end, its security group, its network) is still found with the same key. Otherwise nothing is ended or
  forgotten: `host remove` refuses, the host's settings, its key and its record stay as they were, and `cloud status
  aws` and `cloud teardown aws` say so, with the account it was made in when the record has it. Run it again with the
  key it was made with. If you've looked in the EC2 console and nothing of it is there (another Mac released it, say),
  `metacomputer cloud teardown aws --forget OPERATION`, in your own terminal, drops the record and what your Mac keeps
  of the host; it's refused while anything of it shows.
- `vm delete NAME --forget` (its host doesn't answer) ends nothing there: for the host's last VM it says the host keeps
  billing, and the command that ends it (`metacomputer host remove ec2-mac-N`, with the credentials).
- A VM on an EC2 Mac host says what its host bills: `metacomputer --vm NAME status` and `rates` give the dedicated host's
  hourly estimate (the manifest's), billed by Amazon EC2 whatever the VM does, never "nothing is billed".
- New AWS accounts can allocate no Mac host at all until they ask: Service Quotas > Amazon EC2 > **Running Dedicated
  mac-m4 Hosts**, in the region (a support case; it can take hours). Until then `vm create` says the quota is used up,
  and nothing is allocated.
- An account AWS made as a *project* (on its Free Tier or Paid Plan for projects, in an organization AWS manages)
  can't allocate one even with the quota: the plan's service control policy denies `ec2:AllocateHosts` (its statement
  `DenyReservedInstanceAndCapacityPurchases`), so EC2 refuses the allocation and nothing is allocated
  ([AWS: SCPs and RCPs for projects](https://docs.aws.amazon.com/accounts/latest/reference/scps-and-rcps-for-projects.html)).
  Lifting it takes two steps: activate advanced features in AWS Settings, which AWS says can't be undone, removes any
  spend limit and allows none afterwards
  ([AWS: activate advanced features](https://docs.aws.amazon.com/accounts/latest/reference/activate-advanced-features.html)),
  then, from the organization's management account in the AWS Organizations console, take `ec2:AllocateHosts` out of
  that statement. An AWS Budgets alert can stand in for the spend limit. This path is not yet tested live either.

### What it makes, in order

1. **The host**: a `mac-m4.metal` dedicated host in a zone of the region that offers it (auto-placement and host
   recovery off), allocated with the operation and the zone as its ClientToken (a lost answer is sent again and gets the
   same host; one never answered is looked for by its tag), tagged `metacomputer=dedicated-host`, the operation and its claim
   as it's allocated; or one of metacomputer's that's free, claimed (above) and read by its id again first. Its name,
   `ec2-mac-N`, is chosen under a lock, right before its record is written: never one any record here has, in any
   region.
2. **Its network parts**, as a computer's above: its own security group (SSH in only; out everything: the host
   downloads the VM runner, macOS's restore image and the VMs' packages), its own network ACL (every private range
   refused both ways) and its own /28 subnet, in the host's zone. A host's name, `ec2-mac-N`, is their tag.
3. **Three keys, made on your Mac**: the host's SSH host key, pinned on your Mac (`mchost-NAME`) before anything
   connects (no trust on first use: AWS documents no console output of a Mac's host keys, so it's given in the
   first-boot data, as an Ubuntu instance's is); a setup key for the instance's own account (`ec2-user`), deleted when
   the setup ends; and your Mac's controller key for the host ([hosts.md](hosts.md)).
4. **The instance**, on that host: Amazon's newest macOS image for Apple silicon (15.6 or later, owner `amazon`), a
   300 GB encrypted gp3 disk deleted with it, a public address, **no key pair** (ec2-macos-init doesn't need one: with
   none it says so and goes on), **no instance profile**, and IMDSv2 required with a hop limit of 1. Its first-boot data
   is a short script ec2-macos-init runs once as root: the host key, the setup key, and a mark that it's done. Nothing
   else runs as root there then.
5. **The setup, over SSH as `ec2-user`** with the setup key and the pinned host key, a step at a time
   (`providers/aws/mac-host-setup.zsh`, sent on stdin; values never on a command line):
   - FileVault must be off (AWS: an EC2 Mac with FileVault on doesn't boot) and SIP on; Apple silicon; macOS 15.6 or
     later. Anything else stops the setup.
   - Your checkout's own commit, sent as a git bundle and cloned to `~/metacomputer` (so the host runs the same code as
     your Mac), then `./install.sh --yes --no-build` there: the VM runner and the gateway.
   - **The one root step** (the account's own `sudo`, which Amazon's image gives it without a password, until this step
     ends it): Apple's Local Network allow-list (TN3179: `AllowedEthernetLocalNetworkAddresses` in
     `com.apple.network.local-network`, for the gateway's network and Virtualization's NAT; on a headless Mac,
     background jobs reach a VM's network only with it); **automatic login** for `ec2-user` with a password made there
     and kept nowhere else (loginwindow's `/etc/kcpassword`, root's only, and the login keychain it unlocks:
     Virtualization needs a logged-in session with an unlocked login keychain on a headless Mac); that keychain made
     with it, set never to lock; and **`ec2-user`'s sudo made to ask for that password** (a sudoers file read last,
     checked with `visudo` first), so from then on nothing gets root through that account. Then a restart in a minute,
     started detached from the SSH session (`nohup`, every descriptor away from it), so the session ends cleanly: the
     step is done when it said `root=done` and its session then ended, cleanly or dropped by the restart; anything else
     stops the setup.
   - Before that, as `ec2-user`: **the keychain check**, a one-time LaunchAgent (`RunAtLoad`, Aqua sessions only) that
     launchd runs at the automatic login after the restart, in that logged-in session, and that writes what Security
     says of the login keychain there: `SecKeychainGetStatus`'s unlocked bit (`kSecUnlockStateStatus`), so `unlocked`,
     `locked`, or `unknown` when it answers an error. It's read there because an SSH session is another security
     session, where the GUI session's keychain can read locked (or a locked one unlocked).
   - After the restart, checked: the screen is `ec2-user`'s logged-in session, `sudo -n` refused, FileVault off, SIP on.
     Any of them not so stops the setup. The keychain check's answer (waited for up to 5 minutes) is recorded and, when
     it isn't `unlocked`, said clearly, but it doesn't by itself end a host you've paid for: the rest of the setup goes
     on, and the first VM's build there is the test (`--vm NAME build` tries again; `vm delete NAME` ends the host).
   - `~/.ssh/authorized_keys` replaced by **the one restricted line** (the host agent's forced command, `restrict`:
     [hosts.md](hosts.md)), read back: the setup key no longer gets in, and your Mac deletes it; the keychain check's
     LaunchAgent, script and answer are removed with it. The agent's `hello` is checked as `host add` checks it (its own
     `host doctor` findings included), and asked for again for a minute when a first answer proves nothing (a dropped
     connection, say).
6. **The metadata service turned off** at the instance (`HttpEndpoint=disabled`) and read back: only the first boot
   needed it (ec2-macos-init reads the first-boot data there). Until then IMDSv2 with a hop limit of 1 keeps it from
   the VMs (they're a hop further: no token reaches them; the gateway refuses 169.254.0.0/16 too), and no instance
   profile means there are no AWS credentials in it at all.

The host is then `config/hosts/ec2-mac-N.env` (with `HOST_PROVIDER=aws`) and its record `.run-hosts/ec2-mac-N/` on your
Mac. A step that fails ends the instance and deletes its network parts (under the lock creates take) and the host's
settings and keys on your Mac, and says what stays: the dedicated host, until its 24 hours are over. Ending a host
deletes metacomputer's network in the region only when that host's own setup made it, under that lock, once no instance
of metacomputer's is left there, and only after its record is saved and its dedicated host released or kept: a network
delete that fails is said (it costs nothing), with the `cloud teardown aws` for its region that deletes it later, never the
end's failure.

### What's different from a Mac of your own

- **A macOS VM there is approved from your Mac**, through its live view: nobody reaches an EC2 Mac's screen (Screen
  Sharing to it would need SSH that the host's restricted line refuses), and nothing needs to. The VM's runner serves its
  display on the host's 127.0.0.1 only (mcomp-vm's loopback live view: no window on the host's screen), the host's
  agent relays it to your Mac, and `metacomputer --vm NAME macos approve`, in Terminal on your Mac's screen, opens it in
  Screen Sharing and walks you through the three approvals there, typing the setup admin's password your Mac made for
  the VM through it on your cue; then the host checks them itself and takes the VM's baseline, so a second macOS VM
  there (`vm create NAME2 --on ec2-mac-N --os macos --from NAME`) arrives approved ([hosts.md](hosts.md), "macOS on a
  host"). `vm create --on aws --os macos` runs it right after the build at your terminal. Not yet tested live there.
- **Nothing on the host is yours to sign in to**: `ec2-user`'s key line runs only the host agent, and its sudo asks a
  password no one has. Reaching the host otherwise means AWS's own tools with your account (EC2 Instance Connect,
  Systems Manager), which need its metadata service and an instance profile: neither is there.
- **What isn't filtered outside**, as for an Ubuntu instance: AWS's DNS resolver, time service and DHCP. The host's
  gateway decides what its VMs reach (no host LAN, tailnet or host services); its security group lets out everything,
  as the host needs it, so `EGRESS=off` for one VM is the gateway's, inside the host.
- **After a restart with the metadata service off**, ec2-macos-init can't read the instance's id, so it runs none of
  its per-boot steps (it retries, then gives up for that boot); what it set at the first boot stays. Whether the host
  comes back on the network after such a restart isn't tested live yet.

## Tested live

An Ubuntu computer, once: on 2026-12-01 in us-east-2, a `t4g.medium` (Graviton), from main at e219e61 (before the EC2
Mac host code). It cost about 11 minutes of instance time, roughly 1 cent.

- `cloud doctor aws` worked with the IAM policy above and no other permissions.
- `vm create NAME --on aws --yes` made the computer: ready 493 s after the launch began (SSH answered after 39 s; the
  setup took about 6 minutes). The reboot after the setup, with the metadata service already off, kept the pinned host
  key.
- `cloud doctor aws` then passed every check: only its own security group, SSH in only, its network ACL refusing the
  private ranges both ways, the metadata service disabled, no instance profile.
- From inside the computer: 169.254.169.254, 10.79.0.1 (the VPC's router) and 192.168.1.1 were refused; `/dev/uinput`
  was there (background input works); the internet answered (HTTP 200).
- `net egress off` applied both at EC2 and in the guest's firewall (the internet then failed); `net egress internet`
  restored it.
- `stop` took about 13 s and `start` about 20 s, with the pinned host key and the metadata service still off.
- `vm delete` removed the instance, its disk, subnet, network ACL and security group, and the network once no computer
  used it; `cloud status aws` was then empty.

## Not yet tested live

These are checked only against the stand-in of EC2's API (`tests/test_aws.py`):

- **Everything about EC2 Mac hosts**: `--os macos`, `--mac-host`, a host's allocation and release, the 24-hour rule
  and the keychain check. In detail: the IAM statements as AWS evaluates them (**ClaimItsOwnDedicatedHosts**'
  `aws:ResourceTag` and `aws:TagKeys` conditions on `CreateTags` of an existing host among them); `AllocateHosts`,
  `ReleaseHosts`, `DescribeHosts` and a host's claim tag as EC2 answers them (what a release before the 24 hours says
  is undocumented: either an error or an unsuccessful item is taken; a freshly allocated host is taken to be
  `available` at once); the macOS image's name pattern (`amzn-ec2-macos-*-arm64`, from community examples; AWS
  documents an SSM parameter instead); the macOS VMs' loopback live view there (the runner's own check on
  Amazon's macOS, the relay to your Mac, the approvals through it); whether a Mac's sshd uses the host key from the first-boot data from its first
  connection (a connection that offers another key is refused, and looked at again); ec2-macos-init running the
  first-boot script before anything else writes `authorized_keys`; `install.sh` over SSH there (Homebrew is in
  Amazon's image); the Local Network allow-list's ranges; the restart started detached ending the SSH session cleanly
  (or dropping it: both are taken); automatic login after the restart, and **the keychain check**: whether launchd
  runs the LaunchAgent at the automatic login in that session, whether `SecKeychainGetStatus` there reads the login
  keychain unlocked, and whether that unlocked keychain is what Virtualization needs (until a live run settles it, a
  reading that isn't `unlocked` is said, not acted on, and the first VM's build there is the test); the sudoers rule
  winning over the image's own; Virtualization on the host (macOS and Ubuntu VMs); the restart with the metadata
  service off; a host's release after its last VM, and the prices.
- The x86 sizes (`t3.medium`, `t3.large`, `m7i.large`).
- Regions other than us-east-2.
- The idle stop.
- A guest that powers itself off showing as stopped.
- Lost API answers, and the recovery paths.
- `cloud teardown aws` with something left to delete.

A Mac host's live run, still to do: `vm create --on aws --os macos --allocate-host` in us-east-2 through the host's
setup (each step in [What it makes, in order](#what-it-makes-in-order), the agent's hello, the metadata service off),
an Ubuntu VM on it (`--mac-host`) started and driven, a macOS VM built, approved from your Mac through
its relayed live view (`macos approve`) and driven (`call get_desktop_state`), a copy of it (`--from`) arriving
approved, `cloud doctor aws` all passing, then both deleted (the host's instance ended and the host kept, `cloud status aws` saying when it can
be released), and once its 24 hours are over `cloud teardown aws` releasing it.
