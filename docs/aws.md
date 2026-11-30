# Amazon EC2 (`--on aws`)

> **Status: not yet tested live.** The provider is built and checked against a stand-in of EC2's API
> (`tests/test_aws.py`: no network), but no run against a real AWS account has passed yet. Treat it as untested until
> one does; this note goes when it has ([the live test](#the-live-test)).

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

## Credentials

An IAM user's access key, from the environment of the command that needs it (`vm create`, `build`, `start`, `stop`,
`status`'s provider line, `vm delete`, `cloud ... aws`), handed over by your secrets manager for that one command:
nothing writes it to disk, puts it on a command line or prints it, and only `lib/remote.py` (the one program that talks
to EC2) gets it. metacomputer never reads `~/.aws`, a profile or a credentials file.

| Variable | What |
|---|---|
| `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` | the IAM user's access key (the policy below) |
| `AWS_SESSION_TOKEN` | only with a temporary key |
| `AWS_REGION` | the region `cloud ... aws` looks in, and `vm create`'s default region; us-east-2 otherwise. A computer's own region is its `REGION` setting, used by every command for it |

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
        "ec2:DescribeVolumes"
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
            "RunInstances"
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
        "ec2:DeleteKeyPair"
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

The launch carries the build's operation as its ClientToken: a launch whose answer was lost is sent again, and EC2
answers with the instance the first sending made, never a second one. The journal names the operation before the
launch is sent, so a launch that got no answer at all is found by its tag by the next step (the failed build's clean-up,
`vm delete`, `cloud teardown`). A failed build deletes exactly what its own operation made (its instance, subnet,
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
  and any key pair, Elastic IP, disk or internet gateway left tagged `metacomputer`. `cloud doctor aws` checks the key,
  every network of metacomputer's in the region (its gateway and route out), no gateway left attached to nothing, and
  for each instance what's on it now, never what's found by its name: every security group attached to it (its own,
  and only its own: SSH only in, its egress), the network ACL associated with its subnet in its own VPC, its metadata
  service off, no instance profile. `cloud setup aws` makes the network. `cloud teardown aws` (your own terminal)
  deletes every network of metacomputer's in the region once no computer is left, with any gateway of metacomputer's
  attached to nothing and any Elastic IP tagged `metacomputer`; it refuses while a computer's security group, subnet or
  network ACL is there (`vm delete NAME` first). Each of these is safe to run again.
- `metacomputer cloud status` (no provider) lists every place and the operating systems it offers.

## macOS

Not yet: `vm create NAME --on aws --os macos` is refused, naming the places that offer macOS computers (this Mac, a
Mac host you control). macOS on an EC2 Mac dedicated host is planned as a guest of its own in the provider's manifest
(`os`), with its sizes, its 24-hour minimum rental and its billing.

## The live test

What has to pass before the status note at the top goes: a `vm create --on aws` in us-east-2 (t4g.medium) through its
build (the first boot's metadata service turned off and read back, the reboot before finalize with the pinned host key
unchanged, background input through `/dev/uinput`), `cloud doctor aws` all passing, `net egress off` and back, `stop` and
`start`, then `vm delete` and `cloud teardown aws`, with `cloud status aws` showing nothing of metacomputer's left.
