"""Amazon EC2: metacomputer makes, starts, stops and deletes Ubuntu 24.04 instances there (`aws`, place `aws`), through
EC2's Query API signed with Signature Version 4 (providers/aws/ec2.py: Python's standard library, no SDK), sent by
lib/provider_http.py to the region's own host (ec2.REGION.amazonaws.com, on its allowlist). lib/cloud/vps.py has
what it shares with the other hourly providers.

Credentials: AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY (an IAM user's access key, scoped by the policy in
docs/aws.md; AWS_SESSION_TOKEN too for a temporary one), from the environment only: never ~/.aws, a profile or a file.
A computer's region is its REGION setting (`vm create --region`, else AWS_REGION, else us-east-2); `cloud` commands look
in AWS_REGION's (else us-east-2). Everything metacomputer makes carries the tags metacomputer=NAME (its shared network:
metacomputer=network) and metacomputer-op=OPERATION (the build that made it), set in the call that makes it; an
instance without the tag is never touched.

The network, per region: one VPC of metacomputer's (10.79.0.0/16, no IPv6), its internet gateway and a route table of
its own (out through the gateway). Each computer gets, in this order, all under the lock creates take:
  - its own security group (made first, so everything after it is found by its operation's tags): in, SSH (TCP 22)
    from anywhere; out, everything with EGRESS=internet, nothing with EGRESS=off (a security group lets out only what a
    rule allows; replies to SSH still go: it's stateful);
  - its own network ACL: rules 100-112 deny each private, shared, link-local and reserved range of
    ubuntu_vm.PRIVATE_V4 (both ways), then rule 200 allows the rest. Security groups can only allow, so this is the
    layer that refuses the private ranges outside the guest: other computers in the VPC, the provider's networks, the
    tailnet's range. AWS's own services there (its DNS resolver, time service and DHCP, the metadata service) aren't
    filtered by network ACLs: the guest's own firewall limits the first three to their system accounts, and the
    metadata service is turned off;
  - its own subnet (a /28 of the VPC), in an availability zone that offers its size (and has room for it: each is
    tried in turn, launch_in_zones), associated with its network ACL
    and the route table before anything is launched in it;
  - the instance: Canonical's newest Ubuntu 24.04 image for the size's architecture (owner 099720109477), a 30 GB
    encrypted gp3 disk deleted with it, a public IPv4 address, no key pair, no instance profile (no AWS credentials in
    it), standard CPU credits on t sizes, the user-data of lib/cloud/guest.py, and the instance metadata service with
    IMDSv2 tokens required and a hop limit of 1: on for the first boot only, because cloud-init reads its user-data
    there. As soon as the first boot has reported in over SSH, lib/remote.py after-first-boot turns it off from outside
    (HttpEndpoint=disabled) and reads that back; `start` turns it off again should it be on (a stopped instance is sent
    the change before it starts: EC2 applies it then), and reads it back disabled and applied once it runs.
RunInstances carries the build's operation and its zone as its ClientToken, so a launch whose answer was lost is sent
again safely (EC2 answers with the instance it made the first time); the other creates are sent once and found by their tags (an
internet gateway of metacomputer's attached to nothing is attached before another is made). A computer can't be called
`network` here (computer_name): that's the shared network's tag value.

macOS: VMs on an EC2 Mac dedicated host (providers/aws/machost.py): the host is allocated (only with vm create's
--allocate-host: EC2 bills it 24 hours at least) or reused, tagged metacomputer=dedicated-host, and Amazon's own macOS
image (owner alias amazon) is launched on it with the same network parts and metadata options as above; the instance is
then set up as a Mac host you control (docs/hosts.md). A host is claimed before it's launched on (CLAIM_TAG: as it's
allocated, or CreateTags of the claim alone, read back). A host is released only with no instance on it, once its 24
hours are over and with no live claim on it: by the next command that asks EC2 (sweep_hosts), or cloud teardown.

Teardown (vm delete, a failed build's abort, cloud teardown) deletes what it made, each read by its id and tags first:
the instance (and its disk and network card with it), its subnet, network ACL and security group, any Elastic IP or key
pair tagged for it (metacomputer makes none), and every network of metacomputer's in the region once no computer is left
in it, with any internet gateway of metacomputer's attached to nothing. Each step treats what's gone already as done, so
it's safe to run again."""
import base64
import contextlib
import datetime
import functools
import gzip
import ipaddress
import os
import re
import uuid

from cloud.adapter import AdapterError, NotSupported, check_name
from cloud.ubuntu_vm import PRIVATE_V4, check_egress
from cloud.vps import API, CONTROL, OP, OP_TAG, TAG, TOKEN_SHAPED, UUID, Capacity, LaunchUnknown, ProviderError, VPS

from . import ec2
from .manifest import (DEFAULT_REGION, DEFAULT_SIZE, ENV_KEYS, HOST_MINIMUM_HOURS, MAC_SIZES,  # noqa: F401
                       MANIFEST, REGIONS, SIZES)

NETWORK_TAG = "network"
# The tag value metacomputer's EC2 Mac dedicated hosts carry (metacomputer=dedicated-host): no computer or host is
# called that there.
HOST_TAG = "dedicated-host"
RESERVED = (NETWORK_TAG, HOST_TAG)
# Amazon's own images: DescribeImages' owner alias (and IAM's ec2:Owner value) for the macOS images AWS publishes,
# Apple-silicon ones (architecture arm64_mac), named amzn-ec2-macos-VERSION-...-arm64.
AMAZON = "amazon"
MAC_IMAGE_NAME = "amzn-ec2-macos-*-arm64"
MAC_ARCH = "arm64_mac"
# The oldest macOS an M4 Mac instance runs (AWS: macOS 15.6 or later on mac-m4.metal).
MAC_MIN_VERSION = (15, 6)
# A dedicated host's states (DescribeHosts): available (an instance can be launched on it), pending (EC2 is scrubbing
# it after its last instance, up to hours on Apple silicon: nothing can be launched, nothing bills meanwhile).
HOST_LIVE = ("available", "pending", "under-assessment", "configuring")
QUOTA = ("HostLimitExceeded", "LimitExceeded")
# A setup's claim on a dedicated host it's about to launch on (tag metacomputer-claim = "OPERATION TIME"): written as the
# host is allocated (its tags), or before a free one is used (CreateTags, then read back after CLAIM_SETTLE_S: the last
# claim written is the one every Mac reads), and read again right before RunInstances. While it's live (CLAIM_S from its
# time) no other setup takes the host and no sweep, on any Mac, releases it; once the instance is on it, the host lists
# it, which keeps both away. One left by a setup that was cut off lapses by itself.
CLAIM_TAG = "metacomputer-claim"
CLAIM_S = 1800
CLAIM_SETTLE_S = 10
# Errors that say these credentials may not list dedicated hosts at all (a policy without docs/aws.md's EC2 Mac
# statements): Ubuntu-only status and teardown go on without them, saying so.
DENIED = ("UnauthorizedOperation", "AccessDenied", "AccessDeniedException")
VPC_CIDR = "10.79.0.0/16"
SUBNET_PREFIX = 28
DISK_GB = 30
CANONICAL = "099720109477"          # Canonical's AWS account: the only owner an image is taken from
UBUNTU_ARCH = {"arm64": "arm64", "x86_64": "amd64"}
STATES = {"pending": "STARTING", "running": "RUNNING", "stopping": "STOPPING", "stopped": "STOPPED",
          "shutting-down": "TERMINATING", "terminated": "TERMINATED"}
# Prices beside the instance's own (read 2026-11-30): a public IPv4 address while it runs, and the disk (gp3, per
# GB-month) whether it runs or not.
IPV4_PER_HOUR = 0.005
GP3_GB_MONTH = 0.08
MAX_USER_DATA = 16384               # EC2's limit on user-data, before base64
# Rule numbers: each private range's deny first (lowest wins), then the allow.
DENY_FROM, ALLOW_RULE = 100, 200
GONE = ("InvalidInstanceID.NotFound", "InvalidGroup.NotFound", "InvalidSubnetID.NotFound",
        "InvalidNetworkAclID.NotFound", "InvalidVpcID.NotFound", "InvalidInternetGatewayID.NotFound",
        "InvalidRouteTableID.NotFound", "InvalidKeyPair.NotFound", "InvalidAllocationID.NotFound",
        "InvalidAssociationID.NotFound", "InvalidPermission.NotFound", "InvalidNetworkAclEntry.NotFound",
        "Gateway.NotAttached")
THROTTLED = ("RequestLimitExceeded", "Throttling", "ThrottlingException")
GONE = GONE + ("InvalidHostID.NotFound", "InvalidHostId.NotFound")
CAPACITY = ("InsufficientInstanceCapacity", "InsufficientCapacity", "InsufficientHostCapacity")
# After a zone has refused a launch for capacity twice (its ClientToken makes the second answer sure: launch_in_zones):
# looks for an instance by the operation's tag all the same, before another zone is asked.
LAUNCH_LOOKS, LAUNCH_GAP_S = 3, 4
# Calls that can be sent again after an answer was lost: reads, and the ones whose second sending changes nothing more
# (a state asked for again, a delete of what's gone). RunInstances is one too: its ClientToken makes EC2 answer a second
# sending with the instance the first one made.
AGAIN = ("Describe", "Terminate", "Stop", "Start", "Delete", "Release", "Detach", "ModifyInstanceMetadataOptions",
         "ReplaceRoute", "RunInstances", "AllocateHosts")


def egress_rules(egress):
    """The security group's outbound rules for EGRESS, normalised: everything to 0.0.0.0/0, or none."""
    return [{"direction": "out", "protocol": "all", "ports": None, "addresses": ("0.0.0.0/0",)}] if egress == "internet" else []


def acl_entries():
    """The network ACL's rules: (rule number, egress, action, cidr), for both directions: each PRIVATE_V4 range denied,
    then everything else allowed."""
    out = []
    for egress in (True, False):
        out += [(DENY_FROM + i, egress, "deny", cidr) for i, cidr in enumerate(PRIVATE_V4)]
        out.append((ALLOW_RULE, egress, "allow", "0.0.0.0/0"))
    return out


def acl_ok(entries):
    """A network ACL's entries (as DescribeNetworkAcls lists them) are exactly acl_entries(): every private range denied
    both ways, by a rule that comes before the one allow, and nothing else (the default rule 32767 aside)."""
    have = set()
    for e in entries or []:
        n = int(e.get("ruleNumber") or 0)
        if n == 32767:
            continue
        if str(e.get("protocol")) != "-1":
            return False
        have.add((n, str(e.get("egress")).lower() == "true", e.get("ruleAction"), e.get("cidrBlock")))
    return have == set(acl_entries())


def normal_permission(direction, p):
    """One of a security group's permissions (ipPermissions or ipPermissionsEgress items) as normalised rules."""
    proto = str(p.get("ipProtocol"))
    proto = {"-1": "all", "6": "tcp", "17": "udp", "1": "icmp"}.get(proto, proto)
    ports = None
    if proto in ("tcp", "udp"):
        lo, hi = str(p.get("fromPort")), str(p.get("toPort"))
        ports = lo if lo == hi else f"{lo}-{hi}"
    cidrs = tuple(sorted(r.get("cidrIp") for r in ec2.items(p.get("ipRanges")) if isinstance(r, dict)))
    out = [{"direction": direction, "protocol": proto, "ports": ports, "addresses": cidrs}]
    if ec2.items(p.get("ipv6Ranges")) or ec2.items(p.get("groups")) or ec2.items(p.get("prefixListIds")):
        out.append({"direction": direction, "protocol": proto, "ports": ports, "addresses": ("(not an IPv4 block)",)})
    return out


def computer_name(name):
    """A computer's name as metacomputer takes it at Amazon EC2: check_name's, and never NETWORK_TAG (`network`), the
    tag value metacomputer's shared network carries: a computer of that name would have its subnet, network ACL and
    security group taken for the network's own parts (left out of every computer's listing, never deleted with it).
    vm create refuses it first (providers/aws/cli.sh), before anything is written."""
    check_name(name)
    if name in RESERVED:
        raise NotSupported("aws", "name", f"a computer at Amazon EC2 can't be called {name!r}: that's the tag "
                           f"metacomputer's own {'network' if name == NETWORK_TAG else 'dedicated hosts'} there "
                           "carry. Choose another name")
    return name


def mac_version(name):
    """(major, minor) of an Amazon macOS image's name (amzn-ec2-macos-15.6-...), or None."""
    m = re.match(r"amzn-ec2-macos-([0-9]{2})\.([0-9]{1,2})", name or "")
    return (int(m.group(1)), int(m.group(2))) if m else None


def aws_time(text):
    """An EC2 timestamp (2026-11-30T12:00:00.000Z) as an aware datetime, or None."""
    try:
        return datetime.datetime.strptime(str(text)[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=datetime.timezone.utc)
    except ValueError:
        return None


def claim_of(value):
    """{claim_op, claim_at} of a host's claim tag ("OPERATION TIME"), each None when it isn't one."""
    parts = str(value or "").split(" ")
    if len(parts) == 2 and OP.fullmatch(parts[0]) and aws_time(parts[1]) is not None:
        return {"claim_op": parts[0], "claim_at": aws_time(parts[1]).isoformat()}
    return {"claim_op": None, "claim_at": None}


def revoke_params(sg, p):
    """RevokeSecurityGroupEgress's parameters for one of a group's outbound permissions (an ipPermissionsEgress item),
    with every kind of destination EC2 lists in it: IPv4 and IPv6 blocks, security groups (UserIdGroupPairs, the Query
    API's Groups) and prefix lists. Revoked so, each of them goes; one left out would stay open."""
    params = {"GroupId": sg, "IpPermissions.1.IpProtocol": str(p.get("ipProtocol"))}
    if p.get("fromPort") not in (None, ""):
        params.update({"IpPermissions.1.FromPort": str(p["fromPort"]), "IpPermissions.1.ToPort": str(p["toPort"])})
    for j, r in enumerate((r for r in ec2.items(p.get("ipRanges")) if isinstance(r, dict)), 1):
        params[f"IpPermissions.1.IpRanges.{j}.CidrIp"] = r.get("cidrIp")
    for j, r in enumerate((r for r in ec2.items(p.get("ipv6Ranges")) if isinstance(r, dict)), 1):
        params[f"IpPermissions.1.Ipv6Ranges.{j}.CidrIpv6"] = r.get("cidrIpv6")
    for j, r in enumerate((r for r in ec2.items(p.get("groups")) if isinstance(r, dict)), 1):
        params[f"IpPermissions.1.Groups.{j}.GroupId"] = r.get("groupId")
        if r.get("userId"):
            params[f"IpPermissions.1.Groups.{j}.UserId"] = r["userId"]
    for j, r in enumerate((r for r in ec2.items(p.get("prefixListIds")) if isinstance(r, dict)), 1):
        params[f"IpPermissions.1.PrefixListIds.{j}.PrefixListId"] = r.get("prefixListId")
    return {k: v for k, v in params.items() if v is not None}


def groups_on(i):
    """Every security group attached to an instance, as DescribeInstances lists it: its own groupSet and each of its
    network cards' (an extra card can carry groups of its own), sorted, each once."""
    ids = [g.get("groupId") for g in ec2.items(i.get("groupSet")) if isinstance(g, dict)]
    for n in ec2.items(i.get("networkInterfaceSet")):
        if isinstance(n, dict):
            ids += [g.get("groupId") for g in ec2.items(n.get("groupSet")) if isinstance(g, dict)]
    return sorted({g for g in ids if g})


def free_block(used, vpc_cidr=VPC_CIDR, prefix=SUBNET_PREFIX):
    """The first /28 of the VPC that none of `used` (CIDRs) overlaps, or None."""
    vpc = ipaddress.ip_network(vpc_cidr)
    taken = [ipaddress.ip_network(u) for u in used if u]
    for net in vpc.subnets(new_prefix=prefix):
        if not any(net.overlaps(t) for t in taken):
            return str(net)
    return None


def user_data_bytes(text):
    """The user-data as EC2 takes it: as it is when it fits, else gzipped (cloud-init reads either); AdapterError when
    even that is over EC2's 16 KB."""
    raw = text.encode()
    if len(raw) > MAX_USER_DATA:
        raw = gzip.compress(raw, mtime=0)
    if len(raw) > MAX_USER_DATA:
        raise AdapterError(f"the user-data is {len(raw)} bytes compressed: more than EC2's {MAX_USER_DATA}")
    return raw


class NotAllocated(AdapterError):
    """AllocateHosts refused, or never sent: no dedicated host was allocated (a size or operation refused before it was
    sent, the account's quota used up)."""


def account_number(v):
    """An AWS account's number as an answer gives it (ownerId): kept in records to say whose credentials something takes.
    None for anything else."""
    return v if isinstance(v, str) and re.fullmatch(r"[0-9]{12}", v) else None


def host_denied(e):
    """Whether an error listing dedicated hosts says these credentials may not (no EC2 Mac statements in the policy)."""
    return isinstance(e, ProviderError) and e.code in DENIED


class AWSAPI(API):
    """EC2's Query API in one region, as plain values (a stand-in can answer for it in the tests). The access key and
    session token never leave this object but in a request's signature (the secret: never at all); scrub() takes them
    out of anything said."""
    label = "Amazon EC2"
    NAME_LEN = 255

    def __init__(self, env=None, http=None, sleep=None, clock=None, region=None, when=None, wall=None):
        env = os.environ if env is None else env
        key, secret = (env.get("AWS_ACCESS_KEY_ID") or "").strip(), (env.get("AWS_SECRET_ACCESS_KEY") or "").strip()
        missing = [k for k, v in (("AWS_ACCESS_KEY_ID", key), ("AWS_SECRET_ACCESS_KEY", secret)) if not v]
        if missing:
            raise AdapterError("Amazon EC2 needs its access key in the environment (from your secrets manager, for this "
                               f"command only): {', '.join(missing)} missing")
        if http is None:
            raise AdapterError("no way to reach Amazon EC2's API was given (lib/remote.py gives it)")
        region = (region or env.get("AWS_REGION") or DEFAULT_REGION).strip().lower()
        if region not in REGIONS:
            raise AdapterError(f"{region[:40]!r} isn't a region metacomputer reaches EC2 in ({', '.join(REGIONS)})")
        self.region = region
        self.host = f"ec2.{region}.amazonaws.com"
        self.__key, self.__secret = key, secret
        self.__token = (env.get("AWS_SESSION_TOKEN") or "").strip() or None
        self.account = None         # the account's number, once an answer to a launch gives it
        self._http = http
        self._sleep = sleep or __import__("time").sleep
        self._clock = clock or __import__("time").monotonic
        self._when = when           # tests: a fixed signing time
        self._wall = wall or (lambda: datetime.datetime.now(datetime.timezone.utc))   # now, for a host's 24 hours

    def __repr__(self):
        return f"<Amazon EC2 API in {self.region}>"

    def cloud(self, what):
        """`metacomputer cloud WHAT aws`, as the person types it to work in this region whatever their AWS_REGION is."""
        return f"AWS_REGION={self.region} metacomputer cloud {what} aws"

    def scrub(self, text, cap=300):
        """Text from EC2 (an error's message or code, a connection's error) fit to print: control characters out, the
        secret key, the session token and the access key's id replaced, then anything else credential-shaped, capped."""
        out = CONTROL.sub(" ", str(text or ""))
        for v in (self.__secret, self.__token, self.__key):
            if v:
                out = out.replace(v, "[redacted]")
        out = TOKEN_SHAPED.sub(lambda m: m.group(0) if UUID.fullmatch(m.group(0)) else "[redacted]", out)
        return out[:cap]

    # --- HTTP -------------------------------------------------------------------------------------------------
    def call(self, action, params=None, missing_ok=False, what="", settle=False):
        """One Query API call: its answer as plain values (ec2.parse), None for a resource that's gone when
        missing_ok. Throttling (nothing was done) is waited out and sent again whatever the call; a lost answer or
        EC2's passing errors only for AGAIN's calls, which change nothing more when repeated; settle: a resource just
        made, which EC2 can still call unknown for a few seconds (eventual consistency), is asked again. Anything else is
        a ProviderError (Capacity when EC2 has no room)."""
        body = ec2.form(dict(params or {}, Action=action, Version=ec2.VERSION)).encode()
        again = action.startswith(AGAIN)
        tries = 6
        for attempt in range(tries):
            headers = ec2.sign("POST", self.host, "/", "", {"Content-Type": "application/x-www-form-urlencoded; "
                               "charset=utf-8"}, body, self.__key, self.__secret, self.region, when=self._when,
                               session_token=self.__token)
            last = attempt + 1 >= tries
            try:
                status, _rh, answer = self._http("POST", f"https://{self.host}/", headers, body, 60)
            except OSError as e:
                if again and not last:
                    self._sleep(min(2 ** attempt, 20))
                    continue
                if action in ("RunInstances", "AllocateHosts") or action.startswith("Create"):
                    raise LaunchUnknown(f"Amazon EC2's API didn't answer {action} ({self.scrub(e)})") from None
                raise AdapterError(f"Amazon EC2's API didn't answer ({self.scrub(e)})") from None
            if 200 <= status < 300:
                try:
                    return ec2.parse(answer)[1]
                except ec2.BadAnswer as e:
                    raise AdapterError(f"Amazon EC2's API answered with {e}") from None
            code, message = ec2.error_of(answer)
            if code in GONE and missing_ok:
                return None
            if not last and (code in THROTTLED or (settle and code.endswith(".NotFound"))
                             or (again and status >= 500 and code not in CAPACITY)):
                self._sleep(min(2 ** attempt, 20))
                continue
            raise self._scrubbed(self.refused(status, code, message, what or action))
        raise AdapterError("Amazon EC2's API kept failing")      # not reached

    def refused(self, status, code, message="", what=""):
        if code in CAPACITY:
            return Capacity(self.label, status, code, message, what)
        return ProviderError(self.label, status, code, message, what)

    def _pages(self, action, key, params=None):
        out, token = [], None
        for _ in range(100):
            d = self.call(action, dict(params or {}, **({"NextToken": token} if token else {})))
            out += ec2.items((d or {}).get(key))
            token = (d or {}).get("nextToken")
            if not token:
                break
        return out

    def preflight(self):
        """The key works in this region (a read every policy in docs/aws.md allows)."""
        self.availability_zones()

    # --- reads --------------------------------------------------------------------------------------------------
    def availability_zones(self, size=None):
        """The region's availability zones (its own, not local zones); with a size, only those that offer it."""
        zones = sorted(z.get("zoneName") for z in ec2.items((self.call("DescribeAvailabilityZones", ec2.filters(
            ("zone-type", "availability-zone"), ("state", "available"))) or {}).get("availabilityZoneInfo"))
            if isinstance(z, dict) and z.get("zoneName"))
        if size is None:
            return zones
        offered = {o.get("location") for o in self._pages("DescribeInstanceTypeOfferings", "instanceTypeOfferingSet", dict(
            LocationType="availability-zone", **ec2.filters(("instance-type", size))))}
        return [z for z in zones if z in offered]

    def image(self, arch):
        """Canonical's newest Ubuntu 24.04 server image for the architecture: {id, name, root_device}."""
        imgs = ec2.items((self.call("DescribeImages", {"Owner.1": CANONICAL, **ec2.filters(
            ("name", f"ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-{UBUNTU_ARCH[arch]}-server-*"),
            ("architecture", arch), ("state", "available"), ("root-device-type", "ebs"),
            ("virtualization-type", "hvm"))}) or {}).get("imagesSet"))
        imgs = [i for i in imgs if isinstance(i, dict) and i.get("imageOwnerId", CANONICAL) == CANONICAL]
        if not imgs:
            raise AdapterError(f"Amazon EC2 lists no Ubuntu 24.04 image of Canonical's for {arch} in {self.region}")
        i = max(imgs, key=lambda x: (x.get("creationDate") or "", x.get("imageId") or ""))
        return {"id": i["imageId"], "name": i.get("name") or i["imageId"], "root_device": i.get("rootDeviceName") or "/dev/sda1"}

    @staticmethod
    def _instance(i):
        t = ec2.tags(i)
        md = i.get("metadataOptions") if isinstance(i.get("metadataOptions"), dict) else {}
        return {"id": i.get("instanceId"), "name": t.get(TAG), "op": t.get(OP_TAG),
                "state": STATES.get((i.get("instanceState") or {}).get("name"), "UNKNOWN"),
                "shape": i.get("instanceType"), "ad": (i.get("placement") or {}).get("availabilityZone"),
                "created": i.get("launchTime"), "host": i.get("ipAddress") or None,
                "subnet": i.get("subnetId"), "vpc": i.get("vpcId"), "groups": groups_on(i),
                "metadata": md.get("httpEndpoint"), "metadata_applied": md.get("state") == "applied",
                "profile": bool(i.get("iamInstanceProfile"))}

    def _described(self, params):
        out = []
        for r in self._pages("DescribeInstances", "reservationSet", params):
            out += [x for x in ec2.items(r.get("instancesSet")) if isinstance(x, dict)]
        return out

    def instances(self, tag_value=None, op=None):
        """metacomputer's instances in this region (tagged; `tag_value`: that computer's; `op`: that operation's), less
        those terminated or being terminated."""
        found = self._described(ec2.filters(("tag-key", TAG), (f"tag:{TAG}", tag_value), (f"tag:{OP_TAG}", op),
                                            ("instance-state-name", ["pending", "running", "stopping", "stopped"])))
        return [i for i in (self._instance(x) for x in found) if i["name"] and (tag_value is None or i["name"] == tag_value)
                and (op is None or i["op"] == op) and i["state"] not in ("TERMINATED", "TERMINATING")]

    def instance(self, iid):
        """The instance with this id, read by its id: None when it's gone (or terminated); refused when it isn't
        metacomputer's (no tag)."""
        found = self._shown(iid)
        if not found:
            return None
        i = self._instance(found[0])
        if i["state"] == "TERMINATED":
            return None
        if not i["name"]:
            raise AdapterError("that instance has no metacomputer tag at Amazon EC2; metacomputer leaves it alone")
        return i

    def _shown(self, iid):
        d = self.call("DescribeInstances", {"InstanceId.1": iid}, missing_ok=True)
        return [x for r in ec2.items((d or {}).get("reservationSet")) for x in ec2.items(r.get("instancesSet"))]

    def shown(self, iid):
        """Whether EC2 knows this id here at all: an instance that ended is shown for about an hour more."""
        return bool(self._shown(iid))

    def public_ip(self, iid):
        i = self.instance(iid)
        return i and i["host"]

    def wait_state(self, iid, want, timeout=600):
        """Wait until the instance is in state `want` (TERMINATED: gone). An instance just made can be unknown to
        EC2's reads for a few seconds: for its first minute that isn't taken for gone."""
        t0, seen = self._clock(), {}

        def there():
            i = self.instance(iid)
            if i is None and want != "TERMINATED" and self._clock() - t0 < 60:
                return False
            seen["st"] = st = i["state"] if i else "TERMINATED"
            if st == "TERMINATED" and want != "TERMINATED":
                raise AdapterError("the instance was terminated at Amazon EC2")
            return st == want
        try:
            self.wait(there, timeout, f"the instance reaching {want}")
        except AdapterError as e:
            if "didn't happen" in str(e):
                raise AdapterError(f"the instance didn't reach {want} in {int(timeout)} s at Amazon EC2 (it's "
                                   f"{seen.get('st', 'unknown')})") from None
            raise
        return want

    # --- the network (one per region) ---------------------------------------------------------------------------
    def _vpcs(self):
        vpcs = [v for v in ec2.items((self.call("DescribeVpcs", ec2.filters((f"tag:{TAG}", NETWORK_TAG))) or {})
                                     .get("vpcSet")) if isinstance(v, dict) and v.get("state") in ("available", "pending")]
        # EC2 lists no creation time for a VPC: sorted by id, an arbitrary choice, but the same on every Mac and every run.
        return sorted(vpcs, key=lambda v: v.get("vpcId") or "")

    def networks(self):
        return [v["vpcId"] for v in self._vpcs()]

    def gateways(self):
        """Every internet gateway tagged as metacomputer's network in this region: [{id, vpc}], vpc the VPC it's
        attached to, None for one attached to nothing (a create whose answer was lost, an attach that failed, a delete
        after its detach that failed): those are found here, used by make_network and deleted by delete_network."""
        out = []
        for g in ec2.items((self.call("DescribeInternetGateways", ec2.filters((f"tag:{TAG}", NETWORK_TAG))) or {})
                           .get("internetGatewaySet")):
            if not isinstance(g, dict) or not g.get("internetGatewayId") or ec2.tags(g).get(TAG) != NETWORK_TAG:
                continue
            on = [a.get("vpcId") for a in ec2.items(g.get("attachmentSet"))
                  if isinstance(a, dict) and a.get("vpcId") and a.get("state") != "detached"]
            out.append({"id": g["internetGatewayId"], "vpc": on[0] if on else None})
        return out

    def unattached_gateways(self, gws=None):
        return [g["id"] for g in (self.gateways() if gws is None else gws) if not g["vpc"]]

    def _network_of(self, vpc, gws=None):
        """{vpc, igw, route_table, routed, default_route}: its gateway (one of metacomputer's attached to it), its route
        table (metacomputer's, in it), whether that table's route to 0.0.0.0/0 goes through that gateway (routed), and
        whether it has a route to 0.0.0.0/0 at all, whatever it points at (default_route: one through another gateway,
        or one left blackholed by a gateway that's gone, is replaced, never made again)."""
        igws = [g["id"] for g in (self.gateways() if gws is None else gws) if g["vpc"] == vpc]
        rts = [r for r in ec2.items((self.call("DescribeRouteTables", ec2.filters(
            ("vpc-id", vpc), (f"tag:{TAG}", NETWORK_TAG))) or {}).get("routeTableSet")) if isinstance(r, dict)]
        rt = rts[0] if rts else None
        igw = igws[0] if igws else None
        out = [r for r in ec2.items(rt.get("routeSet")) if isinstance(r, dict)
               and r.get("destinationCidrBlock") == "0.0.0.0/0"] if rt else []
        routed = bool(igw) and any(r.get("gatewayId") == igw and r.get("state") != "blackhole" for r in out)
        return {"vpc": vpc, "igw": igw, "route_table": rt["routeTableId"] if rt else None, "routed": routed,
                "default_route": bool(out)}

    def network(self):
        """{vpc, igw, route_table, routed, default_route} of metacomputer's network in this region, or None. If two Macs
        each made one, the one with the lowest VPC id: an arbitrary choice (EC2 lists no creation time for a VPC), but
        the same on every Mac, so new computers all go into one; teardown and doctor look at every one."""
        vpcs = self.networks()
        return self._network_of(vpcs[0]) if vpcs else None

    def make_network(self):
        """metacomputer's network in this region, made (or what's missing of it added): the VPC, its internet gateway
        (one of metacomputer's attached to nothing is attached first: only when there's none is one made), and a route
        table of its own that sends everything out through the gateway (a route to 0.0.0.0/0 through anything else is
        replaced). Called under the lock creates take."""
        tagged = {TAG: NETWORK_TAG, "Name": "metacomputer"}
        n = self.network()
        if n is None:
            d = self.call("CreateVpc", {"CidrBlock": VPC_CIDR, **ec2.tag_spec(1, "vpc", tagged)}, what="the network (VPC)")
            vpc = d["vpc"]["vpcId"]
            self.wait(lambda: any(v["vpcId"] == vpc and v.get("state") == "available" for v in self._vpcs()), 120,
                      "the network becoming available", step=2)
            n = self._network_of(vpc)
        if not n["igw"]:
            n["igw"] = self._gateway_for(n["vpc"], tagged)
            n["routed"] = False
        if not n["route_table"]:
            d = self.call("CreateRouteTable", {"VpcId": n["vpc"], **ec2.tag_spec(1, "route-table", tagged)},
                          what="the route table")
            n["route_table"] = d["routeTable"]["routeTableId"]
            n["default_route"] = False
        if not n["routed"]:
            route = {"RouteTableId": n["route_table"], "DestinationCidrBlock": "0.0.0.0/0", "GatewayId": n["igw"]}
            if n["default_route"]:
                # Its route out points somewhere else (another gateway, or one that's gone: a blackhole): replaced.
                self.call("ReplaceRoute", route, settle=True, what="the route out")
            else:
                self.call("CreateRoute", route, settle=True, what="the route out")
            n["routed"], n["default_route"] = True, True
        return n

    def _gateway_for(self, vpc, tagged):
        """The network's internet gateway, attached: one of metacomputer's attached to nothing, if there is one, else a
        new one. A create whose answer was lost (or that failed with EC2's own error) may have made one, tagged as
        metacomputer's: it's looked for by that tag before anything else is made, so it's never left unknown."""
        free = self.unattached_gateways()
        if not free:
            try:
                d = self.call("CreateInternetGateway", ec2.tag_spec(1, "internet-gateway", tagged),
                              what="the internet gateway")
                free = [d["internetGateway"]["internetGatewayId"]]
            except (LaunchUnknown, ProviderError) as e:
                if isinstance(e, ProviderError) and e.definitive:
                    raise
                seen = {}

                def shows():
                    seen["ids"] = self.unattached_gateways()
                    return bool(seen["ids"])
                try:
                    self.wait(shows, 60, "the internet gateway its create may have made showing", step=5)
                except AdapterError as w:
                    if "didn't happen" not in str(w):
                        raise
                    raise AdapterError("Amazon EC2 didn't answer the internet gateway's create, and none of "
                                       "metacomputer's shows unattached yet: nothing more was made. Run it again later "
                                       "(one that shows then is attached, never a second made); "
                                       f"{self.cloud('teardown')} deletes one left over") from None
                free = seen["ids"]
        igw = free[0]
        try:
            self.call("AttachInternetGateway", {"InternetGatewayId": igw, "VpcId": vpc}, settle=True,
                      what="the internet gateway")
        except ProviderError:
            # Another Mac may have attached it meanwhile (to this same network): taken as it is now, else refused.
            if not any(g["id"] == igw and g["vpc"] == vpc for g in self.gateways()):
                raise
        return igw

    def network_by_id(self, vpc):
        return self._network_of(vpc) if vpc in self.networks() else None

    def _in_vpc(self, vpc):
        """What's left in a network of metacomputer's besides its own parts: computers' subnets, security groups (but
        the VPC's default one) and network ACLs (but its default one: EC2 refuses to delete a VPC while another is in
        it)."""
        subs = [s["subnetId"] for s in ec2.items((self.call("DescribeSubnets", ec2.filters(("vpc-id", vpc))) or {})
                                                 .get("subnetSet")) if isinstance(s, dict)]
        sgs = [g["groupId"] for g in ec2.items((self.call("DescribeSecurityGroups", ec2.filters(("vpc-id", vpc))) or {})
                                               .get("securityGroupInfo")) if isinstance(g, dict) and g.get("groupName") != "default"]
        acls = [a["networkAclId"] for a in self._vpc_acls(vpc) if str(a.get("default")).lower() != "true"]
        return subs, sgs, acls

    def delete_network_by_id(self, vpc):
        """Deletes the network whose VPC is exactly `vpc`, if it's metacomputer's and no computer's subnet, security
        group or network ACL is left in it; never another one."""
        if vpc not in self.networks():
            return False
        if any(self._in_vpc(vpc)):
            return False
        self._delete_network_parts(self._network_of(vpc))
        return True

    def delete_network(self):
        """Deletes every network of metacomputer's in this region (cloud teardown, once no instance is left), with the
        internet gateways of metacomputer's attached to nothing and the Elastic IPs tagged metacomputer's. A computer's
        subnet, security group or network ACL still in any of them stops it, nothing deleted: it's a computer's (another
        Mac's, one being made, or one whose delete didn't finish: vm delete NAME)."""
        done = False
        for vpc in self.networks():
            subs, sgs, acls = self._in_vpc(vpc)
            if subs or sgs or acls:
                raise AdapterError(f"metacomputer's network at Amazon EC2 ({self.region}, {vpc}) still has {len(subs)} "
                                   f"subnet(s), {len(sgs)} security group(s) and {len(acls)} network ACL(s) of a "
                                   f"computer's: nothing was deleted ({self.cloud('status')} lists them; metacomputer vm "
                                   "delete NAME deletes a computer's)")
        for a in self.addresses():
            self.release_address(a["id"])
        gws = self.gateways()
        for vpc in self.networks():
            self._delete_network_parts(self._network_of(vpc, gws))
            done = True
        for igw in self.unattached_gateways():
            self.call("DeleteInternetGateway", {"InternetGatewayId": igw}, missing_ok=True)
            done = True
        return done

    def _delete_network_parts(self, n):
        if n["route_table"]:
            self.call("DeleteRouteTable", {"RouteTableId": n["route_table"]}, missing_ok=True)
        if n["igw"]:
            self.call("DetachInternetGateway", {"InternetGatewayId": n["igw"], "VpcId": n["vpc"]}, missing_ok=True)
            self.call("DeleteInternetGateway", {"InternetGatewayId": n["igw"]}, missing_ok=True)
        self._until_free(lambda: self.call("DeleteVpc", {"VpcId": n["vpc"]}, missing_ok=True), "the network (VPC)")

    def _until_free(self, fn, what, timeout=180):
        """fn() until EC2 stops saying something still depends on it (a network card being deleted with its
        instance)."""
        def done():
            try:
                fn()
                return True
            except ProviderError as e:
                if e.code != "DependencyViolation":
                    raise
                return False
        self.wait(done, timeout, f"deleting {what} (still in use)", step=5)

    # --- each computer's own security group, network ACL and subnet -----------------------------------------
    def _groups(self, name=None, op=None):
        out = []
        for g in ec2.items((self.call("DescribeSecurityGroups", ec2.filters(
                ("tag-key", TAG), (f"tag:{TAG}", name), (f"tag:{OP_TAG}", op))) or {}).get("securityGroupInfo")):
            if not isinstance(g, dict):
                continue
            t = ec2.tags(g)
            if t.get(TAG) and t.get(TAG) != NETWORK_TAG and (name is None or t[TAG] == name) and (op is None or t.get(OP_TAG) == op):
                out.append({"id": g["groupId"], "name": g.get("groupName"), "computer": t[TAG], "op": t.get(OP_TAG),
                            "vpc": g.get("vpcId"), "raw": g})
        return out

    def make_nsg(self, name, egress, op, on_made=None, vpc=None):
        """A new security group of this operation's (never one found by name), in metacomputer's network: its id goes to
        on_made the moment the create returns, then its rules (SSH in; out as EGRESS)."""
        computer_name(name)
        if not isinstance(op, str) or not OP.fullmatch(op):
            raise AdapterError("a security group is made for one operation: its id is 32 hex digits")
        vpc = vpc or (self.network() or self.make_network())["vpc"]
        d = self.call("CreateSecurityGroup", {"GroupName": f"metacomputer-{name}.{op[:12]}", "VpcId": vpc,
                                              "GroupDescription": f"metacomputer {name}: SSH in only",
                                              **ec2.tag_spec(1, "security-group", {TAG: name, OP_TAG: op})},
                      what="the security group")
        sg = d["groupId"]
        if on_made:
            on_made(sg)
        self.call("AuthorizeSecurityGroupIngress", {"GroupId": sg, "IpPermissions.1.IpProtocol": "tcp",
                                                    "IpPermissions.1.FromPort": "22", "IpPermissions.1.ToPort": "22",
                                                    "IpPermissions.1.IpRanges.1.CidrIp": "0.0.0.0/0",
                                                    "IpPermissions.1.IpRanges.1.Description": "metacomputer: SSH, key only"},
                  settle=True, what="the security group's SSH rule")
        self.nsg_egress(sg, egress)
        return sg

    def nsg_owner(self, sg):
        """(computer, operation) the security group with this id is tagged for now, read by its id, or None when it's
        gone."""
        d = self.call("DescribeSecurityGroups", {"GroupId.1": sg}, missing_ok=True)
        gs = [g for g in ec2.items((d or {}).get("securityGroupInfo")) if isinstance(g, dict)]
        if not gs:
            return None
        t = ec2.tags(gs[0])
        return t.get(TAG), t.get(OP_TAG)

    def instance_nsgs(self, iid, known=()):
        """The security groups on the instance now, on any of its network cards. None: the instance is gone."""
        i = self.instance(iid)
        return None if i is None else i["groups"]

    def nsgs_of_op(self, name, op):
        return [g["id"] for g in self._groups(name, op)]

    def nsg(self, name):
        gs = self._groups(name)
        return gs[0]["id"] if gs else None

    def nsg_names(self):
        """The computers that have a security group of metacomputer's in this region (made with, or for, an instance)."""
        return [g["computer"] for g in self._groups()]

    def firewalls(self):
        return [{"id": g["id"], "name": g["name"], "computer": g["computer"], "op": g["op"]} for g in self._groups()]

    def _group(self, sg, settle=True):
        """The security group with this id, read by its id; settle: one just made, which EC2's reads can still call
        unknown for a few seconds, is asked again. Raises when it isn't there (InvalidGroup.NotFound), never taken for a
        group with no rules: a group that doesn't show must never read as one that lets nothing out."""
        d = self.call("DescribeSecurityGroups", {"GroupId.1": sg}, settle=settle, what="the security group")
        gs = [g for g in ec2.items((d or {}).get("securityGroupInfo")) if isinstance(g, dict) and g.get("groupId") == sg]
        if not gs:
            raise AdapterError(f"Amazon EC2 doesn't list the security group {sg}: no rule of it was read or changed")
        return gs[0]

    def groups_by_id(self, ids):
        """The security groups with these ids, read by their ids in one call: {id: group}. Raises when one isn't there."""
        ids = sorted(set(ids))
        if not ids:
            return {}
        d = self.call("DescribeSecurityGroups", {f"GroupId.{i}": g for i, g in enumerate(ids, 1)}, what="security groups")
        out = {g["groupId"]: g for g in ec2.items((d or {}).get("securityGroupInfo")) if isinstance(g, dict)
               and g.get("groupId") in ids}
        if set(out) != set(ids):
            raise AdapterError(f"Amazon EC2 doesn't list the security group(s) {', '.join(sorted(set(ids) - set(out)))}")
        return out

    @staticmethod
    def rules_of(g):
        """A security group's permissions (as DescribeSecurityGroups lists it) as normalised rules."""
        out = []
        for direction, key in (("in", "ipPermissions"), ("out", "ipPermissionsEgress")):
            for p in ec2.items(g.get(key)):
                if isinstance(p, dict):
                    out += normal_permission(direction, p)
        return out

    def nsg_rules(self, sg):
        """The group's rules, read by its id: raises when it isn't there (never an empty list, which reads as off)."""
        return self.rules_of(self._group(sg, settle=False))

    @staticmethod
    def egress_of(rules):
        out = sorted(((r["protocol"], r["ports"], r["addresses"]) for r in rules if r["direction"] == "out"),
                     key=repr)
        if not out:
            return "off"
        if out == [("all", None, ("0.0.0.0/0",))]:
            return "internet"
        return "other"

    def nsg_egress(self, sg, egress):
        """Make the group's outbound rules exactly EGRESS's: everything to 0.0.0.0/0 (internet: the network ACL refuses
        the private ranges), or none (off). The group is read by its id first, waiting out EC2's lag for one just made
        (settle) and raising when it isn't there: a group that doesn't show is never taken for one that lets nothing
        out. Every outbound permission is revoked with all its destinations (revoke_params), and what's left is read
        back the same way; anything but EGRESS raises."""
        egress = check_egress(egress)
        g = self._group(sg, settle=True)
        want = egress_rules(egress)
        if [r for r in self.rules_of(g) if r["direction"] == "out"] == want:
            return
        for p in ec2.items(g.get("ipPermissionsEgress")):
            if isinstance(p, dict):
                self.call("RevokeSecurityGroupEgress", revoke_params(sg, p), missing_ok=True,
                          what="the security group's old outbound rule")
        if egress == "internet":
            self.call("AuthorizeSecurityGroupEgress", {"GroupId": sg, "IpPermissions.1.IpProtocol": "-1",
                                                       "IpPermissions.1.IpRanges.1.CidrIp": "0.0.0.0/0",
                                                       "IpPermissions.1.IpRanges.1.Description":
                                                           "metacomputer: out (its network ACL refuses private ranges)"},
                      what="the security group's outbound rule")
        got = self.egress_of(self.rules_of(self._group(sg, settle=True)))
        if got != egress:
            raise AdapterError(f"the security group's outbound rules read back as {got}, not {egress}")

    def _acls(self, name=None, op=None, ids=None):
        params = {f"NetworkAclId.{i}": x for i, x in enumerate(ids or [], 1)} if ids else ec2.filters(
            ("tag-key", TAG), (f"tag:{TAG}", name), (f"tag:{OP_TAG}", op))
        d = self.call("DescribeNetworkAcls", params, missing_ok=bool(ids))
        return [a for a in ec2.items((d or {}).get("networkAclSet")) if isinstance(a, dict)]

    def _subnets(self, name=None, op=None):
        d = self.call("DescribeSubnets", ec2.filters(("tag-key", TAG), (f"tag:{TAG}", name), (f"tag:{OP_TAG}", op)))
        return [s for s in ec2.items((d or {}).get("subnetSet")) if isinstance(s, dict)
                and ec2.tags(s).get(TAG) not in (None, NETWORK_TAG)]

    def make_subnet(self, name, op, net, zone):
        """The computer's network ACL (its rules: acl_entries) and its subnet, a /28 of the network in `zone`, tagged
        for this computer and operation; the subnet is associated with that ACL and the network's route table, each read
        back, before anything can be launched in it. Returns {subnet, nacl, cidr}."""
        computer_name(name)
        tagged = {TAG: name, OP_TAG: op, "Name": f"metacomputer-{name}"}
        d = self.call("CreateNetworkAcl", {"VpcId": net["vpc"], **ec2.tag_spec(1, "network-acl", tagged)},
                      what="the network ACL")
        nacl = d["networkAcl"]["networkAclId"]
        for number, egress, action, cidr in acl_entries():
            self.call("CreateNetworkAclEntry", {"NetworkAclId": nacl, "RuleNumber": str(number), "Protocol": "-1",
                                                "RuleAction": action, "Egress": "true" if egress else "false",
                                                "CidrBlock": cidr}, settle=True, what="a network ACL rule")
        got = self._acls(ids=[nacl])
        if not got or not acl_ok(ec2.items(got[0].get("entrySet"))):
            raise AdapterError("the network ACL's rules didn't read back as made: nothing is launched in it")
        subnet, cidr = None, None
        for _ in range(8):
            used = [s.get("cidrBlock") for s in ec2.items((self.call("DescribeSubnets", ec2.filters(
                ("vpc-id", net["vpc"]))) or {}).get("subnetSet")) if isinstance(s, dict)]
            cidr = free_block(used)
            if cidr is None:
                raise AdapterError(f"metacomputer's network at Amazon EC2 ({self.region}) has no room for another "
                                   "computer's subnet")
            try:
                d = self.call("CreateSubnet", {"VpcId": net["vpc"], "CidrBlock": cidr, "AvailabilityZone": zone,
                                               **ec2.tag_spec(1, "subnet", tagged)}, what="the subnet")
            except ProviderError as e:
                if e.code == "InvalidSubnet.Conflict":     # another Mac took that block meanwhile: the next free one
                    continue
                raise
            subnet = d["subnet"]["subnetId"]
            break
        if subnet is None:
            raise AdapterError("no free block for the computer's subnet after several tries (other computers being made)")
        # A new subnet starts on its network's default ACL (EC2's own, which nothing is launched under): that
        # association is replaced with the computer's own. EC2 can take a few seconds to list it.
        found = {}

        def association():
            for a in self._vpc_acls(net["vpc"]):
                for x in ec2.items(a.get("associationSet")):
                    if isinstance(x, dict) and x.get("subnetId") == subnet and x.get("networkAclAssociationId"):
                        found["id"] = x["networkAclAssociationId"]
            return "id" in found
        self.wait(association, 60, "the new subnet's network ACL association showing", step=2)
        assoc = found["id"]
        self.call("ReplaceNetworkAclAssociation", {"AssociationId": assoc, "NetworkAclId": nacl}, settle=True,
                  what="the subnet's network ACL")
        self.call("AssociateRouteTable", {"RouteTableId": net["route_table"], "SubnetId": subnet}, settle=True,
                  what="the subnet's route table")
        if self.acl_of_subnet(subnet, net["vpc"]) != nacl:
            raise AdapterError("the subnet's network ACL didn't read back as its own: nothing is launched in it")
        return {"subnet": subnet, "nacl": nacl, "cidr": cidr}

    def _vpc_acls(self, vpc):
        d = self.call("DescribeNetworkAcls", ec2.filters(("vpc-id", vpc)))
        return [a for a in ec2.items((d or {}).get("networkAclSet")) if isinstance(a, dict)]

    def acl_of_subnet(self, subnet, vpc):
        """The id of the network ACL the subnet is associated with now (None: none, or it's gone)."""
        for a in self._vpc_acls(vpc):
            if any(isinstance(x, dict) and x.get("subnetId") == subnet for x in ec2.items(a.get("associationSet"))):
                return a.get("networkAclId")
        return None

    def delete_nsg_by_id(self, sg, name, op=None, parts=None):
        """Deletes the security group `sg`, and the subnet(s) and network ACL(s) made with it (tagged for the same
        computer and operation), only if, read by its id now, it's tagged for computer `name` and operation `op`: never
        another one, and never without an operation to check. Its subnet first (its instance's network card goes with
        the instance), then the network ACL, then the group itself. `parts`: the computer's, listed once (parts_of)."""
        who = self.nsg_owner(sg)
        if who is None or not op or who != (name, op):
            return False
        self.delete_parts(name, op, parts)
        self._until_free(lambda: self.call("DeleteSecurityGroup", {"GroupId": sg}, missing_ok=True),
                         "the security group")
        return True

    def parts_of(self, name):
        """What's tagged for computer `name` besides its instances, one listing of each kind (by the computer's tag;
        each operation's are picked out of them here, by its tags): {groups, subnets, acls, addresses}. What's deleted
        through it is taken out of it, so it's never asked twice."""
        return {"groups": self._groups(name), "subnets": self._subnets(name), "acls": self._acls(name),
                "addresses": self.addresses(name)}

    def delete_parts(self, name, op, parts=None):
        """The subnets and network ACLs tagged for this computer and operation, and any Elastic IP tagged for both
        (metacomputer makes none; one tagged so is released with them), whether or not the group they were made with is
        still there. `parts`: parts_of(name), listed once by the caller; else listed here, for this operation."""
        if parts is None:
            parts = {"subnets": self._subnets(name, op), "acls": self._acls(name, op), "addresses": self.addresses(name)}
        for s in list(parts["subnets"]):
            t = ec2.tags(s)
            if t.get(TAG) == name and t.get(OP_TAG) == op:
                self._until_free(lambda sid=s["subnetId"]: self.call("DeleteSubnet", {"SubnetId": sid}, missing_ok=True),
                                 "the subnet")
                parts["subnets"].remove(s)
        for a in list(parts["acls"]):
            t = ec2.tags(a)
            if t.get(TAG) == name and t.get(OP_TAG) == op and str(a.get("default")).lower() != "true":
                self._until_free(lambda aid=a["networkAclId"]: self.call("DeleteNetworkAcl", {"NetworkAclId": aid},
                                                                         missing_ok=True), "the network ACL")
                parts["acls"].remove(a)
        for a in list(parts["addresses"]):
            if a["computer"] == name and a["op"] == op:
                self.release_address(a["id"])
                parts["addresses"].remove(a)

    def subnets(self):
        return [{"id": s["subnetId"], "computer": ec2.tags(s).get(TAG), "op": ec2.tags(s).get(OP_TAG),
                 "cidr": s.get("cidrBlock"), "zone": s.get("availabilityZone")} for s in self._subnets()]

    def network_acls(self):
        return [{"id": a["networkAclId"], "computer": ec2.tags(a).get(TAG), "op": ec2.tags(a).get(OP_TAG),
                 "denies_private": acl_ok(ec2.items(a.get("entrySet")))} for a in self._acls()
                if ec2.tags(a).get(TAG) not in (None, NETWORK_TAG)]

    # --- what metacomputer never makes, released if it's tagged as its ------------------------------------------
    def addresses(self, name=None):
        d = self.call("DescribeAddresses", ec2.filters(("tag-key", TAG), (f"tag:{TAG}", name)))
        return [{"id": a.get("allocationId"), "ip": a.get("publicIp"), "computer": ec2.tags(a).get(TAG),
                 "op": ec2.tags(a).get(OP_TAG), "association": a.get("associationId")}
                for a in ec2.items((d or {}).get("addressesSet")) if isinstance(a, dict) and a.get("allocationId")]

    def release_address(self, aid):
        for a in self.addresses():
            if a["id"] == aid and a["association"]:
                self.call("DisassociateAddress", {"AssociationId": a["association"]}, missing_ok=True)
        self.call("ReleaseAddress", {"AllocationId": aid}, missing_ok=True)

    def keys(self):
        d = self.call("DescribeKeyPairs", ec2.filters(("tag-key", TAG)))
        return [{"id": k.get("keyPairId"), "name": k.get("keyName"), "computer": ec2.tags(k).get(TAG)}
                for k in ec2.items((d or {}).get("keySet")) if isinstance(k, dict)]

    def delete_key_by_id(self, kid, name):
        if not any(k["id"] == kid and k["computer"] == name for k in self.keys()):
            return False
        self.call("DeleteKeyPair", {"KeyPairId": kid}, missing_ok=True)
        return True

    def delete_keys(self, name):
        n = 0
        for k in self.keys():
            if k["computer"] == name:
                self.call("DeleteKeyPair", {"KeyPairId": k["id"]}, missing_ok=True)
                n += 1
        return n

    def boot_volumes(self):
        """Disks of metacomputer's left without an instance (each is deleted with its instance: none, normally)."""
        d = self.call("DescribeVolumes", ec2.filters(("tag-key", TAG), ("status", "available")))
        return [{"id": v.get("volumeId"), "computer": ec2.tags(v).get(TAG)}
                for v in ec2.items((d or {}).get("volumeSet")) if isinstance(v, dict)]

    def inventory(self):
        """What metacomputer has in this region besides instances (cloud status): the network new computers go into,
        every network of metacomputer's there (two, if two Macs each made one), any internet gateway of metacomputer's
        attached to nothing, and each computer's parts."""
        gws = self.gateways()
        nets = [self._network_of(v, gws) for v in self.networks()]
        return {"region": self.region, "network": nets[0] if nets else None, "networks": nets,
                "gateways_unattached": self.unattached_gateways(gws), "security_groups": self.firewalls(),
                "subnets": self.subnets(), "network_acls": self.network_acls(), "key_pairs": self.keys(),
                "elastic_ips": self.addresses(), "disks_left": self.boot_volumes(), **self.hosts_listing()}

    def hosts_listing(self):
        """cloud status's dedicated hosts: each with whether it may be released now; or, when these credentials may not
        list them (no EC2 Mac statements in the policy) or the listing fails, none and why (status goes on)."""
        try:
            return {"dedicated_hosts": [dict(h, releasable_now=self.releasable(h)) for h in self.hosts()]}
        except AdapterError as e:
            return {"dedicated_hosts": [], "dedicated_hosts_unlisted": (
                "these credentials may not list dedicated hosts (no EC2 Mac statements in the policy, docs/aws.md): "
                if host_denied(e) else "") + str(e)[:300]}

    # --- the instance ---------------------------------------------------------------------------------------------
    def launch(self, name, size, subnet, sg, image, user_data, op, host=None, disk_gb=DISK_GB, zone=None):
        """RunInstances, with the operation (and `zone`, when it's one of several tried) as its ClientToken (call() sends
        it again after a lost answer, and EC2 answers with the instance the first sending made; a launch in another zone
        is a request of its own, never taken as a repeat with other parameters). `host`: a dedicated host's id, which the
        instance is placed on (Tenancy=host: an EC2 Mac's). Returns the instance's id."""
        tagged = {TAG: name, OP_TAG: op, "Name": f"metacomputer-{name}"}
        p = {"ImageId": image["id"], "InstanceType": size, "MinCount": "1", "MaxCount": "1",
             "ClientToken": f"{op}-{zone}" if zone else op,
             "UserData": base64.b64encode(user_data_bytes(user_data)).decode(),
             "NetworkInterface.1.DeviceIndex": "0", "NetworkInterface.1.SubnetId": subnet,
             "NetworkInterface.1.SecurityGroupId.1": sg, "NetworkInterface.1.AssociatePublicIpAddress": "true",
             "NetworkInterface.1.DeleteOnTermination": "true",
             "BlockDeviceMapping.1.DeviceName": image["root_device"], "BlockDeviceMapping.1.Ebs.VolumeSize": str(disk_gb),
             "BlockDeviceMapping.1.Ebs.VolumeType": "gp3", "BlockDeviceMapping.1.Ebs.DeleteOnTermination": "true",
             "BlockDeviceMapping.1.Ebs.Encrypted": "true",
             # IMDSv2 only, one hop, no tags in it, no IPv6 endpoint: on for cloud-init's first boot alone (after-first-boot).
             "MetadataOptions.HttpTokens": "required", "MetadataOptions.HttpPutResponseHopLimit": "1",
             "MetadataOptions.HttpEndpoint": "enabled", "MetadataOptions.HttpProtocolIpv6": "disabled",
             "MetadataOptions.InstanceMetadataTags": "disabled",
             "InstanceInitiatedShutdownBehavior": "stop", "Monitoring.Enabled": "false",
             **ec2.tag_spec(1, "instance", tagged), **ec2.tag_spec(2, "volume", tagged),
             **ec2.tag_spec(3, "network-interface", tagged)}
        if size.startswith("t"):
            p["CreditSpecification.CpuCredits"] = "standard"
        if host:
            p.update({"Placement.Tenancy": "host", "Placement.HostId": host})
        try:
            d = self.call("RunInstances", p, what="the instance")
        except Capacity as e:
            raise self._scrubbed(Capacity(self.label, e.status, e.code, f"no {size} free in that zone now ({e.message}): "
                                          "try again later, or another size or region (--region)")) from None
        ins = [x for x in ec2.items((d or {}).get("instancesSet")) if isinstance(x, dict)]
        if len(ins) != 1 or not ins[0].get("instanceId"):
            raise LaunchUnknown("Amazon EC2's answer to the launch named no one instance")
        self.account = account_number(d.get("ownerId"))
        return ins[0]["instanceId"]

    def launched(self, name, op):
        """The instance operation `op` launched for `name`, found by its tags, looked for LAUNCH_LOOKS times LAUNCH_GAP_S
        apart (EC2's listings can lag a launch); its id, or None."""
        for i in range(LAUNCH_LOOKS):
            if i:
                self._sleep(LAUNCH_GAP_S)
            got = self.instances(name, op)
            if got:
                return got[0]["id"]
        return None

    def action(self, iid, what):
        if what == "START":
            self.call("StartInstances", {"InstanceId.1": iid}, what="to start the instance")
        elif what == "SOFTSTOP":
            self.call("StopInstances", {"InstanceId.1": iid}, what="to stop the instance")
        elif what == "STOP":
            self.call("StopInstances", {"InstanceId.1": iid, "Force": "true"}, what="to stop the instance at once")
        else:
            raise AdapterError(f"no such action: {what}")

    def terminate(self, iid):
        self.call("TerminateInstances", {"InstanceId.1": iid}, missing_ok=True)

    def metadata_disable(self, iid):
        """Asks EC2 to turn the instance's metadata service off (HttpEndpoint=disabled); nothing is waited for. A stopped
        instance takes it at its next start (its state reads pending until then)."""
        self.call("ModifyInstanceMetadataOptions", {"InstanceId": iid, "HttpEndpoint": "disabled"},
                  what="to turn the instance's metadata service off")

    def metadata_read_off(self, iid, timeout=120):
        """Reads the instance's metadata service back until it's disabled and applied (a change EC2 is still applying
        reads pending, and its reads can show the old setting for a while after the change was accepted), for up to
        `timeout` s: AdapterError, saying what it last read, when it isn't disabled and applied by then, or the instance
        is gone."""
        seen = {}

        def applied():
            i = self.instance(iid)
            if i is None:
                raise AdapterError("the instance is gone from Amazon EC2")
            seen["md"] = f"{i['metadata'] or 'unknown'}, {'applied' if i['metadata_applied'] else 'not applied yet'}"
            return i["metadata"] == "disabled" and i["metadata_applied"]
        try:
            self.wait(applied, timeout, "the metadata service going off", step=2)
        except AdapterError as e:
            if "didn't happen" in str(e):
                raise AdapterError(f"its metadata service didn't read back off in {int(timeout)} s ({seen.get('md')})") \
                    from None
            raise
        return "off"

    def metadata_off(self, iid):
        """The instance's metadata service turned off (HttpEndpoint=disabled), from outside, and read back applied: for
        a running instance (a stopped one applies it only at its start: metadata_disable, then start, then
        metadata_read_off)."""
        self.metadata_disable(iid)
        return self.metadata_read_off(iid)

    # --- EC2 Mac: dedicated hosts and Amazon's macOS image ----------------------------------------------------
    def mac_image(self):
        """Amazon's newest macOS image for Apple-silicon Mac instances (owner alias amazon, architecture arm64_mac,
        named amzn-ec2-macos-*-arm64, macOS MAC_MIN_VERSION or later): {id, name, root_device}. Any image of another
        owner in the answer is left out."""
        imgs = ec2.items((self.call("DescribeImages", {"Owner.1": AMAZON, **ec2.filters(
            ("name", MAC_IMAGE_NAME), ("architecture", MAC_ARCH), ("state", "available"),
            ("root-device-type", "ebs"))}) or {}).get("imagesSet"))
        imgs = [i for i in imgs if isinstance(i, dict) and i.get("imageOwnerAlias") == AMAZON
                and (mac_version(i.get("name")) or (0, 0)) >= MAC_MIN_VERSION]
        if not imgs:
            raise AdapterError(f"Amazon EC2 lists no macOS image of Amazon's (macOS {MAC_MIN_VERSION[0]}."
                               f"{MAC_MIN_VERSION[1]} or later, Apple silicon) in {self.region}")
        i = max(imgs, key=lambda x: (x.get("creationDate") or "", x.get("imageId") or ""))
        return {"id": i["imageId"], "name": i.get("name") or i["imageId"], "root_device": i.get("rootDeviceName") or "/dev/sda1"}

    def _host(self, h):
        t = ec2.tags(h)
        props = h.get("hostProperties") if isinstance(h.get("hostProperties"), dict) else {}
        allocated = aws_time(h.get("allocationTime"))
        after = allocated + datetime.timedelta(hours=HOST_MINIMUM_HOURS) if allocated else None
        return {"id": h.get("hostId"), "state": h.get("state") or "unknown", "size": props.get("instanceType"),
                "zone": h.get("availabilityZone"), "allocated": allocated.isoformat() if allocated else None,
                "release_after": after.isoformat() if after else None,
                "instances": [x.get("instanceId") for x in ec2.items(h.get("instances")) if isinstance(x, dict)
                              and x.get("instanceId")],
                "tag": t.get(TAG), "op": t.get(OP_TAG), "account": account_number(h.get("ownerId")),
                **claim_of(t.get(CLAIM_TAG))}

    def hosts(self):
        """metacomputer's dedicated hosts in this region (tagged metacomputer=dedicated-host), less released ones."""
        found = self._pages("DescribeHosts", "hostSet", ec2.filters((f"tag:{TAG}", HOST_TAG)))
        out = [self._host(h) for h in found if isinstance(h, dict) and h.get("hostId")]
        return [h for h in out if h["tag"] == HOST_TAG and h["state"] in HOST_LIVE]

    def host_shown(self, hid):
        """The dedicated host with this id, read by its id, whatever its state (EC2 shows a released one for a while):
        None when EC2 doesn't know it here, in this account and region; refused when it isn't metacomputer's (no tag)."""
        d = self.call("DescribeHosts", {"HostId.1": hid}, missing_ok=True)
        found = [x for x in ec2.items((d or {}).get("hostSet")) if isinstance(x, dict) and x.get("hostId") == hid]
        if not found:
            return None
        h = self._host(found[0])
        if h["tag"] != HOST_TAG:
            raise AdapterError(f"the dedicated host {hid} has no metacomputer tag at Amazon EC2; metacomputer leaves it "
                               "alone")
        return h

    def dedicated_host(self, hid):
        """The same while it's allocated: None for one that's released, or that EC2 doesn't know here."""
        h = self.host_shown(hid)
        return h if h and h["state"] in HOST_LIVE else None

    def claimed(self, h, op=None, now=None):
        """Whether another setup's claim on host h is live (CLAIM_S from its time): one by `op` isn't another's."""
        if not h.get("claim_op") or h["claim_op"] == op:
            return False
        at = aws_time(h.get("claim_at"))
        now = now or self._wall()
        return at is not None and now < at + datetime.timedelta(seconds=CLAIM_S)

    def releasable(self, h, now=None, op=None):
        """Whether a host may be released now: no instance on it, its 24 hours over, and no live claim on it but `op`'s
        (a setup about to launch on it, here or on another Mac)."""
        now = now or self._wall()
        after = aws_time(h.get("release_after")) if h.get("release_after") else None
        return not h["instances"] and after is not None and now >= after and not self.claimed(h, op, now)

    def now_tag(self):
        return self._wall().astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    def claim_host(self, hid, op):
        """This setup's claim on the dedicated host `hid` (metacomputer's, free: no instance, no live claim but its own),
        written (CreateTags of the claim alone: docs/aws.md's ClaimItsOwnDedicatedHosts), then read back after
        CLAIM_SETTLE_S: True only when it's still this operation's (two setups that claim at once both read the one written
        last). Raises when the host isn't metacomputer's or isn't free."""
        if not OP.fullmatch(op or ""):
            raise AdapterError("a dedicated host is claimed for one operation: its id is 32 hex digits")
        h = self.dedicated_host(hid)
        if h is None or h["state"] != "available" or h["instances"] or self.claimed(h, op):
            return False
        self.call("CreateTags", {"ResourceId.1": hid, "Tag.1.Key": CLAIM_TAG, "Tag.1.Value": f"{op} {self.now_tag()}"},
                  what="the claim on the dedicated host")
        self._sleep(CLAIM_SETTLE_S)
        return self.holds_claim(hid, op)

    def unclaim_host(self, hid, op):
        """This setup's claim on `hid` let go (the claim tag emptied), if it's still this operation's: a setup that ended
        or failed leaves the host free for the next at once. Best effort (False when it couldn't be read or written)."""
        try:
            h = self.dedicated_host(hid)
            if h is None or h["claim_op"] != op:
                return False
            self.call("CreateTags", {"ResourceId.1": hid, "Tag.1.Key": CLAIM_TAG, "Tag.1.Value": ""},
                      what="the claim on the dedicated host")
            return True
        except AdapterError:
            return False

    def holds_claim(self, hid, op):
        """Whether the dedicated host `hid`, read by its id now, is free for operation `op` to launch on: available, no
        instance, and its claim `op`'s."""
        h = self.dedicated_host(hid)
        return bool(h and h["state"] == "available" and not h["instances"] and h["claim_op"] == op)

    def hosts_of_op(self, op):
        """metacomputer's dedicated hosts in this region that operation `op` allocated (its tag): how an allocation whose
        answer was lost is found."""
        return [h for h in self.hosts() if h["op"] == op]

    def allocate_host(self, size, zone, op):
        """A new dedicated host for `size` in `zone`, with the operation and the zone as its ClientToken (a lost answer
        is sent again and EC2 answers with the host the first sending allocated; a request for another zone, after
        InsufficientHostCapacity, is a request of its own, never taken as a repeat with other parameters), tagged metacomputer=dedicated-host and the
        operation, auto-placement and host recovery off. Billed 24 hours at least from now: only ever called after the
        person's own --allocate-host. Its id."""
        if size not in MAC_SIZES:
            raise NotAllocated(f"{size!r} isn't an EC2 Mac size metacomputer allocates ({', '.join(MAC_SIZES)})")
        if not OP.fullmatch(op or ""):
            raise NotAllocated("a dedicated host is allocated for one operation: its id is 32 hex digits")
        try:
            d = self.call("AllocateHosts", {"InstanceType": size, "AvailabilityZone": zone, "Quantity": "1",
                                            "AutoPlacement": "off", "HostRecovery": "off",
                                            "ClientToken": f"{op}-{zone}",
                                            **ec2.tag_spec(1, "dedicated-host", {TAG: HOST_TAG, OP_TAG: op,
                                                                                 CLAIM_TAG: f"{op} {self.now_tag()}",
                                                                                 "Name": "metacomputer"})},
                          what="the dedicated host")
        except ProviderError as e:
            if e.code in QUOTA:
                raise NotAllocated(
                    f"Amazon EC2 refused the dedicated host: this account's quota for {size} hosts in {self.region} is "
                    f"used up ({e.code}; new accounts start at 0). Ask for more in the console: Service Quotas > Amazon "
                    f"EC2 > Running Dedicated {size.split('.')[0]} Hosts. Nothing was allocated") from None
            if isinstance(e, Capacity):
                raise self._scrubbed(Capacity(self.label, e.status, e.code, f"no {size} host free in {zone} now "
                                              f"({e.message}): try again later, or another region (--region). Nothing "
                                              "was allocated")) from None
            raise
        ids = [x for x in ec2.items((d or {}).get("hostIdSet")) if isinstance(x, str) and x]
        if len(ids) != 1:
            raise LaunchUnknown("Amazon EC2's answer to the allocation named no one host")
        return ids[0]

    def release_host(self, hid, op=None):
        """Releases the dedicated host `hid` if, read by its id now, it's metacomputer's, nothing runs on it, its 24
        hours are over and no setup but `op`'s has a live claim on it; anything else leaves it. (released, why): released
        True when EC2 took the release, or shows it as released already; else why it stays. One EC2 doesn't know here
        isn't called released: it may be another account's."""
        h = self.host_shown(hid)
        if h is None:
            return False, "Amazon EC2 doesn't find it with these credentials"
        if h["state"] not in HOST_LIVE:
            return True, "released already"
        if h["instances"]:
            return False, f"an instance runs on it ({', '.join(h['instances'])})"
        after = aws_time(h.get("release_after")) if h.get("release_after") else None
        if after is None or self._wall() < after:
            return False, f"its 24 hours end at {h['release_after'] or 'an unknown time'}"
        if self.claimed(h, op):
            return False, f"a setup claimed it at {h['claim_at']} to launch on it"
        d = self.call("ReleaseHosts", {"HostId.1": hid}, missing_ok=True, what="to release the dedicated host")
        if d is None:
            return True, "released already"     # (it was there a moment ago)
        bad = [x for x in ec2.items(d.get("unsuccessful")) if isinstance(x, dict)]
        if bad or hid not in [x for x in ec2.items(d.get("successful")) if isinstance(x, str)]:
            h = self.host_shown(hid)
            if h is not None and h["state"] not in HOST_LIVE:
                return True, "released already"     # (an earlier sending of this one took it, and its answer was lost)
            err = (bad[0].get("error") if bad and isinstance(bad[0].get("error"), dict) else {}) or {}
            return False, self.scrub(f"Amazon EC2 didn't release it ({err.get('code') or 'no reason given'}: "
                                     f"{err.get('message') or ''})".replace(": )", ")"))
        return True, "released"

    def sweep_hosts(self, keep=(), released=None):
        """Releases every dedicated host of metacomputer's in this region that has no instance and whose 24 hours are
        over, but those in `keep` (one a create is about to use) and those a setup has a live claim on (here or on
        another Mac: releasable). Each is read by its id again first (release_host), so it's safe to run any time and
        again. `released(id)` is called as soon as one is, whatever happens with the next. [(id, released, why)] for each
        that was due."""
        out = []
        for h in self.hosts():
            if h["id"] in keep or not self.releasable(h):
                continue
            ok, why = self.release_host(h["id"])
            if ok and released is not None:
                released(h["id"])
            out.append((h["id"], ok, why))
        return out


class AWS(VPS):
    """Instances metacomputer makes at Amazon EC2."""
    name = "aws"
    manifest = MANIFEST
    API = AWSAPI
    SIZES = SIZES
    DEFAULT_SIZE = DEFAULT_SIZE
    DEFAULT_REGION = DEFAULT_REGION
    REGION = re.compile(r"[a-z]{2}-[a-z]+-[0-9]")
    SOFT_STOP = "api"               # StopInstances asks the guest to shut down (ACPI), then stops it
    SEES_GUEST_POWEROFF = True      # a guest that powers itself off is a stopped instance (InstanceInitiatedShutdownBehavior)
    STOP_WAIT_S = 900               # EC2 gives the guest minutes to shut down before it stops it anyway: waited for
    takes_key = False               # no key pair: the first boot's accounts get their keys from the user-data
    thing = "instance"
    # Its security groups (and the subnet and network ACL made with each) are acted on only as the computer's record
    # names them: by the ids recorded, and by the marks of the operations recorded for it, each read by its id and its
    # tags checked (lib/remote.py)
    groups_by_record = True
    GROUPS_IN_CONSOLE = "VPC > Security groups, tag metacomputer, in the region; then its subnet and network ACL"
    # `cloud setup` and a create may add what's missing of the region's shared network (its gateway, its route out),
    # which every computer there uses: every one of them waits during a handoff (lib/remote.py, lib/handoff_gate.py).
    SHARED_NETWORK_CHANGES = True
    # Its API answers for one region at a time: what lib/remote.py records of a launch it couldn't settle carries the
    # region it was made in (api_region), and is looked for there again (in_region), never only in the command's.
    REGIONAL_API = True
    REGION_FROM = "AWS_REGION"      # how a command names the region it works in (region_stated)
    PRICES_READ = "2026-11-30"

    @classmethod
    def region_of(cls, region):
        r = (region or cls.DEFAULT_REGION).strip().lower()
        if r not in REGIONS:
            raise NotSupported(cls.name, "region", f"{str(region)[:40]!r} isn't a region metacomputer reaches Amazon EC2 "
                               f"in: {', '.join(REGIONS)}")
        return r

    def witness(self, name, st):
        """Its own security group, as at every provider; or the network it was made in (its VPC, by the id recorded); or
        its instance, which EC2 shows for a while after it ended: each is in one account and one region only."""
        return (super().witness(name, st) or bool(st.get("vpc") and self.api.network_by_id(st["vpc"]))
                or bool(st.get("instance") and self.api.shown(st["instance"])))

    def look_for(self, name, op):
        """Where the person looks for what operation `op` may have made: the EC2 console and the aws command, in the
        region this adapter works in (the computer's)."""
        try:
            r = self.api_region()
        except (AdapterError, ValueError):
            r = None
        where, flag = (r, f" --region {r}") if r else ("the computer's region", "")
        return (f"the EC2 console in {where} (Instances, tag metacomputer-op = {op}), or: aws ec2 describe-instances"
                f"{flag} --filters Name=tag:metacomputer-op,Values={op}")

    def _region(self):
        """The region this adapter's API works in: the one its computer was made in, as its record says while it names
        an instance or a launch that didn't finish (whatever its settings or the command say now: EC2 finds it only
        there); else its computer's REGION (the one computer lib/remote.py makes it with), else AWS_REGION, else
        us-east-2."""
        made = {st["region"] for st in self.states.values()
                if (st.get("instance") or st.get("launching")) and isinstance(st.get("region"), str) and st["region"]}
        mine = made or {s.get("REGION") for s in self.computers.values()
                        if s.get("PROVIDER") == self.name and s.get("REGION")}
        if len(mine) > 1:
            raise AdapterError("computers in more than one region: one adapter works in one region")
        if mine:
            return self.region_of(mine.pop())
        return self.region_of((self._env or {}).get("AWS_REGION") if self._env is not None else os.environ.get("AWS_REGION"))

    @property
    def api(self):
        if self._api is None:
            self._api = AWSAPI(self._env, self._http, region=self._region())
        return self._api

    def api_region(self):
        """The region this adapter's API works in (no request is sent)."""
        return self._api.region if self._api is not None else self._region()

    def region_stated(self):
        """Whether the command named the region this adapter works in (a computer's REGION, or AWS_REGION in its
        environment) rather than taking the default. Read from those settings only, never from whether an API was
        already made (an earlier lookup makes one in the default region)."""
        env = self._env if self._env is not None else os.environ
        return bool(any(s.get("PROVIDER") == self.name and s.get("REGION") for s in self.computers.values())
                    or (env.get("AWS_REGION") or "").strip())

    def in_region(self, region):
        """This adapter, or one like it (the same credentials, way to the API and lock) working in `region`."""
        region = self.region_of(region)
        if region == self.api_region():
            return self
        env = dict(self._env if self._env is not None else os.environ)
        env["AWS_REGION"] = region
        return type(self)(env=env, http=self._http, network_lock=self._network_lock)

    # lifecycle
    def create(self, name, region=None, size=None, persist="auto", user_data=None, egress="internet", op=None,
               made=None, public_key=None):
        """Make the instance for `name`: the network (once), then the computer's own security group, network ACL and
        subnet (under the lock, the group journaled to `made` as it's made), then the instance, in the first zone with
        room for it (launch_in_zones), with the operation and that zone as its ClientToken. Returns {instance, ad (its
        zone), shape, size, image, arch, nsg, subnet, nacl, vpc, region, account (its number, where the launch's answer
        gave it)}."""
        computer_name(name)
        from cloud import capabilities
        try:
            capabilities.choose_persist(self.manifest, persist)
        except capabilities.Unavailable as e:
            raise NotSupported(self.name, "PERSIST", str(e)) from None
        sz, rg = self.size_of(size), self.region_of(region)
        check_egress(egress)
        if not user_data:
            raise AdapterError("a new computer needs its user-data (lib/cloud/guest.py; metacomputer vm create makes it)")
        user_data_bytes(user_data)
        op = op or uuid.uuid4().hex
        if not OP.fullmatch(op):
            raise AdapterError("an operation id is 32 hex digits")
        made = made or (lambda what, rid: None)
        api = self.api
        if api.region != rg:
            raise AdapterError(f"{name}'s region is {rg}, but this command works in {api.region}")
        api.preflight()
        if api.instances(name):
            raise AdapterError(f"Amazon EC2 has an instance for {name} already in {rg} ({api.cloud('status')})")
        zones = api.availability_zones(sz)
        if not zones:
            raise NotSupported(self.name, "size", f"no availability zone in {rg} offers {sz}: another size or region")
        img = api.image(self.arch(sz))
        with self._network_lock():
            # What this operation makes is told to `made` the moment its create returns: the network (when this
            # operation made it) and the computer's security group, which is made first, so everything made after it is
            # found by this operation's tags whatever happens next.
            new_net = api.network() is None
            net = api.make_network()
            if new_net:
                made("made_network", net["vpc"])
            sg = api.make_nsg(name, egress, op=op, on_made=lambda gid: made("made_nsg", gid), vpc=net["vpc"])
            sub = api.make_subnet(name, op, net, zones[0])
        iid, zone, sub = self.launch_in_zones(name, sz, zones, sub, sg, net, img, user_data, op, made)
        try:
            made("made_instance", iid)       # journaled before anything else is asked of it
            made("launch_state", "made")
        except Exception:
            with contextlib.suppress(Exception):
                api.terminate(iid)           # one that can't be recorded is terminated at once
            raise
        return {"instance": iid, "ad": zone, "shape": sz, "size": sz, "image": img["name"], "arch": self.arch(sz),
                "nsg": sg, "subnet": sub["subnet"], "nacl": sub["nacl"], "vpc": net["vpc"], "region": rg,
                **({"account": api.account} if api.account else {})}

    def launch_in_zones(self, name, size, zones, sub, sg, net, image, user_data, op, made):
        """The instance, asked for in each of `zones` in turn (`sub`: the first one's subnet, made already): EC2 can have
        no room for a size in one zone while another has some. Only its capacity refusal moves on, and EC2 sends that as a
        500, which alone proves nothing. So the same request is sent once more: its ClientToken makes EC2 answer with the
        instance if the first sending made one, however late its listings are. Refused again, and with no instance under
        the operation's tag either, the zone is full: one EC2 did launch is used, never a second. A second sending or a
        look that fails stops there, the launch left unresolved in the journal ("sent"), as after a lost answer. Each
        zone's launch has a subnet and network ACL of its own (the full zone's are deleted first) and its own
        ClientToken. Every other answer ends it: a refusal is journaled and said, a lost answer left for the tags. Every
        zone full: Capacity, naming them, with nothing launched. Returns (instance, zone, its subnet's parts)."""
        api, full, last = self.api, [], None
        for zone in zones:
            if full:
                with self._network_lock():
                    api.delete_parts(name, op)
                    sub = api.make_subnet(name, op, net, zone)
            made("launch_state", "sent")     # from here an instance may exist: the journal says so before the call
            ask = functools.partial(api.launch, name, size, sub["subnet"], sg, image, user_data, op, zone=zone)
            try:
                return ask(), zone, sub
            except Capacity as e:
                try:
                    try:
                        iid = ask()          # the same request: the instance the first one made, one made now, or no again
                    except Capacity:
                        iid = api.launched(name, op)
                except AdapterError:
                    raise e from None        # unsure what it made
                if iid is not None:
                    return iid, zone, sub
                made("launch_state", "refused")
                full.append(zone)
                last = e
            except ProviderError as e:
                if e.definitive:
                    made("launch_state", "refused")
                raise
        raise Capacity(api.label, last.status, last.code, f"no {size} free in {api.region} ({', '.join(full)}) now: try again "
                       "later, or another size or region (--region). Nothing was launched")

    def after_first_boot(self, name):
        """The step once its first boot has reported in (lib/remote.py after-first-boot, run by the build as soon as its
        SSH answers): its metadata service turned off from outside, read back. Done again it changes nothing."""
        st = self._state(name)
        cur = self.api.instance(st["instance"])
        if cur is None:
            raise AdapterError(f"{name}'s instance is gone from Amazon EC2")
        if cur["profile"]:
            raise AdapterError(f"{name}'s instance has an instance profile (AWS credentials in it), which metacomputer "
                               "never gives one: delete it (metacomputer vm delete) and look at who added it")
        if cur["metadata"] != "disabled" or not cur["metadata_applied"]:
            self.api.metadata_off(st["instance"])
        return {"metadata": "off"}

    def wake(self, name, guest_up=None):
        """Start it (lib/cloud/vps.py). Once its first boot has turned its metadata service off, that's kept so whoever
        turned it back on since (someone with the account's keys): an instance still stopping or starting is let settle
        first (EC2 takes no metadata change then); a stopped one is sent the change before it starts (EC2 applies it at
        the start, so nothing waits for it before); a running one has it applied. Once it runs, the metadata service is
        read back disabled and applied, a change that was still pending included; anything else fails, saying so."""
        st = self._state(name)
        if (st.get("after_first_boot") or {}).get("metadata") != "off":
            return super().wake(name, guest_up=guest_up)
        api, iid = self.api, st["instance"]
        cur = api.instance(iid)
        if cur is not None and cur["state"] in ("STOPPING", "STARTING"):
            api.wait_state(iid, "STOPPED" if cur["state"] == "STOPPING" else "RUNNING", timeout=self.STOP_WAIT_S)
            cur = api.instance(iid) or cur
        if cur is not None and cur["metadata"] != "disabled":
            if cur["state"] == "RUNNING":
                api.metadata_off(iid)
            else:
                api.metadata_disable(iid)
        out = super().wake(name, guest_up=guest_up)
        try:
            api.metadata_read_off(iid)
        except AdapterError as e:
            raise AdapterError(f"{name} started, but {e}: its metadata service may answer inside it. Stop it "
                               f"(metacomputer --vm {name} stop) and look at who changed its metadata options; start "
                               "turns it off again") from None
        return out

    def delete(self, name):
        st = self._state(name)
        if self.api.instance(st["instance"]) is not None:
            self.api.terminate(st["instance"])
            self.api.wait_state(st["instance"], "TERMINATED", timeout=900)
        self.delete_groups(name, st)

    @staticmethod
    def recorded_ops(st):
        """Every operation this Mac's record says it started for the computer (lib/remote.py keeps them: `ops`)."""
        ops = [o for o in (st.get("op"), st.get("launching"), *(st.get("ops") or [])) if isinstance(o, str)]
        return [o for o in dict.fromkeys(ops) if OP.fullmatch(o)]

    def delete_groups(self, name, st):
        """The computer's security groups, with the subnet and network ACL made with each, as its record names them and
        nothing found by name: the ids it recorded, each read by its id and deleted only while tagged for `name` and one
        of the operations this Mac recorded for it; then any tagged for `name` and one of those operations (one whose
        create answer, or whose clean-up, was lost), and the subnets and network ACLs of those operations whose group is
        gone already. What's tagged for `name` is listed once, each kind in one call (parts_of), and each operation's
        is picked out of it by its tags: never a listing per operation. Returns the group ids deleted."""
        ops = self.recorded_ops(st)
        api = self.api
        parts = api.parts_of(name)
        gone = []
        for gid in dict.fromkeys(g for g in (st.get("nsg"), st.get("made_nsg")) if isinstance(g, str) and g):
            who = api.nsg_owner(gid)
            if who and who[0] == name and who[1] in ops and api.delete_nsg_by_id(gid, name, who[1], parts):
                gone.append(gid)
        for op in ops:
            for g in [g for g in parts["groups"] if g["op"] == op and g["computer"] == name]:
                if g["id"] not in gone and api.delete_nsg_by_id(g["id"], name, op, parts):
                    gone.append(g["id"])
            api.delete_parts(name, op, parts)
        return gone

    def status(self, name):
        out = super().status(name)
        st = self.states.get(name) or {}
        if st.get("instance") and out.get("state") != "absent":
            cur = self.api.instance(st["instance"])
            if cur:
                out["metadata"] = ("on" if cur["metadata"] != "disabled" else "off" if cur["metadata_applied"]
                                   else "off, not applied yet")
                out["region"] = self.api.region
        return out

    # connection
    def setup(self):
        """Checks the key in the region and makes the network (or finds it)."""
        api = self.api
        api.preflight()
        with self._network_lock():
            n = api.make_network()
        return {"ok": True, "region": api.region, "network": n,
                "note": "each computer gets its own subnet, network ACL (private ranges refused both ways) and security "
                        "group (SSH in only), made with it and deleted with it"}

    def doctor(self):
        """The key, every network of metacomputer's in the region (its gateway and route out), any gateway of
        metacomputer's attached to nothing, and for each instance what's on it now, never what's found by its name:
        every security group attached to it (all of them: an extra one fails), the network ACL associated with its
        subnet in its own VPC, its metadata service, and no instance profile."""
        out = []
        try:
            api = self.api
            api.preflight()
            servers = api.instances()
        except AdapterError as e:
            return [{"check": "credentials", "ok": False, "detail": str(e)}]
        out.append({"check": "credentials", "ok": True, "detail": f"the API answered in {api.region}"})
        gws = api.gateways()
        nets = api.networks()
        for vpc in nets:
            n = api._network_of(vpc, gws)
            out.append({"check": f"network {vpc}: its internet gateway attached, its route out through it",
                        "ok": bool(n["igw"] and n["route_table"] and n["routed"]),
                        "detail": "ok" if n["routed"] else ("no gateway" if not n["igw"] else "no route table"
                                                            if not n["route_table"] else "its route out isn't through it")})
        if not nets:
            out.append({"check": "network", "ok": True, "detail": "none yet (made with the first computer)"})
        elif len(nets) > 1:
            out.append({"check": "networks", "ok": True, "detail": f"{len(nets)} (two Macs each made one): new computers "
                        f"go into {nets[0]}; {api.cloud('teardown')} deletes them once no computer is left"})
        free = api.unattached_gateways(gws)
        out.append({"check": "no internet gateway of metacomputer's left attached to nothing", "ok": not free,
                    "detail": ", ".join(free) + f" ({api.cloud('setup')} attaches one; {api.cloud('teardown')} deletes "
                    "them)" if free else "none"})
        for i in servers:
            try:
                groups = api.groups_by_id(i["groups"])
            except AdapterError as e:
                groups, err = {}, str(e)
            else:
                err = None
            rules = [r for g in groups.values() for r in api.rules_of(g)]
            own = [g for g in groups.values() if ec2.tags(g).get(TAG) == i["name"] and ec2.tags(g).get(OP_TAG) == i["op"]]
            out.append({"check": f"{i['name']}: the only security group on it is its own",
                        "ok": bool(groups) and len(groups) == len(own) == 1,
                        "detail": err or (", ".join(sorted(groups)) if groups else "none on it")})
            inbound = sorted((r["protocol"], r["ports"], r["addresses"]) for r in rules if r["direction"] == "in")
            out.append({"check": f"{i['name']}: its security groups let in SSH only",
                        "ok": bool(groups) and inbound == [("tcp", "22", ("0.0.0.0/0",))],
                        "detail": f"{len(inbound)} inbound rule(s) in {len(groups)} group(s)"})
            eg = api.egress_of(rules) if groups else None
            out.append({"check": f"{i['name']}: its security groups let out everything or nothing (EGRESS)",
                        "ok": eg in ("internet", "off"), "detail": eg or "no security group"})
            acl_id = api.acl_of_subnet(i["subnet"], i["vpc"]) if i["subnet"] and i["vpc"] else None
            acl = (api._acls(ids=[acl_id]) or [None])[0] if acl_id else None
            out.append({"check": f"{i['name']}: the network ACL on its subnet refuses the private ranges both ways",
                        "ok": bool(acl) and str(acl.get("default")).lower() != "true"
                        and acl_ok(ec2.items(acl.get("entrySet"))),
                        "detail": f"{acl_id} ({ec2.tags(acl).get(TAG) or 'untagged'})" if acl else
                        "no network ACL associated with its subnet"})
            out.append({"check": f"{i['name']}: its metadata service is off (after its first boot)",
                        "ok": i["metadata"] == "disabled" and i["metadata_applied"],
                        "detail": f"{i['metadata'] or 'unknown'}{'' if i['metadata_applied'] else ' (not applied yet)'}"})
            out.append({"check": f"{i['name']}: no instance profile (no AWS credentials in it)", "ok": not i["profile"],
                        "detail": "none" if not i["profile"] else "it has one"})
        out.append({"check": "instances", "ok": True, "detail": f"{len(servers)} in {api.region}"})
        try:
            due = [h["id"] for h in api.hosts() if api.releasable(h)]
        except AdapterError as e:
            out.append({"check": "EC2 Mac dedicated hosts", "ok": False, "detail": str(e)})
        else:
            out.append({"check": "no EC2 Mac dedicated host of metacomputer's left with nothing on it past its 24 hours",
                        "ok": not due, "detail": (", ".join(due) + ": billing for nothing "
                                                  f"({api.cloud('teardown')} releases it)") if due else "none"})
        return out

    # cost
    def rates(self, size=None, region=None):
        sz = self.size_of(size)
        arch, cpus, mem, disk, per_hour = self.SIZES[sz]
        disk_hour = round(disk * GP3_GB_MONTH / 730, 5)
        awake = round(per_hour + IPV4_PER_HOUR + disk_hour, 5)
        note = (f"{sz}: {cpus} vCPU, {mem} GB, {disk} GB disk, {arch}, at Amazon EC2's on-demand list price in us-east-2 "
                f"(read {self.PRICES_READ}; other regions differ), with its public IPv4 address and its disk. "
                + self.manifest["billing"]["note"])
        return {"awake_per_hour": awake, "asleep_per_hour": disk_hour, "currency": "USD", "note": note}


ADAPTER = AWS
