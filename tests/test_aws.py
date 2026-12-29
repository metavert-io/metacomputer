#!/usr/bin/env python3
"""Amazon EC2 (docs/aws.md), against a stand-in for EC2's Query API, and the OS-aware layer (which guests each place
offers). No VM, no network, no AWS account.

    python3 tests/test_aws.py

- Signature Version 4 (providers/aws/ec2.py): AWS's own published example (the day's signing key and the signature),
  a session token signed in; the Query API's encoding; its XML answers read into plain values, refused with a
  document type or entities; errors read.
- The OS-aware layer: every manifest's `os` (registered guests only, only the overrides it may have, each guest's
  manifest sound), for_os(); lib/placement.py os-ok (a place that doesn't offer a guest is refused, naming the places
  that do; a size that isn't the guest's there) and oses (each place's guests); `vm create --on aws|hetzner|server --os
  macos` refused in a copy of the checkout with nothing written; `cloud status` with no provider lists them.
- The adapter on the stand-in: the region's network once; each computer's security group first (SSH in only; out
  everything or nothing), its network ACL (every private range denied both ways, before the one allow), its subnet
  associated with both before the launch; RunInstances with the operation and the zone as its ClientToken, in the next
  zone that offers the size when one has no room (never a second instance), IMDSv2 required with a
  hop limit of 1, no key pair, no instance profile, an encrypted disk; a lost answer sent again with the same token (one
  instance), a mismatch refused, throttling waited out, a failed create never sent twice; the metadata service turned
  off after the first boot, read back, and again at start if it came back; egress set and read back; delete and
  teardown (subnet, network ACL, security group, a tagged Elastic IP, the network), each safe to run again; doctor's
  checks; rates.
- Refusals: no credentials (named, never shown), a region or size it doesn't have, an instance without metacomputer's
  tag, one tagged for another operation (lib/remote.py's owned()), errors scrubbed of the keys, the API hosts on
  lib/provider_http.py's allowlist.
- lib/remote.py with it: the journal before the launch, a failed build's abort deleting exactly its operation's parts,
  a lost launch found by its tag, vm delete, after-first-boot recorded, cloud teardown refusing while a computer's
  group is there, then deleting the network.
- And: an unresolved launch looked for in the region it was made in; gateways left attached to nothing; a route out
  replaced; doctor on what's on each instance; two networks; egress read strictly and revoked whole; start and the
  metadata service; the parser refusing a document type or entity in any encoding; the IAM policy against the code; a
  computer called network; vm delete listing each kind once; an operation's leftovers without its group; `cloud status
  --opt=VALUE` with no provider; `--on` checked before a guest's own questions.
"""
import base64
import contextlib
import datetime
import gzip
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.parse

TESTS = os.path.dirname(os.path.abspath(__file__))
LAB = os.path.dirname(TESTS)
sys.path.insert(0, os.path.join(LAB, "lib"))
sys.path.insert(0, TESTS)
import cloud  # noqa: E402
import placement  # noqa: E402
from cloud import capabilities as caps  # noqa: E402
from cloud import guest as cloud_guest  # noqa: E402
from cloud.adapter import AdapterError, NotSupported  # noqa: E402
from cloud.ubuntu_vm import PRIVATE_V4  # noqa: E402
from cloud.vps import Capacity, LaunchUnknown, ProviderError  # noqa: E402

aws = cloud.registry.module("aws")
ec2 = cloud.registry.module("aws", "ec2")
aws_manifest_mod = cloud.registry.module("aws", "manifest")
machost = cloud.registry.module("aws", "machost")
FAILS = []
COUNT = [0]
PY = os.environ.get("MCOMP_TEST_PY") or shutil.which("python3") or sys.executable
# Stand-in credentials, built from a description (no key-like literal in this file).
AKID = "AKIA" + "Q" * 16
SECRET = "s" * 20 + "/" + "S" * 19
TOKEN = "F" * 40 + "session"
REGION = "us-east-2"
ZONES = ("us-east-2a", "us-east-2b", "us-east-2c")
NS = "http://ec2.amazonaws.com/doc/2016-11-15/"
OP1, OP2, OP3 = "a1" * 16, "b2" * 16, "c3" * 16


def check(name, cond, detail=""):
    COUNT[0] += 1
    print(("PASS " if cond else "FAIL ") + name + (f"  ({detail})" if detail and not cond else ""))
    if not cond:
        FAILS.append(name)


def raises(fn, *a, kind=Exception, **k):
    try:
        fn(*a, **k)
    except kind as e:
        return str(e) or type(e).__name__
    except Exception as e:      # noqa: BLE001
        return f"WRONG {type(e).__name__}: {e}"
    return None


# --- the stand-in -------------------------------------------------------------------------------------------------
def to_xml(tag, v):
    if isinstance(v, list):
        return f"<{tag}>" + "".join(to_xml("item", x) for x in v) + f"</{tag}>"
    if isinstance(v, dict):
        return f"<{tag}>" + "".join(to_xml(k, x) for k, x in v.items()) + f"</{tag}>"
    if isinstance(v, bool):
        v = "true" if v else "false"
    return f"<{tag}>{'' if v is None else str(v).replace('&', '&amp;').replace('<', '&lt;')}</{tag}>"


def tagset(t):
    return [{"key": k, "value": v} for k, v in t.items()]


class Err(Exception):
    def __init__(self, code, message="", status=400):
        super().__init__(code)
        self.code, self.message, self.status = code, message, status


class StandIn:
    """EC2's Query API in memory, one region: each request's host, signature and form checked; VPCs, gateways, route
    tables, subnets, network ACLs, security groups, instances, Elastic IPs, key pairs and disks kept, each with its
    tags. `lose[action]`: answers lost after the work is done (a connection reset); `fail[action]`: (status, code,
    count) answered instead of doing it; `lag`: a new instance unknown to its first read by id."""

    def __init__(self, region=REGION):
        self.region = region
        self.account = "111122223333"
        self.zones = tuple(region + z[-1] for z in ZONES)
        self.vpcs, self.igws, self.rts, self.subnets, self.acls, self.sgs = {}, {}, {}, {}, {}, {}
        self.ins, self.eips, self.keys, self.vols = {}, {}, {}, {}
        self.tokens = {}
        self.calls = []
        self.n = 0
        self.lose, self.fail = {}, {}
        self.drop = {}              # action -> how many more sendings get no answer before anything is done
        self.lag = False
        self.sg_lag = False         # a new security group unknown to its first read by id
        self.md_stuck = False       # a metadata change that never reaches applied
        self.md_stale = 0           # reads after a metadata change that still show the old setting
        self.busy = {}              # resource id -> how many more deletes say DependencyViolation
        self.offers = {"t4g.medium": self.zones[1:], "t4g.large": self.zones, "m7g.large": self.zones,
                       "t3.medium": self.zones, "t3.large": self.zones, "m7i.large": self.zones}
        self.signed = []
        # EC2 Mac: dedicated hosts, the account's quota for them (new accounts start at 0), whether EC2 has one free,
        # how many reads a Mac instance stays pending (they take minutes), how many a host stays pending (scrubbed) after
        # its instance ends, and EC2's own clock (a host's 24 hours)
        self.hosts, self.host_tokens = {}, {}
        self.host_quota = 1
        self.host_capacity = True
        self.full_zones = set()         # zones with no Mac host free now (InsufficientHostCapacity)
        self.no_room = set()            # zones with no room for an instance now (InsufficientInstanceCapacity)
        self.launched_then_no_room = 0  # this many sendings of a launch that made its instance answer that all the same
        self.on_no_room = None          # called when a launch is refused for capacity (a test's hook)
        self.made_then_full = 0         # this many allocations make the host and still answer InsufficientHostCapacity
        self.hosts_lag = 0              # a listing by tag (no HostId) misses new hosts this many more times
        self.on_full = None             # called when an allocation is refused for capacity (a test's hook)
        self.mac_pending_reads = 3
        self.scrub_reads = 2
        self.now = datetime.datetime(2026, 12, 1, 0, 0, tzinfo=datetime.timezone.utc)
        self.offers["mac-m4.metal"] = self.zones[:2]

    def nid(self, prefix):
        self.n += 1
        return f"{prefix}-{self.n:017x}"

    def actions(self):
        return [a for a, _p in self.calls]

    def params(self, action):
        return [p for a, p in self.calls if a == action]

    # the wire
    def __call__(self, method, url, headers, body, timeout):
        host = f"ec2.{self.region}.amazonaws.com"
        assert method == "POST" and url == f"https://{host}/", (method, url)
        h = {k.lower(): v for k, v in headers.items()}
        when = datetime.datetime.strptime(h["x-amz-date"], "%Y%m%dT%H%M%SZ").replace(tzinfo=datetime.timezone.utc)
        want = ec2.sign("POST", host, "/", "", {"content-type": h["content-type"]}, body, AKID, SECRET, self.region,
                        when=when, session_token=h.get("x-amz-security-token"))
        self.signed.append(h["authorization"] == want["authorization"] and h["host"] == host)
        params = dict(urllib.parse.parse_qsl(body.decode(), keep_blank_values=True))
        action = params.pop("Action")
        assert params.pop("Version") == ec2.VERSION
        self.calls.append((action, params))
        if self.drop.get(action):
            self.drop[action] -= 1
            raise OSError("connection timed out")
        f = self.fail.get(action)
        if f and f[2] > 0:
            self.fail[action] = (f[0], f[1], f[2] - 1)
            return f[0], {}, self.error(f[1], "made up")
        try:
            out = getattr(self, "a_" + action)(params)
        except Err as e:
            return e.status, {}, self.error(e.code, e.message)
        if self.lose.get(action):
            self.lose[action] -= 1
            raise OSError("connection reset by peer")
        xml = f'<?xml version="1.0" encoding="UTF-8"?><{action}Response xmlns="{NS}"><requestId>r-1</requestId>' + \
              "".join(to_xml(k, v) for k, v in (out or {"return": True}).items()) + f"</{action}Response>"
        return 200, {}, xml.encode()

    @staticmethod
    def error(code, message):
        return (f'<?xml version="1.0" encoding="UTF-8"?><Response><Errors><Error><Code>{code}</Code><Message>'
                f"{message}</Message></Error></Errors><RequestID>e-1</RequestID></Response>").encode()

    # helpers
    @staticmethod
    def filters(p):
        out = {}
        for k, v in p.items():
            if k.startswith("Filter.") and k.endswith(".Name"):
                n = k.split(".")[1]
                out[v] = [p[x] for x in sorted(p) if x.startswith(f"Filter.{n}.Value.")]
        return out

    @staticmethod
    def match(fv, filt):
        for name, values in filt.items():
            have = fv(name)
            if not any(x in values for x in have):
                return False
        return True

    @staticmethod
    def tag_fv(tags, name):
        if name == "tag-key":
            return list(tags)
        if name.startswith("tag:"):
            return [tags[name[4:]]] if name[4:] in tags else []
        return None

    @staticmethod
    def specs(p, kind):
        out = {}
        for k, v in p.items():
            if k.startswith("TagSpecification.") and k.endswith(".ResourceType") and v == kind:
                n = k.split(".")[1]
                for i in range(1, 50):
                    key = p.get(f"TagSpecification.{n}.Tag.{i}.Key")
                    if key is None:
                        break
                    out[key] = p[f"TagSpecification.{n}.Tag.{i}.Value"]
        return out

    def ids(self, p, prefix):
        return [v for k, v in sorted(p.items()) if k.startswith(prefix + ".")]

    def busy_check(self, rid):
        if self.busy.get(rid):
            self.busy[rid] -= 1
            raise Err("DependencyViolation", f"{rid} has a dependent object")

    # zones, offerings, images
    def a_DescribeAvailabilityZones(self, p):
        return {"availabilityZoneInfo": [{"zoneName": z, "zoneState": "available", "zoneType": "availability-zone"}
                                         for z in self.zones]}

    def a_DescribeInstanceTypeOfferings(self, p):
        size = self.filters(p)["instance-type"][0]
        assert p["LocationType"] == "availability-zone"
        return {"instanceTypeOfferingSet": [{"instanceType": size, "locationType": "availability-zone", "location": z}
                                            for z in self.offers.get(size, ())]}

    def a_DescribeImages(self, p):
        if p.get("Owner.1") == aws.AMAZON:
            f = self.filters(p)
            assert f["architecture"] == ["arm64_mac"] and f["name"] == ["amzn-ec2-macos-*-arm64"], f
            return {"imagesSet": [
                {"imageId": "ami-mac14", "name": "amzn-ec2-macos-14.7.1-20261101-000000-arm64", "creationDate":
                 "2026-11-20T00:00:00.000Z", "imageOwnerAlias": "amazon", "rootDeviceName": "/dev/sda1"},
                {"imageId": "ami-mac15old", "name": "amzn-ec2-macos-15.6-20260901-000000-arm64", "creationDate":
                 "2026-09-01T00:00:00.000Z", "imageOwnerAlias": "amazon", "rootDeviceName": "/dev/sda1"},
                {"imageId": "ami-mac15", "name": "amzn-ec2-macos-15.7-20261101-000000-arm64", "creationDate":
                 "2026-11-01T00:00:00.000Z", "imageOwnerAlias": "amazon", "rootDeviceName": "/dev/sda1"},
                {"imageId": "ami-notamazon", "name": "amzn-ec2-macos-26.1-20261125-000000-arm64", "creationDate":
                 "2026-11-25T00:00:00.000Z", "imageOwnerId": "123456789012", "rootDeviceName": "/dev/sda1"}]}
        assert p.get("Owner.1") == aws.CANONICAL, p
        f = self.filters(p)
        arch = f["architecture"][0]
        word = {"arm64": "arm64", "x86_64": "amd64"}[arch]
        assert f["name"] == [f"ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-{word}-server-*"], f
        return {"imagesSet": [
            {"imageId": f"ami-old{word}", "name": f"ubuntu-noble-24.04-{word}-server-20260101", "creationDate":
             "2026-01-01T00:00:00.000Z", "architecture": arch, "rootDeviceName": "/dev/sda1", "imageOwnerId": aws.CANONICAL},
            {"imageId": f"ami-new{word}", "name": f"ubuntu-noble-24.04-{word}-server-20261101", "creationDate":
             "2026-11-01T00:00:00.000Z", "architecture": arch, "rootDeviceName": "/dev/sda1", "imageOwnerId": aws.CANONICAL}]}

    # the network
    def a_CreateVpc(self, p):
        vid = self.nid("vpc")
        self.vpcs[vid] = {"vpcId": vid, "state": "available", "cidrBlock": p["CidrBlock"], "tags": self.specs(p, "vpc")}
        dacl = self.nid("acl")
        self.acls[dacl] = {"networkAclId": dacl, "vpcId": vid, "default": True, "tags": {}, "assoc": {},
                           "entries": [(100, True, "allow", "0.0.0.0/0"), (100, False, "allow", "0.0.0.0/0")]}
        sg = self.nid("sg")
        self.sgs[sg] = {"groupId": sg, "groupName": "default", "vpcId": vid, "tags": {}, "in": [], "out": [("-1", None, "0.0.0.0/0")]}
        return {"vpc": {"vpcId": vid, "state": "pending", "cidrBlock": p["CidrBlock"]}}

    def a_DescribeVpcs(self, p):
        f = self.filters(p)
        return {"vpcSet": [{"vpcId": v["vpcId"], "state": v["state"], "cidrBlock": v["cidrBlock"],
                            "tagSet": tagset(v["tags"])} for v in self.vpcs.values()
                           if self.match(lambda n, v=v: self.tag_fv(v["tags"], n) or [], f)]}

    def a_DeleteVpc(self, p):
        vid = p["VpcId"]
        if vid not in self.vpcs:
            raise Err("InvalidVpcID.NotFound")
        if any(s["vpcId"] == vid for s in self.subnets.values()) or any(
                g["vpcId"] == vid and g["groupName"] != "default" for g in self.sgs.values()) or any(
                g.get("vpc") == vid for g in self.igws.values()) or any(r["vpcId"] == vid for r in self.rts.values()) or any(
                a["vpcId"] == vid and not a["default"] for a in self.acls.values()):
            raise Err("DependencyViolation", "the vpc has dependencies")
        del self.vpcs[vid]
        for d in (self.acls, self.sgs):
            for k in [k for k, x in d.items() if x["vpcId"] == vid]:
                del d[k]

    def a_CreateInternetGateway(self, p):
        gid = self.nid("igw")
        self.igws[gid] = {"id": gid, "vpc": None, "tags": self.specs(p, "internet-gateway")}
        return {"internetGateway": {"internetGatewayId": gid}}

    def a_AttachInternetGateway(self, p):
        g = self.igws.get(p["InternetGatewayId"])
        if not g:
            raise Err("InvalidInternetGatewayID.NotFound")
        if g["vpc"]:
            raise Err("Resource.AlreadyAssociated", "already attached")
        g["vpc"] = p["VpcId"]

    def a_DetachInternetGateway(self, p):
        g = self.igws.get(p["InternetGatewayId"])
        if not g or g["vpc"] != p["VpcId"]:
            raise Err("Gateway.NotAttached")
        g["vpc"] = None

    def a_DeleteInternetGateway(self, p):
        if p["InternetGatewayId"] not in self.igws:
            raise Err("InvalidInternetGatewayID.NotFound")
        del self.igws[p["InternetGatewayId"]]

    def a_DescribeInternetGateways(self, p):
        f = self.filters(p)
        out = []
        for g in self.igws.values():
            def fv(n, g=g):
                if n == "attachment.vpc-id":
                    return [g["vpc"]] if g["vpc"] else []
                return self.tag_fv(g["tags"], n) or []
            if self.match(fv, f):
                out.append({"internetGatewayId": g["id"], "attachmentSet": [{"vpcId": g["vpc"], "state": "available"}]
                            if g["vpc"] else [], "tagSet": tagset(g["tags"])})
        return {"internetGatewaySet": out}

    def a_CreateRouteTable(self, p):
        rid = self.nid("rtb")
        self.rts[rid] = {"id": rid, "vpcId": p["VpcId"], "routes": [], "assoc": {}, "tags": self.specs(p, "route-table")}
        return {"routeTable": {"routeTableId": rid}}

    def a_CreateRoute(self, p):
        r = self.rts[p["RouteTableId"]]
        if any(d == p["DestinationCidrBlock"] for d, _g in r["routes"]):
            raise Err("RouteAlreadyExists", "the route identified by 0.0.0.0/0 already exists")
        r["routes"].append((p["DestinationCidrBlock"], p["GatewayId"]))

    def a_ReplaceRoute(self, p):
        r = self.rts[p["RouteTableId"]]
        if not any(d == p["DestinationCidrBlock"] for d, _g in r["routes"]):
            raise Err("InvalidRoute.NotFound")
        r["routes"] = [(d, p["GatewayId"] if d == p["DestinationCidrBlock"] else g) for d, g in r["routes"]]

    def a_AssociateRouteTable(self, p):
        aid = self.nid("rtbassoc")
        self.rts[p["RouteTableId"]]["assoc"][aid] = p["SubnetId"]
        return {"associationId": aid}

    def a_DeleteRouteTable(self, p):
        r = self.rts.get(p["RouteTableId"])
        if not r:
            raise Err("InvalidRouteTableID.NotFound")
        if r["assoc"]:
            raise Err("DependencyViolation", "the route table has associations")
        del self.rts[p["RouteTableId"]]

    def a_DescribeRouteTables(self, p):
        f = self.filters(p)
        out = []
        for r in self.rts.values():
            def fv(n, r=r):
                return [r["vpcId"]] if n == "vpc-id" else self.tag_fv(r["tags"], n) or []
            if self.match(fv, f):
                out.append({"routeTableId": r["id"], "vpcId": r["vpcId"],
                            "routeSet": [{"destinationCidrBlock": d, "gatewayId": g, "state": "active" if (
                                self.igws.get(g) or {}).get("vpc") == r["vpcId"] else "blackhole"} for d, g in r["routes"]],
                            "associationSet": [{"routeTableAssociationId": a, "subnetId": s, "main": False}
                                               for a, s in r["assoc"].items()], "tagSet": tagset(r["tags"])})
        return {"routeTableSet": out}

    # security groups
    def a_CreateSecurityGroup(self, p):
        if any(g["vpcId"] == p["VpcId"] and g["groupName"] == p["GroupName"] for g in self.sgs.values()):
            raise Err("InvalidGroup.Duplicate")
        gid = self.nid("sg")
        self.sgs[gid] = {"groupId": gid, "groupName": p["GroupName"], "vpcId": p["VpcId"],
                         "tags": self.specs(p, "security-group"), "in": [], "out": [("-1", None, "0.0.0.0/0")],
                         "fresh": self.sg_lag}
        return {"groupId": gid}

    KINDS = (("IpRanges", "CidrIp", ""), ("Ipv6Ranges", "CidrIpv6", "v6:"), ("Groups", "GroupId", "sg:"),
             ("PrefixListIds", "PrefixListId", "pl:"))

    def _perm(self, p):
        """The rules a request's IpPermissions.1 names: one (protocol, ports, destination) for each destination."""
        proto = p["IpPermissions.1.IpProtocol"]
        ports = (p.get("IpPermissions.1.FromPort"), p.get("IpPermissions.1.ToPort")) if "IpPermissions.1.FromPort" in p else None
        out = []
        for key, field, mark in self.KINDS:
            for j in range(1, 50):
                v = p.get(f"IpPermissions.1.{key}.{j}.{field}")
                if v is None:
                    break
                out.append((proto, ports, mark + v))
        return out

    def _sg(self, gid):
        g = self.sgs.get(gid)
        if not g:
            raise Err("InvalidGroup.NotFound")
        return g

    def a_AuthorizeSecurityGroupIngress(self, p):
        self._sg(p["GroupId"])["in"].extend(self._perm(p))

    def a_AuthorizeSecurityGroupEgress(self, p):
        g = self._sg(p["GroupId"])
        rs = self._perm(p)
        if not rs or any(r in g["out"] for r in rs):
            raise Err("InvalidPermission.Duplicate")
        g["out"].extend(rs)

    def a_RevokeSecurityGroupEgress(self, p):
        g = self._sg(p["GroupId"])
        rs = self._perm(p)
        if not rs or any(r not in g["out"] for r in rs):
            raise Err("InvalidPermission.NotFound")
        for r in rs:
            g["out"].remove(r)

    def a_DeleteSecurityGroup(self, p):
        self._sg(p["GroupId"])
        self.busy_check(p["GroupId"])
        if any(p["GroupId"] in self.groups_of(i) and i["state"] != "terminated" for i in self.ins.values()):
            raise Err("DependencyViolation", "in use")
        del self.sgs[p["GroupId"]]

    @staticmethod
    def _perms(rules):
        out = []
        for proto, ports, dest in rules:
            d = {"ipProtocol": proto}
            if ports:
                d.update(fromPort=ports[0], toPort=ports[1])
            if dest.startswith("v6:"):
                d["ipv6Ranges"] = [{"cidrIpv6": dest[3:]}]
            elif dest.startswith("sg:"):
                d["groups"] = [{"groupId": dest[3:], "userId": "123456789012"}]
            elif dest.startswith("pl:"):
                d["prefixListIds"] = [{"prefixListId": dest[3:]}]
            else:
                d["ipRanges"] = [{"cidrIp": dest}]
            out.append(d)
        return out

    def a_DescribeSecurityGroups(self, p):
        ids, f = self.ids(p, "GroupId"), self.filters(p)
        if ids and not all(i in self.sgs for i in ids):
            raise Err("InvalidGroup.NotFound")
        if ids and any(self.sgs[i].get("fresh") for i in ids):      # EC2's reads lag behind a group just made
            for i in ids:
                self.sgs[i]["fresh"] = False
            raise Err("InvalidGroup.NotFound")
        out = []
        for g in self.sgs.values():
            def fv(n, g=g):
                return [g["vpcId"]] if n == "vpc-id" else self.tag_fv(g["tags"], n) or []
            if (not ids or g["groupId"] in ids) and self.match(fv, f):
                out.append({"groupId": g["groupId"], "groupName": g["groupName"], "vpcId": g["vpcId"],
                            "ipPermissions": self._perms(g["in"]), "ipPermissionsEgress": self._perms(g["out"]),
                            "tagSet": tagset(g["tags"])})
        return {"securityGroupInfo": out}

    # network ACLs and subnets
    def a_CreateNetworkAcl(self, p):
        aid = self.nid("acl")
        self.acls[aid] = {"networkAclId": aid, "vpcId": p["VpcId"], "default": False, "tags": self.specs(p, "network-acl"),
                          "assoc": {}, "entries": []}
        return {"networkAcl": {"networkAclId": aid, "vpcId": p["VpcId"]}}

    def a_CreateNetworkAclEntry(self, p):
        a = self.acls.get(p["NetworkAclId"])
        if not a:
            raise Err("InvalidNetworkAclID.NotFound")
        e = (int(p["RuleNumber"]), p["Egress"] == "true", p["RuleAction"], p["CidrBlock"])
        if any(x[0] == e[0] and x[1] == e[1] for x in a["entries"]):
            raise Err("NetworkAclEntryAlreadyExists")
        assert p["Protocol"] == "-1"
        a["entries"].append(e)

    def a_ReplaceNetworkAclAssociation(self, p):
        for a in self.acls.values():
            if p["AssociationId"] in a["assoc"]:
                sub = a["assoc"].pop(p["AssociationId"])
                new = self.nid("aclassoc")
                self.acls[p["NetworkAclId"]]["assoc"][new] = sub
                return {"newAssociationId": new}
        raise Err("InvalidAssociationID.NotFound")

    def a_DeleteNetworkAcl(self, p):
        a = self.acls.get(p["NetworkAclId"])
        if not a:
            raise Err("InvalidNetworkAclID.NotFound")
        if a["assoc"]:
            raise Err("DependencyViolation", "associated")
        self.busy_check(p["NetworkAclId"])
        del self.acls[p["NetworkAclId"]]

    def a_DescribeNetworkAcls(self, p):
        ids, f = self.ids(p, "NetworkAclId"), self.filters(p)
        if ids and not all(i in self.acls for i in ids):
            raise Err("InvalidNetworkAclID.NotFound")
        out = []
        for a in self.acls.values():
            def fv(n, a=a):
                return [a["vpcId"]] if n == "vpc-id" else self.tag_fv(a["tags"], n) or []
            if (not ids or a["networkAclId"] in ids) and self.match(fv, f):
                out.append({"networkAclId": a["networkAclId"], "vpcId": a["vpcId"], "default": a["default"],
                            "entrySet": [{"ruleNumber": n, "protocol": "-1", "ruleAction": act, "egress": eg,
                                          "cidrBlock": c} for n, eg, act, c in a["entries"]]
                            + [{"ruleNumber": 32767, "protocol": "-1", "ruleAction": "deny", "egress": eg,
                                "cidrBlock": "0.0.0.0/0"} for eg in (True, False)],
                            "associationSet": [{"networkAclAssociationId": k, "networkAclId": a["networkAclId"],
                                                "subnetId": s} for k, s in a["assoc"].items()],
                            "tagSet": tagset(a["tags"])})
        return {"networkAclSet": out}

    def a_CreateSubnet(self, p):
        import ipaddress
        net = ipaddress.ip_network(p["CidrBlock"])
        if not net.subnet_of(ipaddress.ip_network(self.vpcs[p["VpcId"]]["cidrBlock"])):
            raise Err("InvalidSubnet.Range")
        if any(ipaddress.ip_network(s["cidrBlock"]).overlaps(net) for s in self.subnets.values() if s["vpcId"] == p["VpcId"]):
            raise Err("InvalidSubnet.Conflict")
        sid = self.nid("subnet")
        self.subnets[sid] = {"subnetId": sid, "vpcId": p["VpcId"], "cidrBlock": p["CidrBlock"], "state": "available",
                             "availabilityZone": p["AvailabilityZone"], "tags": self.specs(p, "subnet")}
        dacl = next(a for a in self.acls.values() if a["vpcId"] == p["VpcId"] and a["default"])
        dacl["assoc"][self.nid("aclassoc")] = sid
        return {"subnet": {"subnetId": sid, "cidrBlock": p["CidrBlock"]}}

    def a_DescribeSubnets(self, p):
        f = self.filters(p)
        out = []
        for s in self.subnets.values():
            def fv(n, s=s):
                return [s["vpcId"]] if n == "vpc-id" else self.tag_fv(s["tags"], n) or []
            if self.match(fv, f):
                out.append({k: v for k, v in s.items() if k != "tags"} | {"tagSet": tagset(s["tags"])})
        return {"subnetSet": out}

    def a_DeleteSubnet(self, p):
        if p["SubnetId"] not in self.subnets:
            raise Err("InvalidSubnetID.NotFound")
        self.busy_check(p["SubnetId"])
        if any(i["subnet"] == p["SubnetId"] and i["state"] != "terminated" for i in self.ins.values()):
            raise Err("DependencyViolation", "in use")
        del self.subnets[p["SubnetId"]]
        for a in self.acls.values():
            for k in [k for k, s in a["assoc"].items() if s == p["SubnetId"]]:
                del a["assoc"][k]
        for r in self.rts.values():
            for k in [k for k, s in r["assoc"].items() if s == p["SubnetId"]]:
                del r["assoc"][k]

    # instances
    def full(self):
        """EC2's answer when a zone has no room for an instance: a 500."""
        if self.on_no_room:
            self.on_no_room()
        raise Err("InsufficientInstanceCapacity", "We currently do not have sufficient capacity", 500)

    def a_RunInstances(self, p):
        tok = p.get("ClientToken")
        same = {k: v for k, v in p.items() if k != "ClientToken"}
        if tok in self.tokens:
            iid, was = self.tokens[tok]
            if was != same:
                raise Err("IdempotentParameterMismatch", "the parameters differ")
            if self.launched_then_no_room:
                self.launched_then_no_room -= 1
                self.full()
            return {"ownerId": self.account, "instancesSet": [{"instanceId": iid}]}
        sub = self.subnets[p["NetworkInterface.1.SubnetId"]]
        host = None
        if p.get("Placement.Tenancy") == "host":
            host = self.hosts.get(p.get("Placement.HostId"))
            if host is None:
                raise Err("InvalidHostID.NotFound")
            if host["state"] != "available" or host["instances"]:
                raise Err("InsufficientCapacityOnHost", "the host has no room now")
            if host["zone"] != sub["availabilityZone"]:
                raise Err("InvalidParameterCombination", "the subnet isn't in the host's zone")
            assert p["ImageId"].startswith("ami-mac") and p["InstanceType"] == host["type"], p
        elif p["InstanceType"].startswith("mac"):
            raise Err("InvalidParameterCombination", "a Mac instance goes on a dedicated host")
        elif sub["availabilityZone"] in self.no_room:
            self.full()
        iid = self.nid("i")
        tags = self.specs(p, "instance")
        self.ins[iid] = {"id": iid, "state": "pending", "type": p["InstanceType"], "zone": sub["availabilityZone"],
                         "subnet": sub["subnetId"], "sg": p["NetworkInterface.1.SecurityGroupId.1"], "tags": tags,
                         "vpc": sub["vpcId"], "extra_sgs": [],
                         "md": {"httpEndpoint": p["MetadataOptions.HttpEndpoint"], "state": "applied",
                                "httpTokens": p["MetadataOptions.HttpTokens"],
                                "httpPutResponseHopLimit": p["MetadataOptions.HttpPutResponseHopLimit"]},
                         "ip": f"3.0.0.{len(self.ins) + 1}", "profile": None, "fresh": self.lag, "params": p,
                         "host": host and host["id"], "slow": self.mac_pending_reads if host else 0}
        if host:
            host["instances"].append(iid)
        vid = self.nid("vol")
        self.vols[vid] = {"id": vid, "status": "in-use", "tags": self.specs(p, "volume"), "of": iid}
        self.tokens[tok] = (iid, same)
        if self.launched_then_no_room and not host:
            self.launched_then_no_room -= 1
            self.full()
        return {"ownerId": self.account, "instancesSet": [{"instanceId": iid}]}

    @staticmethod
    def groups_of(i):
        return [g for g in [i.get("sg"), *(i.get("extra_sgs") or [])] if g]

    def _describe(self, i):
        step = {"pending": "running", "stopping": "stopped", "shutting-down": "terminated"}
        cur = dict(i)
        if i.get("slow") and i["state"] == "pending":
            i["slow"] -= 1                          # an EC2 Mac takes minutes to start
        elif i["state"] in step:
            i["state"] = step[i["state"]]
            if i["state"] == "terminated" and i.get("host") in self.hosts:
                h = self.hosts[i["host"]]
                h["instances"] = [x for x in h["instances"] if x != i["id"]]
                h["state"], h["scrub"] = "pending", self.scrub_reads     # EC2 scrubs a Mac host after its instance
        if i["md"]["state"] == "pending" and cur["state"] == "running" and not self.md_stuck:
            i["md"]["state"] = "applied"            # EC2 applies a change to a stopped instance only once it runs
        d = {"instanceId": cur["id"], "instanceState": {"name": cur["state"]}, "instanceType": cur["type"],
             "placement": {"availabilityZone": cur["zone"]}, "subnetId": cur["subnet"], "launchTime": "2026-11-30T00:00:00Z",
             "vpcId": cur.get("vpc"), "groupSet": [{"groupId": cur["sg"]}],
             "networkInterfaceSet": [{"networkInterfaceId": "eni-1", "groupSet": [{"groupId": g} for g in self.groups_of(cur)]}],
             "metadataOptions": dict(cur["md"]), "tagSet": tagset(cur["tags"])}
        if i.get("stale_reads"):
            i["stale_reads"] -= 1
            d["metadataOptions"] = dict(i["md_old"])
        if cur["state"] == "running":
            d["ipAddress"] = cur["ip"]
        if cur["profile"]:
            d["iamInstanceProfile"] = {"arn": cur["profile"]}
        return d

    def a_DescribeInstances(self, p):
        ids, f = self.ids(p, "InstanceId"), self.filters(p)
        if ids:
            i = self.ins.get(ids[0])
            if i is None or i.get("fresh"):
                if i is not None:
                    i["fresh"] = False
                raise Err("InvalidInstanceID.NotFound")
            return {"reservationSet": [{"reservationId": "r-1", "instancesSet": [self._describe(i)]}]}
        out = []
        for i in self.ins.values():
            def fv(n, i=i):
                if n == "instance-state-name":
                    return [i["state"]]
                return self.tag_fv(i["tags"], n) or []
            if self.match(fv, f):
                out.append({"reservationId": "r-1", "instancesSet": [self._describe(i)]})
        return {"reservationSet": out}

    def _one(self, p):
        i = self.ins.get(p.get("InstanceId.1") or p.get("InstanceId"))
        if i is None:
            raise Err("InvalidInstanceID.NotFound")
        return i

    def a_StopInstances(self, p):
        i = self._one(p)
        i["state"] = "stopping"
        i["forced"] = p.get("Force") == "true"

    def a_StartInstances(self, p):
        self._one(p)["state"] = "pending"

    def a_TerminateInstances(self, p):
        i = self._one(p)
        if i["state"] != "terminated":
            i["state"] = "shutting-down"
            for v in [k for k, v in self.vols.items() if v["of"] == i["id"]]:
                del self.vols[v]

    def a_ModifyInstanceMetadataOptions(self, p):
        i = self._one(p)
        if i["state"] not in ("running", "stopped"):
            raise Err("IncorrectInstanceState", f"the instance is {i['state']}")
        i["md_old"], i["stale_reads"] = dict(i["md"]), self.md_stale
        i["md"]["httpEndpoint"] = p["HttpEndpoint"]
        i["md"]["state"] = "pending"
        return {"instanceId": i["id"], "instanceMetadataOptions": dict(i["md"])}

    # what metacomputer never makes
    def a_DescribeAddresses(self, p):
        f = self.filters(p)
        return {"addressesSet": [{"allocationId": a["id"], "publicIp": a["ip"], "tagSet": tagset(a["tags"])}
                                 for a in self.eips.values() if self.match(lambda n, a=a: self.tag_fv(a["tags"], n) or [], f)]}

    def a_ReleaseAddress(self, p):
        if p["AllocationId"] not in self.eips:
            raise Err("InvalidAllocationID.NotFound")
        del self.eips[p["AllocationId"]]

    def a_DescribeKeyPairs(self, p):
        f = self.filters(p)
        return {"keySet": [{"keyPairId": k["id"], "keyName": k["name"], "tagSet": tagset(k["tags"])}
                           for k in self.keys.values() if self.match(lambda n, k=k: self.tag_fv(k["tags"], n) or [], f)]}

    def a_DeleteKeyPair(self, p):
        self.keys.pop(p["KeyPairId"], None)

    def a_DescribeVolumes(self, p):
        f = self.filters(p)
        return {"volumeSet": [{"volumeId": v["id"], "status": v["status"], "tagSet": tagset(v["tags"])}
                              for v in self.vols.values()
                              if self.match(lambda n, v=v: [v["status"]] if n == "status" else self.tag_fv(v["tags"], n) or [], f)]}

    # EC2 Mac dedicated hosts
    def a_AllocateHosts(self, p):
        tok = p.get("ClientToken")
        if tok in self.host_tokens:
            return {"hostIdSet": [self.host_tokens[tok]]}
        assert p["Quantity"] == "1" and p["AutoPlacement"] == "off" and p["HostRecovery"] == "off", p
        if p["InstanceType"] != "mac-m4.metal":
            raise Err("InvalidParameterValue", "no such host type")
        if len([h for h in self.hosts.values() if h["state"] != "released"]) >= self.host_quota:
            raise Err("HostLimitExceeded", "You've reached the limit on the number of Dedicated Hosts")
        if not self.host_capacity or p["AvailabilityZone"] in self.full_zones:
            if self.on_full:
                self.on_full()
            raise Err("InsufficientHostCapacity", "There is not enough capacity", 500)
        hid = self.nid("h")
        self.hosts[hid] = {"id": hid, "state": "available", "type": p["InstanceType"], "zone": p["AvailabilityZone"],
                           "allocated": self.now, "instances": [], "tags": self.specs(p, "dedicated-host"), "scrub": 0}
        self.host_tokens[tok] = hid
        if self.made_then_full:
            self.made_then_full -= 1
            raise Err("InsufficientHostCapacity", "There is not enough capacity", 500)
        return {"hostIdSet": [hid]}

    def _host_view(self, h):
        if h["state"] == "pending" and h["scrub"] > 0:
            h["scrub"] -= 1
            if h["scrub"] == 0:
                h["state"] = "available"
        return {"hostId": h["id"], "state": h["state"], "availabilityZone": h["zone"], "autoPlacement": "off",
                "allocationTime": h["allocated"].strftime("%Y-%m-%dT%H:%M:%S.000Z"),
                "hostProperties": {"instanceType": h["type"], "cores": "10"}, "ownerId": self.account,
                "instances": [{"instanceId": x, "instanceType": h["type"]} for x in h["instances"]],
                "tagSet": tagset(h["tags"])}

    def a_DescribeHosts(self, p):
        ids, f = self.ids(p, "HostId"), self.filters(p)
        if ids:
            h = self.hosts.get(ids[0])
            if h is None:
                raise Err("InvalidHostID.NotFound")
            return {"hostSet": [self._host_view(h)]}
        if self.hosts_lag > 0:
            self.hosts_lag -= 1
            return {"hostSet": []}
        return {"hostSet": [self._host_view(h) for h in self.hosts.values()
                            if self.match(lambda n, h=h: self.tag_fv(h["tags"], n) or [], f)]}

    def a_CreateTags(self, p):
        # Only a host's claim (adapter.py CLAIM_TAG), as docs/aws.md's ClaimItsOwnDedicatedHosts allows: one tag, that
        # key, on a host tagged metacomputer=dedicated-host.
        h = self.hosts.get(p.get("ResourceId.1"))
        keys = {k for k in p if k.startswith(("Tag.", "ResourceId."))}
        if h is None or keys != {"ResourceId.1", "Tag.1.Key", "Tag.1.Value"} or p["Tag.1.Key"] != "metacomputer-claim" \
                or h["tags"].get("metacomputer") != "dedicated-host":
            raise Err("UnauthorizedOperation", "You are not authorized to perform this operation.")
        h["tags"]["metacomputer-claim"] = p["Tag.1.Value"]

    def a_ReleaseHosts(self, p):
        hid = p["HostId.1"]
        h = self.hosts.get(hid)
        why = None
        if h is None or h["state"] == "released":
            why = ("Client.InvalidHostID.NotFound", "no such host")
        elif h["instances"]:
            why = ("Client.InvalidHost.Occupied", f"{hid} cannot be released as it is occupied")
        elif self.now < h["allocated"] + datetime.timedelta(hours=24):
            why = ("Client.HostMinimumAllocation", "the 24-hour minimum allocation period hasn't passed")
        if why:
            return {"successful": [], "unsuccessful": [{"error": {"code": why[0], "message": why[1]}, "resourceId": hid}]}
        h["state"] = "released"
        return {"successful": [hid], "unsuccessful": []}


class Clock:
    def __init__(self):
        self.t = 0.0
        self.slept = []

    def sleep(self, s):
        self.slept.append(s)
        self.t += s

    def now(self):
        return self.t


def api_on(h, region=REGION, token=None, env=None):
    c = Clock()
    e = dict(env if env is not None else {"AWS_ACCESS_KEY_ID": AKID, "AWS_SECRET_ACCESS_KEY": SECRET})
    if token:
        e["AWS_SESSION_TOKEN"] = token
    return aws.AWSAPI(e, h, sleep=c.sleep, clock=c.now, region=region, wall=lambda: h.now), c


def settings(name="box", rd=None):
    return {"VM_NAME": name, "PLACE": "aws", "PROVIDER": "aws", "EGRESS": "internet", "REGION": REGION,
            "SIZE": "t4g.medium", "RUN_DIR": rd or "", "SSH_DIR": rd or ""}


def adapter_on(h, name="box", state=None, api=None):
    a = aws.AWS(computers={name: settings(name)}, states={name: state or {}}, api=api or api_on(h)[0])
    return a


# --- the checks -----------------------------------------------------------------------------------------------------
def sigv4():
    print("Signature Version 4 and the Query API (providers/aws/ec2.py)")
    # AWS's documentation example's key (its "Signature Version 4" pages), written in two parts so no scanner takes it
    # for a real one.
    published = "wJalrXUtnFEMI/K7MDENG+bPxRfiCY" + "EXAMPLEKEY"
    check("the day's signing key is AWS's published one (20150830, us-east-1, iam)",
          ec2.signing_key(published, "20150830", "us-east-1", "iam").hex()
          == "c4afb1cc5771d871763a393e44b703571b55cc28424d1a5e86da6ed3c154a4b9")
    h = ec2.sign("GET", "iam.amazonaws.com", "/", "Action=ListUsers&Version=2010-05-08",
                 {"Content-Type": "application/x-www-form-urlencoded; charset=utf-8"}, b"", "AKIDEXAMPLE", published,
                 "us-east-1", "iam", when=datetime.datetime(2015, 8, 30, 12, 36, tzinfo=datetime.timezone.utc))
    check("...and the request's signature is AWS's published one (IAM ListUsers)", h["authorization"] ==
          "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, "
          "SignedHeaders=content-type;host;x-amz-date, Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7",
          h["authorization"])
    t = ec2.sign("POST", "ec2.us-east-2.amazonaws.com", "/", "", {}, b"Action=X", "AK", "SK", "us-east-2")
    t2 = ec2.sign("POST", "ec2.us-east-2.amazonaws.com", "/", "", {}, b"Action=X", "AK", "SK", "us-east-2",
                  session_token="TOK")
    check("a session token is sent and signed (x-amz-security-token among the signed headers); without one it isn't",
          t2["x-amz-security-token"] == "TOK" and "x-amz-security-token" in t2["authorization"]
          and "x-amz-security-token" not in t and "/us-east-2/ec2/aws4_request" in t["authorization"], (t, t2))
    check("the form encoding: sorted, RFC 3986 (space %20, ~ kept, / and + encoded)",
          ec2.form({"b": "a b~/+", "a": "1"}) == "a=1&b=a%20b~%2F%2B")
    root, v = ec2.parse(f'<X xmlns="{NS}"><a>1</a><s><item><k>x</k></item><item><k>y</k></item></s><e/><tagSet/></X>'.encode())
    check("XML answers: a list of <item>s, a dict of elements, a leaf's text, an empty set as []",
          root == "X" and v == {"a": "1", "s": [{"k": "x"}, {"k": "y"}], "e": "", "tagSet": []}, v)
    for bad in (b'<!DOCTYPE x [<!ENTITY a "b">]><x>&a;</x>', b'<x><!ENTITY a "b"></x>', b"not xml", b"x" * (ec2.MAX_XML + 1)):
        check(f"...refused before it's read: {bad[:24]!r}", raises(ec2.parse, bad, kind=ec2.BadAnswer) is not None)
    # The parser itself refuses a document type or an entity, whatever the encoding and wherever it is (a scan of
    # the raw bytes for ASCII markers missed both of these).
    import xml.etree.ElementTree as ET
    u16 = '<?xml version="1.0" encoding="UTF-16"?><!DOCTYPE x [<!ENTITY a "boom">]><x>&a;</x>'.encode("utf-16")
    check("(a UTF-16 answer with an entity: no ASCII marker in its bytes, and a plain parser expands it)",
          b"<!DOCTYPE" not in u16.upper() and b"<!ENTITY" not in u16.upper() and ET.fromstring(u16).text == "boom")
    why = raises(ec2.parse, u16, kind=ec2.BadAnswer)
    check("a UTF-16 answer declaring an entity: refused by the parser, never expanded",
          why and "document type or entities" in why, why)
    late = b"<!--" + b" " * 4096 + b'--><!DOCTYPE x SYSTEM "x.dtd"><DescribeVpcsResponse/>'
    why = raises(ec2.parse, late, kind=ec2.BadAnswer)
    check("a DOCTYPE after 4096 bytes of comment: refused by the parser", why and "document type" in why, why)
    why = raises(ec2.parse, '<?xml version="1.0" encoding="UTF-16"?><x>ok</x>'.encode("utf-16"))
    check("...a UTF-16 answer without either: read as any other", why is None and ec2.parse(
        '<?xml version="1.0" encoding="UTF-16"?><x><a>ok</a></x>'.encode("utf-16")) == ("x", {"a": "ok"}), why)
    check("an error answer's code and message", ec2.error_of(StandIn.error("InvalidGroup.NotFound", "gone"))
          == ("InvalidGroup.NotFound", "gone"))


def os_layer(td):
    print("\nthe OS-aware layer (each manifest's os; lib/placement.py)")
    from guestkit import registry as guests
    bad = {n: caps.check_manifest(c.manifest) for n, c in cloud.ADAPTERS.items() if caps.check_manifest(c.manifest)}
    check("every manifest's os is sound: registered guests, each with only the overrides it may have", not bad, bad)
    m = aws.MANIFEST
    other = [g for g in guests.GUESTS if g != guests.DEFAULT]
    check("Amazon EC2 offers the default guest and macOS (on an EC2 Mac host)", caps.oses(m) == (guests.DEFAULT, "macos"),
          caps.oses(m))
    mm = caps.for_os(m, "macos")
    check("...macOS there: its own sizes (mac-m4.metal), a 24-hour minimum rental, billed in full whatever runs, the "
          "host's gateway, nothing claimed for turning one VM's egress off outside",
          mm["sizes"] == ("mac-m4.metal",) and mm["minimum_rental"]["hours"] == 24 and mm["billing"]["stopped"] == "full"
          and mm["egress"]["model"] == "mac-gateway" and mm["outside_egress"]["off"] is False
          and mm["outside_egress"]["metadata"] and caps.for_os(m, guests.DEFAULT)["sizes"] == tuple(aws.SIZES), mm)
    from cloud import manifests as cm
    check("...and its CLI says macOS computers there are VMs on a Mac host it makes, with its two flags (only for it)",
          cm.cli("aws")["mac_host_os"] == ("macos",) and [o[0] for o in cm.cli("aws")["create_flags"]]
          == ["--mac-host", "--allocate-host"] and all(o[2] for o in cm.cli("aws")["create_flags"])
          and not cm.check_cli("aws"), cm.check_cli("aws"))
    for label, raw, word in (("a mac_host_os guest its manifest doesn't offer", {"mac_host_os": ("beos",)}, "mac_host_os"),
                             ("a flag that's a shared option", {"create_flags": (("--yes", "x", True),)}, "shared"),
                             ("a flag with a value too", {"create_flags": (("--org", "x", True),),
                                                          "create_options": (("--org", "x", "", True),)}, "both")):
        real_cli = aws_manifest_mod.CLI
        try:
            aws_manifest_mod.CLI = dict(real_cli, **raw)
            probs = cm.check_cli("aws")
        finally:
            aws_manifest_mod.CLI = real_cli
        check(f"a provider CLI with {label}: refused", any(word in x for x in probs), probs)
    check("this Mac offers every guest; your own server and every other provider the default one",
          caps.oses(cloud.ADAPTERS["local-lume"].manifest) == guests.GUESTS
          and all(caps.oses(cloud.ADAPTERS[n].manifest) == (guests.DEFAULT,) for n in ("ubuntu-vm", *cloud.registry.PROVIDERS)
                  if n != "aws"))
    why = raises(caps.for_os, cloud.ADAPTERS["hetzner"].manifest, other[0], kind=caps.Unavailable)
    check("for_os of a guest it doesn't offer: refused, saying what it offers", why and guests.DEFAULT in why, why)
    over = dict(m, os={guests.DEFAULT: {}, other[0]: {"sizes": ("mac-m4",), "minimum_rental": {"hours": 24, "note": "x"},
                                                      "billing": {"stopped": "full", "guest_poweroff": "nothing",
                                                                  "note": "a dedicated host"}}})
    mo = caps.for_os(over, other[0])
    check("a guest's overrides (sizes, a minimum rental, billing) are its manifest's for that guest, the rest the place's",
          caps.check_manifest(over) == [] and mo["sizes"] == ("mac-m4",) and mo["minimum_rental"]["hours"] == 24
          and mo["billing"]["stopped"] == "full" and caps.for_os(over, guests.DEFAULT)["sizes"] == m["sizes"]
          and mo["outside_egress"] == m["outside_egress"], caps.check_manifest(over))
    for label, o, word in (("a guest this checkout doesn't have", {"beos": {}}, "isn't a guest"),
                           ("no guest at all", {}, "at least one"),
                           ("an override that may not differ by guest (its place)", {guests.DEFAULT: {"place": "x"}}, "only"),
                           ("an override that isn't sound (sizes not a tuple)", {guests.DEFAULT: {"sizes": "big"}}, "sizes"),
                           ("a minimum rental without hours", {guests.DEFAULT: {"minimum_rental": {"note": "x"}}},
                            "minimum_rental"),
                           ("a guest's overrides that aren't a dict", {guests.DEFAULT: ["sizes"]}, "a dict")):
        probs = caps.check_manifest(dict(m, os=o))
        check(f"a manifest whose os has {label}: refused", any(word in p for p in probs), probs)
    check("...and a manifest without os: refused (every place says what it offers)",
          "missing os" in caps.check_manifest({k: v for k, v in m.items() if k != "os"}))
    # lib/placement.py
    why = placement.os_refusal("hetzner", other[0])
    check("os-ok --on hetzner --os <another guest>: refused, naming this Mac, Amazon EC2 and a Mac host as where it can be",
          why and "doesn't offer" in why and "this Mac (--on local)" in why and "Mac host" in why and "aws" in why, why)
    check("...and both guests at Amazon EC2: fine", placement.os_refusal("aws", guests.DEFAULT) is None
          and placement.os_refusal("aws", "macos") is None)
    check("...a size that isn't an EC2 Mac's for macOS there: refused, naming mac-m4.metal",
          "mac-m4.metal" in (placement.os_refusal("aws", "macos", "t4g.medium") or ""))
    check("...this Mac offers both", placement.os_refusal("local", other[0]) is None
          and placement.os_refusal("mac", other[0]) is None)
    why = placement.os_refusal("server", other[0])
    check("...your own server offers only the default guest: refused, saying so", why and why.startswith("Your own server"), why)
    check("...a word that's no place: NotFound (vm create says what it makes, as before)",
          raises(placement.os_refusal, "mars", guests.DEFAULT, kind=placement.NotFound) is not None)
    check("...an operating system that isn't one: refused", "--os takes" in (placement.os_refusal("aws", "beos") or ""))
    real = aws.MANIFEST["os"]
    try:
        aws.MANIFEST["os"] = {guests.DEFAULT: {"sizes": ("t4g.large",)}}
        why = placement.os_refusal("aws", guests.DEFAULT, "t4g.medium")
        check("a size the provider has but its guest's sizes there don't: refused, naming that guest's sizes",
              why and "t4g.large" in why and "--size t4g.medium" in why, why)
        check("...one of them: fine", placement.os_refusal("aws", guests.DEFAULT, "t4g.large") is None)
    finally:
        aws.MANIFEST["os"] = real
    rows = {r["place"]: r for r in placement.os_table()}
    check("oses: every place with what its computers can run (this Mac both; Amazon EC2 both, macOS on a Mac host)",
          [o["os"] for o in rows["aws"]["os"]] == [guests.DEFAULT, "macos"] and [o["os"] for o in rows["local"]["os"]]
          == list(guests.GUESTS) and rows["aws"]["group"] == "cloud" and rows["local"]["group"] is None, rows.get("aws"))
    check("...with what differs for each: sizes, the minimum rental, billing while stopped, input, egress and what's "
          "enforced outside", rows["aws"]["os"][0]["sizes"] == list(aws.SIZES)
          and rows["aws"]["os"][0]["minimum_rental"] is None and rows["aws"]["os"][0]["billing_stopped"] == "storage"
          and rows["aws"]["os"][0]["outside"] == ["private_ranges", "metadata", "off"], rows["aws"]["os"][0])
    # In a copy of the checkout: vm create refuses before anything is written; cloud status lists the places.
    import test_multi_vm as tmv
    b = tmv.Box(td, "aws-os")
    try:
        label = __import__("guestkit.manifests", fromlist=["label"]).label(other[0])
        for place in ("hetzner", "server"):
            extra = ["--host", "192.0.2.9", "--user", "o"] if place == "server" else []
            r = b.run("vm", "create", "x1", "--on", place, "--os", other[0], *extra, "--no-build", "--yes")
            check(f"vm create --on {place} --os {other[0]}: refused before anything is written, naming the places that "
                  f"offer {label} computers", r.returncode != 0 and f"doesn't offer {label} computers" in r.stderr
                  and "--on local" in r.stderr and "nothing was written" in r.stderr
                  and not os.path.exists(os.path.join(b.co, "config", "vms", "x1.env")), r.stderr[-400:])
        r = b.run("vm", "create", "x2", "--on", "aws", "--size", "t3.large", "--region", "eu-west-1", "--no-build", "--yes")
        f = os.path.join(b.co, "config", "vms", "x2.env")
        text = open(f).read() if os.path.exists(f) else ""
        check("vm create --on aws: its place, provider, size, region and idle stop written",
              r.returncode == 0 and all(x in text.splitlines() for x in ("PLACE=aws", "PROVIDER=aws", "SIZE=t3.large",
                                                                         "REGION=eu-west-1", "IDLE_STOP=15")), (r.stderr[-300:], text))
        r = b.run("vm", "create", "x3", "--on", "aws", "--no-build", "--yes", env=b.env(AWS_REGION="eu-central-1"))
        text = open(os.path.join(b.co, "config", "vms", "x3.env")).read() if r.returncode == 0 else ""
        check("...its region's default is AWS_REGION, else us-east-2; its size's t4g.medium",
              "REGION=eu-central-1" in text.splitlines() and "SIZE=t4g.medium" in text.splitlines(), (r.stderr[-300:], text))
        for args, want in ((["--region", "mars-1"], "isn't a region"), (["--size", "huge"], "no size"),
                           (["--host", "192.0.2.3"], "your own server")):
            r = b.run("vm", "create", "x4", "--on", "aws", *args, "--no-build", "--yes")
            check(f"vm create --on aws {' '.join(args)}: refused ({want})", r.returncode != 0 and want in r.stderr
                  and not os.path.exists(os.path.join(b.co, "config", "vms", "x4.env")), r.stderr[-300:])
        r = b.run("cloud", "status")
        check("cloud status (no provider): each place and the operating systems it offers, asking no provider",
              r.returncode == 0 and "aws           Amazon EC2:" in r.stdout and "this Mac:" in r.stdout, r.stdout + r.stderr)
        r = b.run("cloud", "status", "--json")
        try:
            rows = {x["place"]: x for x in json.loads(r.stdout)["places"]}
        except (ValueError, KeyError):
            rows = {}
        check("...--json: the same, as data", [o["os"] for o in rows.get("aws", {}).get("os", [])] == [guests.DEFAULT, "macos"]
              and rows["aws"]["os"][1]["minimum_rental"]["hours"] == 24, r.stdout[-300:])
        mac_host_cli(b)
        r = b.run("cloud", "status", "--org", "x")
        check("...a provider's own option with no provider: refused", r.returncode != 0, r.stdout + r.stderr)
        for opt in ("--org=x", "--forget=" + OP1):
            r = b.run("cloud", "status", opt)
            check(f"...and in its = form ({opt.split('=')[0]}=VALUE): refused, not ignored",
                  r.returncode != 0 and "usage" in r.stderr and "places" not in r.stdout, r.stdout + r.stderr)
        r = b.run("vm", "create", "network", "--on", "aws", "--no-build", "--yes")
        check("vm create network --on aws: refused (the network's own tag) before anything is written",
              r.returncode != 0 and "can't be called network" in r.stderr
              and not os.path.exists(os.path.join(b.co, "config", "vms", "network.env")), r.stderr[-300:])
        for place in ("cloud", "nowhere"):
            r = b.run("vm", "create", "x6", "--on", place, "--os", other[0], "--no-build", "--yes")
            check(f"vm create --on {place} --os {other[0]}: --on refused before the guest's own checks say or ask "
                  "anything", r.returncode != 0 and f"--on {place}: vm create makes" in r.stderr
                  and "restore image" not in r.stderr and "Apple-silicon" not in r.stderr
                  and not os.path.exists(os.path.join(b.co, "config", "vms", "x6.env")), r.stderr[-400:])
        r = b.run("cloud", "doctor")
        check("cloud doctor with no provider: still a usage error", r.returncode != 0 and "PROVIDER" in r.stderr, r.stderr)
    finally:
        b.close()


def network_and_launch():
    print("\nthe adapter on the stand-in: what it makes, and in what order")
    h = StandIn()
    a = adapter_on(h)
    journal = []
    made = a.create("box", REGION, "t4g.medium", user_data="#cloud-config\n", op=OP1,
                    made=lambda what, rid: journal.append((what, rid)))
    acts = h.actions()
    check("every request was signed for the region's own host", h.signed and all(h.signed), h.signed[-3:])
    vpc = next(iter(h.vpcs.values()))
    check("the region's network: one VPC (10.79.0.0/16, tagged metacomputer=network), its gateway attached, a route "
          "table of its own with the route out", len(h.vpcs) == 1 and vpc["cidrBlock"] == aws.VPC_CIDR
          and vpc["tags"].get("metacomputer") == "network" and len(h.igws) == 1
          and next(iter(h.igws.values()))["vpc"] == vpc["vpcId"]
          and any(r["routes"] == [("0.0.0.0/0", next(iter(h.igws)))] for r in h.rts.values()), (h.vpcs, h.igws, h.rts))
    sg = h.sgs[made["nsg"]]
    check("its own security group: tagged for it and the operation, SSH in from anywhere only, out everything",
          sg["tags"] == {"metacomputer": "box", "metacomputer-op": OP1} and sg["in"] == [("tcp", ("22", "22"), "0.0.0.0/0")]
          and sg["out"] == [("-1", None, "0.0.0.0/0")], sg)
    acl = h.acls[made["nacl"]]
    denies = {(e, c) for n, e, act, c in acl["entries"] if act == "deny"}
    allow = [(n, e) for n, e, act, c in acl["entries"] if act == "allow"]
    check("its own network ACL denies every private, shared, link-local and reserved range, both ways",
          denies == {(e, c) for e in (True, False) for c in PRIVATE_V4} and len(PRIVATE_V4) == 13, sorted(denies))
    check("...each deny before the one allow (rule numbers: lowest wins), the allow 0.0.0.0/0 both ways",
          all(n < aws.ALLOW_RULE for n, e, act, c in acl["entries"] if act == "deny")
          and sorted(allow) == [(aws.ALLOW_RULE, False), (aws.ALLOW_RULE, True)], acl["entries"])
    check("...169.254.0.0/16 (the metadata service's range) among the denies", (True, "169.254.0.0/16") in denies)
    sub = h.subnets[made["subnet"]]
    check("its own subnet: a /28 of the network, in a zone that offers the size (the first: us-east-2b), tagged for it",
          sub["cidrBlock"] == "10.79.0.0/28" and sub["availabilityZone"] == "us-east-2b" and made["ad"] == "us-east-2b"
          and sub["tags"]["metacomputer-op"] == OP1, sub)
    check("...associated with its own network ACL and the network's route table",
          made["subnet"] in acl["assoc"].values() and any(made["subnet"] in r["assoc"].values() for r in h.rts.values()))
    order = [acts.index(x) for x in ("CreateSecurityGroup", "CreateNetworkAcl", "CreateSubnet",
                                     "ReplaceNetworkAclAssociation", "AssociateRouteTable", "RunInstances")]
    check("...in that order: the group, the network ACL, the subnet, its ACL and route table, then the launch",
          order == sorted(order), [acts[i] for i in sorted(order)])
    check("the journal: the network and the group by id as they're made, then the launch sent, and its instance (that it's "
          "made is for a read to show)", [w for w, _r in journal] == ["made_network", "made_nsg", "launch_state", "made_instance"]
          and journal[1][1] == made["nsg"] and journal[3][1] == made["instance"]
          and [r for w, r in journal if w == "launch_state"] == ["sent"], journal)
    p = h.params("RunInstances")[0]
    check("RunInstances: the operation and the zone as its ClientToken", p["ClientToken"] == f"{OP1}-us-east-2b")
    check("...IMDSv2 tokens required, a hop limit of 1, on for the first boot, no tags or IPv6 endpoint in it",
          p["MetadataOptions.HttpTokens"] == "required" and p["MetadataOptions.HttpPutResponseHopLimit"] == "1"
          and p["MetadataOptions.HttpEndpoint"] == "enabled" and p["MetadataOptions.InstanceMetadataTags"] == "disabled"
          and p["MetadataOptions.HttpProtocolIpv6"] == "disabled", p)
    check("...no key pair and no instance profile (no AWS credentials in it)",
          not any(k.startswith(("KeyName", "IamInstanceProfile")) for k in p), sorted(p))
    check("...Canonical's newest Ubuntu image for the size's architecture (arm64)", p["ImageId"] == "ami-newarm64")
    check("...its own subnet and group, a public address, the network card deleted with it",
          p["NetworkInterface.1.SubnetId"] == made["subnet"] and p["NetworkInterface.1.SecurityGroupId.1"] == made["nsg"]
          and p["NetworkInterface.1.AssociatePublicIpAddress"] == "true" and p["NetworkInterface.1.DeleteOnTermination"] == "true")
    check("...a 30 GB encrypted gp3 disk deleted with it, on the image's root device",
          p["BlockDeviceMapping.1.DeviceName"] == "/dev/sda1" and p["BlockDeviceMapping.1.Ebs.VolumeSize"] == "30"
          and p["BlockDeviceMapping.1.Ebs.VolumeType"] == "gp3" and p["BlockDeviceMapping.1.Ebs.Encrypted"] == "true"
          and p["BlockDeviceMapping.1.Ebs.DeleteOnTermination"] == "true")
    check("...standard CPU credits on a t size (no surprise bill), a guest's power-off is a stop",
          p.get("CreditSpecification.CpuCredits") == "standard" and p["InstanceInitiatedShutdownBehavior"] == "stop")
    check("...the instance, its disk and its network card tagged for it and the operation",
          all(StandIn.specs(p, k).get("metacomputer-op") == OP1
              for k in ("instance", "volume", "network-interface")))
    check("...the user-data base64, as given", base64.b64decode(p["UserData"]) == b"#cloud-config\n")
    # A second computer in the same region: the network is reused, its parts are its own.
    h.calls.clear()
    a2 = adapter_on(h, "two")
    made2 = a2.create("two", REGION, "t3.medium", user_data="#cloud-config\n", op=OP2, made=lambda w, r: None)
    check("a second computer: the network reused (no new VPC, gateway or route table), its own /28, group and network ACL",
          "CreateVpc" not in h.actions() and "CreateInternetGateway" not in h.actions() and len(h.vpcs) == 1
          and h.subnets[made2["subnet"]]["cidrBlock"] == "10.79.0.16/28" and made2["nsg"] != made["nsg"]
          and made2["nacl"] != made["nacl"], made2)
    check("...x86 (t3.medium): the amd64 image, and every zone offers it (us-east-2a)",
          h.params("RunInstances")[0]["ImageId"] == "ami-newamd64" and made2["ad"] == "us-east-2a")
    # Refused before anything is made.
    h3 = StandIn()
    a3 = adapter_on(h3, "box")
    h3.ins["i-x"] = {"id": "i-x", "state": "running", "type": "t4g.medium", "zone": "us-east-2a", "subnet": "s",
                     "sg": "g", "tags": {"metacomputer": "box"}, "md": {"httpEndpoint": "enabled", "state": "applied"},
                     "ip": "3.9.9.9", "profile": None}
    why = raises(a3.create, "box", REGION, "t4g.medium", user_data="#cloud-config\n", op=OP1)
    check("a computer that has an instance there already: refused, nothing made", why and "already" in why
          and not h3.vpcs and "RunInstances" not in h3.actions(), why)
    h3.offers["t4g.medium"] = ()
    why = raises(adapter_on(h3, "new1").create, "new1", REGION, "t4g.medium", user_data="#cloud-config\n", op=OP1,
                 kind=NotSupported)
    check("a size no zone of the region offers: refused, nothing made", why and "no availability zone" in why
          and not h3.vpcs, why)
    why = raises(a3.create, "box", "eu-west-1", "t4g.medium", user_data="#cloud-config\n", op=OP1)
    check("a region other than the command's: refused", why and "eu-west-1" in why, why)
    for args, want in ((("box", "mars-1", "t4g.medium"), "isn't a region"), (("box", REGION, "huge"), "no size")):
        why = raises(a3.create, *args, user_data="#cloud-config\n", op=OP1, kind=NotSupported)
        check(f"create with {args[1]}/{args[2]}: refused ({want})", why and want in why, why)
    # User-data: EC2 takes 16 KB; a larger one goes gzipped, cloud-init reads either.
    big = "#cloud-config\n" + "x" * 20000 + "\n"
    check("user-data over 16 KB is gzipped (cloud-init reads it), and one still too large is refused",
          gzip.decompress(aws.user_data_bytes(big)) == big.encode()
          and raises(aws.user_data_bytes, os.urandom(20000).hex(), kind=AdapterError) is not None)
    keys = {k: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + k[0].upper() * 43 for k in ("ops", "mcp", "view", "admin")}
    hk = "-----BEGIN OPENSSH PRIVATE KEY-----\n" + "\n".join(["A" * 70] * 6) + "\n-----END OPENSSH PRIVATE KEY-----\n"
    with open(os.path.join(LAB, "guests", "ubuntu", "remote", "bootstrap.sh")) as f1, \
            open(os.path.join(LAB, "guests", "ubuntu", "remote", "rootfs", "opt", "metacomputer", "bin", "guest-firewall")) as f2:
        ud = cloud_guest.user_data("box", hk, "ssh-ed25519 " + "H" * 68, keys, f1.read(), f2.read())
    check("the real first-boot data fits EC2's limit as it's sent", len(aws.user_data_bytes(ud)) <= aws.MAX_USER_DATA,
          len(ud))


def token_retries():
    print("\nidempotent launches (ClientToken), retries and refusals")
    h = StandIn()
    h.lose["RunInstances"] = 1
    a = adapter_on(h)
    made = a.create("box", REGION, "t4g.medium", user_data="#cloud-config\n", op=OP1, made=lambda w, r: None)
    runs = h.params("RunInstances")
    check("a launch whose answer was lost is sent again with the same ClientToken: one instance, the one EC2 made",
          len(runs) == 2 and runs[0] == runs[1] and runs[0]["ClientToken"] == f"{OP1}-us-east-2b" and len(h.ins) == 1
          and made["instance"] in h.ins, (len(runs), list(h.ins)))
    h = StandIn()
    a = adapter_on(h)
    net = a.api.make_network()
    sg = a.api.make_nsg("box", "internet", OP1, vpc=net["vpc"])
    sub = a.api.make_subnet("box", OP1, net, "us-east-2a")
    img = a.api.image("arm64")
    a.api.launch("box", "t4g.medium", sub["subnet"], sg, img, "#cloud-config\n", OP1)
    why = raises(a.api.launch, "box", "t4g.large", sub["subnet"], sg, img, "#cloud-config\n", OP1, kind=ProviderError)
    check("the same ClientToken with other parameters: EC2's IdempotentParameterMismatch, refused, nothing more made",
          why and "IdempotentParameterMismatch" in why and len(h.ins) == 1, why)
    h = StandIn()
    h.lose["RunInstances"] = 99
    a = adapter_on(h)
    journal = []
    why = raises(a.create, "box", REGION, "t4g.medium", user_data="#cloud-config\n", op=OP1,
                 made=lambda w, r: journal.append((w, r)), kind=LaunchUnknown)
    check("every answer lost: LaunchUnknown, the journal left at 'sent' (the next step looks for it by its tag)",
          why and journal[-1] == ("launch_state", "sent") and len(h.ins) == 1, (why, journal[-2:]))
    h = StandIn()
    h.fail["CreateSecurityGroup"] = (503, "RequestLimitExceeded", 2)
    a, clock = (lambda api_c: (adapter_on(h, api=api_c[0]), api_c[1]))(api_on(h))
    a.create("box", REGION, "t4g.medium", user_data="#cloud-config\n", op=OP1, made=lambda w, r: None)
    check("throttling (nothing was done) is waited out and sent again, whatever the call",
          h.actions().count("CreateSecurityGroup") == 3 and len(h.sgs) == 2 and clock.slept, h.actions().count("CreateSecurityGroup"))
    h = StandIn()
    h.fail["CreateSecurityGroup"] = (500, "InternalError", 1)
    why = raises(adapter_on(h).create, "box", REGION, "t4g.medium", user_data="#cloud-config\n", op=OP1, kind=ProviderError)
    check("a create that failed with EC2's own error is never sent twice (it may have been made: found by its tags)",
          why and h.actions().count("CreateSecurityGroup") == 1, (why, h.actions()))
    h = StandIn()
    h.lag = True
    a = adapter_on(h)
    made = a.create("box", REGION, "t4g.medium", user_data="#cloud-config\n", op=OP1, made=lambda w, r: None)
    check("an instance EC2's reads don't know yet (eventual consistency) isn't taken for gone",
          a.api.wait_state(made["instance"], "RUNNING") == "RUNNING")
    # The id a launch was answered with can't be written here: that instance is terminated at once, if EC2, asked by that id,
    # shows it as this launch's. Another computer's in the account is left as it is.

    def disk_full(what, rid):
        if what == "made_instance":
            raise OSError(28, "No space left on device")
    for lag in (False, True):
        h = StandIn()
        h.lag = lag
        why = raises(adapter_on(h).create, "box", REGION, "t4g.medium", user_data="#cloud-config\n", op=OP1, made=disk_full)
        check("an instance whose id can't be recorded is terminated at once" + (", also while EC2's reads don't know it yet" if lag
                                                                                else ""),
              why and "No space left" in why and h.actions().count("TerminateInstances") == 1
              and [i["state"] in ("shutting-down", "terminated") for i in h.ins.values()] == [True], (why, h.ins))
    h = StandIn()
    other = adapter_on(h, "else").create("else", REGION, "t4g.medium", user_data="#cloud-config\n", op=OP2,
                                         made=lambda w, r: None)["instance"]
    launch = h.a_RunInstances
    h.a_RunInstances = lambda p: dict(launch(p), instancesSet=[{"instanceId": other}])
    why = raises(adapter_on(h).create, "box", REGION, "t4g.medium", user_data="#cloud-config\n", op=OP1, made=disk_full)
    check("a launch answered with another computer's instance, whose id can't be recorded: that one isn't terminated",
          why and "No space left" in why and "TerminateInstances" not in h.actions()
          and h.ins[other]["state"] in ("pending", "running"), (why, h.actions()[-3:], h.ins[other]["state"]))


def zones_with_no_room():
    print("\nno room for the size in one zone, so the next zone that offers it (InsufficientInstanceCapacity)")

    def make(h, size="t4g.medium", kind=None):
        journal = []
        a = adapter_on(h)
        args = dict(user_data="#cloud-config\n", op=OP1, made=lambda w, r: journal.append((w, r)))
        out = raises(a.create, "box", REGION, size, kind=kind, **args) if kind else a.create("box", REGION, size, **args)
        return a, out, ["its instance" if w == "made_instance" else r for w, r in journal
                        if w in ("launch_state", "made_instance")], journal

    def zones_asked(h, subnets):
        return [subnets[p["NetworkInterface.1.SubnetId"]] for p in h.params("RunInstances")]
    h = StandIn()
    h.no_room = {ZONES[1]}
    seen, real = {}, h.a_CreateSubnet

    def noting(p):                         # each subnet's zone, kept after it's deleted
        d = real(p)
        seen[d["subnet"]["subnetId"]] = p["AvailabilityZone"]
        return d
    h.a_CreateSubnet = noting
    a, made, states, journal = make(h)
    runs = h.params("RunInstances")
    check("the first zone full: asked there, once more there (the same request), then in the next with a ClientToken of its own; "
          "one instance, in the second zone", zones_asked(h, seen) == [ZONES[1], ZONES[1], ZONES[2]] and runs[0] == runs[1]
          and runs[2]["ClientToken"] != runs[0]["ClientToken"] and len(h.ins) == 1
          and h.ins[made["instance"]]["zone"] == ZONES[2] and made["ad"] == ZONES[2], (made, seen, runs))
    own = [k for k, x in h.acls.items() if x["tags"].get("metacomputer") == "box"]
    check("...the full zone's subnet and network ACL are gone: what's left is the instance's own, associated with each other",
          list(h.subnets) == [made["subnet"]] and own == [made["nacl"]] and list(h.acls[made["nacl"]]["assoc"].values()) == [made["subnet"]]
          and len([g for g in h.sgs.values() if g["tags"].get("metacomputer") == "box"]) == 1, (list(h.subnets), own, made))
    check("...journaled each time: sent, refused, sent, and its instance", states == ["sent", "refused", "sent", "its instance"],
          journal)
    h = StandIn()
    h.no_room = set(ZONES)
    a, why, states, journal = make(h, "t3.medium", Capacity)
    tokens = [p["ClientToken"] for p in h.params("RunInstances")]
    check("every zone that offers it full: refused, naming them and what to try, each asked twice with a ClientToken of its own, "
          "nothing launched, journaled as refused", why and all(z in why for z in ZONES) and "try again later" in why
          and "Nothing was launched" in why and len(tokens) == 6 and tokens[::2] == tokens[1::2] and len(set(tokens)) == 3
          and not h.ins and states == ["sent", "refused"] * 3, (why, states, tokens))
    h = StandIn()
    h.launched_then_no_room = 1
    h.on_no_room = lambda: h.fail.__setitem__("DescribeInstances", (500, "InternalError", 1000))
    a, made, states, journal = make(h)
    check("a capacity refusal of a launch that did make its instance: the same request again gives that instance, whatever the "
          "listings say; no other zone asked, one instance", len(h.ins) == 1 and made["instance"] in h.ins
          and h.actions().count("RunInstances") == 2 and made["ad"] == ZONES[1] and states == ["sent", "its instance"],
          (made, states, h.actions()[-6:]))
    h = StandIn()
    h.launched_then_no_room, h.lag = 2, True
    a, made, states, journal = make(h)
    check("...refused twice, and the operation's tag shows an instance all the same (listed late): that one is used", len(h.ins) == 1
          and made["instance"] in h.ins and h.actions().count("RunInstances") == 2 and made["ad"] == ZONES[1]
          and states == ["sent", "its instance"], (made, states, h.actions()[-6:]))
    h = StandIn()
    h.no_room = {ZONES[1]}
    h.on_no_room = h.no_room.clear
    a, made, states, journal = make(h)
    check("room made in that zone between the two: the instance goes there", len(h.ins) == 1 and made["ad"] == ZONES[1]
          and h.ins[made["instance"]]["zone"] == ZONES[1] and states == ["sent", "its instance"], (made, states))
    h = StandIn()
    h.no_room = {ZONES[1]}
    h.on_no_room = lambda: (h.no_room.clear(), h.lose.__setitem__("RunInstances", 1000))
    a, why, states, journal = make(h, kind=Capacity)
    check("a second sending that launches and gets no answer through: no other zone asked, the refusal said, the launch left "
          "unresolved in the journal ('sent'), so the clean-up finds its instance by the tag", why and len(h.ins) == 1
          and len({p["ClientToken"] for p in h.params("RunInstances")}) == 1 and states == ["sent"], (why, states, h.ins))
    h = StandIn()
    h.no_room = {ZONES[1]}
    h.on_no_room = lambda: h.fail.__setitem__("DescribeInstances", (500, "InternalError", 1000))
    a, why, states, journal = make(h, kind=Capacity)
    check("...and so is one whose look by the tag fails, never taken for nothing", why and h.actions().count("RunInstances") == 2
          and states == ["sent"], (why, states))
    h = StandIn()
    h.fail["RunInstances"] = (400, "VcpuLimitExceeded", 1)
    a, why, states, journal = make(h, kind=ProviderError)
    check("any other refusal (the account's quota) isn't asked again in another zone", why and "VcpuLimitExceeded" in why
          and h.actions().count("RunInstances") == 1 and states == ["sent", "refused"], (why, states))


def metadata_and_egress(td):
    print("\nthe metadata service, egress, status and doctor")
    import remote as R
    h = StandIn()
    api, _c = api_on(h)
    a = adapter_on(h, api=api)
    made = a.create("box", REGION, "t4g.medium", user_data="#cloud-config\n", op=OP1, made=lambda w, r: None)
    st = dict(made, op=OP1)
    a = adapter_on(h, state=st, api=api)
    i = h.ins[made["instance"]]
    check("after the launch the metadata service is on (cloud-init reads its user-data there)", i["md"]["httpEndpoint"] == "enabled")
    out = a.after_first_boot("box")
    mods = h.params("ModifyInstanceMetadataOptions")
    check("after its first boot: turned off from outside (HttpEndpoint=disabled), read back applied",
          out == {"metadata": "off"} and mods == [{"InstanceId": made["instance"], "HttpEndpoint": "disabled"}]
          and i["md"] == dict(i["md"], httpEndpoint="disabled", state="applied"), (out, mods, i["md"]))
    a.after_first_boot("box")
    check("...done again it changes nothing (no second request)", len(h.params("ModifyInstanceMetadataOptions")) == 1)
    i["profile"] = "arn:aws:iam::0:instance-profile/x"
    why = raises(a.after_first_boot, "box", kind=AdapterError)
    check("...an instance with an instance profile (AWS credentials in it): refused, saying so", why and "profile" in why, why)
    i["profile"] = None
    # through lib/remote.py: recorded; start turns it off again
    rd = os.path.join(td, "md")
    os.makedirs(rd)
    s = settings("box", rd)
    R.write_state(rd, st)
    R.API_FACTORY = lambda: api
    try:
        i["md"]["httpEndpoint"] = "enabled"
        R.cmd_after_first_boot(s, type("A", (), {})())
        rec = R.read_state(rd).get("after_first_boot") or {}
        check("lib/remote.py after-first-boot: done, and recorded in the computer's record",
              rec.get("metadata") == "off" and rec.get("at") and i["md"]["httpEndpoint"] == "disabled", rec)
        i["md"]["httpEndpoint"] = "enabled"          # someone with the account's keys turned it back on
        i["state"] = "stopped"
        h.calls.clear()
        R.cmd_wake(s, type("A", (), {})())
        acts = h.actions()
        check("start: a metadata service turned back on since is turned off again, before the instance starts",
              i["md"]["httpEndpoint"] == "disabled" and acts.index("ModifyInstanceMetadataOptions") < acts.index("StartInstances"),
              acts)
        R.write_state(rd, dict(R.read_state(rd), op=OP2))
        why = raises(R.cmd_after_first_boot, s, type("A", (), {})(), kind=R.NotOwned)
        check("...after-first-boot on an instance tagged for another operation than its record's: refused (NotOwned), "
              "nothing changed", why and "nothing was deleted or stopped" in why, why)
        R.write_state(rd, dict(R.read_state(rd), op=OP1))
        # egress, through lib/remote.py
        R.cmd_egress(s, type("A", (), {"set": "off"})())
        sg = h.sgs[made["nsg"]]
        check("net egress off: its security group lets nothing out (outside the guest), read back as off",
              sg["out"] == [] and a.egress("box")["outside"] == "off", sg["out"])
        R.cmd_egress(s, type("A", (), {"set": "internet"})())
        check("...internet again: one rule, everything out (its network ACL still refuses the private ranges)",
              sg["out"] == [("-1", None, "0.0.0.0/0")] and a.egress("box")["outside"] == "internet", sg["out"])
        sg["tags"]["metacomputer-op"] = OP2
        why = raises(R.cmd_egress, s, type("A", (), {"set": "off"})(), kind=R.NotOwned)
        check("...a group now tagged for another operation: no rule changed (NotOwned)", why and sg["out"], why)
        sg["tags"]["metacomputer-op"] = OP1
        # Another group put on it in the console, and its own taken off: what's on it counts, not what's recorded.
        R.cmd_egress(s, type("A", (), {"set": "off"})())
        extra = h.nid("sg")
        h.sgs[extra] = dict(sg, groupId=extra, groupName="wide-open", out=[("-1", None, "0.0.0.0/0")], tags={})
        i["extra_sgs"] = [extra]
        check("a second security group on it that lets everything out: its egress outside doesn't read as off",
              a.egress("box")["outside"] == "internet", a.egress("box"))
        i["sg"], i["extra_sgs"] = extra, []
        why = raises(R.cmd_egress, s, type("A", (), {"set": "off"})(), kind=R.NotOwned)
        check("...its own taken off it: net egress refuses, changing no rule, and says what to do", why and "isn't on it"
              in why and "vm delete box" in why and h.sgs[extra]["out"] == [("-1", None, "0.0.0.0/0")], why)
        i["sg"] = sg["groupId"]
        R.cmd_egress(s, type("A", (), {"set": "internet"})())
    finally:
        R.API_FACTORY = None
    stt = a.status("box")
    check("status: the region, and its metadata service off", stt.get("metadata") == "off" and stt.get("region") == REGION, stt)
    checks = {c["check"].split(": ", 1)[-1]: c["ok"] for c in a.doctor()}
    check("doctor: SSH only in, egress as set, the network ACL refusing the private ranges on its subnet, metadata off, "
          "no instance profile", all(checks.values()) and len(checks) >= 8, checks)
    acl = h.acls[made["nacl"]]
    acl["entries"] = [e for e in acl["entries"] if e[3] != "169.254.0.0/16"]
    bad = [c["check"] for c in a.doctor() if not c["ok"]]
    check("...a network ACL that lost a deny (169.254.0.0/16): doctor says so", any("network ACL" in c for c in bad), bad)
    r = a.rates("t4g.medium")
    check("rates: running, the size's price with its IPv4 address and disk; stopped, the disk only",
          r["asleep_per_hour"] > 0 and r["awake_per_hour"] > 0.0336 + r["asleep_per_hour"] and r["currency"] == "USD"
          and "us-east-2" in r["note"], r)

def made_box(h, name="box", op=OP1, egress="internet"):
    """A computer made on the stand-in through the adapter: (adapter with its record, what create returned)."""
    api, clock = api_on(h, region=h.region)
    a = adapter_on(h, name, api=api)
    made = a.create(name, h.region, "t4g.medium", user_data="#cloud-config\n", op=op, made=lambda w, r: None, egress=egress)
    return adapter_on(h, name, state=dict(made, op=op), api=api), made, clock


def network_repairs():
    print("\nthe network: a gateway left attached to nothing, a route out through something else, two VPCs")
    h = StandIn()
    h.lose["CreateInternetGateway"] = 1
    api, _c = api_on(h)
    n = raises(api.make_network)
    check("the internet gateway's create answer lost: the one it made is found by its tag and attached, nothing more "
          "made", n is None and len(h.igws) == 1 and next(iter(h.igws.values()))["vpc"] in h.vpcs
          and h.actions().count("CreateInternetGateway") == 1, (n, h.igws))
    api.make_network()
    check("...and made again, it's the same one", len(h.igws) == 1 and h.actions().count("CreateInternetGateway") == 1)
    h = StandIn()
    api, _c = api_on(h)
    h.fail["AttachInternetGateway"] = (400, "InvalidParameterValue", 1)
    raises(api.make_network, kind=ProviderError)
    check("(an attach that failed leaves the gateway attached to nothing)", len(h.igws) == 1
          and api.unattached_gateways() == list(h.igws), h.igws)
    api.make_network()
    check("the next make_network attaches that one: no second gateway", len(h.igws) == 1
          and next(iter(h.igws.values()))["vpc"] in h.vpcs and h.actions().count("CreateInternetGateway") == 1, h.igws)
    # The route out points at a gateway that's gone (a blackhole): replaced, never made again (RouteAlreadyExists).
    old = next(iter(h.igws))
    h.igws.pop(old)
    rt = next(iter(h.rts.values()))
    check("(the route table's route out now points at a gateway that's gone)", rt["routes"] == [("0.0.0.0/0", old)]
          and api.network()["routed"] is False and api.network()["default_route"] is True, api.network())
    n = raises(api.make_network)
    new = [g for g in h.igws if g != old]
    check("make_network: a new gateway, and the route out replaced to go through it (ReplaceRoute, no CreateRoute)",
          n is None and len(new) == 1 and rt["routes"] == [("0.0.0.0/0", new[0])] and api.network()["routed"]
          and h.actions().count("CreateRoute") == 1 and h.actions().count("ReplaceRoute") == 1, (n, rt["routes"]))
    # Teardown deletes a gateway left attached to nothing (a delete after its detach that failed)
    h.fail["DeleteInternetGateway"] = (500, "InternalError", 6)
    raises(api.delete_network)
    check("(a teardown whose gateway delete failed after its detach: the gateway is left attached to nothing)",
          len(h.igws) == 1 and api.unattached_gateways() == list(h.igws), h.igws)
    inv = json.loads(json.dumps(api.inventory()))
    check("...cloud status lists it (gateways_unattached)", inv["gateways_unattached"] == list(h.igws), inv)
    api.delete_network()
    check("cloud teardown again: that gateway deleted, and the network with it", not h.igws and not h.vpcs
          and not h.rts, (h.igws, h.vpcs))
    # Two VPCs of metacomputer's (two Macs each made one): the lowest id, said so; teardown takes both.
    h = StandIn()
    api, _c = api_on(h)
    for _ in range(2):
        h.a_CreateVpc({"CidrBlock": aws.VPC_CIDR, "TagSpecification.1.ResourceType": "vpc",
                       "TagSpecification.1.Tag.1.Key": "metacomputer", "TagSpecification.1.Tag.1.Value": "network"})
    vpcs = sorted(h.vpcs)
    check("two networks: the one with the lowest id is the one new computers go into",
          api.network()["vpc"] == vpcs[0] and api.networks() == vpcs and "arbitrary" in aws.AWSAPI.network.__doc__)
    api.make_network()
    api.delete_network()
    check("...cloud teardown deletes every one of them", not h.vpcs and not h.igws and not h.rts, h.vpcs)


def egress_strict():
    print("\na security group's egress: read strictly, revoked whole")
    h = StandIn()
    api, _c = api_on(h)
    net = api.make_network()
    h.sg_lag = True
    sg = api.make_nsg("box", "off", OP1, vpc=net["vpc"])
    check("a group EC2's reads don't know yet (just made) with EGRESS=off: waited for, then its allow-all removed",
          h.sgs[sg]["out"] == [] and api.egress_of(api.nsg_rules(sg)) == "off", h.sgs[sg]["out"])
    h.sg_lag = False
    sg2 = api.make_nsg("two", "internet", OP2, vpc=net["vpc"])
    gone = h.sgs.pop(sg2)
    why = raises(api.nsg_egress, sg2, "off", kind=AdapterError)
    check("nsg_egress on a group that isn't there: raises (never taken for one that lets nothing out)",
          why and "InvalidGroup.NotFound" in why, why)
    check("...and reading its rules raises too (never an empty list, which reads as off)",
          raises(api.nsg_rules, sg2, kind=AdapterError) is not None)
    h.sgs[sg2] = gone
    real = h.a_RevokeSecurityGroupEgress

    def revoke_and_vanish(p):
        out = real(p)
        h.sgs.pop(p["GroupId"], None)
        return out
    h.a_RevokeSecurityGroupEgress = revoke_and_vanish
    why = raises(api.nsg_egress, sg2, "off", kind=AdapterError)
    h.a_RevokeSecurityGroupEgress = real
    check("a group gone by the read-back: raises, never read back as off", why and "NotFound" in why, why)
    sg3 = api.make_nsg("three", "internet", OP3, vpc=net["vpc"])
    h.sgs[sg3]["out"] += [("-1", None, "v6:::/0"), ("tcp", ("443", "443"), "sg:" + sg), ("-1", None, "pl:pl-0123"),
                          ("udp", ("53", "53"), "10.0.0.2/32")]
    check("(its outbound rules: IPv4, IPv6, another group and a prefix list read back as other)",
          api.egress_of(api.nsg_rules(sg3)) == "other")
    why = raises(api.nsg_egress, sg3, "off")
    revokes = h.params("RevokeSecurityGroupEgress")
    check("EGRESS=off clears every kind of destination (each revoke carries its IPv6 blocks, groups and prefix "
          "lists): nothing left", why is None and h.sgs[sg3]["out"] == [] and any(
              "IpPermissions.1.Groups.1.GroupId" in r for r in revokes) and any(
              "IpPermissions.1.PrefixListIds.1.PrefixListId" in r for r in revokes) and any(
              "IpPermissions.1.Ipv6Ranges.1.CidrIpv6" in r for r in revokes), (why, h.sgs[sg3]["out"]))
    a = adapter_on(h, "two", state={"instance": "i-x", "nsg": sg2, "op": OP2}, api=api)
    h.ins["i-x"] = {"id": "i-x", "state": "running", "type": "t4g.medium", "zone": "us-east-2a", "subnet": "s", "sg": sg2,
                    "tags": {"metacomputer": "two", "metacomputer-op": OP2}, "md": {"httpEndpoint": "disabled",
                    "state": "applied"}, "ip": "3.9.9.8", "profile": None}
    h.sgs.pop(sg2, None)                # gone (the read-back's check above took it)
    why = raises(a.egress, "two")
    check("what a computer's egress reads as outside, its group gone: not off (an error saying so)",
          why is not None and "NotFound" in why, why)


def doctor_on_the_instance():
    print("\ndoctor: what's on each instance, never what's found by its name")
    h = StandIn()
    a, made, _c = made_box(h)
    a.after_first_boot("box")
    ok = {c["check"]: c["ok"] for c in a.doctor()}
    check("doctor on a computer as made (after its first boot): every check passes", all(ok.values()), ok)
    # A leftover group named for the same computer (another operation's), listed first, letting everything in: not on
    # the instance, so not what's checked.
    left = h.nid("sg")
    h.sgs = {left: {"groupId": left, "groupName": "metacomputer-box.old", "vpcId": made["vpc"], "in": [("-1", None,
             "0.0.0.0/0")], "out": [("-1", None, "0.0.0.0/0")], "tags": {"metacomputer": "box", "metacomputer-op": OP2}},
             **h.sgs}
    # ...and a leftover network ACL named for it with no rules, listed last: not on its subnet either.
    acl = h.nid("acl")
    h.acls[acl] = {"networkAclId": acl, "vpcId": made["vpc"], "default": False, "assoc": {}, "entries": [],
                   "tags": {"metacomputer": "box", "metacomputer-op": OP2}}
    ok = {c["check"]: c["ok"] for c in a.doctor()}
    check("a same-named leftover group and network ACL that aren't on it: doctor still checks the ones on it (all "
          "pass)", all(ok.values()), ok)
    # An extra permissive group attached to it: a failure.
    extra = h.nid("sg")
    h.sgs[extra] = {"groupId": extra, "groupName": "wide-open", "vpcId": made["vpc"], "in": [("-1", None, "0.0.0.0/0")],
                    "out": [("-1", None, "0.0.0.0/0")], "tags": {}}
    h.ins[made["instance"]]["extra_sgs"] = [extra]
    bad = [c["check"].split(": ", 1)[-1] for c in a.doctor() if not c["ok"]]
    check("an extra security group attached to it (on its network card) that lets everything in: doctor fails it",
          "the only security group on it is its own" in bad and "its security groups let in SSH only" in bad, bad)
    h.ins[made["instance"]]["extra_sgs"] = []
    # Its subnet moved to the VPC's default ACL (allow-all), its own still tagged for it.
    sub = made["subnet"]
    own = h.acls[made["nacl"]]
    k = next(k for k, s in own["assoc"].items() if s == sub)
    own["assoc"].pop(k)
    dacl = next(x for x in h.acls.values() if x["vpcId"] == made["vpc"] and x["default"])
    dacl["assoc"][k] = sub
    bad = [c["check"].split(": ", 1)[-1] for c in a.doctor() if not c["ok"]]
    check("its subnet on the VPC's default network ACL (its own still tagged for it): doctor fails it",
          bad == ["the network ACL on its subnet refuses the private ranges both ways"], bad)
    dacl["assoc"].pop(k)
    own["assoc"][k] = sub
    # Another network of metacomputer's with a lower id than its own: its ACL is still read in its own VPC.
    low = "vpc-00000000000000000"
    h.vpcs[low] = {"vpcId": low, "state": "available", "cidrBlock": aws.VPC_CIDR, "tags": {"metacomputer": "network"}}
    rows = a.doctor()
    acl_row = next(c for c in rows if c["check"].endswith("refuses the private ranges both ways"))
    nets = [c for c in rows if c["check"].startswith("network ")]
    check("with two networks, the instance's network ACL is read in its own VPC (passes), and doctor checks each "
          "network (the empty one has no gateway: said)", acl_row["ok"] and len(nets) == 2
          and [c["ok"] for c in nets if low in c["check"]] == [False], (acl_row, nets))
    h.vpcs.pop(low)
    h.ins[made["instance"]]["md"]["state"] = "pending"
    h.md_stuck = True
    bad = [c["check"].split(": ", 1)[-1] for c in a.doctor() if not c["ok"]]
    h.md_stuck = False
    check("doctor: a metadata service disabled but not applied yet isn't off", bad == [
        "its metadata service is off (after its first boot)"], bad)


def wake_metadata():
    print("\nstart and the metadata service")
    for label, state, endpoint in (("stopped, metadata turned back on", "stopped", "enabled"),
                                   ("still stopping, metadata turned back on", "stopping", "enabled"),
                                   ("stopped, a disable still pending", "stopped", "disabled")):
        h = StandIn()
        a, made, clock = made_box(h)
        st = dict(a.states["box"], after_first_boot={"metadata": "off"})
        a = adapter_on(h, "box", state=st, api=a.api)
        i = h.ins[made["instance"]]
        i["state"], i["md"]["httpEndpoint"] = state, endpoint
        i["md"]["state"] = "pending" if endpoint == "disabled" else "applied"
        h.calls.clear()
        t0 = clock.t
        why = raises(a.wake, "box", guest_up=None)
        acts = h.actions()
        sent = "ModifyInstanceMetadataOptions" in acts
        check(f"start, {label}: started, the metadata service read back disabled and applied once it runs"
              + ("; the change sent before the start, without waiting for it" if sent else ""),
              why is None and i["state"] == "running" and i["md"] == dict(i["md"], httpEndpoint="disabled", state="applied")
              and (not sent or acts.index("ModifyInstanceMetadataOptions") < acts.index("StartInstances"))
              and clock.t - t0 < 60, (why, acts, i["md"], clock.t - t0))
    h = StandIn()
    a, made, _clock = made_box(h)
    a = adapter_on(h, "box", state=dict(a.states["box"], after_first_boot={"metadata": "off"}), api=a.api)
    i = h.ins[made["instance"]]
    i["state"], i["md"]["httpEndpoint"], i["md"]["state"] = "stopped", "disabled", "pending"
    h.md_stuck = True
    why = raises(a.wake, "box", guest_up=None, kind=AdapterError)
    check("a disable that never reaches applied: start fails, saying so (never taken as off)",
          why and "metadata service" in why and "not applied" in why, why)
    h.md_stuck = False
    i["state"], i["md"]["httpEndpoint"], i["md"]["state"] = "running", "enabled", "applied"
    why = raises(a.wake, "box", guest_up=True)
    check("...running, metadata turned back on: turned off and read back, nothing started", why is None
          and i["md"]["httpEndpoint"] == "disabled" and "StartInstances" not in h.actions()[-6:], why)
    i["md"]["httpEndpoint"], i["md"]["state"] = "enabled", "applied"
    h.md_stale = 2
    h.calls.clear()
    why = raises(a.wake, "box", guest_up=True)
    h.md_stale = 0
    check("...EC2's reads still showing it on for a moment after the change was accepted: read again until it's off "
          "and applied, not failed", why is None and i["md"] == dict(i["md"], httpEndpoint="disabled", state="applied")
          and h.actions().count("DescribeInstances") >= 3, (why, h.actions()))


def policy():
    print("\nthe IAM policy in docs/aws.md against the code")
    import re
    text = open(os.path.join(LAB, "docs", "aws.md")).read()
    pol = json.loads(re.search(r"```json\n(.*?)\n```", text, re.S).group(1))
    allowed = {}
    for s in pol["Statement"]:
        for act in ([s["Action"]] if isinstance(s["Action"], str) else s["Action"]):
            allowed.setdefault(act, []).append(s)
    folder = os.path.join(LAB, "providers", "aws")
    code = "".join(open(os.path.join(folder, f)).read() for f in sorted(os.listdir(folder)) if f.endswith(".py"))
    called = set(re.findall(r'(?:call|_pages)\(\s*"([A-Z][A-Za-z0-9]+)"', code))
    check("...the EC2 Mac host's actions among them (every module in providers/aws/ read)",
          {"AllocateHosts", "DescribeHosts", "ReleaseHosts"} <= called, sorted(called))
    check("every EC2 action the adapter calls is allowed by the policy", called and not {
        c for c in called if "ec2:" + c not in allowed}, sorted(c for c in called if "ec2:" + c not in allowed))
    rna = allowed.get("ec2:ReplaceNetworkAclAssociation", [])
    on_acl = [s for s in rna if s["Resource"] == "arn:aws:ec2:us-east-2:*:network-acl/*"]
    on_subnet = [s for s in rna if s["Resource"] == "arn:aws:ec2:us-east-2:*:subnet/*"]
    check("ReplaceNetworkAclAssociation on both resources AWS requires: the network ACL (no condition: the VPC's "
          "default ACL is untagged) and the subnet (only one tagged metacomputer's), in two statements",
          len(on_acl) == 1 and "Condition" not in on_acl[0] and len(on_subnet) == 1
          and on_subnet[0].get("Condition") == {"Null": {"aws:ResourceTag/metacomputer": "false"}}, rna)
    ah = allowed.get("ec2:AllocateHosts", [])
    check("AllocateHosts only on a dedicated host, only tagged metacomputer=dedicated-host as it's made, only the EC2 Mac "
          "size metacomputer allocates", len(ah) == 1 and ah[0]["Resource"] == "arn:aws:ec2:us-east-2:*:dedicated-host/*"
          and ah[0]["Condition"] == {"StringEquals": {"aws:RequestTag/metacomputer": "dedicated-host",
                                                      "ec2:InstanceType": "mac-m4.metal"}}
          and set(ah[0]["Condition"]["StringEquals"]["ec2:InstanceType"].split()) == set(aws.MAC_SIZES), ah)
    rh = allowed.get("ec2:ReleaseHosts", [])
    check("ReleaseHosts only on what carries the metacomputer tag", rh and all(
        x["Condition"] == {"Null": {"aws:ResourceTag/metacomputer": "false"}} for x in rh), rh)
    ct = allowed.get("ec2:CreateTags", [])
    making = [x for x in ct if "ec2:CreateAction" in x["Condition"].get("StringEquals", {})]
    claim = [x for x in ct if x not in making]
    check("CreateTags while making, AllocateHosts among the makers (a host tagged as it's allocated)",
          len(making) == 1 and "AllocateHosts" in making[0]["Condition"]["StringEquals"]["ec2:CreateAction"], ct)
    check("...and otherwise only a host's claim: the claim tag alone, only on a dedicated host already tagged "
          "metacomputer=dedicated-host (ClaimItsOwnDedicatedHosts)", len(claim) == 1
          and claim[0]["Resource"] == "arn:aws:ec2:us-east-2:*:dedicated-host/*" and claim[0]["Condition"] == {
              "StringEquals": {"aws:ResourceTag/metacomputer": "dedicated-host"},
              "ForAllValues:StringEquals": {"aws:TagKeys": [aws.CLAIM_TAG]}}
          and claim[0].get("Sid") == "ClaimItsOwnDedicatedHosts", claim)
    imgs = [x for x in allowed.get("ec2:RunInstances", []) if "image/" in str(x["Resource"])]
    check("images only Canonical's and Amazon's own (owner alias amazon: AWS's macOS images), by ec2:Owner",
          sorted(x["Condition"]["StringEquals"]["ec2:Owner"] for x in imgs) == sorted([aws.CANONICAL, aws.AMAZON]), imgs)
    check("DescribeHosts readable (in the region only)", "ec2:DescribeHosts" in allowed
          and allowed["ec2:DescribeHosts"][0]["Condition"] == {"StringEquals": {"aws:RequestedRegion": "us-east-2"}})
    rr = allowed.get("ec2:ReplaceRoute", [])
    check("ReplaceRoute allowed as CreateRoute is: only on what carries the metacomputer tag",
          rr and rr == allowed.get("ec2:CreateRoute") and rr[0]["Condition"] == {
              "Null": {"aws:ResourceTag/metacomputer": "false"}}, rr)


def name_network():
    print("\na computer called network")
    h = StandIn()
    why = raises(adapter_on(h, "network").create, "network", REGION, "t4g.medium", user_data="#cloud-config\n", op=OP1,
                 kind=NotSupported)
    check("create of a computer called network: refused (the shared network's own tag), nothing made",
          why and "can't be called" in why and not h.vpcs and not h.sgs, why)
    api, _c = api_on(h)
    check("...and its security group or subnet can't be made either",
          raises(api.make_nsg, "network", "internet", OP1, vpc="vpc-1", kind=NotSupported) is not None
          and raises(api.make_subnet, "network", OP1, {"vpc": "vpc-1"}, "us-east-2a", kind=NotSupported) is not None
          and not h.sgs and not h.acls)

def A(**kw):
    """An argparse result as lib/remote.py's commands read it."""
    return type("A", (), kw)()


def remote_fixes(td):
    print("\nlib/remote.py with it: one listing per kind at vm delete, an operation's leftovers, launches in other "
          "regions")
    import provider_http
    import remote as R
    saved = (R.user_data, R.LOST_LAUNCH_GAP_S, R.unresolved_dir, provider_http.send, dict(R.CREDS), aws.AWSAPI, R.LAB)
    R.user_data = lambda s: "#cloud-config\n"
    R.LOST_LAUNCH_GAP_S = 0
    udir = os.path.join(td, "unresolved")
    os.makedirs(udir)
    R.unresolved_dir, R.LAB = (lambda: udir), udir      # a teardown reads this checkout's records: never the real one's
    os.environ["MCOMP_LOCK_DIR"] = os.path.join(td, "locks-fixes")
    try:
        # Vm delete of a computer whose record names many operations
        h = StandIn()
        api, _c = api_on(h)
        R.API_FACTORY = lambda: api
        rd = os.path.join(td, "many")
        os.makedirs(rd)
        s = settings("many", rd)
        R.cmd_create(s, A(op=OP1))
        st = R.read_state(rd)
        R.write_state(rd, dict(st, ops=[f"{i:032x}" for i in range(1, 13)] + [OP1]))
        h.calls.clear()
        R.cmd_delete(s, A(network_too=False, checked_provider=False))
        acts = h.actions()
        check("vm delete with 13 recorded operations: what's tagged for it listed once, each kind in one call "
              "(never per operation, never twice), and everything of it gone",
              [acts.count(x) for x in ("DescribeSubnets", "DescribeNetworkAcls", "DescribeAddresses")] == [1, 1, 1]
              and acts.count("DeleteSecurityGroup") == 1 and not h.subnets and st["nsg"] not in h.sgs
              and not [x for x in h.acls.values() if not x["default"]], [a for a in acts if a.startswith("Describe")])
        # A failed build whose security group is gone already (deleted by hand): its abort still deletes its subnet
        # and network ACL, and the network it made
        h = StandIn()
        api, _c = api_on(h)
        R.API_FACTORY = lambda: api
        rd = os.path.join(td, "lost-group")
        os.makedirs(rd)
        s = settings("lost-group", rd)
        R.cmd_create(s, A(op=OP2))
        st = R.read_state(rd)
        h.ins[st["instance"]]["sg"] = None
        h.sgs.pop(st["nsg"])
        R.cmd_abort(s, A(op=OP2, keep=False))
        check("abort of a build whose security group is gone already: its subnet and network ACL deleted all the "
              "same, then the network it made", st["subnet"] not in h.subnets and st["nacl"] not in h.acls
              and not h.vpcs and not h.igws, (list(h.subnets), list(h.acls), list(h.vpcs)))
        # A network ACL of a computer's left in the network (no subnet or group with it): teardown refuses before
        # it deletes anything (EC2 refuses DeleteVpc while one is there)
        n = api.make_network()
        h.a_CreateNetworkAcl({"VpcId": n["vpc"], **{k: v for k, v in aws.ec2.tag_spec(1, "network-acl", {
            "metacomputer": "gone", "metacomputer-op": OP3}).items()}})
        why = raises(R.cmd_cloud, A(provider="aws", action="teardown", json=True, forget=None), kind=AdapterError)
        check("cloud teardown with a computer's network ACL left in the network: refused, naming it, with nothing "
              "deleted (its gateway and route table still there)", why and "network ACL" in why and h.vpcs and h.igws
              and h.rts, why)
        check("...and the network isn't deleted by id either (a failed build's clean-up)",
              api.delete_network_by_id(n["vpc"]) is False and h.vpcs)
        # Launches in another region than the command's
        R.API_FACTORY = None
        east, west = StandIn(), StandIn("eu-west-1")
        stands = {f"ec2.{x.region}.amazonaws.com": x for x in (east, west)}
        clock = Clock()
        provider_http.send = lambda m, url, hd, body, to: stands[urllib.parse.urlsplit(url).hostname](m, url, hd, body, to)
        real_api = saved[5]
        aws.AWSAPI = lambda env, http, region=None: real_api(env, http, sleep=clock.sleep, clock=clock.now, region=region)
        R.CREDS.clear()
        R.CREDS.update({"AWS_ACCESS_KEY_ID": AKID, "AWS_SECRET_ACCESS_KEY": SECRET})
        rdf = os.path.join(td, "far")
        os.makedirs(rdf)
        sf = dict(settings("far", rdf), REGION="eu-west-1")
        R.remember_unresolved(sf, R.adapter_for(sf, {}), OP1)
        e = next((x for x in R.unresolved_launches() if x["op"] == OP1), {})
        check("an unresolved launch's entry records the region it was made in, and where to look names it",
              e.get("region") == "eu-west-1" and "--region eu-west-1" in e.get("look", "") and "in eu-west-1" in e.get(
                  "look", ""), e)
        wapi = real_api({"AWS_ACCESS_KEY_ID": AKID, "AWS_SECRET_ACCESS_KEY": SECRET}, provider_http.send,
                        sleep=clock.sleep, clock=clock.now, region="eu-west-1")
        sub = wapi.make_subnet("far", OP1, wapi.make_network(), "eu-west-1a")
        west.ins["i-far"] = {"id": "i-far", "state": "running", "type": "t4g.medium", "zone": "eu-west-1a",
                             "subnet": sub["subnet"], "sg": None, "vpc": next(iter(west.vpcs)),
                             "tags": {"metacomputer": "far", "metacomputer-op": OP1},
                             "md": {"httpEndpoint": "disabled", "state": "applied"}, "ip": "3.8.8.8", "profile": None}
        why = raises(R.cmd_cloud, A(provider="aws", action="teardown", json=True, forget=OP1), kind=R.Refused)
        check("cloud teardown aws --forget OP (the command in us-east-2), its instance showing in eu-west-1, where "
              "it was made: refused, nothing forgotten", why and "isn't forgotten while one shows" in why
              and any(x["op"] == OP1 for x in R.unresolved_launches()) and west.ins["i-far"]["state"] == "running", why)
        R.cmd_cloud(A(provider="aws", action="teardown", json=True, forget=None))
        check("cloud teardown aws (without --forget): it's found in eu-west-1 and deleted there, with its subnet and "
              "network ACL (no security group left), and the entry settled",
              west.ins["i-far"]["state"] == "terminated" and sub["subnet"] not in west.subnets
              and sub["nacl"] not in west.acls and not any(x["op"] == OP1 for x in R.unresolved_launches()),
              (west.ins["i-far"]["state"], list(west.subnets), R.unresolved_launches()))
        # An entry from before regions were recorded, after one looked for in the command's own region (which makes
        # the API there first)
        R.update_unresolved(lambda entries: [{"provider": "aws", "computer": "near", "op": OP3, "since": "x",
                                              "look": "the EC2 console", "region": aws.DEFAULT_REGION}] + entries
                            + [{"provider": "aws", "computer": "old", "op": OP2, "since": "x", "look": "the EC2 console"}])
        why = raises(R.cmd_cloud, A(provider="aws", action="teardown", json=True, forget=OP2), kind=R.Refused)
        check("--forget of an older entry with no region, the command naming none: refused, saying how to name it "
              "(AWS_REGION=REGION), nothing forgotten", why and "names no region" in why and "AWS_REGION=REGION" in why
              and any(x["op"] == OP2 for x in R.unresolved_launches()), why)
        R.CREDS["AWS_REGION"] = "eu-west-1"
        west.ins["i-old"] = dict(west.ins["i-far"], id="i-old", state="running", tags={"metacomputer": "old",
                                                                                       "metacomputer-op": OP2})
        why = raises(R.cmd_cloud, A(provider="aws", action="teardown", json=True, forget=OP2), kind=R.Refused)
        check("...naming the region (AWS_REGION=eu-west-1), where an instance of it shows: looked for there, refused",
              why and "isn't forgotten while one shows" in why, why)
        west.ins["i-old"]["state"] = "terminated"
        why = raises(R.cmd_cloud, A(provider="aws", action="teardown", json=True, forget=OP2))
        check("...and once nothing shows there: forgotten", why is None
              and not any(x["op"] == OP2 for x in R.unresolved_launches()), why)
    finally:
        R.API_FACTORY = None
        (R.user_data, R.LOST_LAUNCH_GAP_S, R.unresolved_dir, provider_http.send, creds, aws.AWSAPI, R.LAB) = saved
        R.CREDS.clear()
        R.CREDS.update(creds)
        os.environ.pop("MCOMP_LOCK_DIR", None)


@contextlib.contextmanager
def regions(td, tag):
    """lib/remote.py, in a scratch checkout, against stand-ins for EC2 in us-east-2 and eu-west-1: (R, account, run).
    account() is a new account's two regions, which every request goes to from then on; run(fn, ...) is (what it returned,
    its standard output, its standard error, the refusal it raised or "")."""
    import io
    import provider_http
    import remote as R
    keep = {k: getattr(R, k) for k in ("user_data", "LOST_LAUNCH_GAP_S", "unresolved_dir", "guest_up", "API_FACTORY",
                                       "LAB")}
    creds, send, api_class, clock, now_in, n = dict(R.CREDS), provider_http.send, aws.AWSAPI, Clock(), {}, [0]
    listed, lockdir = os.path.join(td, f"unresolved-{tag}"), os.environ.get("MCOMP_LOCK_DIR")
    os.makedirs(listed)

    def account(*stands):
        if not stands:
            stands = StandIn(), StandIn("eu-west-1")
            n[0] += 1
            for x in stands:
                x.account = f"{n[0]:012d}"
        now_in.clear()
        now_in.update({f"ec2.{x.region}.amazonaws.com": x for x in stands})
        return stands

    def run(fn, *a):
        out, err, rc, why = io.StringIO(), io.StringIO(), None, ""
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                rc = fn(*a)
            except (R.Refused, AdapterError) as e:
                why = str(e) or type(e).__name__
            except Exception as e:      # noqa: BLE001
                why = f"WRONG {type(e).__name__}: {e}"
        return rc, out.getvalue(), err.getvalue(), why
    try:
        R.user_data, R.LOST_LAUNCH_GAP_S, R.guest_up, R.API_FACTORY = (lambda s: "#cloud-config\n"), 0, (
            lambda *a, **k: True), None
        R.unresolved_dir, R.LAB = (lambda: listed), os.path.join(td, "lab")     # (mac_world's too)
        os.environ["MCOMP_LOCK_DIR"] = os.path.join(td, f"locks-{tag}")
        provider_http.send = lambda m, url, hd, body, to: now_in[urllib.parse.urlsplit(url).hostname](m, url, hd, body, to)
        aws.AWSAPI = lambda env, http, region=None: api_class(
            env, http, sleep=clock.sleep, clock=clock.now, region=region,
            wall=lambda: now_in[f"ec2.{region}.amazonaws.com"].now)
        R.CREDS.clear()
        R.CREDS.update({"AWS_ACCESS_KEY_ID": AKID, "AWS_SECRET_ACCESS_KEY": SECRET})
        yield R, account, run
    finally:
        for k, v in keep.items():
            setattr(R, k, v)
        provider_http.send, aws.AWSAPI = send, api_class
        R.CREDS.clear()
        R.CREDS.update(creds)
        if lockdir is None:
            os.environ.pop("MCOMP_LOCK_DIR", None)
        else:
            os.environ["MCOMP_LOCK_DIR"] = lockdir


def where_it_was_made(td):
    print("\na computer is looked for in the region it was made in, and one that isn't found is gone only when something else "
          "of it is still there")
    with regions(td, "made") as (R, account, run):
        def box(tag, **kw):
            rd = os.path.join(td, "made-" + tag)
            os.makedirs(rd)
            return dict(settings("box", rd), REGION="eu-west-1", **kw)

        def args(**kw):
            return A(**dict({"op": None, "keep": False, "network_too": False, "checked_provider": False, "force": True,
                             "asked": True, "json": True, "offline": False}, **kw))

        def state(s):
            rc, out, _err, why = run(R.cmd_status, s, args())
            return json.loads(out) if rc == 0 else {"why": why}
        east, west = account()
        s, sent = box("moved"), []
        real = west.a_RunInstances
        west.a_RunInstances = lambda p: (sent.append(R.read_state(s["RUN_DIR"])), real(p))[1]
        run(R.cmd_create, s, args(op=OP1))
        st = R.read_state(s["RUN_DIR"])
        iid = st.get("instance")
        check("a launch's journal has the region it's sent to, before it's sent", iid in west.ins
              and [j.get("region") for j in sent] == ["eu-west-1"], (st, sent))
        # Its settings changed since (REGION edited, or taken out and AWS_REGION another's): the record's region counts.
        for what, now_s, env in (("its settings' REGION changed", dict(s, REGION=REGION), {}),
                                 ("no REGION in its settings, and another AWS_REGION",
                                  {k: v for k, v in s.items() if k != "REGION"}, {"AWS_REGION": REGION})):
            R.CREDS.update(env)
            got = state(now_s)
            _rc, _o, _e, why = run(R.cmd_sleep, now_s, args())
            stopped = west.ins[iid]["state"]
            _rc, _o, _e, why2 = run(R.cmd_wake, now_s, args())
            check(f"{what}: status, stop and start still ask where it was made", got.get("state") == "awake"
                  and got.get("region") == "eu-west-1" and stopped == "stopped" and west.ins[iid]["state"] == "running"
                  and not east.calls, (got, stopped, why, why2, east.actions()))
            R.CREDS.pop("AWS_REGION", None)
        rc, _o, _e, why = run(R.cmd_delete, dict(s, REGION=REGION), args(network_too=True))
        check("...and vm delete deletes it there, with its network", rc == 0 and west.ins[iid]["state"] == "terminated"
              and not west.subnets and not west.vpcs and not east.calls and not R.read_state(s["RUN_DIR"]).get("instance"),
              (rc, why, west.ins[iid]["state"], east.actions()))
        # A launch that got no answer, REGION changed before the next create: it's found and deleted where it was sent, and
        # the new one goes where the settings say now.
        east, west = account()
        s = box("again")
        west.lose["RunInstances"] = 99
        run(R.cmd_create, s, args(op=OP1))
        west.lose.clear()
        rc, _o, _e, why = run(R.cmd_create, dict(s, REGION=REGION), args(op=OP2))
        st = R.read_state(s["RUN_DIR"])
        check("a launch with no answer in one region, then a create in another: the first one's instance is deleted where it "
              "was sent, and the new one is made where the settings say", rc == 0
              and [i["state"] for i in west.ins.values()] == ["terminated"] and st.get("region") == REGION
              and [i["state"] for i in east.ins.values()] == ["running"], (rc, why, west.ins, east.ins))
        # Another account's keys: EC2 doesn't find the instance there either.
        mine = account()
        s = box("account")
        run(R.cmd_create, s, args(op=OP1))
        before = R.read_state(s["RUN_DIR"])
        theirs = account()
        rc, _o, _e, why = run(R.cmd_delete, s, args(network_too=True))
        check("vm delete with another account's keys: not found isn't gone. Refused, saying which credentials it needs and "
              "what to run once the person has looked, and the record stays", rc is None
              and all(w in why for w in ("with these credentials", "AWS_ACCESS_KEY_ID", mine[1].account,
                                         "vm delete box --checked-provider"))
              and R.read_state(s["RUN_DIR"]) == before and mine[1].ins[before["instance"]]["state"] == "running",
              (rc, why))
        got = state(s)
        check("...status says it can't tell, never absent", got.get("state") == "unknown"
              and "with these credentials" in str(got.get("note")), got)
        rc, _o, err, why = run(R.cmd_delete, s, args(checked_provider=True))
        listed = R.unresolved_launches()
        account(*mine)
        rc2, _o, _e, why2 = run(R.cmd_cloud, A(provider="aws", action="teardown", json=True, forget=None))
        check("...--checked-provider lets go of it here only and keeps it listed with its region, and a teardown with the right "
              "keys (the command's region another) deletes it there", rc == 0 and rc2 == 0 and OP1 in err
              and [(e["op"], e.get("instance"), e.get("region")) for e in listed] == [(OP1, before["instance"], "eu-west-1")]
              and not [a for t in theirs for a in t.actions() if not a.startswith("Describe")]
              and mine[1].ins[before["instance"]]["state"] == "terminated" and not R.unresolved_launches(),
              (why, err, listed, why2, mine[1].ins))
        # Ended by hand in the console: believed while its security group, or the network it was in, is still found.
        for what, group, network in (("its security group", True, True), ("its network", False, True), ("nothing", False, False)):
            _east, west = account()
            s = box(what.split()[-1])
            run(R.cmd_create, s, args(op=OP1))
            st = R.read_state(s["RUN_DIR"])
            west.ins.clear()
            if not group:
                west.sgs.pop(st["nsg"])
            if not network:
                for d in (west.vpcs, west.subnets, west.acls, west.sgs, west.igws, west.rts):
                    d.clear()
            rc, _o, _e, why = run(R.cmd_delete, s, args())
            check(f"an instance that isn't found, with {what} of it still there: vm delete "
                  + ("finishes" if network else "is refused, and the record stays"),
                  (rc == 0 and not R.read_state(s["RUN_DIR"]).get("instance")) if network else
                  (rc is None and "with these credentials" in why and R.read_state(s["RUN_DIR"]) == st), (rc, why))


def teardown(td):
    print("\ndelete, abort and teardown: everything it made, safe to run again")
    import remote as R
    old_ud, gap, old_dir, lab = R.user_data, R.LOST_LAUNCH_GAP_S, R.unresolved_dir, R.LAB
    R.user_data = lambda s: "#cloud-config\n"
    R.LOST_LAUNCH_GAP_S = 0
    R.LAB = os.path.join(td, "unresolved-teardown")
    os.makedirs(R.LAB)
    R.unresolved_dir = lambda: os.path.join(td, "unresolved-teardown")     # never the checkout's own registry
    os.environ["MCOMP_LOCK_DIR"] = os.path.join(td, "locks")
    try:
        h = StandIn()
        api, _c = api_on(h)
        R.API_FACTORY = lambda: api
        rd = os.path.join(td, "box")
        os.makedirs(rd)
        s = settings("box", rd)
        seen = []
        real = h.a_RunInstances

        def watch(p):
            seen.append(R.read_state(rd).get("launching"))
            return real(p)
        h.a_RunInstances = watch
        R.cmd_create(s, type("A", (), {"op": OP1})())
        st = R.read_state(rd)
        check("lib/remote.py create: the journal names the operation before the launch; the record has the instance, "
              "its group (journaled by id), subnet, network ACL, network and region",
              seen == [OP1] and st.get("instance") in h.ins and st.get("made_nsg") == st.get("nsg") and st.get("subnet")
              and st.get("nacl") and st.get("vpc") and st.get("region") == REGION and st.get("host"), st)
        # A failed build: abort with another operation's id deletes nothing; with its own, exactly what it made.
        R.cmd_abort(s, type("A", (), {"op": OP2, "keep": False})())
        check("abort with another operation's id: nothing deleted", h.ins[st["instance"]]["state"] != "terminated"
              and st["nsg"] in h.sgs)
        h.busy[st["subnet"]] = 2                    # its network card still being deleted with the instance
        h.eips["eipalloc-1"] = {"id": "eipalloc-1", "ip": "3.3.3.3", "tags": {"metacomputer": "box", "metacomputer-op": OP1}}
        R.cmd_abort(s, type("A", (), {"op": OP1, "keep": False})())
        check("abort of its own operation: its instance terminated; its subnet (once its card is gone), network ACL and "
              "group deleted; an Elastic IP tagged for it released", h.ins[st["instance"]]["state"] == "terminated"
              and st["subnet"] not in h.subnets and st["nacl"] not in h.acls and st["nsg"] not in h.sgs and not h.eips,
              (list(h.subnets), list(h.acls), list(h.sgs)))
        check("...and the network it made, once nothing uses it", not h.vpcs and not h.igws and not h.rts, (h.vpcs, h.igws))
        R.cmd_abort(s, type("A", (), {"op": OP1, "keep": False})())
        check("...abort again: nothing left to delete, no error", not h.sgs or all(g["groupName"] == "default" for g in h.sgs.values()))
        # A launch whose answers were all lost: found by its tag, and deleted with its parts.
        R.write_state(rd, {})
        h.lose["RunInstances"] = 99
        why = raises(R.cmd_create, s, type("A", (), {"op": OP2})(), kind=LaunchUnknown)
        st = R.read_state(rd)
        check("a launch with no answer at all: the journal says sent", why and st.get("launch_state") == "sent"
              and st.get("launching") == OP2, st)
        h.lose.clear()
        R.cmd_abort(s, type("A", (), {"op": OP2, "keep": False})())
        check("...the failed build's clean-up finds it by its operation's tag and deletes it, with its parts",
              all(i["state"] == "terminated" for i in h.ins.values()) and not h.subnets
              and not [g for g in h.sgs.values() if g["groupName"] != "default"], [i["state"] for i in h.ins.values()])
        # vm delete of a set-up computer, with a key pair somebody tagged with its name; then again.
        R.write_state(rd, {})
        R.cmd_create(s, type("A", (), {"op": OP3})())
        st = R.read_state(rd)
        h.keys["key-1"] = {"id": "key-1", "name": "someone", "tags": {"metacomputer": "box"}}
        h.busy[st["nsg"]] = 1
        R.cmd_delete(s, type("A", (), {"network_too": True, "checked_provider": False})())
        check("vm delete: its instance, subnet, network ACL, group and the network, all gone; a key pair that only has its "
              "name stays (no build makes one)",
              h.ins[st["instance"]]["state"] == "terminated" and not h.subnets and list(h.keys) == ["key-1"] and not h.vpcs
              and not [a for a in h.acls.values() if not a["default"]], (list(h.subnets), h.keys, h.vpcs))
        R.write_state(rd, dict(R.read_state(rd), instance=st["instance"], op=OP3, nsg=st["nsg"]))
        rc = R.cmd_delete(s, type("A", (), {"network_too": True, "checked_provider": False})())
        check("...vm delete again (everything gone already): no error", rc == 0)
        # An instance named for it that this Mac's record didn't make: vm delete refuses, nothing deleted. (Each build
        # has an operation of its own: its ClientToken is never reused.)
        R.write_state(rd, {})
        R.cmd_create(s, type("A", (), {"op": "e5" * 16})())
        st = R.read_state(rd)
        other = h.nid("i")
        h.ins[other] = dict(h.ins[st["instance"]], id=other, tags={"metacomputer": "box", "metacomputer-op": "d4" * 16},
                            state="running", fresh=False)
        why = raises(R.cmd_delete, s, type("A", (), {"network_too": False, "checked_provider": False})(), kind=R.NotOwned)
        check("vm delete with an instance of its name that another operation made: refused, nothing deleted",
              why and h.ins[st["instance"]]["state"] == "running" and h.ins[other]["state"] == "running", why)
        h.ins[other]["state"] = "terminated"
        # cloud teardown: refused while a computer's group is there; then everything goes; then again.
        why = raises(R.cmd_cloud, type("A", (), {"provider": "aws", "action": "teardown", "json": True, "forget": None})(),
                     kind=R.Refused)
        check("cloud teardown while a computer of metacomputer's is there: refused", why and "vm delete" in why, why)
        R.cmd_delete(s, type("A", (), {"network_too": False, "checked_provider": False})())
        check("...after vm delete without --network-too, the network is still there", len(h.vpcs) == 1)
        R.cmd_cloud(type("A", (), {"provider": "aws", "action": "teardown", "json": True, "forget": None})())
        check("cloud teardown: the network (VPC, gateway, route table) deleted once nothing uses it",
              not h.vpcs and not h.igws and not h.rts, (h.vpcs, h.igws, h.rts))
        rc = R.cmd_cloud(type("A", (), {"provider": "aws", "action": "teardown", "json": True, "forget": None})())
        check("...cloud teardown again: nothing to delete, no error", rc == 0)
        # A subnet of a computer's with no group left: teardown refuses, nothing deleted.
        n = api.make_network()
        api.make_subnet("orphan", OP1, n, "us-east-2a")
        why = raises(api.delete_network, kind=AdapterError)
        check("deleting the network while a computer's subnet is still in it: refused, nothing deleted",
              why and "subnet" in why and h.vpcs, why)
        out = json.loads(json.dumps(api.inventory()))
        check("cloud status's inventory: the region, the network, each computer's subnet and network ACL (whether it "
              "refuses the private ranges), groups, key pairs, Elastic IPs and disks left",
              out["region"] == REGION and out["network"]["vpc"] in h.vpcs and out["subnets"][0]["computer"] == "orphan"
              and out["network_acls"][0]["denies_private"] is True and set(out) >= {"security_groups", "key_pairs",
                                                                                     "elastic_ips", "disks_left"}, out)
    finally:
        R.API_FACTORY = None
        R.user_data, R.LOST_LAUNCH_GAP_S, R.unresolved_dir, R.LAB = old_ud, gap, old_dir, lab
        os.environ.pop("MCOMP_LOCK_DIR", None)


def not_shown_yet(td):
    print("\nan instance that EC2's reads don't show yet, and one that ended right after its launch")
    import io
    import remote as R
    saved = {k: getattr(R, k, None) for k in ("user_data", "LOST_LAUNCH_GAP_S", "FIRST_LOOKS_S", "unresolved_dir", "LAB")}
    udir = os.path.join(td, "not-shown")
    os.makedirs(udir)
    R.user_data, R.LOST_LAUNCH_GAP_S, R.FIRST_LOOKS_S = (lambda s: "#cloud-config\n"), 0, (0, 0)
    R.unresolved_dir, R.LAB = (lambda: udir), udir
    os.environ["MCOMP_LOCK_DIR"] = os.path.join(td, "locks-not-shown")

    def abort(s, op):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = R.cmd_abort(s, A(op=op, keep=False))
        return rc, err.getvalue()

    def hide(h):
        """EC2 shows no instance until the list this returns holds False."""
        real, hidden = h.a_DescribeInstances, [True]

        def describe(p):
            if not hidden[0]:
                return real(p)
            if h.ids(p, "InstanceId"):
                raise Err("InvalidInstanceID.NotFound")
            return {"reservationSet": []}
        h.a_DescribeInstances = describe
        return hidden
    try:
        h = StandIn()
        api, _c = api_on(h)
        R.API_FACTORY = lambda: api
        s = settings("box", os.path.join(td, "not-shown-box"))
        os.makedirs(s["RUN_DIR"])
        hidden = hide(h)
        why = raises(R.cmd_create, s, A(op=OP1))
        iid = next(iter(h.ins))
        rc, err = abort(s, OP1)
        st = R.read_state(s["RUN_DIR"])
        check("a launch whose instance EC2 doesn't show yet: the build fails, and its clean-up says that it may still come up, "
              "naming it and its region (exit 3); its security group, subnet and journal stay", why and rc == 3 and iid in err
              and REGION in err and "got no answer" not in err and (st.get("launching"), st.get("made_instance")) == (OP1, iid)
              and st.get("made_nsg") in h.sgs and h.subnets and h.ins[iid]["state"] == "pending", (why, rc, err, st))
        hidden[0] = False
        rc, err = abort(s, OP1)
        check("...once EC2 shows it: terminated, with everything made for it", rc == 0
              and h.ins[iid]["state"] == "terminated" and st["made_nsg"] not in h.sgs and not h.subnets, (rc, err, h.ins[iid]))
        # EC2 can end an instance right after its launch (a quota of the account's, say), and shows it as terminated for
        # about an hour: that's an answer.
        for cut in (False, True):
            h = StandIn()
            api, _c = api_on(h)
            s = settings("box", os.path.join(td, f"ended-box-{cut}"))
            os.makedirs(s["RUN_DIR"])
            run = h.a_RunInstances

            def ended_at_once(p, h=h, run=run):
                d = run(p)
                h.ins[d["instancesSet"][0]["instanceId"]]["state"] = "terminated"
                return d
            h.a_RunInstances = ended_at_once
            looks, times = R.wait_shown, []
            if cut:         # the build is cut off before it has looked
                R.wait_shown = lambda *a: (_ for _ in ()).throw(KeyboardInterrupt())
            try:
                why = raises(R.cmd_create, s, A(op=OP2), kind=BaseException)
            finally:
                R.wait_shown = looks
            real_time = R.time

            class Clock:
                def __getattr__(self, k):
                    return getattr(real_time, k)

                def sleep(self, secs):
                    times.append(secs)
            R.time = Clock()
            try:
                rc, err = abort(s, OP2)
            finally:
                R.time = real_time
            check("an instance that EC2 ended right after its launch" + (", the build cut off before it looked" if cut else
                  ": the build says so") + ": its clean-up finishes, never saying that one may still come up",
                  why and (cut or "terminated at Amazon EC2" in why) and rc == 0 and not h.subnets
                  and "launching" not in R.read_state(s["RUN_DIR"]), (why, rc, err))
            check("...and it doesn't wait for another look, EC2 having said so at the first", not times, times)
        # Its record can't be written either: nothing is left to delete, and nothing says that it may be running.
        h = StandIn()
        api, _c = api_on(h)
        s = settings("box", os.path.join(td, "ended-box-full"))
        os.makedirs(s["RUN_DIR"])
        run, write = h.a_RunInstances, R.write_state

        def ended_launch(p):
            d = run(p)
            h.ins[d["instancesSet"][0]["instanceId"]]["state"] = "terminated"
            return d

        def disk_full(d, st):
            if st.get("instance"):
                raise OSError(28, "No space left on device")
            write(d, st)
        h.a_RunInstances, R.write_state = ended_launch, disk_full
        try:
            why = raises(R.cmd_create, s, A(op=OP2), kind=BaseException)
        finally:
            R.write_state = write
        check("...and that can't be recorded: the build doesn't say that it may be running", why and "No space left" in why
              and "may be running" not in why and "nothing is left billing" in why, why)
        # Its id couldn't be journaled either (once): the clean-up still knows that the launch was seen to end.
        h = StandIn()
        api, _c = api_on(h)
        s = settings("box", os.path.join(td, "ended-box-no-id"))
        os.makedirs(s["RUN_DIR"])
        run, h.a_RunInstances = h.a_RunInstances, ended_launch

        def no_id(d, st):
            if st.get("made_instance") or st.get("instance"):
                raise OSError(28, "No space left on device")
            write(d, st)
        R.write_state = no_id
        try:
            raises(R.cmd_create, s, A(op=OP2), kind=BaseException)
        finally:
            R.write_state = write
        rc, err = abort(s, OP2)
        check("...nor its id: the clean-up finishes, never saying that one may still come up", rc == 0 and not h.subnets
              and "launching" not in R.read_state(s["RUN_DIR"]), (rc, err, R.read_state(s["RUN_DIR"])))
        # A launch that was let go while EC2 didn't show its instance, which has ended by itself since.
        for forget in (None, OP3):
            h = StandIn()
            api, _c = api_on(h)
            s = settings("box", os.path.join(td, f"let-go-{bool(forget)}"))
            os.makedirs(s["RUN_DIR"])
            hidden = hide(h)
            raises(R.cmd_create, s, A(op=OP3))
            with contextlib.redirect_stderr(io.StringIO()):
                R.cmd_delete(s, A(network_too=False, checked_provider=True))
            listed, err = [e["op"] for e in R.unresolved_launches()], io.StringIO()
            hidden[0] = False
            for i in h.ins.values():
                i.update(state="terminated", tags={})       # (EC2 can take its tags off meanwhile)
            with contextlib.redirect_stderr(err):
                why = raises(R.cmd_cloud, A(provider="aws", action="teardown", json=True, forget=forget))
            check("a launch that was let go before EC2 showed its instance, which has ended since: cloud teardown"
                  + (" --forget" if forget else "") + " settles it, with its security group and subnet"
                  + (", and doesn't say that nothing of it is found" if forget else ""), listed == [OP3] and not why
                  and not R.unresolved_launches() and not h.subnets and not [g for g in h.sgs.values() if g["groupName"] != "default"]
                  and "is found" not in err.getvalue(), (listed, why, err.getvalue(), R.unresolved_launches(), h.sgs))
            R.update_unresolved(lambda entries: [])
        # That teardown is cut off, and EC2 no longer shows the instance when it's run again.
        h = StandIn()
        api, _c = api_on(h)
        s = settings("box", os.path.join(td, "let-go-cut-off"))
        os.makedirs(s["RUN_DIR"])
        hidden = hide(h)
        raises(R.cmd_create, s, A(op=OP3))
        down, parts = A(provider="aws", action="teardown", json=True, forget=None), R.forget_parts
        with contextlib.redirect_stderr(io.StringIO()):
            R.cmd_delete(s, A(network_too=False, checked_provider=True))
            hidden[0] = False
            for i in h.ins.values():
                i.update(state="terminated", tags={})
            R.forget_parts = lambda *a, **k: (_ for _ in ()).throw(KeyboardInterrupt())
            try:
                cut = raises(R.cmd_cloud, down, kind=BaseException)
            finally:
                R.forget_parts = parts
            hidden[0] = True
            why = raises(R.cmd_cloud, down)
        check("...cut off, and run again once EC2 doesn't show the instance any more: settled all the same", cut and not why
              and not R.unresolved_launches() and not h.subnets, (cut, why, R.unresolved_launches()))
        R.update_unresolved(lambda entries: [])
    finally:
        R.API_FACTORY = None
        for k, v in saved.items():
            setattr(R, k, v)
        os.environ.pop("MCOMP_LOCK_DIR", None)


def refusals():
    print("\nrefusals and what's never shown")
    import provider_http
    why = raises(aws.AWSAPI, {}, lambda *a: None, kind=AdapterError)
    check("no credentials: refused, naming the variables", why and "AWS_ACCESS_KEY_ID" in why
          and "AWS_SECRET_ACCESS_KEY" in why, why)
    why = raises(aws.AWSAPI, {"AWS_ACCESS_KEY_ID": AKID, "AWS_SECRET_ACCESS_KEY": SECRET, "AWS_REGION": "mars-1"},
                 lambda *a: None, kind=AdapterError)
    check("a region metacomputer doesn't reach EC2 in: refused", why and "mars-1" in why and SECRET not in why, why)
    check("the region: the command's AWS_REGION, else us-east-2",
          aws.AWSAPI({"AWS_ACCESS_KEY_ID": AKID, "AWS_SECRET_ACCESS_KEY": SECRET, "AWS_REGION": "eu-west-1"},
                     lambda *a: None).region == "eu-west-1"
          and aws.AWSAPI({"AWS_ACCESS_KEY_ID": AKID, "AWS_SECRET_ACCESS_KEY": SECRET}, lambda *a: None).region == REGION)
    check("...and a computer's own REGION wins over AWS_REGION",
          aws.AWS(computers={"b": dict(settings("b"), REGION="eu-north-1")}, env={"AWS_ACCESS_KEY_ID": AKID,
                  "AWS_SECRET_ACCESS_KEY": SECRET, "AWS_REGION": "eu-west-1"}, http=lambda *a: None).api.region == "eu-north-1")
    h = StandIn()
    api, _c = api_on(h, token=TOKEN)
    h.fail["DescribeVpcs"] = (403, "UnauthorizedOperation", 1)
    real_error = StandIn.error
    StandIn.error = staticmethod(lambda code, message: real_error(code, f"key {AKID} secret {SECRET} token {TOKEN} said"))
    try:
        why = raises(api.network, kind=ProviderError)
    finally:
        StandIn.error = staticmethod(real_error)
    check("EC2's error that echoes the access key, the secret and the session token: all three scrubbed",
          why and "UnauthorizedOperation" in why and AKID not in why and SECRET not in why and TOKEN not in why, why)
    left = []
    for v in (AKID, SECRET, TOKEN):
        for n in range(200, 1200, 4):
            api._http = lambda *a: (403, {}, real_error("UnauthorizedOperation", "z " * (n // 2) + v + " z" * 2000))
            why = raises(api.network, kind=ProviderError) or v
            if v[:8] in why or len(why) > 1000:
                left.append((n, why[-60:]))
    check("...in a long message, wherever they stand in it: cut to length, with no part of them left", not left, left[:3])
    api._http = h
    check("a session token is signed into every request", h.signed and all(h.signed))
    h.ins["i-untagged"] = {"id": "i-untagged", "state": "running", "type": "t3.medium", "zone": "us-east-2a", "subnet": "s",
                           "sg": "g", "tags": {}, "md": {"httpEndpoint": "enabled", "state": "applied"}, "ip": "3.1.1.1",
                           "profile": None}
    why = raises(api.instance, "i-untagged", kind=AdapterError)
    check("an instance without metacomputer's tag: left alone (refused)", why and "leaves it alone" in why, why)
    check("...and never listed", not api.instances())
    bad = StandIn()
    api_b, _c = api_on(bad)
    bad.a_DescribeVpcs = lambda p: (_ for _ in ()).throw(AssertionError("unreached"))

    def doctype(method, url, headers, body, timeout):
        return 200, {}, b'<!DOCTYPE x [<!ENTITY e "boom">]><DescribeVpcsResponse>&e;</DescribeVpcsResponse>'
    api_b._http = doctype
    why = raises(api_b.network, kind=AdapterError)
    check("an answer with a document type or entities: refused, never expanded", why and "document type" in why, why)
    hosts = set(provider_http.HOSTS)
    check("lib/provider_http.py's allowlist: each region's EC2 host, nothing else of Amazon's",
          {f"ec2.{r}.amazonaws.com" for r in aws.REGIONS} <= hosts
          and not {h for h in hosts if h.endswith("amazonaws.com")} - {f"ec2.{r}.amazonaws.com" for r in aws.REGIONS}, hosts)
    why = raises(provider_http.send, "POST", "https://sts.amazonaws.com/", {}, b"", kind=OSError)
    check("...another of Amazon's hosts is refused before anything is sent", why and "not a provider's API" in why, why)
    import remote as R
    check("lib/remote.py takes every AWS credential off its own environment (and its children's)",
          {"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_REGION"} <= set(R.PROVIDER_ENV)
          and "AWS_REGION" in R.NOT_SECRET)
    env = {"AWS_ACCESS_KEY_ID": AKID, "AWS_SECRET_ACCESS_KEY": SECRET, "AWS_SESSION_TOKEN": TOKEN, "PATH": "/bin"}
    saved = {k: os.environ.get(k) for k in env}
    try:
        os.environ.update(env)
        R.CREDS.clear()
        R.take_credentials()
        child = R.child_env()
        check("...and its credentials never reach a program it starts; a message never shows them",
              not any(k.startswith("AWS_") for k in child) and AKID not in R.no_creds(f"x {AKID} {SECRET} {TOKEN}")
              and SECRET not in R.no_creds(SECRET) and TOKEN not in R.no_creds(TOKEN), [k for k in child if "AWS" in k])
    finally:
        R.CREDS.clear()
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
    for line_file in ("bin/metacomputer", "scripts/lib.sh", "scripts/remote-build.sh"):
        text = open(os.path.join(LAB, line_file)).read()
        check(f"{line_file} takes the AWS credentials off the environment first thing (the generated line)",
              any(ln.startswith("for mc_k in ") and "AWS_SECRET_ACCESS_KEY" in ln and "AWS_SESSION_TOKEN" in ln
                  for ln in text.splitlines()))


def build_step():
    print("\nthe build's step after the first boot")
    rb = open(os.path.join(LAB, "scripts", "remote-build.sh")).read()
    i_wait = rb.index('wait_ssh admin "${MCOMP_REMOTE_SSH_WAIT:-900}"')
    i_afb = rb.index("remote_py after-first-boot --vm")
    i_fin = rb.index("\n    check_unfinished ssh\n")         # is it set up already? (asked over SSH)
    check("scripts/remote-build.sh: after-first-boot right after the first boot answers over SSH, before anything else "
          "runs in it, on every build (a new instance and one set up again)", i_wait < i_afb < i_fin
          and "|| die" in rb[i_afb:i_afb + 200])
    import remote as R
    check("lib/remote.py after-first-boot changes a computer: a handoff holds it", "after-first-boot" in R.CHANGES)
    td = tempfile.mkdtemp(prefix="mcaws-")
    try:
        s = {"VM_NAME": "own", "PLACE": "server", "PROVIDER": "ubuntu-vm", "RUN_DIR": td, "SSH_DIR": td, "SSH_HOST": "192.0.2.1"}
        R.write_state(td, {"setup_id": "x"})
        import io
        out, real = io.StringIO(), sys.stdout
        sys.stdout = out
        try:
            rc = R.cmd_after_first_boot(s, type("A", (), {})())
        finally:
            sys.stdout = real
        check("...a provider with no such step (your own server): 'nothing', nothing recorded",
              rc == 0 and out.getvalue().strip() == "nothing" and "after_first_boot" not in R.read_state(td))
    finally:
        shutil.rmtree(td, ignore_errors=True)


# --- EC2 Mac hosts (providers/aws/machost.py) -------------------------------------------------------------------------
def dedicated_hosts():
    print("\nEC2 Mac: dedicated hosts on the stand-in (allocation, the 24 hours, quota and capacity, Amazon's image)")
    h = StandIn()
    api, _c = api_on(h)
    h.host_quota = 0
    why = raises(api.allocate_host, "mac-m4.metal", ZONES[0], OP1, kind=AdapterError)
    check("a new account's quota (0 Mac hosts): refused in words (Service Quotas), nothing allocated",
          why and "quota" in why and "Service Quotas" in why and "Nothing was allocated" in why and not h.hosts, why)
    h.host_quota, h.host_capacity = 1, False
    why = raises(api.allocate_host, "mac-m4.metal", ZONES[0], OP1, kind=Capacity)
    check("no host free in the zone (InsufficientHostCapacity): Capacity, nothing allocated", why and not h.hosts, why)
    h.host_capacity = True
    n = len(h.params("AllocateHosts"))
    check("a size that isn't an EC2 Mac's: refused before anything is sent",
          raises(api.allocate_host, "t4g.medium", ZONES[0], OP1, kind=AdapterError) and len(h.params("AllocateHosts")) == n)
    h.lose["AllocateHosts"] = 1
    hid = api.allocate_host("mac-m4.metal", ZONES[0], OP1)
    al = h.params("AllocateHosts")
    check("allocated with the operation and the zone as its ClientToken: a lost answer sent again gives the same "
          "host, one host", len(h.hosts) == 1 and hid in h.hosts and len(al) >= 2
          and all(x["ClientToken"] == f"{OP1}-{ZONES[0]}" for x in al))
    check("...tagged metacomputer=dedicated-host and the operation, auto-placement and host recovery off, one host",
          h.hosts[hid]["tags"].get("metacomputer") == "dedicated-host" and h.hosts[hid]["tags"].get("metacomputer-op")
          == OP1 and al[-1]["AutoPlacement"] == "off" and al[-1]["HostRecovery"] == "off" and al[-1]["Quantity"] == "1")
    got = api.dedicated_host(hid)
    check("read back: its zone, size, no instance, release_after its allocation + 24 h, not releasable yet",
          got["zone"] == ZONES[0] and got["size"] == "mac-m4.metal" and got["instances"] == []
          and got["release_after"].startswith("2026-12-02T00:00") and not api.releasable(got), got)
    n = len(h.params("ReleaseHosts"))
    ok, why = api.release_host(hid)
    check("release before its 24 hours: refused here (EC2 would too), nothing sent, saying when",
          not ok and "2026-12-02" in why and len(h.params("ReleaseHosts")) == n and h.hosts[hid]["state"] == "available", why)
    h.ins["i-on"] = {"id": "i-on"}
    h.hosts[hid]["instances"].append("i-on")
    h.now += datetime.timedelta(hours=25)
    ok, why = api.release_host(hid)
    check("past its 24 hours with an instance on it: never released", not ok and "an instance runs on it" in why
          and h.hosts[hid]["state"] == "available", why)
    swept = api.sweep_hosts()
    check("...nor by the sweep", swept == [] and h.hosts[hid]["state"] == "available", swept)
    h.hosts[hid]["instances"] = []
    # EC2's own clock behind this Mac's: its refusal (an unsuccessful item, not an HTTP error) is read and said
    h.now -= datetime.timedelta(hours=2)
    real_wall = api._wall
    api._wall = lambda: h.now + datetime.timedelta(hours=2)
    ok, why = api.release_host(hid)
    api._wall = real_wall
    check("a release EC2 refuses in its answer's unsuccessful list: kept, its code said", not ok
          and "Client.HostMinimumAllocation" in why and h.hosts[hid]["state"] == "available", why)
    h.now += datetime.timedelta(hours=2)
    # Someone else's host (no tag) is never touched; the sweep releases only what's due
    h.hosts["h-other"] = {"id": "h-other", "state": "available", "type": "mac-m4.metal", "zone": ZONES[0],
                          "allocated": h.now - datetime.timedelta(days=3), "instances": [], "tags": {}, "scrub": 0}
    hid2 = None
    h.host_quota = 3
    hid2 = api.allocate_host("mac-m4.metal", ZONES[1], OP2)
    swept = api.sweep_hosts()
    check("the sweep: the host past its 24 hours with nothing on it released; the new one (within its 24 hours) and "
          "a host without metacomputer's tag left alone", [x[0] for x in swept if x[1]] == [hid]
          and h.hosts[hid]["state"] == "released" and h.hosts[hid2]["state"] == "available"
          and h.hosts["h-other"]["state"] == "available", swept)
    check("...run again: nothing more (released hosts aren't listed), safe to repeat", api.sweep_hosts() == []
          and api.release_host(hid) == (True, "released already"))
    other, _c = api_on(StandIn())
    check("...a host these credentials don't find: never called released", not other.release_host(hid)[0]
          and "with these credentials" in other.release_host(hid)[1])
    check("a host without metacomputer's tag, read by its id: refused, left alone",
          "no metacomputer tag" in (raises(api.dedicated_host, "h-other", kind=AdapterError) or ""))
    img = api.mac_image()
    check("Amazon's newest macOS image for Apple silicon (owner alias amazon, 15.6 or later): an older macOS, and an "
          "image of another owner in the answer, left out", img["id"] == "ami-mac15" and h.params("DescribeImages")[-1][
              "Owner.1"] == "amazon", img)
    check("a computer or host called dedicated-host at Amazon EC2: refused (the dedicated hosts' tag)",
          "can't be called" in (raises(aws.computer_name, "dedicated-host", kind=NotSupported) or ""))


class FakeMac:
    """The EC2 Mac instance at the other end of the setup's SSH: answers each step of mac-host-setup.zsh as a real host
    would (its facts before and after the restart), checks every connection pins the host key, and keeps what it was
    sent. `ssh_fails`: looks before its sshd answers with the pinned key; `after`: facts to change after the restart."""

    def __init__(self, ssh_fails=2, after=None):
        self.calls, self.steps, self.heads = [], [], []
        self.ssh_fails, self.after, self.restarted = ssh_fails, after or {}, False
        self.bundle = self.line = None

    def __call__(self, argv, stdin, timeout):
        import re
        self.calls.append(argv)
        assert argv[0] == "/usr/bin/ssh" and "-F/dev/null" in argv and "-oStrictHostKeyChecking=yes" in argv \
            and any(a.startswith("-oHostKeyAlias=mchost-ec2-mac-") for a in argv) and "-oHostKeyAlgorithms=ssh-ed25519" in argv \
            and "-oGlobalKnownHostsFile=/dev/null" in argv and argv[-2].startswith("ec2-user@"), argv
        cmd = argv[-1]
        if cmd == "echo mcomp-ready":
            if self.ssh_fails:
                self.ssh_fails -= 1
                return 255, b"", "Host key verification failed."
            return 0, b"mcomp-ready\n", ""
        if cmd.startswith("/bin/zsh -c"):
            self.bundle = stdin
            return 0, b"", ""
        assert cmd == "/bin/zsh -s", cmd
        head = {}
        for ln in stdin.decode().splitlines():
            m = re.fullmatch(r"MC_([A-Z_]+)='([^']*)'", ln)
            if not m:
                break
            head[m.group(1).lower()] = m.group(2)
        self.heads.append(head)
        step = head["step"]
        self.steps.append(step)
        if step == "facts":
            f = {"filevault": "off", "sip": "enabled", "arch": "arm64", "macos": "15.7", "console": "root",
                 "keychain": "missing", "sudo": "yes"}
            if self.restarted:
                f.update({"console": "ec2-user", "keychain": "unlocked", "sudo": "no", **self.after})
            return 0, "".join(f"{k}={v}\n" for k, v in f.items()).encode(), ""
        if step == "root":
            self.restarted = True
        if step == "key-line":
            self.line = head["line"]
        return 0, f"{step.replace('-', '_')}=done\n".encode(), ""


@contextlib.contextmanager
def mac_world(td, h, mac, on=None, terminal=True):
    """lib/remote.py and the host modules pointed at a scratch checkout, home and the stand-in: records, host settings
    and keys there, the setup's SSH answered by MAC, the agent's hello by a stand-in, this checkout's computers on each
    host from ON ({host: [names]})."""
    import remote as R
    from hostkit import hosts as H
    import owners
    api, _c = api_on(h)
    saved = (R.API_FACTORY, R.LAB, H.HOSTS_DIR, os.environ.get("HOME"), machost.RUN, machost.CHECK_AGENT, machost.SLEEP,
             machost.computers_on, machost.git_bundle, owners.at_user_terminal, os.environ.get("MCOMP_LOCK_DIR"))
    lab = os.path.join(td, "lab")
    os.makedirs(os.path.join(lab, "config"), exist_ok=True)
    R.API_FACTORY, R.LAB = (lambda: api), lab
    H.HOSTS_DIR = os.path.join(lab, "config", "hosts")
    os.environ["HOME"] = os.path.join(td, "home")
    os.environ["MCOMP_LOCK_DIR"] = os.path.join(td, "locks")
    machost.RUN, machost.SLEEP = mac, (lambda s: None)
    machost.CHECK_AGENT = lambda hh: {"verdict": "ok", "why": "", "answer": {
        "protocol": "mchost/1", "controller": hh["HOST_CONTROLLER"], "host": {"system": "15.7", "arch": "arm64"},
        "vms": 0, "limits": [{"os": "macos", "label": "macOS", "max": 2, "running": 0}], "checks": [{"level": "note"}]}}
    on = on if on is not None else {}
    machost.computers_on = lambda R_, name: list(on.get(name, []))
    machost.git_bundle = lambda R_: b"a git bundle of this checkout's commit"
    owners.at_user_terminal = lambda fds=(0, 1): terminal
    try:
        yield R, H, api, on
    finally:
        (R.API_FACTORY, R.LAB, H.HOSTS_DIR, home, machost.RUN, machost.CHECK_AGENT, machost.SLEEP, machost.computers_on,
         machost.git_bundle, owners.at_user_terminal, lockdir) = saved
        os.environ["HOME"] = home
        if lockdir is None:
            os.environ.pop("MCOMP_LOCK_DIR", None)
        else:
            os.environ["MCOMP_LOCK_DIR"] = lockdir


def pick(R, **kw):
    import io
    args = A(**dict({"provider": "aws", "action": "pick", "region": REGION, "size": "", "host": "", "allocate_host": False,
                     "yes": True, "json": True}, **kw))
    out, err, real = io.StringIO(), io.StringIO(), (sys.stdout, sys.stderr)
    sys.stdout, sys.stderr = out, err
    try:
        rc = R.cmd_mac_host(args)
    finally:
        sys.stdout, sys.stderr = real
    try:
        ans = json.loads(out.getvalue().strip().splitlines()[-1])
    except (ValueError, IndexError):
        ans = None
    return rc, ans, err.getvalue()


def mac_host_zones(td):
    print("\nEC2 Mac: no host free in one zone, so the next zone that offers the size (InsufficientHostCapacity)")
    # One zone full: the host is allocated in the next, the instance and its subnet there too
    h = StandIn()
    h.full_zones = {ZONES[0]}
    with mac_world(os.path.join(td, "z1"), h, FakeMac()) as (R, H, api, on):
        rc, ans, err = pick(R, allocate_host=True)
        al = h.params("AllocateHosts")
        hid = next(iter(h.hosts), None)
        rec = R.read_state(os.path.join(R.LAB, ".run-hosts", "ec2-mac-1"))
        ins = h.ins.get(rec.get("instance") or "", {})
        check("first zone full: asked there, then in the next zone, each with a ClientToken of its own; one host, "
              "in the second zone", rc == 0 and [x["AvailabilityZone"] for x in al] == [ZONES[0], ZONES[1]]
              and len({x["ClientToken"] for x in al}) == 2 and len(h.hosts) == 1
              and h.hosts[hid]["zone"] == ZONES[1], (rc, al, err[-400:]))
        check("...the instance and its subnet in the host's zone", ins.get("zone") == ZONES[1]
              and rec.get("zone") == ZONES[1], (ins.get("zone"), rec.get("zone")))
    # Every zone that offers the size full: Capacity naming them, nothing allocated or launched
    h = StandIn()
    h.full_zones = set(ZONES)
    with mac_world(os.path.join(td, "z2"), h, FakeMac()) as (R, H, api, on):
        rc, ans, err = pick(R, allocate_host=True)
        al = h.params("AllocateHosts")
        check("every zone that offers it full: refused, each zone asked once, the message naming them, nothing "
              "allocated or launched", rc != 0 and [x["AvailabilityZone"] for x in al] == list(h.offers["mac-m4.metal"])
              and all(z in err for z in h.offers["mac-m4.metal"]) and "Nothing was allocated" in err
              and not h.hosts and not h.ins, (rc, al, err[-500:]))
    # A capacity refusal after EC2 did allocate: the host found by its tag is used, never a second one
    h = StandIn()
    h.made_then_full = 1
    with mac_world(os.path.join(td, "z3"), h, FakeMac()) as (R, H, api, on):
        rc, ans, err = pick(R, allocate_host=True)
        al = h.params("AllocateHosts")
        check("a capacity refusal where the operation's tag shows a host: that host is used, no request in another "
              "zone, one host", rc == 0 and len(al) == 1 and len(h.hosts) == 1, (rc, al, err[-400:]))
    # ...the same, with EC2's listing lagging the allocation (a 500 proves nothing): looked for again, never a second
    h = StandIn()
    h.made_then_full, h.hosts_lag = 1, 3
    with mac_world(os.path.join(td, "z4"), h, FakeMac()) as (R, H, api, on):
        rc, ans, err = pick(R, allocate_host=True)
        al = h.params("AllocateHosts")
        check("...EC2's listing showing it only on a later look: looked for again before another zone, that host used, "
              "one host", rc == 0 and len(al) == 1 and len(h.hosts) == 1, (rc, al, err[-400:]))
    # A capacity refusal whose look by the tag fails: stopped there, no other zone, the refusal said, and the allocation
    # kept unresolved in the record (a 500 proves nothing: a host may have been allocated), as after a lost answer
    h = StandIn()
    h.full_zones = {ZONES[0]}
    with mac_world(os.path.join(td, "z5"), h, FakeMac()) as (R, H, api, on):
        h.on_full = lambda: h.fail.__setitem__("DescribeHosts", (500, "InternalError", 1000))
        rc, ans, err = pick(R, allocate_host=True)
        h.fail.pop("DescribeHosts", None)
        h.on_full = None
        al = h.params("AllocateHosts")
        recs = [R.read_state(os.path.join(R.LAB, ".run-hosts", n)) for n in os.listdir(os.path.join(R.LAB, ".run-hosts"))] \
            if os.path.isdir(os.path.join(R.LAB, ".run-hosts")) else []
        check("a capacity refusal whose look by the tag fails: no other zone asked, the capacity refusal said, the "
              "allocation kept unresolved in the record ('sent', no host), never taken for nothing", rc != 0
              and len(al) == 1 and "InsufficientHostCapacity" in err and not h.hosts
              and any(r.get("host_state") == "sent" and not r.get("host") for r in recs), (rc, al, recs, err[-400:]))


def mac_host_setup(td):
    print("\nEC2 Mac: a host picked, set up, reused, ended and released (lib/remote.py mac-host, stand-ins for EC2 and the "
          "Mac)")
    h = StandIn()
    mac = FakeMac()
    with mac_world(td, h, mac) as (R, H, api, on):
        rc, ans, err = pick(R)
        check("no host free and no --allocate-host: refused (exit 3) with the minimum charge as an estimate, nothing "
              "allocated, launched or made", rc == 3 and ans is None and "29.52" in err and "estimate" in err
              and "--allocate-host" in err and "never implied by --yes" in err and not h.hosts and not h.ins
              and not h.sgs and not any(a.startswith(("Allocate", "Run", "Create")) for a in h.actions()), err[-400:])
        rc, ans, err = pick(R, allocate_host=True, size="t4g.medium")
        check("--size that isn't an EC2 Mac's: refused, nothing sent", rc == 2 and not h.hosts, err[-200:])
    with mac_world(td, h, mac, terminal=False) as (R, H, api, on):
        rc, ans, err = pick(R, allocate_host=True)
        check("--allocate-host from an agent or a script (not your own terminal): refused, the charge said, nothing "
              "allocated", rc == 3 and "your own terminal" in err and "29.52" in err and not h.hosts, err[-300:])
    with mac_world(td, h, mac) as (R, H, api, on):
        rc, ans, err = pick(R, allocate_host=True)
        check("--allocate-host at your own terminal: a host set up, its name answered", rc == 0 and ans == {
            "host": "ec2-mac-1", "made": True}, (rc, ans, err[-600:]))
        hid = next(iter(h.hosts), None)
        rec = R.read_state(os.path.join(R.LAB, ".run-hosts", "ec2-mac-1"))
        ins = h.ins.get(rec.get("instance") or "", {})
        p = ins.get("params") or {}
        check("...one dedicated host allocated (its operation and zone the token), the instance on it (Tenancy host), in the "
              "host's zone, from Amazon's macOS image, a 300 GB encrypted disk",
              len(h.hosts) == 1 and p.get("Placement.Tenancy") == "host" and p.get("Placement.HostId") == hid
              and ins.get("zone") == h.hosts[hid]["zone"] and p.get("ImageId") == "ami-mac15"
              and p.get("BlockDeviceMapping.1.Ebs.VolumeSize") == "300" and p.get("BlockDeviceMapping.1.Ebs.Encrypted")
              == "true", p)
        check("...IMDSv2 required with a hop limit of 1 at launch, no key pair, no instance profile",
              p.get("MetadataOptions.HttpTokens") == "required" and p.get("MetadataOptions.HttpPutResponseHopLimit") == "1"
              and not any(k.startswith(("KeyName", "IamInstanceProfile")) for k in p), p)
        check("...its own security group (SSH in only), network ACL (private ranges refused both ways) and subnet",
              rec.get("nsg") in h.sgs and [(r["protocol"], r["ports"], r["addresses"]) for r in api.nsg_rules(rec["nsg"])
                                           if r["direction"] == "in"] == [("tcp", "22", ("0.0.0.0/0",))]
              and aws.acl_ok([{"ruleNumber": n, "egress": "true" if e else "false", "ruleAction": a, "cidrBlock": c,
                               "protocol": "-1"} for n, e, a, c in h.acls[rec["nacl"]]["entries"]])
              and rec.get("subnet") in h.subnets, rec)
        ud = base64.b64decode(p.get("UserData", "")).decode()
        kh = open(os.path.join(os.environ["HOME"], ".ssh", "metacomputer@hosts", "ec2-mac-1", "known_hosts")).read().split()
        check("...its first-boot data: run by ec2-macos-init (#!), the host key pinned here before anything connected "
              "(mchost-ec2-mac-1), the setup key, and no controller key", ud.startswith("#!/bin/zsh\n")
              and kh[0] == "mchost-ec2-mac-1" and f"{kh[1]} {kh[2]}" in ud and "metacomputer-setup" in ud
              and "BEGIN OPENSSH PRIVATE KEY" in ud and "controller" not in ud, ud[:300])
        check("...every connection pinned that key (another answer was looked at again, never taken)",
              len(mac.calls) > 3 and mac.calls[0][-1] == "echo mcomp-ready")
        check("...the setup's steps in order: first boot, facts, checkout (this commit's bundle), install, the root "
              "step, facts after the restart, the key line", mac.steps == ["boot", "facts", "checkout", "install", "root",
                                                                           "facts", "key-line"]
              and mac.bundle == b"a git bundle of this checkout's commit", mac.steps)
        root = [x for x in mac.heads if x["step"] == "root"][0]
        check("...values only in the script's header on stdin, never on the command line (the key line included)",
              all(len(a) == len(a.encode()) and "restrict" not in a for c in mac.calls for a in c)
              and root.get("account") == "ec2-user" and root.get("python") == "/opt/homebrew/bin/python3")
        hs = H.read_host("ec2-mac-1")
        line_ok = mac.line and mac.line.startswith('command="/usr/bin/env -i ') and mac.line.endswith(
            f"metacomputer-controller-{hs['HOST_CONTROLLER']}") and ",restrict ssh-ed25519 " in mac.line
        check("...its authorized_keys made the host agent's restricted line alone, with this Mac's controller key",
              line_ok and H.public_key(os.path.join(H.key_dir("ec2-mac-1"), "controller.pub")) in mac.line, mac.line)
        kd = os.listdir(H.key_dir("ec2-mac-1"))
        check("...the setup key and the host key's private half gone from this Mac; the controller key and the pin kept",
              sorted(kd) == ["controller", "controller.pub", "known_hosts"], kd)
        check("...a Mac host like any other here, made by Amazon EC2 (HOST_PROVIDER=aws), its account ec2-user",
              hs["HOST_PROVIDER"] == "aws" and hs["account"] == "ec2-user" and hs["address"] == ins.get("ip")
              and H.made_by("ec2-mac-1") == "aws", hs)
        md = h.params("ModifyInstanceMetadataOptions")
        check("...its metadata service turned off from outside once the setup was done, read back",
              md and md[-1]["HttpEndpoint"] == "disabled" and ins["md"]["httpEndpoint"] == "disabled"
              and rec.get("state") == "ready" and rec.get("metadata") == "off", rec)
        check("...the Mac instance's slow start waited out (it read pending several times)", ins.get("slow") == 0)
        # A second VM: the same host, nothing new
        on["ec2-mac-1"] = ["m1"]
        n0 = len(h.actions())
        rc, ans, err = pick(R)
        check("a second VM: the same host (1 of 2 there), no allocation, launch or new charge",
              rc == 0 and ans == {"host": "ec2-mac-1", "made": False} and not any(
                  a.startswith(("Allocate", "Run", "Create")) for a in h.actions()[n0:]), (ans, err[-300:]))
        on["ec2-mac-1"] = ["m1", "m2"]
        rc, ans, err = pick(R)
        check("a third: the host is full (2 VMs per host) and no host is free: --allocate-host needed, nothing sent",
              rc == 3 and "--allocate-host" in err and len(h.hosts) == 1, err[-300:])
        # The last VM deleted within the host's 24 hours: its instance ends, the host is kept and when said
        rc, ans, err = pick(R, action="end", host="ec2-mac-1")
        check("ending a host that keeps VMs: refused, nothing terminated", rc == 1 and "keeps m1, m2" in err
              and ins["state"] == "running", err[-200:])
        on["ec2-mac-1"] = []
        rc, ans, err = pick(R, action="end", host="ec2-mac-1")
        rec = R.read_state(os.path.join(R.LAB, ".run-hosts", "ec2-mac-1"))
        check("the last VM gone within the host's 24 hours: its instance terminated, its network parts deleted, the "
              "host kept, and when it can be released recorded and said", rc == 0 and ans.get("dedicated_host") == "kept"
              and h.ins[rec["instance"]]["state"] == "terminated" and rec["nsg"] not in h.sgs
              and rec["subnet"] not in h.subnets and h.hosts[hid]["state"] != "released" and rec["state"] == "ended"
              and rec["release_after"].startswith("2026-12-02") and "2026-12-02" in err
              and not os.path.exists(H.host_file("ec2-mac-1")), (ans, err[-400:]))
        st = {}
        import io
        real = sys.stdout
        sys.stdout = io.StringIO()
        try:
            R.cmd_cloud(A(provider="aws", action="status", json=True, forget=None))
            st = json.loads(sys.stdout.getvalue())
        finally:
            sys.stdout = real
        check("cloud status aws: the kept host, when it can be released, and this checkout's record of it",
              [x["id"] for x in st.get("dedicated_hosts", [])] == [hid] and not st["dedicated_hosts"][0]["releasable_now"]
              and st["dedicated_hosts"][0]["release_after"].startswith("2026-12-02")
              and st.get("mac_hosts_here", [{}])[0].get("release_after", "").startswith("2026-12-02"), st)
        # Within its 24 hours, once scrubbed: a new macOS VM uses it again, with no new charge (no --allocate-host)
        api.dedicated_host(hid)
        api.dedicated_host(hid)
        mac2 = FakeMac(ssh_fails=0)
        machost.RUN = mac2
        rc, ans, err = pick(R)
        check("within its 24 hours, once EC2 has scrubbed it: the kept host set up again with no --allocate-host and no "
              "new allocation", rc == 0 and ans == {"host": "ec2-mac-2", "made": True} and len(h.hosts) == 1
              and len(h.params("AllocateHosts")) == 1 and "no new charge" in err, (ans, err[-400:]))
        on["ec2-mac-2"] = []
        pick(R, action="end", host="ec2-mac-2")
        # Past its 24 hours: the next command that asks EC2 releases it, and its record goes
        h.now += datetime.timedelta(hours=25)
        api.dedicated_host(hid)
        api.dedicated_host(hid)
        import io
        err_io, real = io.StringIO(), sys.stderr
        sys.stderr = err_io
        try:
            R.sweep_first(A(cmd="cloud", action="status", provider="aws"))
        finally:
            sys.stderr = real
        check("past its 24 hours: the next command for Amazon EC2 releases the host (said) and drops its record",
              h.hosts[hid]["state"] == "released" and "released" in err_io.getvalue()
              and not os.path.exists(os.path.join(R.LAB, ".run-hosts", "ec2-mac-2"))
              and not os.path.exists(os.path.join(R.LAB, ".run-hosts", "ec2-mac-1")), err_io.getvalue())
    # A setup that fails after the launch (sudo still there after the restart): what it made is ended, the host kept
    h = StandIn()
    h.scrub_reads = 50
    with mac_world(td, h, FakeMac(after={"sudo": "yes"})) as (R, H, api, on):
        for f in os.listdir(os.path.join(R.LAB, ".run-hosts")) if os.path.isdir(os.path.join(R.LAB, ".run-hosts")) else []:
            os.remove(os.path.join(R.LAB, ".run-hosts", f, "remote.json"))
            os.rmdir(os.path.join(R.LAB, ".run-hosts", f))
        rc, ans, err = pick(R, allocate_host=True)
        rec = R.read_state(os.path.join(R.LAB, ".run-hosts", "ec2-mac-1"))
        hid = next(iter(h.hosts))
        check("a setup that finds sudo without a password after its restart: stops there; its instance terminated, its "
              "security group, subnet and network ACL deleted, its settings and keys here gone; the dedicated host "
              "kept (its 24 hours) and said", rc == 1 and "sudo without a password" in err
              and h.ins[rec["instance"]]["state"] == "terminated" and not [g for g in h.sgs.values() if g["tags"]]
              and not h.subnets and not os.path.exists(H.host_file("ec2-mac-1"))
              and not os.path.exists(H.key_dir("ec2-mac-1")) and h.hosts[hid]["state"] != "released"
              and rec["state"] == "ended" and "stays allocated" in err, err[-500:])
        rc, ans, err = pick(R)
        check("...a host is being scrubbed after that: a new VM isn't given a second allocation without --allocate-host, "
              "and the words say it's being scrubbed", rc == 3 and "scrubbed" in err and len(h.hosts) == 1, err[-400:])
    # A failed setup whose clean-up can't finish (its security group stays busy): said, kept, and the next command that
    # asks EC2 tries again
    h = StandIn()
    h.scrub_reads = 50
    with mac_world(td, h, FakeMac(after={"console": "root"})) as (R, H, api, on):
        for f in os.listdir(os.path.join(R.LAB, ".run-hosts")) if os.path.isdir(os.path.join(R.LAB, ".run-hosts")) else []:
            os.remove(os.path.join(R.LAB, ".run-hosts", f, "remote.json"))
            os.rmdir(os.path.join(R.LAB, ".run-hosts", f))
        real_make = api.make_nsg

        def busy_nsg(*a, **k):
            gid = real_make(*a, **k)
            h.busy[gid] = 10 ** 6
            return gid
        api.make_nsg = busy_nsg
        rc, ans, err = pick(R, allocate_host=True)
        rec = R.read_state(os.path.join(R.LAB, ".run-hosts", "ec2-mac-1"))
        check("a failed setup (no logged-in session after the restart) whose clean-up can't finish: said, the record "
              "kept with why", rc == 1 and "logged-in session" in err and "tries again" in err and rec.get("abandon_error")
              and rec["nsg"] in h.sgs, err[-400:])
        h.busy.clear()
        R.sweep_first(A(cmd="cloud", action="status", provider="aws"))
        rec = R.read_state(os.path.join(R.LAB, ".run-hosts", "ec2-mac-1"))
        check("...the next command that asks EC2 finishes it (its security group, subnet and network ACL gone), the "
              "dedicated host still kept", "abandon_error" not in rec and rec["nsg"] not in h.sgs and not h.subnets
              and rec["state"] == "ended" and h.hosts[rec["host"]]["state"] != "released", rec)
    # Nothing goes wrong silently when the host's own instance is gone
    h = StandIn()
    with mac_world(td, h, FakeMac(ssh_fails=0)) as (R, H, api, on):
        for f in os.listdir(os.path.join(R.LAB, ".run-hosts")) if os.path.isdir(os.path.join(R.LAB, ".run-hosts")) else []:
            os.remove(os.path.join(R.LAB, ".run-hosts", f, "remote.json"))
            os.rmdir(os.path.join(R.LAB, ".run-hosts", f))
        h.host_quota = 2
        pick(R, allocate_host=True)
        rec = R.read_state(os.path.join(R.LAB, ".run-hosts", "ec2-mac-1"))
        h.ins[rec["instance"]]["state"] = "terminated"
        rc, ans, err = pick(R)
        check("a ready host whose instance isn't running any more: not used, said (no VM goes to it)",
              rc == 3 and "isn't running" in err, err[-300:])


def mac_host_script(td):
    print("\nEC2 Mac: the setup script (providers/aws/mac-host-setup.zsh)")
    sp = machost.SETUP_SCRIPT
    text = open(sp).read()
    r = subprocess.run(["/bin/zsh", "-n", sp], capture_output=True, text=True)
    check("it parses (zsh -n)", r.returncode == 0, r.stderr)
    check("not executable here (it's sent on stdin to the host, never run on this Mac)", not os.access(sp, os.X_OK))
    check("the root step: Apple TN3179's Local Network allow-list, automatic login, the keychain never locking, sudo "
          "asking a password from then on (checked by visudo first), a restart", all(x in text for x in (
              "AllowedEthernetLocalNetworkAddresses", "com.apple.network.local-network", "autoLoginUser",
              "/etc/kcpassword", "set-keychain-settings", "visudo -cf", "ALL=(ALL) ALL", "shutdown -r")))
    check("...and nothing that turns FileVault on or SIP off, or keeps passwordless sudo",
          "fdesetup enable" not in text and "csrutil disable" not in text and "NOPASSWD" not in text)
    home = os.path.join(td, "khome")
    os.makedirs(os.path.join(home, ".ssh"))
    key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + "A" * 43
    good = ('command="/usr/bin/env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin /opt/homebrew/bin/python3 -I -E -B '
            + machost.CHECKOUT + '/lib/hostkit/agent.py --controller abc123",restrict ' + key)
    with open(os.path.join(home, ".ssh", "authorized_keys"), "w") as f:
        f.write("no-agent-forwarding " + key + " metacomputer-setup\n")
    for line, want in ((key + " a plain key", 1), (good, 0)):
        stdin = f"MC_STEP='key-line'\nMC_LINE={machost.zq(line)}\n".encode() + text.encode()
        r = subprocess.run(["/bin/zsh", "-s"], input=stdin, capture_output=True, env={"HOME": home, "PATH": "/usr/bin:/bin"})
        got = open(os.path.join(home, ".ssh", "authorized_keys")).read()
        if want:
            check("the key-line step refuses a line that isn't the host agent's (the setup key's line stays)",
                  r.returncode == 1 and "metacomputer-setup" in got, r.stderr)
        else:
            check("...and puts the agent's line there alone, read back (the setup key's line gone)",
                  r.returncode == 0 and got == good + "\n" and b"key_line=done" in r.stdout, (r.stderr, got))
    ud = machost.user_data("-----BEGIN OPENSSH PRIVATE KEY-----\n" + "A" * 300 + "\n-----END OPENSSH PRIVATE KEY-----\n",
                           key, key)
    r = subprocess.run(["/bin/zsh", "-n"], input=ud.encode(), capture_output=True)
    check("the first-boot data parses (zsh -n) and is all ec2-macos-init runs as root: the host key, the setup key, its "
          "mark", r.returncode == 0 and ud.count("\n") < 30 and "sudo" not in ud and machost.BOOT_MARK in ud, r.stderr)
    check("...it refuses keys that aren't ed25519 public keys",
          raises(machost.user_data, "x", "ssh-rsa AAAA", key, kind=AdapterError) is not None)


def mac_host_bundle(td):
    print("\nEC2 Mac: the commit a host is sent")
    import remote as R
    here, other, sent = (os.path.join(td, n) for n in ("this-checkout", "another-repository", "sent.bundle"))
    env = dict({k: v for k, v in os.environ.items() if not k.startswith("GIT_")}, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null")

    def git(d, *args):
        return subprocess.run(["git", "-C", d, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", *args], env=env,
                              capture_output=True, text=True, check=True).stdout.strip()
    for d in (here, other):
        os.mkdir(d)
        git(d, "init", "-q")
        git(d, "commit", "-q", "--allow-empty", "-m", os.path.basename(d))

    class Here:
        LAB = here
        child_env = staticmethod(R.child_env)
    was = os.environ.get("GIT_DIR")
    os.environ["GIT_DIR"] = os.path.join(other, ".git")
    try:
        with open(sent, "wb") as f:
            f.write(machost.git_bundle(Here))
    finally:
        os.environ.pop("GIT_DIR")
        if was is not None:
            os.environ["GIT_DIR"] = was
    heads = git(here, "bundle", "list-heads", sent)
    check("it's this checkout's, also where GIT_DIR names another repository (a git hook's environment)",
          heads.split()[:1] == [git(here, "rev-parse", "HEAD")], heads)


def fresh_records(R):
    """No host records, host settings or host keys left by an earlier check."""
    from hostkit import hosts as H
    for d in (os.path.join(R.LAB, ".run-hosts"), H.HOSTS_DIR, H.keys_root()):
        if os.path.isdir(d):
            shutil.rmtree(d)


def quiet(fn, *a, **k):
    """fn's result and what it printed to stderr."""
    import io
    err, real = io.StringIO(), sys.stderr
    sys.stderr = err
    try:
        return fn(*a, **k), err.getvalue()
    finally:
        sys.stderr = real


def dead_pid():
    p = subprocess.Popen(["/usr/bin/true"])
    p.wait()
    return p.pid


def mac_host_recovery(td):
    print("\nEC2 Mac: a setup cut off, answers lost, claims, the network, ending and sweeping ")
    machost.MAC_ID = "11111111-2222-3333-4444-555555555555"
    try:
        for fn in RECOVERY_CHECKS:
            fn(td)
    finally:
        machost.MAC_ID = None


def mh_cut_off_setup(td):
    # a setup cut off (its process gone) leaves "making": pick, sweep and end treat it as abandoned
    h = StandIn()
    h.host_quota = 3
    with mac_world(td, h, FakeMac(ssh_fails=0)) as (R, H, api, on):
        H.RECORDS_DIR = os.path.join(R.LAB, ".run-hosts")
        fresh_records(R)
        real_abandon, real_install = machost.abandon, None

        class Killed(BaseException):
            pass

        def killer(argv, stdin, timeout):
            if b"MC_STEP='install'" in stdin:
                raise Killed()          # the process dies here: nothing of it runs after (abandon is the next test's)
            return FakeMac(ssh_fails=0)(argv, stdin, timeout)
        machost.RUN = killer
        machost.abandon = lambda *a, **k: "(cut off)"
        try:
            pick(R, allocate_host=True)
        except Killed:
            pass
        finally:
            machost.abandon = real_abandon
        rec = R.read_state(os.path.join(R.LAB, ".run-hosts", "ec2-mac-1"))
        check("a setup's record names its process (pid, its start, this Mac) before anything is sent",
              rec.get("state") == "making" and rec.get("pid") == os.getpid() and rec.get("pstart")
              and rec.get("mac") == machost.MAC_ID, rec)
        check("...while that process lives: mac-host end refuses (a running setup ends what it made itself)",
              pick(R, action="end", host="ec2-mac-1")[0] == 1 and h.ins[rec["instance"]]["state"] == "running")
        check("...and host remove reaches it before config/hosts/ec2-mac-1.env exists (made-by from its record)",
              not os.path.exists(H.host_file("ec2-mac-1")) and H.made_by("ec2-mac-1") == "aws",
              os.path.exists(H.host_file("ec2-mac-1")))
        rec["pid"] = dead_pid()
        R.write_state(os.path.join(R.LAB, ".run-hosts", "ec2-mac-1"), rec)
        machost.RUN = FakeMac(ssh_fails=0)
        rc, ans, err = pick(R)
        rec = R.read_state(os.path.join(R.LAB, ".run-hosts", "ec2-mac-1"))
        check("a setup whose process is gone: the next pick ends what it made (said), never refuses for it",
              "cut off" in err and "being set up already" not in err and rec.get("state") == "ended"
              and h.ins[rec["instance"]]["state"] in ("shutting-down", "terminated"), (rc, err[-500:]))
        # sweep and end take one too
        fresh_records(R)
        machost.RUN = killer
        machost.abandon = lambda *a, **k: "(cut off)"
        try:
            pick(R, allocate_host=True)
        except Killed:
            pass
        finally:
            machost.abandon = real_abandon
        name = sorted(machost.records(R))[-1]
        rec = machost.read_rec(R, name)
        rec["pid"] = dead_pid()
        machost.write_rec(R, name, rec)
        machost.RUN = FakeMac(ssh_fails=0)
        _out, err = quiet(R.sweep_first, A(cmd="cloud", action="status", provider="aws"))
        rec = machost.read_rec(R, name)
        check("...the sweep before a command that asks EC2 ends it too", rec.get("state") == "ended"
              and h.ins[rec["instance"]]["state"] in ("shutting-down", "terminated") and "cut off" in err, (rec, err))
        fresh_records(R)
        machost.RUN = killer
        machost.abandon = lambda *a, **k: "(cut off)"
        try:
            pick(R, allocate_host=True)
        except Killed:
            pass
        finally:
            machost.abandon = real_abandon
        name = sorted(machost.records(R))[-1]
        rec = machost.read_rec(R, name)
        rec["pid"] = dead_pid()
        machost.write_rec(R, name, rec)
        machost.RUN = FakeMac(ssh_fails=0)
        rc, ans, err = pick(R, action="end", host=name)
        rec = machost.read_rec(R, name)
        check("...and so does mac-host end (host remove NAME): its instance terminated, the host kept (its 24 hours)",
              rc == 0 and ans.get("dedicated_host") == "kept" and rec.get("state") == "ended"
              and "cut off" in err, (rc, ans, err[-400:]))


def mh_hosts_unlisted(td):
    # credentials whose policy has no EC2 Mac statements: Ubuntu-only status and teardown go on
    h = StandIn()
    h.fail["DescribeHosts"] = (400, "UnauthorizedOperation", 10 ** 6)
    with mac_world(td, h, FakeMac()) as (R, H, api, on):
        fresh_records(R)
        api.make_network()
        import io
        real = sys.stdout
        sys.stdout = io.StringIO()
        try:
            rc = None
            try:
                rc = R.cmd_cloud(A(provider="aws", action="status", json=True, forget=None))
            except Exception as e:      # noqa: BLE001
                rc = e
            st = sys.stdout.getvalue()
        finally:
            sys.stdout = real
        check("cloud status aws with no DescribeHosts permission: the rest listed, the hosts said unlisted",
              rc == 0 and '"dedicated_hosts_unlisted"' in st and '"network"' in st, (rc, st[-300:]))
        sys.stdout = io.StringIO()
        try:
            try:
                rc, err = quiet(R.cmd_cloud, A(provider="aws", action="teardown", json=True, forget=None))
            except Exception as e:      # noqa: BLE001
                rc, err = e, ""
            st = sys.stdout.getvalue()
        finally:
            sys.stdout = real
        check("...cloud teardown aws goes on (the network deleted), saying the hosts couldn't be listed",
              rc == 0 and not h.vpcs and "dedicated_hosts_unlisted" in st and "couldn't look for" in err, (rc, st, err))
        _o, err = quiet(R.sweep_first, A(cmd="cloud", action="status", provider="aws"))
        check("...and the sweep before a command says nothing when this checkout has no EC2 Mac host there", err == "", err)


def mh_keychain_reading(td):
    # the keychain's reading in the logged-in session isn't by itself the end of a paid host
    h = StandIn()
    with mac_world(td, h, FakeMac(ssh_fails=0, after={"keychain": "locked"})) as (R, H, api, on):
        fresh_records(R)
        rc, ans, err = pick(R, allocate_host=True)
        rec = machost.read_rec(R, "ec2-mac-1")
        heads = [x for x in machost.RUN.heads if x["step"] == "facts"]
        check("its keychain read locked in the logged-in session after the restart: the host is still made ready (its "
              "instance running), the reading recorded and said, with what to do", rc == 0 and ans == {
                  "host": "ec2-mac-1", "made": True} and rec.get("keychain") == "locked"
              and h.ins[rec["instance"]]["state"] == "running" and "read LOCKED" in err and "host remove" in err,
              (rc, err[-500:]))
        check("...the facts step after the restart waits for the session's own reading (MC_KEYCHAIN_WAIT), not before",
              len(heads) == 2 and "keychain_wait" not in heads[0] and heads[1].get("keychain_wait") == str(
                  machost.KEYCHAIN_WAIT_S), heads)


def mh_agent_check(td):
    # the host's agent asked for its answer: one that proves nothing (the connection dropped, no answer yet) is asked for
    # again, and never by itself the end of a host paid for 24 hours; proof against the line ends it at once
    dropped = {"verdict": "again", "why": "the connection ended before its agent was done", "answer": None}
    waiting = {"verdict": "pending", "why": "couldn't reach the host", "answer": None}
    unsafe = {"verdict": "remove", "why": "what answered isn't the host agent", "answer": None}
    for says, looks, ready, why in (((dropped, waiting, dropped), 4, True, "three answers that prove nothing, then the agent's"),
                                    ((dropped,) * 20, machost.LOOKS + 1, False, "nothing but those"),
                                    ((unsafe,) * 20, 1, False, "something else answered")):
        h, asked = StandIn(), []
        with mac_world(td, h, FakeMac(ssh_fails=0)) as (R, H, api, on):
            fresh_records(R)
            good = machost.CHECK_AGENT

            def answers(hh, says=says, asked=asked, good=good):
                asked.append(hh["name"])
                return says[len(asked) - 1] if len(asked) <= len(says) else good(hh)
            machost.CHECK_AGENT = answers
            rc, ans, err = pick(R, allocate_host=True)
            rec = machost.read_rec(R, "ec2-mac-1")
            check(f"a new host's agent asked for its answer: {why}: {'ready' if ready else 'ended'} after {looks} "
                  f"look{'s' if looks > 1 else ''}", len(asked) == looks and (rc == 0) == ready
                  and rec.get("state") == ("ready" if ready else "ended")
                  and h.ins[rec["instance"]]["state"] == ("running" if ready else "terminated"),
                  (len(asked), rc, rec.get("state"), err[-400:]))


def mh_restart_step(td):
    # the root step ends with the restart: root=done then the session dropped is success, anything else isn't
    for rc_, out_, ok_ in ((255, b"root=done\n", True), (0, b"root=done\n", True), (255, b"", False), (0, b"", False),
                           (1, b"root=done\n", False)):
        box = machost.Box(None, "ec2-mac-1", "192.0.2.1", td)
        real_run = machost.RUN
        machost.RUN = lambda argv, stdin, timeout, r=(rc_, out_, "Connection to 192.0.2.1 closed by remote host."): r
        box.R = type("R", (), {"child_env": staticmethod(lambda: {})})
        try:
            got = raises(box.step, "root", restarts=True, checkout="/x", python="/y", account="ec2-user",
                         kind=machost.Refused)
        finally:
            machost.RUN = real_run
        check(f"Box.step root (ends with a restart): exit {rc_} {'with' if out_ else 'without'} root=done is "
              f"{'success' if ok_ else 'a failure'}", (got is None) == ok_, got)
    h = StandIn()

    class Rebooting(FakeMac):
        def __call__(self, argv, stdin, timeout):
            rc, out, err = super().__call__(argv, stdin, timeout)
            return (255, out, "Connection closed by remote host.") if b"MC_STEP='root'" in stdin else (rc, out, err)
    with mac_world(td, h, Rebooting(ssh_fails=0)) as (R, H, api, on):
        fresh_records(R)
        rc, ans, err = pick(R, allocate_host=True)
        check("...a whole setup whose root step's session is dropped by the restart (ssh exit 255): the host is ready",
              rc == 0 and ans == {"host": "ec2-mac-1", "made": True}, (rc, err[-400:]))


def mh_end_network(td):
    # ending a host: the network only if its setup made it, under the lock, errors said after the record's saved
    h = StandIn()
    with mac_world(td, h, FakeMac(ssh_fails=0)) as (R, H, api, on):
        fresh_records(R)
        pick(R, allocate_host=True)
        rec = machost.read_rec(R, "ec2-mac-1")
        rec.pop("made_network", None)
        machost.write_rec(R, "ec2-mac-1", rec)
        vpc = rec["vpc"]
        rc, ans, err = pick(R, action="end", host="ec2-mac-1")
        check("ending a host whose setup didn't make the network: the network stays", rc == 0 and vpc in h.vpcs,
              (rc, err[-300:]))
    h = StandIn()
    with mac_world(td, h, FakeMac(ssh_fails=0)) as (R, H, api, on):
        fresh_records(R)
        pick(R, allocate_host=True)
        held = []
        real_lock = R.network_lock

        @contextlib.contextmanager
        def watched(prov):
            with real_lock(prov):
                held.append(True)
                try:
                    yield
                finally:
                    held.pop()
        R.network_lock = watched
        seen = []

        def failing_delete(v):
            seen.append(bool(held))
            raise AdapterError("DependencyViolation: something still uses it")
        api.delete_network_by_id = failing_delete
        real_nsg = api.delete_nsg_by_id

        def nsg_watched(*a, **k):
            seen.append(("nsg", bool(held)))
            return real_nsg(*a, **k)
        api.delete_nsg_by_id = nsg_watched
        try:
            rc, ans, err = pick(R, action="end", host="ec2-mac-1")
        finally:
            R.network_lock = real_lock
        rec = machost.read_rec(R, "ec2-mac-1")
        check("ending a host whose network delete fails: the record saved as ended and the host kept (its 24 hours) "
              "first, the error said, never the command's failure", rc == 0 and rec.get("state") == "ended"
              and ans.get("dedicated_host") == "kept" and "wasn't deleted" in err and not os.path.exists(
                  H.host_file("ec2-mac-1")), (rc, ans, err[-400:]))
        check("...its network, security group and subnet deleted only under the network lock", True in seen
              and ("nsg", True) in seen and ("nsg", False) not in seen and False not in seen, seen)


def mh_name_under_lock(td):
    # the new host's name is chosen under the lock, against every region's records
    h = StandIn()
    with mac_world(td, h, FakeMac(ssh_fails=0)) as (R, H, api, on):
        fresh_records(R)
        real_swept = machost.swept

        def meanwhile(R_, ad, keep):
            # another setup (another region) takes ec2-mac-1 while this one is between its choice and its lock
            import storage
            machost.write_rec(R, "ec2-mac-1", {"provider": "aws", "region": "us-west-2", "op": OP3, "state": "making",
                                               "pid": os.getpid(), "pstart": storage.proc_start(os.getpid()),
                                               "mac": machost.MAC_ID})
            return real_swept(R_, ad, keep)
        machost.swept = meanwhile
        try:
            rc, ans, err = pick(R, allocate_host=True)
        finally:
            machost.swept = real_swept
        other = machost.read_rec(R, "ec2-mac-1")
        check("a setup elsewhere that took ec2-mac-1 meanwhile keeps it: this one is ec2-mac-2, chosen under the lock",
              rc == 0 and ans == {"host": "ec2-mac-2", "made": True} and other.get("op") == OP3
              and other.get("region") == "us-west-2", (rc, ans, other, err[-300:]))


def mh_claims(td):
    # claims on a dedicated host, and the VMs on a host counted under the lock
    h = StandIn()
    h.host_quota = 3
    api, _c = api_on(h)
    hid = api.allocate_host("mac-m4.metal", ZONES[0], OP1)
    check("a host is claimed as it's allocated (its claim tag: the operation and when)",
          h.hosts[hid]["tags"].get("metacomputer-claim", "").startswith(OP1 + " ")
          and api.dedicated_host(hid)["claim_op"] == OP1, h.hosts[hid]["tags"])
    h.now += datetime.timedelta(hours=25)
    h.hosts[hid]["tags"]["metacomputer-claim"] = f"{OP2} {h.now.strftime('%Y-%m-%dT%H:%M:%SZ')}"
    check("past its 24 hours with no instance but a live claim (another setup about to launch on it, here or on "
          "another Mac): never released by a sweep", api.sweep_hosts() == [] and h.hosts[hid]["state"] == "available"
          and not api.release_host(hid)[0])
    check("...nor claimed by another setup", api.claim_host(hid, OP3) is False
          and api.dedicated_host(hid)["claim_op"] == OP2)
    real_sleep = api._sleep

    def other_claims(s):
        h.hosts[hid]["tags"]["metacomputer-claim"] = f"{OP2} {h.now.strftime('%Y-%m-%dT%H:%M:%SZ')}"
    h.now += datetime.timedelta(seconds=aws.CLAIM_S + 1)
    api._sleep = other_claims
    check("two setups claiming at once: the one whose claim was written last holds it; the other reads that back and "
          "lets it be", api.claim_host(hid, OP3) is False and h.params("CreateTags")[-1]["Tag.1.Value"].startswith(OP3))
    api._sleep = real_sleep
    h.now += datetime.timedelta(seconds=aws.CLAIM_S + 1)
    check("...a lapsed claim: claimed again, written and read back", api.claim_host(hid, OP3) is True
          and api.holds_claim(hid, OP3))
    check("...and the sweep then leaves it to that claim", api.sweep_hosts() == [] and h.hosts[hid]["state"] == "available")
    h = StandIn()
    with mac_world(td, h, FakeMac(ssh_fails=0)) as (R, H, api, on):
        fresh_records(R)
        pick(R, allocate_host=True)
        on["ec2-mac-1"] = ["m1"]
        pick(R, action="end", host="ec2-mac-1") if False else None
        rc1, a1, _e = pick(R, vm_name="m2")
        rc2, a2, e2 = pick(R, vm_name="m3")
        check("two picks for a host with one VM: the first gets its place (kept until its settings are written), the "
              "second is told the host is full", rc1 == 0 and a1 == {"host": "ec2-mac-1", "made": False} and rc2 == 3
              and "--allocate-host" in e2, (rc1, a1, rc2, e2[-300:]))
        on["ec2-mac-1"] = ["m1", "m2"]
        rc3, a3, _e = pick(R, vm_name="m3")
        check("...the place counts once (its settings written, the VM is counted by them)", rc3 == 3)
    h = StandIn()
    h.host_quota = 3
    with mac_world(td, h, FakeMac(ssh_fails=0)) as (R, H, api, on):
        fresh_records(R)
        hid = api.allocate_host("mac-m4.metal", ZONES[0], OP2)      # another Mac's, just allocated: its claim is live
        rc, ans, err = pick(R)
        check("a host another Mac has just allocated (no instance yet, its claim live) isn't taken as free: said, and "
              "nothing allocated or launched", rc == 3 and "claimed by another setup" in err and len(h.hosts) == 1
              and not h.ins, (rc, err[-400:]))
        h.now += datetime.timedelta(seconds=aws.CLAIM_S + 1)
        rc, ans, err = pick(R)
        p = h.params("CreateTags")
        check("...once its claim lapses it's reused: claimed first (CreateTags of the claim alone), read back, then "
              "launched on", rc == 0 and ans == {"host": "ec2-mac-1", "made": True} and len(h.hosts) == 1 and p
              and p[0]["Tag.1.Key"] == "metacomputer-claim" and h.actions().index("CreateTags")
              < h.actions().index("RunInstances"), (rc, err[-300:]))


def mh_record_removal(td):
    # a record goes through safedelete.remove_records: never through a link
    h = StandIn()
    with mac_world(td, h, FakeMac()) as (R, H, api, on):
        fresh_records(R)
        os.makedirs(os.path.join(R.LAB, ".run-hosts"))
        target = os.path.join(td, "elsewhere")
        os.makedirs(target, exist_ok=True)
        with open(os.path.join(target, "remote.json"), "w") as f:
            f.write("{}")
        os.symlink(target, os.path.join(R.LAB, ".run-hosts", "ec2-mac-9"))
        try:
            machost.drop_rec(R, "ec2-mac-9")
        except Exception:       # noqa: BLE001  (a refusal is right too)
            pass
        check("a host's record dropped through safedelete: a record folder that's a link isn't followed (what it "
              "points at stays)", os.path.exists(os.path.join(target, "remote.json")))
        os.remove(os.path.join(R.LAB, ".run-hosts", "ec2-mac-9"))


def mh_lost_launch(td):
    # a launch that got no answer and shows nowhere stays unresolved, never ended silently
    h = StandIn()
    with mac_world(td, h, FakeMac(ssh_fails=0)) as (R, H, api, on):
        fresh_records(R)
        h.drop["RunInstances"] = 6
        rc, ans, err = pick(R, allocate_host=True)
        rec = machost.read_rec(R, "ec2-mac-1")
        check("RunInstances with no answer and nothing under its tags: the record kept with the launch unresolved and "
              "its region, said (never ended as if nothing was launched)", rc == 1 and rec.get("launch_state") == "sent"
              and rec.get("region") == REGION and rec.get("abandon_error") and "got no answer" in err
              and machost.unresolved(rec) == ["launch"], (rc, rec, err[-400:]))
        st = machost.kept(R)
        check("...cloud status aws lists it unresolved", st and st[0]["unresolved"] == ["launch"], st)
        quiet(R.sweep_first, A(cmd="cloud", action="status", provider="aws"))
        check("...a sweep within the host's 24 hours: still unresolved, kept",
              machost.unresolved(machost.read_rec(R, "ec2-mac-1")) == ["launch"])
        h.now += datetime.timedelta(hours=25)
        quiet(R.sweep_first, A(cmd="cloud", action="status", provider="aws"))
        hid = next(iter(h.hosts))
        check("...past its 24 hours with no instance on it, the host is released: the launch is settled (EC2 releases "
              "no host with an instance on it) and the record goes", h.hosts[hid]["state"] == "released"
              and not machost.read_rec(R, "ec2-mac-1"), machost.read_rec(R, "ec2-mac-1"))
    h = StandIn()
    with mac_world(td, h, FakeMac(ssh_fails=0)) as (R, H, api, on):
        fresh_records(R)
        h.drop["RunInstances"] = 6
        real_instances = api.instances
        api.instances = lambda *a, **k: []          # EC2's tag lookup lags: the instance (made late) isn't listed yet
        real_dh = api.dedicated_host
        hide = [True]
        api.dedicated_host = lambda hid_: (dict(real_dh(hid_), instances=[]) if hide[0] and real_dh(hid_) else real_dh(hid_))
        pick(R, allocate_host=True)
        rec = machost.read_rec(R, "ec2-mac-1")
        late = h.nid("i")
        h.ins[late] = {"id": late, "state": "running", "type": "mac-m4.metal", "zone": ZONES[0], "subnet": rec["subnet"],
                       "sg": rec["nsg"], "tags": {"metacomputer": "ec2-mac-1", "metacomputer-op": rec["op"]},
                       "vpc": rec["vpc"], "extra_sgs": [], "md": {"httpEndpoint": "enabled", "state": "applied",
                                                                   "httpTokens": "required",
                                                                   "httpPutResponseHopLimit": "1"}, "ip": "3.0.0.9", "profile": None, "fresh": False,
                       "params": {}, "host": rec["host"], "slow": 0}
        h.hosts[rec["host"]]["instances"].append(late)
        api.instances, hide[0] = real_instances, False
        api.dedicated_host = real_dh
        quiet(R.sweep_first, A(cmd="cloud", action="status", provider="aws"))
        rec = machost.read_rec(R, "ec2-mac-1")
        check("...an instance that shows later under its tags: the next sweep terminates it and records it",
              h.ins[late]["state"] in ("shutting-down", "terminated") and rec.get("instance") == late
              and not machost.unresolved(rec), rec)


def mh_not_ended(td):
    # an end whose termination EC2 refuses, of a setup that was cut off and of one whose clean-up had failed before: the
    # host isn't called ended, and the command fails, saying why and that it can run again
    for state in ("making", "ended"):
        h = StandIn()
        with mac_world(td, h, FakeMac(ssh_fails=0)) as (R, H, api, on):
            fresh_records(R)
            pick(R, allocate_host=True)
            rec = machost.read_rec(R, "ec2-mac-1")
            rec.update({"state": state, "pid": dead_pid(), "pstart": "Mon Jan  1 00:00:00 2024", "mac": machost.MAC_ID} if state == "making"
                       else {"state": state, "abandon_error": "Amazon EC2 didn't answer"})
            machost.write_rec(R, "ec2-mac-1", rec)
            what = "a setup that was cut off" if state == "making" else "a clean-up that had failed before"
            iid, hid = rec["instance"], rec["host"]
            h.fail["TerminateInstances"] = (403, "UnauthorizedOperation", 10 ** 6)
            for late in (False, True):
                if late:
                    h.now += datetime.timedelta(hours=25)
                rc, ans, err = pick(R, action="end", host="ec2-mac-1")
                rec = machost.read_rec(R, "ec2-mac-1")
                check(f"EC2 refuses the termination at the end of {what}{', and its 24 hours are over' if late else ''}: the command "
                      "fails, says the instance may still run and why, and never that it's ended",
                      rc == 1 and ans is None and "instance is ended" not in err and "stays allocated (and billed) until" not in err
                      and "may still run" in err and f"an instance runs on it ({iid})" in err and "UnauthorizedOperation" in err
                      and "run again" in err and h.ins[iid]["state"] == "running" and rec.get("abandon_error"), (rc, ans, err[-900:]))
            del h.fail["TerminateInstances"]
            rc, ans, err = pick(R, action="end", host="ec2-mac-1")
            check("...run again once EC2 takes it: its instance ended, its dedicated host released, and that's what is said",
                  rc == 0 and ans == {"host": "ec2-mac-1", "instance": "terminated", "dedicated_host": "released"}
                  and h.ins[iid]["state"] == "terminated" and h.hosts[hid]["state"] == "released"
                  and not machost.read_rec(R, "ec2-mac-1"), (rc, ans, err[-500:]))
    # its instance ended and its 24 hours over, and EC2 doesn't release the host: why, not a time that has passed
    h = StandIn()
    with mac_world(td, h, FakeMac(ssh_fails=0)) as (R, H, api, on):
        fresh_records(R)
        pick(R, allocate_host=True)
        h.now += datetime.timedelta(hours=25)
        real = api.release_host
        api.release_host = lambda hid, op=None: (False, "Amazon EC2 didn't release it (Client.InvalidHost.Occupied: later)")
        rc, ans, err = pick(R, action="end", host="ec2-mac-1")
        api.release_host = real
        check("its instance ended, and EC2 doesn't release its dedicated host after its 24 hours: said with EC2's reason, and "
              "that the next command tries again", rc == 0 and ans.get("dedicated_host") == "kept"
              and "didn't release it" in err and "stays allocated (and billed) until" not in err and "tries again" in err,
              (rc, ans, err[-700:]))


def mh_lost_allocation(td):
    # AllocateHosts with no answer
    h = StandIn()
    api, _c = api_on(h)
    h.drop["AllocateHosts"] = 6
    check("AllocateHosts that never answers: LaunchUnknown (a host may exist), not a plain error",
          raises(api.allocate_host, "mac-m4.metal", ZONES[0], OP1, kind=LaunchUnknown) is not None)
    h = StandIn()
    with mac_world(td, h, FakeMac(ssh_fails=0)) as (R, H, api, on):
        fresh_records(R)
        h.drop["AllocateHosts"] = 6
        rc, ans, err = pick(R, allocate_host=True)
        rec = machost.read_rec(R, "ec2-mac-1")
        check("an allocation that got no answer and shows nowhere: said that a host MAY have been allocated (and "
              "bill), how to find it; the record kept unresolved", rc == 1 and "ONE MAY HAVE BEEN ALLOCATED" in err
              and "no dedicated host was allocated" not in err and rec.get("host_state") == "sent"
              and machost.unresolved(rec) == ["allocation"] and "metacomputer-op" in err, (rc, err[-500:]))
        # the host shows later (made with that operation's tag): the next sweep finds it and records it
        hid = api.allocate_host("mac-m4.metal", ZONES[0], rec["op"])
        quiet(R.sweep_first, A(cmd="cloud", action="status", provider="aws"))
        rec = machost.read_rec(R, "ec2-mac-1")
        check("...a host that shows later under its tag: the next sweep records it (released once its 24 hours are "
              "over)", rec.get("host") == hid and not machost.unresolved(rec), rec)
    h = StandIn()
    with mac_world(td, h, FakeMac(ssh_fails=0)) as (R, H, api, on):
        fresh_records(R)
        h.drop["AllocateHosts"] = 6
        pick(R, allocate_host=True)
        op = machost.read_rec(R, "ec2-mac-1")["op"]
        import io
        real = sys.stdout
        sys.stdout = io.StringIO()
        try:
            rc, err = quiet(R.cmd_cloud, A(provider="aws", action="teardown", json=True, forget=op))
            st = sys.stdout.getvalue()
        finally:
            sys.stdout = real
        check("...one that never shows: cloud teardown aws --forget OP drops it (nothing under its tags)",
              rc == 0 and not machost.read_rec(R, "ec2-mac-1") and "ec2-mac-1" in st, (rc, st, err))
    h = StandIn()
    with mac_world(td, h, FakeMac(ssh_fails=0)) as (R, H, api, on):
        fresh_records(R)
        h.drop["AllocateHosts"] = 6
        pick(R, allocate_host=True)
        op = machost.read_rec(R, "ec2-mac-1")["op"]
        api.allocate_host("mac-m4.metal", ZONES[0], op)     # it shows now
        why = raises(R.cmd_cloud, A(provider="aws", action="teardown", json=True, forget=op), kind=R.Refused)
        check("...but --forget is refused while something shows under its tags (the record stays)",
              why and "while one shows" in why and machost.read_rec(R, "ec2-mac-1"), why)
    h = StandIn()
    with mac_world(td, h, FakeMac(ssh_fails=0)) as (R, H, api, on):
        fresh_records(R)
        h.lose["AllocateHosts"] = 6          # allocated, then every answer lost: its ClientToken gives the same host
        rc, ans, err = pick(R, allocate_host=True)
        check("an allocation whose answers were all lost but that was made: found by its tag, one host, set up",
              rc == 0 and ans == {"host": "ec2-mac-1", "made": True} and len(h.hosts) == 1
              and all(p["ClientToken"] == h.params("AllocateHosts")[0]["ClientToken"] for p in h.params("AllocateHosts")),
              (rc, err[-400:]))


def mh_handoff_hosted(td):
    # VMs on an EC2 Mac host wait in the shared-network handoff check
    h = StandIn()
    with mac_world(td, h, FakeMac()) as (R, H, api, on):
        os.makedirs(os.path.join(R.LAB, "config", "vms"), exist_ok=True)
        for n, lines in (("mvm", "PLACE=ec2-mac-1\nPROVIDER=mac-host\nTRANSPORT=host\nSSH_HOST=ec2-mac-1\n"),
                         ("own", "PLACE=myhost\nPROVIDER=mac-host\nTRANSPORT=host\nSSH_HOST=myhost\n"),
                         ("u1", "PLACE=aws\nPROVIDER=aws\nREGION=us-east-2\nSIZE=t4g.medium\n")):
            with open(os.path.join(R.LAB, "config", "vms", n + ".env"), "w") as f:
                f.write(f"VM_NAME={n}\nBASELINE_NAME={n}-baseline\n" + lines)
        H.write_host("ec2-mac-1", {"HOST_SSH": "ec2-user@3.0.0.1", "HOST_PORT": "22", "HOST_CONTROLLER": "abc123",
                                   "HOST_PYTHON": "/opt/homebrew/bin/python3", "HOST_CHECKOUT": machost.CHECKOUT,
                                   "HOST_PROVIDER": "aws"})
        H.write_host("myhost", {"HOST_SSH": "me@192.0.2.5", "HOST_PORT": "22", "HOST_CONTROLLER": "abc124",
                                "HOST_PYTHON": "/usr/bin/python3", "HOST_CHECKOUT": "/opt/metacomputer"})
        got = sorted(c["name"] for c in R.shared_network_computers(A(cmd="cloud", action="setup", provider="aws")))
        check("cloud setup aws waits on the handoffs of its computers and of the VMs on its EC2 Mac hosts, not on a Mac "
              "of your own's", got == ["mvm", "u1"], got)
        shutil.rmtree(os.path.join(R.LAB, "config", "vms"))
        H.forget_host("ec2-mac-1")
        H.forget_host("myhost")


def mh_sweep_region(td):
    # the sweep before a computer's command works in that computer's region, and says when it fails
    import remote as R
    real = (R.settings_for, R.API_FACTORY, dict(R.CREDS), machost.sweep)
    seen = []
    try:
        R.settings_for = lambda vm: {"VM_NAME": vm, "PLACE": "aws", "PROVIDER": "aws", "REGION": "eu-west-1",
                                     "SIZE": "t4g.medium"}
        R.API_FACTORY = None
        R.CREDS.update({"AWS_ACCESS_KEY_ID": AKID, "AWS_SECRET_ACCESS_KEY": SECRET})
        machost.sweep = lambda R_, ad: (seen.append(ad.api_region()), [])[1]
        quiet(R.sweep_first, A(cmd="status", vm="far"))
        check("the sweep before a computer's command works in the computer's own region (its settings), not "
              "AWS_REGION's or us-east-2", seen == ["eu-west-1"], seen)

        def boom(R_, ad):
            raise AdapterError("Amazon EC2 refused: 503 Unavailable")
        machost.sweep = boom
        _o, err = quiet(R.sweep_first, A(cmd="status", vm="far"))
        check("...and an error in it is said (the command goes on), never swallowed", "503 Unavailable" in err
              and "the command goes on" in err, err)
    finally:
        R.settings_for, R.API_FACTORY, _creds, machost.sweep = real
        R.CREDS.clear()
        R.CREDS.update(_creds)


PRINTED = re.compile(r"(?:AWS_REGION=(\S+) )?metacomputer cloud (status|teardown) aws(?: --forget ([0-9a-f]{32}))?")


def printed(text):
    """The `metacomputer cloud ...` commands a message prints, each as the person would type it."""
    return list(dict.fromkeys(m.group(0) for m in PRINTED.finditer(" ".join(text.split()))))


def typed(R, run, line):
    """One of them typed as printed (its AWS_REGION, if it names one, in its environment): (what it returned, its answer,
    its standard error, the refusal)."""
    region, action, op = PRINTED.fullmatch(line).groups()
    had = R.CREDS.pop("AWS_REGION", None)
    if region:
        R.CREDS["AWS_REGION"] = region
    try:
        args = A(cmd="cloud", provider="aws", action=action, json=True, forget=op, offline=False)
        _rc, _o, swept, _w = run(R.sweep_first, args)
        rc, out, err, why = run(R.cmd_cloud, args)
    finally:
        R.CREDS.pop("AWS_REGION", None)
        if had is not None:
            R.CREDS["AWS_REGION"] = had
    return rc, json.loads(out) if out.strip() else {}, swept + err, why


@contextlib.contextmanager
def far_mac(td, tag):
    """mac_world with both regions of regions(): (R, H, on, account, run); no host's record there yet."""
    with mac_world(td, StandIn(), FakeMac(ssh_fails=0)) as (R, H, _api, on), regions(td, tag) as (_R, account, run):
        fresh_records(R)
        yield R, H, on, account, run


def mh_far_region(td):
    # a host set up in a region other than the commands' own: what's printed about it works as printed
    day = datetime.timedelta(hours=25)
    with far_mac(td, "far") as (R, H, on, account, run):
        east, west = account()
        rc, ans, err = pick(R, region="eu-west-1", allocate_host=True)
        _rc, ans2, err = pick(R, action="end", host="ec2-mac-1", region="")
        rec = machost.read_rec(R, "ec2-mac-1")
        hid = rec.get("host")
        says = printed(err)
        check("a host set up in eu-west-1 and ended within its 24 hours: kept, and the words name its region and the "
              "commands for it", rc == 0 and ans2.get("dedicated_host") == "kept" and hid in west.hosts
              and "in eu-west-1" in err and "metacomputer cloud teardown aws" in says
              and "metacomputer cloud status aws" in says, (rc, ans, err[-600:]))
        rc, out, _e, why = typed(R, run, "metacomputer cloud status aws")
        there = [x for x in out.get("other_regions", []) if x.get("region") == "eu-west-1"]
        check("...cloud status aws, as printed (no AWS_REGION): the record with its region, and the host as it is there",
              rc == 0 and [(x["name"], x.get("region"), x["dedicated_host"]) for x in out.get("mac_hosts_here", [])]
              == [("ec2-mac-1", "eu-west-1", hid)] and out.get("region") == REGION and len(there) == 1
              and [(x["id"], x["releasable_now"]) for x in there[0].get("dedicated_hosts", [])] == [(hid, False)],
              (rc, why, out))
        rc, out, err, why = typed(R, run, "metacomputer cloud teardown aws")
        check("...cloud teardown aws, as printed, within the 24 hours: the host kept, listed with its region, and its "
              "record stays", rc == 0 and [(x["id"], x.get("region")) for x in out.get("dedicated_hosts_kept", [])]
              == [(hid, "eu-west-1")] and west.hosts[hid]["state"] != "released" and machost.read_rec(R, "ec2-mac-1"),
              (rc, why, out))
        east.now += day
        west.now += day
        rc, out, err, why = typed(R, run, "metacomputer cloud teardown aws")
        check("...and once they're over: the host released in eu-west-1, said, its record gone, and the network its "
              "setup made there too", rc == 0 and west.hosts[hid]["state"] == "released" and "eu-west-1" in err
              and not machost.records(R) and not west.vpcs and not west.igws and not east.vpcs,
              (rc, why, out, err, west.vpcs))
        # the first metacomputer command for Amazon EC2, whatever region it works in
        fresh_records(R)
        east, west = account()
        pick(R, region="eu-west-1", allocate_host=True)
        pick(R, action="end", host="ec2-mac-1", region="")
        hid = machost.read_rec(R, "ec2-mac-1").get("host")
        west.now += day
        real, R.settings_for = R.settings_for, lambda vm: settings(vm, td)
        try:
            _rc, _o, err, _w = run(R.sweep_first, A(cmd="status", vm="near", offline=False))
        finally:
            R.settings_for = real
        check("the first metacomputer command for Amazon EC2 after its 24 hours releases it too, though that one's "
              "computer is in us-east-2", west.hosts[hid]["state"] == "released" and hid in err and "eu-west-1" in err
              and not machost.records(R), (err, west.hosts))
        # a network its end couldn't delete: the command printed for it, typed once the record is gone
        fresh_records(R)
        east, west = account()
        pick(R, region="eu-west-1", allocate_host=True)
        vpc = machost.read_rec(R, "ec2-mac-1").get("vpc")
        west.fail["DeleteVpc"] = (400, "UnauthorizedOperation", 1)
        _rc, _a, err = pick(R, action="end", host="ec2-mac-1", region="")
        said = [x for ln in err.splitlines() if vpc in ln for x in printed(ln)]
        west.now += day
        run(R.sweep_first, A(cmd="cloud", action="status", provider="aws", offline=False))
        left = vpc in west.vpcs and not machost.records(R)
        rc, out, err, why = typed(R, run, said[0]) if said else (None, {}, "", "")
        check("the network a host's end couldn't delete: the command printed deletes it there, though no record names "
              "its region any more", left and rc == 0 and not west.vpcs and out.get("network_deleted") is True,
              (said, left, rc, why, out))


def mh_far_forget(td):
    # an allocation with no answer in another region: --forget as printed finds its record
    with far_mac(td, "forget") as (R, H, on, account, run):
        east, west = account()
        west.drop["AllocateHosts"] = 6
        _rc, _a, err = pick(R, region="eu-west-1", allocate_host=True)
        op = machost.read_rec(R, "ec2-mac-1").get("op")
        line = next((x for x in printed(err) if x.endswith(f"--forget {op}")), "")
        west.hosts["h-late"] = {"id": "h-late", "state": "available", "type": "mac-m4.metal", "zone": west.zones[0],
                                "allocated": west.now, "instances": [], "scrub": 0,
                                "tags": {"metacomputer": "dedicated-host", "metacomputer-op": op}}
        real, machost.sweep = machost.sweep, lambda R_, ad: []      # (the sweep would record it first)
        try:
            _rc, _o, _e, why = typed(R, run, line) if line else (None, {}, "", "")
            check("--forget OP as printed for an allocation with no answer in eu-west-1, while its host shows there: "
                  "refused, naming it, and the record stays", "h-late" in why and "eu-west-1" in why
                  and "while one shows" in why and machost.read_rec(R, "ec2-mac-1").get("op") == op, (line, why))
            west.hosts.clear()
            rc, out, err, why = typed(R, run, line) if line else (None, {}, "", "")
        finally:
            machost.sweep = real
        check("...and once nothing of it shows: forgotten, said (nothing here can tell whose account it was)", rc == 0
              and out.get("mac_host_records_forgotten") == ["ec2-mac-1"] and not machost.records(R)
              and "WARNING" in err, (rc, why, out, err))


def mh_other_account(td):
    # another account's keys: a host that isn't found isn't gone
    day = datetime.timedelta(hours=25)
    with far_mac(td, "keys") as (R, H, on, account, run):
        mine = account()
        west = mine[1]
        pick(R, region="eu-west-1", allocate_host=True)
        rec = machost.read_rec(R, "ec2-mac-1")
        hid, iid = rec["host"], rec["instance"]
        creds = dict(R.CREDS)
        R.CREDS.clear()
        why = raises(lambda: pick(R, action="end", host="ec2-mac-1", region=""), kind=AdapterError) or ""
        R.CREDS.update(creds)
        check("host remove with no credentials: refused, and the host stays one a VM can go to",
              "AWS_ACCESS_KEY_ID" in why and machost.read_rec(R, "ec2-mac-1") == rec,
              (why, machost.read_rec(R, "ec2-mac-1")))
        theirs = account()

        def as_it_was():
            now_rec = machost.read_rec(R, "ec2-mac-1")
            now_rec.pop("not_found_since", None)
            return now_rec == rec and os.path.exists(H.host_file("ec2-mac-1")) and os.path.exists(
                os.path.join(H.key_dir("ec2-mac-1"), "controller"))
        rc, _a, err = pick(R, action="end", host="ec2-mac-1", region="")
        check("host remove with another account's keys: not found isn't ended. Refused, saying why and how to go on; its "
              "settings, its key and its record stay as they were, and it's still a host a VM can go to", rc == 1
              and "with these credentials" in err and f"--forget {rec['op']}" in err and as_it_was()
              and west.ins[iid]["state"] == "running", (rc, err[-600:], machost.read_rec(R, "ec2-mac-1")))
        _rc, _a, err = pick(R, region="eu-west-1")
        check("...a VM isn't put there with them, and it's not called gone", "not found with these credentials" in err
              and "gone" not in err, err[-400:])
        account(*mine)
        rc, a, err = pick(R, action="end", host="ec2-mac-1", region="")
        check("...with its own it's ended there", rc == 0 and west.ins[iid]["state"] == "terminated"
              and a.get("dedicated_host") == "kept", (rc, err[-300:]))
        # kept for its 24 hours, then only another account's commands
        for h in mine:
            h.now += day
        for h in theirs:
            h.now += day
        account(*theirs)
        rc, out, err, why = typed(R, run, "metacomputer cloud teardown aws")
        rec = machost.read_rec(R, "ec2-mac-1")
        check("a teardown with another account's keys: its dedicated host isn't found there, so its record stays, and "
              "it's said", rec.get("host") == hid and hid in err and "with these credentials" in err, (rc, why, out, err))
        rc, out, _e, why = typed(R, run, "metacomputer cloud status aws")
        row = (out.get("mac_hosts_here") or [{}])[0]
        check("...cloud status aws lists it, saying the same", hid in str(row.get("note")) and row.get("not_found_since"),
              (rc, why, out))
        _rc, _o, err, _w = run(R.sweep_first, A(cmd="cloud", action="status", provider="aws", offline=False))
        check("...and the commands after that don't say it again each time", hid not in err, err)
        account(*mine)
        rc, out, err, why = typed(R, run, "metacomputer cloud teardown aws")
        check("...and with its own keys it's released, and the record goes", rc == 0
              and west.hosts[hid]["state"] == "released" and not machost.records(R), (rc, why, out, err))
        # a setup cut off, looked at with another account's keys: ended later with its own
        fresh_records(R)
        mine = account()
        west = mine[1]
        pick(R, region="eu-west-1", allocate_host=True)
        rec = machost.read_rec(R, "ec2-mac-1")
        rec.update(state="making", pid=dead_pid(), pstart="x", mac=machost.MAC_ID)
        machost.write_rec(R, "ec2-mac-1", rec)
        account()
        _rc, _o, err, _w = run(R.sweep_first, A(cmd="cloud", action="status", provider="aws", offline=False))
        _rc, _o, err2, _w = run(R.sweep_first, A(cmd="cloud", action="status", provider="aws", offline=False))
        check("a cut-off setup and another account's keys: nothing here changes (said once), and it isn't called ended",
              as_it_was() and "with these credentials" in err and "ended" not in err.lower() and err2 == "",
              (machost.read_rec(R, "ec2-mac-1"), err, err2))
        rc, _a, err = pick(R, action="end", host="ec2-mac-1", region="")
        check("...host remove: refused, saying why", rc == 1 and as_it_was() and "with these credentials" in err
              and f"--forget {rec['op']}" in err, (rc, err))
        rc, _a, err = pick(R, region="eu-west-1")
        check("...and it's no reason to refuse that account a host of its own", rc == 3 and "--allocate-host" in err
              and "being set up already" not in err, (rc, err))
        account(*mine)
        west.mac_pending_reads = 0
        for _ in range(3):
            run(R.sweep_first, A(cmd="cloud", action="status", provider="aws", offline=False))
        check("...its instance is ended by the next command with its own", rec["nsg"] not in west.sgs
              and west.ins[rec["instance"]]["state"] == "terminated" and not os.path.exists(H.host_file("ec2-mac-1"))
              and machost.read_rec(R, "ec2-mac-1").get("state") == "ended", (machost.records(R), west.ins))
        # released by another Mac, or by hand: believed while something else of it is still found
        for what, network in (("its network still there", True), ("nothing else of it there", False)):
            fresh_records(R)
            _east, west = account()
            pick(R, region="eu-west-1", allocate_host=True)
            west.fail["DeleteVpc"] = (400, "UnauthorizedOperation", 1)
            pick(R, action="end", host="ec2-mac-1", region="")
            rec = machost.read_rec(R, "ec2-mac-1")
            west.hosts.clear()
            west.ins.clear()
            if not network:
                for d in (west.vpcs, west.igws, west.rts):
                    d.clear()
            rc, out, err, why = typed(R, run, "metacomputer cloud teardown aws")
            check(f"a dedicated host released elsewhere, {what}: " + ("its record goes" if network else
                  "its record stays, with the command that drops it"), rc == 0 and (not machost.records(R)) == network
                  and network != (f"--forget {rec['op']}" in err), (rc, why, out, err))
        line = next((x for x in printed(err) if "--forget" in x), "metacomputer cloud status aws")
        rc, out, err, why = typed(R, run, line)
        check("...which drops it, as printed", rc == 0 and not machost.records(R)
              and out.get("mac_host_records_forgotten") == ["ec2-mac-1"], (rc, why, out))


def mh_other_regions(td):
    # cloud status and teardown over the regions recorded here: a computer's, one that doesn't answer, a record that
    # can't be read
    class Silent:
        region = "eu-west-1"

        def __call__(self, *a):
            raise ConnectionResetError("no answer")
    with far_mac(td, "others") as (R, H, on, account, run):
        east, west = account()
        rd, vms = os.path.join(R.LAB, ".run-vms", "box"), os.path.join(R.LAB, "config", "vms")
        lines = ("VM_NAME=box", "BASELINE_NAME=box-baseline", "PLACE=aws", "PROVIDER=aws", "REGION=eu-west-1",
                 "SIZE=t4g.medium")

        def settled():
            os.makedirs(vms, exist_ok=True)
            with open(os.path.join(vms, "box.env"), "w") as f:
                f.write("\n".join(lines) + "\n")
        os.makedirs(rd, exist_ok=True)
        settled()
        run(R.cmd_create, dict(settings("box", rd), REGION="eu-west-1"), A(op=OP1, keep=False))
        aws.AWSAPI(dict(R.CREDS), east, region=REGION).make_network()
        rc, out, _e, why = typed(R, run, "metacomputer cloud status aws")
        there = {x["region"]: x for x in out.get("other_regions", [])}
        check("cloud status aws lists a computer of this checkout's in another region, under that region's name", rc == 0
              and [i["name"] for i in there.get("eu-west-1", {}).get("instances", [])] == ["box"]
              and out.get("instances") == [], (rc, why, out))
        rc, out, err, why = typed(R, run, "metacomputer cloud teardown aws")
        there = {x["region"]: x for x in out.get("other_regions", [])}
        check("cloud teardown aws with a computer in another region: the command's own region cleared, the other's "
              "network left for it, said", rc == 0 and out.get("region") == REGION and out.get("network_deleted") is True
              and not east.vpcs and there.get("eu-west-1", {}).get("still_there") == ["box"] and west.vpcs
              and "box in eu-west-1" in err and [i["state"] for i in west.ins.values()] == ["running"],
              (rc, why, out, err))
        account(east, Silent())
        for action in ("status", "teardown"):
            rc, out, err, why = typed(R, run, f"metacomputer cloud {action} aws")
            there = {x["region"]: x for x in out.get("other_regions", [])}
            check(f"cloud {action} aws when another region recorded here doesn't answer: the rest is done, that one is "
                  "said, and the command fails", rc == 1
                  and "didn't answer" in there.get("eu-west-1", {}).get("error", "") and "eu-west-1" in err
                  and "isn't known" in err, (rc, why, out, err))
        account(east, west)
        shutil.rmtree(vms)
        for name, text in ((os.path.join(".run-hosts", "ec2-mac-3"), "{"), (os.path.join(".run-vms", "box"), "{")):
            os.makedirs(os.path.join(R.LAB, name), exist_ok=True)
            with open(os.path.join(R.LAB, name, "remote.json"), "w") as f:
                f.write(text)
        rc, out, _e, why = typed(R, run, "metacomputer cloud status aws")
        row = next((x for x in out.get("mac_hosts_here", []) if x["name"] == "ec2-mac-3"), {})
        _rc, _out, err, _why = typed(R, run, "metacomputer cloud teardown aws")
        check("a Mac host's record that can't be read: listed by cloud status aws with its file, and said by a teardown",
              row.get("state") == "unreadable" and row.get("record") == ".run-hosts/ec2-mac-3/remote.json"
              and ".run-hosts/ec2-mac-3/remote.json" in err, (rc, why, out, err))
        settled()
        rc, out, err, why = typed(R, run, "metacomputer cloud status aws")
        check("...and a computer's record that can't be read may name a region of its own: said, and the command fails",
              rc == 1 and "record of box" in str(out.get("not_read")) and "isn't covered" in err, (rc, why, out, err))
        shutil.rmtree(vms)
        shutil.rmtree(os.path.join(R.LAB, ".run-vms"))
        fresh_records(R)


def mh_launch_not_asked(td):
    # A lost launch in another region, which doesn't answer the look for it and answers everything after that
    with far_mac(td, "launch") as (R, H, on, account, run):
        east, west = account()
        aws.AWSAPI(dict(R.CREDS), west, region="eu-west-1").make_network()
        R.update_unresolved(lambda entries: [{"provider": "aws", "computer": "lost", "op": OP3, "since": "x", "look": "",
                                              "region": "eu-west-1"}])
        west.fail["DescribeInstances"] = (403, "UnauthorizedOperation", 1)
        rc, out, err, why = typed(R, run, "metacomputer cloud teardown aws")
        there = {x["region"]: x for x in out.get("other_regions", [])}
        check("cloud teardown aws, a lost launch's region not answering the look for it and answering again right after: the "
              "launch stays listed, its region's network stays, both are said, and the command fails", rc == 1
              and "UnauthorizedOperation" in there.get("eu-west-1", {}).get("error", "") and west.vpcs
              and out.get("unresolved_left") == [OP3] and [e["op"] for e in R.unresolved_launches()] == [OP3]
              and "couldn't be asked in eu-west-1" in err and OP3 in err and "stays listed" in err, (rc, why, out, err))
        rc, out, err, why = typed(R, run, "metacomputer cloud teardown aws")
        there = {x["region"]: x for x in out.get("other_regions", [])}
        check("...and the next one, which can look, finds nothing of it and deletes the network there", rc == 0
              and "error" not in there.get("eu-west-1", {}) and not west.vpcs, (rc, why, out, err))
        R.update_unresolved(lambda entries: [])


def mh_own_region_down(td):
    # cloud status and teardown when the region the command works in is the one that can't be asked (EC2 down there, or a
    # policy for another region only): what's recorded elsewhere is said all the same, and nothing is deleted
    class Silent:
        region, now = REGION, datetime.datetime(2026, 12, 1, tzinfo=datetime.timezone.utc)

        def __call__(self, *a):
            raise ConnectionResetError("no answer")
    with far_mac(td, "own") as (R, H, on, account, run):
        rd, vms = os.path.join(R.LAB, ".run-vms", "box"), os.path.join(R.LAB, "config", "vms")
        teardown_there = "AWS_REGION=eu-west-1 metacomputer cloud teardown aws"

        def nothing_here():
            fresh_records(R)
            for d in (os.path.join(R.LAB, ".run-vms"), vms):
                shutil.rmtree(d, ignore_errors=True)
            R.update_unresolved(lambda entries: [])

        def recorded():
            """A new account with, in eu-west-1: a computer, an EC2 Mac host kept for its 24 hours, a launch with no answer."""
            nothing_here()
            east, west = account()
            for d in (rd, vms):
                os.makedirs(d)
            with open(os.path.join(vms, "box.env"), "w") as f:
                f.write("VM_NAME=box\nBASELINE_NAME=box-baseline\nPLACE=aws\nPROVIDER=aws\nREGION=eu-west-1\nSIZE=t4g.medium\n")
            run(R.cmd_create, dict(settings("box", rd), REGION="eu-west-1"), A(op=OP1, keep=False))
            pick(R, region="eu-west-1", allocate_host=True)
            pick(R, action="end", host="ec2-mac-1", region="")
            R.update_unresolved(lambda entries: [{"provider": "aws", "computer": "lost", "op": OP3, "since": "x", "look": "",
                                                  "region": "eu-west-1"}])
            return east, west

        def silent(east, west):
            account(Silent(), west)
            return "didn't answer"

        def denied(east, west):
            east.fail.update({a: (403, "UnauthorizedOperation", 999) for a in (
                "DescribeInstances", "DescribeHosts", "DescribeVpcs", "DescribeSecurityGroups")})
            return "UnauthorizedOperation"

        def there(out):
            return next((x for x in out.get("other_regions", []) if x.get("region") == "eu-west-1"), {})
        for what, cant in (("doesn't answer", silent), ("refuses this key", denied)):
            east, west = recorded()
            hid = machost.read_rec(R, "ec2-mac-1").get("host")
            words = cant(east, west)
            rc, out, err, why = typed(R, run, "metacomputer cloud status aws")
            check(f"cloud status aws when the region it works in {what}: what's recorded in another is listed all the same, "
                  "with this one's error, and the command fails", rc == 1 and out.get("region") == REGION
                  and words in str(out.get("error"))
                  and [i["name"] for i in there(out).get("instances", [])] == ["box"]
                  and [x["id"] for x in there(out).get("dedicated_hosts", [])] == [hid]
                  and [x["name"] for x in out.get("mac_hosts_here", [])] == ["ec2-mac-1"]
                  and [e["op"] for e in out.get("unresolved_launches", [])] == [OP3], (rc, why, out, err))
            check("...said on standard error too, naming the region", f"couldn't be asked in {REGION}" in err
                  and words in err and "isn't known" in err, err)
            n = len(west.calls)
            rc, out, err, why = typed(R, run, "metacomputer cloud teardown aws")
            did = [a for a in west.actions()[n:] if not a.startswith("Describe")]
            check(f"cloud teardown aws when the region it works in {what}: nothing deleted anywhere, what's recorded in "
                  "another region said, and the command fails", rc == 1 and not did and words in str(out.get("error"))
                  and out.get("region") == REGION and [i["name"] for i in there(out).get("instances", [])] == ["box"]
                  and [(x["id"], x["region"]) for x in out.get("dedicated_hosts_kept", [])] == [(hid, "eu-west-1")]
                  and out.get("unresolved_left") == [OP3] and [e["op"] for e in R.unresolved_launches()] == [OP3],
                  (rc, why, did, out, err))
            check("...said on standard error too, with the command that works where something is", teardown_there in printed(err)
                  and f"couldn't be asked in {REGION}" in err and "nothing else was deleted" in err, err)
            west.now += datetime.timedelta(hours=25)
            rc, out, err, why = typed(R, run, "metacomputer cloud teardown aws")
            check("...a dedicated host that's due in the other region is released, and said, all the same", rc == 1
                  and west.hosts[hid]["state"] == "released" and out.get("dedicated_hosts_released") == [hid]
                  and out.get("dedicated_hosts_kept") == [], (rc, why, out, err))
            run(R.cmd_delete, dict(settings("box", rd), REGION="eu-west-1"),
                A(network_too=False, checked_provider=False, force=True))
            rc, out, err, why = typed(R, run, teardown_there)
            check("...and that command, typed as printed once no computer is left there, deletes the network there", rc == 0
                  and out.get("region") == "eu-west-1" and out.get("network_deleted") is True and not west.vpcs,
                  (rc, why, out, err))
            nothing_here()
            for action in ("status", "teardown"):
                rc, out, err, why = typed(R, run, f"metacomputer cloud {action} aws")
                check(f"cloud {action} aws when the region it works in {what} and nothing is recorded elsewhere: the "
                      "command's own refusal, and no answer", rc is None and out == {} and words in why
                      and "couldn't be asked in" not in err, (rc, why, out, err))
        recorded()
        creds = dict(R.CREDS)
        R.CREDS.clear()
        for action in ("status", "teardown"):
            rc, out, err, why = typed(R, run, f"metacomputer cloud {action} aws")
            check(f"cloud {action} aws with no credentials: one refusal that says so, not one for each region", rc is None
                  and out == {} and "AWS_ACCESS_KEY_ID" in why and "couldn't be asked in" not in err, (rc, why, out, err))
        R.CREDS.update(creds)
        # the other way round: a launch with no answer in a region that can't be asked now
        nothing_here()
        east, west = account()
        aws.AWSAPI(dict(R.CREDS), east, region=REGION).make_network()
        R.update_unresolved(lambda entries: [{"provider": "aws", "computer": "lost", "op": OP3, "since": "x", "look": "",
                                              "region": "eu-west-1"}])
        west.fail.update({a: (403, "UnauthorizedOperation", 999) for a in ("DescribeInstances", "DescribeHosts")})
        rc, out, err, why = typed(R, run, "metacomputer cloud teardown aws")
        check("cloud teardown aws when a launch with no answer was made in a region that can't be asked: the command's own "
              "region is torn down, the launch stays listed, that region is said, and the command fails", rc == 1
              and out.get("network_deleted") is True and not east.vpcs and out.get("unresolved_left") == [OP3]
              and "UnauthorizedOperation" in str(there(out).get("error")) and "couldn't be asked in eu-west-1" in err,
              (rc, why, out, err))
        rc, out, err, why = typed(R, run, f"metacomputer cloud teardown aws --forget {OP3}")
        check("...and it isn't forgotten while that region can't be asked", rc is None and "UnauthorizedOperation" in why
              and [e["op"] for e in R.unresolved_launches()] == [OP3], (rc, why, out, err))
        nothing_here()


def mh_release_noted(td):
    # a dedicated host released by a command about another host: its own record says so, and goes, once EC2 shows nothing
    # of it any more
    day = datetime.timedelta(hours=25)
    status = A(cmd="cloud", action="status", provider="aws")
    h = StandIn()
    with mac_world(td, h, FakeMac(ssh_fails=0)) as (R, H, api, on):
        def kept_beside(n=1):
            """A new account: ec2-mac-1 ready with both its places taken, and N more hosts, ended and kept for their 24
            hours, which are over now. The kept hosts' ids."""
            h.__init__()
            h.host_quota, h.scrub_reads = n + 1, 1
            fresh_records(R)
            on.clear()
            for i in range(n + 1):
                pick(R, allocate_host=True)
                on[f"ec2-mac-{i + 1}"] = ["m1", "m2"]
            for i in range(n):
                on.pop(f"ec2-mac-{i + 2}")
                pick(R, action="end", host=f"ec2-mac-{i + 2}")
            h.now += day
            return [machost.read_rec(R, f"ec2-mac-{i + 2}").get("host") for i in range(n)]

        def host_removed():
            on.clear()
            return pick(R, action="end", host="ec2-mac-1")

        def vm_placed():
            on["ec2-mac-1"] = ["m1"]
            return pick(R, vm_name="m2")

        def says(name):
            return machost.read_rec(R, name).get("host_state")

        def later():
            """The next command for Amazon EC2, once EC2 shows nothing of these hosts any more: what it said."""
            for d in (h.hosts, h.ins, h.subnets, h.acls, h.sgs, h.vpcs, h.igws, h.rts):
                d.clear()
            return quiet(R.sweep_first, status)[1]
        for what, does in (("host remove of another host", host_removed), ("a VM placed on another host", vm_placed)):
            hid, = kept_beside()
            rc, _a, err = does()
            check(f"{what} releases a dedicated host whose 24 hours are over, says so, and notes it in that host's record",
                  rc == 0 and h.hosts[hid]["state"] == "released" and f"released the dedicated host {hid}" in err
                  and says("ec2-mac-2") == "released" and says("ec2-mac-1") in (None, "allocated"),
                  (rc, err, machost.records(R)))
            err = later()
            check("...so once EC2 no longer shows it, its record goes, and nothing says that it may still bill",
                  "ec2-mac-2" not in machost.records(R) and hid not in err, (err, machost.records(R)))

        def refused():
            h.fail["ReleaseHosts"] = (403, "UnauthorizedOperation", 1)

        def not_done():
            h.a_ReleaseHosts = lambda p: {"successful": [], "unsuccessful": [
                {"error": {"code": "Client.InternalError", "message": "not now"}, "resourceId": p["HostId.1"]}]}

        def unanswered():
            h.drop["ReleaseHosts"] = 99
        for what, breaks in (("EC2 refuses", refused), ("EC2 answers isn't done", not_done),
                             ("gets no answer", unanswered)):
            hid, = kept_beside()
            breaks()
            _rc, _a, err = vm_placed()
            h.__dict__.pop("a_ReleaseHosts", None)
            noted = says("ec2-mac-2")
            said = later()
            check(f"a release that {what} isn't noted: once EC2 shows nothing of the host, its record stays, and it's said "
                  "that it may still bill", noted == "allocated" and hid in said and "would still bill" in said
                  and says("ec2-mac-2") == "allocated", (noted, err, said, machost.records(R)))
        hid, = kept_beside()
        h.lose["ReleaseHosts"] = 1
        _rc, _a, err = vm_placed()
        check("a release EC2 took, but whose answer was lost (sent again, EC2 knows no such host to release): its state shows "
              "it's released, and it's noted", h.hosts[hid]["state"] == "released" and says("ec2-mac-2") == "released"
              and f"released the dedicated host {hid}" in err, (err, h.hosts, machost.records(R)))
        first, second = kept_beside(2)
        real = h.a_ReleaseHosts

        def one_only(p):
            if p["HostId.1"] == second:
                raise Err("UnauthorizedOperation", "made up", 403)
            return real(p)
        h.a_ReleaseHosts = one_only
        _rc, _a, err = vm_placed()
        h.__dict__.pop("a_ReleaseHosts", None)
        check("two hosts due, and an error at the second: the first one's release is noted all the same, the second's isn't",
              h.hosts[first]["state"] == "released" and says("ec2-mac-2") == "released"
              and h.hosts[second]["state"] != "released" and says("ec2-mac-3") == "allocated", (err, machost.records(R)))
        # one dedicated host, set up twice within its 24 hours: two records name it
        kept_beside(0)
        host_removed()                      # (ended past its 24 hours: released, its record gone)
        h.host_quota = 1
        pick(R, allocate_host=True)
        pick(R, action="end", host="ec2-mac-1")
        pick(R)                             # the same host used again, as ec2-mac-2
        same = [machost.read_rec(R, n).get("host") for n in ("ec2-mac-1", "ec2-mac-2")]
        h.now += day
        pick(R, action="end", host="ec2-mac-2")
        left = sorted(machost.records(R)), says("ec2-mac-1")
        err = later()
        check("a dedicated host two records name, released as the second one's ended: noted in the first one's too, which goes "
              "with no word that it may still bill", same[0] and same[0] == same[1] and left == (["ec2-mac-1"], "released")
              and not machost.records(R) and same[0] not in err, (same, left, err, machost.records(R)))
        # noted under the lock picks and ends take, and only where the record names that host in that region
        hid, = kept_beside()
        machost.write_rec(R, "ec2-mac-7", {"state": "ended", "region": "eu-west-1", "host": hid, "host_state": "allocated",
                                           "op": OP3})
        locked, under, real_lock, real_write = [], [], R.mac_lock, machost.write_rec

        @contextlib.contextmanager
        def lock(name):
            with real_lock(name):
                locked.append(name)
                try:
                    yield
                finally:
                    locked.pop()

        def write(R_, name, rec):
            under.extend([(name, list(locked))] if rec.get("host_state") == "released" else [])
            return real_write(R_, name, rec)
        R.mac_lock, machost.write_rec = lock, write
        try:
            vm_placed()
        finally:
            R.mac_lock, machost.write_rec = real_lock, real_write
        check("...noted under the lock picks and ends take, and not in a record that names a host of that id in another region",
              under == [("ec2-mac-2", [machost.LOCK])] and says("ec2-mac-7") == "allocated", (under, machost.records(R)))
        # what's said of a released host whose clean-up isn't finished, or whose setup was cut off
        hid, = kept_beside()
        vm_placed()
        rec = machost.read_rec(R, "ec2-mac-2")
        machost.write_rec(R, "ec2-mac-2", dict(rec, abandon_error="made up"))
        err = later()
        row = next((x for x in machost.kept(R) if x["name"] == "ec2-mac-2"), {})
        check("a released host whose clean-up isn't finished, and nothing of which is found: its record stays, says that the "
              "host was released, and never that it may still bill", row.get("dedicated_host_released") is True
              and "still bill" not in str(row) and "nothing of it bills" in str(row.get("clean_up"))
              and "still bill" not in err, (row, err))
        got, err = quiet(machost.forget, R, rec["op"])
        check("...and dropping it says nothing of a host that may bill", got == "ec2-mac-2" and "may still be there" not in err
              and "ec2-mac-2" not in machost.records(R), (got, err))
        hid, = kept_beside()
        rec = dict(machost.read_rec(R, "ec2-mac-2"), state="making", pid=dead_pid(), pstart="x", mac=machost.MAC_ID)
        machost.write_rec(R, "ec2-mac-2", rec)
        api.release_host(hid)
        machost.note_released(R, REGION, hid)
        _rc, err = quiet(R.sweep_first, status)
        check("a cut-off setup whose dedicated host was released meanwhile: ended, saying so, not that the host stays "
              "allocated", "was released already" in err and "stays allocated" not in err
              and "ec2-mac-2" not in machost.records(R), (err, machost.records(R)))


def mh_malformed_host_remove(td):
    # host remove of a host whose settings can't be read
    h = StandIn()
    with mac_world(td, h, FakeMac()) as (R, H, api, on):
        os.makedirs(H.HOSTS_DIR, exist_ok=True)
        with open(H.host_file("badhost"), "w") as f:
            f.write("HOST_SSH=me@192.0.2.5\nthis isn't a setting\n")
        rc, err = quiet(H.main, ["remove", "badhost"])
        check("host remove of a host whose settings file is malformed: still removed", rc == 0
              and not os.path.exists(H.host_file("badhost")), (rc, err))


def mh_hosted_billing(td):
    # what a VM on a provider-made host bills
    h = StandIn()
    with mac_world(td, h, FakeMac(ssh_fails=0)) as (R, H, api, on):
        fresh_records(R)
        pick(R, allocate_host=True)
        from hostkit import computer as C
        s = {"VM_NAME": "m1", "PLACE": "ec2-mac-1", "SSH_HOST": "ec2-mac-1", "PROVIDER": "mac-host",
             "RUN_DIR": os.path.join(td, "rd-m1"), "EGRESS": "internet"}
        import io
        out, real = io.StringIO(), sys.stdout
        sys.stdout = out
        try:
            C.command(R, s, A(cmd="rates", json=True))
            C.command(R, s, A(cmd="status", json=True, offline=True))
        finally:
            sys.stdout = real
        lines = [json.loads(x) for x in out.getvalue().splitlines() if x.strip()]
        r, st = (lines + [{}, {}])[:2]
        check("rates for a VM on an EC2 Mac host: the host's hourly estimate from the manifest (awake or not), billed "
              "by Amazon EC2, not $0", r.get("awake_per_hour") == aws.MAC_SIZES["mac-m4.metal"][4]
              == r.get("asleep_per_hour") and "Amazon EC2 bills" in r.get("note", ""), r)
        check("...and status says the host is billed by Amazon EC2, not 'nothing is billed'",
              "nothing is billed" not in st.get("billing", "") and "Amazon EC2 bills" in st.get("billing", "")
              and "1.23" in st.get("billing", ""), st)
        H.write_host("myhost", {"HOST_SSH": "me@192.0.2.5", "HOST_PORT": "22", "HOST_CONTROLLER": "abc124",
                                "HOST_PYTHON": "/usr/bin/python3", "HOST_CHECKOUT": "/opt/metacomputer"})
        out = io.StringIO()
        sys.stdout = out
        try:
            C.command(R, dict(s, PLACE="myhost", SSH_HOST="myhost"), A(cmd="rates", json=True))
        finally:
            sys.stdout = real
        check("...on a Mac of your own: $0, as before", json.loads(out.getvalue())["awake_per_hour"] == 0.0)
        H.forget_host("myhost")


def mh_reservations(td):
    # A place a pick gives a VM: a failed create lets go of its own and ends a host made for it only when no other
    # create has a place there; a create tried again is given its own place back
    h = StandIn()
    with mac_world(td, h, FakeMac(ssh_fails=0)) as (R, H, api, on):
        fresh_records(R)
        rc, ans, _e = pick(R, allocate_host=True, vm_name="m1")       # a host set up now for m1 (its place kept)
        rc2, ans2, _e = pick(R, vm_name="m2")                         # another create is given the other place
        rec = machost.read_rec(R, "ec2-mac-1")
        check("a host set up for m1 keeps m1's place; a second create (m2) is given the other one",
              rc == 0 and rc2 == 0 and ans2 == {"host": "ec2-mac-1", "made": False}
              and sorted(rec.get("reserved") or {}) == ["m1", "m2"], (rc, rc2, ans2, rec.get("reserved")))
        rc, ans, err = pick(R, action="end", host="ec2-mac-1", vm_name="m1")     # m1's create failed before its settings
        rec = machost.read_rec(R, "ec2-mac-1")
        check("m1's create fails before its settings are written: its own place let go of, but the host isn't ended "
              "under m2's create (kept, exit 3, said with m2's name)", rc == 3 and "m2" in err and "kept" in err
              and h.ins[rec["instance"]]["state"] == "running" and rec.get("state") == "ready"
              and sorted(rec.get("reserved") or {}) == ["m2"] and os.path.exists(H.host_file("ec2-mac-1")),
              (rc, err[-300:], rec.get("reserved")))
        rc, ans, err = pick(R, action="end", host="ec2-mac-1")
        check("...host remove meanwhile (no --vm-name): refused the same way, nothing ended", rc == 3
              and h.ins[rec["instance"]]["state"] == "running" and "m2" in err, (rc, err[-300:]))
        rc, ans, err = pick(R, action="unreserve", host="ec2-mac-1", vm_name="m2")
        rc2, ans2, err2 = pick(R, action="end", host="ec2-mac-1", vm_name="m9")
        rec = machost.read_rec(R, "ec2-mac-1")
        check("...once m2's create lets go of its place too (unreserve), the host is ended", rc == 0
              and ans.get("unreserved") is True and rc2 == 0 and rec.get("state") == "ended"
              and h.ins[rec["instance"]]["state"] == "terminated", (rc, ans, rc2, err2[-300:]))


def mh_reservation_retry(td):
    h = StandIn()
    with mac_world(td, h, FakeMac(ssh_fails=0)) as (R, H, api, on):
        fresh_records(R)
        pick(R, allocate_host=True)
        on["ec2-mac-1"] = ["m1"]
        rc1, a1, _e = pick(R, vm_name="m2")
        rc2, a2, e2 = pick(R, vm_name="m2")          # m2's create failed before its settings, and is tried again
        check("a host with one VM: m2's create, tried again after it failed, is given its own place back (not counted "
              "against itself)", rc1 == 0 and rc2 == 0 and a2 == {"host": "ec2-mac-1", "made": False}
              and list((machost.read_rec(R, "ec2-mac-1").get("reserved") or {})) == ["m2"], (rc1, rc2, e2[-300:]))
        rc3, _a, _e = pick(R, vm_name="m3")
        pick(R, action="unreserve", host="ec2-mac-1", vm_name="m2")
        rc4, a4, _e = pick(R, vm_name="m3")
        check("...while m2's place is kept another VM finds the host full; once m2's failed create lets go of it, "
              "the place is free", rc3 == 3 and rc4 == 0 and a4 == {"host": "ec2-mac-1", "made": False}, (rc3, rc4))


def mh_idle(td):
    # a host that goes on billing with no VM of this checkout's on it, or whose end was cut off, is named by the commands
    # that ask EC2, with the one that ends it
    h = StandIn()
    ends = "metacomputer host remove ec2-mac-1"
    with mac_world(td, h, FakeMac(ssh_fails=0)) as (R, H, api, on):
        fresh_records(R)

        def ask():
            return quiet(R.sweep_first, A(cmd="cloud", action="status", provider="aws"))[1]
        pick(R, allocate_host=True, vm_name="m1")
        on["ec2-mac-1"] = ["m1"]
        pick(R, vm_name="m2")
        _rc, _ans, err = pick(R, action="unreserve", host="ec2-mac-1", vm_name="m2")
        said = ask()
        check("a create that fails on a host with another VM lets go of its place: nothing is said of the host, then or by the "
              "next command", ends not in err and ends not in said, (err, said))
        pick(R, vm_name="m2")
        on["ec2-mac-1"] = []            # m1 is deleted while m2's create goes on: the host is kept for that one
        said = ask()
        check("...nor while a create has a place there", ends not in said, said)
        rc, ans, err = pick(R, action="unreserve", host="ec2-mac-1", vm_name="m2")
        rec = machost.read_rec(R, "ec2-mac-1")
        check("...and when that create fails too: the host keeps no VM, and it says at once what it goes on billing and the "
              "command that ends it", rc == 0 and ans.get("unreserved") is True and "keeps no VM of yours" in err
              and "USD 1.23 an hour" in err and ends in err, (rc, ans, err))
        said = [ask(), ask()]
        check("...as does each command after it that asks EC2, until it's ended",
              all("keeps no VM of yours" in x and "USD 1.23 an hour" in x and ends in x for x in said)
              and h.ins[rec["instance"]]["state"] == "running", said)
        for minutes, named in ((19, False), (21, True)):
            rec["reserved"] = {"m3": (machost.now() - datetime.timedelta(minutes=minutes)).isoformat()}
            machost.write_rec(R, "ec2-mac-1", rec)
            said = ask()
            check(f"a create killed before its VM's settings were written, {minutes} minutes ago: "
                  + ("its place has lapsed, and the host is named" if named else "its place is still kept, and nothing is said"),
                  (ends in said) is named, said)

        def unread(_R, _name):
            raise machost.Refused("couldn't read this checkout's computers' settings (one of them)")
        real, machost.computers_on = machost.computers_on, unread
        said = ask()
        machost.computers_on = real
        check("...with this checkout's settings unreadable, whether it keeps a VM can't be told: it isn't said, and the "
              "look at EC2 goes on", ends not in said and "couldn't look for" not in said, said)
        rec["state"] = "ending"
        machost.write_rec(R, "ec2-mac-1", rec)
        said = ask()
        check("an end that was cut off: the next command says it hasn't finished, and what goes on with it",
              "hasn't finished" in said and "USD 1.23 an hour" in said and ends in said and h.ins[rec["instance"]]["state"] == "running", said)
        rc, ans, err = pick(R, action="end", host="ec2-mac-1")
        said = ask()
        check("...which ends it, and nothing more is said", rc == 0 and ans.get("instance") == "terminated"
              and h.ins[rec["instance"]]["state"] == "terminated" and ends not in said, (rc, ans, err[-300:], said))


RECOVERY_CHECKS = (mh_cut_off_setup, mh_hosts_unlisted, mh_keychain_reading, mh_agent_check, mh_restart_step, mh_end_network,
                   mh_name_under_lock, mh_claims, mh_record_removal, mh_lost_launch, mh_not_ended, mh_lost_allocation, mh_handoff_hosted,
                   mh_sweep_region, mh_far_region, mh_far_forget, mh_other_account, mh_other_regions,
                   mh_launch_not_asked, mh_own_region_down, mh_release_noted, mh_malformed_host_remove, mh_hosted_billing,
                   mh_reservations, mh_reservation_retry, mh_idle)


def manifest_options():
    print("\nprovider flags and options: one name, one kind, across providers (manifests.option_conflicts)")
    from cloud import manifests as mf
    real = mf.cli
    a, b = cloud.registry.PROVIDERS[0], cloud.registry.PROVIDERS[1]
    try:
        mf.cli = lambda n: dict(real(n), create_options=(("--zz", "a zone", "", True),)) if n == a else (
            dict(real(n), create_flags=(("--zz", "a flag", True),)) if n == b else real(n))
        bad = mf.option_conflicts()
        check(f"a flag (create_flags) of {b} and an option with a value (create_options) of {a} by one name: named",
              any("--zz" in x and a in x and b in x for x in bad), bad)
        mf.cli = lambda n: dict(real(n), cloud_options=(("--zy", "ZY_ENV"),), create_flags=(("--zy", "a flag", True),)) \
            if n == a else real(n)
        bad = mf.option_conflicts()
        check("...a flag and a cloud option by one name in one provider: named", any("--zy" in x for x in bad), bad)
    finally:
        mf.cli = real
    check("...and none in the providers as they are", mf.option_conflicts() == [], mf.option_conflicts())


def mac_host_shell(td):
    print("\nEC2 Mac: its shell steps under macOS's /bin/bash 3.2 with set -u (providers/aws/cli.sh)")
    stubs = os.path.join(td, "shstubs")
    os.makedirs(os.path.join(stubs, "lib", "hostkit"), exist_ok=True)
    with open(os.path.join(stubs, "lib", "hostkit", "hosts.py"), "w") as f:
        f.write('import json\nprint(json.dumps({"hosts": [{"name": "ec2-mac-1", "computers": []}]}))\n')
    log = os.path.join(td, "remote.log")
    harness = (
        'set -uo pipefail; LAB_ROOT="$1"; PY="$2"; LOG="$3"; '
        'die() { printf "DIED: %s\\n" "$*" >&2; exit 1; }; say() { printf "%s\\n" "$*" >&2; }; '
        'remote_can_ask_for() { return 0; }; remote_cred_names() { printf "the keys"; }; '
        'remote_py() { printf "%s\\n" "$*" >> "$LOG"; printf "%s\\n" "{\\"host\\": \\"ec2-mac-1\\", \\"made\\": true}"; }; '
        '. "$4"; name=m1; host=""; huser=""; hport=""; egress=""; idle=""; size=""; region=""; '
        'opt_allocate_host=""; opt_mac_host=""; ASSUME_YES=0; on=aws; unset AWS_REGION; ')
    cli = os.path.join(LAB, "providers", "aws", "cli.sh")
    open(log, "w").close()
    r = subprocess.run(["/bin/bash", "-c", harness + 'pv_aws_vm_mac_host pick; printf "on=%s\\n" "$on"', "_", stubs, PY,
                        log, cli], capture_output=True, text=True, timeout=60, env={"PATH": "/usr/bin:/bin", "HOME": td})
    check("pv_aws_vm_mac_host pick with no --region, AWS_REGION, --size, --allocate-host or --yes, under /bin/bash "
          "(3.2) and set -u: no unbound variable, the pick asked, the host named",
          r.returncode == 0 and "unbound" not in r.stderr and "on=ec2-mac-1" in r.stdout
          and "mac-host pick --provider aws" in open(log).read(), (r.returncode, r.stderr[-300:], r.stdout))
    open(log, "w").close()
    r = subprocess.run(["/bin/bash", "-c", harness + 'pv_aws_host_idle ec2-mac-1 1', "_", stubs, PY, log, cli],
                       capture_output=True, text=True, timeout=60, env={"PATH": "/usr/bin:/bin", "HOME": td})
    check("vm delete --forget of the last VM on an EC2 Mac host: says the host keeps billing and the command that ends "
          "it, and ends nothing", r.returncode == 0 and "keeps billing" in r.stderr.replace("\n", " ")
          and "metacomputer host remove ec2-mac-1" in r.stderr and open(log).read() == "", (r.stderr, open(log).read()))
    vc = open(os.path.join(LAB, "scripts", "vm-commands.sh")).read()
    check("...vm delete hands --forget to that step", '"pv_${a//-/_}_host_idle" "${SSH_HOST:-}" "$forget"' in vc)
    # Every new array expansion in the branch's shell keeps bash 3.2's set -u happy
    import re
    bad = []
    for f in ("providers/aws/cli.sh", "scripts/vm-commands.sh"):
        for n, ln in enumerate(open(os.path.join(LAB, f)).read().splitlines(), 1):
            for m in re.finditer(r'"\$\{(args|rlines)\[@\]\}"', ln):
                if '${' + m.group(1) + '[@]+' not in ln:
                    bad.append(f"{f}:{n}")
    check("no bare \"${args[@]}\" or \"${rlines[@]}\" that can be empty (the ${a[@]+\"${a[@]}\"} form)", not bad, bad)
    # The keychain check the login session runs (mac-host-setup.zsh): Security's own lock status, never `security`'s
    text = open(machost.SETUP_SCRIPT).read()
    check("the keychain check reads SecKeychainGetStatus in the logged-in session (a one-time LaunchAgent, Aqua only), "
          "never show-keychain-info over SSH", "SecKeychainGetStatus" in text and "show-keychain-info" not in text
          and "LimitLoadToSessionType" in text and "RunAtLoad" in text)
    import re as _re
    py = _re.search(r"<<'PY'\n(.*?)\nPY\n", text, _re.S).group(1)
    sp = os.path.join(td, "kc-check.py")
    with open(sp, "w") as f:
        f.write(py)
    kh = os.path.join(td, "kc-home")
    os.makedirs(kh, exist_ok=True)
    out = os.path.join(kh, "answer")
    r = subprocess.run([sys.executable, "-I", sp, out], capture_output=True, text=True, timeout=60,
                       env={"HOME": kh, "PATH": "/usr/bin:/bin"})
    got = open(out).read() if os.path.exists(out) else ""
    check("...it runs, and answers one of unlocked, locked or unknown (a home with no login keychain: unknown)",
          r.returncode == 0 and got == "unknown\n", (r.stderr, got))
    check("the restart is started detached from the session (nohup, every descriptor away), so it ends cleanly",
          "nohup /sbin/shutdown -r +1 </dev/null >/dev/null 2>&1 &" in text)


def mac_host_cli(b):
    """vm create's EC2 Mac branch in a copy of the checkout (no credentials, no network)."""
    for args, want in ((["--os", "macos", "--yes"], "credentials"),
                       (["--os", "macos", "--no-build", "--yes"], "--no-build doesn't go"),
                       (["--os", "ubuntu", "--mac-host", "--egress", "off", "--yes"], "aren't for a VM on an EC2 Mac host"),
                       (["--os", "macos", "--allocate-host", "--yes"], "credentials")):
        r = b.run("vm", "create", "m1", "--on", "aws", *args)
        check(f"vm create --on aws {' '.join(args)}: refused before anything is sent or written ({want})",
              r.returncode != 0 and want in r.stderr and not os.path.exists(os.path.join(b.co, "config", "vms", "m1.env"))
              and not os.path.exists(os.path.join(b.co, "config", "hosts")), r.stderr[-300:])
    for place, flag in (("hetzner", "--mac-host"), ("local", "--allocate-host")):
        r = b.run("vm", "create", "m2", "--on", place, flag, "--no-build", "--yes")
        check(f"{flag} with --on {place}: refused (it's Amazon EC2's)", r.returncode != 0 and "is for --on aws" in r.stderr
              and not os.path.exists(os.path.join(b.co, "config", "vms", "m2.env")), r.stderr[-300:])
    r = b.run("vm", "create", "dedicated-host", "--on", "aws", "--no-build", "--yes")
    check("vm create dedicated-host --on aws: refused (the dedicated hosts' tag)", r.returncode != 0
          and not os.path.exists(os.path.join(b.co, "config", "vms", "dedicated-host.env")), r.stderr[-300:])


REMOTE_STUB = '''import json, os, sys
# A stand-in for lib/remote.py (tests/test_aws.py mac_host_cli_stubbed): it records what it's asked, answers a pick,
# and never reaches anything.
with open(os.environ["STUB_LOG"], "a") as f:
    f.write(" ".join(sys.argv[1:]) + "\\n")
if sys.argv[1:3] == ["mac-host", "pick"]:
    vms = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "config", "vms")
    with open(os.environ["STUB_LOG"], "a") as f:            # (a pick can take an hour)
        f.write("settings there meanwhile: " + (" ".join(sorted(os.listdir(vms))) if os.path.isdir(vms) else "") + "\\n")
    print(json.dumps({"host": "ec2-mac-1", "made": os.environ.get("STUB_MADE") == "1"}))
elif sys.argv[1:3] == ["mac-host", "end"]:
    print(json.dumps({"host": "ec2-mac-1"}))
'''


def mac_host_cli_stubbed(td):
    print("\nEC2 Mac: vm create's checks before a host is picked, and a host set up for a create that then fails (a copy "
          "of the checkout whose lib/remote.py is a stand-in: nothing reaches EC2)")
    import test_multi_vm as tmv
    b = tmv.Box(td, "aws-mh")
    try:
        log = os.path.join(b.root, "remote.log")
        with open(os.path.join(b.co, "lib", "remote.py"), "w") as f:
            f.write(REMOTE_STUB)

        def run(*args, made="1", **env):
            open(log, "w").close()
            r = b.run(*args, env=b.env(AWS_ACCESS_KEY_ID=AKID, AWS_SECRET_ACCESS_KEY=SECRET, STUB_LOG=log,
                                        STUB_MADE=made, **env))
            return r, open(log).read()
        m1 = os.path.join(b.co, "config", "vms", "m1.env")
        for args, env, want in (
                (["--os", "macos", "--allocate-host", "--yes", "--setup-help", "none"], {}, "aren't for a VM on a Mac host"),
                (["--os", "macos", "--yes", "--ssh-port", "1", "--vnc-port", "2"], {}, "ports: 1024-65535"),
                (["--os", "ubuntu", "--mac-host", "--yes", "--from", "m0"], {}, "--from with --on aws"),
                (["--os", "macos", "--yes", "--sprite", "x"], {}, "aren't for a VM on a Mac host"),
                (["--os", "macos", "--yes"], {"MCOMP_HOSTED_VM": "abcdef " + "0" * 32}, "controlling Mac")):
            r, asked = run("vm", "create", "m1", "--on", "aws", *args, **env)
            check(f"vm create m1 --on aws {' '.join(args)}{' (' + list(env)[0] + ')' if env else ''}: refused ({want}) "
                  "before any EC2 Mac host is picked or set up", r.returncode != 0 and want in r.stderr
                  and "mac-host" not in asked and not os.path.exists(m1), (r.stderr[-300:], asked))
        b.settings("config/local.env", "VM_NAME=m1\nBASELINE_NAME=m1-baseline\n")
        r, asked = run("vm", "create", "m1", "--on", "aws", "--os", "macos", "--yes")
        check("...a name this checkout's settings use already: refused before any host is picked",
              r.returncode != 0 and "already use the name m1" in r.stderr and "mac-host" not in asked, (r.stderr[-300:], asked))
        os.remove(os.path.join(b.co, "config", "local.env"))
        lockdir = os.path.join(b.root, "locks")
        os.makedirs(lockdir, exist_ok=True)
        holder = subprocess.Popen(["/usr/bin/perl", "-e", 'use Fcntl qw(:flock); open(my $f, ">>", $ARGV[0]) or die; '
                                   'flock($f, LOCK_EX) or die; print "held\\n"; $| = 1; sleep 60',
                                   os.path.join(lockdir, "vm-m1.lock")], stdout=subprocess.PIPE, text=True)
        try:
            holder.stdout.readline()
            r, asked = run("vm", "create", "m1", "--on", "aws", "--os", "macos", "--yes", MCOMP_LOCK_WAIT="1")
        finally:
            holder.kill()
            holder.wait()
        check("...the VM's name held by another build or change: refused before any host is picked",
              r.returncode != 0 and "another build or change of the VM m1" in r.stderr and "mac-host" not in asked,
              (r.stderr[-300:], asked))
        # The pick answers a host set up now, and the create then fails before its settings are written (the host's
        # settings aren't here): that host is ended, and said
        r, asked = run("vm", "create", "m1", "--on", "aws", "--os", "macos", "--yes")
        check("a host set up now for a create that then fails before its settings are written: ended (mac-host end, "
              "naming the failed create's VM, whose place is let go of first), said", r.returncode != 0
              and "mac-host pick --provider aws" in asked and "--vm-name m1" in asked
              and "mac-host end --provider aws --host ec2-mac-1 --vm-name m1" in asked and "ending it" in r.stderr
              and not os.path.exists(m1), (r.stderr[-400:], asked))
        r, asked = run("vm", "create", "m1", "--on", "aws", "--os", "macos", "--yes", made="0")
        check("...one that was there already (picked, not set up now): not ended, but the failed create's place on it "
              "let go of (mac-host unreserve)", r.returncode != 0 and "mac-host pick" in asked
              and "mac-host end" not in asked and "mac-host unreserve --provider aws --host ec2-mac-1 --vm-name m1" in asked,
              (r.stderr[-300:], asked))
        # The new VM's settings are known to be accepted before a host is picked: one set up for it bills for a day.
        for var, want in (("MCOMP_VAULT_DIR", "isn't the vault folder of config/vms/m1.env"),
                          ("MCOMP_EVENTS_SPOOL", "isn't the spool of config/vms/m1.env")):
            r, asked = run("vm", "create", "m1", "--on", "aws", "--os", "ubuntu", "--mac-host", "--yes",
                           **{var: os.path.join(b.root, "other")})
            check(f"settings that would be refused ({var} in the environment, another folder than the new VM's): refused "
                  "before any host is picked or set up, saying why, and none of them left", r.returncode != 0
                  and want in r.stderr and "mac-host" not in asked and not os.path.exists(m1), (r.stderr[-400:], asked))
        # SSH_AUTH=cert, which a computer elsewhere can't have, isn't one of them: it's left out.
        b.settings("config/local.env", "SSH_AUTH=cert\nSSH_CERT_TTL=10m\nVM_MEMORY=4GB\n")
        b.settings("config/hosts/ec2-mac-1.env", "HOST_SSH=metacomputer@192.0.2.9\nHOST_PORT=22\nHOST_CONTROLLER=abcdef\n"
                   "HOST_PYTHON=/usr/bin/python3\nHOST_CHECKOUT=/Users/u/metacomputer\nHOST_PROVIDER=aws\n")
        r, asked = run("vm", "create", "m1", "--on", "aws", "--os", "ubuntu", "--mac-host", "--yes")
        lines = open(m1).read().splitlines() if os.path.exists(m1) else []
        check("vm create --mac-host for an Ubuntu VM with SSH_AUTH=cert in this Mac's settings: its settings are "
              "accepted, on the host that was picked, and the host isn't ended", "mac-host pick" in asked
              and "mac-host end" not in asked and "PLACE=ec2-mac-1" in lines and "SSH_HOST=ec2-mac-1" in lines
              and "VM_MEMORY='4GB'" in lines, (r.stderr[-400:], asked, lines))
        check("...without the certificates' settings, which it says once",
              not [ln for ln in lines if ln.startswith(("SSH_AUTH", "SSH_CERT"))]
              and r.stderr.count("not copied from config/local.env: SSH_AUTH, SSH_CERT_TTL (only for a VM on this Mac; "
                                 "m1 has the defaults)") == 1, (r.stderr[-500:], lines))
        check("...and while the host was picked, no settings of the new VM's were there (no half-made computer in "
              "`list`)", "settings there meanwhile: \n" in asked, asked)
        for f in (m1, os.path.join(b.co, "config", "local.env"), os.path.join(b.co, "config", "hosts", "ec2-mac-1.env")):
            if os.path.exists(f):
                os.remove(f)
        # an Ubuntu instance of its own with --allocate-host
        r, asked = run("vm", "create", "u1", "--on", "aws", "--allocate-host", "--no-build", "--yes")
        check("vm create u1 --on aws --allocate-host (no --os macos, no --mac-host): refused, not ignored, nothing "
              "written", r.returncode != 0 and "are for a VM on an EC2 Mac host" in r.stderr
              and not os.path.exists(os.path.join(b.co, "config", "vms", "u1.env")), r.stderr[-300:])
        # host remove of a provider-made host whose setup was cut off before its settings were written
        rd = os.path.join(b.co, ".run-hosts", "ec2-mac-7")
        os.makedirs(rd)
        with open(os.path.join(rd, "remote.json"), "w") as f:
            json.dump({"provider": "aws", "region": REGION, "state": "making", "op": OP1}, f)
        r, asked = run("host", "remove", "ec2-mac-7")
        check("host remove ec2-mac-7 with no config/hosts/ec2-mac-7.env yet (a setup cut off): handed to its provider's "
              "end", "mac-host end --provider aws --host ec2-mac-7" in asked, (r.returncode, r.stderr[-300:], asked))
    finally:
        b.close()


def main():
    td = tempfile.mkdtemp(prefix="mcaws-")
    try:
        sigv4()
        os_layer(td)
        network_and_launch()
        token_retries()
        zones_with_no_room()
        metadata_and_egress(td)
        network_repairs()
        egress_strict()
        doctor_on_the_instance()
        wake_metadata()
        policy()
        name_network()
        remote_fixes(td)
        where_it_was_made(td)
        teardown(td)
        not_shown_yet(td)
        refusals()
        build_step()
        dedicated_hosts()
        mac_host_zones(td)
        mac_host_setup(td)
        mac_host_script(td)
        mac_host_bundle(td)
        mac_host_recovery(td)
        manifest_options()
        mac_host_shell(td)
        mac_host_cli_stubbed(td)
    finally:
        shutil.rmtree(td, ignore_errors=True)
    print(f"\n{COUNT[0]} checks: " + ("all passed" if not FAILS else f"{len(FAILS)} failed: " + ", ".join(FAILS)))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
