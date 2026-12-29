"""Oracle Cloud (OCI): metacomputer makes, starts, stops and deletes Ubuntu 24.04 VMs there (`oci`, place `oci`);
everything else is the generic Ubuntu VM's (lib/cloud/ubuntu_vm.py).

Credentials come only from the environment, so a secrets manager can hand them over for one command (most can run a
command with secrets in its environment); none is written to disk or printed, but for the region, the tenancy and the
compartment, which aren't secret: a computer's record keeps the ones it was made with, and a refusal may name them:
    OCI_USER, OCI_TENANCY, OCI_FINGERPRINT, OCI_REGION   the API user, its tenancy, its key's fingerprint, the region
    OCI_API_KEY_PEM                                      that API key's private key, as PEM text (not a path)
    OCI_COMPARTMENT                                      the compartment metacomputer works in, and only in
Every instance, network and volume it makes is in that compartment and carries the freeform tag
metacomputer=NAME (its network: metacomputer=network), so `metacomputer cloud status oci` finds them even when this
Mac lost their settings. The network is one VCN with one public subnet, an internet gateway, and a security list
that lets in SSH (port 22) and the ICMP message TCP needs to size its packets, and lets nothing out. Each computer has
a network security group of its own (metacomputer-NAME-OP12, tagged with its computer and the operation that made it:
made new by its create, journaled from the create's answer, and afterwards acted on only by that recorded id, read
again and checked against both tags; never one found by name) on its network card, which lets out only public addresses
(EGRESS=internet: every IPv4 address but the private, shared and reserved ranges of ubuntu_vm.PRIVATE_V4) or nothing
(EGRESS=off). That's outside the guest: root in the computer can't change it. OCI applies no security rule to
169.254.0.0/16, so its metadata service, DNS and NTP there can't be refused from outside; the guest's own firewall
refuses the metadata service (a second layer, which root in the guest could undo). Instances get only the IMDS v2
endpoints, no Oracle Cloud Agent plugins, a public address, and the user-data of lib/cloud/guest.py.

Sizes: arm-2x12 (VM.Standard.A1.Flex: 2 OCPU, 12 GB, the whole Always Free Arm allowance), arm-1x6, x86-1x8 or
x86-2x8 (VM.Standard.E5.Flex, billed; on x86 an OCPU is two hardware threads), and x86-micro (VM.Standard.E2.1.Micro:
Always Free, but 1 GB and a fraction of a core: slow, for trying it out). The image is Canonical's newest Ubuntu 24.04
(not Minimal) for the shape's architecture, as OCI lists it.

The SDK (`pip install oci`, any Python the CLI runs as OCI_PYTHON) is imported only when a call needs it; the
adapter takes another `api` (tests: a stand-in), so nothing here reaches the network on its own."""
import base64
import contextlib
import functools
import inspect
import os
import re
import time
import uuid

from cloud.adapter import AdapterError, LeftAlone, NotSupported, check_name
from cloud.ubuntu_vm import RemoteVM, check_egress, public_v4
from cloud.vps import scrub_errors, static_scrub

from .manifest import DEFAULT_SIZE, ENV_KEYS, MANIFEST, SIZES  # noqa: F401  (its manifest: providers/oci/manifest.py)

TAG = "metacomputer"
NETWORK_TAG = "network"
OP_TAG = "metacomputer-op"      # the build that launched it: a launch whose record was lost is found by this
OP_RE = re.compile(r"[0-9a-f]{32}")
VCN_CIDR = "10.77.0.0/16"
SUBNET_CIDR = "10.77.0.0/24"
BOOT_GB = 50

# Oracle's list prices (USD, read 2026-11): per OCPU-hour and per GB-hour of memory while running, and the boot
# volume's storage per GB-month whether it runs or not. The Always Free allowance covers Arm (A1) up to 2 OCPU and
# 12 GB in all for the tenancy, and 200 GB of block volumes: arm-2x12 or arm-1x6 with its 50 GB disk costs nothing
# inside it.
PRICES = {"VM.Standard.A1.Flex": (0.01, 0.0015), "VM.Standard.E5.Flex": (0.03, 0.002),
          "VM.Standard.E2.1.Micro": (0.0, 0.0)}
BOOT_GB_MONTH = 0.0255
FREE_SHAPES = ("VM.Standard.A1.Flex", "VM.Standard.E2.1.Micro")

STATES = {"RUNNING": "awake", "STARTING": "starting", "PROVISIONING": "starting", "STOPPING": "stopping",
          "STOPPED": "stopped", "TERMINATING": "absent", "TERMINATED": "absent", "CREATING_IMAGE": "awake",
          "MOVING": "starting"}


class Capacity(AdapterError):
    """OCI has no room for that shape in that availability domain now ("Out of host capacity")."""


# A soft stop: OCI gives the guest 15 minutes (900 s) to shut down before it powers it off; then the instance's own
# transition to STOPPED. A stop is waited for that long, so a valid stop is never reported as failed.
SHUTDOWN_WINDOW_S = 900
STOP_WAIT_S = SHUTDOWN_WINDOW_S + 180
CONSOLE_CHUNK = 262144              # bytes per read of a console capture (OCI keeps up to 1 MB of it)


def credentials(env=None):
    """The SDK's config from the environment: KeyError-free, refusing (AdapterError) with the names that are missing,
    never their values."""
    env = os.environ if env is None else env
    missing = [k for k in ENV_KEYS if not (env.get(k) or "").strip()]
    if missing:
        raise AdapterError("Oracle Cloud needs its credentials in the environment (from your secrets manager, for "
                           f"this command only): {', '.join(missing)} missing")
    return {"user": env["OCI_USER"].strip(), "tenancy": env["OCI_TENANCY"].strip(),
            "fingerprint": env["OCI_FINGERPRINT"].strip(), "region": env["OCI_REGION"].strip(),
            "key_content": env["OCI_API_KEY_PEM"]}, env["OCI_COMPARTMENT"].strip()


# --- what Oracle and its SDK say, in a message ----------------------------------------------------------------------
OCID = re.compile(r"ocid1(?:\.[a-z0-9-]{0,80}){2,6}")
SETTING = {"user": "OCI_USER", "tenancy": "OCI_TENANCY", "fingerprint": "OCI_FINGERPRINT", "region": "OCI_REGION",
           "key_content": "OCI_API_KEY_PEM"}         # the SDK's name for each part of its config (credentials)


def scrub(text, cap=300):
    """Text of Oracle's, or of its SDK's, fit to print: control characters out, anything credential-shaped replaced,
    capped (lib/cloud/vps.py static_scrub). An OCID stays: it's what a thing there is looked up by, not a secret."""
    s, out, at = str(text or ""), "", 0
    for m in OCID.finditer(s):
        out += static_scrub(s[at:m.start()], len(s)) + m.group(0)
        at = m.end()
    return (out + static_scrub(s[at:], len(s)))[:cap]


def kinds(e):
    """The names of the error's classes: the SDK's own are told by them, so nothing here has to import it."""
    return {c.__name__ for c in type(e).__mro__}


def refusal(e, clean, what=""):
    """Oracle's refusal of a call as an AdapterError, its `status` kept (a 4xx: it made nothing; a 5xx proves nothing).
    `clean` (the facade's scrubber) takes this account's own names out of Oracle's words, then cuts them."""
    err = AdapterError(f"Oracle Cloud refused{what}: {e.status} {clean(e.code, 80)}: {clean(e.message)}")
    err.status = e.status
    return err


def in_words(e, clean):
    """What Oracle's SDK raised as an AdapterError in words, or None for an error that isn't the SDK's."""
    if "ServiceError" in kinds(e):
        return refusal(e, clean)
    if type(e).__module__.split(".")[0] != "oci":
        return None
    kind = type(e).__name__
    if isinstance(e, OSError) or kinds(e) & {"RequestException", "ConnectTimeout"}:
        return AdapterError(f"Oracle Cloud's API didn't answer ({kind}): check OCI_REGION and this Mac's connection, then "
                            "try again")
    if "MaximumWaitTimeExceeded" in kinds(e):
        return AdapterError("Oracle Cloud didn't finish in time what it was asked to do; metacomputer cloud status oci "
                            "shows what's there")
    return AdapterError(f"Oracle's SDK couldn't do it ({kind})")


def not_taken(e):
    """Credentials Oracle's SDK doesn't take: which setting it is, never what's in it."""
    errors = getattr(e, "errors", None)
    names = [v for k, v in SETTING.items() if isinstance(errors, dict) and k in errors]
    if "InvalidPrivateKey" in kinds(e):
        return AdapterError("OCI_API_KEY_PEM isn't a private key Oracle's SDK can read: the API key's own PEM text, "
                            "without a passphrase (docs/remote.md, Oracle Cloud)")
    if names:
        return AdapterError(f"{' and '.join(names)} {'is' if len(names) == 1 else 'are'} missing or not in the form Oracle "
                            "gives (docs/remote.md, Oracle Cloud)")
    return AdapterError(f"Oracle's SDK couldn't be set up with these credentials ({type(e).__name__})")


def words_out(fn):
    """A method of SDK, whose errors from Oracle's own SDK leave it in words (in_words)."""
    @functools.wraps(fn)
    def run(self, *a, **k):
        try:
            return fn(self, *a, **k)
        except AdapterError:
            raise
        except Exception as e:      # noqa: BLE001  (one that isn't the SDK's is raised as it is)
            said = in_words(e, SDK.scrubber(self))
            if said is None:
                raise
            raise said from None
    return run


def size_of(size):
    s = size or DEFAULT_SIZE
    if s not in SIZES:
        raise NotSupported("oci", "size", f"Oracle Cloud has no size {s!r} here: {', '.join(SIZES)}")
    return s


def egress_of(rules):
    """What a computer's group lets out, read back from its rules: "off" (nothing), "internet" (exactly every public
    IPv4 block, any protocol, and nothing else), or "other" (anything else: not what metacomputer set)."""
    out = [r for r in rules if r["direction"] == "EGRESS"]
    if not out:
        return "off"
    if sorted(r["destination"] for r in out) == sorted(public_v4()) and all(r["protocol"] == "all" for r in out):
        return "internet"
    return "other"


def lists_let_out(rules):
    """What a subnet's security lists let out (SDK.security_rules), in words with what to do about it; "" when it's
    nothing, as metacomputer sets them."""
    to = [r["destination"] for r in rules if r["direction"] == "EGRESS"]
    if not to:
        return ""
    return (f"its subnet's security lists let out {', '.join(sorted(set(to))[:4])} ({len(to)} rule{'s'[:len(to) != 1]}) "
            "whatever a computer's own group says: metacomputer cloud setup oci sets the network's own list right; take "
            "any other list off the subnet in Oracle Cloud's console")


class SDK:
    """The calls the adapter makes, on Oracle's Python SDK. Each takes and returns plain values (dicts, strings), so
    a stand-in can take its place in the tests. Nothing in it prints a credential."""

    def __init__(self, env=None):
        cfg, self.compartment = credentials(env)
        try:
            import oci  # noqa: PLC0415  (only here: the rest of metacomputer never needs the SDK)
        except ImportError:
            raise AdapterError("Oracle's Python SDK isn't installed for this Python: pip install oci in a venv, then "
                               "set OCI_PYTHON to its python (docs/remote.md, Oracle Cloud)") from None
        self.oci = oci
        self.cfg = cfg
        try:
            oci.config.validate_config(cfg)
            # Oracle's own retry strategy: it waits and tries again on throttling (429, as after a stop and a start in a
            # row) and on the service's passing errors, with backoff, then gives up. Never for a launch (below).
            retry = oci.retry.DEFAULT_RETRY_STRATEGY
            self.compute = oci.core.ComputeClient(cfg, retry_strategy=retry)
            self.net = oci.core.VirtualNetworkClient(cfg, retry_strategy=retry)
            self.identity = oci.identity.IdentityClient(cfg, retry_strategy=retry)
        except Exception as e:      # noqa: BLE001  (what the SDK says of a credential can quote it)
            raise not_taken(e) from None

    def scrub(self, text, cap=300):
        """scrub(), and nothing that names this API user or its account, nor its key's fingerprint: each is known only
        whole, so they go before anything is cut."""
        out = str(text or "")
        for v in (*(self.cfg.get(k) for k in ("user", "tenancy", "fingerprint")), self.compartment):
            out = out.replace(v, "[redacted]") if len(v or "") >= 8 else out
        return scrub(out, cap)

    @staticmethod
    def scrubber(sdk):
        return sdk.scrub if hasattr(sdk, "cfg") else scrub

    def _all(self, fn, *a, **k):
        return self.oci.pagination.list_call_get_all_results(fn, *a, **k).data

    # reads
    def availability_domains(self, shape=None):
        """The region's availability domains; with a shape, only those that offer it."""
        ads = [a.name for a in self.identity.list_availability_domains(self.cfg["tenancy"]).data]
        if shape is None:
            return ads
        return [ad for ad in ads if any(s.shape == shape for s in self._all(self.compute.list_shapes, self.compartment,
                                                                            availability_domain=ad))]

    def image(self, shape):
        imgs = self.compute.list_images(self.compartment, operating_system="Canonical Ubuntu",
                                        operating_system_version="24.04", shape=shape, sort_by="TIMECREATED",
                                        sort_order="DESC").data
        for i in imgs:
            if "Minimal" not in (i.display_name or ""):
                return {"id": i.id, "name": i.display_name}
        raise AdapterError(f"Oracle Cloud lists no Ubuntu 24.04 image for {shape} in this region")

    def instances(self, tag_value=None, op=None):
        out = []
        for i in self._all(self.compute.list_instances, self.compartment):
            tags = i.freeform_tags or {}
            t = tags.get(TAG)
            if (t and (tag_value is None or t == tag_value) and (op is None or tags.get(OP_TAG) == op)
                    and i.lifecycle_state not in ("TERMINATED", "TERMINATING")):
                out.append({"id": i.id, "name": t, "state": i.lifecycle_state, "shape": i.shape,
                            "ad": i.availability_domain, "created": str(i.time_created), "op": tags.get(OP_TAG)})
        return out

    def instance(self, iid):
        try:
            i = self.compute.get_instance(iid).data
        except self.oci.exceptions.ServiceError as e:
            if e.status == 404:
                return None
            raise
        if i.compartment_id != self.compartment:
            raise LeftAlone("that instance isn't in the configured compartment; metacomputer leaves it alone")
        return {"id": i.id, "state": i.lifecycle_state, "shape": i.shape, "name": (i.freeform_tags or {}).get(TAG),
                "ad": i.availability_domain, "op": (i.freeform_tags or {}).get(OP_TAG)}

    def instance_nsgs(self, iid, known=()):
        """The security groups on the instance's network cards, as OCI applies them (lib/cloud/vps.py says what `known`
        is for: nothing lags here)."""
        out = []
        for att in self._all(self.compute.list_vnic_attachments, self.compartment, instance_id=iid):
            if att.lifecycle_state == "ATTACHED":
                out += [g for g in (self.net.get_vnic(att.vnic_id).data.nsg_ids or []) if g not in out]
        return out

    def public_ip(self, iid):
        for att in self._all(self.compute.list_vnic_attachments, self.compartment, instance_id=iid):
            if att.lifecycle_state != "ATTACHED":
                continue
            vnic = self.net.get_vnic(att.vnic_id).data
            if vnic.public_ip:
                return vnic.public_ip
        return None

    # the network
    def networks(self):
        """metacomputer's VCNs in the compartment, oldest first. One, normally: two creates at once from different
        Macs could each make one (one Mac takes a lock for it); the oldest is the one used, and delete_network
        deletes them all."""
        return sorted((v for v in self._all(self.net.list_vcns, self.compartment)
                       if (v.freeform_tags or {}).get(TAG) == NETWORK_TAG and v.lifecycle_state == "AVAILABLE"),
                      key=lambda v: (str(v.time_created), v.id))

    def network(self):
        """{vcn, subnet, igw} ids of metacomputer's network in the compartment (the oldest, if there are more), or
        None."""
        vcns = self.networks()
        return self._network_of(vcns[0]) if vcns else None

    def make_network(self):
        m, tags = self.oci.core.models, {TAG: NETWORK_TAG}
        wait = self.oci.wait_until
        n = self.network()
        if n is None:
            v = self.net.create_vcn(m.CreateVcnDetails(compartment_id=self.compartment, cidr_blocks=[VCN_CIDR],
                                                       display_name="metacomputer", dns_label="metacomputer",
                                                       freeform_tags=tags)).data
            wait(self.net, self.net.get_vcn(v.id), "lifecycle_state", "AVAILABLE", max_wait_seconds=300)
            n = self.network()
        if not n["igw"]:
            g = self.net.create_internet_gateway(m.CreateInternetGatewayDetails(
                compartment_id=self.compartment, vcn_id=n["vcn"], is_enabled=True, display_name="metacomputer",
                freeform_tags=tags)).data
            wait(self.net, self.net.get_internet_gateway(g.id), "lifecycle_state", "AVAILABLE", max_wait_seconds=300)
            n["igw"] = g.id
        # The VCN's own route table and security list, made to say exactly this: out through the gateway; in, SSH
        # and the ICMP "fragmentation needed" message (path MTU) only; out, nothing: each computer's own network
        # security group says what it may reach (nsg_egress).
        self.net.update_route_table(n["route_table"], m.UpdateRouteTableDetails(route_rules=[
            m.RouteRule(destination="0.0.0.0/0", destination_type="CIDR_BLOCK", network_entity_id=n["igw"])]))
        self.net.update_security_list(n["security_list"], m.UpdateSecurityListDetails(
            ingress_security_rules=[
                m.IngressSecurityRule(protocol="6", source="0.0.0.0/0", source_type="CIDR_BLOCK", is_stateless=False,
                                      tcp_options=m.TcpOptions(destination_port_range=m.PortRange(min=22, max=22)),
                                      description="metacomputer: SSH, key only"),
                m.IngressSecurityRule(protocol="1", source="0.0.0.0/0", source_type="CIDR_BLOCK", is_stateless=False,
                                      icmp_options=m.IcmpOptions(type=3, code=4),
                                      description="metacomputer: path MTU (fragmentation needed)")],
            egress_security_rules=[]))
        if not n["subnet"]:
            s = self.net.create_subnet(m.CreateSubnetDetails(
                compartment_id=self.compartment, vcn_id=n["vcn"], cidr_block=SUBNET_CIDR, display_name="metacomputer",
                dns_label="public", prohibit_public_ip_on_vnic=False, route_table_id=n["route_table"],
                security_list_ids=[n["security_list"]], freeform_tags=tags)).data
            wait(self.net, self.net.get_subnet(s.id), "lifecycle_state", "AVAILABLE", max_wait_seconds=300)
            n["subnet"] = s.id
        return n

    # each computer's own network security group: what it may reach, outside the guest. Every create makes a new one of
    # its own operation's (never one found by name), tagged with its computer and that operation; everything after acts
    # only on the id the create's answer gave, read again by that id and checked against both tags (nsg_owner).
    def make_nsg(self, name, egress, op, on_made=None):
        """A new group of this operation's, in metacomputer's network: its id goes to on_made the moment the create
        returns, before it's waited for or given its rules (either could fail, and the id must be in the journal
        first). Never one found by name: one there already (an earlier try's, another Mac's) is left as it is."""
        if not isinstance(op, str) or not OP_RE.fullmatch(op):
            raise AdapterError("a security group is made for one operation: its id is 32 hex digits")
        n = self.network() or self.make_network()
        m = self.oci.core.models
        g = self.net.create_network_security_group(m.CreateNetworkSecurityGroupDetails(
            compartment_id=self.compartment, vcn_id=n["vcn"], display_name=f"metacomputer-{name}-{op[:12]}",
            freeform_tags={TAG: name, OP_TAG: op})).data
        if on_made:
            on_made(g.id)
        self.oci.wait_until(self.net, self.net.get_network_security_group(g.id), "lifecycle_state", "AVAILABLE",
                            max_wait_seconds=300)
        # The wait can be minutes: read it again by its id right before its first rule is written, and write nothing to
        # a group that isn't still tagged for this computer and this operation (its id stays in the journal).
        who = self.nsg_owner(g.id)
        if who != (name, op):
            raise AdapterError(f"the security group this build made ({g.id}) is no longer tagged for {name}'s operation "
                               f"{op[:12]} (it shows {str((who or ('gone', ''))[0])[:64]!r}, operation "
                               f"{str((who or ('', 'none'))[1] or 'none')[:12]}): no rule was written to it")
        self.nsg_egress(g.id, egress)
        return g.id

    def nsg_owner(self, gid):
        """(computer, operation) the group with this id is tagged for now, read by its own id (operation None: a group
        made by an earlier version, which carries none), or None when it's gone, being deleted, or isn't in the
        configured compartment (metacomputer leaves that alone)."""
        try:
            g = self.net.get_network_security_group(gid).data
        except self.oci.exceptions.ServiceError as e:
            if e.status == 404:
                return None
            raise
        if g.lifecycle_state in ("TERMINATED", "TERMINATING") or g.compartment_id != self.compartment:
            return None
        tags = g.freeform_tags or {}
        return tags.get(TAG), tags.get(OP_TAG)

    def nsgs_of_op(self, name, op):
        """The groups tagged with this computer AND this operation, in metacomputer's networks (one whose create answer
        was lost is found so). Only candidates: each is read again by its id before anything acts on it."""
        out = []
        for v in self.networks():
            for g in self._all(self.net.list_network_security_groups, compartment_id=self.compartment, vcn_id=v.id):
                tags = g.freeform_tags or {}
                if (g.lifecycle_state not in ("TERMINATED", "TERMINATING") and tags.get(TAG) == name
                        and tags.get(OP_TAG) == op):
                    out.append(g.id)
        return out

    def nsg_egress(self, gid, egress):
        """Make the group's rules exactly: egress to every public IPv4 block (internet), or none (off); no ingress
        (the subnet's security list lets in SSH)."""
        m = self.oci.core.models
        old = [r.id for r in self._all(self.net.list_network_security_group_security_rules, gid)]
        for i in range(0, len(old), 25):
            self.net.remove_network_security_group_security_rules(
                gid, m.RemoveNetworkSecurityGroupSecurityRulesDetails(security_rule_ids=old[i:i + 25]))
        if check_egress(egress) == "internet":
            rules = [m.AddSecurityRuleDetails(direction="EGRESS", protocol="all", destination=cidr,
                                              destination_type="CIDR_BLOCK", is_stateless=False,
                                              description="metacomputer: public addresses only")
                     for cidr in public_v4()]
            for i in range(0, len(rules), 25):
                self.net.add_network_security_group_security_rules(
                    gid, m.AddNetworkSecurityGroupSecurityRulesDetails(security_rules=rules[i:i + 25]))

    def nsg_rules(self, gid):
        return [{"direction": r.direction, "protocol": r.protocol, "destination": r.destination, "source": r.source}
                for r in self._all(self.net.list_network_security_group_security_rules, gid)]

    def console_tail(self, iid, lines=40):
        """The last lines of the instance's serial console (captured now): what the guest itself last said."""
        m = self.oci.core.models
        h = self.compute.capture_console_history(m.CaptureConsoleHistoryDetails(instance_id=iid)).data
        try:
            for _ in range(30):
                if self.compute.get_console_history(h.id).data.lifecycle_state == "SUCCEEDED":
                    break
                time.sleep(2)
            # Read through to the end of the capture (OCI says what's left in opc-bytes-remaining): its last line
            # is what the guest said last, not the last line of its first part.
            text, offset = "", 0
            for _ in range(64):
                r = self.compute.get_console_history_content(h.id, offset=offset, length=CONSOLE_CHUNK)
                chunk = r.data if isinstance(r.data, str) else (r.data or b"").decode(errors="replace")
                text = (text + chunk)[-2 * CONSOLE_CHUNK:]
                left = int(((r.headers or {}).get("opc-bytes-remaining") or "0").strip() or 0)
                if left <= 0 or not chunk:
                    break
                offset += CONSOLE_CHUNK
        finally:
            try:
                self.compute.delete_console_history(h.id)
            except self.oci.exceptions.ServiceError:
                pass
        return [ln for ln in text.splitlines() if ln.strip()][-lines:]

    def security_rules(self, iid=None):
        """Every rule, in and out, of the security lists on the subnet the instance's network card is in or, without an
        instance, on metacomputer's own subnet (None: there's no network): OCI adds them up with the rules of the card's
        groups, so what a list lets out is let out whatever the groups say."""
        if iid is None:
            n = self.network()
            if not n:
                return None
            subnets = [n["subnet"]] if n["subnet"] else []
            lists = [] if subnets else [n["security_list"]]     # (no subnet yet: the list its subnet will have)
        else:
            subnets = [self.net.get_vnic(a.vnic_id).data.subnet_id
                       for a in self._all(self.compute.list_vnic_attachments, self.compartment, instance_id=iid)
                       if a.lifecycle_state == "ATTACHED"]
            lists = []
        for s in dict.fromkeys(subnets):
            lists += self.net.get_subnet(s).data.security_list_ids or []
        out = []
        for lid in dict.fromkeys(lists):
            sl = self.net.get_security_list(lid).data
            for direction, rules in (("INGRESS", sl.ingress_security_rules), ("EGRESS", sl.egress_security_rules)):
                out += [{"direction": direction, "protocol": r.protocol,
                         "source": r.source if direction == "INGRESS" else None,
                         "destination": r.destination if direction == "EGRESS" else None,
                         "ports": (r.tcp_options.destination_port_range.min, r.tcp_options.destination_port_range.max)
                         if r.tcp_options and r.tcp_options.destination_port_range else None,
                         "icmp": (r.icmp_options.type, r.icmp_options.code) if r.icmp_options else None}
                        for r in rules or []]
        return out

    def _gone(self, get, rid, timeout=600):
        """Wait until a deleted resource is TERMINATED or not found (it can be gone before the first look)."""
        t0 = time.monotonic()
        while time.monotonic() - t0 < timeout:
            try:
                if get(rid).data.lifecycle_state == "TERMINATED":
                    return
            except self.oci.exceptions.ServiceError as e:
                if e.status == 404:
                    return
                raise
            time.sleep(3)
        raise AdapterError("a network resource wasn't deleted in time; metacomputer cloud status oci shows what's left")

    def network_by_id(self, vcn_id):
        """metacomputer's network whose VCN is exactly `vcn_id` (tagged, in the compartment, available), or None."""
        for v in self.networks():
            if v.id == vcn_id:
                return self._network_of(v)
        return None

    def _network_of(self, v):
        subs = [s for s in self._all(self.net.list_subnets, self.compartment, vcn_id=v.id) if s.lifecycle_state == "AVAILABLE"]
        igws = [g for g in self._all(self.net.list_internet_gateways, self.compartment, vcn_id=v.id)
                if g.lifecycle_state == "AVAILABLE"]
        return {"vcn": v.id, "subnet": subs[0].id if subs else None, "igw": igws[0].id if igws else None,
                "security_list": v.default_security_list_id, "route_table": v.default_route_table_id}

    def delete_network_by_id(self, vcn_id):
        """Deletes the network whose VCN is exactly `vcn_id`, if it's still metacomputer's and has no security group
        left in it; never another one."""
        n = self.network_by_id(vcn_id)
        if not n:
            return False
        groups = [g for g in self._all(self.net.list_network_security_groups, compartment_id=self.compartment, vcn_id=vcn_id)
                  if g.lifecycle_state not in ("TERMINATED", "TERMINATING")]
        if groups:
            return False
        self._delete_network_parts(n)
        return True

    def delete_nsg_by_id(self, gid, name, op=None, legacy=False):
        """Deletes the security group `gid` only if, read by its id now, it's tagged for computer `name` and operation
        `op`; with legacy, a group of `name`'s that carries no operation (one an earlier version made, whose id this
        Mac recorded for the computer) too. Never another one, and never without an operation to check (op None)."""
        who = self.nsg_owner(gid)
        if who is None:
            return False
        comp, mark = who
        if comp != name or not (mark == op if mark is not None else legacy):
            return False
        self._delete(self.net.delete_network_security_group, self.net.get_network_security_group, gid)
        return True

    def delete_network(self, recorded=()):
        """Deletes every network of metacomputer's in the compartment (called once no instance is left). `recorded`:
        the groups this Mac's records name, as (id, computer, operations); a group in the network that isn't one of
        them, read by its id and tagged for that computer and one of those operations, stops it with nothing deleted:
        another Mac's computer (or one being made) can have a group there that no lock here sees."""
        done = False
        while self._delete_one_network(recorded):
            done = True
        return done

    def _delete_one_network(self, recorded=()):
        n = self.network()
        if not n:
            return False
        mine = {gid: (name, set(ops)) for gid, name, ops in recorded}
        ours, others = [], []
        for g in self._all(self.net.list_network_security_groups, compartment_id=self.compartment, vcn_id=n["vcn"]):
            if g.lifecycle_state in ("TERMINATED", "TERMINATING"):
                continue
            want = mine.get(g.id)
            who = self.nsg_owner(g.id) if want else None
            if want and who and who[0] == want[0] and who[1] in want[1]:
                ours.append(g.id)
            else:
                others.append(g.id)
        if others:
            raise AdapterError(f"{len(others)} security group(s) in metacomputer's network at Oracle Cloud that no "
                               "computer's record on this Mac names (another Mac's computer, or one being made): nothing "
                               "was deleted. Once you know they're no one's, delete them in Oracle Cloud's console "
                               "(Networking > Virtual cloud networks > metacomputer > Network security groups), then "
                               "this again")
        for gid in ours:
            self._delete(self.net.delete_network_security_group, self.net.get_network_security_group, gid)
        self._delete_network_parts(n)
        return True

    def _delete_network_parts(self, n):
        m = self.oci.core.models
        if n["subnet"]:
            self._delete(self.net.delete_subnet, self.net.get_subnet, n["subnet"])
        try:
            self.net.update_route_table(n["route_table"], m.UpdateRouteTableDetails(route_rules=[]))
        except self.oci.exceptions.ServiceError as e:
            if e.status != 404:
                raise
        if n["igw"]:
            self._delete(self.net.delete_internet_gateway, self.net.get_internet_gateway, n["igw"])
        self._delete(self.net.delete_vcn, self.net.get_vcn, n["vcn"])

    def _delete(self, delete, get, rid):
        """Delete a network resource and wait until it's gone; one already gone (404) is fine."""
        try:
            delete(rid)
        except self.oci.exceptions.ServiceError as e:
            if e.status != 404:
                raise
        self._gone(get, rid)

    def nsg_names(self):
        """The computers that have a security group in metacomputer's network(s) (made with, or for, an instance)."""
        out = []
        for v in self.networks():
            for g in self._all(self.net.list_network_security_groups, compartment_id=self.compartment, vcn_id=v.id):
                if g.lifecycle_state not in ("TERMINATED", "TERMINATING") and (g.freeform_tags or {}).get(TAG):
                    out.append(g.freeform_tags[TAG])
        return out

    # instances
    def launch(self, name, ad, shape, ocpus, memory_gb, image_id, subnet_id, user_data, nsg_id=None, op=None):
        m = self.oci.core.models
        try:
            i = self.compute.launch_instance(m.LaunchInstanceDetails(
                compartment_id=self.compartment, availability_domain=ad, display_name=f"metacomputer-{name}",
                shape=shape, shape_config=(m.LaunchInstanceShapeConfigDetails(ocpus=ocpus, memory_in_gbs=memory_gb)
                                           if shape.endswith(".Flex") else None),
                source_details=m.InstanceSourceViaImageDetails(image_id=image_id, boot_volume_size_in_gbs=BOOT_GB),
                create_vnic_details=m.CreateVnicDetails(subnet_id=subnet_id, assign_public_ip=True,
                                                        display_name=f"metacomputer-{name}",
                                                        nsg_ids=[nsg_id] if nsg_id else None),
                metadata={"user_data": base64.b64encode(user_data.encode()).decode()},
                instance_options=m.InstanceOptions(are_legacy_imds_endpoints_disabled=True),
                agent_config=m.LaunchInstanceAgentConfigDetails(is_monitoring_disabled=True,
                                                                is_management_disabled=True,
                                                                are_all_plugins_disabled=True),
                freeform_tags=dict({TAG: name}, **({OP_TAG: op} if op else {}))),
                # Tried exactly once: "Out of host capacity" is a 500, which Oracle's default strategy retries for up
                # to ten minutes, and a launch retried after a lost answer could make a second instance.
                retry_strategy=self.oci.retry.NoneRetryStrategy()).data
        except self.oci.exceptions.ServiceError as e:
            if "capacity" in (e.message or "").lower():
                raise Capacity(f"Oracle Cloud is out of {shape} capacity in {ad.split(':')[-1]} now") from None
            raise refusal(e, SDK.scrubber(self), " the instance") from None
        return i.id

    def wait_state(self, iid, want, timeout=600):
        t0 = time.monotonic()
        while time.monotonic() - t0 < timeout:
            i = self.instance(iid)
            st = i["state"] if i else "TERMINATED"
            if st == want:
                return st
            if st == "TERMINATED" and want != "TERMINATED":
                raise AdapterError("the instance was terminated")
            time.sleep(5)
        raise AdapterError(f"the instance didn't reach {want} in {timeout} s")

    def action(self, iid, what):
        self.compute.instance_action(iid, what)

    def terminate(self, iid):
        self.compute.terminate_instance(iid, preserve_boot_volume=False)

    def boot_volumes(self):
        """Boot volumes in the compartment that are metacomputer's (made with one of its instances) and still there."""
        out = []
        for ad in self.availability_domains():
            bs = self.oci.core.BlockstorageClient(self.cfg, retry_strategy=self.oci.retry.DEFAULT_RETRY_STRATEGY)
            for v in self._all(bs.list_boot_volumes, availability_domain=ad, compartment_id=self.compartment):
                if v.lifecycle_state != "TERMINATED" and (v.display_name or "").startswith("metacomputer-"):
                    out.append({"id": v.id, "name": v.display_name, "state": v.lifecycle_state})
        return out


# Every method of the facade: what Oracle's SDK raises leaves it in words, and everything it raises is scrubbed.
for _name, _fn in list(vars(SDK).items()):
    if inspect.isfunction(_fn) and not _name.startswith("__") and _name != "scrub":
        setattr(SDK, _name, words_out(_fn))
scrub_errors(SDK, SDK.scrubber)


class OCI(RemoteVM):
    """VMs that metacomputer makes in Oracle Cloud. `api` is the SDK facade (default: SDK() from the environment's
    credentials, made at the first call that needs it)."""
    name = "oci"
    manifest = MANIFEST
    STOP_WAIT_S = STOP_WAIT_S
    SOFT_STOP = "api"            # OCI's SOFTSTOP asks the guest to shut down (ACPI)
    takes_key = False            # OCI makes an instance without a key or a root password
    # Where a security group that no computer's record names is deleted by hand (lib/remote.py cloud teardown says it)
    GROUPS_IN_CONSOLE = "Networking > Virtual cloud networks > metacomputer > Network security groups"
    # Its console shows a guest that powered itself off, which it still counts as running: start reads it, and
    # status says so (lib/remote.py)
    CONSOLE_POWEROFF = True
    # `cloud setup` and every create (make_network) rewrite the shared VCN's route table and security list, which every
    # computer of it here uses: every one of them waits during a handoff (lib/remote.py, lib/handoff_gate.py).
    SHARED_NETWORK_CHANGES = True
    thing = "instance"
    size_of = staticmethod(size_of)

    @staticmethod
    def look_for(name, op):
        return (f"Oracle Cloud's console (Compute > Instances in the compartment, freeform tag metacomputer-op={op}), or: "
                f"oci compute instance list --compartment-id \"$OCI_COMPARTMENT\" --query "
                f"\"data[?\\\"freeform-tags\\\".\\\"metacomputer-op\\\"=='{op}']\"")

    @staticmethod
    def arch(size):
        return SIZES[size_of(size)][3]

    def __init__(self, computers=None, states=None, api=None, env=None, network_lock=None):
        super().__init__(computers, states)
        self._api = api
        self._env = env
        # Held while the shared network (and a computer's group in it) is made: lib/remote.py passes a lock that one
        # process on this Mac holds at a time, so two creates at once don't each make a network.
        self._network_lock = network_lock or contextlib.nullcontext

    @staticmethod
    def scrubber(adapter):
        """The adapter's own exceptions are scrubbed as its facade's are, once it has one."""
        return SDK.scrubber(adapter._api) if isinstance(adapter._api, SDK) else scrub

    @property
    def api(self):
        if self._api is None:
            self._api = SDK(self._env)
        return self._api

    def _state(self, name):
        check_name(name)
        st = self.states.get(name) or {}
        if not st.get("instance"):
            raise AdapterError(f"{name} has no instance in Oracle Cloud that this Mac knows of (metacomputer "
                               "cloud status oci lists metacomputer's instances there)")
        return st

    # lifecycle
    def create(self, name, region=None, size=None, persist="auto", user_data=None, ads=None, egress="internet",
               op=None, made=None):
        """Launch the instance for `name` (its network and its own security group first). Tries the availability
        domains in order once each when one has no capacity, then stops. `op` tags the instance and its security
        group with the build that made them, so a launch whose record was lost can be found (and deleted). The group
        is this operation's own, made new (never one found by name) and told to `made` the moment its create returns.
        Returns {instance, ad, shape, size, image, arch, nsg}."""
        check_name(name)
        from cloud import capabilities
        if region is not None:
            raise NotSupported(self.name, "region", "Oracle Cloud's region is your credentials' (OCI_REGION)")
        try:
            capabilities.choose_persist(self.manifest, persist)
        except capabilities.Unavailable as e:
            raise NotSupported(self.name, "PERSIST", str(e)) from None
        sz = size_of(size)
        shape, ocpus, mem, arch = SIZES[sz]
        if not user_data:
            raise AdapterError("a new computer needs its user-data (lib/cloud/guest.py; metacomputer vm create makes it)")
        op = op or uuid.uuid4().hex
        if not OP_RE.fullmatch(op):
            raise AdapterError("an operation id is 32 hex digits")
        made = made or (lambda what, rid: None)
        api = self.api
        if api.instances(name):
            raise AdapterError(f"Oracle Cloud has an instance for {name} already (metacomputer cloud status oci)")
        with self._network_lock():
            # What this operation makes is told to `made` here, under the lock, when it's made: an absence seen
            # earlier proves nothing (another create or `cloud setup` could have made it since).
            new_net = api.network() is None
            net = api.make_network()
            if new_net:
                made("made_network", net["vcn"])
            # The computer's own group: made new by this operation and journaled from its create's answer, before
            # anything configures it; never one a listing shows (another Mac's, an earlier try's), which stays as it is.
            nsg = api.make_nsg(name, egress, op=op, on_made=lambda gid: made("made_nsg", gid))
        img = api.image(shape)
        tried = []
        ads = ads or api.availability_domains(shape)
        if not ads:
            raise AdapterError(f"no availability domain in this region offers {shape} to this compartment")
        for ad in ads:
            made("launch_state", "sent")     # from here an instance may exist: the journal says so before the call
            try:
                iid = api.launch(name, ad, shape, ocpus, mem, img["id"], net["subnet"], user_data, nsg_id=nsg, op=op)
            except Capacity as e:
                made("launch_state", "refused")
                tried.append(str(e))
                continue
            except AdapterError as e:
                if isinstance(getattr(e, "status", None), int) and 400 <= e.status < 500:
                    made("launch_state", "refused")
                raise
            made("made_instance", iid)       # journaled the moment the launch returns: "sent" until a read shows it
            return {"instance": iid, "ad": ad, "shape": shape, "size": sz, "image": img["name"], "arch": arch,
                    "ocpus": ocpus, "memory_gb": mem, "nsg": nsg}
        raise Capacity("; ".join(tried) + ". Every availability domain was tried once; try again later, or another size")

    def powered_off(self, name):
        """Whether the guest of a RUNNING instance powered itself off: its serial console's last line says so
        (`reboot: Power down`). OCI doesn't notice a shutdown from inside, so this is the only proof there is; an
        instance whose SSH merely doesn't answer may be busy or cut off, and is never stopped on that ground."""
        st = self._state(name)
        tail = self.api.console_tail(st["instance"])
        return bool(tail) and tail[-1].rstrip().endswith("reboot: Power down")

    def wake(self, name, guest_up=None):
        """Start it. guest_up=False (its SSH doesn't answer though OCI says RUNNING): stopped through the API and
        started again only when its console proves the guest powered itself off (its idle stop); otherwise refused,
        saying what to do: a running computer that doesn't answer is never stopped by `start`."""
        st = self._state(name)
        cur = self.api.instance(st["instance"])
        if cur is None:
            raise AdapterError(f"{name}'s instance is gone from Oracle Cloud")
        if cur["state"] == "RUNNING" and guest_up is False:
            if not self.powered_off(name):
                raise AdapterError(f"{name} runs at Oracle Cloud but its SSH doesn't answer, and its console doesn't "
                                   "show that it powered itself off: it may be busy or cut off. Nothing was stopped. "
                                   f"Check it (metacomputer --vm {name} status); to restart it anyway: metacomputer "
                                   f"--vm {name} stop --force, then start")
            self.api.action(st["instance"], "STOP")
            self.api.wait_state(st["instance"], "STOPPED", timeout=STOP_WAIT_S)
            cur = self.api.instance(st["instance"]) or cur
        if cur["state"] != "RUNNING":
            if cur["state"] == "STOPPING":
                self.api.wait_state(st["instance"], "STOPPED", timeout=STOP_WAIT_S)
            self.api.action(st["instance"], "START")
            self.api.wait_state(st["instance"], "RUNNING")
        return self.status(name)

    def sleep(self, name, guest_up=True, force=False):
        """Stop it: a soft stop (the guest shuts down, then OCI stops it). A plain stop (power off at once) only with
        force, or when its console proves the guest already powered itself off (OCI would wait 15 minutes for a
        shutdown that already happened). Only a stop through the API stops OCI's billing."""
        st = self._state(name)
        cur = self.api.instance(st["instance"])
        if cur and cur["state"] not in ("STOPPED", "STOPPING"):
            hard = force or (guest_up is False and self.powered_off(name))
            self.api.action(st["instance"], "STOP" if hard else "SOFTSTOP")
        if cur:
            self.api.wait_state(st["instance"], "STOPPED", timeout=STOP_WAIT_S)
        return self.status(name)

    def delete(self, name):
        st = self._state(name)
        cur = self.api.instance(st["instance"])      # (OCI shows one that ended for a while: nothing to end then)
        if cur is not None and cur["state"] not in ("TERMINATING", "TERMINATED"):
            self.api.terminate(st["instance"])
        if cur is not None:
            self.api.wait_state(st["instance"], "TERMINATED", timeout=900)
        self.delete_groups(name, st)

    @staticmethod
    def recorded_ops(st):
        """Every operation this Mac's record says it started for the computer (lib/remote.py keeps them: `ops`), the
        current one and an unfinished one included."""
        ops = [o for o in (st.get("op"), st.get("launching"), *(st.get("ops") or [])) if isinstance(o, str)]
        return [o for o in dict.fromkeys(ops) if OP_RE.fullmatch(o)]

    def delete_groups(self, name, st):
        """The computer's security groups, as its record names them, and nothing found by name: the ids it recorded
        (its group, the one an unfinished build journaled), each read by its id and deleted only while tagged for
        `name` and one of the operations this Mac recorded for it, then any tagged for `name` and one of those
        operations (a group whose create answer, or whose clean-up, was lost). A group an earlier version made (no
        operation tag) goes only by the id recorded as this computer's own. Returns the ids deleted."""
        ops = self.recorded_ops(st)
        gone = []
        for gid in dict.fromkeys(g for g in (st.get("nsg"), st.get("made_nsg")) if isinstance(g, str) and g):
            who = self.api.nsg_owner(gid)
            if who is None or who[0] != name:
                continue
            if who[1] in ops and self.api.delete_nsg_by_id(gid, name, who[1]):
                gone.append(gid)
            elif who[1] is None and gid == st.get("nsg") and self.api.delete_nsg_by_id(gid, name, legacy=True):
                gone.append(gid)
        for op in ops:
            for gid in self.api.nsgs_of_op(name, op):
                if gid not in gone and self.api.delete_nsg_by_id(gid, name, op):
                    gone.append(gid)
        return gone

    def recorded_group(self, name):
        """The id of the computer's own group as its record names it, read by that id now and tagged for `name` and
        the computer's recorded operation; AdapterError (nothing changed) for anything else."""
        st = self._state(name)
        gid, op = st.get("nsg"), st.get("op")
        if not gid:
            raise AdapterError(f"{name}'s record names no security group of its own at Oracle Cloud: no rule was "
                               "changed (delete it and make it again)")
        who = self.api.nsg_owner(gid)
        if who is None:
            raise AdapterError(f"{name}'s security group {gid} isn't found at Oracle Cloud with these credentials: no rule "
                               "was changed (if it was deleted there, delete the computer and make it again)")
        if who[0] == name and who[1] is None:
            raise AdapterError(f"{name}'s security group at Oracle Cloud was made by an earlier version of metacomputer "
                               "and carries no operation, so nothing here can tell it's still this computer's: no rule "
                               "was changed (delete it and make it again)")
        if who[0] != name or not op or who[1] != op:
            raise AdapterError(f"Oracle Cloud's security group {gid}, recorded for {name}'s operation "
                               f"{str(op or 'none')[:12]}, is now tagged for {str(who[0])[:64]!r}'s operation "
                               f"{str(who[1] or 'none')[:12]}: no rule was changed, and the record stays")
        return gid

    def set_egress(self, name, allow):
        raise NotSupported(self.name, "egress allowlist", "Oracle Cloud's computers have no allowlist of names: "
                           "EGRESS=internet (public addresses only, outside the guest too) or off")

    def apply_egress(self, name, egress):
        """EGRESS for its own security group (outside the guest): the one recorded when it was made, read by its id
        and tagged for this computer and its operation (recorded_group), never one found by name; the guest's firewall
        is set over SSH."""
        egress = check_egress(egress)
        self.api.nsg_egress(self.recorded_group(name), egress)
        return self.egress(name)

    def egress(self, name):
        st = self.states.get(check_name(name)) or {}
        s = self._settings(name)
        out = {"model": "guest-firewall", "setting": check_egress(s.get("EGRESS")), "allow": []}
        if st.get("instance"):
            try:
                api = self.api               # Oracle's API, when the credentials are here (else: not known)
            except AdapterError:
                api = None
            gid = st.get("nsg")      # the recorded one, still tagged for it and its operation; else not known
            who = api.nsg_owner(gid) if api and gid else None
            if not (who and who[0] == name and who[1] and who[1] == st.get("op")):
                return dict(out, outside=None)
            # What holds it is what's on its network card, which OCI adds up: its own group (one taken off it holds
            # nothing), any other put there, and its subnet's lists.
            on = api.instance_nsgs(st["instance"])
            if gid not in on:
                return dict(out, outside=None, why="its own security group isn't on its network card at Oracle Cloud, so "
                            "its rules hold nothing there. Put it back on it in Oracle Cloud's console, or delete it and "
                            "make it again")
            out["outside"] = egress_of([r for g in on for r in api.nsg_rules(g)])
            if out["outside"] == "other" and len(on) > 1:
                out["why"] = (f"{len(on)} security groups are on its network card at Oracle Cloud, which adds up their "
                              "rules. Only its own should be")
            more = lists_let_out(api.security_rules(st["instance"]))
            if more:                 # neither off nor public addresses only, whatever its group says
                out.update(outside="other", why=more)
        return out

    def status(self, name):
        st = self.states.get(check_name(name)) or {}
        if not st.get("instance"):
            return {"name": name, "place": self.manifest["place"], "state": "absent"}
        cur = self.api.instance(st["instance"])
        if cur is None:
            return {"name": name, "place": self.manifest["place"], "state": "absent"}
        out = {"name": name, "place": self.manifest["place"], "state": STATES.get(cur["state"], cur["state"].lower()),
               "provider_state": cur["state"], "persist": "disk", "region": None, "size": st.get("size")}
        if cur["state"] == "RUNNING":
            out["host"] = self.api.public_ip(st["instance"])
        return out

    def list(self):
        return [{"name": i["name"], "place": self.manifest["place"], "state": STATES.get(i["state"], i["state"].lower()),
                 "shape": i["shape"], "instance": i["id"]} for i in self.api.instances()]

    # connection
    def setup(self):
        """Checks the credentials and the compartment, and makes the network (or finds it)."""
        api = self.api
        with self._network_lock():
            n = api.make_network()
        return {"ok": True, "network": n, "note": "the network lets in SSH only (port 22)"}

    def doctor(self):
        out = []
        try:
            api = self.api
            ads = api.availability_domains()        # the first thing asked: credentials Oracle refuses show here
        except AdapterError as e:
            return [{"check": "credentials", "ok": False, "detail": str(e)}]
        out.append({"check": "credentials", "ok": True, "detail": "the API answered"})
        out.append({"check": "availability domains", "ok": bool(ads), "detail": str(len(ads))})
        rules = api.security_rules()
        if rules is None:
            out.append({"check": "network", "ok": True, "detail": "none yet (made with the first computer)"})
        else:
            into = [r for r in rules if r["direction"] == "INGRESS"]
            ok = all((r["protocol"] == "6" and r["ports"] == (22, 22)) or (r["protocol"] == "1" and r["icmp"] == (3, 4))
                     for r in into)
            out.append({"check": "network lets in SSH only", "ok": ok, "detail": str(into)})
            more = lists_let_out(rules)
            out.append({"check": "network lets nothing out (each computer's own security group says what goes out)",
                        "ok": not more, "detail": more or "no rule"})
            for i in api.instances():
                # The groups OCI applies to its network card, and its own subnet's lists (reported, never changed here).
                gids = api.instance_nsgs(i["id"])
                rs = [r for g in gids for r in api.nsg_rules(g)]
                bad = [r for r in rs if r["direction"] != "EGRESS" or r["destination"] not in public_v4()]
                more = lists_let_out(api.security_rules(i["id"]))
                out.append({"check": f"{i['name']}: its own security group lets out public addresses only",
                            "ok": len(gids) == 1 and not bad and not more,
                            "detail": (f"{len(rs)} rules" if len(gids) == 1 else f"{len(gids)} groups")
                            + (f"; {more}" if more else "")})
        out.append({"check": "instances", "ok": True, "detail": str(len(api.instances()))})
        return out

    # cost
    def rates(self, size=None):
        shape, ocpus, mem, _arch = SIZES[size_of(size)]
        per_ocpu, per_gb = PRICES[shape]
        disk = round(BOOT_GB * BOOT_GB_MONTH / 730, 5)
        free = {"VM.Standard.A1.Flex": "inside the Always Free allowance (Arm up to 2 OCPU and 12 GB, and 200 GB of "
                                       "disk, in all for the tenancy) it costs nothing",
                "VM.Standard.E2.1.Micro": "inside the Always Free allowance (two of these micro instances, and 200 GB "
                                          "of disk, in all for the tenancy) it costs nothing"}
        note = (f"{shape} {ocpus} OCPU, {mem} GB, {BOOT_GB} GB disk at Oracle's list prices; "
                + free.get(shape, "not in the Always Free allowance"))
        return {"awake_per_hour": round(ocpus * per_ocpu + mem * per_gb + disk, 5), "asleep_per_hour": disk,
                "currency": "USD", "note": note}


scrub_errors(OCI, OCI.scrubber)
ADAPTER = OCI
