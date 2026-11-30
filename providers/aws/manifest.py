"""Amazon EC2's manifest: what it has (lib/cloud/capabilities.py), its sizes and regions, and the environment its
credentials come in (providers/aws/adapter.py says what each is)."""
from cloud.ubuntu_vm import BASE

# The access key's two halves (an IAM user's, scoped by the policy in docs/aws.md), a session token when the key is a
# temporary one, and the region `cloud` commands look in (a computer's own is its REGION setting).
ENV_KEYS = ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_REGION")
DEFAULT_REGION = "us-east-2"
# Graviton (arm64) and x86 sizes: size -> (architecture, vCPUs, memory GB, disk GB, USD an hour). On-demand Linux list
# prices in us-east-2 and us-east-1 (the same there; other regions differ), as AWS published them, read 2026-11-30.
# The t sizes are burstable: launched in standard credit mode, so a busy desktop slows to its baseline instead of
# billing extra (the m sizes aren't burstable).
SIZES = {
    "t4g.medium": ("arm64", 2, 4, 30, 0.0336),
    "t4g.large": ("arm64", 2, 8, 30, 0.0672),
    "m7g.large": ("arm64", 2, 8, 30, 0.0816),
    "t3.medium": ("x86_64", 2, 4, 30, 0.0416),
    "t3.large": ("x86_64", 2, 8, 30, 0.0832),
    "m7i.large": ("x86_64", 2, 8, 30, 0.1008),
}
DEFAULT_SIZE = "t4g.medium"
# macOS: VMs on an EC2 Mac dedicated host metacomputer allocates (or reuses) in your account, launches Amazon's macOS
# image on and sets up as a Mac host you control (docs/hosts.md; providers/aws/machost.py). The host is the billing
# unit: size -> (architecture, cores, memory GB, the host instance's disk GB, USD an hour for the host), the on-demand
# price in us-east-2 and us-east-1 (the same there), as AWS published it, read 2026-11-30. EC2 bills a Mac dedicated
# host for 24 hours at least from its allocation, running or not, and can't release it before.
MAC_SIZES = {
    "mac-m4.metal": ("arm64", 10, 24, 300, 1.23),
}
MAC_DEFAULT_SIZE = "mac-m4.metal"
HOST_MINIMUM_HOURS = 24
# How many VMs one Mac host keeps for this Mac (whatever their system): a macOS VM takes about 10.4 GB of a
# mac-m4.metal's 24 GB, and macOS runs at most 2 macOS VMs at once on a Mac.
VMS_PER_HOST = 2
# The regions metacomputer reaches EC2 in: each one's API host is on lib/provider_http.py's allowlist (CLI api_host).
REGIONS = ("us-east-2", "us-east-1", "us-west-2", "us-west-1", "ca-central-1", "eu-west-1", "eu-west-2",
           "eu-central-1", "eu-north-1", "ap-northeast-1", "ap-southeast-1", "ap-southeast-2", "ap-south-1",
           "sa-east-1")

MANIFEST = dict(
    BASE, name="aws", place="aws", label="Amazon EC2",
    # Stop and start through the API: the disk (EBS) keeps everything; running programs don't survive a stop.
    sleep_wake={"kind": "stop-start", "keeps_processes": False},
    # Outside the guest, which root in it can't change: a network ACL on the computer's own subnet refuses every
    # private, shared, link-local and reserved range both ways (security groups can only allow); its own security
    # group lets in SSH only and lets out everything (EGRESS=internet) or nothing (EGRESS=off); and its instance
    # metadata service is turned off at the instance (HttpEndpoint=disabled) once its first boot has read its
    # user-data, so it doesn't answer at all. AWS's own resolver, time service and DHCP aren't filtered by network ACLs
    # or security groups: the guest's firewall limits those to their system accounts.
    outside_egress={"enforced": True, "private_ranges": True, "metadata": True, "off": True},
    # Stopped (through the API, or by the guest powering itself off, which EC2 sees as a stop): only its disk bills.
    billing={"stopped": "storage", "guest_poweroff": "stops-billing",
             "note": "running: per second (a minute at least each start) and its public IPv4 address; stopped "
                     "(metacomputer stop, or the idle stop: EC2 counts a guest that powered itself off as stopped): "
                     "only its 30 GB disk"},
    sizes=tuple(SIZES), regions=REGIONS,
    # The guest operating systems its computers run: Ubuntu, on instances of their own (Canonical's 24.04 image for
    # the size's architecture); and macOS, as VMs on an EC2 Mac dedicated host made a Mac host you control (CLI
    # mac_host_os: `vm create --on aws --os macos`; an Ubuntu VM goes there too with --mac-host). Behind the host's own
    # gateway, as on any Mac host; outside it, the host instance's network ACL and security group, and its metadata
    # service off once its setup is done (the VMs can't reach it before either: IMDSv2 with one hop). EGRESS=off isn't
    # set outside for one VM: the host's other VMs share its security group.
    os={"ubuntu": {},
        "macos": {"sizes": tuple(MAC_SIZES),
                  "minimum_rental": {"hours": HOST_MINIMUM_HOURS, "note": (
                      "the EC2 Mac dedicated host it runs on bills 24 hours at least from its allocation (about USD "
                      "29.52 for mac-m4.metal), and isn't released before; vm create says so and allocates one only "
                      "with --allocate-host")},
                  "billing": {"stopped": "full", "guest_poweroff": "nothing", "note": (
                      "the dedicated host bills by the second, after its first 24 hours, whatever its VMs do; deleting "
                      "the host's last VM ends its instance, and the host is released once its 24 hours are over")},
                  "egress": {"model": "mac-gateway", "allowlist": True, "private_ranges_blocked": True},
                  "outside_egress": {"enforced": True, "private_ranges": True, "metadata": True, "off": False},
                  "input": {"background": True, "note": "Cua Driver's own input inside the macOS VM, as on this Mac"}}})

# What the command line needs from it (lib/cloud/manifests.py says what each is).
CLI = {
    "owners": ("@jonradoff",),
    "place_words": "aws (Amazon EC2)",
    "docs": "docs/aws.md",
    "credentials": ENV_KEYS,
    "not_secret": ("AWS_REGION",),
    "credential_words": "AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY",
    "ask_needs": ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"),
    "api_host": tuple(f"ec2.{r}.amazonaws.com" for r in REGIONS),
    # Computers of these systems there are VMs on an EC2 Mac host (lib/cloud/manifests.py mac_host_os), and its two
    # flags: --mac-host puts an Ubuntu VM there too; --allocate-host lets vm create allocate a dedicated host (24 hours
    # billed at least), never implied by --yes.
    "mac_host_os": ("macos",),
    "create_flags": (("--mac-host", "a VM on an EC2 Mac host of yours (Ubuntu too)", True),
                     ("--allocate-host", "allocate an EC2 Mac dedicated host when none is free (billed 24 hours at least)",
                      True)),
    "words": {
        "vm_create_confirm": "This makes the instance on Amazon EC2 (its own subnet, network ACL and security group "
                             "first), then installs the desktop (about 10 minutes).",
    },
}
