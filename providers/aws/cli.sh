# Amazon EC2's own steps in metacomputer's commands (bin/metacomputer, scripts/vm-commands.sh): each pv_aws_HOOK runs
# where the shared code finds the hook (scripts/lib.sh mc_pv_has / mc_pv_run) instead of its own step, in the same
# shell, with that command's variables and functions. Sourced (scripts/lib.sh mc_pv_load), never run.

# vm create --on aws (scripts/vm-commands.sh vm_create: its variables). As the other hourly providers' step, with the
# region's default from AWS_REGION (a shell variable here: metacomputer takes it off every program's environment).
pv_aws_vm_create() {
  [ -z "$host$huser$hport" ] || die "--host, --user and --port are for your own server; Amazon EC2 gives the computer its address"
  # `network` is the tag value metacomputer's own network there carries: a computer of that name would have its subnet,
  # network ACL and security group taken for the network's (adapter.py computer_name refuses it too).
  [ "$name" != network ] || die "a computer at Amazon EC2 can't be called network: that's the tag metacomputer's own network there carries. Choose another name; nothing was written"
  [ "$name" != dedicated-host ] || die "a computer at Amazon EC2 can't be called dedicated-host: that's the tag metacomputer's EC2 Mac hosts there carry. Choose another name; nothing was written"
  # An Ubuntu instance of its own needs no EC2 Mac host: its flags are for a VM on one (--os macos, or --mac-host).
  [ -z "${opt_allocate_host:-}${opt_mac_host:-}" ] || die "--allocate-host and --mac-host are for a VM on an EC2 Mac host (--os macos, or --mac-host for an Ubuntu VM there): an Ubuntu instance of its own needs no dedicated host. Nothing was written"
  a="$("$PY" -I -c 'import sys; sys.path.insert(0, sys.argv[1]); import cloud
c = cloud.ADAPTERS["aws"]
try: print(c.size_of(sys.argv[2] or None), c.region_of(sys.argv[3] or None), sep="\t")
except Exception as e: print(e); sys.exit(1)' "$LAB_ROOT/lib" "$size" "${region:-${AWS_REGION:-}}")" || die "$a"
  IFS=$'\t' read -r size region <<<"$a"
  case "${idle:-15}" in off|[1-9]|[1-9][0-9]|[1-9][0-9][0-9]) ;; *) die "--idle-stop: minutes (1-999), or off" ;; esac
  rlines=("SIZE=$size" "REGION=$region" "IDLE_STOP=${idle:-15}")
}
pv_aws_vm_billing() {
  # Something billed: the rate and what it keeps, before anything is made (providers/aws/adapter.py rates).
  a="$(MCOMP_VM="$name" remote_py rates --vm "$name" 2>/dev/null || true)"
  printf '%s\n' "Amazon EC2 ($region): ${a:-rates unknown}" "PERSIST=disk: its disk keeps everything while it's stopped. It powers itself off after ${idle:-15} minutes unused (IDLE_STOP), which EC2 counts as a stop: then only its disk is billed (docs/aws.md, What it costs)." >&2
}
pv_aws_vm_delete_what() { printf '%s\n' "  its instance on $(remote_where) (${REGION:-?}) and its disk (everything on it), its subnet, network ACL and security group, and metacomputer's network there once no computer of yours uses it"; }

# vm create --on aws --os macos, or --mac-host (scripts/vm-commands.sh vm_create: its variables), in its phases:
#   check     before anything: what a VM on an EC2 Mac host doesn't take, and the credentials (nothing is sent)
#   pick      once every other check of vm create's has passed and the VM's name is held: an EC2 Mac host of this
#             checkout's with room (its place there kept for this VM), or one set up now (providers/aws/machost.py
#             through lib/remote.py mac-host pick: it says what the host bills first; a new dedicated host only with
#             --allocate-host, at your own terminal). Sets on= the host's name, MH_MADE=1 when it was set up now
#   end HOST  a host set up now for a VM whose create failed before its settings were written: its place there let go
#             of, then the host ended (its instance terminated; its dedicated host released once its 24 hours are over,
#             else kept and said), unless another create was given a place on it meanwhile (kept, and said)
#   unreserve HOST  a host that was there already, for a VM whose create failed before its settings were written: its
#             place there let go of (a create of it tried again isn't counted against itself either)
# The VM is then made on the host as on any Mac host you control (on= its name).
pv_aws_vm_mac_host() {
  local out rc=0 r="${region:-${AWS_REGION:-}}" args=()
  case "${1:-}" in
    check)
      [ -z "$host$huser$hport$egress$idle" ] || die "--host, --user, --port, --egress and --idle-stop aren't for a VM on an EC2 Mac host: its network is the host's gateway (docs/hosts.md); nothing was done"
      remote_can_ask_for aws || die "a VM on an EC2 Mac host needs Amazon EC2's credentials in this command's environment ($(PROVIDER=aws remote_cred_names)); nothing was done"
      return 0 ;;
    end)
      printf '%s\n' "metacomputer: $name wasn't made, and the EC2 Mac host ${2:-} was set up for it now: ending it (its instance; its dedicated host is released once its 24 hours are over, and kept until then)" >&2
      PROVIDER=aws remote_py mac-host end --provider aws --host "${2:-}" --vm-name "$name" >/dev/null || rc=$?
      # (exit 3: kept for another create given a place on it meanwhile, said above)
      [ "$rc" = 0 ] || [ "$rc" = 3 ] \
        || printf '%s\n' "metacomputer: the EC2 Mac host ${2:-} wasn't ended (above), and it bills: metacomputer host remove ${2:-} (with $(PROVIDER=aws remote_cred_names) in its environment) tries again" >&2
      return 0 ;;
    unreserve)
      PROVIDER=aws remote_py mac-host unreserve --provider aws --host "${2:-}" --vm-name "$name" >/dev/null \
        || printf '%s\n' "metacomputer: $name's place on the EC2 Mac host ${2:-} wasn't let go of (above): it lapses by itself in 20 minutes" >&2
      return 0 ;;
    pick) ;;
    *) die "pv_aws_vm_mac_host: check, pick, end or unreserve" ;;
  esac
  [ -z "$r" ] || args+=(--region "$r")
  [ -z "$size" ] || args+=(--size "$size")
  [ -z "${opt_allocate_host:-}" ] || args+=(--allocate-host)
  [ "${ASSUME_YES:-0}" != 1 ] || args+=(--yes)
  [ -z "${name:-}" ] || args+=(--vm-name "$name")
  out="$(PROVIDER=aws remote_py mac-host pick --provider aws ${args[@]+"${args[@]}"})" || rc=$?
  [ "$rc" = 0 ] || exit "$rc"       # it said why (nothing was allocated, or what its failed setup left)
  out="$(printf '%s\n' "$out" | "$PY" -I -c 'import json, re, sys
d = json.loads(sys.stdin.read().strip().splitlines()[-1])
assert re.fullmatch(r"ec2-mac-[1-9][0-9]{0,2}", d["host"]) and isinstance(d["made"], bool)
print(d["host"], "made" if d["made"] else "kept")')" || die "the EC2 Mac host step's answer wasn't one; nothing more was done"
  on="${out% *}"
  MH_MADE=""
  # A host set up now, with your OK: its VM's build follows without asking again (a host left without one bills).
  if [ "${out#* }" = made ]; then MH_MADE=1; ASSUME_YES=1; fi
  size=""; region=""; opt_mac_host=""; opt_allocate_host=""
}

# vm delete of a VM on an EC2 Mac host this checkout made (scripts/vm-commands.sh vm_delete), once it's gone: the last
# one there ends the host (its instance terminated; its dedicated host released once its 24 hours are over, else kept
# and said: providers/aws/machost.py end). FORGOTTEN=1 (vm delete --forget: the host didn't answer, so nothing is
# ended): what keeps billing is said, with the command that ends it.
pv_aws_host_idle() {
  local h="$1" forgotten="${2:-0}" n
  n="$("$PY" "$LAB_ROOT/lib/hostkit/hosts.py" list --json 2>/dev/null | "$PY" -I -c 'import json, sys
print(next((len(r.get("computers") or []) for r in json.load(sys.stdin)["hosts"] if r.get("name") == sys.argv[1]), -1))' "$h" 2>/dev/null || echo -1)"
  [ "$n" = 0 ] || return 0
  if [ "$forgotten" = 1 ]; then
    printf '%s\n' "metacomputer: the EC2 Mac host $h keeps no VM of yours now, but --forget doesn't end it: its instance keeps" \
      "running and Amazon EC2 keeps billing its dedicated host by the hour (24 hours at least from its allocation) until" \
      "it's ended. End it, with $(PROVIDER=aws remote_cred_names) in the command's environment:" \
      "  metacomputer host remove $h" >&2
    return 0
  fi
  if ! remote_can_ask_for aws; then
    printf '%s\n' "metacomputer: the EC2 Mac host $h keeps no VM of yours now, but Amazon EC2's credentials aren't in this command's" \
      "environment, so it wasn't ended: it keeps running, and its dedicated host keeps billing. End it with them:" \
      "metacomputer host remove $h" >&2
    return 0
  fi
  say "that was the last VM on the EC2 Mac host $h: ending it there (its dedicated host is released once its 24 hours are over)"
  PROVIDER=aws remote_py mac-host end --provider aws --host "$h" >/dev/null \
    || printf '%s\n' "metacomputer: the EC2 Mac host $h wasn't ended (above): metacomputer host remove $h tries again" >&2
}
