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
  a="$("$PY" -c 'import sys; sys.path.insert(0, sys.argv[1]); import cloud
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
