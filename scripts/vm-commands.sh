#!/bin/bash
# `metacomputer vm list | create | delete`, `list` and `default`: metacomputer's VMs on this Mac, a VM of its own in
# one command, deleting one safely, and the default computer. Sourced by bin/metacomputer (its functions and the
# settings scripts/lib.sh loaded are in scope); macOS /bin/bash 3.2. Settings: one file per VM, config/vms/NAME.env,
# and config/default-vm naming the default (scripts/lib.sh, "which VM").
if [ "${BASH_SOURCE[0]}" = "$0" ]; then    # run on its own: it's sourced, and does nothing (exit 2; -h: this line)
  case "$*" in -h|--help) echo "scripts/vm-commands.sh: sourced by bin/metacomputer (metacomputer vm ...), never run"; exit 0 ;; esac
  echo "scripts/vm-commands.sh: sourced by bin/metacomputer (metacomputer vm ...); nothing was run" >&2; exit 2
fi

# Settings that are the Mac's choices rather than one VM's: `vm create` copies the ones these settings set
# differently from config/defaults.env into the new VM's file (it doesn't read config/local.env later on).
# Never copied: what makes a VM itself (names, ports, keys, folders, vault), its storage (VOLUMES, REFDISKS: a
# volume is read-write in one VM at a time), its live-view password store (a password command would be shared),
# recordings and the skill's defaults.
VM_COPY_KEYS="LUME VM_CPU VM_MEMORY VM_DISK_BYTES VM_DISPLAY BROWSERS EXTRA_PACKAGES BROWSER_EXTENSIONS VIRTUAL_AUDIO
SHARE_CLIPBOARD SHARE_AUDIO SHARE_ROSETTA STORAGE_DIR ACTION_LOG ACTION_LOG_TEXT ACTION_LOG_KEY SSH_AUTH SSH_CERT_TTL
SSH_CA_KEY DRIVER_MODE DRIVER_PROFILE DRIVER_ORIGINS DRIVER_MANIFEST DRIVER_EXPIRES DRIVER_IDLE VM_SHELL SHELL_LOG
MCP_HUB COORD_GUARD KEY_GUARD REPLAY_GUARD VIEW_REMEMBER INTERACTIVE_PROMPTS $MC_PROVIDER_COPY_KEYS"
# Of those, what works only for a VM on this Mac: left out for a computer elsewhere, and said. (SSH certificates name
# this Mac's gateway address: scripts/lib.sh mc_load_settings refuses SSH_AUTH=cert for a computer elsewhere.)
VM_HERE_KEYS="SSH_AUTH SSH_CERT_TTL SSH_CA_KEY"

# A value option is given once: a second one is a usage error (nothing a command doesn't use is let through).
vc_once() { # OPTION: dies when OPTION was given already in this command (VC_SEEN)
  case " ${VC_SEEN:-} " in *" $1 "*) die "${1%%=*} given twice (one value, please)" ;; esac
  VC_SEEN="${VC_SEEN:-} $1"
}
do_vm() { # list [--on PLACE] [--json] | create NAME ... | delete NAME ... | move NAME --storage LOC ...
  local sub="${1:-list}"; [ $# -gt 0 ] && shift
  case "$sub" in
    list)   vm_list "$@" ;;
    create) vm_create "$@" ;;
    delete) vm_delete "$@" ;;
    move)   vm_move "$@" ;;
    help|-h|--help) sed -n '/^#   --vm NAME/,/^#   start /p' "$SELF" | sed '$d' | sed 's/^# \{0,1\}//' ;;
    *) die "usage: metacomputer vm list [--on PLACE] [--json] | create NAME [--ssh-port P --vnc-port P] [--storage LOC] [--no-build] [--yes] | move NAME --storage LOC [--confirm NAME] [--dry-run] [--finish | --undo] | create NAME --on server --host ADDRESS --user ACCOUNT [--port P] | create NAME --on oci|hetzner|digitalocean|vultr [--size SIZE] [--region REGION] [--egress internet|off] | create NAME --on sprites --org ORG [--sprite SPRITE] [--egress internet|off] | delete NAME [--confirm NAME] [--force] [--delete-vault] [--delete-volumes] [--checked-provider] [--forget]" ;;
  esac
}

# NAME CONFIG LABEL: one JSON line for the settings NAME / CONFIG select, resolved as every command resolves them
# (in a subshell: this command's own settings stay as they are), or the reason they're refused.
vm_settings_row() {
  ( if mc_load_settings "$1" "$2" >/dev/null 2>&1; then
      # A computer elsewhere (PLACE): whether its SSH answers now (a few seconds at most; its provider isn't asked,
      # except one whose own API says asleep or awake without waking it: its transport's probe).
      local rstate=""
      if [ "${PLACE:-local}" != local ]; then
        mc_t_where
        # (a VM on a Mac host you control: its host's agent says, within a few seconds: lib/hostkit/computer.py probe)
        rstate="$("$PY" "$LAB_ROOT/lib/remote.py" probe --vm "$VM_NAME" --run-dir "${RUN_DIR:-$LAB_ROOT/.run-vms/$VM_NAME}" \
                   "${MC_T_WHERE[@]}" --timeout 2 2>/dev/null || echo unknown)"
        grep -q "^mcomp-$VM_NAME " "$SSH_DIR/known_hosts" 2>/dev/null || rstate="not set up"
      fi
      "$PY" -I -c 'import json, sys
k = ["file", "kind", "vm", "baseline", "ssh_port", "vnc_port", "vault", "spool", "volumes", "ssh_dir", "run_dir", "log_dir",
     "place", "remote_state", "provider", "guest", "storage"]
print(json.dumps(dict(zip(k, sys.argv[1:]), ok=True)))' \
        "$MC_SETTINGS_LABEL" "$MC_SETTINGS_KIND" "$VM_NAME" "$BASELINE_NAME" "$SSH_PORT" "$VNC_PORT" "$(mc_vault_dir)" \
        "${EVENTS_SPOOL:-}" "${VOLUMES:-}" "$SSH_DIR" "${RUN_DIR:-$LAB_ROOT/.run}" "${LOG_DIR:-$LAB_ROOT/logs}" \
        "${PLACE:-local}" "$rstate" "${PROVIDER:-local-lume}" "${GUEST:-$MC_GUEST_DEFAULT}" "${VM_STORAGE:-}"
    else
      # Refused, but still a VM's settings: its names and folders as the file says them (unchecked) go in the row,
      # so nothing that's that VM's can be deleted with another; `vm delete` refuses folders it can't know.
      local refusal="$MC_REFUSAL"
      { if [ -n "${4:-}" ] && [ -f "$MC_VMS_DIR/$4.env" ]; then mc_identity_records raw vm "$4"
        elif [ -n "$2" ]; then mc_identity_records raw file "$2"
        else mc_identity_records raw main; fi; } \
        | "$PY" "$LAB_ROOT/lib/vms.py" error-row --file "$3" --vm "${4:-}" --error "$refusal"
    fi )
}
# Every settings file of this checkout, one JSON line each: config/local.env (or the defaults), config/vms/*.env,
# and the MCOMP_CONFIG file this command was given when it's another one.
vm_all_settings() {
  local n
  if [ -f "$MC_MAIN_CONFIG" ]; then vm_settings_row "" "" config/local.env
  else vm_settings_row "$MC_DEFAULT_VM" "" "the defaults (no config/local.env)" "$MC_DEFAULT_VM"; fi
  for n in $(mc_vm_files); do vm_settings_row "$n" "" "config/vms/$n.env" "$n"; done
  if [ "${MC_SETTINGS_KIND:-}" = config ]; then vm_settings_row "" "$LOCAL_CONFIG" "$MC_SETTINGS_LABEL"; fi
}

# `metacomputer list` and `vm list` (the same): every VM, what it runs (lib/guestkit/about.py: its build's record, no VM
# asked), where it is (lib/placement.py), the one these settings act on (*), the default computer and each OS's.
vm_list() { # [--on PLACE] [--os OS] [--json]
  local json=() on=() os=() a g tmp rc=0 sel="$VM_NAME" def="" problem="${MC_DEFAULT_PROBLEM:-}" osdef=()
  local usage="usage: metacomputer list [--on PLACE] [--os OS] [--json]   (or: metacomputer vm list ...)"
  sa_check metacomputer "${usage#usage: }" 0 0 "--json" "--on= --os=" "$@" || return 0   # (-h/--help: bin/metacomputer's)
  while [ $# -gt 0 ]; do
    case "$1" in
      --json) json=(--json) ;;
      --on) vc_once --on; [ $# -ge 2 ] && [ -n "$2" ] || die "--on needs a place: local (this Mac) or cloud ($usage)"; on=(--on "$2"); shift ;;
      --on=*) vc_once --on; [ -n "${1#--on=}" ] || die "--on needs a place: local (this Mac) or cloud ($usage)"; on=(--on "${1#--on=}") ;;
      --os) vc_once --os; [ $# -ge 2 ] && [ -n "$2" ] || die "--os needs an operating system: ${MC_GUESTS// / or } ($usage)"; os=(--os "$2"); shift ;;
      --os=*) vc_once --os; [ -n "${1#--os=}" ] || die "--os needs an operating system: ${MC_GUESTS// / or } ($usage)"; os=(--os "${1#--os=}") ;;
      *) die "$usage" ;;
    esac
    shift
  done
  # Each OS's own default (config/default-vm-OS): its name, or why it can't be read (a listing reports it).
  for g in $MC_GUESTS; do
    if mc_read_default_os "$g"; then [ -z "$MC_OS_DEFAULT_PTR" ] || osdef+=(--os-default "$g=$MC_OS_DEFAULT_PTR")
    else osdef+=(--os-default-problem "$g=$MC_REFUSAL"); fi
  done
  # With --os: which computer `--os OS` acts on now (scripts/lib.sh mc_os_pick, the resolver's own), or why none.
  if [ ${#os[@]} -gt 0 ]; then
    g="$(printf '%s' "${os[1]}" | LC_ALL=C tr '[:upper:]' '[:lower:]')"
    case " $MC_GUESTS " in *" $g "*)
      if MC_ON_ARG="${on[1]:-}" mc_os_pick "$g" "${MC_ENV_NODEF:-}"; then osdef+=(--os-pick "$MC_OS_PICK" --os-pick-how "$MC_OS_HOW")
      else osdef+=(--os-pick-problem "$MC_REFUSAL"); fi ;;
    esac
  fi
  tmp="$(mktemp -d "${TMPDIR:-/tmp}/mcomp-vms.XXXXXX")" || die "couldn't make a temporary folder"
  vm_all_settings > "$tmp/settings.jsonl"
  local runner=(--runner-failed) dstore="" locs=() l ln lp
  if command -v "$LUME" >/dev/null 2>&1 && "$LUME" ls --format json > "$tmp/runner.json" 2>/dev/null; then runner=(--runner "$tmp/runner.json"); fi
  # The runner's storage locations (its config get): its default one, so the listing shows where a VM is kept when it
  # isn't there, and each one's folder, so a VM whose VM_STORAGE drive isn't connected says so rather than "not built".
  if [ "${runner[0]}" = --runner ]; then
    while IFS= read -r l; do
      ln="${l%%$'\t'*}"; lp="${l#*$'\t'}"; [ "${lp%%$'\t'*}" != default ] || dstore="$ln"; lp="${lp#*$'\t'}"
      case "$lp" in "~") lp="$MC_SYS_HOME" ;; "~/"*) lp="$MC_SYS_HOME/${lp#\~/}" ;; esac
      case "$ln" in ''|-*|*[!A-Za-z0-9_-]*) ;; *) locs+=(--location "$ln=$lp") ;; esac
    done < <("$LUME" config get </dev/null 2>/dev/null | mc_lume_locations)
    case "$dstore" in -*|*[!A-Za-z0-9_-]*) dstore="" ;; esac
  fi
  # With no settings file and no --vm, nothing is chosen when there's more than one VM to choose from; nor when the
  # default computer (config/default-vm) doesn't resolve (scripts/lib.sh loaded the main VM's settings for this
  # listing only).
  if [ "${MC_IMPLICIT:-0}" = 1 ]; then
    if [ -n "$(mc_vm_files)" ] || [ "${runner[0]}" = --runner-failed ] || [ -n "$(vm_working_names "$VM_NAME" 2>/dev/null)" ]; then sel=""; fi
  fi
  [ -z "$problem" ] || sel=""
  # The default computer as stored: the VM config/default-vm names, else the main VM when a command that names no VM
  # would act on it. Read here whatever chose this command's VM (--vm, MCOMP_VM, MCOMP_CONFIG, MCOMP_NO_DEFAULT_VM
  # choose the selection, *, not the default); what overrode it is listed too.
  if [ -n "$problem" ]; then
    def="${MC_DEFAULT_PTR:-}"      # the name it holds, if it holds one: reported with why it doesn't resolve
  elif [ "${MC_FROM_DEFAULT:-0}" = 1 ]; then
    def="$VM_NAME"
  elif ! mc_read_default; then
    problem="$MC_REFUSAL"
  elif [ -n "$MC_DEFAULT_PTR" ]; then
    def="$MC_DEFAULT_PTR"
  elif [ -f "$MC_MAIN_CONFIG" ] || { [ -z "$(mc_vm_files)" ] && [ "${runner[0]}" != --runner-failed ] \
       && [ -z "$(vm_working_names "$MC_DEFAULT_VM" 2>/dev/null)" ]; }; then
    def="$(mc_main_identity | head -1)"
  fi
  [ -z "$problem" ] || problem="$problem; metacomputer default NAME chooses another"
  local ovr=""
  if [ -n "${MC_VM_SAID:-}" ]; then ovr="--vm $MC_VM_SAID"
  elif [ -n "${MC_ENV_VM:-}" ]; then ovr="MCOMP_VM=$MC_ENV_VM"
  elif [ -n "${MC_ENV_CONFIG:-}" ]; then ovr="MCOMP_CONFIG=$(mc_tilde "$MC_ENV_CONFIG")"
  elif [ -n "${MC_ENV_NODEF:-}" ] && { [ -n "${MC_DEFAULT_PTR:-}" ] || [ -n "$problem" ]; }; then ovr="MCOMP_NO_DEFAULT_VM=$MC_ENV_NODEF"
  fi
  "$PY" "$LAB_ROOT/lib/vms.py" list --settings "$tmp/settings.jsonl" "${runner[@]}" --selected "$sel" --default "$def" \
    --default-problem "$problem" --overridden-by "$ovr" --default-storage "$dstore" ${locs[@]+"${locs[@]}"} \
    ${on[@]+"${on[@]}"} ${os[@]+"${os[@]}"} \
    ${osdef[@]+"${osdef[@]}"} ${json[@]+"${json[@]}"} || rc=$?
  "$LAB_ROOT/scripts/safe-rmtree.sh" --quiet "$tmp"
  return $rc
}

# `metacomputer default [NAME] [--json]`: the default computer, the one a command acts on when no VM is named
# (config/default-vm; scripts/lib.sh reads it as --vm NAME). Without NAME: which it is and where its settings are.
# With NAME: NAME must resolve to settings exactly as --vm NAME would (config/vms/NAME.env, checked like every load;
# or the main VM's own name, which removes config/default-vm: config/local.env's VM again, as before there was one).
# The pointer is written in one step: a temporary file in config/, renamed over it. Only that file changes: no VM
# is started, stopped or changed, and a hub or session already running keeps the VM it started with.
vm_default() { # [NAME] [--json] | --os OS [NAME | --clear] [--json]
  local name="" json=0 a info kind label os="" os_given=0 clear=0 usage="usage: metacomputer default [NAME] [--json] | default --os OS [NAME | --clear] [--json]"
  sa_check metacomputer "${usage#usage: }" 0 1 "--json --clear" "--os=" "$@" || return 0
  while [ $# -gt 0 ]; do
    case "$1" in
      --json) json=1 ;;
      --clear) clear=1 ;;
      --os) [ $# -ge 2 ] || die "$usage"; os="$2"; os_given=1; shift ;;
      --os=*) os="${1#--os=}"; os_given=1 ;;
      -*) die "$usage" ;;
      *) [ -z "$name" ] || die "one computer, please (got '$name' and '$1'); $usage"; name="$1" ;;
    esac
    shift
  done
  # --os given with no value (--os= or --os "") is refused here: never taken for the plain default, which would change
  # config/default-vm.
  [ "$os_given" = 0 ] || [ -n "$os" ] || die "--os needs an operating system: ${MC_GUESTS// / or }; config/default-vm and config/default-vm-OS were left as they were ($usage)"
  if [ "$os_given" = 1 ]; then vm_default_os "$os" "$name" "$clear" "$json"; return; fi
  [ "$clear" = 0 ] || die "--clear is for an OS's default (metacomputer default --os OS --clear); your default computer changes with metacomputer default NAME"
  if [ -z "$name" ]; then vm_default_show "$json"; return; fi
  mc_valid_vm_name "$name" || die "'$name' isn't a VM name (letters, digits, '.', '-' and '_'); config/default-vm was left as it was"
  # NAME's lock, the one a build, vm delete, reset, restore and start of it hold, from the check below to the write:
  # NAME can't be deleted or replaced in between (vm delete reads config/default-vm under the same lock, so it either
  # sees NAME as the default and refuses without --force, or has deleted it before this check refuses it).
  local rc=0
  lock_hold "$(vm_lock_name "$name")" "${MCOMP_LOCK_WAIT:-10}" "metacomputer default $name" || rc=$?
  case "$rc" in
    0) ;;
    1) die "the VM $name is being built, deleted or changed ($LOCK_OWNER); config/default-vm was left as it was. Run this again when it's done" ;;
    *) die "couldn't make the private lock folder (MCOMP_LOCK_DIR, or the per-user temporary folder); config/default-vm was left as it was" ;;
  esac
  # The settings NAME resolves to, as every command would load them for --vm NAME (in a subshell: only a check).
  info="$(mc_load_settings "$name" "" >/dev/null 2>&1 || { printf '%s' "$MC_REFUSAL"; exit 1; }
          mc_guest_ok "${GUEST:-$MC_GUEST_DEFAULT}" "$MC_SETTINGS_KIND" "${PLACE:-local}" "$MC_SETTINGS_LABEL" "${PROVIDER:-}" \
            || { printf '%s' "$MC_REFUSAL"; exit 1; }
          printf '%s\n%s\n%s' "$MC_SETTINGS_KIND" "${PLACE:-local}" "$MC_SETTINGS_LABEL")" \
    || die "$name can't be your default computer: $info. config/default-vm was left as it was"
  kind="${info%%$'\n'*}"; info="${info#*$'\n'}"; MC_DEFAULT_PLACE="${info%%$'\n'*}"; label="${info#*$'\n'}"
  local had="" ok=1
  mc_read_default 2>/dev/null && had="$MC_DEFAULT_PTR" || ok=0
  case "$kind" in
    vm)
      if [ "$ok" = 1 ] && [ "$had" = "$name" ]; then
        vm_default_said "$json" "$name" "$label" "already your default computer" unchanged config/default-vm
        return 0
      fi
      vm_default_write "$name"
      vm_default_said "$json" "$name" "$label" "now your default computer: commands that name no VM act on it" set config/default-vm ;;
    local|defaults)
      # The main VM: no pointer at all, so a command that names no VM reads config/local.env as before. Only the
      # reader's "no file" counts as none (a lookup that failed may hide one): anything else is removed below.
      if [ "$ok" = 1 ] && [ -z "$had" ]; then
        vm_default_said "$json" "$name" "$label" "already your default computer (the main VM)" unchanged ""
        return 0
      fi
      [ ! -d "$MC_DEFAULT_FILE" ] || [ -L "$MC_DEFAULT_FILE" ] || die "config/default-vm is a folder, not the file metacomputer writes; nothing was changed (look at it, then remove it yourself)"
      rm -f "$MC_DEFAULT_FILE" || die "couldn't remove config/default-vm; nothing was changed"
      if vm_main_is_default; then
        vm_default_said "$json" "$name" "$label" "now your default computer again (the main VM): config/default-vm removed" removed ""
      else
        vm_default_said "$json" "$name" "$label" "the main VM; config/default-vm removed, so commands that name no VM act as before: here, with no config/local.env and more than one VM, they refuse until you name one (--vm NAME) or choose a default" removed ""
      fi ;;
    *) die "$name can't be your default computer: its settings are $label, not config/vms/$name.env or the main VM's; config/default-vm was left as it was" ;;
  esac
}
vm_default_write() { # NAME [FILE]: config/default-vm (or FILE, an OS's: config/default-vm-OS) holds NAME, written whole
  # (a rename over the old one)
  local tmp f="${2:-$MC_DEFAULT_FILE}" shown
  shown="config/$(basename "$f")"
  [ ! -d "$f" ] || [ -L "$f" ] || die "$shown is a folder, not the file metacomputer writes; nothing was changed (look at it, then remove it yourself)"
  tmp="$(mktemp "$LAB_ROOT/config/.default-vm.XXXXXX" 2>/dev/null)" || die "couldn't write $shown (no temporary file in config/); it was left as it was"
  if printf '%s\n' "$1" > "$tmp" && "$PY" -I -c 'import os, sys; os.replace(sys.argv[1], sys.argv[2])' "$tmp" "$f"; then
    return 0
  fi
  rm -f "$tmp"
  die "couldn't write $shown; it was left as it was"
}
# `metacomputer default --os OS [NAME | --clear] [--json]`: your default computer of that OS, the one --os OS acts on
# (config/default-vm-OS; scripts/lib.sh reads it as the first choice for --os OS). With NAME: NAME must resolve to
# settings exactly as --vm NAME would, and run OS; written in one step under NAME's lock, as `default NAME` is.
# --clear removes it (then --os OS acts on your default computer when it runs OS, else on the one computer that does).
# Without either: which it is, or what --os OS would choose now and why. Only that file changes: no VM does.
vm_default_os() { # OS NAME CLEAR(0|1) JSON(0|1)
  local os name="$2" clear="$3" json="$4" file label info kind place slabel guest rc=0 had="" ok=1
  os="$(printf '%s' "$1" | LC_ALL=C tr '[:upper:]' '[:lower:]')"
  case " $MC_GUESTS " in *" $os "*) ;; *) die "--os takes an operating system: ${MC_GUESTS// / or }, not '$1'" ;; esac
  file="$MC_DEFAULT_FILE-$os"; label="$(mc_gs "$os" label)"
  if [ "$clear" = 1 ]; then
    [ -z "$name" ] || die "--clear takes no computer's name ($usage)"
    if [ -e "$file" ] || [ -L "$file" ]; then
      [ ! -d "$file" ] || [ -L "$file" ] || die "config/default-vm-$os is a folder, not the file metacomputer writes; nothing was changed (look at it, then remove it yourself)"
      rm -f "$file" || die "couldn't remove config/default-vm-$os; nothing was changed"
      vm_default_os_said "$json" "$os" "" "" removed "You have no default $label computer now (config/default-vm-$os removed): --os $os acts on your default computer when it runs $label, else on the one $label computer"
    else
      vm_default_os_said "$json" "$os" "" "" unchanged "You have no default $label computer (no config/default-vm-$os); nothing was changed"
    fi
    return 0
  fi
  if [ -z "$name" ]; then vm_default_os_show "$os" "$json"; return; fi
  mc_valid_vm_name "$name" || die "'$name' isn't a VM name (letters, digits, '.', '-' and '_'); config/default-vm-$os was left as it was"
  # NAME's lock from the check to the write, as for `default NAME`.
  lock_hold "$(vm_lock_name "$name")" "${MCOMP_LOCK_WAIT:-10}" "metacomputer default --os $os $name" || rc=$?
  case "$rc" in
    0) ;;
    1) die "the VM $name is being built, deleted or changed ($LOCK_OWNER); config/default-vm-$os was left as it was. Run this again when it's done" ;;
    *) die "couldn't make the private lock folder (MCOMP_LOCK_DIR, or the per-user temporary folder); config/default-vm-$os was left as it was" ;;
  esac
  info="$(mc_load_settings "$name" "" >/dev/null 2>&1 || { printf '%s' "$MC_REFUSAL"; exit 1; }
          mc_guest_ok "${GUEST:-$MC_GUEST_DEFAULT}" "$MC_SETTINGS_KIND" "${PLACE:-local}" "$MC_SETTINGS_LABEL" "${PROVIDER:-}" \
            || { printf '%s' "$MC_REFUSAL"; exit 1; }
          printf '%s\n%s\n%s\n%s' "$MC_SETTINGS_KIND" "${PLACE:-local}" "${GUEST:-$MC_GUEST_DEFAULT}" "$MC_SETTINGS_LABEL")" \
    || die "$name can't be your default $label computer: $info. config/default-vm-$os was left as it was"
  kind="$(printf '%s\n' "$info" | sed -n 1p)"; place="$(printf '%s\n' "$info" | sed -n 2p)"
  guest="$(printf '%s\n' "$info" | sed -n 3p)"; slabel="$(printf '%s\n' "$info" | sed -n '4,$p')"
  case "$kind" in vm|local|defaults) ;; *)
    die "$name can't be your default $label computer: its settings are $slabel, not config/vms/$name.env or the main VM's; config/default-vm-$os was left as it was" ;; esac
  if [ "$guest" != "$os" ]; then
    die "$name runs $(mc_gs "$guest" label 2>/dev/null || printf '%s' "$guest"), not $label, so it can't be your default $label computer ($(vm_os_listing)); config/default-vm-$os was left as it was"
  fi
  mc_read_default_os "$os" 2>/dev/null && had="$MC_OS_DEFAULT_PTR" || ok=0
  MC_DEFAULT_PLACE="$place"
  if [ "$ok" = 1 ] && [ "$had" = "$name" ]; then
    vm_default_os_said "$json" "$os" "$name" "$slabel" unchanged "already your default $label computer"
    return 0
  fi
  vm_default_write "$name" "$file"
  vm_default_os_said "$json" "$os" "$name" "$slabel" set "now your default $label computer: --os $os acts on it"
}
vm_default_os_said() { # JSON OS NAME LABEL CHANGE WORDS
  local where=""
  if [ -n "$3" ]; then
    where="$("$PY" -I -c 'import sys; sys.path.insert(0, sys.argv[1]); import placement; print(placement.label(sys.argv[2]))' \
             "$LAB_ROOT/lib" "${MC_DEFAULT_PLACE:-local}" 2>/dev/null)" || where="this Mac"
  fi
  if [ "$1" = 1 ]; then
    "$PY" -I -c 'import json, sys
os_, n, label, change, place, where, words = sys.argv[1:8]
print(json.dumps({"os": os_, "default": n or None, "place": place if n else None, "where": where or None,
                  "settings": label or None, "pointer": ("config/default-vm-" + os_) if n else None, "change": change,
                  "message": words, "ok": True}))' "$2" "$3" "$4" "$5" "${MC_DEFAULT_PLACE:-local}" "$where" "$6"
  elif [ -n "$3" ]; then
    printf '%s\n' "$3 ($where, $4) is $6."
  else
    printf '%s\n' "$6."
  fi
}
# Every computer here with what it runs, for a refusal: "NAME (LABEL VERSION), ..." (lib/guestkit/about.py).
vm_os_listing() {
  local tmp out
  tmp="$(mktemp "${TMPDIR:-/tmp}/mcomp-vms.XXXXXX")" || { printf 'metacomputer list --os shows them'; return 0; }
  vm_all_settings > "$tmp" 2>/dev/null
  out="$("$PY" -I -c 'import json, sys
sys.path.insert(0, sys.argv[2])
from guestkit import about, registry
rows = []
for line in open(sys.argv[1]):
    try: r = json.loads(line)
    except ValueError: continue
    if not r.get("ok") or not r.get("vm"): continue
    g = r.get("guest") or registry.DEFAULT
    w = about.words(about.of(g, r.get("run_dir"), r.get("place"))) if g in registry.GUESTS else "GUEST=" + g
    rows.append(r["vm"] + " (" + w + ")")
print("the computers: " + (", ".join(sorted(rows)) or "none"))' "$tmp" "$LAB_ROOT/lib" 2>/dev/null)" || out="metacomputer list --os shows them"
  rm -f "$tmp"
  printf '%s' "$out"
}
vm_default_os_show() { # OS JSON
  local os="$1" json="$2" label name="" slabel="" err="" pointer="" pick="" how="" place=local info words nopick=""
  label="$(mc_gs "$os" label)"
  if ! mc_read_default_os "$os"; then
    err="$MC_REFUSAL"
  elif [ -n "$MC_OS_DEFAULT_PTR" ]; then
    name="$MC_OS_DEFAULT_PTR"; pointer="config/default-vm-$os"
    info="$(mc_load_settings "$name" "" >/dev/null 2>&1 || { printf '%s' "$MC_REFUSAL"; exit 1; }
            mc_guest_ok "${GUEST:-$MC_GUEST_DEFAULT}" "$MC_SETTINGS_KIND" "${PLACE:-local}" "$MC_SETTINGS_LABEL" "${PROVIDER:-}" \
              || { printf '%s' "$MC_REFUSAL"; exit 1; }
            printf '%s\n%s\n%s' "${PLACE:-local}" "${GUEST:-$MC_GUEST_DEFAULT}" "$MC_SETTINGS_LABEL")" \
      || err="config/default-vm-$os makes $name your default $label computer, but: $info"
    if [ -z "$err" ]; then
      place="$(printf '%s\n' "$info" | sed -n 1p)"; slabel="$(printf '%s\n' "$info" | sed -n '3,$p')"
      [ "$(printf '%s\n' "$info" | sed -n 2p)" = "$os" ] \
        || err="config/default-vm-$os makes $name your default $label computer, but it runs $(mc_gs "$(printf '%s\n' "$info" | sed -n 2p)" label 2>/dev/null || echo another system)"
    fi
  elif mc_os_pick "$os" "${MC_ENV_NODEF:-}"; then
    pick="$MC_OS_PICK"; how="$MC_OS_HOW"
  else
    err="$MC_REFUSAL"; nopick=1      # no default of its own, and --os can't choose one
  fi
  case "$how" in
    default) words="your default computer, which runs $label" ;;
    only) words="the one $label computer here" ;;
    *) words="" ;;
  esac
  if [ "$json" = 1 ]; then
    "$PY" -I -c 'import json, sys
sys.path.insert(0, sys.argv[10])
import placement
os_, n, label, pointer, err, pick, how, place, words = sys.argv[1:10]
print(json.dumps({"os": os_, "default": n or None, "pointer": pointer or None, "settings": label or None,
                  "place": place if n and not err else None, "where": placement.label(place) if n and not err else None,
                  "chosen": (n or pick or None) if not err else None, "how": ("os-default" if n else how) or None,
                  "ok": not err, "error": err or None, "message": words or None}))' \
      "$os" "$name" "$slabel" "$pointer" "$err" "$pick" "$how" "$place" "$words" "$LAB_ROOT/lib"
    [ -z "$err" ]; return
  fi
  if [ -n "$nopick" ]; then
    printf '%s\n' "You have no default $label computer (config/default-vm-$os), and --os $os can't choose one: $err." >&2
    return 1
  fi
  if [ -n "$err" ]; then
    printf '%s\n' "metacomputer: $err." "--os $os refuses until it's fixed (it never falls back to another computer): metacomputer default --os $os NAME chooses one (metacomputer list --os $os shows them)." >&2
    return 1
  fi
  if [ -n "$name" ]; then
    local where; where="$("$PY" -I -c 'import sys; sys.path.insert(0, sys.argv[1]); import placement; print(placement.label(sys.argv[2]))' "$LAB_ROOT/lib" "$place")"
    printf '%s\n' "$name ($where, $slabel) is your default $label computer (config/default-vm-$os): --os $os acts on it."
  else
    printf '%s\n' "You have no default $label computer (config/default-vm-$os), so --os $os acts on $pick, $words. metacomputer default --os $os NAME chooses one."
  fi
  return 0
}
vm_default_said() { # JSON NAME LABEL WORDS CHANGE(set|unchanged|removed) POINTER; where it is: MC_DEFAULT_PLACE (mac
  # unless its settings say another place: a computer elsewhere)
  local where
  where="$("$PY" -I -c 'import sys; sys.path.insert(0, sys.argv[1]); import placement; print(placement.label(sys.argv[2]))' \
           "$LAB_ROOT/lib" "${MC_DEFAULT_PLACE:-local}" 2>/dev/null)" || where="this Mac"
  if [ "$1" = 1 ]; then
    "$PY" -I -c 'import json, sys
n, label, change, pointer, place, where = sys.argv[1:7]
print(json.dumps({"default": n, "place": place, "where": where, "settings": label, "pointer": pointer or None,
                  "change": change, "ok": True}))' "$2" "$3" "$5" "$6" "${MC_DEFAULT_PLACE:-local}" "${where:-this Mac}"
  else
    printf '%s\n' "$2 (${where:-this Mac}, $3) is $4."
  fi
}
# Whether a command that names no VM acts on the main VM when there's no config/default-vm: always with
# config/local.env; without it, only where vm_target_check lets it (no config/vms/ files, and no other VM in the
# runner, or no runner yet).
vm_main_is_default() {
  local names
  [ -f "$MC_MAIN_CONFIG" ] && return 0
  [ -z "$(mc_vm_files)" ] || return 1
  command -v "$LUME" >/dev/null 2>&1 || return 0
  names="$(vm_working_names "$MC_DEFAULT_VM")" || return 1
  [ -z "$names" ]
}
# Which computer is the default, and where its settings are; refused (exit 1) when config/default-vm doesn't resolve,
# or when there's none (no config/local.env, and more than one VM to choose from).
vm_default_show() { # JSON
  local name="" label="" pointer="" err="" env="" place=local
  if ! mc_read_default; then
    err="$MC_REFUSAL"
  elif [ -n "$MC_DEFAULT_PTR" ]; then
    name="$MC_DEFAULT_PTR"; pointer="config/default-vm"
    label="$(mc_load_settings "$name" "" >/dev/null 2>&1 || { printf '%s' "$MC_REFUSAL"; exit 1; }; printf '%s\n%s' "$MC_SETTINGS_LABEL" "${PLACE:-local}")" \
      || { err="config/default-vm makes $name your default computer, but: $label"; label=""; }
    [ -n "$err" ] || { place="$(printf '%s\n' "$label" | tail -1)"; label="$(printf '%s\n' "$label" | head -1)"; }
  elif vm_main_is_default; then
    name="$(mc_main_identity | head -1)"
    label="$(mc_load_settings "$name" "" >/dev/null 2>&1 || { printf '%s' "$MC_REFUSAL"; exit 1; }; printf '%s' "$MC_SETTINGS_LABEL")" \
      || { err="the main VM, $name, doesn't resolve: $label"; label=""; }
  else
    err="there's no default computer here: this checkout has no config/local.env and more than one VM to choose from"
  fi
  # A VM chosen in this shell's environment wins over the default for commands run here: say so.
  [ -z "${MC_ENV_NODEF:-}" ] || [ -z "$pointer" ] || env="MCOMP_NO_DEFAULT_VM=$MC_ENV_NODEF"
  [ -z "${MC_ENV_CONFIG:-}" ] || env="MCOMP_CONFIG=$(mc_tilde "$MC_ENV_CONFIG")"
  [ -z "${MC_ENV_VM:-}" ] || env="MCOMP_VM=$MC_ENV_VM"
  if [ "$1" = 1 ]; then
    "$PY" -I -c 'import json, sys
sys.path.insert(0, sys.argv[7])
import placement
n, label, pointer, err, env, place = sys.argv[1:7]
print(json.dumps({"default": n or None, "place": place if n and not err else None,
                  "where": placement.label(place) if n and not err else None,
                  "settings": label or None, "pointer": pointer or None, "ok": not err, "error": err or None,
                  "overridden_by": env or None}))' "$name" "$label" "$pointer" "$err" "$env" "$place" "$LAB_ROOT/lib"
    [ -z "$err" ]; return
  fi
  if [ -n "$err" ]; then
    printf '%s\n' "metacomputer: $err." "Commands that name no VM refuse until it's fixed (it never falls back to another VM): metacomputer default NAME chooses one (metacomputer list shows them; metacomputer default $(mc_main_identity | head -1) goes back to the main VM)." >&2
    return 1
  fi
  local where; where="$("$PY" -I -c 'import sys; sys.path.insert(0, sys.argv[1]); import placement; print(placement.label(sys.argv[2]))' "$LAB_ROOT/lib" "$place")"
  if [ -n "$pointer" ]; then
    # This Mac's place is local (mac, its former name, too): only a computer elsewhere gets "not this Mac".
    local away=""
    case "$place" in local|mac|"") ;; *) away=", on $where's hardware, not this Mac" ;; esac
    printf '%s\n' "$name ($where, $label) is your default computer (config/default-vm): commands that name no VM act on it$away."
  else
    printf '%s\n' "$name ($where, $label) is your default computer: the main VM, as there's no config/default-vm."
  fi
  case "$env" in
    '') ;;
    MCOMP_NO_DEFAULT_VM=*) printf '%s\n' "In this shell, $env leaves it out: commands here act on the main VM (unset it to use the default)." ;;
    *) printf '%s\n' "In this shell, $env chooses the VM instead (unset it to use the default)." ;;
  esac
  return 0
}

vm_port_in_use() { lsof -nP -iTCP:"$1" -sTCP:LISTEN >/dev/null 2>&1; }

# vm_create's checks of what must be free (its variables): the new name in no settings here and not the runner's, the
# ports, the vault's path, the OK to build. Under its lock on choosing ports and writing settings (descriptor 9); for a
# VM on a Mac host a provider picks or makes for it (mh), once before that (nothing is sent until they pass) and again
# after (what changed meanwhile).
vm_create_free() {
  [ ! -e "$f" ] || die "config/vms/$name.env exists already: that VM's settings (metacomputer --vm $name ..., or vm delete $name)"
  rows="$(vm_all_settings)"
  # The name must be free everywhere: this checkout's settings and the runner (a VM, or its baseline).
  printf '%s\n' "$rows" | "$PY" -I -c 'import json, sys
for line in sys.stdin:
    try: d = json.loads(line)
    except ValueError: continue
    if d.get("ok") and sys.argv[1] in (d.get("vm"), d.get("baseline")): sys.exit(1)' "$name" \
    || die "this checkout's settings already use the name $name (metacomputer vm list)"
  if [ -z "$rprov" ]; then
  command -v "$LUME" >/dev/null 2>&1 || die "the VM runner $LUME isn't installed (./install.sh installs it)"
  for v in "$name" "$name-baseline"; do
    a="$(vm_lookup "$v")" || die "couldn't list the VMs with $LUME, so it can't tell whether $v exists; nothing was done"
    [ "$a" = absent ] || die "the runner has a VM named $v already; vm create makes new VMs only (metacomputer vm list)"
  done
  fi
  # Ports: the ones given, else the first free pair from 2300 (live view = SSH + 3700, like 2277/5977). Never one
  # another VM's settings here use, or that something on this Mac listens on.
  used=" $(printf '%s\n' "$rows" | "$PY" -I -c 'import json, sys
out = []
for line in sys.stdin:
    try: d = json.loads(line)
    except ValueError: continue
    if d.get("ok"): out += [str(d.get("ssh_port")), str(d.get("vnc_port"))]
print(" ".join(out))') "
  for p in "$ssh" "$vnc"; do
    [ -z "$p" ] && continue
    [[ "$p" =~ ^[0-9]{4,5}$ ]] && [ "$p" -ge 1024 ] && [ "$p" -le 65535 ] || die "ports: 1024-65535 (got '$p')"
    case "$used" in *" $p "*) die "port $p is already another VM's here (metacomputer vm list)" ;; esac
    vm_port_in_use "$p" && die "something on this Mac listens on port $p already"
  done
  if [ -z "$ssh" ] || [ -z "$vnc" ]; then
    [ -z "$ssh$vnc" ] || die "give both --ssh-port and --vnc-port, or neither (then free ones are picked)"
    p=2300
    while [ $p -lt 3000 ]; do
      case "$used" in *" $p "*|*" $((p + 3700)) "*) ;; *)
        vm_port_in_use "$p" || vm_port_in_use "$((p + 3700))" || break ;; esac
      p=$((p + 1))
    done
    [ $p -lt 3000 ] || die "no free pair of ports from 2300; choose them with --ssh-port and --vnc-port"
    ssh="$p"; vnc="$((p + 3700))"
  fi
  [ "$ssh" != "$vnc" ] || die "--ssh-port and --vnc-port must differ"
  vault="$(mc_vm_default VAULT_DIR "$name")"
  [ $(( ${#vault} + 11 )) -le 103 ] || die "the vault's socket path would be too long for macOS ($vault/vault.sock); choose a shorter name"
  if [ "$build" = 1 ] && [ "${ASSUME_YES:-0}" != 1 ] && [ ! -t 0 ]; then
    die "building the VM needs your OK, and there's no terminal to ask on: add --yes (or --no-build to write only its settings)"
  fi
}
# vm_create's lines for a VM on the Mac host `on` (its variables), once its settings read (config/hosts/HOST.env;
# `unpicked`: its provider hasn't picked or made one yet, so there are none).
vm_create_host_lines() { # [unpicked]
  [ -n "${1:-}" ] || a="$("$PY" -I -c 'import sys; sys.path.insert(0, sys.argv[1]); from hostkit import hosts
try: hosts.read_host(sys.argv[2])
except Exception as e: print(e); sys.exit(1)' "$LAB_ROOT/lib" "$on")" || die "$a"
  rlabel="the host $on"
  rlines=("PLACE=$on" "PROVIDER=mac-host" "TRANSPORT=host" "EGRESS=internet"
          "SSH_HOST=$on" "SSH_HOST_PORT=22" "IDLE_STOP=off" "VNC_PASSWORD_STORE=file")
}
# vm_create's settings file for the new VM (its variables): who and where it is, then the Mac's choices that this
# checkout's settings make differently from the defaults. Written, then loaded as every command will load it: settings
# that are refused are removed again, and the command stops. For a VM on a Mac host a provider picks or makes for it
# (mh), tried once before that, with the provider's name for the host's: what would be refused then costs nothing.
vm_create_settings() {
  local lines
  left=""; left_here=""
  ( umask 077; mkdir -p "$MC_VMS_DIR" ) || die "couldn't make config/vms/"
  tmp="$f.tmp.$$"
  lines=("# metacomputer settings for the VM $name, made by \`metacomputer vm create\` on $(date '+%Y-%m-%d')." \
      "# Used by: metacomputer --vm $name COMMAND (or MCOMP_VM=$name). Read after config/defaults.env, on its own:" \
      "# config/local.env isn't read for this VM. Plain NAME=value lines only; anything else refuses. Its own names and ports:" \
      "VM_NAME=$name" "BASELINE_NAME=$name-baseline" "SSH_PORT=$ssh" "VNC_PORT=$vnc" \
      ${storage:+"# Where its copies are kept (the VM, baseline, checkpoints): the runner's storage location (vm move moves it):"} \
      ${storage:+"VM_STORAGE=$storage"} \
      ${rprov:+"# Where it is: a computer reached over SSH ($( [ "$rprov" = mac-host ] && echo "on a Mac host you control: docs/hosts.md" || mc_pv_docs)). SSH_PORT is kept only so no two"} \
      ${rprov:+"# computers here share a port; VNC_PORT is where its live view's $( [ "$rprov" = mac-host ] && echo relay || echo "SSH tunnel") listens on this Mac."} \
      ${rlines[@]+"${rlines[@]}"} \
      ${GS_CREATE_LINES[@]+"# Its guest ($os: guests/$os/) and what a computer of it is given:"} \
      ${GS_CREATE_LINES[@]+"${GS_CREATE_LINES[@]}"} \
      ${hosted_lines[@]+"${hosted_lines[@]}"} \
      "# Its folders are fixed by its name and can't be set here (SSH_DIR, RUN_DIR, LOG_DIR, VAULT_DIR, EVENTS_SPOOL):" \
      "#   keys $(mc_tilde "$(mc_vm_default SSH_DIR "$name")"), runtime .run-vms/$name and logs logs-vms/$name in this checkout," \
      "#   vault $(mc_tilde "$vault") (its event spool in it).")
  def="$( unset $VM_COPY_KEYS; . "$LAB_ROOT/config/defaults.env"; for k in $VM_COPY_KEYS; do eval "printf '%s=%s\n' \"\$k\" \"\${$k:-}\""; done )"
  # A guest's own lines (above) win: nothing copied here may set them again. And what its computers don't take (its
  # manifest's not_copied: what it can't run, or what its own setup decides) is left out, as is what works only for
  # a VM on this Mac when it's elsewhere (VM_HERE_KEYS); vm_create says which.
  own=" "; for v in ${GS_CREATE_LINES[@]+"${GS_CREATE_LINES[@]}"}; do own="$own${v%%=*} "; done
  nc=" $( [ -z "$os" ] || mc_gs "$os" not_copied || true ) "
  a=0
  for k in $VM_COPY_KEYS; do
    [ -z "$hosted_for" ] || [ "$k" = LUME ] || continue    # kept for a controlling Mac: its runner only
    eval "v=\${$k:-}"
    [ "$k" != LUME ] || v="${LUME_CONFIGURED:-$LUME}"   # as configured, not the lume-secure fallback
    [ "$k=$v" != "$(printf '%s\n' "$def" | grep -m1 "^$k=" || true)" ] || continue
    case "$own" in *" $k "*) continue ;; esac
    case "$nc" in *" $k "*) left="${left:+$left, }$k"; continue ;; esac
    [ -z "$rprov" ] || case " $VM_HERE_KEYS " in *" $k "*) left_here="${left_here:+$left_here, }$k"; continue ;; esac
    case "$k" in ACTION_LOG_KEY|SSH_CA_KEY|DRIVER_MANIFEST|STORAGE_DIR) [ -n "$v" ] || continue ;; esac
    [ "$a" = 1 ] || { lines+=("# Copied from $MC_SETTINGS_LABEL when this file was made (they differ from the defaults):"); a=1; }
    # A runner in your home is written as install.sh writes it ("$HOME/..."), a plain value get.sh accepts.
    case "$k=$v" in LUME="$HOME"/.local/bin/*)
      case "${v#"$HOME"/}" in *[!A-Za-z0-9._/-]*) ;; *) lines+=("LUME=\"\$HOME/${v#"$HOME"/}\""); continue ;; esac ;; esac
    lines+=("$(vm_q "$k" "$v")")
  done
  # A live-view password in the Keychain is per VM (its account is the VM's name); a password command isn't.
  [ -n "$hosted_for" ] || [ "${VNC_PASSWORD_STORE:-file}" != keychain ] || lines+=("VNC_PASSWORD_STORE=keychain")
  # In one write whose status counts for all of it (a disk that fills up halfway).
  ( printf '%s\n' "${lines[@]}" > "$tmp" ) 2>/dev/null || { rm -f "$tmp"; die "couldn't write $f (is the disk full?); no settings were made"; }
  chmod 600 "$tmp" && mv "$tmp" "$f" || { rm -f "$tmp"; die "couldn't write $f"; }
  # The new file must resolve like every other: its names, ports and folders against every VM's (scripts/lib.sh).
  a="$(mc_load_settings "$name" "" >/dev/null 2>&1 || { printf '%s' "$MC_REFUSAL"; exit 1; })" \
    || { rm -f "$f"; die "the new settings were refused, so they were removed: $a"; }
}
# EXIT trap while this vm create's VM has a place on a Mac host its provider picked or set up (MC_MH_PROVIDER,
# MC_MH_HOST, MC_MH_MADE) and no settings yet: that provider's own step lets go of its place, and ends a host set up for
# it now (it would bill for nothing) unless another create was given a place there meanwhile; then the command exits as
# it was going to.
vm_create_mh_abort() {
  local rc=$?
  trap - EXIT
  if [ -n "${MC_MH_MADE:-}" ]; then "pv_${MC_MH_PROVIDER//-/_}_vm_mac_host" end "$MC_MH_HOST"
  else "pv_${MC_MH_PROVIDER//-/_}_vm_mac_host" unreserve "$MC_MH_HOST"; fi
  exit "$rc"
}
vm_create() { # NAME [--os OS] [--ssh-port P] [--vnc-port P] [--storage LOC] [--no-build] [--yes] | NAME --on PLACE [--host H --user U --port P] [--size S] [--region R] [--egress E]
  local name="" ssh="" vnc="" build=1 a a2 used p f vault rows k v def tmp rc o ov only="" os="" own="" nc="" left="" left_here="" MH_MADE="" storage=""
  # A guest's own options (--os macos: its setup help and when its approvals are asked: guests/OS/cli.sh's
  # gs_OS_cli_create_check reads them).
  local opt_setup_help="" opt_after_setup="" opt_approve="" opt_from="" GS_CREATE_LINES=() GS_CREATE_INSTEAD=() GS_CREATE_AGAIN=""
  local on="${MC_ON_ARG:-}" host="" huser="" hport="" size="" egress="" idle="" region="" rlabel=""
  # A provider's own options (its manifest's create_options): each in opt_NAME (--org: opt_org), from its default's
  # variable when it has one.
  for o in $MC_PROVIDER_CREATE_OPTIONS; do
    ov="opt_${o#--}"; ov="${ov//-/_}"; local "$ov="
    a="$(mc_pv_option "$o" default || true)"; [ -z "$a" ] || printf -v "$ov" '%s' "${!a:-}"
  done
  # A provider's own flags (its manifest's create_flags): opt_NAME=1 when given.
  for o in $MC_PROVIDER_CREATE_FLAGS; do ov="opt_${o#--}"; ov="${ov//-/_}"; local "$ov="; done
  # Every option once, a value that's never an option (`--org --help` took the request for usage as the organization).
  sa_check metacomputer "vm create NAME [--on PLACE] [OPTIONS]   (metacomputer help: vm create)" 1 1 "--no-build --yes -y $MC_PROVIDER_CREATE_FLAGS" \
    "--on= --host --user --port --size --region --egress --idle-stop $MC_PROVIDER_CREATE_OPTIONS --ssh-port= --vnc-port= --os= --setup-help= --after-setup= --approve= --from= --storage=" "$@" || return 0
  while [ $# -gt 0 ]; do
    if [ "${1#--}" != "$1" ] && case " $MC_PROVIDER_CREATE_OPTIONS " in *" $1 "*) true ;; *) false ;; esac; then
      vc_once "$1"; [ $# -ge 2 ] || die "$1 needs $(mc_pv_option "$1" needs)"
      ov="opt_${1#--}"; printf -v "${ov//-/_}" '%s' "$2"; shift 2; continue
    fi
    if [ "${1#--}" != "$1" ] && case " $MC_PROVIDER_CREATE_FLAGS " in *" $1 "*) true ;; *) false ;; esac; then
      vc_once "$1"; ov="opt_${1#--}"; printf -v "${ov//-/_}" '%s' 1; shift; continue
    fi
    case "$1" in
      --on) vc_once --on; [ $# -ge 2 ] || die "--on needs a place: $(mc_pv_list ", " " or " place_words "server (your own server)")"; on="$2"; shift ;;
      --on=*) vc_once --on; on="${1#*=}" ;;
      --host) vc_once --host; [ $# -ge 2 ] || die "--host needs your server's address"; host="$2"; shift ;;
      --user) vc_once --user; [ $# -ge 2 ] || die "--user needs your account on the server"; huser="$2"; shift ;;
      --port) vc_once --port; [ $# -ge 2 ] || die "--port needs your server's SSH port"; hport="$2"; shift ;;
      --size) vc_once --size; [ $# -ge 2 ] || die "--size needs a size"; size="$2"; shift ;;
      --region) vc_once --region; [ $# -ge 2 ] || die "--region needs a region"; region="$2"; shift ;;
      --egress) vc_once --egress; [ $# -ge 2 ] || die "--egress needs internet or off"; egress="$2"; shift ;;
      --idle-stop) vc_once --idle-stop; [ $# -ge 2 ] || die "--idle-stop needs minutes, or off"; idle="$2"; shift ;;
      --ssh-port) vc_once --ssh-port; [ $# -ge 2 ] || die "--ssh-port needs a port"; ssh="$2"; shift ;;
      --vnc-port) vc_once --vnc-port; [ $# -ge 2 ] || die "--vnc-port needs a port"; vnc="$2"; shift ;;
      --ssh-port=*) vc_once --ssh-port; ssh="${1#*=}" ;;
      --vnc-port=*) vc_once --vnc-port; vnc="${1#*=}" ;;
      --os) vc_once --os; [ $# -ge 2 ] || die "--os needs a guest: ${MC_GUESTS// /, }"; os="$2"; shift ;;
      --os=*) vc_once --os; os="${1#*=}" ;;
      --setup-help) vc_once --setup-help; [ $# -ge 2 ] || die "--setup-help needs type,paste, type, paste or none"; opt_setup_help="$2"; shift ;;
      --setup-help=*) vc_once --setup-help; opt_setup_help="${1#*=}" ;;
      --after-setup) vc_once --after-setup; [ $# -ge 2 ] || die "--after-setup needs off or keep"; opt_after_setup="$2"; shift ;;
      --after-setup=*) vc_once --after-setup; opt_after_setup="${1#*=}" ;;
      --approve) vc_once --approve; [ $# -ge 2 ] || die "--approve needs now or later"; opt_approve="$2"; shift ;;
      --approve=*) vc_once --approve; opt_approve="${1#*=}" ;;
      --from) vc_once --from; [ $# -ge 2 ] || die "--from needs an approved VM's name"; opt_from="$2"; shift ;;
      --from=*) vc_once --from; opt_from="${1#*=}" ;;
      --storage) vc_once --storage; [ $# -ge 2 ] || die "--storage needs one of the runner's storage locations (lume config get lists them)"; storage="$2"; shift ;;
      --storage=*) vc_once --storage; storage="${1#*=}" ;;
      --no-build) build=0 ;;
      --yes|-y) ASSUME_YES=1 ;;
      -*) die "unknown option $1 (metacomputer vm create NAME [--ssh-port P --vnc-port P] [--no-build] [--yes]; elsewhere: --on server --host ADDRESS --user ACCOUNT [--port P], --on oci [--size SIZE], --on hetzner|digitalocean|vultr [--size SIZE] [--region REGION], or --on sprites --org ORG [--sprite SPRITE]; all: [--egress internet|off])" ;;
      *) [ -z "$name" ] || die "one VM name, please (got '$name' and '$1')"; name="$1" ;;
    esac
    shift
  done
  [ -n "$name" ] || die "usage: metacomputer vm create NAME [--ssh-port P --vnc-port P] [--no-build] [--yes]"
  [[ "$name" =~ ^[a-z0-9][a-z0-9-]{0,23}$ ]] && [[ ! "$name" =~ (-baseline|-baseline-prev|-prev|-)$|-ckpt- ]] \
    || die "a new VM's name: up to 24 lowercase letters, digits and dashes, starting with a letter or digit, not ending in -baseline, -prev or a dash, and without -ckpt-"
  # Not a place's name (mac, cloud): --on PLACE and a request for that place must never mean a VM (lib/placement.py).
  a="$("$PY" "$LAB_ROOT/lib/placement.py" name-ok "$name")" || die "${a:-$name is the name of a place}; choose another name for the new VM"
  # --os in any case, as the global --os and default --os take it: macOS is macos.
  os="$(printf '%s' "$os" | LC_ALL=C tr '[:upper:]' '[:lower:]')"
  # Where computers of its operating system can be: each place's manifest says which it offers (lib/placement.py os-ok,
  # lib/cloud/capabilities.py `os`). Asked before the guest's own checks ask anything: a place that doesn't offer it is
  # refused, naming the places that do. (Exit 3: no such place, said below with what vm create makes.)
  rc=0; a="$("$PY" "$LAB_ROOT/lib/placement.py" os-ok --on "${on:-local}" --os "${os:-$MC_GUEST_DEFAULT}")" || rc=$?
  [ "$rc" = 0 ] || [ "$rc" = 3 ] || die "${a:-the check of which operating systems ${on:-local} offers failed}; nothing was written"
  # A word that's no place and no Mac host of yours (cloud, a typo): refused here, before the guest's own checks ask
  # anything or say what they'd download.
  [ "$rc" != 3 ] || [ -f "$LAB_ROOT/config/hosts/$on.env" ] \
    || die "--on $on: vm create makes a VM on this Mac (local), sets up your own server (server), makes one on $(mc_pv_list ", " " or " label_place), or on a Mac host you control (metacomputer host add)"
  # A place whose computers of this system are VMs on a Mac host it makes for this Mac (its manifest's mac_host_os), or
  # one of any system with its --mac-host (mh: that provider). Its own step (providers/NAME/cli.sh pv_NAME_vm_mac_host)
  # checks what's its to check first (`check`: nothing is sent); every other check below runs and the VM's name is held
  # before it picks a host of this checkout's there with room, or makes one (`pick`: what that bills said first, and
  # only with its own flag) and names it in `on`: the VM is then made on that host as on any Mac host you control
  # (--on HOST, docs/hosts.md). A create that fails after a host was set up for it, before its settings are written,
  # ends that host (`end`): it would bill for nothing.
  local mh=""
  if [ -n "$on" ] && mc_pv_known "$on" && mc_pv_has vm_mac_host "$on"; then
    case " $(mc_pv "$on" mac_host_os || true) " in *" ${os:-$MC_GUEST_DEFAULT} "*) mh="$on" ;; *) [ -z "${opt_mac_host:-}" ] || mh="$on" ;; esac
  fi
  if [ -n "$mh" ]; then
    [ ${#name} -le 17 ] || die "a VM on a Mac host: a name of up to 17 characters (the host names it CONTROLLER-NAME); nothing was done"
    [ ! -e "$MC_VMS_DIR/$name.env" ] || die "config/vms/$name.env exists already: that VM's settings (metacomputer --vm $name ..., or vm delete $name)"
    [ "$build" = 1 ] || die "--no-build doesn't go with a VM on a Mac host $(mc_pv "$mh" label) makes: the host is set up for it now, or not at all"
    [ -z "$opt_from" ] || die "--from with --on $mh: a copy is made on the host its approved VM is on, so name that host: vm create $name --on HOST --from $opt_from (metacomputer list shows where $opt_from is); nothing was done"
    "pv_${mh//-/_}_vm_mac_host" check
  fi
  # A VM this Mac keeps for a controlling Mac (its host agent, lib/hostkit/agent.py, asks with MCOMP_HOSTED_VM="ID
  # VMID", docs/hosts.md): on this Mac, named ID-NAME; none of this Mac's own choices are copied into it but its runner
  # (LUME), and its file says whose it is (the agent checks that line before every request) and what it's given: keys
  # only (SSH_AUTH=key), nothing of this Mac's shared, its live view's password in the file the agent wrote.
  local hosted_for="" hosted_id="" hosted_lines=()
  if [ -n "${MCOMP_HOSTED_VM:-}" ]; then
    [[ "$MCOMP_HOSTED_VM" =~ ^([a-z][a-z0-9]{5})\ ([0-9a-f]{32})$ ]] || die "MCOMP_HOSTED_VM is a controller's id and a VM id (the host agent's); nothing was done"
    hosted_for="${BASH_REMATCH[1]}"; hosted_id="${BASH_REMATCH[2]}"
    [ "${name#"$hosted_for"-}" != "$name" ] || die "a VM kept for the controlling Mac $hosted_for is named $hosted_for-NAME; nothing was done"
    case "${on:-local}" in local|mac) ;; *) die "a VM kept for a controlling Mac is on this Mac; nothing was done" ;; esac
    hosted_lines=("# Kept for a controlling Mac (lib/hostkit/agent.py): controller $hosted_for, VM id $hosted_id (.hosted/$hosted_for/vms.json)."
                  "# Nothing of this Mac's own settings is copied into it but its runner: keys only, nothing of this Mac's shared."
                  "SSH_AUTH=key" "SHARE_CLIPBOARD=off" "SHARE_AUDIO=off" "SHARE_ROSETTA=off" "VNC_PASSWORD_STORE=file")
  fi
  # A Mac host you control (--on HOST: config/hosts/HOST.env, docs/hosts.md): the host's own runner makes the VM, so
  # its guest's choices are the host's (its own setup help, its owner's approvals there); a copy (--from) is of a VM of
  # this checkout's on the same host.
  local hosted=0
  case "${on:-local}" in local|mac|server) ;; *) [ ! -f "$LAB_ROOT/config/hosts/$on.env" ] || hosted=1 ;; esac
  [ -z "$mh" ] || hosted=1     # on a Mac host its provider picks or makes below: a hosted VM's checks, now
  if [ "$hosted" = 1 ]; then
    [ ${#name} -le 17 ] || die "a VM on a Mac host: a name of up to 17 characters (the host names it CONTROLLER-NAME)"
    [ -z "$opt_setup_help$opt_after_setup" ] || die "--setup-help and --after-setup aren't for a VM on a Mac host: its setup is the host's own (its approvals, from here, type the setup admin's password through its live view)"
    case " $MC_GUESTS " in *" ${os:-$MC_GUEST_DEFAULT} "*) ;; *) die "--os ${os:-}: a guest this checkout has (${MC_GUESTS// /, })" ;; esac
    if [ -n "$opt_from" ]; then
      # Only a guest whose VMs are copies of an approved one (its folder says how: guests/OS/cli.sh) is made that way.
      declare -F "gs_${os:-$MC_GUEST_DEFAULT}_cli_create_check" >/dev/null \
        || die "--from is for a guest whose VMs are made as copies of an approved one (--os macos); $(mc_gs "${os:-$MC_GUEST_DEFAULT}" label) VMs are built, so nothing was written"
      [[ "$opt_from" =~ ^[a-z0-9][a-z0-9-]{0,16}$ ]] && [ -f "$MC_VMS_DIR/$opt_from.env" ] \
        && [ "$(mc_file_place "$MC_VMS_DIR/$opt_from.env")" = "$on" ] \
        || die "--from: a VM of this checkout's on the host $on (metacomputer list --on $on)"
      [ "$(mc_file_guest "$MC_VMS_DIR/$opt_from.env")" = "${os:-$MC_GUEST_DEFAULT}" ] || die "--from $opt_from: it doesn't run ${os:-$MC_GUEST_DEFAULT}"
      [ "$build" = 1 ] || die "--no-build doesn't go with a VM that's made as a copy (--from): it's made now, or not at all"
    fi
    GS_CREATE_LINES=()
    if [ -n "$os" ] && [ "$os" != "$MC_GUEST_DEFAULT" ]; then
      # The guest's own check and lines (GUEST, ADMIN_USER and the rest its computers are given here), as for one on
      # this Mac (guests/OS/cli.sh, which knows a hosted one: hosted=1). What it would make another way (a copy) is
      # the host's to make: this computer's build asks the host's agent (HOST_FROM).
      declare -F "gs_${os}_cli_create_check" >/dev/null || die "--os $os: its folder (guests/$os/) doesn't say how to make one of its computers"
      "gs_${os}_cli_create_check"
      GS_CREATE_INSTEAD=(); GS_CREATE_AGAIN=""
    else
      os=""
    fi
    [ -z "$opt_from" ] || GS_CREATE_LINES+=("HOST_FROM=$opt_from")
  # Its guest (--os): the default guest, or one whose folder says what a computer of it needs (guests/OS/cli.sh).
  elif [ -n "$os" ] && [ "$os" != "$MC_GUEST_DEFAULT" ]; then
    case " $MC_GUESTS " in *" $os "*) ;; *) die "--os $os: a guest this checkout has (${MC_GUESTS// /, })" ;; esac
    declare -F "gs_${os}_cli_create_check" >/dev/null || die "--os $os: its folder (guests/$os/) doesn't say how to make one of its computers"
    "gs_${os}_cli_create_check"
    # Made another way (GS_CREATE_INSTEAD: a copy), it's made now or not at all: a later `build` would install afresh.
    [ "$build" = 1 ] || [ "${#GS_CREATE_INSTEAD[@]}" -eq 0 ] \
      || die "--no-build doesn't go with a VM that's made as a copy (--from): it's made now, or not at all"
  else
    [ -z "$opt_setup_help$opt_after_setup$opt_approve$opt_from" ] || die "--setup-help, --after-setup, --approve and --from are for a guest that takes them (--os macos)"
    os=""
  fi
  # Where: this Mac (a Lume VM, as before), or a VM elsewhere (docs/remote.md): your own server, or a provider's.
  local rprov="" rlines=()
  for o in $MC_PROVIDER_CREATE_ONLY; do ov="opt_${o#--}"; ov="${ov//-/_}"; only="$only${!ov}"; done
  case "${on:-local}" in
    local|mac) on=""; [ -z "$host$huser$hport$size$egress$idle$region$only" ] || die "$(mc_join ", " " and " --host --user --port --size --region --egress --idle-stop $MC_PROVIDER_CREATE_ONLY) are for a computer elsewhere (--on $(mc_pv_list ", " " or " place server))" ;;
    server)
      rprov=ubuntu-vm
      [ -n "$host" ] && [ -n "$huser" ] || die "your own server: --host ADDRESS --user YOUR_ACCOUNT (an account that signs in with a key and may use sudo)"
      [ -z "$size$idle$region" ] || die "--size, --region and --idle-stop are for a computer a provider makes; metacomputer never powers your own server off"
      a="$("$PY" -I -c 'import sys; sys.path.insert(0, sys.argv[1]); from cloud import transport
try: print(transport.check_host(sys.argv[2])); transport.check_port(sys.argv[3] or 22)
except Exception as e: print(e); sys.exit(1)' "$LAB_ROOT/lib" "$host" "$hport")" || die "$a"
      host="$a"
      [[ "$huser" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || die "--user: an account name"
      rlines=("SSH_HOST=$host" "SSH_HOST_PORT=${hport:-22}" "SETUP_USER=$huser" "IDLE_STOP=off") ;;
    *)
      if [ "$hosted" = 1 ]; then
      # A VM on a Mac host you control: its host's settings are config/hosts/HOST.env (lib/hostkit), its SSH goes through
      # the host's agent (TRANSPORT=host), and nothing about it is a provider's (no size, region, idle stop or egress).
      # On one its provider picks or makes (mh), --size and --region are the host's, for that provider's own step.
      a="$host$huser$hport$idle$only"; [ -n "$mh" ] || a="$a$size$region"
      [ -z "$a" ] || die "--host, --user, --port, --size, --region, --idle-stop and a provider's own options aren't for a VM on a Mac host (its host: config/hosts/$on.env)"
      [ -z "$egress" ] || die "--egress isn't for a VM on a Mac host: its network is the host's gateway (no host LAN, tailnet or host services), set there by its owner"
      rprov=mac-host
      if [ -z "$mh" ]; then
        vm_create_host_lines
      fi                           # (mh: once its provider's step has picked the host, below)
      else
      mc_pv_known "$on" || die "--on $on: vm create makes a VM on this Mac (local), sets up your own server (server), makes one on $(mc_pv_list ", " " or " label_place), or on a Mac host you control (metacomputer host add)"
      rprov="$on"; rlabel="$(mc_pv "$on" label || true)"
      if mc_pv_has vm_create "$on"; then
        "pv_${on//-/_}_vm_create"          # the provider's own checks and settings (providers/NAME/cli.sh)
      else
      # A provider that bills servers by the hour (lib/cloud/vps.py): its size and region checked, its defaults filled in.
      [ -z "$host$huser$hport" ] || die "--host, --user and --port are for your own server; the provider gives the computer its address"
      a="$("$PY" -I -c 'import sys; sys.path.insert(0, sys.argv[1]); import cloud
c = cloud.ADAPTERS[sys.argv[2]]
try: print(c.size_of(sys.argv[3] or None), c.region_of(sys.argv[4] or None), c.manifest["label"], sep="\t")
except Exception as e: print(e); sys.exit(1)' "$LAB_ROOT/lib" "$on" "$size" "$region")" || die "$a"
      IFS=$'\t' read -r size region rlabel <<<"$a"
      # Its idle stop's default where it isn't 15 minutes (its manifest's idle_stop_default: one where it would save
      # nothing, or isn't seen).
      a="$(mc_pv "$on" idle_stop_default || true)"; [ -z "$a" ] || idle="${idle:-$a}"
      case "${idle:-15}" in off|[1-9]|[1-9][0-9]|[1-9][0-9][0-9]) ;; *) die "--idle-stop: minutes (1-999), or off" ;; esac
      rlines=("SIZE=$size" "REGION=$region" "IDLE_STOP=${idle:-15}")
      fi
      fi ;;
  esac
  for o in $MC_PROVIDER_CREATE_ONLY $MC_PROVIDER_CREATE_FLAGS_ONLY; do      # a provider's own option, for it only
    ov="opt_${o#--}"; ov="${ov//-/_}"; a="$(mc_pv_option "$o" provider || true)"
    [ "$rprov" = "$a" ] || [ -z "${!ov}" ] || { [ -n "$mh" ] && [ "$mh" = "$a" ]; } || die "$o is for --on $a"
  done
  case "${egress:-internet}" in internet|off) ;; *) die "--egress: internet or off" ;; esac
  # --storage LOC (VM_STORAGE, docs/storage.md "Where VMs live"): one of the runner's storage locations on this Mac, there
  # now and in no VM's folder or this checkout (scripts/lib.sh mc_storage_check); its build checks it again.
  if [ -n "$storage" ]; then
    [ -z "$rprov" ] && [ -z "$hosted_for" ] \
      || die "--storage is for a VM on this Mac (the runner's storage locations here); nothing was written"
    mc_storage_check "$storage" || die "--storage $storage: $MC_REFUSAL; nothing was written"
  fi
  # A size the provider has may still not be one for its operating system (its manifest's os entry: sizes).
  if [ -n "$rprov" ] && [ "$rprov" != mac-host ] && [ -n "$size" ]; then
    a="$("$PY" "$LAB_ROOT/lib/placement.py" os-ok --on "$on" --os "${os:-$MC_GUEST_DEFAULT}" --size "$size")" \
      || die "${a:-the check of --size $size for ${os:-$MC_GUEST_DEFAULT} on $on failed}; nothing was written"
  fi
  [ -z "$rprov" ] || [ "$rprov" = mac-host ] \
    || rlines=("PLACE=$on" "PROVIDER=$rprov" "TRANSPORT=$(mc_pv "$rprov" transport || echo ssh)" "EGRESS=${egress:-internet}" ${rlines[@]+"${rlines[@]}"})
  # The new VM's lock, from the first look until the build ends (the build inherits it): one change per VM at a time.
  rc=0; lock_hold "$(vm_lock_name "$name")" "${MCOMP_LOCK_WAIT:-10}" "metacomputer vm create $name" || rc=$?
  case "$rc" in
    0) ;;
    1) die "another build or change of the VM $name is running ($LOCK_OWNER); nothing was done" ;;
    *) die "couldn't make the private lock folder (MCOMP_LOCK_DIR, or the per-user temporary folder)" ;;
  esac
  # One vm create at a time from the first look at the settings until the new file is written (descriptor 9,
  # released before the build): two creates never pick the same free ports or write one name twice.
  rc=0; lock_hold "vms-create" "${MCOMP_LOCK_WAIT:-10}" "metacomputer vm create $name" 9 || rc=$?
  case "$rc" in
    0) ;;
    1) die "another metacomputer vm create is choosing ports ($LOCK_OWNER); nothing was done. Run this again when it's done" ;;
    *) die "couldn't make the private lock folder (MCOMP_LOCK_DIR, or the per-user temporary folder)" ;;
  esac
  f="$MC_VMS_DIR/$name.env"
  local ssh0="$ssh" vnc0="$vnc"
  vm_create_free
  if [ -n "$mh" ]; then
    # Its settings, tried before anything is asked of the provider (in a subshell: whatever ends it, the file goes).
    ( trap 'rm -f "$f" "$f.tmp.$$"' EXIT; vm_create_host_lines unpicked; vm_create_settings ) || exit $?
    # Every check has passed and the VM's name is held: now its provider's own step picks the host, or sets one up (it
    # can take an hour: the lock on choosing ports and writing settings isn't held meanwhile, and they're checked again
    # after).
    exec 9>&-
    "pv_${mh//-/_}_vm_mac_host" pick    # sets on= the host's name (MH_MADE=1: set up now); clears its flags, --size, --region
    # Until its settings are written, a failure lets go of its place on the host, and ends a host set up for it now.
    MC_MH_PROVIDER="$mh"; MC_MH_HOST="$on"; MC_MH_MADE="$MH_MADE"
    trap vm_create_mh_abort EXIT
    vm_create_host_lines
    rc=0; lock_hold "vms-create" "${MCOMP_LOCK_WAIT:-120}" "metacomputer vm create $name" 9 || rc=$?
    case "$rc" in
      0) ;;
      1) die "another metacomputer vm create is choosing ports ($LOCK_OWNER); nothing more was done. Run this again when it's done" ;;
      *) die "couldn't make the private lock folder (MCOMP_LOCK_DIR, or the per-user temporary folder)" ;;
    esac
    ssh="$ssh0"; vnc="$vnc0"
    vm_create_free                      # again: what changed while the host was picked
  fi
  vm_create_settings
  exec 9>&-   # the settings are written: the next vm create sees them (the VM's own lock stays, through the build)
  [ -z "$mh" ] || trap - EXIT      # its host has its VM now (one set up for it: vm delete ends both)
  MCOMP_VM_NOTICE=1
  if [ -n "$rprov" ]; then
    printf '%s\n' "metacomputer: new computer $name ($(if [ "$rprov" = ubuntu-vm ]; then echo "your own server, $huser@$host"; elif [ "$rprov" = mac-host ]; then echo "on $rlabel, a Mac you control${os:+, $(mc_gs "$os" label)}"; elif mc_pv_has vm_said "$rprov"; then "pv_${rprov//-/_}_vm_said"; else echo "$rlabel, $size${region:+ in $region}"; fi)): config/vms/$name.env, live view through SSH on 127.0.0.1:$vnc, vault $(mc_tilde "$vault")" >&2
  else
  printf '%s\n' "metacomputer: new VM $name: config/vms/$name.env, SSH 127.0.0.1:$ssh, live view 127.0.0.1:$vnc, vault $(mc_tilde "$vault")${storage:+, kept in the storage location $storage ($MC_STORAGE_PATH)}" >&2
  fi
  [ -z "$left" ] || printf '%s\n' "metacomputer: not copied from $MC_SETTINGS_LABEL: $left ($(mc_gs "$os" label) computers don't take them; $name has the defaults)" >&2
  [ -z "$left_here" ] || printf '%s\n' "metacomputer: not copied from $MC_SETTINGS_LABEL: $left_here (only for a VM on this Mac; $name has the defaults)" >&2
  emit_event lifecycle vm_created info "Settings for a new VM $name were made (config/vms/$name.env)" "metacomputer --vm $name build" "name=$name"
  if [ "$build" = 0 ]; then
    ok "settings written; build it with: metacomputer --vm $name build"
    return 0
  fi
  if [ -n "$rprov" ] && mc_pv_has vm_billing "$rprov"; then
    # Something billed: the rate and what it keeps, before anything is made, in the provider's own words.
    "pv_${rprov//-/_}_vm_billing"
  elif [ -n "$rprov" ] && [ "$rprov" != ubuntu-vm ] && [ "$rprov" != mac-host ]; then
    # Billed by the hour, stopped or not (lib/cloud/vps.py): the rate, and that only deleting it stops the charges.
    a="$(MCOMP_VM="$name" remote_py rates --vm "$name" 2>/dev/null || true)"
    if [ "${idle:-15}" = off ]; then a2="Its idle stop is off (IDLE_STOP=off): it would save nothing there."
    else a2="It powers itself off after ${idle:-15} minutes unused (IDLE_STOP), which saves nothing there."; fi
    printf '%s\n' "$rlabel: ${a:-rates unknown}" "PERSIST=disk: its disk keeps everything while it's stopped. But $rlabel bills a stopped server in full, the same as a running one: only deleting it (metacomputer vm delete $name) stops the charges. $a2 (docs/remote.md, What a stopped computer costs)" >&2
  fi
  if [ "${ASSUME_YES:-0}" != 1 ]; then
    if [ -n "$rprov" ]; then
      printf 'Set up %s now? %s [y/N] ' "$name" "$(if [ "$rprov" = ubuntu-vm ]; then echo "This takes your server over for metacomputer: its firewall, accounts and desktop (about 10 minutes)."; elif [ "$rprov" = mac-host ]; then echo "The host's own runner builds it there (minutes; a macOS VM's first build there downloads Apple's restore image)."; else mc_pv "$rprov" vm_create_confirm || echo "This makes the server on $rlabel, then installs the desktop (about 10 minutes)."; fi)"
    else
    if [ "${#GS_CREATE_INSTEAD[@]}" -gt 0 ]; then printf 'Make the %s VM %s now? (Above: what it is and takes.) [y/N] ' "$(mc_gs "$os" label)" "$name"
    elif [ -n "$os" ]; then printf 'Build the %s VM %s now? (Above: what it downloads and takes.) [y/N] ' "$(mc_gs "$os" label)" "$name"
    else printf 'Build the VM %s now? About 1.5 GB of downloads the first time (kept for later builds), then a few minutes. [y/N] ' "$name"; fi
    fi
    read -r a
    case "$a" in y|Y) ;; *)
      if [ "${#GS_CREATE_INSTEAD[@]}" -gt 0 ]; then
        rm -f "$f"; ok "not made, and its settings weren't kept (a copy is made now or not at all)"; return 0
      fi
      ok "not built. Its settings are in config/vms/$name.env: metacomputer --vm $name build builds it, metacomputer vm delete $name removes them"; return 0 ;; esac
  fi
  rc=0
  # The build may make a provider's instance: the credentials go to it (metacomputer takes them off its environment
  # first thing), and the selection it was given doesn't (bash builtins only: no other program sees them).
  if [ "${#GS_CREATE_INSTEAD[@]}" -gt 0 ]; then
    # The guest makes this one another way (a copy of an approved VM: guests/OS/cli.sh), not a build.
    ( unset MCOMP_CONFIG MCOMP_VM MCOMP_VM_NOTICE; exec "$SELF" --vm "$name" "${GS_CREATE_INSTEAD[@]}" ) || rc=$?
    [ "$rc" != 0 ] || { say "the VM $name is ready (metacomputer --vm $name start)"; return 0; }
  else
  ( unset MCOMP_CONFIG MCOMP_VM MCOMP_VM_NOTICE; mc_export_provider_env; exec "$SELF" --vm "$name" build ) || rc=$?
  fi
  if [ "$rc" = 0 ] && [ "$hosted" = 1 ]; then
    # Its build said what's next. A guest its owner approves (not a copy, which arrives approved): the approvals now,
    # from here through its live view, at the owner's terminal (--approve now, the default), else the line that starts it.
    if [ -z "$opt_from" ] && [ -n "$os" ] && declare -F "gs_${os}_cli_after_build" >/dev/null; then
      "gs_${os}_cli_after_build" "$name" || rc=$?
    fi
  elif [ "$rc" = 0 ] && [ -n "$os" ] && declare -F "gs_${os}_cli_after_build" >/dev/null; then
    say "the VM $name is built."
    "gs_${os}_cli_after_build" "$name" || rc=$?
  elif [ "$rc" = 0 ]; then
    say "the VM $name is built. Next:"
    printf '%s\n' "  metacomputer --vm $name start" \
      "  metacomputer --vm $name secrets init        (its own vault, in your own terminal; then secrets bind)" \
      "  a Claude Code session on it: docs/guide.md, \"Run a second VM side by side\""
  elif [ "${#GS_CREATE_INSTEAD[@]}" -gt 0 ]; then
    warn "making $name failed (above). Its settings stay in config/vms/$name.env: metacomputer vm delete $name removes it all${GS_CREATE_AGAIN:+, then $GS_CREATE_AGAIN tries again}"
  else
    if [ -z "$on" ]; then
      warn "the build of $name failed (above). Its settings stay in config/vms/$name.env: metacomputer --vm $name build --replace tries again; metacomputer vm delete $name removes it all"
    else
      warn "the build of $name failed (above). Its settings stay in config/vms/$name.env: metacomputer --vm $name build tries again; metacomputer vm delete $name removes it all"
      [ -z "${MH_MADE:-}" ] || warn "the Mac host $on was set up for it now by $(mc_pv "$mh" label), which bills it while it's there: metacomputer vm delete $name also ends the host (its last VM)"
    fi
  fi
  return "$rc"
}
# SETTINGS_FILE: "ID VMID" when it's a VM this Mac keeps for a controlling Mac (the line its vm create wrote:
# MCOMP_HOSTED_VM, lib/hostkit/agent.py marker) and its name is ID-NAME; nothing otherwise.
vm_hosted_mark() {
  local m
  [ -n "$1" ] && [ -f "$1" ] || return 0
  m="$(sed -n 's/^# Kept for a controlling Mac (lib\/hostkit\/agent\.py): controller \([a-z][a-z0-9]\{5\}\), VM id \([0-9a-f]\{32\}\) (\.hosted\/\1\/vms\.json)\.$/\1 \2/p' "$1" | head -1)"
  [ -n "$m" ] && [ "${VM_NAME#"${m%% *}"-}" != "$VM_NAME" ] && printf '%s\n' "$m"
  return 0
}
vm_q() { # KEY VALUE: KEY='VALUE' for a settings file (quoted for bash, each ' as '\''; through a variable, as macOS's
  local q="'\\''" v      # bash 3.2 keeps the backslashes of a quoted replacement and wrote 'it\'\\'\'s')
  v="${2//\'/$q}"
  printf "%s='%s'\n" "$1" "$v"
}

# `vm delete NAME` runs with NAME's own settings (its baseline, lock, runtime folders): when this command's settings
# are another VM's, it runs itself again with --vm NAME, and the checks below happen there.
vm_delete() { # NAME [--confirm NAME] [--force] [--delete-vault] [--delete-volumes] [--forget]
  local name="" confirm_name="" force=0 del_vault=0 del_vols=0 yes_given=0 remove_from_server=0 checked_provider="" forget=0 a args=("$@")
  sa_check metacomputer "vm delete NAME [--confirm NAME] [--force] [--delete-vault] [--delete-volumes] [--remove-from-server] [--checked-provider] [--forget] [--yes]" \
    1 1 "--force --delete-vault --delete-volumes --remove-from-server --checked-provider --forget --yes -y" "--confirm=" "$@" || return 0
  while [ $# -gt 0 ]; do
    case "$1" in
      --confirm) vc_once --confirm; [ $# -ge 2 ] || die "--confirm needs the VM's name"; confirm_name="$2"; shift ;;
      --confirm=*) vc_once --confirm; confirm_name="${1#*=}" ;;
      --force) force=1 ;;
      --delete-vault) del_vault=1 ;;
      --delete-volumes) del_vols=1 ;;
      --remove-from-server) remove_from_server=1 ;;
      --checked-provider) checked_provider=--checked-provider ;;   # what nothing here can tell is gone: you've looked at the provider (your own terminal)
      --forget) forget=1 ;;   # a VM on a Mac host that can't be reached: let go of it here only (your own terminal)
      --yes|-y) yes_given=1 ;;
      -*) die "unknown option $1 (metacomputer vm delete NAME [--confirm NAME] [--force] [--delete-vault] [--delete-volumes] [--remove-from-server] [--checked-provider] [--forget])" ;;
      *) [ -z "$name" ] || die "one VM at a time (got '$name' and '$1')"; name="$1" ;;
    esac
    shift
  done
  [ -n "$name" ] || die "usage: metacomputer vm delete NAME [--confirm NAME] [--force] [--delete-vault] [--delete-volumes]"
  mc_valid_vm_name "$name" || die "'$name' isn't a VM name"
  # --checked-provider says the person has looked at the provider for a launch that got no answer, or a computer that
  # isn't found with these credentials: only they can say that, at their own terminal (an agent tells them the command
  # instead).
  [ -z "$checked_provider" ] || user_tty || die "vm delete $name --checked-provider says you've looked at the provider for a server that may still be there, so it's yours to run: in your own terminal (not through Claude Code, Codex or another agent). Nothing was deleted"
  if [ "$VM_NAME" != "$name" ] || [ "${MC_IMPLICIT:-0}" = 1 ]; then
    [ -z "${MC_VM_DELETE_HOP:-}" ] || die "the settings for $name name the VM $VM_NAME; nothing was deleted"
    local main_vm=""; [ -f "$MC_MAIN_CONFIG" ] && main_vm="$(mc_file_vm_name "$MC_MAIN_CONFIG")"
    if [ ! -f "$MC_VMS_DIR/$name.env" ] && [ "$main_vm" != "$name" ] && { [ -f "$MC_MAIN_CONFIG" ] || [ "$name" != "$MC_DEFAULT_VM" ]; }; then
      die "this checkout has no settings for a VM named $name, so it doesn't know its baseline, keys or folders; nothing was deleted. metacomputer vm list shows the VMs it has settings for (a VM made with another settings file: MCOMP_CONFIG=FILE metacomputer vm delete $name)"
    fi
    unset MCOMP_CONFIG MCOMP_VM MCOMP_VM_NOTICE; export MC_VM_DELETE_HOP=1
    mc_export_provider_env   # a computer elsewhere: its provider deletes the instance (only metacomputer gets them)
    exec "$SELF" --vm "$name" vm delete ${args[@]+"${args[@]}"}
  fi
  vm_notice
  # The VM's lock from here to the end: no build, reset, restore or start of it (start takes it too) meanwhile.
  vm_lock_or_die "metacomputer vm delete $VM_NAME"
  # While the user has it (a handoff), it waits, --force or not (but at their own terminal): this VM's dispatch lock
  # is held from here to the end (scripts/lib.sh script_handoff_hold, descriptor 5), through the question, before its
  # owners lock (dispatch first, then owners), so no handoff opens on what's being deleted; what it runs (lib/storage.py
  # release, lib/remote.py delete) goes ahead under that hold.
  script_handoff_hold || exit 4
  if [ "${MC_REMOTE:-0}" = 1 ]; then vm_delete_remote; return $?; fi
  [ "$remove_from_server" = 0 ] || die "--remove-from-server is for your own server (a computer reached over SSH); nothing was deleted"
  [ "$forget" = 0 ] || die "--forget is for a VM on a Mac host you control whose host can't be reached; nothing was deleted"
  command -v "$LUME" >/dev/null 2>&1 || die "the VM runner $LUME isn't installed; nothing was deleted"
  # Its storage location (VM_STORAGE): a drive that isn't there refuses, rather than delete its settings and leave its
  # disks there unknown.
  mc_storage_need "not deleting $VM_NAME"
  local settings_file="" own_vault="$MC_VMS_APP_DIR/$VM_NAME" lab_p first v hosted_mark=""
  [ "$MC_SETTINGS_KIND" = vm ] && settings_file="$LOCAL_CONFIG"
  lab_p="$(cd "$LAB_ROOT" && pwd -P)" || die "can't read the checkout's folder; nothing was deleted"
  # A VM this Mac keeps for a controlling Mac (docs/hosts.md): its keys and its entry in that Mac's list go with it,
  # as when the host agent deletes it.
  hosted_mark="$(vm_hosted_mark "$settings_file")"
  vm_delete_plan
  # The plan, then the name typed: never --yes.
  printf '%s\n' "This deletes:"
  [ "$DP_VM" = absent ] || printf '%s\n' "  the VM $VM_NAME ($DP_STATE, $(vm_human "$DP_VM_BYTES") on disk)"
  [ "$DP_BASE" = absent ] || printf '%s\n' "  its baseline $BASELINE_NAME ($(vm_human "$DP_BASE_BYTES"))"
  [ "$DP_PREV" = absent ] || printf '%s\n' "  its previous baseline $BASELINE_NAME-prev ($(vm_human "$DP_PREV_BYTES"))"
  [ -z "$settings_file" ] || printf '%s\n' "  its settings, config/vms/$VM_NAME.env, and its runtime folder"
  [ "$del_vault" = 0 ] || printf '%s\n' "  its vault folder $(mc_tilde "$own_vault"), with every secret in it"
  [ -z "$DP_VOLS" ] || printf '%s\n' "  its volumes: $DP_VOLS(each asks again; a folder volume is only forgotten, its files stay)"
  [ -z "$hosted_mark" ] || printf '%s\n' "  its SSH keys ($(mc_tilde "$SSH_DIR"), the controlling Mac's public keys with them) and its entry in that Mac's list here (.hosted/${hosted_mark%% *}/vms.json): it's a VM kept for the controlling Mac ${hosted_mark%% *}"
  printf '%s\n' "It keeps:"
  [ "$del_vault" = 1 ] || printf '%s\n' "  the vault folder $(mc_tilde "$(mc_vault_dir)") (--delete-vault deletes a VM's own)"
  [ "$del_vols" = 1 ] || [ -z "${VOLUMES:-}" ] || printf '%s\n' "  its volumes, $VOLUMES (--delete-volumes)"
  if [ -n "$hosted_mark" ]; then printf '%s\n' "  its logs ($(vm_path "$LOG_DIR"))"
  else printf '%s\n' "  its logs ($(vm_path "$LOG_DIR")) and SSH keys ($(mc_tilde "$SSH_DIR"))"; fi
  ! declare -F "gs_${MC_GUEST}_cli_delete_keeps" >/dev/null || "gs_${MC_GUEST}_cli_delete_keeps"   # a guest's own
  [ -n "$settings_file" ] || printf '%s\n' "  its settings file, $MC_SETTINGS_LABEL"
  # The typed name guards against a slip, not against a program: anything with a terminal can type it (docs).
  if [ -n "$confirm_name" ]; then
    [ "$confirm_name" = "$VM_NAME" ] || die "--confirm names '$confirm_name', not $VM_NAME; nothing was deleted"
  else
    [ -t 0 ] || die "deleting a VM needs its name typed: run this in a terminal, or add --confirm $VM_NAME$([ "$yes_given" = 0 ] || echo ' (--yes doesn'"'"'t count)'). Nothing was deleted"
    printf 'Type the name of the VM to delete it (%s): ' "$VM_NAME"
    IFS= read -r v || v=""
    [ "$v" = "$VM_NAME" ] || die "that isn't $VM_NAME; nothing was deleted"
  fi
  expect_guard
  vm_delete_recording
  # Its owners lock from here to the end, so no session can claim it; then everything is checked again, before
  # anything stops: whatever changed while you were confirming refuses, and leaves what runs for it running.
  ( umask 077; mkdir -p "$RUN_DIR/owners" ) 2>/dev/null
  exec 6>>"$RUN_DIR/owners/.lock" || die "can't open $VM_NAME's owners lock; nothing was deleted"
  lock_fd_take 6 "${MCOMP_LOCK_WAIT:-10}" || die "a session holds $VM_NAME's owners lock; nothing was deleted (metacomputer --vm $VM_NAME who)"
  first="$DP_SIG"
  vm_delete_plan
  [ "$DP_SIG" = "$first" ] || die "$VM_NAME changed while you were confirming ($first, now $DP_SIG); nothing was deleted. Run this again"
  # Its copies are stopped (they run only by hand): asked before the VM is stopped, so nothing is left half done.
  [ "$DP_BASE" != present ] || vm_stopped_or_die "$BASELINE_NAME" "deleting it with $VM_NAME" "Nothing was deleted"
  [ "$DP_PREV" != present ] || vm_stopped_or_die "$BASELINE_NAME-prev" "deleting it with $VM_NAME" "Nothing was deleted"
  # Only now what runs for it (the event watcher, the hub) stops, then the VM.
  events_watcher_stop
  hub_stop
  if [ "$DP_STATE" = running ]; then
    say "stopping $VM_NAME (forced: it's being deleted)"
    vm_stop "$VM_NAME" --force
  fi
  [ "$DP_VM" != present ] || stopped_or_die "deleting it" "Nothing was deleted"
  netgw_stop
  storage_release --quiet
  local gone=() a
  for v in "$VM_NAME" "$BASELINE_NAME" "$BASELINE_NAME-prev"; do
    a="$(vm_lookup "$v")" || die "couldn't list the VMs with $LUME before deleting $v; deleted so far: ${gone[*]:-nothing}"
    if [ "$a" = present ]; then
      runner_delete "$v" >/dev/null || die "couldn't delete $v (above); deleted so far: ${gone[*]:-nothing}"
      gone+=("$v")
    fi
    [ "$v" != "$VM_NAME" ] || recordings_gone --quiet      # (not before: until then a refusal leaves everything as it was)
  done
  if [ -n "$settings_file" ]; then
    rm -f "$settings_file" && gone+=("config/vms/$VM_NAME.env")
    if [ "$DP_RUN" = 1 ]; then
      a="$(vm_rmtree "$lab_p" ".run-vms/$VM_NAME")" || warn "kept its runtime folder: $a"
    fi
  fi
  if [ -n "$hosted_mark" ]; then
    if a="$("$PY" -I -B "$LAB_ROOT/lib/hostkit/hosted.py" forget --vm "$VM_NAME" --controller "${hosted_mark%% *}" --id "${hosted_mark#* }" 2>&1)"; then
      gone+=("its keys and its entry in the controlling Mac's list")
    else
      warn "kept its keys or its entry in .hosted/${hosted_mark%% *}/vms.json: ${a#metacomputer: }"
    fi
  fi
  if [ "$del_vault" = 1 ]; then
    # End an unlocked vault's process first (anyone may lock: it only restricts), then remove the folder.
    [ ! -S "$own_vault/vault.sock" ] || [ ! -x "$VAULT_BIN" ] || MCOMP_VAULT_DIR="$own_vault" "$VAULT_BIN" lock >/dev/null 2>&1 || true
    if a="$(vm_rmtree "$MC_VMS_APP_DIR" "$VM_NAME")"; then
      [ "$a" = absent ] || gone+=("the vault folder $(mc_tilde "$own_vault")")
    else
      warn "kept the vault folder: $a"
    fi
  fi
  emit_event lifecycle vm_deleted info "The VM $VM_NAME was deleted" "" "name=$VM_NAME" "baseline=$BASELINE_NAME"
  local list=""; for v in ${gone[@]+"${gone[@]}"}; do list="${list:+$list, }$v"; done
  ok "deleted: ${list:-nothing}"
  if ! mc_read_default; then
    warn "config/default-vm can't be read ($MC_REFUSAL), so commands that name no VM refuse until you choose a default: metacomputer default NAME"
  elif [ "$MC_DEFAULT_PTR" = "$VM_NAME" ]; then
    warn "config/default-vm still makes $VM_NAME your default computer, so commands that name no VM refuse until you choose another: metacomputer default NAME"
  fi
  if mc_read_default_os "$MC_GUEST" && [ "$MC_OS_DEFAULT_PTR" = "$VM_NAME" ]; then
    warn "config/default-vm-$MC_GUEST still makes $VM_NAME your default $(mc_guest label) computer, so --os $MC_GUEST refuses until you choose another (metacomputer default --os $MC_GUEST NAME) or remove it (--clear)"
  fi
  for v in $DP_VOLS; do
    say "volume $v:"
    storage_py volume delete "$v" || warn "volume $v was kept (above)"
  done
  return 0
}
# Its desktop recording, if one is under way or was left unfinished (bin/metacomputer do_record), is finished before
# anything of the computer goes: what was on screen is known only from its runtime folder, so without that the video
# could never be checked, and would keep its private name. With --force, one that can't be finished is left at that.
vm_delete_recording() {
  local name names at="" asked=1 f here=""
  if [ -s "$RUN_DIR/manual-recording" ]; then
    say "finishing the desktop recording first"
    ( do_record stop ) || true      # (a subshell: one that can't be saved ends with die)
  fi
  if [ -s "$RUN_DIR/manual-recording" ]; then
    [ "$force" = 1 ] || die "not deleting $VM_NAME: its recording isn't finished (above). Finish it first (metacomputer --vm $VM_NAME record stop), or add --force to delete the computer anyway. Nothing was deleted"
    name="$(record_state name)"
    if record_here; then
      # (Its files by name: once the computer is deleted, no command of its own can say where they are.)
      while IFS= read -r f; do [ ! -s "$f" ] || here="${here:+$here, }$f"; done \
        <<< "$("$PY" "$LAB_ROOT/lib/recording.py" files "$RUN_DIR/manual-recording")"
      warn "the recording '$name' stays unfinished. What this Mac has of it: ${here:-in $(record_state dir)}"
    else warn "nothing of the recording '$name' has come to this Mac: it goes with the computer"; fi
  fi
  # One that record stop couldn't bring here whole, now or before, has nothing left to finish: only the computer has it.
  [ "${DP_VM:-}" != absent ] || return 0        # (there's none any more)
  names="$(vm_recordings_left)" || asked=0
  [ -n "$names" ] || return 0
  for name in $names; do at="${at:+$at, }$GUEST_RUN_DIR/manual/$name.mp4"; done
  if [ "$asked" = 0 ]; then
    [ "$force" = 1 ] || die "not deleting $VM_NAME: it may have the only whole video of a recording ($at), and it can't be asked. Start it and run this again, or add --force to delete it anyway. Nothing was deleted"
    warn "$VM_NAME can't be asked: the only whole video of a recording may go with it: $at"
    return 0
  fi
  [ "$force" != 1 ] || { warn "the only whole video of a recording goes with $VM_NAME: $at"; return 0; }
  die "not deleting $VM_NAME: only it has the whole video of a recording ($at). Copy it first (metacomputer --vm $VM_NAME recordings --sync; in your own terminal when a secret was on screen), or add --force to delete it too. Nothing was deleted"
}
# The recordings whose whole video only the computer has, a name a line: those that record stop left there (bin/metacomputer
# record_in_vm) and that are there still, unless a file of that size is here, from recordings --sync or as the recording.
# When the computer can't be asked: 1, and all that were left there.
vm_recordings_left() {
  local names n f size said
  names="$(awk '{said[$2 ""] = $1} END {for (n in said) if (said[n] == "yes") print n}' "$RUN_DIR/recordings-in-vm" 2>/dev/null \
    | grep -xE '[A-Za-z0-9_-][A-Za-z0-9._-]{0,127}' | sort)"
  [ -n "$names" ] || return 0
  # (Names of plain characters only, so they're words here and in the computer's shell.)
  said="$(vm_answer 65536 60 "cd '$GUEST_RUN_DIR/manual' 2>/dev/null || exit 0; for n in $(printf '%s ' $names); do [ ! -s \"\$n.mp4\" ] || echo \$(wc -c < \"\$n.mp4\") \"\$n\"; done" 2>/dev/null)" \
    || { printf '%s\n' "$names"; return 1; }
  for n in $names; do
    size="$(printf '%s\n' "$said" | awk -v n="$n" '$2 "" == n "" && $1 ~ /^[0-9]+$/ {print $1; exit}')"
    [ -n "$size" ] || continue
    for f in "$LAB_ROOT/recordings/guest-runs/manual/$n.mp4" "${RECORD_DIR:-$LAB_ROOT/recordings/manual}/$n.mp4"; do
      [ "$(record_size "$f")" != "$size" ] || continue 2
    done
    printf '%s\n' "$n"
  done
  return 0
}
# vm delete of a computer elsewhere (MC_REMOTE): a provider's instance (and its boot volume) is deleted at the
# provider, and its network with the last one; your own server is left exactly as it is (its accounts and desktop stay:
# what to remove there is said). Here: its settings file and runtime folder; its keys and logs stay, as for any VM.
# The typed name, the owners lock and the in-use checks are vm delete's own.
# What vm delete of a computer elsewhere checks, before the prompt and again under its owners lock right before
# anything is stopped or deleted: in use (a session, a handoff), the default computer, its folders, and what its
# provider record says (RDP_SIG sums it up, to compare). Dies with the reason; uses vm_delete_remote's variables.
remote_delete_plan() {
  local why=() a v
  if [ "$RUN_DIR" = "$LAB_ROOT/.run-vms/$VM_NAME" ]; then
    a="$(vm_rmtree "$lab_p" ".run-vms/$VM_NAME" --check)" || die "not deleting $VM_NAME: $a. Nothing was deleted"
    [ "$a" = absent ] && run=0 || run=1
  fi
  [ "$del_vault" = 0 ] || { a="$(vm_rmtree "$MC_VMS_APP_DIR" "$VM_NAME" --check)" || die "--delete-vault: $a. Nothing was deleted"; }
  if ! mc_read_default; then why+=("which VM is your default computer can't be told, so it may be this one ($MC_REFUSAL)")
  elif [ "$MC_DEFAULT_PTR" = "$VM_NAME" ]; then why+=("it's your default computer (metacomputer default NAME chooses another first)"); fi
  vm_delete_os_default
  "$PY" "$LAB_ROOT/lib/owners.py" check >/dev/null 2>&1 || why+=("a session or a handoff is using it (metacomputer --vm $VM_NAME who)")
  if [ ${#why[@]} -gt 0 ] && [ "$force" != 1 ]; then
    a=""; for v in "${why[@]}"; do a="${a:+$a; }$v"; done
    die "not deleting $VM_NAME: $a. Add --force to delete it anyway; nothing was deleted"
  fi
  RDP_SIG="in-use=${#why[@]} run=$run record=$(shasum -a 256 "$RUN_DIR/remote.json" 2>/dev/null | cut -c1-16) settings=$(shasum -a 256 "$settings_file" 2>/dev/null | cut -c1-16)"
}
remote_record_has() { # KEY: whether the computer's record of its provider has something for it
  "$PY" -I -c 'import json, sys; sys.exit(0 if json.load(open(sys.argv[1])).get(sys.argv[2]) else 1)' "$RUN_DIR/remote.json" "$1" 2>/dev/null
}
vm_delete_remote() {
  local settings_file="$LOCAL_CONFIG" own_vault="$MC_VMS_APP_DIR/$VM_NAME" lab_p v a run=0 gone=() first
  [ "$MC_SETTINGS_KIND" = vm ] || die "$VM_NAME's settings aren't a file of its own; nothing was deleted"
  lab_p="$(cd "$LAB_ROOT" && pwd -P)" || die "can't read the checkout's folder; nothing was deleted"
  if remote_made; then remote_can_ask || die "deleting $VM_NAME's instance needs $(remote_where)'s credentials ($(remote_cred_names)) in this command's environment (docs/remote.md); nothing was deleted"; fi
  [ "$remove_from_server" = 0 ] || ! remote_made || die "--remove-from-server is for your own server: $(remote_where) deletes its computer whole; nothing was deleted"
  if [ "$forget" = 1 ]; then
    [ "${PROVIDER:-}" = mac-host ] || die "--forget is for a VM on a Mac host you control whose host can't be reached; nothing was deleted"
    # It lets go of the VM here without its host (one that's gone, or can't be reached): what may be left there stays,
    # so only the person decides that, at their own terminal. (After the handoff hold, as every change here.)
    user_tty || die "vm delete $VM_NAME --forget lets go of it here and leaves whatever is left of it on its host, so it's yours to run: in your own terminal (not through Claude Code, Codex or another agent). Nothing was deleted"
    # Only for a host that doesn't answer: one whose agent does deletes the VM itself (without --forget).
    if "$PY" "$LAB_ROOT/lib/hostkit/hosts.py" status "${SSH_HOST:-}" --json >/dev/null 2>&1; then
      die "$(remote_where) answers, so it deletes $VM_NAME itself: metacomputer vm delete $VM_NAME, without --forget. Nothing was deleted"
    fi
  fi
  remote_delete_plan
  printf '%s\n' "This deletes:"
  if remote_made && mc_pv_has vm_delete_what; then mc_pv_run vm_delete_what
  elif [ "${PROVIDER:-}" = mac-host ] && [ "$forget" = 1 ]; then printf '%s\n' "  nothing on $(remote_where), which doesn't answer (--forget): what may be left there is said at the end"
  elif [ "${PROVIDER:-}" = mac-host ]; then printf '%s\n' "  its VM on $(remote_where), through the host's agent: its disk, baseline and checkpoints there, and its settings and keys there"
  elif remote_made; then printf '%s\n' "  its server on $(remote_where) and the server's disk (everything on it), its firewall and its first-boot SSH key there"
  elif [ "$remove_from_server" = 1 ]; then printf '%s\n' "  metacomputer's setup on your server at ${SSH_HOST:-?}, through your own SSH and sudo: its SSH settings (yours stay as they are), its firewall, its sudo rules and its accounts' access, ending what runs in the desktop (their homes and the packages stay)"
  else printf '%s\n' "  nothing on your server: $VM_NAME is your own server at ${SSH_HOST:-?}, which stays as it is (--remove-from-server takes metacomputer's setup off it)"; fi
  printf '%s\n' "  its identity, so its vault binding and every API token made for it stop working (a computer made again under this name is bound again); its own vault is locked if it's unlocked"
  printf '%s\n' "  its settings, config/vms/$VM_NAME.env, and its runtime folder"
  [ "$del_vault" = 0 ] || printf '%s\n' "  its vault folder $(mc_tilde "$own_vault"), with every secret in it"
  printf '%s\n' "It keeps:" "  its logs ($(vm_path "$LOG_DIR")) and SSH keys ($(mc_tilde "$SSH_DIR"))"
  [ "$del_vault" = 1 ] || printf '%s\n' "  the vault folder $(mc_tilde "$(mc_vault_dir)") (--delete-vault deletes a VM's own)"
  if [ -n "$confirm_name" ]; then
    [ "$confirm_name" = "$VM_NAME" ] || die "--confirm names '$confirm_name', not $VM_NAME; nothing was deleted"
  else
    [ -t 0 ] || die "deleting $VM_NAME needs its name typed: run this in a terminal, or add --confirm $VM_NAME$([ "$yes_given" = 0 ] || echo ' (--yes doesn'"'"'t count)'). Nothing was deleted"
    printf 'Type the name of the computer to delete it (%s): ' "$VM_NAME"
    IFS= read -r v || v=""
    [ "$v" = "$VM_NAME" ] || die "that isn't $VM_NAME; nothing was deleted"
  fi
  expect_guard
  vm_delete_recording
  ( umask 077; mkdir -p "$RUN_DIR/owners" ) 2>/dev/null
  exec 6>>"$RUN_DIR/owners/.lock" || die "can't open $VM_NAME's owners lock; nothing was deleted"
  lock_fd_take 6 "${MCOMP_LOCK_WAIT:-10}" || die "a session holds $VM_NAME's owners lock; nothing was deleted (metacomputer --vm $VM_NAME who)"
  # Everything again, under the lock: a session or handoff that started while you were confirming, a default set
  # meanwhile, or a record that changed refuses here, before anything stops.
  first="$RDP_SIG"
  remote_delete_plan
  [ "$RDP_SIG" = "$first" ] || die "$VM_NAME changed while you were confirming ($first, now $RDP_SIG); nothing was deleted. Run this again"
  # What its provider has, or its host, is deleted first, and only then does this Mac let go of the computer (its
  # identity, tokens, vault binding, settings): one that refuses, or can't be reached, leaves everything here as it was,
  # and the computer, which may still run, with it. (On a Mac host you control it's the agent's delete: the VM's
  # checkpoints, baseline, settings and keys there. vm delete --forget, at your own terminal, is for a host that's gone.)
  if [ "${PROVIDER:-}" = mac-host ]; then
    if [ "$forget" != 1 ]; then      # (--forget: nothing is asked of a host that doesn't answer)
      say "deleting $VM_NAME on $(remote_where) first (its agent's delete: its checkpoints and baseline there too)"
      remote_py delete --vm "$VM_NAME" --network-too \
        || die "it wasn't deleted on $(remote_where) (above), so nothing here was changed: its identity, tokens, vault binding and settings stay, and you can run this again"
      gone+=("its VM on $(remote_where)")
    fi
  elif remote_made; then
    local had=0
    ! remote_record_has instance || had=1
    say "deleting what $(remote_where) has for $VM_NAME first"
    remote_py delete --vm "$VM_NAME" --network-too $checked_provider \
      || die "it wasn't deleted at $(remote_where), or not all of it (above), so nothing here was changed: its identity, tokens, vault binding and settings stay, and you can run this again"
    ! remote_record_has let_go || had=0       # you'd looked there, and nothing was deleted (lib/remote.py let_go)
    [ "$had" = 0 ] || gone+=("its $(mc_pv "${PROVIDER:-}" instance_word || echo instance) on $(remote_where)")
  fi
  events_watcher_stop
  hub_stop
  [ "${PROVIDER:-}" != mac-host ] || view_tunnel_close     # its live view's relay, if one is open
  if [ "$remove_from_server" = 1 ]; then
    say "taking metacomputer's setup off $SSH_HOST (as ${SETUP_USER:-?}, with your sudo)"
    # Never through a shared connection (your ssh config's ControlMaster): the check after the removal is a new
    # process that authenticates on its own; nothing of this Mac's is forwarded (scripts/lib.sh mc_owner_ssh_opts).
    mc_owner_ssh_opts "${SSH_HOST_PORT:-22}"
    local own=(ssh -o BatchMode=yes "${MC_OWNER_OPTS[@]}" "${SETUP_USER:-}@${SSH_HOST:-}")
    # This version's remote-uninstall, sent there for the server's sh: the one it has is the version's that set it up.
    "${own[@]}" 'sudo -n sh -s all' < "$LAB_ROOT/$(mc_guest remote)/rootfs/opt/metacomputer/bin/remote-uninstall" \
      || die "it couldn't be taken off, or not all of it (above; your own SSH, with sudo that doesn't ask, is needed). Nothing here was deleted: run this again"
    "${own[@]}" true </dev/null || die "after the removal your own account can't sign in to ${SSH_HOST:-?}: use your provider's console. Nothing here was deleted"
    ok "your own account still signs in"
    gone+=("metacomputer's setup on your server")
  fi
  remote_py identity --vm "$VM_NAME" --remove >/dev/null 2>&1 || true
  # Its identity is gone, so its vault binding refuses, and every token made for it stops at its next use (the vault
  # checks the identity then, and again while an answer streams). Its tokens are revoked now, in whatever vault it
  # uses (anyone may revoke: it only restricts); its own vault is locked too, which also closes its tunnel now,
  # whether or not --delete-vault removes the folder after.
  if [ -S "$(mc_vault_dir)/vault.sock" ] && [ -x "$VAULT_BIN" ]; then
    MCOMP_VAULT_DIR="$(mc_vault_dir)" "$VAULT_BIN" revoke --vm "$VM_NAME" >/dev/null 2>&1 || true
  fi
  if [ "$(mc_vault_dir)" = "$own_vault" ] && [ -S "$own_vault/vault.sock" ] && [ -x "$VAULT_BIN" ]; then
    MCOMP_VAULT_DIR="$own_vault" "$VAULT_BIN" lock >/dev/null 2>&1 && gone+=("its vault's live tokens and tunnel (the vault is locked)")
  fi
  rm -f "$settings_file" && gone+=("config/vms/$VM_NAME.env")
  recordings_gone --quiet
  if [ "$run" = 1 ]; then a="$(vm_rmtree "$lab_p" ".run-vms/$VM_NAME")" || warn "kept its runtime folder: $a"; fi
  if [ "$del_vault" = 1 ]; then
    [ ! -S "$own_vault/vault.sock" ] || [ ! -x "$VAULT_BIN" ] || MCOMP_VAULT_DIR="$own_vault" "$VAULT_BIN" lock >/dev/null 2>&1 || true
    if a="$(vm_rmtree "$MC_VMS_APP_DIR" "$VM_NAME")"; then [ "$a" = absent ] || gone+=("the vault folder $(mc_tilde "$own_vault")")
    else warn "kept the vault folder: $a"; fi
  fi
  emit_event lifecycle vm_deleted info "The computer $VM_NAME was deleted" "" "name=$VM_NAME"
  local list=""; for v in ${gone[@]+"${gone[@]}"}; do list="${list:+$list, }$v"; done
  ok "deleted: ${list:-nothing}"
  # The last of this checkout's VMs on a Mac host a provider made for it (the host's HOST_PROVIDER): that provider's own
  # step ends the host there (providers/NAME/cli.sh pv_NAME_host_idle: it says what stays, and why).
  # With --forget (the host didn't answer) nothing is ended there: the step says what keeps billing and what ends it.
  if [ "${PROVIDER:-}" = mac-host ]; then
    a="$("$PY" "$LAB_ROOT/lib/hostkit/hosts.py" made-by "${SSH_HOST:-}" 2>/dev/null || true)"
    if [ -n "$a" ] && mc_pv_known "$a" && mc_pv_has host_idle "$a"; then "pv_${a//-/_}_host_idle" "${SSH_HOST:-}" "$forget"; fi
  fi
  if [ "$forget" = 1 ]; then
    a="$("$PY" -I -c 'import sys; sys.path.insert(0, sys.argv[1]); from hostkit import hosts
try: print(hosts.read_host(sys.argv[2])["HOST_CONTROLLER"])
except Exception: print("ID")' "$LAB_ROOT/lib" "${SSH_HOST:-}" 2>/dev/null || echo ID)"
    printf '%s\n' "Forgotten here only (--forget): $(remote_where) wasn't asked. If it's still there, it may keep $a-$VM_NAME: the" \
      "VM (its disk, baseline and checkpoints), its settings and keys there, and its entry in .hosted/$a/vms.json." \
      "Its owner removes them there: metacomputer --vm $a-$VM_NAME checkpoint --delete LABEL for each checkpoint" \
      "(metacomputer --vm $a-$VM_NAME checkpoints lists them), then metacomputer vm delete $a-$VM_NAME (which removes" \
      "its entry and keys too). This Mac's settings and key for the host stay: metacomputer host remove ${SSH_HOST:-HOST}."
  fi
  if ! remote_made && [ "$remove_from_server" = 0 ]; then
    printf '%s\n' "Your server still has metacomputer's setup: its accounts (cua, cuaadmin, mcfill, mcproxy), its desktop, its" \
      "SSH settings and its firewall, and its keys here still sign in to it. To take it off: on the server, with sudo," \
      "/opt/metacomputer/bin/remote-uninstall all (if an earlier version set the server up, that also puts back what was in" \
      "/etc/ssh/sshd_config.d then: look there afterwards); or delete $(mc_tilde "$SSH_DIR") here so this Mac can't sign in."
  fi
  return 0
}

# Every settings file of this checkout but this VM's own, as identity records (scripts/lib.sh mc_identity_records):
# the main VM's (unless this is it) and every other config/vms/ VM's.
vm_other_identities() {
  local n
  case "$MC_SETTINGS_KIND" in local|defaults) ;; *) mc_identity_records "the main VM's settings (config/local.env)" main ;; esac
  for n in $(mc_vm_files); do
    [ "$MC_SETTINGS_KIND" = vm ] && [ "$n" = "$VM_NAME" ] && continue
    mc_identity_records "config/vms/$n.env" vm "$n"
  done
}
# BASE REL [--check]: this VM's own folder BASE/REL deleted through lib/safedelete.py (`own`): never through a link,
# and checked against the same protected folders as every other delete (every VM's, the account's own vault and
# spools, the home folder, the checkout) less this VM's own. Prints present|absent, or the refusal.
vm_rmtree() {
  "$PY" -B "$LAB_ROOT/lib/safedelete.py" own --base "$1" --rel "$2" --target-vm "$VM_NAME" \
    --own "$SSH_DIR" --own "$RUN_DIR" --own "$LOG_DIR" --own "$(mc_vault_dir)" --own "${EVENTS_SPOOL:-}" ${3:+"$3"}
}
# Everything vm delete checks, before the prompt and again after it (under the owners lock): what exists (DP_*), that
# nothing it would delete is another VM's, that its folders can go, its volumes, and that it isn't in use (without
# --force). Dies with the reason; DP_SIG sums up what was found, to compare. Uses vm_delete's flags.
vm_delete_plan() {
  local out facts line w why=() a
  DP_VM=absent; DP_STATE=absent; DP_VM_BYTES=""; DP_BASE=absent; DP_BASE_BYTES=""; DP_PREV=absent; DP_PREV_BYTES=""
  DP_CKPTS=""; DP_VOLS=""; DP_RUN=0
  # (In its storage location, VM_STORAGE, when it has one: what's there is what this deletes. vm delete checked it first.)
  mc_sa "$VM_NAME"
  out="$("$LUME" ls --format json ${MC_SA[@]+"${MC_SA[@]}"} 2>/dev/null)" || die "couldn't list the VMs with $LUME, so it can't tell what exists; nothing was deleted"
  facts="$(printf '%s' "$out" | "$PY" "$LAB_ROOT/lib/vms.py" facts "$VM_NAME" "$BASELINE_NAME")" \
    || die "couldn't read $LUME's list of VMs; nothing was deleted"
  while IFS= read -r line; do
    case "$line" in
      vm=*) DP_VM="${line#*=}" ;; vm_state=*) DP_STATE="${line#*=}" ;; vm_bytes=*) DP_VM_BYTES="${line#*=}" ;;
      base=*) DP_BASE="${line#*=}" ;; base_bytes=*) DP_BASE_BYTES="${line#*=}" ;;
      prev=*) DP_PREV="${line#*=}" ;; prev_bytes=*) DP_PREV_BYTES="${line#*=}" ;; ckpts=*) DP_CKPTS="${line#*=}" ;;
    esac
  done <<< "$facts"
  [ -z "$DP_CKPTS" ] || die "$VM_NAME has checkpoints ($DP_CKPTS); delete them first (metacomputer --vm $VM_NAME checkpoint --delete NAME), or keep the VM. Nothing was deleted"
  # The runner's "stopped" while this VM's own run process still runs can't be told from running (vm_status "unknown"):
  # never deleted then, --force or not. Its state is what that look says, not the listing's: whether it's in use, and
  # whether it's stopped first, go by it.
  if [ "$DP_VM" = present ]; then vm_known_or_die "$VM_NAME" "deleting it" "Nothing was deleted"; DP_STATE="$MC_VM_STATE"; fi
  if [ "$DP_VM" = absent ] && [ "$DP_BASE" = absent ] && [ "$DP_PREV" = absent ] && [ -z "$settings_file" ]; then
    die "there's no VM $VM_NAME, no baseline $BASELINE_NAME and no settings file of its own to delete"
  fi
  # Every delete, whichever VM this is (the main one included) and with or without --delete-vault/--delete-volumes:
  # first, every other settings file must read cleanly, the strict way every command reads them (what can't be known
  # can't be kept safe), and the identity rule must hold (scripts/lib.sh mc_identity_check): no folder of this VM's
  # is another's, is in one or holds one, and no VM's folder is in the runner's VM storage, which the runner's delete
  # below reaches. Ports don't count here: deleting a VM ends a clash.
  w="$(vm_other_identities | "$PY" "$LAB_ROOT/lib/vms.py" all-known)" \
    || die "not deleting $VM_NAME: ${w:-another settings file} can't be read cleanly, so its folders aren't known and none could be kept safe; fix it first. Nothing was deleted"
  mc_identity_check --no-ports || die "not deleting $VM_NAME: $MC_REFUSAL. Nothing was deleted"
  # Nothing it would delete may be another VM's: not a VM, baseline, previous baseline or checkpoint of any VM this
  # checkout has settings for (config/local.env, config/vms/*).
  DP_ROWS="$(vm_all_settings)"
  w="$(printf '%s\n' "$DP_ROWS" | "$PY" "$LAB_ROOT/lib/vms.py" delete-check --target "$VM_NAME" --baseline "$BASELINE_NAME")" \
    || die "not deleting $VM_NAME: $w"
  # Its runtime folder (the default one in this checkout) and its vault folder (--delete-vault): only its own,
  # reached without links, holding no other VM's folder.
  if [ -n "$settings_file" ] && [ "$RUN_DIR" = "$LAB_ROOT/.run-vms/$VM_NAME" ]; then
    w="$(vm_rmtree "$lab_p" ".run-vms/$VM_NAME" --check)" || die "not deleting $VM_NAME: $w"
    [ "$w" = absent ] || DP_RUN=1
  fi
  if [ "$del_vault" = 1 ]; then
    [ "$(mc_vault_dir)" = "$own_vault" ] \
      || die "--delete-vault deletes only a VM's own vault folder ($(mc_tilde "$own_vault")); $VM_NAME's vault is $(mc_tilde "$(mc_vault_dir)"), which may be shared: delete it yourself if you mean to. Nothing was deleted"
    w="$(vm_rmtree "$MC_VMS_APP_DIR" "$VM_NAME" --check)" || die "--delete-vault: $w. Nothing was deleted"
  fi
  if [ "$del_vols" = 1 ]; then
    DP_VOLS="$(printf '%s' "${VOLUMES:-}" | tr ',' '\n' | sed 's/:.*//; s/^ *//; s/ *$//' | grep -v '^$' | tr '\n' ' ' || true)"
    # Every other settings file counts, refused ones by the VOLUMES they say; one whose volumes can't be read refuses.
    w="$(printf '%s\n' "$DP_ROWS" | "$PY" -I -c 'import json, sys
me, mine = sys.argv[1], set(sys.argv[2].split())
for line in sys.stdin:
    try: d = json.loads(line)
    except ValueError: continue
    if d.get("ok") and d.get("vm") == me:
        continue
    if not d.get("ok") and not d.get("known"):
        print("UNKNOWN " + str(d.get("file")))
        continue
    shared = mine & {e.split(":")[0].strip() for e in (d.get("volumes") or "").split(",") if e.strip()}
    if shared: print((d.get("vm") or str(d.get("file"))) + ": " + " ".join(sorted(shared)))' "$VM_NAME" "$DP_VOLS")"
    case "$w" in *UNKNOWN*) die "--delete-volumes: $(printf '%s' "$w" | sed -n 's/^UNKNOWN //p' | head -1) can't be read, so it isn't known which volumes it attaches; nothing was deleted" ;; esac
    [ -z "$w" ] || die "--delete-volumes: other VMs here attach some of the same volumes ($w); delete those yourself with metacomputer volume delete NAME. Nothing was deleted"
  fi
  # Never the VM in use without --force: the one this checkout's settings choose, one that runs, or one a session holds.
  [ "$(mc_main_identity | head -1)" != "$VM_NAME" ] || why+=("it's the VM this checkout uses without --vm ($([ -f "$MC_MAIN_CONFIG" ] && echo config/local.env || echo the defaults))")
  # ...and your default computer: commands that name no VM act on it (config/default-vm, whatever this command read).
  # A pointer that can't be read could be naming this VM: that counts as in use too, with the reader's reason.
  if ! mc_read_default; then
    why+=("which VM is your default computer can't be told, so it may be this one ($MC_REFUSAL; metacomputer default shows it)")
  elif [ "$MC_DEFAULT_PTR" = "$VM_NAME" ]; then
    why+=("it's your default computer (config/default-vm; metacomputer default NAME chooses another first)")
  fi
  vm_delete_os_default
  [ "$DP_STATE" != running ] || why+=("it's running")
  "$PY" "$LAB_ROOT/lib/owners.py" check >/dev/null 2>&1 || why+=("a session is using it (metacomputer --vm $VM_NAME who)")
  if [ ${#why[@]} -gt 0 ] && [ "$force" != 1 ]; then
    w=""; for a in "${why[@]}"; do w="${w:+$w; }$a"; done
    die "not deleting $VM_NAME: $w. Add --force to delete it anyway; nothing was deleted"
  fi
  DP_SIG="vm=$DP_VM/$DP_STATE base=$DP_BASE prev=$DP_PREV in-use=${#why[@]}"
}
# ...and your default computer of its OS (config/default-vm-OS, --os OS's first choice), the same way: appended to the
# caller's why (a pointer that can't be read may be naming this VM).
vm_delete_os_default() {
  if ! mc_read_default_os "$MC_GUEST"; then
    why+=("which VM is your default $(mc_guest label) computer can't be told, so it may be this one ($MC_REFUSAL; metacomputer default --os $MC_GUEST shows it)")
  elif [ "$MC_OS_DEFAULT_PTR" = "$VM_NAME" ]; then
    why+=("it's your default $(mc_guest label) computer (config/default-vm-$MC_GUEST; metacomputer default --os $MC_GUEST NAME chooses another, or --clear removes it)")
  fi
}
# `vm move NAME --storage LOC` (docs/storage.md, "Where VMs live"): a VM on this Mac, its baseline (and -prev) and its
# checkpoints, to another of the runner's storage locations. It runs with NAME's own settings, as vm delete does, and
# is refused as vm delete is: while the VM, or any copy of it in either location, runs or can't be told stopped, while
# a session holds it, during a handoff (its lock, the handoff hold, its owners lock); and for a VM kept for a
# controlling Mac, when where it's kept now or LOC isn't a place for it (scripts/lib.sh mc_storage_check: there, and no
# other location's folder or inside one), when a copy and its original would be one folder, or one inside the other,
# or when LOC hasn't room for every copy with a margin. In order: each copied into LOC under the same name (the runner
# keeps a name per location, and a bare name means the first location that has it, so every call here names its
# location) and checked there (the runner lists it in LOC, its disk size, its folder, its MAC address: a clone gets a
# new one, set back to the original's, as is its machine identifier when it has one); then VM_STORAGE=LOC in its
# settings file, read back as every command reads it; only then the originals deleted, each through runner_delete.
# A failure before that last step, or an interrupt (INT, TERM, HUP), deletes the copies made so far (a partial one
# too), leaves the originals and the settings as they were, and says so, naming every copy it couldn't remove; an
# original a failed delete leaves is deleted by running it again. A move that stopped without that (its process
# killed) is finished with --finish or undone with --undo, once its copies check out against their originals.
# --dry-run says what it would copy, from and to where, the sizes and the free space, and changes nothing (exit 1
# when there isn't room).
vm_move() { # NAME --storage LOC [--confirm NAME] [--dry-run] [--finish | --undo]
  local name="" loc="" confirm_name="" dry=0 yes_given=0 finish=0 undo=0 args=("$@") v a first item n from full used
  local mac mid cur rc TAB=$'\t'
  local usage="vm move NAME --storage LOC [--confirm NAME] [--dry-run] [--finish | --undo]"
  sa_check metacomputer "$usage" 1 1 "--dry-run --finish --undo --yes -y" "--storage= --confirm=" "$@" || return 0
  while [ $# -gt 0 ]; do
    case "$1" in
      --storage) vc_once --storage; [ $# -ge 2 ] || die "--storage needs one of the runner's storage locations"; loc="$2"; shift ;;
      --storage=*) vc_once --storage; loc="${1#*=}" ;;
      --confirm) vc_once --confirm; [ $# -ge 2 ] || die "--confirm needs the VM's name"; confirm_name="$2"; shift ;;
      --confirm=*) vc_once --confirm; confirm_name="${1#*=}" ;;
      --dry-run) dry=1 ;;
      --finish) finish=1 ;;
      --undo) undo=1 ;;
      --yes|-y) yes_given=1 ;;
      -*) die "unknown option $1 (metacomputer $usage)" ;;
      *) [ -z "$name" ] || die "one VM at a time (got '$name' and '$1')"; name="$1" ;;
    esac
    shift
  done
  [ -n "$name" ] && [ -n "$loc" ] || die "usage: metacomputer $usage"
  [ "$finish$undo" != 11 ] || die "--finish or --undo, not both; nothing was moved"
  mc_valid_vm_name "$name" || die "'$name' isn't a VM name"
  case "$loc" in -*|ephemeral|*[!A-Za-z0-9_-]*)
    die "--storage: '$loc' isn't the name of one of the runner's storage locations (letters, digits, - and _: $LUME config get lists them); nothing was moved" ;;
  esac
  # NAME's own settings (its baseline, lock, runtime folders and settings file), read as vm delete reads them.
  if [ "$VM_NAME" != "$name" ] || [ "${MC_IMPLICIT:-0}" = 1 ]; then
    [ -z "${MC_VM_MOVE_HOP:-}" ] || die "the settings for $name name the VM $VM_NAME; nothing was moved"
    local main_vm=""; [ -f "$MC_MAIN_CONFIG" ] && main_vm="$(mc_file_vm_name "$MC_MAIN_CONFIG")"
    if [ ! -f "$MC_VMS_DIR/$name.env" ] && [ "$main_vm" != "$name" ] && { [ -f "$MC_MAIN_CONFIG" ] || [ "$name" != "$MC_DEFAULT_VM" ]; }; then
      die "this checkout has no settings for a VM named $name, so it doesn't know its baseline, lock or settings file; nothing was moved. metacomputer vm list shows the VMs it has settings for"
    fi
    unset MCOMP_CONFIG MCOMP_VM MCOMP_VM_NOTICE; export MC_VM_MOVE_HOP=1
    exec "$SELF" --vm "$name" vm move ${args[@]+"${args[@]}"}
  fi
  vm_notice
  [ "${MC_REMOTE:-0}" != 1 ] || die "$VM_NAME is a computer elsewhere ($(remote_where)); vm move moves a VM on this Mac between the runner's storage locations. Nothing was moved"
  # A VM this Mac keeps for a controlling Mac (docs/hosts.md): its host agent finds it in the runner by its name alone.
  [ -z "$(vm_hosted_mark "$LOCAL_CONFIG")" ] \
    || die "$VM_NAME is a VM this Mac keeps for a controlling Mac (docs/hosts.md), whose host agent finds it in the runner by its name alone, so it isn't moved to another storage location; nothing was moved"
  [ "$MC_SETTINGS_KIND" != defaults ] || die "the main VM has no settings file (config/local.env) to keep its storage location in; ./install.sh writes one. Nothing was moved"
  command -v "$LUME" >/dev/null 2>&1 || die "the VM runner $LUME isn't installed; nothing was moved"
  if [ "$dry" = 0 ]; then
    # Its lock from here to the end (no build, reset, start or delete of it meanwhile), then the handoff hold: while the
    # user has it, it waits (but at their own terminal), held to the end (scripts/lib.sh script_handoff_hold).
    vm_lock_or_die "metacomputer vm move $VM_NAME"
    script_handoff_hold || exit 4
  fi
  # The identity rule (every other settings file read cleanly, no VM's folder in the runner's storage), then where it's
  # kept now and LOC.
  mc_identity_check --no-ports || die "not moving $VM_NAME: $MC_REFUSAL. Nothing was copied"
  vm_move_places
  vm_move_plan
  printf '%s\n' "This moves $VM_NAME to the runner's storage location $loc ($dest):"
  if [ ${#MV_COPY[@]} -gt 0 ] && [ "$undo" = 0 ]; then
    printf '%s\n' "It copies, checks each copy (its MAC address kept), and then deletes the originals:" "$MV_ROOM"
  fi
  [ ${#MV_THERE[@]} -eq 0 ] || printf '%s\n' "  kept there already: ${MV_THERE[*]}"
  for item in ${MV_LEFT[@]+"${MV_LEFT[@]}"}; do
    printf '%s\n' "  deletes ${item%%"$TAB"*}'s original in $(vm_move_field "$item" 2), left by an earlier move (its copy in $loc is the same)"
  done
  # An earlier move that stopped before its settings were written (its process killed): its copies in LOC check out
  # against their originals. Finished (--finish) or undone (--undo) only when asked, never guessed.
  if [ ${#MV_MATCH[@]} -gt 0 ]; then
    a=""; for item in "${MV_MATCH[@]}"; do a="${a:+$a, }${item%%"$TAB"*}"; done
    if [ "$finish$undo" = 00 ]; then
      die "an earlier move of $VM_NAME to $loc stopped before its settings were written: $a ha$([ ${#MV_MATCH[@]} = 1 ] && echo s || echo ve) a copy in $loc that checks out against its original. Finish it: metacomputer vm move $VM_NAME --storage $loc --finish --confirm $VM_NAME (those copies kept, the rest copied, VM_STORAGE=$loc written, the originals deleted); or undo it: metacomputer vm move $VM_NAME --storage $loc --undo --confirm $VM_NAME (those copies in $loc deleted; the originals and the settings stay). Nothing was changed"
    fi
    if [ "$undo" = 1 ]; then printf '%s\n' "  --undo: deletes the copies in $loc an earlier move left ($a); the originals and the settings stay"
    else printf '%s\n' "  --finish: keeps the copies in $loc an earlier move left ($a), each checked again"; fi
  elif [ "$finish$undo" != 00 ]; then
    die "--finish and --undo are for a move of $VM_NAME to $loc that stopped before its settings were written, and there's none; nothing was changed"
  fi
  if [ "$undo" = 0 ] && [ ${#MV_COPY[@]} -eq 0 ] && [ ${#MV_LEFT[@]} -eq 0 ] && [ ${#MV_MATCH[@]} -eq 0 ]; then
    if [ "${VM_STORAGE:-}" = "$loc" ]; then ok "$VM_NAME is kept in $loc already; nothing to do"; return 0; fi
    [ ${#MV_THERE[@]} -gt 0 ] || printf '%s\n' "  nothing of it is in the runner yet: its next build goes to $loc"
  fi
  [ "$undo" = 1 ] || printf '%s\n' "Then $MC_SETTINGS_LABEL says VM_STORAGE=$loc (each copy is checked before that, and the originals are deleted only after it)."
  if [ "$dry" = 1 ]; then
    [ "$undo" = 1 ] || [ "$MV_ROOM_OK" = 1 ] || die "not enough room in $loc for this move (above); nothing was copied"
    ok "dry run: nothing was copied, written or deleted"
    return 0
  fi
  [ "$undo" = 1 ] || [ "$MV_ROOM_OK" = 1 ] || die "not enough room in $loc for this move (above); nothing was copied"
  # The typed name guards against a slip, not against a program (as vm delete's). Never --yes.
  if [ -n "$confirm_name" ]; then
    [ "$confirm_name" = "$VM_NAME" ] || die "--confirm names '$confirm_name', not $VM_NAME; nothing was moved"
  else
    [ -t 0 ] || die "moving a VM needs its name typed: run this in a terminal, or add --confirm $VM_NAME$([ "$yes_given" = 0 ] || echo ' (--yes doesn'"'"'t count)'). Nothing was moved"
    printf 'Type the name of the VM to move it (%s): ' "$VM_NAME"
    IFS= read -r v || v=""
    [ "$v" = "$VM_NAME" ] || die "that isn't $VM_NAME; nothing was moved"
  fi
  expect_guard
  # Its owners lock from here to the end, so no session can claim it; then everything is checked again: whatever
  # changed while you were confirming refuses.
  ( umask 077; mkdir -p "$RUN_DIR/owners" ) 2>/dev/null
  exec 6>>"$RUN_DIR/owners/.lock" || die "can't open $VM_NAME's owners lock; nothing was moved"
  lock_fd_take 6 "${MCOMP_LOCK_WAIT:-10}" || die "a session holds $VM_NAME's owners lock; nothing was moved (metacomputer --vm $VM_NAME who)"
  first="$MV_SIG"
  vm_move_places
  vm_move_plan
  [ "$MV_SIG" = "$first" ] || die "$VM_NAME changed while you were confirming; nothing was moved. Run this again"
  if [ "$undo" = 1 ]; then vm_move_undo_earlier; return $?; fi
  [ "$MV_ROOM_OK" = 1 ] || die "not enough room in $loc for this move (above); nothing was copied"
  # An interrupt from here until the settings are written deletes the copies made (vm_move_interrupted).
  MV_MADE=(); MV_SET=0
  trap 'vm_move_interrupted INT 2' INT; trap 'vm_move_interrupted TERM 15' TERM; trap 'vm_move_interrupted HUP 1' HUP
  # 1. The copies, each checked; an earlier move's (--finish), checked again. A failure deletes the ones made now
  # (vm_move_undo) and stops.
  for item in ${MV_MATCH[@]+"${MV_MATCH[@]}"}; do
    IFS=$'\t' read -r n from full used mac mid <<<"$item"
    vm_move_check_copy "$n" "$full" "$mac" "$mid" || vm_move_undo "the copy of $n an earlier move left in $loc didn't check out: $MC_REFUSAL"
    ok "$n: the copy in $loc an earlier move left checked again (its MAC address $mac)"
  done
  for item in ${MV_COPY[@]+"${MV_COPY[@]}"}; do
    IFS=$'\t' read -r n from full used mac mid <<<"$item"
    # The clone's guard: LOC still the folder the move began with, nothing in it acted on yet (the clone makes its
    # folder), and the source, the folder that must stay, still the original the plan recorded (a source replaced in
    # place is never copied).
    a="$(MC_LOC="$from" vm_dir "$n" 2>/dev/null)" || vm_move_undo "not copying $n: where it is kept in $from can not be told"
    vm_move_guard "$n" "" "" "$a" "$(vm_move_recorded "$n")" || vm_move_undo "not copying $n: $MC_REFUSAL"
    { [ ! -e "$dest/$n" ] && [ ! -L "$dest/$n" ]; } || vm_move_undo "$dest/$n appeared meanwhile (not this move's)"
    say "copying $n from $from to $loc (up to $(vm_human "$full") written)"
    MV_MADE+=("$n$TAB$from")
    # The clone and the pin of what it made (vm_move_pin), as one step: a signal meanwhile is held until both are
    # done (never a copy made and not pinned), then acted on.
    MV_PENDING=""; trap 'MV_PENDING="INT 2"' INT; trap 'MV_PENDING="TERM 15"' TERM; trap 'MV_PENDING="HUP 1"' HUP
    rc=0; "$LUME" clone "$n" "$n" --source-storage "$from" --dest-storage "$loc" >/dev/null || rc=$?
    [ "$rc" != 0 ] || vm_move_pin "$n"
    trap 'vm_move_interrupted INT 2' INT; trap 'vm_move_interrupted TERM 15' TERM; trap 'vm_move_interrupted HUP 1' HUP
    [ -z "$MV_PENDING" ] || vm_move_interrupted $MV_PENDING
    [ "$rc" = 0 ] || vm_move_undo "copying $n to $loc failed (above)"
    vm_move_check_copy "$n" "$full" "$mac" "$mid" || vm_move_undo "the copy of $n in $loc didn't check out: $MC_REFUSAL"
    ok "$n copied to $loc and checked (its MAC address $mac kept)"
  done
  # 2. The setting, read back as every command reads it, once LOC and every copy are checked again (vm_move_guard: LOC
  # still the folder the move began with, each copy still the one pinned). A failure puts the file back and deletes
  # the copies.
  vm_move_guard_copies || vm_move_undo "not writing VM_STORAGE=$loc: $MC_REFUSAL"
  # A signal meanwhile is held until what the file says is known, then acted on: never copies deleted while it names LOC.
  MV_PENDING=""; trap 'MV_PENDING="INT 2"' INT; trap 'MV_PENDING="TERM 15"' TERM; trap 'MV_PENDING="HUP 1"' HUP
  rc=0; vm_move_set_storage || rc=$?
  [ "$rc" != 2 ] || die "$MC_REFUSAL"
  trap 'vm_move_interrupted INT 2' INT; trap 'vm_move_interrupted TERM 15' TERM; trap 'vm_move_interrupted HUP 1' HUP
  [ -z "$MV_PENDING" ] || vm_move_interrupted $MV_PENDING
  [ "$rc" = 0 ] || vm_move_undo "VM_STORAGE=$loc couldn't be written in $MC_SETTINGS_LABEL ($MC_REFUSAL); the file is as it was"
  ok "$MC_SETTINGS_LABEL: VM_STORAGE=$loc"
  # 3. Only now the originals, each through vm move's one delete (vm_move_delete: still the folder its plan saw (its
  # identity, MV_IDS), and the folder the runner would delete,
  # resolved now, and its copy's, apart; then runner_delete, named by its location).
  local gone=() kept=()
  for item in ${MV_COPY[@]+"${MV_COPY[@]}"} ${MV_LEFT[@]+"${MV_LEFT[@]}"} ${MV_MATCH[@]+"${MV_MATCH[@]}"}; do
    n="${item%%"$TAB"*}"; from="$(vm_move_field "$item" 2)"
    if vm_move_delete "$n" "$from" "$loc" "$(vm_move_recorded "$n")" "$(vm_move_pinned "$n")"; then gone+=("$n")
    else kept+=("$n (in $from${MV_DEL_PATH:+, $MV_DEL_PATH}: $MC_REFUSAL; not deleted)"); fi
  done
  trap - INT TERM HUP
  emit_event lifecycle vm_moved info "The VM $VM_NAME was moved to the storage location $loc" "" "name=$VM_NAME" "storage=$loc"
  [ ${#gone[@]} -eq 0 ] || ok "deleted the originals: ${gone[*]}"
  if [ ${#kept[@]} -gt 0 ]; then
    warn "$VM_NAME is kept in $loc now, but these originals couldn't be deleted (above) and still take space: ${kept[*]}. metacomputer vm move $VM_NAME --storage $loc deletes them once it can"
    return 1
  fi
  say "$VM_NAME is kept in $loc ($dest). Its drive must be connected whenever it's used (docs/storage.md, \"Where VMs live\")"
}
# ITEM N: the Nth tab-separated field of one of vm move's plan items (fields may not be empty).
vm_move_field() { local IFS=$'\t' f; read -r -a f <<<"$1"; printf '%s' "${f[$(($2 - 1))]:-}"; }
# Where vm move's VM is kept now and where it goes (vm_move's loc; sets its dest): each checked now (mc_storage_check:
# listed, its folder there, no VM's folder or the checkout, no other location's folder or inside one). Where it's kept
# now is VM_STORAGE, else the runner's default location: the runner leaves out a location whose folder isn't there, so
# without this a VM on a drive that isn't connected would look like one with nothing to move.
vm_move_places() {
  local cur="${VM_STORAGE:-}"
  if [ -z "$cur" ]; then
    cur="$(mc_default_location)" || die "not moving $VM_NAME: where it's kept now (the runner's default storage location) can't be told: $MC_REFUSAL. Nothing was copied"
  fi
  if [ "$cur" != "$loc" ]; then
    mc_storage_check "$cur" || die "not moving $VM_NAME: where it's kept now ($([ -n "${VM_STORAGE:-}" ] && echo "VM_STORAGE=$cur" || echo "the runner's default storage location, $cur")): $MC_REFUSAL. Nothing was copied"
  fi
  mc_storage_check "$loc" || die "not moving $VM_NAME: --storage $loc: $MC_REFUSAL. Nothing was copied"
  dest="$MC_STORAGE_PATH"
}
# What vm move does, from the runner's list, before its prompt and again after it (under the owners lock): MV_COPY
# (NAME FROM FULL USED MAC MACHINE_ID, tab-separated), MV_THERE, MV_LEFT and MV_MATCH (NAME FROM FULL - MAC MACHINE_ID:
# an original an earlier move left, and a copy an earlier move that stopped made), MV_ROOM (what it writes and the
# room there) and MV_ROOM_OK, MV_SIG to compare. Dies with the reason: a name the runner keeps in two locations that
# aren't one VM's copy and original; anything of it running, or not told stopped, in either location (its runner's
# state, its own run process: vm_settled_status, named by the location the plan found it in); an original its delete
# would refuse (a link, say: checked now, before anything is copied); an original's folder that is its copy's, or the
# location's, or inside it or holding it; or something in LOC already where a copy would go. Uses vm_move's loc, dest.
vm_move_plan() {
  local out plan kind n from full used mac mid st d why=() items="" a b c TAB=$'\t' p
  MV_COPY=(); MV_THERE=(); MV_LEFT=(); MV_MATCH=(); MV_IDS=(); MV_CIDS=(); MV_ROOM=""; MV_ROOM_OK=1
  # LOC's folder as it physically is now (its device and inode): part of the signature, so another folder put at that
  # path while the move is confirmed (another drive mounted there, say) refuses it.
  MV_DESTID="$(vm_move_ident "$dest")" || die "not moving $VM_NAME: the storage location $loc's folder ($dest) can't be read; nothing was copied"
  out="$("$LUME" ls --format json 2>/dev/null)" || die "couldn't list the VMs with $LUME, so it can't tell what to move; nothing was copied"
  plan="$(printf '%s' "$out" | "$PY" "$LAB_ROOT/lib/vms.py" move-plan --vm "$VM_NAME" --baseline "$BASELINE_NAME" \
            --dest "$loc" --setting "${VM_STORAGE:-}")" || die "not moving $VM_NAME: ${plan:-lib/vms.py gave no answer}"
  while IFS=$'\t' read -r kind n from full used mac mid st; do
    case "$kind" in
      copy)  MV_COPY+=("$n$TAB$from$TAB$full$TAB$used$TAB$mac$TAB$mid") ;;
      there) MV_THERE+=("$n") ;;
      left)  MV_LEFT+=("$n$TAB$from$TAB$full$TAB$used$TAB$mac$TAB$mid") ;;
      match) MV_MATCH+=("$n$TAB$from$TAB$full$TAB$used$TAB$mac$TAB$mid") ;;
      *) continue ;;
    esac
    # Each, in the location the runner has it in, and its copy in LOC (an original left, a match): stopped, by the
    # runner's word and its run process (vm_settled_status), or the move refuses.
    for p in "$from" $([ "$kind" = left ] || [ "$kind" = match ] && printf '%s' "$loc"); do
      a="$(MC_LOC="$p" vm_settled_status "$n" </dev/null 2>/dev/null)"     # (not the plan's lines: they're this loop's)
      [ "$a" = stopped ] || why+=("$n (in $p) is ${a:-not answering}")
    done
  done <<<"$plan"
  # ...and the VM's own run process, wherever the VM is (or isn't).
  if a="$(vm_run_pid "$VM_NAME")"; then why+=("its run process (pid $a) is still there"); fi
  "$PY" "$LAB_ROOT/lib/owners.py" check >/dev/null 2>&1 || why+=("a session is using it (metacomputer --vm $VM_NAME who)")
  if [ ${#why[@]} -gt 0 ]; then
    a=""; for d in "${why[@]}"; do a="${a:+$a; }$d"; done
    die "not moving $VM_NAME: $a. Stop it, or wait for the session to end, then run this again; nothing was copied"
  fi
  for d in ${MV_COPY[@]+"${MV_COPY[@]}"} ${MV_LEFT[@]+"${MV_LEFT[@]}"} ${MV_MATCH[@]+"${MV_MATCH[@]}"}; do
    IFS=$'\t' read -r n from full used mac mid <<<"$d"
    # Its original's folder, from the runner's own word, and runner_delete's own check of it, now: one it would refuse
    # to delete afterwards (a link into another drive, say) refuses the move before anything is copied.
    a="$(MC_LOC="$from" vm_dir "$n" 2>&1)" || die "not moving $VM_NAME: where $n is kept in $from can't be told ($a); nothing was copied"
    # ...recorded as the folder it physically is: step 3 deletes it only while the runner's word still leads there.
    b="$(vm_move_ident "$a")" || die "not moving $VM_NAME: $n's folder in $from ($a) can't be read; nothing was copied"
    MV_IDS+=("$n$TAB$b")
    "$PY" -B "$LAB_ROOT/lib/safedelete.py" check-runner -- "$a" \
      || die "not moving $VM_NAME: $n's folder in $from ($a) couldn't be deleted after the copy (above); nothing was copied"
    # Never one folder under two names: the original's folder and LOC's (a copy goes inside it), and an earlier copy's.
    b="$("$PY" "$LAB_ROOT/lib/vms.py" apart --home "$MC_SYS_HOME" "$a" "$dest" 2>&1)" \
      || die "not moving $VM_NAME: $n's folder in $from and the storage location $loc aren't apart ($b), so a copy and its original could be one; nothing was copied or deleted"
    if [ "$(vm_move_field "$d" 4)" = - ]; then     # an original left, or a match: its copy in LOC is there already
      c="$(MC_LOC="$loc" vm_dir "$n" 2>&1)" || die "not moving $VM_NAME: where $n's copy is kept in $loc can't be told ($c); nothing was changed"
      # ...pinned as the folder it physically is (MV_CIDS): --undo deletes that folder only.
      b="$(vm_move_ident "$c")" || die "not moving $VM_NAME: $n's copy in $loc ($c) can't be read; nothing was changed"
      MV_CIDS+=("$n$TAB$b")
      b="$("$PY" "$LAB_ROOT/lib/vms.py" apart --home "$MC_SYS_HOME" "$a" "$c" 2>&1)" \
        || die "not moving $VM_NAME: $n in $from and its copy in $loc aren't apart ($b), so they could be one; nothing was changed"
      continue
    fi
    # A copy: nothing in LOC where it would go.
    { [ ! -e "$dest/$n" ] && [ ! -L "$dest/$n" ]; } \
      || die "not moving $VM_NAME: $dest/$n exists already (not a VM the runner lists there: a folder of that name, or half a copy); move it out of the way first. Nothing was copied"
    items="$items$n$TAB$from$TAB$a$TAB$full$TAB$used"$'\n'
  done
  if [ -n "$items" ]; then
    a=0; MV_ROOM="$(printf '%s' "$items" | "$PY" "$LAB_ROOT/lib/vms.py" move-room --dest-path "$dest" \
                     --min-free-gb "${IMPORT_MIN_FREE_GB:-10}")" || a=$?
    case "$a" in 0) ;; 3) MV_ROOM_OK=0 ;; *) die "not moving $VM_NAME: ${MV_ROOM:-lib/vms.py gave no answer about the room it needs}; nothing was copied" ;; esac
  fi
  MV_SIG="copy=${MV_COPY[*]:-} there=${MV_THERE[*]:-} left=${MV_LEFT[*]:-} match=${MV_MATCH[*]:-} ids=${MV_IDS[*]:-} cids=${MV_CIDS[*]:-} dest=$dest destid=$MV_DESTID settings=$(shasum -a 256 "$LOCAL_CONFIG" 2>/dev/null | cut -c1-16)"
}
# NAME FULL MAC MACHINE_ID: the copy vm move made of NAME in its loc, checked: the runner lists it there with the
# original's disk size; its MAC address (and its machine identifier, when the original has one: "-" for none) set
# back to the original's when the clone got new ones, and read back; its folder the runner's own word for it, in
# LOC's, a VM's folder of its own with that MAC address (vm_dir_is). Status 1 with the reason in MC_REFUSAL.
vm_move_check_copy() {
  local n="$1" full="$2" mac="$3" mid="$4" got gl gf gm gi set=() d
  got="$("$LUME" get "$n" --storage "$loc" --format json 2>/dev/null | "$PY" "$LAB_ROOT/lib/vms.py" copy-facts --name "$n")" \
    || { MC_REFUSAL="the runner doesn't describe it in $loc (${got:-no answer})"; return 1; }
  IFS=$'\t' read -r gl gf gm gi <<<"$got"
  [ "$gl" = "$loc" ] || { MC_REFUSAL="the runner keeps it in $gl, not $loc"; return 1; }
  [ "$gf" = "$full" ] || { MC_REFUSAL="its disk is $gf bytes, the original's $full"; return 1; }
  # The guard, before anything is set on it: LOC the folder the move began with, the runner's folder for the copy in
  # it, and that folder the one pinned for it (right after its clone, or by the plan for an earlier move's copy).
  d="$(MC_LOC="$loc" vm_dir "$n" 2>/dev/null)" || { MC_REFUSAL="the runner's folder for it in $loc can't be told"; return 1; }
  [ "$d" = "$dest/$n" ] || { MC_REFUSAL="the runner keeps it at $d, not in $dest"; return 1; }
  vm_move_guard "$n" "$d" "$(vm_move_pinned "$n")" || return 1
  MC_LOC="$loc" vm_dir_is "$d" "$n" || { MC_REFUSAL="$d isn't a VM's own folder with its disk and the runner's MAC address for it"; return 1; }
  [ "$gm" = "$mac" ] || set+=(--mac-address "$mac")
  [ "$mid" = - ] || [ "$gi" = "$mid" ] || set+=(--machine-identifier "$mid")
  if [ ${#set[@]} -gt 0 ]; then
    "$LUME" set "$n" --storage "$loc" "${set[@]}" >/dev/null 2>&1 || { MC_REFUSAL="its MAC address couldn't be set back to $mac"; return 1; }
    got="$("$LUME" get "$n" --storage "$loc" --format json 2>/dev/null | "$PY" "$LAB_ROOT/lib/vms.py" copy-facts --name "$n")" \
      || { MC_REFUSAL="the runner doesn't describe it in $loc after its MAC address was set"; return 1; }
    IFS=$'\t' read -r gl gf gm gi <<<"$got"
    [ "$gm" = "$mac" ] || { MC_REFUSAL="its MAC address is $gm, not the original's $mac"; return 1; }
    [ "$mid" = - ] || [ "$gi" = "$mid" ] || { MC_REFUSAL="its machine identifier isn't the original's"; return 1; }
  fi
  # ...and read back the same: still that folder, now with the original's MAC address.
  d="$(MC_LOC="$loc" vm_dir "$n" 2>/dev/null)" || { MC_REFUSAL="the runner's folder for it in $loc can't be told"; return 1; }
  [ "$d" = "$dest/$n" ] || { MC_REFUSAL="the runner keeps it at $d, not in $dest"; return 1; }
  vm_move_guard "$n" "$d" "$(vm_move_pinned "$n")" || return 1
  MC_LOC="$loc" vm_dir_is "$d" "$n" || { MC_REFUSAL="$d isn't a VM's own folder with its disk and that MAC address"; return 1; }
}
# SIGNAL NUMBER: vm move interrupted (INT, TERM, HUP). Before its settings say VM_STORAGE=LOC: the copies made so far
# deleted (vm_move_undo), and the exit is the signal's (128 + NUMBER). After: nothing undone (the VM is kept in LOC
# now); what's left of the originals is said, for the move run again to delete.
vm_move_interrupted() {
  trap - INT TERM HUP
  if [ "${MV_SET:-0}" = 1 ]; then
    printf '%s\n' "metacomputer: vm move interrupted ($1) after $MC_SETTINGS_LABEL said VM_STORAGE=$loc: $VM_NAME is kept in $loc; originals not yet deleted stay where they were, and metacomputer vm move $VM_NAME --storage $loc deletes them" >&2
    exit $((128 + $2))
  fi
  MV_UNDO_RC=$((128 + $2)) vm_move_undo "interrupted ($1)"
}
# FOLDER -> its physical identity (lib/vms.py ident: device, inode, the part not made yet), to compare; status 1 when
# it can't be read.
vm_move_ident() { "$PY" "$LAB_ROOT/lib/vms.py" ident --home "$MC_SYS_HOME" "$1" 2>/dev/null; }
# LOC, checked again as a place for the copies (mc_storage_check) and still the folder the plan saw: the same path
# (MC_STORAGE_PATH is DEST) and the same device and inode (MV_DESTID). Another drive mounted at that path, or the
# location repointed, between two copies or before the setting: status 1, with the reason in MC_REFUSAL.
vm_move_dest_same() {
  local id
  mc_storage_check "$loc" || return 1
  [ "$MC_STORAGE_PATH" = "$dest" ] || { MC_REFUSAL="it names $MC_STORAGE_PATH now, not $dest, where this move began"; return 1; }
  id="$(vm_move_ident "$dest")" && [ "$id" = "$MV_DESTID" ] \
    || { MC_REFUSAL="its folder, $dest, isn't the one this move began with (another drive or folder at that path now)"; return 1; }
}
# NAME -> the identity vm move's plan recorded for NAME's original (MV_IDS); "" when it has none.
vm_move_recorded() {
  local x TAB=$'\t'
  for x in ${MV_IDS[@]+"${MV_IDS[@]}"}; do [ "${x%%"$TAB"*}" != "$1" ] || { printf '%s' "${x#*"$TAB"}"; return 0; }; done
}
# NAME -> the identity pinned for NAME's copy in LOC (MV_CIDS: by the plan for an earlier move's copy, by vm_move_pin
# for one step 1 made); "" when it has none, and then nothing of it is deleted.
vm_move_pinned() {
  local x TAB=$'\t'
  for x in ${MV_CIDS[@]+"${MV_CIDS[@]}"}; do [ "${x%%"$TAB"*}" != "$1" ] || { printf '%s' "${x#*"$TAB"}"; return 0; }; done
}
# NAME: the copy step 1's clone of NAME just made (it succeeded) pinned by its physical identity (MV_CIDS), right after
# the clone returned: the folder the runner says it made (vm_dir in LOC), and only while LOC is the folder the move
# began with (vm_move_dest_same), that folder sits directly in it (DEST/NAME, in DEST's device and inode) and is the
# runner's VM (vm_dir_is: its disk, the MAC address the runner gave the copy). Anything else, a clone that failed
# among it, pins nothing, and what isn't pinned is never deleted (it's named instead).
vm_move_pin() {
  local d id TAB=$'\t'
  vm_move_dest_same || return 0
  d="$(MC_LOC="$loc" vm_dir "$1" 2>/dev/null)" && [ "$d" = "$dest/$1" ] || return 0
  id="$(vm_move_ident "$(dirname "$d")")" && [ "$id" = "$MV_DESTID" ] || return 0
  MC_LOC="$loc" vm_dir_is "$d" "$1" || return 0      # the runner's VM there: its disk, the MAC address it gave it
  id="$(vm_move_ident "$d")" && MV_CIDS+=("$1$TAB$id")
  return 0
}
# NAME FOLDER WANT [KEEPFOLDER KEEP]: vm move's one guard, run before everything it writes, sets or deletes (a clone, a
# pin, a `lume set`, the setting, every delete): LOC still the folder the move began with (vm_move_dest_same: its path,
# device and inode); FOLDER, the one acted on, of the identity recorded or pinned for it (WANT; none for a clone, which
# makes its folder); and KEEPFOLDER, the one that must stay, of its recorded identity (KEEP). Status 1 with the reason in
# MC_REFUSAL: nothing is done then.
vm_move_guard() {
  local id
  vm_move_dest_same || return 1
  if [ -n "$2" ]; then
    [ -n "$3" ] || { MC_REFUSAL="which folder $1 should be can not be told (this move never recorded or pinned one)"; return 1; }
    id="$(vm_move_ident "$2")" && [ "$id" = "$3" ] \
      || { MC_REFUSAL="the runner keeps $1 at $2 now, not the folder this move meant"; return 1; }
  fi
  if [ $# -ge 4 ]; then
    [ -n "$5" ] || { MC_REFUSAL="which folder of $1 must stay can not be told"; return 1; }
    id="$(vm_move_ident "$4")" && [ "$id" = "$5" ] \
      || { MC_REFUSAL="$1's folder at $4 isn't the one this move recorded, so nothing is done"; return 1; }
  fi
  return 0
}
# Before the setting: vm_move_guard for every copy in LOC (made now, or by an earlier move: each still the folder pinned
# for it), and LOC itself.
vm_move_guard_copies() {
  local item n d
  vm_move_dest_same || return 1
  for item in ${MV_COPY[@]+"${MV_COPY[@]}"} ${MV_MATCH[@]+"${MV_MATCH[@]}"} ${MV_LEFT[@]+"${MV_LEFT[@]}"}; do
    n="${item%%"$TAB"*}"
    d="$(MC_LOC="$loc" vm_dir "$n" 2>/dev/null)" || { MC_REFUSAL="where $n's copy is kept in $loc can not be told"; return 1; }
    vm_move_guard "$n" "$d" "$(vm_move_pinned "$n")" || return 1
  done
}
# NAME IN OTHER WANT KEEP [--partial]: vm move's one way to delete (an original, a copy it made, an earlier move's
# copy). Every delete names the identity it expects for the folder it removes (WANT) and for the folder that must
# stay (KEEP: NAME's folder in OTHER, its copy or its original), both recorded before (lib/vms.py ident: an original's
# by the plan, MV_IDS; a copy's pinned by the plan or right after step 1 made it, MV_CIDS), never computed at delete
# time. NAME in the runner's storage location IN is deleted through runner_delete, named by IN, only when the folder
# that delete takes (vm_dir, resolved now from the runner's own settings, never a path kept from before) has WANT's
# identity, NAME's folder in OTHER (resolved now too) has KEEP's, and the two are apart (lib/vms.py apart: never one
# folder under two names, nor one inside the other); it's read back gone afterwards. --partial: when the runner
# doesn't list it in LOC, a folder of that name in DEST (LOC's folder, held to MV_DESTID by the guard) that was pinned
# for it is deleted through safe-rmtree.sh after the same checks. MV_DEL_PATH: the folder (when it was
# told). Status: 0 deleted; 2 nothing of it in IN; 3 not deleted, a folder not told, not the one recorded or not apart
# (never deleted on a guess); 4 not deleted, the runner's list not to be had; 1 the delete failed or it's still
# there. MC_REFUSAL says why.
vm_move_delete() {
  local n="$1" in="$2" other="$3" want="$4" keep="$5" partial="${6:-}" st p o out
  MV_DEL_PATH=""; MC_REFUSAL=""
  st="$(MC_LOC="$in" vm_lookup "$n" 2>/dev/null)" || { MC_REFUSAL="the runner's list of $in couldn't be had"; return 4; }
  if [ "$st" = present ]; then
    p="$(MC_LOC="$in" vm_dir "$n" 2>/dev/null)" || { MC_REFUSAL="the folder the runner keeps it in, in $in, can not be told"; return 3; }
  elif [ "$partial" = --partial ] && [ "$in" = "$loc" ] && { [ -e "$dest/$n" ] || [ -L "$dest/$n" ]; }; then
    p="$dest/$n"            # (LOC's folder by path: the guard below holds it to DEST's device and inode too)
  else
    MC_REFUSAL="nothing of it is in $in"; return 2
  fi
  MV_DEL_PATH="$p"
  o="$(MC_LOC="$other" vm_dir "$n" 2>/dev/null)" || { MC_REFUSAL="its folder in $other can not be told, so whether the two are one can not be told"; return 3; }
  # The guard (vm_move_guard): LOC still the folder the move began with, P the folder meant (WANT), O the one that must
  # stay (KEEP). A location repointed meanwhile, or a folder replaced in place, never has anything deleted.
  vm_move_guard "$n" "$p" "$want" "$o" "$keep" || return 3
  out="$("$PY" "$LAB_ROOT/lib/vms.py" apart --home "$MC_SYS_HOME" "$p" "$o" 2>&1)" || { MC_REFUSAL="${out:-lib/vms.py gave no answer}"; return 3; }
  if [ "$st" = present ]; then
    out="$(MC_LOC="$in" runner_delete "$n" 2>&1 >/dev/null)" || { MC_REFUSAL="${out:-the runner did not delete it}"; return 1; }
    [ "$(MC_LOC="$in" vm_lookup "$n" 2>/dev/null)" = absent ] || { MC_REFUSAL="the runner still lists it"; return 1; }
  else
    out="$("$LAB_ROOT/scripts/safe-rmtree.sh" "$p" 2>&1)" || { MC_REFUSAL="${out:-safe-rmtree.sh did not delete it}"; return 1; }
    { [ ! -e "$p" ] && [ ! -L "$p" ]; } || { MC_REFUSAL="it is still there"; return 1; }
  fi
  return 0
}
# REASON: vm move's failure (or interrupt) before its settings say VM_STORAGE=LOC: every copy it made, or began, in
# LOC (MV_MADE: NAME and the location its original is in) deleted again through vm_move_delete (one the runner lists
# through runner_delete, in LOC; a partial folder it doesn't through lib/safedelete.py, its real answer read; each only
# when its folder, resolved now, and its original's are apart), the originals and the settings left as they were; then
# it stops (exit 1, or MV_UNDO_RC), saying so and naming, with its path, every copy it couldn't delete or can't tell
# is gone (LOC's drive not reachable, or the runner's list not to be had): never one left out.
vm_move_undo() {
  local item n from rc p gone=() kept=() same=() unpinned=() TAB=$'\t'
  for item in ${MV_MADE[@]+"${MV_MADE[@]}"}; do
    n="${item%%"$TAB"*}"; from="${item#*"$TAB"}"
    # Never pinned (its clone failed, or what it made couldn't be verified in LOC): never deleted, only named, as
    # unpinned, where the move made its copies and where the runner says it is (when that can be read: a location
    # repointed meanwhile is elsewhere), whether or not DEST can be reached now.
    if [ -z "$(vm_move_pinned "$n")" ]; then
      p="$(MC_LOC="$loc" vm_dir "$n" 2>/dev/null)" || p=""
      if [ ! -d "$dest" ]; then
        unpinned+=("$n: may be left at $dest/$n (the drive wasn't reachable)$([ -z "$p" ] || [ "$p" = "$dest/$n" ] || printf ' (the runner keeps it at %s)' "$p")")
      elif { [ -e "$dest/$n" ] || [ -L "$dest/$n" ]; } || [ -n "$p" ] || [ "$(MC_LOC="$loc" vm_lookup "$n" 2>/dev/null)" != absent ]; then
        unpinned+=("$n at $dest/$n$([ -z "$p" ] || [ "$p" = "$dest/$n" ] || printf ' (the runner keeps it at %s)' "$p")")
      fi
      continue
    fi
    if [ ! -d "$dest" ]; then kept+=("$n: may be left at $dest/$n (the drive wasn't reachable)"); continue; fi
    rc=0; vm_move_delete "$n" "$loc" "$from" "$(vm_move_pinned "$n")" "$(vm_move_recorded "$n")" --partial || rc=$?
    case "$rc" in
      0) gone+=("$n") ;;
      2) # Nothing of it in LOC now. A copy this move pinned (it made one) is somewhere still: where it was made, on
         # the drive that was there then; said, never guessed at.
         [ -z "$(vm_move_pinned "$n")" ] \
           || kept+=("$n: may be left where this move made it, $dest/$n, on the drive that was there then (it isn't there now)") ;;
      4) kept+=("$n: may be left at $dest/$n ($MC_REFUSAL)") ;;
      3) same+=("$n at ${MV_DEL_PATH:-$dest/$n} ($MC_REFUSAL)") ;;
      *) kept+=("$n at ${MV_DEL_PATH:-$dest/$n} ($MC_REFUSAL)") ;;
    esac
  done
  printf '%s\n' "metacomputer: $1. The originals are untouched and $VM_NAME stays where it was$([ ${#gone[@]} -eq 0 ] || printf '; the copies made in %s were deleted: %s' "$loc" "${gone[*]}")$([ ${#kept[@]} -eq 0 ] || printf '; these copies in %s were NOT deleted, so delete them by hand once you can: %s' "$loc" "$(vm_move_join "${kept[@]}")")$([ ${#same[@]} -eq 0 ] || printf '; and these were NOT deleted, because the folder the runner would delete is not one this move can vouch for (another folder by now, or one that may be its original): delete none of them by hand: %s' "$(vm_move_join "${same[@]}")")$([ ${#unpinned[@]} -eq 0 ] || printf '; and what a copy that failed or was never verified may have left was NOT deleted (only a copy this move made and pinned is): look at each before deleting it by hand: %s' "$(vm_move_join "${unpinned[@]}")")" >&2
  exit "${MV_UNDO_RC:-1}"
}
vm_move_join() { local out="" x; for x in "$@"; do out="${out:+$out; }$x"; done; printf '%s' "$out"; }
# vm move --undo: an earlier move that stopped before its settings were written left copies in LOC that check out
# against their originals (MV_MATCH): each deleted in LOC through vm_move_delete (its folder, resolved now, and its
# original's apart); the originals and the settings stay. Names, with its path, each one it couldn't delete.
vm_move_undo_earlier() {
  local item n from gone=() kept=()
  for item in "${MV_MATCH[@]}"; do
    n="${item%%"$TAB"*}"; from="$(vm_move_field "$item" 2)"
    if vm_move_delete "$n" "$loc" "$from" "$(vm_move_pinned "$n")" "$(vm_move_recorded "$n")"; then gone+=("$n")
    else kept+=("$n in $loc${MV_DEL_PATH:+ at $MV_DEL_PATH} ($MC_REFUSAL; not deleted)"); fi
  done
  [ ${#gone[@]} -eq 0 ] || ok "deleted the copies in $loc an earlier move left: ${gone[*]}; $VM_NAME stays where it was"
  if [ ${#kept[@]} -gt 0 ]; then warn "these copies in $loc were NOT deleted: $(vm_move_join "${kept[@]}")"; return 1; fi
  return 0
}
# VM_STORAGE=LOC in this VM's settings file (vm move): written (settings_set), then read back as every command reads it.
# What the file says decides, never the status of the step that wrote it: a Ctrl-C goes to every program of the command,
# and one stopped right after its work was done says it failed. 0: it says LOC (MV_SET=1). 1: not written, or put back as
# it was, the reason in MC_REFUSAL. 2: it may say LOC and couldn't be put back; nothing may be deleted then, and
# MC_REFUSAL is the whole message.
vm_move_set_storage() {
  local f="$LOCAL_CONFIG" back="$LOCAL_CONFIG.move-backup.$$" sel="" cfg="" got why=""
  [ -f "$f" ] || { MC_REFUSAL="there's no settings file to write it in"; return 1; }
  { cp -p "$f" "$back" && cmp -s "$f" "$back"; } 2>/dev/null || { rm -f "$back"; MC_REFUSAL="couldn't keep a copy of it first"; return 1; }
  settings_set "$f" VM_STORAGE "$loc" || why="$MC_REFUSAL"
  case "$MC_SETTINGS_KIND" in vm) sel="$VM_NAME" ;; config) cfg="$f" ;; esac
  got="$( (trap '' INT TERM HUP; unset MCOMP_VM MCOMP_CONFIG; mc_load_settings "$sel" "$cfg" >/dev/null 2>&1 && printf '%s:%s' "$VM_NAME" "${VM_STORAGE:-}") )"
  if [ "$got" = "$VM_NAME:$loc" ]; then MV_SET=1; rm -f "$back"; return 0; fi
  if cmp -s "$f" "$back"; then
    rm -f "$back"; MC_REFUSAL="${why:-the file is still what it was}"; return 1
  fi
  ( trap '' INT TERM HUP; mv -f "$back" "$f" ) 2>/dev/null
  if [ -e "$back" ] || [ ! -f "$f" ]; then
    MC_REFUSAL="VM_STORAGE=$loc didn't read back from $MC_SETTINGS_LABEL, and the file couldn't be put back as it was. Nothing was deleted: $VM_NAME is where it was, and its copies are in $loc too. The file as it was is $back: put it back (mv), then undo the move: metacomputer vm move $VM_NAME --storage $loc --undo --confirm $VM_NAME"
    return 2
  fi
  MC_REFUSAL="the file it wrote didn't read back as VM_STORAGE=$loc for $VM_NAME"; return 1
}
vm_path() { case "$1" in "$LAB_ROOT"/*) printf '%s' "${1#"$LAB_ROOT"/}" ;; *) mc_tilde "$1" ;; esac; }
vm_human() { "$PY" -I -c 'import sys
try: n = int(sys.argv[1])
except ValueError: print("size unknown"); sys.exit()
print(f"{n / 1e9:.1f} GB" if n >= 1e9 else f"{n / 1e6:.0f} MB")' "${1:-x}"; }
