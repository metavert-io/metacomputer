# macOS's part of bin/metacomputer (sourced by it before any command runs; defines functions only, gs_macos_cli_*):
# `metacomputer macos approve|consents|baseline` (the guest's own command: bin/metacomputer runs it for a computer that
# runs this guest), what `vm create NAME --os macos` adds to a new computer's settings, and the live view (its window on
# this Mac's screen; the runner's loopback live view, for other devices and a VM on a Mac host, is bin/metacomputer's
# view).
#
#   gs_macos_cli_strict SUB ARGS...    its command line, before anything runs (bin/metacomputer mc_strict)
#   gs_macos_cli_run SUB ARGS...       the command, with the computer's settings loaded
#   gs_macos_cli_create_check          vm create: --setup-help, --after-setup and --approve checked, asked once at a
#                                      terminal when they weren't given; sets GS_CREATE_LINES (its settings' lines)
#   gs_macos_cli_after_build NAME      vm create, once the build is done: the approval step at the owner's terminal,
#                                      else the line that starts it
#   gs_macos_cli_view                  view --open: the VM's own window on this Mac's screen
#
# A VM on a Mac host you control (PROVIDER=mac-host) is approved from this Mac too: through its live view (mcomp-vm's
# loopback live view on the host, relayed by the host's agent to this Mac's 127.0.0.1:VNC_PORT, in Screen Sharing), with
# the setup admin's password this Mac made for it at create (typed through that live view on your cue); then the host
# checks the approvals itself and takes the baseline there (`macos baseline` here: the agent's `approved`).
#
# The setup help (MACOS_SETUP_HELP: type, paste, both or none) is the owner's, for the three approvals only:
#  - "type": metacomputer types the setup admin's password into the VM's window, when the person at this terminal says
#    (Return) that the password box their own click opened is there. Through mcomp-vm's typing channel: a socket only
#    a setup run has, which looks like the VM's own keyboard to macOS. So it's never an MCP tool, never in an agent's
#    reach, and it ends with the setup run.
#  - "paste": the setup run shares the clipboard (SHARE_CLIPBOARD for that run only), so the person can paste.
#  - "none": neither; a one-time approval account (an admin with a short password shown only at this terminal)
#    stands in for the setup admin, and is deleted before the baseline (in Users & Groups: macOS refuses it over SSH);
#    an approval left early switches it off.
# After the setup, the defaults every computer has come back (no clipboard), unless MACOS_AFTER_SETUP=keep.

GS_MACOS_KC_SERVICE=metacomputer-macos-admin
GS_MACOS_APPROVER=mcapprove
GS_MACOS_PANES="Privacy_Accessibility Privacy_ScreenCapture"
GS_MACOS_WHERE="the VM's window"      # where the approvals happen: its window here, or its live view (a VM on a Mac host)

gs_macos_cli_strict() { # SUB ARGS...
  local sub="${1:-}"; [ $# -gt 0 ] && shift
  case "$sub" in
    approve)  mc_take "macos approve [--vm NAME]" 0 0 "" "" "$@" ;;
    consents) mc_take "macos consents [--vm NAME] [--json]" 0 0 "--json" "" "$@" ;;
    baseline) mc_take "macos baseline [--vm NAME]" 0 0 "" "" "$@" ;;
    _clone-from) mc_take "macos _clone-from APPROVED (vm create NAME --os macos --from APPROVED runs it)" 1 1 "" "" "$@" ;;
    *) mc_usage_error "usage: metacomputer [--vm NAME] macos approve | consents [--json] | baseline   (nothing was run)" ;;
  esac
}

# The three consents as Cua Driver's own check sees them, as cua: "ACC REC CAP" (each yes, no or ?). The check gets
# SECONDS (default 20) to answer, SSH included (bin/metacomputer run_until): one that doesn't is "? ? ?".
gs_macos_consents_now() { # [SECONDS]
  run_until $(( SECONDS + ${1:-20} )) gssh ops '/usr/local/bin/cua-driver permissions status --json' 2>/dev/null </dev/null | "$PY" -I -c 'import json, sys
try:
    d = json.loads(sys.stdin.read(1 << 20) or "{}")
except ValueError:
    d = {}
d = d if isinstance(d, dict) else {}
def flag(*ks):
    for k in ks:
        v = d.get(k)
        if isinstance(v, dict):
            v = v.get("granted")
        if isinstance(v, bool):
            return "yes" if v else "no"
    return "?"
v = d.get("direct_capture_verification")
st = d.get("direct_capture_status")
cap = "yes" if (isinstance(v, dict) and v.get("verified_at")) or st in ("verified", "ok", "granted") else ("no" if d else "?")
print(flag("accessibility"), flag("screen_recording", "screen_capture"), cap)'
}
gs_macos_tick() { case "$1" in yes) printf '%s' "${c_grn}✓${c_off}" ;; no) printf '%s' "${c_red}✗${c_off}" ;; *) printf '?' ;; esac; }

gs_macos_cli_consents() { # [--json]
  need_running
  local a r s c; read -r a r s c <<<"$(gs_macos_consents_now) x"
  if [ "${1:-}" = --json ]; then
    printf '{"vm": "%s", "accessibility": "%s", "screen_recording": "%s", "direct_capture": "%s"}\n' "$VM_NAME" "$a" "$r" "$s"
  else
    printf '%s\n' "Cua Driver's consents in $VM_NAME (its own check, as $GUEST_USER):" \
      "  $(gs_macos_tick "$a") Accessibility" "  $(gs_macos_tick "$r") Screen & System Audio Recording" \
      "  $(gs_macos_tick "$s") direct screen capture (macOS's notice: \"bypass the system private window picker\")"
    [ "$a$r$s" = yesyesyes ] || echo "The owner approves them once: metacomputer --vm $VM_NAME macos approve"
  fi
  [ "$a$r$s" = yesyesyes ]
}

# This VM's run: "native" when its window is on this Mac's screen (a setup run or the live view), else "none".
gs_macos_run_display() {
  local p; p="$(vm_run_pid "$VM_NAME")" || { echo off; return 0; }
  case " $(proc_field command "$p") " in *" --display native "*) echo native ;; *) echo none ;; esac
}
# Whether the run shares the clipboard (its runner wasn't told --no-share-clipboard): no, when it isn't running.
gs_macos_run_clipboard() {
  local p; p="$(vm_run_pid "$VM_NAME")" || return 1
  case " $(proc_field command "$p") " in *" --no-share-clipboard "*) return 1 ;; esac
  return 0
}
gs_macos_typing_socket() { local d; d="$(vm_dir "$VM_NAME")" || return 1; printf '%s/setup-typing.sock' "$d"; }
gs_macos_help_has() { case ",${MACOS_SETUP_HELP:-type,paste}," in *",$1,"*) return 0 ;; esac; return 1; }
# Whether a run (its command line) has something open for the setup alone: the typing channel, or a clipboard shared
# although the VM's own setting has it off.
gs_macos_run_is_setup() { # PID
  case " $(proc_field command "$1") " in
    *" --setup-typing-socket "*) return 0 ;;
    *" --no-share-clipboard "*) return 1 ;;
  esac
  [ "${SHARE_CLIPBOARD:-off}" != on ]
}
# A start with the VM's window on this Mac's screen: SETUP=setup adds the setup help (MACOS_SETUP_HELP: the typing
# channel's socket, the clipboard), view only the window. Always on the gateway (vm_start), never NAT.
gs_macos_start_window() { # setup|view
  local why sock
  why="$("$PY" "$LAB_ROOT/lib/liveview.py" gui)" || die "the VM's window opens on this Mac's own screen, and $why. On the Mac's screen (in person, or through a remote-desktop app such as Screen Sharing or Jump Desktop), run this in Terminal there"
  vm_lock_or_die "metacomputer macos $1"
  vm_known_or_die "$VM_NAME" "opening its window"
  if [ "$MC_VM_STATE" = running ]; then
    hub_stop
    say "stopping $VM_NAME to open its window on this Mac's screen"
    vm_stop "$VM_NAME"
    vm_stopped_or_die "$VM_NAME" "starting it with its window" "Its storage stays locked to it"
    storage_release --quiet
  fi
  MC_RUN_DISPLAY=native; MC_RUN_ARGS=()
  if [ "$1" = setup ]; then
    if gs_macos_help_has type; then
      sock="$(gs_macos_typing_socket)" || die "couldn't find $VM_NAME's folder for the typing channel"
      [ "${#sock}" -le 103 ] || die "the typing channel's socket path would be too long ($sock)"
      MC_RUN_ARGS=(--setup-typing-socket "$sock")
    fi
  fi
  # The clipboard for this run only (paste help): every later start in this command takes the VM's own setting again.
  local share="${SHARE_CLIPBOARD:-off}"
  if [ "$1" = setup ] && gs_macos_help_has paste; then SHARE_CLIPBOARD=on; fi
  # What this run opens for the setup has to be closed however the approval ends: the run is named in the sitting's
  # record as soon as it exists, and a signal waits until it is.
  if [ "$1" = setup ] && { [ ${#MC_RUN_ARGS[@]} -gt 0 ] || [ "$SHARE_CLIPBOARD" != "$share" ]; }; then
    GS_MACOS_OPENING=1; MC_RUN_STARTED=gs_macos_sitting_run
  fi
  vm_start "$VM_NAME"
  SHARE_CLIPBOARD="$share"; MC_RUN_DISPLAY=none; MC_RUN_ARGS=(); MC_RUN_STARTED=""
  gs_macos_sitting_opened
  wait_ssh ops 240 || die "$VM_NAME's SSH didn't come up (logs-vms/$VM_NAME or logs/lume-$VM_NAME.log)"
  wait_session 240 || die "$GUEST_USER's desktop didn't come up in $VM_NAME"
}

# The setup admin's password, on standard output for the one command it's piped into (never shown or logged): the
# login Keychain's item, else the 0600 file a build that couldn't use the Keychain kept. A VM on a Mac host: the one this
# Mac made for it at create (the same places); a copy there has its source's.
gs_macos_admin_password() {
  if [ -s "$SSH_DIR/admin-password" ]; then head -n 1 "$SSH_DIR/admin-password"; return 0; fi
  [[ "$VM_NAME" =~ ^[A-Za-z0-9._-]+$ ]] || return 1
  security find-generic-password -s "$GS_MACOS_KC_SERVICE" -a "$VM_NAME" -w </dev/null 2>/dev/null && return 0
  if [ "${PROVIDER:-}" = mac-host ] && [[ "${HOST_FROM:-}" =~ ^[a-z0-9][a-z0-9-]{0,16}$ ]]; then
    ( mc_load_settings "$HOST_FROM" "" >/dev/null 2>&1 || exit 1; VM_NAME="$HOST_FROM"; gs_macos_admin_password )
    return $?
  fi
  return 1
}

# The owner's approval step (docs/macos.md, "The three approvals"). At the owner's own terminal: the VM's window with
# the setup help, System Settings opened at the right pane in the VM (navigation only: the person turns each switch
# on), the password typed on their cue, each consent ticked as Cua Driver's own check reports it, then the baseline.
# From an agent: a handoff that asks the owner to run this in their own terminal.
gs_macos_cli_approve() {
  local a r s c line grant_at=-999 said="" now did_none=0 there=0 unsure
  vm_exists "$VM_NAME" || die "no VM '$VM_NAME' (metacomputer vm create NAME --os macos)"
  if ! user_tty; then
    # An agent (or a script): the approvals are the owner's. A handoff tells them what to run and waits for it.
    export_options
    MCOMP_VM_STATE="$(vm_state_word)"; export MCOMP_VM_STATE
    [ "$MCOMP_VM_STATE" = running ] || die "$VM_NAME is off: metacomputer --vm $VM_NAME start, then this again"
    if read -r a r s c <<<"$(gs_macos_consents_now) x" && [ "$a$r$s" = yesyesyes ]; then
      ok "$VM_NAME's three consents are on already"; return 0
    fi
    say "the three macOS approvals are the owner's: handing $VM_NAME to them"
    "$PY" "$LAB_ROOT/lib/handoff.py" --transport 0 --why other --timeout 45m --for approval \
      --say "Approve Cua Driver's three macOS prompts for $VM_NAME: in Terminal on this Mac's screen, run: metacomputer --vm $VM_NAME macos approve" || return $?
    read -r a r s c <<<"$(gs_macos_consents_now) x"
    [ "$a$r$s" = yesyesyes ] || die "the handoff ended, but $VM_NAME's consents aren't all on (metacomputer --vm $VM_NAME macos consents)"
    ok "approved: $VM_NAME's three consents are on"
    return 0
  fi
  say "approving Cua Driver in $VM_NAME: three switches, once (docs/macos.md, \"The three approvals\")"
  if [ "${PROVIDER:-}" = mac-host ]; then gs_macos_approve_hosted; return $?; fi
  # Held for you from here to the end, and released on every way out: no agent's call reaches the computer meanwhile,
  # reads included, and its hub stays stopped.
  gs_macos_sitting_begin
  hub_stop
  printf '%s\n' "  The accounts in this VM:" \
    "    $GUEST_USER     the everyday user your agent works as: no admin rights" \
    "    $ADMIN_USER    the setup admin: macOS asks for it below (you never sign in as it)" \
    "  Setup help: ${MACOS_SETUP_HELP:-type,paste} (MACOS_SETUP_HELP)."
  # The setup run: its window, and what its help needs that the run doesn't have (the typing channel, a shared
  # clipboard), e.g. after `view --open`, whose run has neither.
  if [ "$(gs_macos_run_display)" != native ] || { gs_macos_help_has type && [ ! -S "$(gs_macos_typing_socket)" ]; } \
      || { gs_macos_help_has paste && ! gs_macos_run_clipboard; }; then
    gs_macos_start_window setup
  fi
  ok "the VM's window is on this Mac's screen (its title: $VM_NAME)"
  # macOS 27 asks every new account its Safety Settings once (a regulatory pane only device management can skip):
  # the owner answers it here, and the baseline keeps it answered.
  if gssh ops 'pgrep -qf "Setup Assistant -MiniBuddyYes"' </dev/null 2>/dev/null; then
    echo "  First, in the VM's window: Setup Assistant asks macOS's Safety Settings once. Answer it (no Apple Account"
    echo "  is needed: skip any sign-in) until it closes; it doesn't come back."
  fi
  if ! gs_macos_help_has type && ! gs_macos_help_has paste; then did_none=1; fi
  # A one-time account that an approval cut short left switched on is this one's to switch off.
  # (A VM that doesn't say whether it's there hasn't said no.)
  gs_macos_approver_there || there=$?
  [ "$there" = 1 ] || GS_MACOS_APPROVER_ON=1
  unsure=$(( SECONDS + 60 ))
  while :; do
    read -r a r s c <<<"$(gs_macos_consents_now) x"
    now="$a$r$s"
    # The first two switches ask for an administrator; the third consent, and the baseline, don't.
    if [ "$did_none" = 1 ] && [ "$a$r" != yesyes ] && [ -z "$GS_MACOS_APPROVER_PW" ]; then
      # Just after the desktop comes up Cua Driver can't say yet ("?"). An administrator is made for a switch that is
      # off, so this asks again for up to a minute; with no answer by then it's made, or nobody could approve.
      if [[ "$a$r" != *no* ]] && [ "$SECONDS" -lt "$unsure" ]; then
        [ "$said" = waiting ] || echo "  Waiting for Cua Driver in the VM to say which switches are on (up to a minute). q, Return: stop."
        said=waiting; line=""
        gs_macos_tty_read 3 || continue
        case "$line" in q|Q) die "stopped; metacomputer --vm $VM_NAME macos approve goes on from here" ;; esac
        continue
      fi
      gs_macos_approver_make; gs_macos_approver_show
    fi
    if [ "$now" != "$said" ]; then
      said="$now"
      printf '  %s Accessibility   %s Screen & System Audio Recording   %s direct screen capture\n' \
        "$(gs_macos_tick "$a")" "$(gs_macos_tick "$r")" "$(gs_macos_tick "$s")"
      if [ "$a" != yes ]; then
        gssh ops "open 'x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility'" </dev/null >/dev/null 2>&1 || true
        gs_macos_say_switch "Privacy & Security > Accessibility"
      elif [ "$r" != yes ]; then
        gssh ops "open 'x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture'" </dev/null >/dev/null 2>&1 || true
        gs_macos_say_switch "Privacy & Security > Screen & System Audio Recording"
        echo "     If macOS offers to quit and reopen CuaDriver, either answer is fine."
      elif [ "$s" != yes ]; then
        echo "  Last: Cua Driver takes a test screenshot. macOS allows it (Screen Recording is on) and then shows a notice in the"
        echo "     VM's window: \"CuaDriver is requesting to bypass the system private window picker and directly access your"
        echo "     screen and audio.\" Click Allow. (Open System Settings only opens Screen Recording's pane: it doesn't take the"
        echo "     approval back. To take it back, turn CuaDriver off there.) No password. If nothing shows within a minute, open"
        echo "     Terminal in the VM's window and run: cua-driver permissions grant"
      fi
    fi
    [ "$now" = yesyesyes ] && break
    if [ "$a$r" = yesyes ] && [ $(( SECONDS - grant_at )) -ge 170 ]; then
      # The third consent appears when Cua Driver first captures directly: its own guide asks for it in cua's session
      # (it gives up after 3 minutes, so it's started again until the Allow is in).
      grant_at=$SECONDS
      gssh ops 'nohup /usr/local/bin/cua-driver permissions grant </dev/null >/dev/null 2>&1 &' </dev/null >/dev/null 2>&1 || true
    fi
    line=""
    if gs_macos_tty_read 5; then
      case "$line" in
        q|Q) die "stopped; metacomputer --vm $VM_NAME macos approve goes on from here" ;;
        *) if [ "$did_none" = 0 ] && [ "$a$r" != yesyes ]; then gs_macos_type_password || true; fi ;;
      esac
    fi
  done
  ok "all three approvals are on"
  # Said where the owner is looking (the VM's window) and here, and nothing closes until they press Return here: the
  # notice in the VM only informs (the guest's screen never drives this terminal).
  gs_macos_notice_done
  echo "  The VM's window says so too. If macOS's notice about CuaDriver is still open there, click Allow."
  echo "  Press Return here to close $VM_NAME's window and save the computer as it is now (its baseline). q, Return: stop"
  echo "  here (the approvals stay on; this command takes the baseline later)."
  line=""
  gs_macos_tty_read "" || line=q        # (Ctrl-D, or a terminal that's gone: nobody pressed Return)
  case "$line" in q|Q) die "stopped before the baseline; metacomputer --vm $VM_NAME macos approve takes it (the approvals stay on)" ;; esac
  gs_macos_approver_remove      # (one that a killed approval left too, whatever this one's setup help)
  gs_macos_after_setup
}
# A VM on a Mac host you control (the header): the approvals from this Mac, through its relayed live view in Screen
# Sharing here, held for you as on this Mac (the sitting: no agent's call reaches it, its hub stopped). The setup help
# is typing through the live view, with the password this Mac made at create; then the host checks the three itself and
# takes the baseline there.
gs_macos_approve_hosted() {
  local a r s c line grant_at=-999 said="" why
  why="$("$PY" "$LAB_ROOT/lib/liveview.py" gui)" \
    || die "its live view opens in Screen Sharing on this Mac's own screen, and $why. On the Mac's screen (in person, or through a remote-desktop app), run this in Terminal there"
  gs_macos_admin_password >/dev/null 2>&1 \
    || die "this Mac doesn't have $VM_NAME's setup admin's password (it was made on $(remote_where) by an earlier version): its approvals are the host's owner's, on the host's own screen (there: metacomputer --vm $(hosted_name) macos approve), or delete and create it again (metacomputer vm delete $VM_NAME, then vm create $VM_NAME --on ${SSH_HOST:-HOST} --os macos)"
  GS_MACOS_WHERE="its live view (Screen Sharing on this Mac)"
  gs_macos_sitting_begin
  hub_stop
  if ! vm_running "$VM_NAME"; then
    say "starting $VM_NAME on $(remote_where)"
    remote_py wake --vm "$VM_NAME" >/dev/null || die "couldn't start it on $(remote_where) (above)"
    MC_REMOTE_STATUS=""; MC_T_USER=""      # (read again from its host from here: it runs now)
    wait_ssh ops 300 || die "SSH to $VM_NAME didn't answer (metacomputer --vm $VM_NAME status)"
    wait_session 300 || die "$GUEST_USER's desktop didn't come up in $VM_NAME"
  fi
  view_open "" || die "its live view didn't open (above): metacomputer --vm $VM_NAME view --print says why; nothing was changed"
  printf '%s\n' "  The accounts in this VM:" \
    "    $GUEST_USER     the everyday user your agent works as: no admin rights" \
    "    $ADMIN_USER    the setup admin: macOS asks for it below (you never sign in as it)" \
    "  In Screen Sharing: $VM_NAME's desktop, from $(remote_where), through its agent. Its password goes in on your cue."
  if gssh ops 'pgrep -qf "Setup Assistant -MiniBuddyYes"' </dev/null 2>/dev/null; then
    echo "  First, in its live view: Setup Assistant asks macOS's Safety Settings once. Answer it (no Apple Account is"
    echo "  needed: skip any sign-in) until it closes; it doesn't come back."
  fi
  while :; do
    read -r a r s c <<<"$(gs_macos_consents_now) x"
    if [ "$a$r$s" != "$said" ]; then
      said="$a$r$s"
      printf '  %s Accessibility   %s Screen & System Audio Recording   %s direct screen capture\n' \
        "$(gs_macos_tick "$a")" "$(gs_macos_tick "$r")" "$(gs_macos_tick "$s")"
      if [ "$a" != yes ]; then
        gssh ops "open 'x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility'" </dev/null >/dev/null 2>&1 || true
        gs_macos_say_switch_hosted "Privacy & Security > Accessibility"
      elif [ "$r" != yes ]; then
        gssh ops "open 'x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture'" </dev/null >/dev/null 2>&1 || true
        gs_macos_say_switch_hosted "Privacy & Security > Screen & System Audio Recording"
        echo "     If macOS offers to quit and reopen CuaDriver, either answer is fine."
      elif [ "$s" != yes ]; then
        echo "  Last: Cua Driver takes a test screenshot. macOS allows it and then shows a notice in its live view:"
        echo "     \"CuaDriver is requesting to bypass the system private window picker and directly access your screen and"
        echo "     audio.\" Click Allow. (Open System Settings only opens Screen Recording's pane: it doesn't take the approval"
        echo "     back.) No password."
      fi
    fi
    [ "$a$r$s" = yesyesyes ] && break
    if [ "$a$r" = yesyes ] && [ $(( SECONDS - grant_at )) -ge 170 ]; then
      grant_at=$SECONDS
      gssh ops 'nohup /usr/local/bin/cua-driver permissions grant </dev/null >/dev/null 2>&1 &' </dev/null >/dev/null 2>&1 || true
    fi
    line=""
    if gs_macos_tty_read 5; then
      case "$line" in
        q|Q) die "stopped; metacomputer --vm $VM_NAME macos approve goes on from here" ;;
        *) if [ "$a$r" != yesyes ]; then gs_macos_type_password || true; fi ;;
      esac
    fi
  done
  ok "all three approvals are on"
  gs_macos_notice_done
  echo "  Its live view says so too. If macOS's notice about CuaDriver is still open there, click Allow."
  echo "  Press Return here to save $VM_NAME as it is now: the host checks the three itself and takes its baseline"
  echo "  there (it restarts). q, Return: stop here (the approvals stay on; metacomputer --vm $VM_NAME macos baseline"
  echo "  takes it later)."
  line=""
  gs_macos_tty_read "" || line=q        # (Ctrl-D, or a terminal that's gone: nobody pressed Return)
  case "$line" in q|Q) die "stopped before the baseline; metacomputer --vm $VM_NAME macos baseline takes it (the approvals stay on)" ;; esac
  "$PY" "$LAB_ROOT/lib/hostkit/computer.py" approved --vm "$VM_NAME" \
    || die "$(remote_where) didn't take the baseline (above); the approvals are on in $VM_NAME: metacomputer --vm $VM_NAME macos baseline tries again"
  gs_macos_sitting_end      # the approval is over: its hub starts again on the next call
  wait_ssh ops 300 || warn "SSH to $VM_NAME didn't answer after the host's restart (metacomputer --vm $VM_NAME status)"
  ok "$VM_NAME is approved and ready, on $(remote_where)"
  gs_macos_handoff_done "macos approve: the three approvals are on"
}
gs_macos_say_switch_hosted() { # PANE
  echo "  In its live view, System Settings shows $1: turn on CuaDriver."
  echo "     macOS asks for an administrator: type $ADMIN_USER as the name, click the password box, then press Return"
  echo "     here: metacomputer types the setup admin's password into it, through the live view. Then click Modify"
  echo "     Settings. (q, Return: stop.)"
}
# The VM's baseline once its three approvals are on (Cua Driver's own check, as cua), kept as approved: what macos
# approve ends with, for an owner who approved it another way or stopped before the baseline (q), so a reset and a copy
# (vm create --from) keep them. Run by the host's agent for a controlling Mac (its `approved`), after that Mac's owner
# approved its VM through the live view; a VM on a Mac host, from this Mac: the host's agent does it there, checking
# the three itself. At the user's own terminal it goes ahead over another session's claim and an open approval handoff,
# as the approval's own baseline does (gs_macos_after_setup); from anywhere else (an agent; a host's agent for its
# controller) it stops while the user or another session has the computer. Either way before anything is changed.
gs_macos_cli_baseline() {
  local a r s c over=0 there=0 now
  if user_tty; then over=1; handoff_hold_unless_user; else handoff_hold; owners_check; fi
  if [ "${PROVIDER:-}" = mac-host ]; then
    "$PY" "$LAB_ROOT/lib/hostkit/computer.py" approved --vm "$VM_NAME" || return $?
    gs_macos_handoff_done "macos baseline: the three approvals are on, in $VM_NAME's baseline"
    return 0
  fi
  need_running
  read -r a r s c <<<"$(gs_macos_consents_now) x"
  [ "$a$r$s" = yesyesyes ] || die "not all three approvals are on in $VM_NAME (Accessibility $a, Screen Recording $r, direct screen capture $s): no baseline was taken (metacomputer --vm $VM_NAME macos approve)"
  # The one-time approval account (--setup-help none, its password shown on the screen) never goes into a baseline,
  # which every copy and reset would carry: removed first, at the user's own terminal (macOS may need them to delete it
  # in the VM's window); from anywhere else, refused.
  gs_macos_approver_there || there=$?
  if [ "$there" != 1 ]; then
    if [ "$over" != 1 ]; then
      now="the one-time approval account $GS_MACOS_APPROVER is still in $VM_NAME"
      [ "$there" = 0 ] || now="$VM_NAME didn't say whether the one-time approval account $GS_MACOS_APPROVER is still in it"
      die "$now: run metacomputer --vm $VM_NAME macos baseline in Terminal on this Mac's screen (it removes the account first); no baseline was taken"
    fi
    gs_macos_approver_remove      # (a VM that doesn't say whether it's there stops it)
  fi
  rm -f "$(gs_macos_approved_marker "$RUN_DIR")"
  say "taking $VM_NAME's baseline, with its approvals (a reset or a copy of it doesn't ask again)"
  hub_stop
  if [ "$over" = 1 ]; then
    ASSUME_YES=1 OVERRIDE=1 do_baseline --yes --override || die "the baseline wasn't taken (above); the approvals are on in $VM_NAME"
  else
    ASSUME_YES=1 do_baseline --yes || die "the baseline wasn't taken (above); the approvals are on in $VM_NAME"
  fi
  date -u +%Y-%m-%dT%H:%M:%SZ > "$(gs_macos_approved_marker "$RUN_DIR")"
  ok "$VM_NAME's baseline holds its approvals"
  gs_macos_handoff_done "macos baseline: the three approvals are on, in $VM_NAME's baseline"
}
# An agent's approval handoff (gs_macos_cli_approve from an agent), ended once the approvals are in the baseline: from
# the person's run (their terminal) or a command that held the computer to take it.
gs_macos_handoff_done() { # NOTE
  export_options
  if "$PY" "$LAB_ROOT/lib/handoff.py" status --json 2>/dev/null | grep '"open": true' >/dev/null; then
    "$PY" "$LAB_ROOT/lib/handoff.py" done --note "$1" && ok "the handoff is done: the agent carries on"
  fi
}
# The notice in the VM's window once all three are on: osascript's own dialog as cua (no app is scripted, so macOS asks
# nothing), gone after 15 minutes or when the VM stops for its baseline. Its button only closes it.
gs_macos_notice_done() {
  gssh ops 'nohup /usr/bin/osascript -e "display dialog \"All three approvals are on.\" & return & return & \"If the macOS notice about CuaDriver is still open, click Allow there. Then press Return in Terminal on your Mac: this window closes and the computer is saved as it is now.\" with title \"metacomputer\" buttons {\"OK\"} default button 1 giving up after 900" </dev/null >/dev/null 2>&1 &' </dev/null >/dev/null 2>&1 || true
}
# One line from the person at this terminal (its own tty, never standard input), into the caller's `line`: within
# SECONDS when given. A child reads that one: in macOS's bash a signal's trap runs inside a timed read, whose alarm then
# cuts the trap off after those SECONDS (the setup run closed, but the approval going on by itself, deaf to signals, and
# the computer held for good). (tests/test_guests.py puts a stand-in in its place.)
gs_macos_tty_read() { # SECONDS|""
  local began=$SECONDS
  if [ -z "$1" ]; then read -r line </dev/tty; return; fi
  line="$(read -r -t "$1" l </dev/tty && printf '%s' "$l")" && return 0
  # (Back before its time: Ctrl-D, or a terminal that's gone, with nobody to wait for. Only a write to it tells.)
  [ $(( SECONDS - began )) -ge $(( $1 - 1 )) ] || ( printf '\0' >/dev/tty ) 2>/dev/null || die "stopped: this terminal is gone"
  return 1
}
# The owner's sitting (lib/owners.py open_sitting): while this approval runs, nothing of an agent's reaches the
# computer, reads included (the hub doesn't start and refuses every call, the relay refuses, bin/metacomputer refuses
# an agent's commands), so nothing can read the clipboard the setup run shares or move the focus the password is typed
# into. Its record names this process ($$, bin/metacomputer's own) and the setup run, each by its pid and when the
# kernel says it started (start: the same in ps's words, which is what older versions compare). The approval's end
# removes it before the VM starts the usual way. Every other way out (q, an error, a signal: the traps) closes the
# setup run first (gs_macos_sitting_leave). Where neither happens (this process killed outright, a run that can't be
# ended), the record holds the computer for as long as that run lasts.
GS_MACOS_SITTING=""; GS_MACOS_OPENING=""; GS_MACOS_SIGNAL=""      # never from the environment
GS_MACOS_SELF_START=""; GS_MACOS_RUN_PID=""; GS_MACOS_RUN_START=""
GS_MACOS_APPROVER_PW=""; GS_MACOS_APPROVER_ON=""                   # the one-time approval account (below), while it's in use
gs_macos_started_at() { "$PY" -I -B "$LAB_ROOT/lib/procinfo.py" start "$1" 2>/dev/null; }    # PID
gs_macos_sitting_begin() {
  local p
  GS_MACOS_SELF_START="$(gs_macos_started_at $$)" && [ -n "$GS_MACOS_SELF_START" ] \
    || die "couldn't hold $VM_NAME for the approval (this process's start time); nothing was changed"
  # A setup run that an approval cut short left open is this one's to close.
  GS_MACOS_RUN_PID=""; GS_MACOS_RUN_START=""
  if p="$(vm_run_pid "$VM_NAME")" && gs_macos_run_is_setup "$p"; then
    GS_MACOS_RUN_PID="$p"; GS_MACOS_RUN_START="$(gs_macos_started_at "$p")" || GS_MACOS_RUN_START=""
  fi
  gs_macos_sitting_write || die "couldn't hold $VM_NAME for the approval ($RUN_DIR/owners/sitting); nothing was changed"
  GS_MACOS_SITTING=1
  trap 'gs_macos_sitting_leave' EXIT
  trap 'gs_macos_sitting_signal 129' HUP
  trap 'gs_macos_sitting_signal 130' INT
  trap 'gs_macos_sitting_signal 143' TERM
}
gs_macos_sitting_write() {
  local f="$RUN_DIR/owners/sitting" words run=""
  words="$(proc_field lstart $$ | tr -s ' ' | sed 's/^ //; s/ $//' | tr -d '"\\')"
  if [ -n "$GS_MACOS_RUN_PID" ]; then
    run="$(printf ', "run": {"pid": %d, "kernel_start": "%s"}' "$GS_MACOS_RUN_PID" "$GS_MACOS_RUN_START")"
  fi
  ( umask 077; mkdir -p "$RUN_DIR/owners" && printf '{"pid": %d, "kernel_start": "%s", "start": "%s", "what": "macos approve"%s}\n' \
      "$$" "$GS_MACOS_SELF_START" "$words" "$run" > "$f.tmp.$$" && mv -f "$f.tmp.$$" "$f" )
}
gs_macos_sitting_run() { # PID: the setup run, the moment it's started (scripts/lib.sh vm_start)
  # A start time that can't be had is kept as none: the record then holds while anything has that pid.
  GS_MACOS_RUN_PID="$1"; GS_MACOS_RUN_START="$(gs_macos_started_at "$1")" || GS_MACOS_RUN_START=""
  gs_macos_sitting_write || die "couldn't note $VM_NAME's setup run in the approval's hold ($RUN_DIR/owners/sitting)"
  gs_macos_sitting_opened
}
gs_macos_sitting_opened() { # a signal that came while the run was being opened has its turn now
  GS_MACOS_OPENING=""
  [ -z "$GS_MACOS_SIGNAL" ] || gs_macos_sitting_signal "$GS_MACOS_SIGNAL"
}
gs_macos_sitting_signal() { # EXIT_CODE
  if [ -n "$GS_MACOS_OPENING" ]; then GS_MACOS_SIGNAL="$1"; return 0; fi
  gs_macos_sitting_leave
  exit "$1"
}
# Whether the setup run is still there. Only a certain "gone" is a no.
gs_macos_setup_open() {
  [ -n "$GS_MACOS_RUN_PID" ] || return 1
  [ "$("$PY" -I -B "$LAB_ROOT/lib/procinfo.py" whether "$GS_MACOS_RUN_PID" "$GS_MACOS_RUN_START" 2>/dev/null)" != gone ]
}
# Leaving before the approval's end: the one-time approval account is switched off, the setup run closed, its typing
# channel and the clipboard shared for it with it, and only then is the computer let go. A run that can't be closed
# stays held.
gs_macos_sitting_leave() {
  [ "$GS_MACOS_SITTING" = 1 ] || return 0         # over already, or being left
  GS_MACOS_SITTING=leaving
  trap ':' HUP INT TERM                           # (a second Ctrl-C doesn't cut this short; its children aren't told to ignore any)
  gs_macos_approver_leave
  if gs_macos_setup_open; then
    say "closing $VM_NAME's setup run first (its typing channel, the clipboard shared for it): the computer shuts down"
    vm_stop "$VM_NAME"
    vm_settled_status "$VM_NAME" >/dev/null       # its run process may take a moment more to end
    if gs_macos_setup_open; then vm_kill "$VM_NAME"; vm_settled_status "$VM_NAME" >/dev/null; fi
    if gs_macos_setup_open; then                  # (it may still run: its storage stays locked to it)
      warn "couldn't stop $VM_NAME, so it stays held for you: nothing of an agent's reaches it while its setup run is open. In your own terminal: metacomputer --vm $VM_NAME stop --force ends it, or metacomputer --vm $VM_NAME macos approve goes on with the approval"
      return 0
    fi
    storage_release --quiet
    ok "$VM_NAME is off, and no longer held for you (metacomputer --vm $VM_NAME start)"
  fi
  gs_macos_sitting_end
}
gs_macos_sitting_end() { # only this process's own record
  local f="${RUN_DIR:?}/owners/sitting"
  GS_MACOS_SITTING=""
  if [ -f "$f" ] && grep -q "^{\"pid\": $$, " "$f" 2>/dev/null; then rm -f "$f"; fi
  rm -f "$f.tmp.$$"
}
gs_macos_say_switch() { # PANE
  echo "  In $GS_MACOS_WHERE, System Settings shows $1: turn on CuaDriver."
  if [ "${GS_MACOS_APPROVER_PW:+x}" = x ]; then
    echo "     macOS asks for an administrator: type the one-time account's name and password (above)."
  elif gs_macos_help_has type; then
    echo "     macOS asks for an administrator: type $ADMIN_USER as the name, click the password box, then press Return"
    echo "     here: metacomputer types the setup admin's password into it. Then click Modify Settings. (q, Return: stop.)"
  else
    echo "     macOS asks for an administrator: type $ADMIN_USER as the name, then press Return here: the password goes on"
    echo "     your clipboard for 45 s; paste it with Cmd+V in the VM's password box. (q, Return: stop.)"
  fi
}
gs_macos_type_password() {
  if [ "${PROVIDER:-}" = mac-host ]; then
    # A VM on a Mac host: into its live view as key events (lib/rfb.py type, the user's own terminal on its stdin),
    # through a connection of its own to the host's agent (`view NAME`), never this Mac's 127.0.0.1:VNC_PORT, which
    # another program could hold once the viewer's relay has closed. The live view's password, then the setup
    # admin's, each on its own line (printf: one newline each, whatever the store printed), on descriptor 3; never an
    # argument.
    "$PY" "$LAB_ROOT/lib/rfb.py" type --vm "$VM_NAME" --input-fd 3 \
        3< <(printf '%s\n' "$(vnc_password_get | head -n 1)" "$(gs_macos_admin_password | head -n 1)") \
      && { ok "typed into the VM's password box through its live view; now click Modify Settings (or press Return) there"; return 0; }
    warn "couldn't type it through the live view (above): Screen Sharing must still show the VM, Caps Lock off in the VM"
    return 1
  fi
  if gs_macos_help_has type; then
    gs_macos_admin_password | tr -d '\n' | "$LUME" type --socket "$(gs_macos_typing_socket)" \
      && { ok "typed into the VM's password box; now click Modify Settings (or press Return) in the VM's window"; return 0; }
    warn "couldn't type it (above): the VM's window must be open and not minimized, Caps Lock off"
    gs_macos_help_has paste || return 1
  fi
  # Paste only: the password on this Mac's clipboard for 45 s, for Cmd+V in the VM's window.
  gs_macos_admin_password | tr -d '\n' | "$PY" "$LAB_ROOT/lib/liveview.py" clip --clear-after 45 \
    && ok "the setup admin's password is on your clipboard for 45 s: paste it (Cmd+V) into the VM's password box"
}
# Root in this VM after the build goes through the setup admin's own sudo, authenticated: finalize.sh leaves it
# passwordless only for metacomputer-admin. Its password (from your login Keychain, never shown, never an argument or
# a variable) is the first line sudo -S reads on ssh's standard input; LINES follow it for the command to read.
gs_macos_sudo_input() { # [LINE...]
  gs_macos_admin_password | head -n 1
  [ $# -eq 0 ] || printf '%s\n' "$@"
}
gs_macos_sudo_ready() {
  gs_macos_admin_password >/dev/null 2>&1 \
    || die "the setup admin's password isn't in your login Keychain ($GS_MACOS_KC_SERVICE, account $VM_NAME): $1"
}
# --setup-help none: a one-time administrator for the prompts (a real login shell: macOS's prompt refuses an account
# without one), with a short typeable password shown only here. Made as root through the setup admin's sudo (above): its
# own password is the line after the admin's, which sysadminctl reads for `-password -` (given as an argument, any
# program in the VM could read it while the account is made: ps shows every account's). One that an earlier approval
# left is used again with a new password, since macOS keeps SSH from deleting it and nobody has the old one: switched on,
# then its password set (a disabled account's can't be) and tried, and only then an administrator.
gs_macos_approver_make() {
  local pw out there=0 u="/Users/$GS_MACOS_APPROVER"; mc_gs_load; pw="$(gs_macos_password)"
  gs_macos_sudo_ready "the one-time approval account can't be made"
  gs_macos_approver_there || there=$?
  [ "$there" -le 1 ] || die "$VM_NAME didn't say whether it has the one-time approval account $GS_MACOS_APPROVER already: nothing was made"
  GS_MACOS_APPROVER_ON=1                 # from here on every way out switches it off (gs_macos_sitting_leave)
  if [ "$there" = 0 ]; then
    { out="$(gs_macos_approver_root "$pw" "dscl . -delete $u AuthenticationAuthority \";DisabledUser;\"; dscl . -create $u UserShell /bin/zsh && sysadminctl -resetPasswordFor $GS_MACOS_APPROVER -newPassword -")" \
        && printf '%s\n' "$pw" | gssh admin "dscl . -authonly $GS_MACOS_APPROVER" >/dev/null 2>&1 \
        && out="$(gs_macos_approver_root "" "dseditgroup -o edit -a $GS_MACOS_APPROVER -t user admin; dseditgroup -o checkmember -m $GS_MACOS_APPROVER admin")"; } \
      || die "couldn't give $GS_MACOS_APPROVER, the one-time approval account that an earlier approval left in $VM_NAME, a new password: $(printf '%s' "$out" | tail -n 3 | term_safe). Set MACOS_SETUP_HELP=type in $MC_SETTINGS_LABEL (metacomputer then types the setup admin's password for you), and run this again"
  else
    out="$(gs_macos_approver_root "$pw" "sysadminctl -addUser $GS_MACOS_APPROVER -fullName \"metacomputer approval\" -shell /bin/zsh -home /var/empty -admin -password - && dscl . -create $u IsHidden 1")" \
      || die "couldn't make the one-time approval account in $VM_NAME: $(printf '%s' "$out" | tail -n 3 | term_safe)"
    gs_macos_approver_there || die "couldn't make the one-time approval account in $VM_NAME: it isn't there after sysadminctl"
  fi
  GS_MACOS_APPROVER_PW="$pw"
}
# COMMANDS as root in the VM, with LINE for them on standard input; the VM's words are the output. A Ctrl-C or a closed
# terminal waits until they're done: cut off, they could go on in the VM after the account was looked at.
gs_macos_approver_root() ( # LINE|"" COMMANDS
  trap '' HUP INT TERM
  gs_macos_sudo_input ${1:+"$1"} | gssh admin "sudo -S -p '' /bin/sh -c '$2'" 2>&1
)
# Whether the one-time account is in the VM: 0 yes, 1 no; anything else, the VM didn't say.
gs_macos_approver_there() { gssh admin "id $GS_MACOS_APPROVER" </dev/null >/dev/null 2>&1; }
gs_macos_approver_show() {
  printf '%s\n' "  The one-time approval account (gone once you're done; it's shown only here):" \
    "    name:     $GS_MACOS_APPROVER" "    password: $GS_MACOS_APPROVER_PW"
}
# Switched off: no administrator, no shell, disabled, so it can't sign in or approve anything (macOS keeps SSH from
# deleting it). 0 only when the VM says it's no administrator any more; else its words are the output.
gs_macos_approver_off() (
  u="/Users/$GS_MACOS_APPROVER"
  trap '' HUP INT TERM
  gs_macos_approver_root "" "dseditgroup -o edit -d $GS_MACOS_APPROVER -t user admin; dscl . -create $u UserShell /usr/bin/false && dscl . -merge $u AuthenticationAuthority \";DisabledUser;\"" || exit 1
  is="$(gssh admin "if dseditgroup -o checkmember -m $GS_MACOS_APPROVER admin >/dev/null 2>&1; then echo yes; else echo no; fi" </dev/null 2>/dev/null)" || is=""
  [ "$is" = no ] || { echo "it's still an administrator, or the VM didn't say"; exit 1; }
)
# On a way out before the end (gs_macos_sitting_leave): nobody approves with it until macos approve runs again.
gs_macos_approver_leave() {
  local there=0
  [ -n "$GS_MACOS_APPROVER_ON" ] || return 0
  GS_MACOS_APPROVER_ON=""; GS_MACOS_APPROVER_PW=""
  gs_macos_approver_there || there=$?
  [ "$there" != 1 ] || return 0
  # (A message that can't be written, to a terminal that's gone, doesn't stop what comes after this.)
  if gs_macos_approver_off >/dev/null; then
    ok "the one-time approval account $GS_MACOS_APPROVER is switched off (no administrator, no shell, disabled)" || true
  else
    warn "couldn't switch off the one-time approval account $GS_MACOS_APPROVER: it may still be an administrator in $VM_NAME. metacomputer --vm $VM_NAME macos approve tries again when it ends" || true
  fi
}
gs_macos_approver_remove() {
  local out="" there=0
  gs_macos_approver_there || there=$?
  case "$there" in
    0) ;;
    1) GS_MACOS_APPROVER_ON=""; GS_MACOS_APPROVER_PW=""; return 0 ;;
    *) die "$VM_NAME didn't say whether the one-time approval account $GS_MACOS_APPROVER is still in it; the baseline wasn't taken" ;;
  esac
  gs_macos_sudo_ready "the one-time approval account $GS_MACOS_APPROVER can't be removed; the baseline wasn't taken"
  out="$(gs_macos_sudo_input | gssh admin "sudo -S -p '' sysadminctl -deleteUser $GS_MACOS_APPROVER" 2>&1)" || true
  there=0; gs_macos_approver_there || there=$?
  if [ "$there" != 1 ]; then
    # (sysadminctl's own words, when it refused: macOS keeps SSH from deleting accounts)
    [ -z "$out" ] || say "sysadminctl over SSH: $(printf '%s' "$out" | tail -n 1 | term_safe)"
    say "macOS keeps SSH from deleting accounts: delete $GS_MACOS_APPROVER in the VM's window (System Settings > Users & Groups > $GS_MACOS_APPROVER > Delete User), then press Return here"
    gssh ops "open 'x-apple.systempreferences:com.apple.Users-Groups-Settings.extension'" </dev/null >/dev/null 2>&1 || true
    read -r _ </dev/tty || true
    there=0; gs_macos_approver_there || there=$?
  fi
  if [ "$there" != 1 ]; then
    out="$(gs_macos_approver_off)" \
      || die "couldn't disable $GS_MACOS_APPROVER: $(printf '%s' "$out" | tail -n 3 | term_safe); the baseline wasn't taken"
    warn "$GS_MACOS_APPROVER is disabled (no admin, no shell) but still listed; delete it in Users & Groups when you like"
  else
    ok "the one-time approval account is gone"
  fi
  GS_MACOS_APPROVER_ON=""; GS_MACOS_APPROVER_PW=""
}
# After the approvals: the setup help ends (headless, no clipboard unless MACOS_AFTER_SETUP=keep), and the baseline
# keeps the approved state, so a reset never asks again.
gs_macos_after_setup() {
  if [ "${MACOS_AFTER_SETUP:-off}" = keep ] && gs_macos_help_has paste; then
    grep -q '^SHARE_CLIPBOARD=on$' "$LOCAL_CONFIG" 2>/dev/null || printf 'SHARE_CLIPBOARD=on\n' >> "$LOCAL_CONFIG"
    SHARE_CLIPBOARD=on
    ok "paste stays on for $VM_NAME (MACOS_AFTER_SETUP=keep: SHARE_CLIPBOARD=on in $MC_SETTINGS_LABEL)"
  fi
  # The approved mark says this VM's baseline holds the approvals (vm create --from copies it): an earlier one goes
  # first, and the new one is written only once the baseline is taken.
  rm -f "$(gs_macos_approved_marker "$RUN_DIR")"
  say "taking the baseline (its approvals are kept: a reset or a clone of it doesn't ask again)"
  hub_stop
  vm_stop "$VM_NAME"
  vm_stopped_or_die "$VM_NAME" "taking its baseline" "The approvals are on in it, and metacomputer --vm $VM_NAME macos approve takes the baseline"
  storage_release --quiet
  ASSUME_YES=1 OVERRIDE=1 do_baseline --yes --override \
    || die "the baseline wasn't taken (above); the approvals are on in $VM_NAME: metacomputer --vm $VM_NAME macos approve takes it"
  date -u +%Y-%m-%dT%H:%M:%SZ > "$(gs_macos_approved_marker "$RUN_DIR")"
  gs_macos_sitting_end      # the approval is over: the VM starts the usual way (headless, its hub on a first call)
  do_start
  ok "$VM_NAME is approved and ready; its setup help is over ($(gs_macos_help_has paste && [ "${MACOS_AFTER_SETUP:-off}" = keep ] && echo "paste kept" || echo "no clipboard sharing, no typing channel"))"
  # An agent's approval handoff (gs_macos_cli_approve from an agent) ends here, from this terminal: the person's.
  gs_macos_handoff_done "macos approve: the three approvals are on"
}

gs_macos_cli_run() { # SUB ARGS...
  local sub="$1"; shift
  case "$sub" in
    approve)  gs_macos_cli_approve ;;
    consents) gs_macos_cli_consents "$@" ;;
    baseline) gs_macos_cli_baseline ;;
    _clone-from) gs_macos_clone_from "$@" ;;
  esac
}

# --- approve once per Mac: a VM made from an approved one's baseline (vm create NAME --os macos --from APPROVED) -------
# The consents live on the VM's disk (TCC's records, macOS's screen-capture approval, Cua Driver's own), so an APFS
# clone of an approved baseline arrives approved. What makes a VM itself doesn't come along: its SSH keys and host key
# are made anew and put in place by the source's admin (its key and its password, from the source's Keychain item, over
# its SSH only), then the copy restarts as itself, its consents are checked by Cua Driver's own check, and it gets a
# baseline of its own. The setup admin's password is the source's (kept for this VM too).
gs_macos_approved_marker() { printf '%s/macos-approved' "$1"; }    # RUN_DIR -> the marker macos approve leaves
# When an error, Ctrl-C, a closed terminal or a plain kill ends the command before the copy is done, the copy doesn't go
# on running: until its own keys are in, it answers to the source's. Off, it can be deleted or approved, as the messages
# say. The private half of its host key goes from this Mac either way, and so does the setup admin's password while it's
# only on its way to the Keychain (one that the Keychain couldn't take stays: the copy's approval needs it).
GS_MACOS_COPY=""      # never from the environment: new, then whole (it has its own keys and its desktop)
GS_MACOS_COPY_PW=""   # (nor this: its password's file is on that way)
gs_macos_copy_leave() {
  local how=--force keys=", maybe with the original's SSH keys"      # (new: nothing in it to keep)
  [ -n "$GS_MACOS_COPY" ] || return 0
  [ "$GS_MACOS_COPY" = new ] || { how=""; keys=""; }
  GS_MACOS_COPY=""
  trap ':' HUP INT TERM                           # (a second Ctrl-C doesn't cut this short)
  rm -f "${SSH_DIR:?}/hostkey" "${SSH_DIR:?}/admin-password.tmp"
  [ -z "$GS_MACOS_COPY_PW" ] || rm -f "${SSH_DIR:?}/admin-password"
  vm_may_run "$VM_NAME" || return 0
  say "turning the copy $VM_NAME off" || true     # (a terminal that's gone doesn't stop the rest)
  vm_stop "$VM_NAME" ${how:+"$how"} || true
  if vm_may_run "$VM_NAME"; then warn "the copy $VM_NAME still runs$keys: metacomputer --vm $VM_NAME stop --force ends it" || true; fi
}
gs_macos_clone_from() { # APPROVED
  local src="$1" s_ssh s_run s_port s_store tmpk a r c k
  [[ "$src" =~ ^[a-z0-9][a-z0-9-]{0,23}$ ]] || die "--from: a VM's name"
  vm_lock_or_die "metacomputer vm create $VM_NAME --from $src"
  # Its source's lock too, from here to the end: the clone of its baseline, the copy's first boot on the source's keys
  # and the source admin's sudo, its own credentials put in place. Nothing deletes, rebuilds or replaces the source
  # meanwhile (which would take the keys the copy still uses). Descriptor 8, after this VM's own (7): a host agent's
  # create holds both and passes them on (lib/hostkit/agent.py), in the same order.
  local lrc=0
  lock_hold "$(vm_lock_name "$src")" "${MCOMP_LOCK_WAIT:-10}" "metacomputer vm create $VM_NAME --from $src (its source)" 8 || lrc=$?
  case "$lrc" in
    0) ;;
    1) die "--from $src: it's being built, deleted or changed ($LOCK_OWNER), so nothing was copied. Run this again when it's done" ;;
    *) die "couldn't make the private lock folder (MCOMP_LOCK_DIR, or the per-user temporary folder)" ;;
  esac
  handoff_hold_unless_user     # as a build holds it (scripts/build-vm.sh): nothing of $VM_NAME's while the user has it
  # The source's own settings, read as every command reads them (in a subshell: these stay this VM's).
  a="$(mc_load_settings "$src" "" >/dev/null 2>&1 && printf '%s\t%s\t%s\t%s\t%s\n' "${GUEST:-}" "$SSH_DIR" "$RUN_DIR" "$SSH_PORT" "${VM_STORAGE:-}")" \
    || die "--from $src: this checkout has no settings for it (metacomputer vm list)"
  IFS=$'\t' read -r k s_ssh s_run s_port s_store <<<"$a"
  [ "$k" = macos ] || die "--from $src: it isn't a macOS computer"
  [ -s "$(gs_macos_approved_marker "$s_run")" ] || die "--from $src: its baseline wasn't approved here (metacomputer --vm $src macos approve first)"
  # Its baseline where its settings keep it (VM_STORAGE: that location, checked now; never a same-named one elsewhere),
  # else where the runner has it.
  if [ -n "$s_store" ]; then
    mc_storage_check "$s_store" || die "--from $src: where its settings keep it (VM_STORAGE=$s_store): $MC_REFUSAL; nothing was copied"
  fi
  [ "$(MC_LOC="$s_store" vm_lookup "$src-baseline")" = present ] || die "--from $src: it has no baseline${s_store:+ in $s_store, where its settings keep it}"
  [ "$(MC_LOC="$s_store" vm_status "$src-baseline")" = stopped ] || die "--from $src: its baseline isn't stopped"
  [ "$(vm_lookup "$VM_NAME")" = absent ] || die "the runner has a VM named $VM_NAME already"
  # What puts the copy's own keys in place, the source's setup admin: its password has to be there.
  ( VM_NAME="$src"; SSH_DIR="$s_ssh"; gs_macos_sudo_ready "nothing was copied" ) || exit $?
  # The copy starts once it's made: macOS's own limit of running VMs is checked before anything is copied, not at that
  # start (which would leave a clone that can't run).
  vm_running_limit_ok "$VM_NAME" || die "not copying $src to $VM_NAME: $MC_REFUSAL; nothing was copied"
  GS_MACOS_COPY=new
  trap gs_macos_copy_leave EXIT; trap 'exit 129' HUP; trap 'exit 130' INT; trap 'exit 143' TERM
  for k in admin ops mcp hostkey; do
    [ -f "$SSH_DIR/$k" ] || { mkdir -p -m 700 "$SSH_DIR"; rm -f "${SSH_DIR:?}/${k:?}.pub"; ssh-keygen -q -t ed25519 -N '' -C "mcomp-$k" -f "$SSH_DIR/$k"; }
  done
  # Where the copy comes from (the source's VM_STORAGE, checked above; else, when this VM has a location of its own,
  # where the runner's own list has it, never guessed) and where it goes (this VM's VM_STORAGE, checked again now);
  # neither: as before (Lume's own lookup and default).
  local ca=()
  if [ -n "$s_store" ]; then
    ca=(--source-storage "$s_store")
  elif [ -n "${VM_STORAGE:-}" ]; then
    a="$(mc_loc_of "$src-baseline")" || die "--from $src: where its baseline is kept can't be told: $MC_REFUSAL; nothing was copied"
    ca=(--source-storage "$a")
  fi
  mc_create_args; [ ${#MC_CR[@]} -eq 0 ] || ca+=(--dest-storage "$VM_STORAGE")
  say "copying $src's approved baseline to $VM_NAME (on the same volume, an APFS clone: nearly no disk until they differ)"
  "$LUME" clone "$src-baseline" "$VM_NAME" ${ca[@]+"${ca[@]}"} >/dev/null || die "couldn't clone $src-baseline"
  mc_sa "$VM_NAME"
  [ "$(lume_field "$VM_NAME" networkMode 2>/dev/null)" = none ] || "$LUME" set "$VM_NAME" --network none ${MC_SA[@]+"${MC_SA[@]}"} >/dev/null \
    || die "couldn't store network none for $VM_NAME"
  vm_start "$VM_NAME"
  # Its first connection: the source's admin key and the source's host key (the copy still has both), at this VM's port.
  tmpk="$(mktemp "${TMPDIR:-/tmp}/mcomp-known.XXXXXX")"
  echo "[127.0.0.1]:$SSH_PORT $(grep -F "[127.0.0.1]:$s_port " "$s_ssh/known_hosts" | head -1 | cut -d' ' -f2,3)" > "$tmpk"
  src_ssh() { ssh -T -F /dev/null -o BatchMode=yes -o IdentitiesOnly=yes -o IdentityFile="$s_ssh/admin" -o IdentityAgent=none \
      -o UserKnownHostsFile="$tmpk" -o StrictHostKeyChecking=yes -o GlobalKnownHostsFile=/dev/null -o ClearAllForwardings=yes \
      -o ControlPath=none -o ProxyCommand=none -o ConnectTimeout=5 -o LogLevel=ERROR -p "$SSH_PORT" "$ADMIN_USER@127.0.0.1" "$@"; }
  k=0; until src_ssh true 2>/dev/null; do k=$((k + 1)); [ $k -lt 80 ] || { rm -f "${tmpk:?}"; die "the copy's SSH didn't come up"; }; sleep 3; done
  # The copy's key lists, a line per key, each quoted (scripts/lib.sh mc_key_lines: its own keys, and a controlling Mac's
  # for a copy this Mac keeps for one: docs/hosts.md), made before anything is sent: one that can't be made stops here.
  local kls
  kls="$(gs_macos_key_list "$ADMIN_USER" "admin:restrict,pty" \
         && gs_macos_key_list "$GUEST_USER" "ops:restrict,pty" 'mcp:restrict,command="/opt/metacomputer/bin/driver-mcp"')" \
    || { rm -f "${tmpk:?}"; die "couldn't make the copy $VM_NAME's key lists (above)"; }
  # As root, through the source admin's sudo (its password, from the source's Keychain item, on ssh's standard input).
  { ( VM_NAME="$src"; SSH_DIR="$s_ssh"; gs_macos_admin_password ) | head -n 1; echo
    printf '%s\n' 'set -e; umask 022; K=/etc/ssh/metacomputer-keys'
    printf '%s\n' "$kls"
    printf "printf '%%s\\\\n' %q > /etc/ssh/ssh_host_ed25519_key.pub\n" "$(cat "$SSH_DIR/hostkey.pub")"
    printf '%s\n' "umask 077; cat > /etc/ssh/ssh_host_ed25519_key <<'MCOMPKEY'"; cat "$SSH_DIR/hostkey"; echo MCOMPKEY
    printf '%s\n' "chown root:wheel /etc/ssh/ssh_host_ed25519_key /etc/ssh/ssh_host_ed25519_key.pub \$K/*; chmod 600 /etc/ssh/ssh_host_ed25519_key; chmod 644 \$K/*"
    printf "printf '%%s\\\\n' %q > /etc/metacomputer/vm-name\n" "$VM_NAME"
    printf "sed -i '' 's/<string>%s · a metacomputer VM/<string>%s · a metacomputer VM/' /Library/LaunchAgents/io.metavert.metacomputer.mark.plist\n" "$src" "$VM_NAME"
    printf '%s\n' "( sleep 2; /sbin/shutdown -r now ) >/dev/null 2>&1 &"
  } | src_ssh 'sudo -S -p "" /bin/sh -s' >/dev/null || { rm -f "${tmpk:?}"; die "couldn't make the copy $VM_NAME's own keys"; }
  rm -f "${tmpk:?}"
  echo "[127.0.0.1]:$SSH_PORT $(cut -d' ' -f1,2 "$SSH_DIR/hostkey.pub")" > "$KNOWN_HOSTS"
  sleep 10
  wait_ssh ops 300 || die "$VM_NAME didn't come back as itself (its own keys)"
  wait_session 240 || die "$GUEST_USER's desktop didn't come up in $VM_NAME"
  # Cua Driver's own check, asked again for up to a minute (each ask at most 15 s, SSH included): just after cua's
  # session comes up its daemon isn't there yet, and the check can't say ("?"). The consents are on the copy's disk;
  # waiting changes only whether it can tell. A definite no for all three is its answer: it isn't asked again.
  k=$(( SECONDS + 60 ))
  while :; do
    read -r a r c _ <<<"$(gs_macos_consents_now 15) x"
    case "$a$r$c" in yesyesyes|nonono) break ;; esac
    [ "$SECONDS" -lt "$k" ] || break
    sleep 3
  done
  ok "the copy's consents, as Cua Driver sees them: Accessibility $a, Screen Recording $r, direct screen capture $c"
  # The admin's password (the source's), kept for this VM too: its Keychain item (lume_done).
  ( VM_NAME="$src"; SSH_DIR="$s_ssh"; gs_macos_admin_password ) > "${SSH_DIR:?}/admin-password.tmp" 2>/dev/null \
    && chmod 600 "$SSH_DIR/admin-password.tmp" && GS_MACOS_COPY_PW=1 && mv "$SSH_DIR/admin-password.tmp" "$SSH_DIR/admin-password" \
    || rm -f "${SSH_DIR:?}/admin-password.tmp"
  mc_gs_load; mc_gs_opt lume_done
  GS_MACOS_COPY_PW=""
  rm -f "${SSH_DIR:?}/hostkey"
  GS_MACOS_COPY=whole
  printf 'build=%s\n' "$(date +%Y%m%d-%H%M%S)" > "$SSH_DIR/guest-features"
  # Its consents first: a copy without them gets no baseline (a reset would bring back an unapproved computer).
  [ "$a$r$c" = yesyesyes ] || die "the copy $VM_NAME doesn't have all three consents (Accessibility $a, Screen Recording $r, direct screen capture $c), so no baseline was taken: approve it (metacomputer --vm $VM_NAME macos approve), or remove it (metacomputer vm delete $VM_NAME)"
  hub_stop; vm_stop "$VM_NAME"
  GS_MACOS_COPY=""; trap - EXIT HUP INT TERM      # (it's off, or the next line says that it isn't)
  vm_stopped_or_die "$VM_NAME" "copying it to its baseline" "No baseline was taken: metacomputer vm delete $VM_NAME removes the copy, to make it again"
  mc_clone_args "$VM_NAME" "$BASELINE_NAME"   # MC_CA: both in its storage location (VM_STORAGE), checked again now
  "$LUME" clone "$VM_NAME" "$BASELINE_NAME" ${MC_CA[@]+"${MC_CA[@]}"} >/dev/null || die "couldn't make $BASELINE_NAME (above)"
  # Only now, with its baseline taken: the copy's approved mark (another copy may be made from it), and the source's
  # build record (the same guest, built by the same version: metacomputer list and update read it; no VM is asked).
  date -u +%Y-%m-%dT%H:%M:%SZ > "$(gs_macos_approved_marker "$RUN_DIR")"
  if [ -f "$s_run/vm-build.json" ] && [ ! -L "$s_run/vm-build.json" ]; then
    cp "$s_run/vm-build.json" "$RUN_DIR/vm-build.json.tmp" && mv "$RUN_DIR/vm-build.json.tmp" "$RUN_DIR/vm-build.json" \
      || { rm -f "$RUN_DIR/vm-build.json.tmp"; warn "couldn't copy $src's build record (metacomputer list shows its release instead)"; }
  fi
  ok "$VM_NAME is a copy of $src's approved baseline, with its own keys, approved: no clicks"
}

# view --open: the VM's own window on this Mac's screen (no network listener). A VM running headless restarts with its
# window, which closes its apps: at the owner's terminal it asks first; anyone else is told the command.
gs_macos_cli_view() {
  local a
  if [ "$(gs_macos_run_display)" = native ]; then
    ok "$VM_NAME's window is open on this Mac's screen (its title: $VM_NAME); it stays open while the VM runs"
    osascript -l JavaScript -e "ObjC.import('AppKit'); var a = \$.NSRunningApplication.runningApplicationWithProcessIdentifier($(vm_run_pid "$VM_NAME")); if (a) a.activateWithOptions(\$.NSApplicationActivateAllWindows); ''" >/dev/null 2>&1 || true
    ( export_options; "$PY" "$LAB_ROOT/lib/handoff.py" _panel-open ) || true
    return 0
  fi
  if ! user_tty; then
    die "$VM_NAME runs without its window. Its live view is the window on this Mac's screen, which needs a restart (it closes its apps): ask the user to run metacomputer --vm $VM_NAME view --open in Terminal on the Mac's screen"
  fi
  vm_known_or_die "$VM_NAME" "opening its window"
  if [ "$MC_VM_STATE" = running ]; then
    printf 'Restart %s with its window on this Mac'"'"'s screen? Its apps close. [y/N] ' "$VM_NAME"; read -r a </dev/tty || a=""
    case "$a" in y|Y) ;; *) echo "nothing was changed"; return 1 ;; esac
  fi
  gs_macos_start_window view
  ok "$VM_NAME's window is open on this Mac's screen (its title: $VM_NAME); metacomputer --vm $VM_NAME restart goes back to running it without one"
  ( export_options; "$PY" "$LAB_ROOT/lib/handoff.py" _panel-open ) || true
}

# vm create NAME --os macos: its options checked (asked once at a terminal), and its settings' lines.
# ACCOUNT ROLE:OPTIONS...: the root shell line that writes that account's key list in a copy (macos _clone-from), a line
# per key (scripts/lib.sh mc_key_lines), each quoted; status 1 when a key can't be listed.
gs_macos_key_list() {
  local u="$1" r l q="" out; shift
  for r in "$@"; do
    out="$(mc_key_lines "${r%%:*}" "${r#*:}")" || return 1
    while IFS= read -r l; do q="$q $(printf '%q' "$l")"; done <<< "$out"
  done
  printf "printf '%%s\\\\n'%s > \$K/%s.new && mv \$K/%s.new \$K/%s\n" "$q" "$u" "$u" "$u"
}
gs_macos_cli_create_check() { # uses name, opt_setup_help, opt_after_setup, opt_approve, opt_from, on, hosted, ASSUME_YES
  # (hosted=1: a computer on a Mac host you control, made there by the host's own metacomputer: its Mac is the host,
  # and its setup the host's own; here, only the lines its computers are given)
  local a
  [ "${hosted:-0}" = 1 ] || [ "$(uname -m)" = arm64 ] || die "macOS computers need an Apple-silicon Mac"
  # (where a macOS computer can be is each place's own manifest's word: vm create asked lib/placement.py os-ok first)
  # (a copy, --from, has no setup of its own: nothing to ask; a hosted one's setup is its host's)
  if [ "${hosted:-0}" != 1 ] && [ -z "${opt_from:-}" ] && [ -z "$opt_setup_help" ] && [ "${ASSUME_YES:-0}" != 1 ] && [ -t 0 ] && user_tty; then
    printf '%s\n' "Setup help for its three approvals (you click them once, in the VM's window):" \
      "  - metacomputer types the setup admin's password into the VM when you say the password box is open" \
      "  - paste into the VM's window works during the setup" \
      "  Both end with the setup. Without them, a one-time approval account with a short password shown to you stands in."
    printf 'Turn setup help on? [Y/n] '; read -r a; case "$a" in n|N|no) opt_setup_help=none ;; *) opt_setup_help=type,paste ;; esac
    if [ "$opt_setup_help" != none ] && [ -z "$opt_after_setup" ]; then
      printf 'Keep paste into the VM after the setup? (No: as every computer, the clipboard isn'"'"'t shared) [y/N] '
      read -r a; case "$a" in y|Y|yes) opt_after_setup=keep ;; *) opt_after_setup=off ;; esac
    fi
  fi
  opt_setup_help="${opt_setup_help:-type,paste}"; opt_after_setup="${opt_after_setup:-off}"
  case "$opt_setup_help" in type|paste|type,paste|paste,type|none) ;; *) die "--setup-help: type,paste (the default), type, paste or none" ;; esac
  case "$opt_after_setup" in keep|off) ;; *) die "--after-setup: off (the default) or keep" ;; esac
  case "${opt_approve:-now}" in now|later) ;; *) die "--approve: now (the default: at your terminal right after the build) or later" ;; esac
  if [ -n "${opt_from:-}" ]; then
    [[ "$opt_from" =~ ^[a-z0-9][a-z0-9-]{0,23}$ ]] || die "--from: the name of an approved macOS VM of this checkout's"
    GS_CREATE_INSTEAD=(macos _clone-from "$opt_from")    # instead of a build: a copy of its approved baseline
    GS_CREATE_AGAIN="metacomputer vm create $name --os macos --from $opt_from"   # (after vm delete, when it fails)
  fi
  GS_CREATE_LINES=("GUEST=macos" "ADMIN_USER=lume" "VM_DISK_BYTES=85899345920" "MACOS_SETUP_HELP=$opt_setup_help"
                   "MACOS_AFTER_SETUP=$opt_after_setup")
  if [ -n "${opt_from:-}" ]; then
    printf '%s\n' "metacomputer: a macOS VM: Apple silicon; macOS allows at most 2 macOS VMs running on a Mac at once." \
      "  A copy of $opt_from's approved baseline: an APFS clone with its own keys, about a minute; no download, no approvals." >&2
    return 0
  fi
  mc_number MACOS_IPSW_GB "${MACOS_IPSW_GB:-26}"
  printf '%s\n' "metacomputer: a macOS VM: Apple silicon; macOS allows at most 2 macOS VMs running on a Mac at once." \
    "  The build installs from Apple's restore image (about ${MACOS_IPSW_GB:-26} GB the first time, kept for later builds: about $(( ${MACOS_IPSW_GB:-26} * 1000 / 20 / 60 )) minutes at 20 MB/s), then takes about 10 minutes." \
    "  Then $(if [ "${hosted:-0}" = 1 ]; then echo "you approve Cua Driver once, from this Mac through its live view (metacomputer --vm NAME macos approve)"; else echo "the owner approves Cua Driver once, in the VM's window (metacomputer --vm NAME macos approve)"; fi)." >&2
}
# What `vm delete` keeps besides its logs and SSH keys: the setup admin's password (useless once the VM and its baselines
# are gone; it goes with the command it names).
gs_macos_cli_delete_keeps() {
  printf '%s\n' "  its setup admin's password in your login Keychain ($GS_MACOS_KC_SERVICE, account $VM_NAME; to remove it:" \
    "    security delete-generic-password -s $GS_MACOS_KC_SERVICE -a $VM_NAME)"
}
gs_macos_cli_after_build() { # NAME
  if [ "${opt_approve:-now}" = now ] && [ -t 0 ] && user_tty; then
    ( unset MCOMP_CONFIG MCOMP_VM MCOMP_VM_NOTICE; exec "$SELF" --vm "$1" macos approve ) || return $?
    return 0
  fi
  if [ "${hosted:-0}" = 1 ]; then
    printf '%s\n' "  Next, your step: the three approvals, once, from this Mac through its live view (Screen Sharing):" \
      "    metacomputer --vm $1 macos approve   (in Terminal on this Mac's screen; from an agent it opens a handoff)"
    return 0
  fi
  printf '%s\n' "  Next, the owner's step: the three approvals, once, in the VM's window on this Mac's screen:" \
    "    metacomputer --vm $1 macos approve   (in Terminal on the Mac's screen; from an agent it opens a handoff)"
}
