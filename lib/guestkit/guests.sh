# metacomputer's guest operating systems, as bash reads them: made from guests/<name>/manifest.json by
# scripts/gen-guests.py (don't edit by hand: its --check fails a copy that isn't current). Sourced by
# scripts/lib.sh; data and one lookup only, nothing runs.
MC_GUESTS='ubuntu macos'
MC_GUEST_DEFAULT='ubuntu'
mc_gs() { # GUEST KEY: that guest's dir (its folder), label, version, article, vm_words, desktop, display,
  # accessibility, first_boot, package_tool, package_name, setup_time, arch_command, lume_os, payload (its
  # folder), payload_entry (its setup, in the payload), finalize, remote, bootstrap, firewall, inspect (paths from
  # the repository's root; empty: none), build_checks (the status keys a build prints), health_watch (the ones
  # the event watcher reports), settings (its own, in what a VM's guest is built from), family, homes (its
  # accounts' homes folder), boot_id and session_ready (commands run in the guest), max_running (the system's
  # limit of running VMs per Mac; empty: none), features, live_view, recorder, fill_reader and input_reset (what kind each
  # is), not_copied (settings vm create leaves out for it), live_view_reset (the program that restarts a
  # live view server fallen behind, from the repository's root; empty: none); status 1: no such guest or key
  case "$1:$2" in
    ubuntu:dir) printf '%s' 'guests/ubuntu' ;;
    ubuntu:label) printf '%s' 'Ubuntu' ;;
    ubuntu:version) printf '%s' '24.04' ;;
    ubuntu:article) printf '%s' 'an' ;;
    ubuntu:vm_words) printf '%s' 'an Ubuntu VM' ;;
    ubuntu:desktop) printf '%s' 'XFCE' ;;
    ubuntu:display) printf '%s' 'Xorg' ;;
    ubuntu:accessibility) printf '%s' 'AT-SPI' ;;
    ubuntu:first_boot) printf '%s' 'cloud-init' ;;
    ubuntu:package_tool) printf '%s' 'apt' ;;
    ubuntu:package_name) printf '%s' '^[a-z0-9][a-z0-9.+-]*$' ;;
    ubuntu:setup_time) printf '%s' 'apt: about 5-10 minutes' ;;
    ubuntu:arch_command) printf '%s' 'dpkg --print-architecture' ;;
    ubuntu:lume_os) printf '%s' 'linux' ;;
    ubuntu:payload) printf '%s' 'guests/ubuntu/provision' ;;
    ubuntu:payload_entry) printf '%s' 'provision.sh' ;;
    ubuntu:finalize) printf '%s' 'guests/ubuntu/provision/finalize.sh' ;;
    ubuntu:remote) printf '%s' 'guests/ubuntu/remote' ;;
    ubuntu:bootstrap) printf '%s' 'guests/ubuntu/remote/bootstrap.sh' ;;
    ubuntu:firewall) printf '%s' 'guests/ubuntu/remote/rootfs/opt/metacomputer/bin/guest-firewall' ;;
    ubuntu:inspect) printf '%s' 'guests/ubuntu/guest_inspect.py' ;;
    ubuntu:build_checks) printf '%s' 'xorg_running xfce_session_running session_env_published atspi_bus toolkit_accessibility' ;;
    ubuntu:health_watch) printf '%s' 'xorg_running xfce_session_running atspi_bus' ;;
    ubuntu:settings) printf '%s' 'UBUNTU_IMAGE UBUNTU_RELEASE' ;;
    ubuntu:family) printf '%s' 'linux' ;;
    ubuntu:homes) printf '%s' '/home' ;;
    ubuntu:boot_id) printf '%s' 'cat /proc/sys/kernel/random/boot_id' ;;
    ubuntu:session_ready) printf '%s' 'test -s /run/user/$(id -u)/metacomputer/session-ready' ;;
    ubuntu:max_running) printf '%s' '' ;;
    ubuntu:features) printf '%s' 'storage secrets guest_vnc desktop_record agent_terminal desktop_restart browser_profiles desktop_shot' ;;
    ubuntu:live_view) printf '%s' 'x11vnc' ;;
    ubuntu:recorder) printf '%s' 'ffmpeg-x11grab' ;;
    ubuntu:fill_reader) printf '%s' 'at-spi' ;;
    ubuntu:input_reset) printf '%s' 'xinput' ;;
    ubuntu:not_copied) printf '%s' '' ;;
    ubuntu:live_view_reset) printf '%s' 'guests/ubuntu/live_view_reset.py' ;;
    macos:dir) printf '%s' 'guests/macos' ;;
    macos:label) printf '%s' 'macOS' ;;
    macos:version) printf '%s' '27.2' ;;
    macos:article) printf '%s' 'a' ;;
    macos:vm_words) printf '%s' 'a macOS VM' ;;
    macos:desktop) printf '%s' 'Aqua' ;;
    macos:display) printf '%s' 'WindowServer' ;;
    macos:accessibility) printf '%s' 'AX API' ;;
    macos:first_boot) printf '%s' 'first-login script' ;;
    macos:package_tool) printf '%s' 'no packages' ;;
    macos:package_name) printf '%s' '^$' ;;
    macos:setup_time) printf '%s' 'about 2 minutes, then one restart' ;;
    macos:arch_command) printf '%s' 'uname -m' ;;
    macos:lume_os) printf '%s' 'macos' ;;
    macos:payload) printf '%s' 'guests/macos/provision' ;;
    macos:payload_entry) printf '%s' 'provision.sh' ;;
    macos:finalize) printf '%s' 'guests/macos/provision/finalize.sh' ;;
    macos:remote) printf '%s' '' ;;
    macos:bootstrap) printf '%s' '' ;;
    macos:firewall) printf '%s' '' ;;
    macos:inspect) printf '%s' 'guests/macos/guest_inspect.py' ;;
    macos:build_checks) printf '%s' 'aqua_session finder_running driver_installed mark_running guest_firewall' ;;
    macos:health_watch) printf '%s' 'aqua_session finder_running' ;;
    macos:settings) printf '%s' 'MACOS_IPSW MACOS_IPSW_FILE MACOS_IPSW_SHA256 MACOS_CUA_DRIVER_TARBALL MACOS_CUA_DRIVER_SHA256 MACOS_PYTHON_TARBALL MACOS_PYTHON_SHA256' ;;
    macos:family) printf '%s' 'macos' ;;
    macos:homes) printf '%s' '/Users' ;;
    macos:boot_id) printf '%s' 'sysctl -n kern.bootsessionuuid' ;;
    macos:session_ready) printf '%s' '/opt/metacomputer/bin/session-ready' ;;
    macos:max_running) printf '%s' '2' ;;
    macos:features) printf '%s' 'runner_vnc admin_password' ;;
    macos:live_view) printf '%s' 'window-and-loopback' ;;
    macos:recorder) printf '%s' 'screencapturekit' ;;
    macos:fill_reader) printf '%s' 'none' ;;
    macos:input_reset) printf '%s' 'none' ;;
    macos:not_copied) printf '%s' 'BROWSERS EXTRA_PACKAGES BROWSER_EXTENSIONS VIRTUAL_AUDIO STORAGE_DIR SHARE_CLIPBOARD SSH_AUTH SSH_CERT_TTL SSH_CA_KEY DRIVER_MODE DRIVER_PROFILE DRIVER_ORIGINS DRIVER_MANIFEST DRIVER_EXPIRES DRIVER_IDLE' ;;
    macos:live_view_reset) printf '%s' '' ;;
    *) return 1 ;;
  esac
}
