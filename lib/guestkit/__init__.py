"""metacomputer's guest framework: what shared code knows about the guest operating systems, read from their folders
(guests/<name>/; guests/README.md) so no shared program names one.

    registry.py      the guests, an explicit list: each is a folder guests/<name>/; DEFAULT, the one every computer
                     runs until a computer can say otherwise; loads a guest's modules
    manifests.py     its manifest (guests/<name>/manifest.json): its words, accounts, what the build checks, where its
                     parts are, what it provides
    guests.sh        what bash reads (made from the manifests by scripts/gen-guests.py)
    about.py         which operating system a computer runs, as listings and the hub say it: its guest, the version
                     its build's record says (what the guest reported then), else its release; never asks a VM

What a guest's folder brings, and who uses it (the interface; the manifest's "parts" say where each is):
    provision/       the payload: copied as it is into every computer's setup (scripts/build-vm.sh for this Mac's VMs,
                     scripts/remote-build.sh for a computer elsewhere), with its setup ("entry", run as root) and its
                     last step ("finalize", run by the build once the desktop is checked)
    remote/          what a computer elsewhere gets besides (scripts/remote-build.sh, lib/remote.py): its first step
                     ("bootstrap": run by cloud-init's equivalent, or over your own SSH) and its own firewall
    build.sh         bash hooks, gs_<name>_<hook>, for the build scripts (scripts/lib.sh mc_gs_run): fetch_dir,
                     fetch (scripts/fetch-artifacts.sh: what its builds download and verify), lume_disk and lume_seed
                     (scripts/build-vm.sh: a VM's disk, and what its first boot is given), lume_progress (how far its
                     first boot's setup got)
    guest.py         Python hooks: user_data(G, ...) (what a VM a provider makes is given at its first boot;
                     lib/cloud/guest.py passes itself as G)
    guest_inspect.py the snapshot program: `metacomputer inspect` sends it to the guest (python3 -I -) and renders its
                     JSON here (--render, --render-profiles, --json-out)
The rest stays shared and unchanged by a guest: the hub and its guards, the vault, the handoff gate, the network
isolation (this Mac's gateway; a provider's rules), the secrets flow, the key lists (lib/cloud/guest.py key_lists) and
every guest's own command-line rules."""
