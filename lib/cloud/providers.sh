# metacomputer's providers, as bash reads them: made from providers/<name>/manifest.py by
# scripts/gen-providers.py (don't edit by hand: its --check fails a copy that isn't current). Sourced by
# scripts/lib.sh; data and one lookup only, nothing runs.
MC_PROVIDERS='oci sprites hetzner digitalocean vultr vercel cloudflare aws'
MC_PROVIDER_ENV='OCI_USER OCI_TENANCY OCI_FINGERPRINT OCI_REGION OCI_API_KEY_PEM OCI_COMPARTMENT HCLOUD_TOKEN DIGITALOCEAN_TOKEN VULTR_API_KEY VERCEL_TOKEN VERCEL_TEAM_ID VERCEL_PROJECT_ID CLOUDFLARE_API_TOKEN CLOUDFLARE_ACCOUNT_ID AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN AWS_REGION'
MC_PROVIDER_COPY_KEYS='OCI_PYTHON'
MC_PROVIDER_CREATE_OPTIONS='--org --sprite --sandbox --worker'
MC_PROVIDER_CREATE_ONLY='--sprite --sandbox --worker'
MC_PROVIDER_CREATE_FLAGS='--mac-host --allocate-host'
MC_PROVIDER_CREATE_FLAGS_ONLY='--mac-host --allocate-host'
MC_PROVIDER_CLOUD_OPTIONS='--org'
MC_PROVIDER_CLOUD_USAGE=' [--org ORG]'
MC_PROVIDER_CLOUD_VALUES='--org= '
MC_TRANSPORT_SETTINGS='SPRITE_ORG SPRITE_NAME SPRITE_CLI VERCEL_SANDBOX CLOUDFLARE_WORKER'
mc_pv() { # PROVIDER KEY: that provider's word for KEY (lib/cloud/manifests.py shell_words); status 1: none
  case "$1:$2" in
    oci:label) printf '%s' 'Oracle Cloud' ;;
    oci:place) printf '%s' 'oci' ;;
    oci:place_words) printf '%s' 'oci (Oracle Cloud)' ;;
    oci:label_place) printf '%s' 'Oracle Cloud (oci)' ;;
    oci:docs) printf '%s' 'docs/remote.md' ;;
    oci:credential_words) printf '%s' 'OCI_*' ;;
    oci:ask_needs) printf '%s' 'OCI_USER OCI_API_KEY_PEM' ;;
    oci:background_input) printf '%s' 'on' ;;
    oci:teardown) printf '%s' 'yes' ;;
    oci:python) printf '%s' 'OCI_PYTHON' ;;
    oci:vm_create_confirm) printf '%s' 'This makes the instance on Oracle Cloud, then installs the desktop (about 10 minutes).' ;;
    sprites:label) printf '%s' 'Fly Sprites' ;;
    sprites:place) printf '%s' 'sprites' ;;
    sprites:place_words) printf '%s' 'sprites (Fly Sprites)' ;;
    sprites:label_place) printf '%s' 'Fly Sprites (sprites)' ;;
    sprites:docs) printf '%s' 'docs/sprites.md' ;;
    sprites:credential_words) printf '%s' 'the sprite command'\''s sign-in' ;;
    sprites:ask_needs) printf '%s' '' ;;
    sprites:background_input) printf '%s' 'off' ;;
    sprites:teardown) printf '%s' 'no' ;;
    sprites:transport) printf '%s' 'sprite' ;;
    sprites:vm_create_confirm) printf '%s' 'This makes the Sprite on Fly, then installs the desktop (about 5 minutes).' ;;
    sprites:instance_word) printf '%s' 'Sprite' ;;
    sprites:status_baseline) printf '%s' 'a checkpoint at Fly (metacomputer checkpoints)' ;;
    sprites:status_network) printf '%s' 'Fly'\''s network policy: EGRESS={egress} (net status reads what'\''s in force), SSH only through Fly'\''s tunnel   sleep: by itself about 10 s after nothing is connected' ;;
    sprites:status_uinput) printf '%s' '  (none on a Sprite: foreground input)' ;;
    hetzner:label) printf '%s' 'Hetzner Cloud' ;;
    hetzner:place) printf '%s' 'hetzner' ;;
    hetzner:place_words) printf '%s' 'hetzner' ;;
    hetzner:label_place) printf '%s' 'Hetzner Cloud (hetzner)' ;;
    hetzner:docs) printf '%s' 'docs/remote.md' ;;
    hetzner:credential_words) printf '%s' 'HCLOUD_TOKEN' ;;
    hetzner:ask_needs) printf '%s' 'HCLOUD_TOKEN' ;;
    hetzner:background_input) printf '%s' 'on' ;;
    hetzner:teardown) printf '%s' 'yes' ;;
    digitalocean:label) printf '%s' 'DigitalOcean' ;;
    digitalocean:place) printf '%s' 'digitalocean' ;;
    digitalocean:place_words) printf '%s' 'digitalocean' ;;
    digitalocean:label_place) printf '%s' 'DigitalOcean (digitalocean)' ;;
    digitalocean:docs) printf '%s' 'docs/remote.md' ;;
    digitalocean:credential_words) printf '%s' 'DIGITALOCEAN_TOKEN' ;;
    digitalocean:ask_needs) printf '%s' 'DIGITALOCEAN_TOKEN' ;;
    digitalocean:background_input) printf '%s' 'on' ;;
    digitalocean:teardown) printf '%s' 'yes' ;;
    vultr:label) printf '%s' 'Vultr' ;;
    vultr:place) printf '%s' 'vultr' ;;
    vultr:place_words) printf '%s' 'vultr' ;;
    vultr:label_place) printf '%s' 'Vultr (vultr)' ;;
    vultr:docs) printf '%s' 'docs/remote.md' ;;
    vultr:credential_words) printf '%s' 'VULTR_API_KEY' ;;
    vultr:ask_needs) printf '%s' 'VULTR_API_KEY' ;;
    vultr:background_input) printf '%s' 'on' ;;
    vultr:teardown) printf '%s' 'yes' ;;
    vultr:idle_stop_default) printf '%s' 'off' ;;
    vercel:label) printf '%s' 'Vercel Sandbox' ;;
    vercel:place) printf '%s' 'vercel' ;;
    vercel:place_words) printf '%s' 'vercel (Vercel Sandbox)' ;;
    vercel:label_place) printf '%s' 'Vercel Sandbox (vercel)' ;;
    vercel:docs) printf '%s' 'docs/vercel.md' ;;
    vercel:credential_words) printf '%s' 'VERCEL_TOKEN, VERCEL_TEAM_ID and VERCEL_PROJECT_ID' ;;
    vercel:ask_needs) printf '%s' 'VERCEL_TOKEN VERCEL_TEAM_ID VERCEL_PROJECT_ID' ;;
    vercel:background_input) printf '%s' 'off' ;;
    vercel:teardown) printf '%s' 'no' ;;
    vercel:transport) printf '%s' 'vercel' ;;
    vercel:vm_create_confirm) printf '%s' 'This makes the sandbox at Vercel, then installs the desktop (about 6 minutes).' ;;
    vercel:instance_word) printf '%s' 'sandbox' ;;
    vercel:status_baseline) printf '%s' 'a snapshot at Vercel (metacomputer checkpoints)' ;;
    vercel:status_network) printf '%s' 'Vercel'\''s network policy: EGRESS={egress} (net status reads what'\''s in force), SSH only through Vercel'\''s API   stop: the session'\''s timeout (IDLE_STOP) or metacomputer stop' ;;
    vercel:status_uinput) printf '%s' '  (none in a Vercel sandbox: foreground input)' ;;
    cloudflare:label) printf '%s' 'Cloudflare Containers' ;;
    cloudflare:place) printf '%s' 'cloudflare' ;;
    cloudflare:place_words) printf '%s' 'cloudflare (Cloudflare Containers)' ;;
    cloudflare:label_place) printf '%s' 'Cloudflare Containers (cloudflare)' ;;
    cloudflare:docs) printf '%s' 'docs/cloudflare.md' ;;
    cloudflare:credential_words) printf '%s' 'CLOUDFLARE_API_TOKEN and CLOUDFLARE_ACCOUNT_ID' ;;
    cloudflare:ask_needs) printf '%s' 'CLOUDFLARE_API_TOKEN CLOUDFLARE_ACCOUNT_ID' ;;
    cloudflare:background_input) printf '%s' 'off' ;;
    cloudflare:teardown) printf '%s' 'no' ;;
    cloudflare:transport) printf '%s' 'cloudflare' ;;
    cloudflare:vm_create_confirm) printf '%s' 'This puts a control Worker for it into your Cloudflare account, then installs the desktop (about 5 minutes).' ;;
    cloudflare:instance_word) printf '%s' 'control Worker and container' ;;
    cloudflare:status_baseline) printf '%s' 'a snapshot at Cloudflare (metacomputer checkpoints)' ;;
    cloudflare:status_network) printf '%s' 'Cloudflare'\''s outbound rules: EGRESS={egress} (net status reads what'\''s in force), SSH only through its control Worker   stop: IDLE_STOP after the last connection, or metacomputer stop' ;;
    cloudflare:status_uinput) printf '%s' '  (none in a Cloudflare container: foreground input)' ;;
    aws:label) printf '%s' 'Amazon EC2' ;;
    aws:place) printf '%s' 'aws' ;;
    aws:place_words) printf '%s' 'aws (Amazon EC2)' ;;
    aws:label_place) printf '%s' 'Amazon EC2 (aws)' ;;
    aws:docs) printf '%s' 'docs/aws.md' ;;
    aws:credential_words) printf '%s' 'AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY' ;;
    aws:ask_needs) printf '%s' 'AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY' ;;
    aws:background_input) printf '%s' 'on' ;;
    aws:teardown) printf '%s' 'yes' ;;
    aws:mac_host_os) printf '%s' 'macos' ;;
    aws:vm_create_confirm) printf '%s' 'This makes the instance on Amazon EC2 (its own subnet, network ACL and security group first), then installs the desktop (about 10 minutes).' ;;
    *) return 1 ;;
  esac
}
mc_pv_option() { # OPTION KEY: a provider's own vm create option's needs, default (its variable) or provider
  case "$1:$2" in
    --org:needs) printf '%s' 'the Fly organization'\''s name' ;;
    --org:default) printf '%s' 'SPRITES_ORG' ;;
    --org:provider) printf '%s' 'sprites' ;;
    --sprite:needs) printf '%s' 'the Sprite'\''s name' ;;
    --sprite:provider) printf '%s' 'sprites' ;;
    --sandbox:needs) printf '%s' 'the sandbox'\''s name' ;;
    --sandbox:provider) printf '%s' 'vercel' ;;
    --worker:needs) printf '%s' 'the control Worker'\''s name' ;;
    --worker:provider) printf '%s' 'cloudflare' ;;
    --mac-host:provider) printf '%s' 'aws' ;;
    --allocate-host:provider) printf '%s' 'aws' ;;
    *) return 1 ;;
  esac
}
