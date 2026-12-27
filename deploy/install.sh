#!/bin/sh
# Installs or updates the sync server of termirust on Linux with systemd:
#
#   curl -fsSL https://raw.githubusercontent.com/ferixinder/termirust/main/deploy/install.sh | sudo sh
#
# The address of this machine is taken unless another one is given at the end:
#
#   ... | sudo sh -s -- https://sync.example.org:8443
#
# TERMIRUST_SYNC_VERSION=v0.2.0 chooses a version, and TERMIRUST_SYNC_NO_BACKUP=1 updates without
# a copy of the data. Settings and data are never overwritten.
set -eu
umask 077

releases="${TERMIRUST_SYNC_RELEASES:-https://github.com/ferixinder/termirust/releases}"
program=/usr/local/bin/termirust-sync
config=/etc/termirust-sync.toml
service=termirust-sync
unit="/etc/systemd/system/$service.service"

say() { printf '%s\n' "$*"; }
fail() {
  printf 'termirust-sync: %s\n' "$*" >&2
  exit 1
}
fetch() { curl -fsSL --retry 3 "$@"; }
# The service must be able to open every file that a command creates.
as_service() { runuser -u "$service" -- "$program" --config "$config" "$@"; }

# A setting that is one text, such as origin. Nothing if it has escapes.
setting() {
  sed -n -e "s/^[[:space:]]*$1[[:space:]]*=[[:space:]]*\"\([^\"\\\\]*\)\".*/\1/p" \
    -e "s/^[[:space:]]*$1[[:space:]]*=[[:space:]]*'\([^']*\)'.*/\1/p" "$config"
}

# Another program at the same port would also answer, so the service has to stay, too.
start() {
  systemctl daemon-reload || return 1
  systemctl enable --quiet "$service" || return 1
  # Attempts from before do not count.
  systemctl reset-failed "$service" 2>/dev/null || true
  systemctl restart "$service" || return 1
  tries=0
  until as_service health 2>/dev/null; do
    tries=$((tries + 1))
    [ "$tries" -lt 20 ] || return 1
    sleep 1
  done
  sleep 2
  systemctl is-active --quiet "$service"
}

own_address() {
  ip -4 route get 192.0.2.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p'
}

# Everything is in a function, so that half a download does nothing.
main() {
  [ "$(uname -s)" = Linux ] || fail "this is only for Linux, see docs/SELF-HOSTING.md"
  [ "$(id -u)" = 0 ] || fail "run it as root, for example with sudo"
  [ -d /run/systemd/system ] || fail "systemd is not running here, see docs/SELF-HOSTING.md for Docker"
  for tool in curl tar sha256sum runuser useradd install; do
    command -v "$tool" >/dev/null || fail "$tool is missing"
  done
  case "$(uname -m)" in
    x86_64) cpu=x86_64 ;;
    aarch64 | arm64) cpu=aarch64 ;;
    *) fail "there is no package for $(uname -m)" ;;
  esac

  origin="${1:-}"
  if [ -e "$config" ]; then
    [ -z "$origin" ] || [ "$origin" = "$(setting origin)" ] || fail "$config exists. Change origin there, then run \"termirust-sync endpoint --apply\", see docs/SELF-HOSTING.md"
  else
    if [ -z "$origin" ]; then
      address="$(own_address)"
      [ -n "$address" ] || fail "add the address of this machine, for example https://192.0.2.7:8443"
      origin="https://$address:8443"
    fi
    # Also refuses a second line, which grep would not.
    case "$origin" in *[!a-z0-9.:/[\]-]*) fail "the address has characters that do not belong there" ;; esac
    printf '%s' "$origin" | grep -Eqx 'https://([a-z0-9.-]+|\[[0-9a-f:]+\]):[0-9]+' ||
      fail "the address has to look like https://sync.example.org:8443"
    port="${origin##*:}"
    # The service has no rights that a lower port needs.
    [ "$port" -ge 1024 ] && [ "$port" -le 65535 ] || fail "the port has to be from 1024 to 65535"
  fi

  version="${TERMIRUST_SYNC_VERSION:-}"
  if [ -z "$version" ]; then
    version="$(fetch -o /dev/null -w '%{url_effective}' "$releases/latest")" || fail "cannot reach $releases"
    version="${version##*/}"
  fi
  case "$version" in *[!v0-9.]*) fail "that is not a version" ;; esac
  printf '%s' "$version" | grep -Eqx 'v[0-9]+\.[0-9]+\.[0-9]+' || fail "\"$version\" is not a version"

  dir="$(mktemp -d)"
  trap 'rm -rf "$dir"' EXIT
  trap 'exit 1' HUP INT TERM
  name="termirust-sync-$version-$cpu-unknown-linux-gnu"
  say "Downloading termirust-sync $version"
  fetch -o "$dir/$name.tar.gz" "$releases/download/$version/$name.tar.gz" ||
    fail "$version has no package of the sync server"
  fetch -o "$dir/sums" "$releases/download/$version/SHA256SUMS" || fail "the checksums are missing"
  (cd "$dir" && grep -F "  $name.tar.gz" sums | sha256sum -c --status -) || fail "the download is damaged"
  tar -xzf "$dir/$name.tar.gz" -C "$dir" --no-same-owner
  new="$dir/$name"
  # /tmp can forbid to run programs, so it is tried beside the old one.
  install -m 755 "$new/termirust-sync" "$program.new"
  "$program.new" --version >/dev/null || {
    rm -f "$program.new"
    fail "the program does not run on this system. Use Docker, see docs/SELF-HOSTING.md"
  }

  id "$service" >/dev/null 2>&1 || useradd --system --shell /usr/sbin/nologin "$service"
  if [ -e "$config" ] && [ -x "$program" ] && [ "${TERMIRUST_SYNC_NO_BACKUP:-}" != 1 ]; then
    data="$(setting data)"
    [ -n "$data" ] || fail "cannot understand data in $config, write it without a backslash"
    # A first start that was interrupted leaves an empty file behind.
    if [ -s "$data/relay.db" ]; then
      say "Backing up the data to $data/backup"
      as_service backup "$data/backup" --replace || {
        rm -f "$program.new"
        fail "the backup failed, nothing was changed. TERMIRUST_SYNC_NO_BACKUP=1 goes on without one"
      }
    fi
  fi
  if [ ! -e "$config" ]; then
    sed -e "s|^origin = .*|origin = \"$origin\"|" -e "s|^listen = .*|listen = \"0.0.0.0:$port\"|" \
      "$new/termirust-sync.toml" >"$dir/config"
    install -m 644 "$dir/config" "$config"
  fi
  has_old=false
  if [ -x "$program" ] && [ -e "$unit" ]; then
    has_old=true
    cp -p "$program" "$program.old"
    cp -p "$unit" "$dir/unit"
  fi
  install -m 644 "$new/termirust-sync.service" "$unit"
  mv -f "$program.new" "$program"
  if ! start; then
    if $has_old; then
      say "The new version does not start, so the old one comes back. See: journalctl -u $service"
      install -m 644 "$dir/unit" "$unit"
      mv -f "$program.old" "$program"
      start || fail "the old version does not start either"
      fail "nothing was updated, the old version is running"
    fi
    fail "the server does not start, see: journalctl -u $service. Another program may use its port"
  fi
  rm -f "$program.old"

  say "termirust-sync $version is running."
  # Also after an attempt that stopped before this.
  if [ -z "$(as_service accounts)" ]; then
    say "Address: $(setting origin)"
    say "Your computers must reach it, so open the port in the firewall if there is one."
    say ""
    say "Setup code for one person. It works once and for 15 minutes:"
    as_service enroll
    say ""
    say "Enter it in termirust under Settings, Sync. For another code:"
    say "  sudo -u $service termirust-sync --config $config enroll"
  fi
}

main "$@"
