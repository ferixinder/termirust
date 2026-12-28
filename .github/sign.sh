#!/bin/bash
# Signs files with minisign: sign.sh PUBLIC_KEY FILE...
# The secret key and its password are in MINISIGN_KEY and MINISIGN_PASSWORD.
set -euo pipefail
public="$1"
shift
key="$(mktemp)"
trap 'rm -f "$key"' EXIT
printf '%s\n' "$MINISIGN_KEY" > "$key"
for file in "$@"; do
  # The app compares this name, so that an older version cannot be passed off as a new one.
  name="${file##*/}"
  printf '%s\n' "$MINISIGN_PASSWORD" | minisign -S -s "$key" -m "$file" -t "$name" > /dev/null
  # Installed programs refuse everything that was signed with another key.
  [ "$(minisign -V -Q -p "$public" -m "$file")" = "$name" ]
  echo "Signed $name"
done
