set -eu
umask 077
# Fails without a line end, so a key that was cut off is never added.
IFS= read -r line
set -f
set -- $line
cd "${HOME:?}"
if [ ! -d .ssh ]; then mkdir -m 700 .ssh; fi
file=.ssh/authorized_keys
start=
if [ -e "$file" ] || [ -L "$file" ]; then
    [ -f "$file" ]
    # No backslashes here: the fish shell changes them inside quotes.
    found=$(awk -v alg="$1" -v blob="$2" '
        $1 !~ /^#/ {
            # Options can come before the key, and a comment after it.
            for (i = 1; i < NF; i++) if ($i ~ /^(ssh-|ecdsa-|sk-)/) {
                if ($i == alg && $(i + 1) == blob) { print "yes"; exit }
                break
            }
        }' "$file")
    if [ "$found" = yes ]; then echo present; exit 0; fi
    # The key must not end up in the last line when that has no end.
    if [ -s "$file" ]; then
        last=$(tail -c 1 "$file")
        if [ -n "$last" ]; then start=y; fi
    fi
fi
if [ -n "$start" ]; then printf '\n%s\n' "$line" >> "$file"; else printf '%s\n' "$line" >> "$file"; fi
echo added
