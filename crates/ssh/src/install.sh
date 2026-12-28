set -eu
umask 077
IFS= read -r line
set -f
set -- $line
cd "${HOME:?}"
if [ ! -d .ssh ]; then mkdir -m 700 .ssh; fi
file=.ssh/authorized_keys
if [ -e "$file" ] || [ -L "$file" ]; then
    [ -f "$file" ]
    found=$(awk -v alg="$1" -v blob="$2" '
        $1 == alg && $2 == blob { print "yes"; exit }
        {
            sub(/^[ \t]+/, "")
            if (/^#/) next
            sub(/^([^ \t"\\]|\\.|"([^"\\]|\\.)*")+[ \t]+/, "")
            if ($1 == alg && $2 == blob) { print "yes"; exit }
        }' "$file")
    if [ "$found" = yes ]; then echo present; exit 0; fi
    if [ -s "$file" ]; then
        last=$(tail -c 1 "$file")
        if [ -n "$last" ]; then printf '\n' >> "$file"; fi
    fi
fi
printf '%s\n' "$line" >> "$file"
echo added
