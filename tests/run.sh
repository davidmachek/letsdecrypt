#!/bin/sh
cd "$(dirname "$0")/.." || exit 1
pass=0
fail=0
while IFS='|' read -r args want; do
    [ -n "$args" ] || continue
    got=$(eval "./letsdecrypt $args --silence" 2>&1)
    if [ "$got" = "$want" ]; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        echo "FAIL: $args"
        echo "  want: $want"
        echo "  got:  $got"
    fi
done < tests/vectors.txt
while IFS='|' read -r args want; do
    [ -n "$args" ] || continue
    got=$(eval "./letsdecrypt --vuln $args" 2>&1 | tail -n 1)
    if [ "$got" = "$want" ]; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        echo "FAIL: --vuln $args"
        echo "  want: $want"
        echo "  got:  $got"
    fi
done < tests/vuln.txt
echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
