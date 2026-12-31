#!/bin/sh
# CC0-1.0
# Fetch the draft texts, reference implementations and vectors that the scripts read, at the
# commits the report was written against, into way/ and hash/ beside this file.
set -eu
cd "$(dirname "$0")"
WAY_REPO=https://github.com/BitcoinWaystone/bips
WAY_WAYSCRIPT=411ae09456b249a0410ce0a06d2600cd4137f228   # pull request 1
WAY_WAYSTONE=e656aaba7c9838165a531de302e754f3c4307cac    # pull request 2
WAY_P521=32ad551193791e36c4aad572d3f42951129798d9        # pull request 3
HS_REPO=https://github.com/bitcoin-hashstone/bips
HS=811d34e23cf066930f70f07bb9dd780704cd2572              # pull request 5

tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
get() {  # repo commit path destination
    if [ ! -d "$tmp/$2" ]; then
        git init -q "$tmp/$2"
        git -C "$tmp/$2" fetch -q --depth 1 "$1" "$2"
    fi
    git -C "$tmp/$2" show "FETCH_HEAD:$3" > "$4"
}
mkdir -p way hash
get $WAY_REPO $WAY_P521 bip-schnorr-secp521r1/reference.py           way/reference.py
get $WAY_REPO $WAY_P521 bip-schnorr-secp521r1/test-vectors.csv       way/test-vectors.csv
get $WAY_REPO $WAY_P521 bip-schnorr-secp521r1/point-test-vectors.csv way/point-test-vectors.csv
get $WAY_REPO $WAY_P521 bip-schnorr-secp521r1/test-vectors.py        way/test-vectors.py
get $WAY_REPO $WAY_P521 bip-schnorr-secp521r1.md                     way/bip-schnorr-secp521r1.md
get $WAY_REPO $WAY_WAYSCRIPT bip-wayscript.md                        way/bip-wayscript.md
get $WAY_REPO $WAY_WAYSTONE bip-waystone.md                          way/bip-waystone.md
for f in reference.py test-vectors.csv gen_vectors.py differential.py libsecp521r1_verify.c; do
    get $HS_REPO $HS bip-p521-schnorr/$f hash/$f
done
get $HS_REPO $HS bip-tapscript-c2/test-vectors.json hash/tapscript-c2-test-vectors.json
for f in bip-p521-schnorr.md bip-tapscript-c2.md; do
    get $HS_REPO $HS $f hash/$f
done
echo "sources fetched into way/ and hash/"
