#!/bin/sh
# CC0-1.0
# Build libsecp521r1 at the commit bip-p521-schnorr cites, build Hashstone's verifier harness
# against it, and run the published and candidate vectors and a randomized comparison.
# Needs git, make and a C compiler. Run ../fetch_sources.sh first.
set -eu
cd "$(dirname "$0")"
LIB=https://github.com/rbitcoin-org/libsecp521r1
COMMIT=0b8f672835bba6899b8737aa1b6bd9d625a1a6f0
mkdir -p build
if [ ! -d build/lib ]; then
    git init -q build/lib
    git -C build/lib fetch -q --depth 1 $LIB $COMMIT
    git -C build/lib checkout -q FETCH_HEAD
fi
make -s -C build/lib/p521 build/libsecp521r1.a
cc -O2 -Ibuild/lib/p521/include ../hash/libsecp521r1_verify.c build/lib/p521/build/libsecp521r1.a -o build/verify
python3 -I runcsv.py build/verify ../hash ../hash/test-vectors.csv ../results/out_p521_hs_candidate_vectors.csv > out_vectors.txt
tail -n 1 out_vectors.txt
# Randomized comparison: 4 seeds, 93 keys each, 54 cases a key. About 30 minutes a seed.
for seed in 1 2 3 4; do
    python3 -I randdiff.py build/verify ../hash $seed 93 > out_random_seed$seed.txt &
done
wait
tail -q -n 1 out_random_seed*.txt
