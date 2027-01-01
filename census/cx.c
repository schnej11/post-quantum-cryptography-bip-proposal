// CC0-1.0
// Helpers for the key-level exposure census: script and address parsing, HASH160,
// derivation of the 12 hashes of a public key, membership test against the set of
// funded programs, HyperLogLog sketches of distinct x-coordinates.
// Build: gcc -O2 -march=native -shared -fPIC -Wno-deprecated-declarations cx.c -o cx.so -lsecp256k1 -lcrypto
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/sha.h>
#include <openssl/ripemd.h>
#include <secp256k1.h>

static int8_t HV[256];
static int8_t B58[256];
static int8_t B32[256];
static secp256k1_context *ctx;
static int inited = 0;

static void init_tables(void) {
    if (inited) return;
    memset(HV, -1, 256); memset(B58, -1, 256); memset(B32, -1, 256);
    for (int i = 0; i < 10; i++) HV['0' + i] = i;
    for (int i = 0; i < 6; i++) { HV['a' + i] = 10 + i; HV['A' + i] = 10 + i; }
    const char *a58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    for (int i = 0; i < 58; i++) B58[(uint8_t)a58[i]] = i;
    const char *a32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    for (int i = 0; i < 32; i++) B32[(uint8_t)a32[i]] = i;
    ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    inited = 1;
}

// ---- 64-bit keys of programs -------------------------------------------------------------
static inline uint64_t fmix(uint64_t z) {
    z ^= z >> 30; z *= 0xbf58476d1ce4e5b9ULL; z ^= z >> 27; z *= 0x94d049bb133111ebULL; z ^= z >> 31;
    return z;
}
static inline uint64_t h20(const uint8_t *b) {
    uint64_t a, c; uint32_t d;
    memcpy(&a, b, 8); memcpy(&c, b + 8, 8); memcpy(&d, b + 16, 4);
    return fmix(a ^ fmix(c ^ fmix((uint64_t)d + 0x9e3779b97f4a7c15ULL)));
}
static inline uint64_t h32(const uint8_t *b) {
    uint64_t w[4]; memcpy(w, b, 32);
    return fmix(w[0] ^ fmix(w[1] ^ fmix(w[2] ^ fmix(w[3] + 0xd6e8feb86659fd93ULL))));
}
static inline uint64_t hx(const uint8_t *b) {   // for the sketches of x-coordinates
    uint64_t w[4]; memcpy(w, b, 32);
    return fmix(w[3] ^ fmix(w[2] ^ fmix(w[1] ^ fmix(w[0] + 0xa0761d6478bd642fULL))));
}
uint64_t cx_h20(const uint8_t *b) { return h20(b); }
uint64_t cx_h32(const uint8_t *b) { return h32(b); }
uint64_t cx_hx(const uint8_t *b) { return hx(b); }

static inline void sha256(const uint8_t *d, size_t n, uint8_t out[32]) {
    SHA256_CTX c; SHA256_Init(&c); SHA256_Update(&c, d, n); SHA256_Final(out, &c);
}
static inline void rmd160(const uint8_t *d, size_t n, uint8_t out[20]) {
    RIPEMD160_CTX c; RIPEMD160_Init(&c); RIPEMD160_Update(&c, d, n); RIPEMD160_Final(out, &c);
}
static inline void hash160(const uint8_t *d, size_t n, uint8_t out[20]) {
    uint8_t s[32]; sha256(d, n, s); rmd160(s, 32, out);
}
void cx_hash160(const uint8_t *d, size_t n, uint8_t *out) { hash160(d, n, out); }

static inline int unhex(const char *s, int64_t nhex, uint8_t *out) {
    if (nhex & 1) return -1;
    int64_t n = nhex / 2;
    for (int64_t i = 0; i < n; i++) {
        int a = HV[(uint8_t)s[2 * i]], b = HV[(uint8_t)s[2 * i + 1]];
        if ((a | b) < 0) return -1;
        out[i] = (uint8_t)(a << 4 | b);
    }
    return (int)n;
}

// ---- pass 1: output scripts and input addresses ------------------------------------------
// form: 0 P2PKH, 1 P2SH, 2 P2WPKH, 3 P2WSH, 4 P2TR, 255 anything else
void cx_p1_outputs(int64_t n, const int32_t *off, const char *data, uint64_t *out_h, uint8_t *out_form) {
    init_tables();
    uint8_t b[40];
    for (int64_t i = 0; i < n; i++) {
        const char *s = data + off[i]; int len = off[i + 1] - off[i];
        out_form[i] = 255; out_h[i] = 0;
        if (len == 50 && !memcmp(s, "76a914", 6) && !memcmp(s + 46, "88ac", 4)) {
            if (unhex(s + 6, 40, b) == 20) { out_form[i] = 0; out_h[i] = h20(b); }
        } else if (len == 46 && !memcmp(s, "a914", 4) && !memcmp(s + 44, "87", 2)) {
            if (unhex(s + 4, 40, b) == 20) { out_form[i] = 1; out_h[i] = h20(b); }
        } else if (len == 44 && !memcmp(s, "0014", 4)) {
            if (unhex(s + 4, 40, b) == 20) { out_form[i] = 2; out_h[i] = h20(b); }
        } else if (len == 68 && !memcmp(s, "0020", 4)) {
            if (unhex(s + 4, 64, b) == 32) { out_form[i] = 3; out_h[i] = h32(b); }
        } else if (len == 68 && !memcmp(s, "5120", 4)) {
            if (unhex(s + 4, 64, b) == 32) { out_form[i] = 4; out_h[i] = h32(b); }
        }
    }
}

static int b58dec25(const char *s, int len, uint8_t out[25]) {
    uint32_t L[7] = {0};
    if (len < 26 || len > 35) return 0;
    for (int i = 0; i < len; i++) {
        int d = B58[(uint8_t)s[i]]; if (d < 0) return 0;
        uint64_t carry = d;
        for (int j = 0; j < 7; j++) { carry += (uint64_t)L[j] * 58; L[j] = (uint32_t)carry; carry >>= 32; }
        if (carry) return 0;
    }
    if (L[6] >> 8) return 0;   // more than 200 bits
    for (int i = 0; i < 25; i++) { int bit = (24 - i) * 8; out[i] = (uint8_t)(L[bit / 32] >> (bit % 32)); }
    return 1;
}
static int bech32dec(const char *s, int len, int *ver, uint8_t *prog) {   // returns program length or 0
    if (len < 14 || len > 74 || memcmp(s, "bc1", 3)) return 0;
    int nd = len - 3 - 6; if (nd < 1) return 0;
    int v = B32[(uint8_t)s[3]]; if (v < 0) return 0;
    *ver = v;
    uint32_t acc = 0; int bits = 0, n = 0;
    for (int i = 1; i < nd; i++) {
        int d = B32[(uint8_t)s[3 + i]]; if (d < 0) return 0;
        acc = (acc << 5) | d; bits += 5;
        if (bits >= 8) { bits -= 8; if (n >= 40) return 0; prog[n++] = (uint8_t)(acc >> bits); }
    }
    if (bits >= 5 || (acc & ((1u << bits) - 1))) return 0;
    return n;
}
void cx_p1_inputs(int64_t n, const int32_t *off, const char *data, uint64_t *out_h, uint8_t *out_form) {
    init_tables();
    uint8_t b[40];
    for (int64_t i = 0; i < n; i++) {
        const char *s = data + off[i]; int len = off[i + 1] - off[i];
        out_form[i] = 255; out_h[i] = 0;
        if (len < 14) continue;
        if (s[0] == '1' || s[0] == '3') {
            if (b58dec25(s, len, b)) {
                if (b[0] == 0) { out_form[i] = 0; out_h[i] = h20(b + 1); }
                else if (b[0] == 5) { out_form[i] = 1; out_h[i] = h20(b + 1); }
            }
        } else if (s[0] == 'b') {
            int v; int pl = bech32dec(s, len, &v, b);
            if (v == 0 && pl == 20) { out_form[i] = 2; out_h[i] = h20(b); }
            else if (v == 0 && pl == 32) { out_form[i] = 3; out_h[i] = h32(b); }
            else if (v == 1 && pl == 32) { out_form[i] = 4; out_h[i] = h32(b); }
        }
    }
}

static int next_op(const uint8_t **pp, const uint8_t *end, int *op, const uint8_t **d, int *len) {
    const uint8_t *p = *pp;
    if (p >= end) return 0;
    int o = *p++; *op = o; *len = -1;
    if (o <= 0x4e) {
        uint32_t n;
        if (o < 0x4c) n = o;
        else if (o == 0x4c) { if (end - p < 1) return 0; n = p[0]; p += 1; }
        else if (o == 0x4d) { if (end - p < 2) return 0; n = p[0] | (uint32_t)p[1] << 8; p += 2; }
        else { if (end - p < 4) return 0; n = p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; p += 4; }
        if ((uint64_t)(end - p) < n) return 0;
        *d = p; *len = (int)n; p += n;
    }
    *pp = p; return 1;
}

static uint8_t *sbuf = NULL; static int64_t sbuf_cap = 0;
static uint8_t *getbuf(int64_t n) {
    if (n > sbuf_cap) { free(sbuf); sbuf_cap = n + (n >> 1) + 4096; sbuf = malloc(sbuf_cap); }
    return sbuf;
}

// Files without input addresses (early years): the program of a P2PKH or P2SH input is the
// HASH160 of the last push of its scriptSig. type: 0 pubkeyhash, 1 scripthash.
void cx_p1_inputs_ss(int64_t n, const uint8_t *type, const int32_t *off, const char *data,
                     uint64_t *out_h, uint8_t *out_form) {
    init_tables();
    for (int64_t i = 0; i < n; i++) {
        out_form[i] = 255; out_h[i] = 0;
        if (type[i] > 1) continue;
        int hl = off[i + 1] - off[i];
        uint8_t *b = getbuf(hl / 2 + 1);
        int bl = unhex(data + off[i], hl, b); if (bl <= 0) continue;
        const uint8_t *p = b, *end = b + bl, *d, *last = NULL; int op, len, lastlen = 0;
        while (next_op(&p, end, &op, &d, &len)) if (len >= 0) { last = d; lastlen = len; }
        if (!last || lastlen == 0) continue;
        uint8_t h[20]; hash160(last, lastlen, h);
        out_form[i] = type[i]; out_h[i] = h20(h);
    }
}

// ---- pass 2 ------------------------------------------------------------------------------
typedef struct { uint8_t x[32]; int32_t minh, minp; uint8_t enc, src, used, pad; } slot;
#define KBITS 22
#define KCAP (1u << KBITS)
static slot *ktab = NULL; static uint32_t kcount = 0;
#define CBITS 24
static uint64_t *cache = NULL;          // 2 words per entry
static const uint64_t *T = NULL; static int64_t Tn = 0; static const uint8_t *Tbits = NULL;
#define NBMAX 256
static int32_t edges[NBMAX + 1]; static int nedges = 0;
static uint8_t *skA[NBMAX], *skB[NBMAX];
#define HLLP 24
static uint64_t *hit_h; static int32_t *hit_ht, *hit_pb; static uint8_t *hit_cls, *hit_i, *hit_enc, *hit_src;
static int64_t hit_n, hit_cap, hit_over;
static int64_t *CNT;   // counters

void cx_set_T(const uint64_t *t, int64_t n, const uint8_t *bits) { T = t; Tn = n; Tbits = bits; }
void cx_set_edges(const int32_t *e, int n) { nedges = n; memcpy(edges, e, n * sizeof(int32_t)); memset(skA, 0, sizeof skA); memset(skB, 0, sizeof skB); }
void cx_set_sketch(int b, uint8_t *a, uint8_t *bb) { skA[b] = a; skB[b] = bb; }
void cx_make_bits(const uint64_t *t, int64_t n, uint8_t *bits) {
    for (int64_t i = 0; i < n; i++) { uint32_t k = (uint32_t)t[i]; bits[k >> 3] |= 1 << (k & 7); }
}
static int bucket_of(int32_t h) { int b = 0; while (b + 1 < nedges && h > edges[b]) b++; return b; }   // bucket b: heights <= edges[b]

static inline int in_T(uint64_t h) {
    uint32_t k = (uint32_t)h;
    if (!(Tbits[k >> 3] >> (k & 7) & 1)) return 0;
    int64_t lo = 0, hi = Tn;
    while (lo < hi) { int64_t m = (lo + hi) >> 1; if (T[m] < h) lo = m + 1; else hi = m; }
    return lo < Tn && T[lo] == h;
}
static inline void add_hit(uint64_t h, int32_t ht, int32_t pb, int cls, int i, int enc, int src) {
    if (hit_n >= hit_cap) { hit_over++; return; }
    hit_h[hit_n] = h; hit_ht[hit_n] = ht; hit_pb[hit_n] = pb; hit_cls[hit_n] = cls; hit_i[hit_n] = i;
    hit_enc[hit_n] = enc; hit_src[hit_n] = src; hit_n++;
}
static inline void hll_add(uint8_t *reg, uint64_t h) {
    uint32_t idx = (uint32_t)(h >> (64 - HLLP)); uint64_t w = h << HLLP;
    int rank = w ? __builtin_clzll(w) + 1 : 64 - HLLP + 1;
    if (reg[idx] < rank) reg[idx] = rank;
}

static const uint8_t PRIME[32] = {0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
                                  0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xfe,0xff,0xff,0xfc,0x2f};

// the 12 derived hashes of x: K_i = HASH160(E_i(x)), W_i = HASH160(0014 K_i); returns 0 if x is not on the curve
// The hybrid encodings (i = 4, 5) are derived only when asked for.
static int derive12(const uint8_t *x, uint8_t K[6][20], uint8_t W[6][20], int hybrid) {
    uint8_t e[65], u[65]; secp256k1_pubkey pk; size_t ul = 65;
    e[0] = 2; memcpy(e + 1, x, 32);
    if (!secp256k1_ec_pubkey_parse(ctx, &pk, e, 33)) return 0;
    secp256k1_ec_pubkey_serialize(ctx, u, &ul, &pk, SECP256K1_EC_UNCOMPRESSED);   // 04 x y_even
    uint8_t yo[32]; int borrow = 0;
    for (int i = 31; i >= 0; i--) { int v = (int)PRIME[i] - u[33 + i] - borrow; borrow = v < 0; yo[i] = (uint8_t)(v + (borrow << 8)); }
    hash160(e, 33, K[0]); e[0] = 3; hash160(e, 33, K[1]);
    hash160(u, 65, K[2]);
    memcpy(e, u, 33); memcpy(e + 33, yo, 32); e[0] = 4; hash160(e, 65, K[3]);
    int n = 4;
    if (hybrid) { u[0] = 6; hash160(u, 65, K[4]); e[0] = 7; hash160(e, 65, K[5]); n = 6; }
    uint8_t s[22]; s[0] = 0; s[1] = 0x14;
    for (int i = 0; i < n; i++) { memcpy(s + 2, K[i], 20); hash160(s, 22, W[i]); }
    return 1;
}
int cx_derive12(const uint8_t *x, uint8_t *out) {   // out: 12 x 20 bytes
    init_tables(); uint8_t K[6][20], W[6][20];
    if (!derive12(x, K, W, 1)) return 0;
    memcpy(out, K, 120); memcpy(out + 120, W, 120); return 1;
}

static void flush_keys(void) {
    for (uint32_t s = 0; s < KCAP && kcount; s++) {
        slot *k = &ktab[s]; if (!k->used) continue;
        k->used = 0; kcount--;
        CNT[0]++;
        uint64_t lo, hi; memcpy(&lo, k->x, 8); memcpy(&hi, k->x + 8, 8);
        uint64_t ci = fmix(lo) >> (64 - CBITS);
        if (cache[2 * ci] == lo && cache[2 * ci + 1] == hi && (lo | hi)) { CNT[1]++; continue; }
        uint8_t K[6][20], W[6][20];
        int hyb = (k->enc & 0x30) != 0, nk = hyb ? 6 : 4;
        int valid = derive12(k->x, K, W, hyb);
        uint64_t xh = hx(k->x);
        int b = bucket_of(k->minh);
        if (valid || (k->enc & 0x80)) hll_add(skA[b], xh);
        if (!valid) { CNT[2]++; cache[2 * ci] = lo; cache[2 * ci + 1] = hi; continue; }
        hll_add(skB[b], xh);
        uint64_t hs[12];
        for (int i = 0; i < nk; i++) { hs[2 * i] = h20(K[i]); hs[2 * i + 1] = h20(W[i]); }
        for (int i = 0; i < 2 * nk; i++) __builtin_prefetch(&Tbits[(uint32_t)hs[i] >> 3]);
        int nh = 0;
        for (int i = 0; i < 2 * nk; i++) if (in_T(hs[i])) { add_hit(hs[i], k->minh, k->minp, i & 1, i >> 1, k->enc, k->src); nh++; }
        if (!nh) { cache[2 * ci] = lo; cache[2 * ci + 1] = hi; } else CNT[3]++;
    }
}
static void add_key(const uint8_t *x, int enc, int src, int32_t h, int32_t proof) {
    uint64_t lo; memcpy(&lo, x, 8);
    uint32_t i = (uint32_t)(fmix(lo) >> (64 - KBITS));
    for (;;) {
        slot *k = &ktab[i];
        if (!k->used) {
            memcpy(k->x, x, 32); k->minh = h; k->minp = proof; k->enc = enc; k->src = src; k->used = 1;
            if (++kcount > KCAP / 2) flush_keys();
            return;
        }
        if (!memcmp(k->x, x, 32)) {
            if (h < k->minh) k->minh = h;
            if (proof < k->minp) k->minp = proof;
            k->enc |= enc; k->src |= src; return;
        }
        i = (i + 1) & (KCAP - 1);
    }
}
// enc bits: 0..5 = encoding E_i seen (02, 03, 04 even y, 04 odd y, 06, 07), 64 = x-only, 128 = counted before the curve check
// src bits: 1 output script push, 2 scriptSig push, 4 witness element, 8 push inside a revealed script,
//           16 taproot internal key, 32 P2TR output key
static void cand(const uint8_t *d, int len, int src, int32_t h, int32_t proof) {
    if (len == 33) { if (d[0] == 2 || d[0] == 3) add_key(d + 1, (1 << (d[0] - 2)) | 0x80, src, h, proof); }
    else if (len == 65) {
        uint8_t f = d[0];
        if (f == 4 || f == 6 || f == 7) {
            secp256k1_pubkey pk;
            if (secp256k1_ec_pubkey_parse(ctx, &pk, d, 65)) {
                int odd = d[64] & 1; int bit = f == 4 ? (odd ? 3 : 2) : (f == 6 ? 4 : 5);
                add_key(d + 1, 1 << bit, src, h, proof);
            } else CNT[4]++;
        }
    }
}
// role: 0 redeem script, 1 nested witness script, 2 native witness script, 3 tapscript
static void script_forms(const uint8_t *s, int64_t n, int role, int32_t h, int32_t proof) {
    uint8_t sh[32], h1[20], w[34], h2[20];
    sha256(s, n, sh); rmd160(sh, 32, h1);
    w[0] = 0; w[1] = 0x20; memcpy(w + 2, sh, 32); hash160(w, 34, h2);
    uint64_t a = h20(h1), b = h20(h2), c = h32(sh);
    CNT[5]++;
    if (in_T(a)) add_hit(a, h, proof, 2, role, 0, 0);
    if (in_T(b)) add_hit(b, h, proof, 3, role, 0, 0);
    if (in_T(c)) add_hit(c, h, proof, 4, role, 0, 0);
}
static void script_keys(const uint8_t *s, int64_t n, int tap_c0, int32_t h, int32_t proof) {
    const uint8_t *p = s, *end = s + n, *d; int op, len;
    while (next_op(&p, end, &op, &d, &len)) {
        if (len == 33 || len == 65) cand(d, len, 8, h, proof);
        else if (len == 32 && tap_c0 && p < end && (*p == 0xac || *p == 0xad || *p == 0xba)) add_key(d, 64, 8, h, proof);
    }
}

// in_type: 0 pubkeyhash, 1 scripthash, 2 witness_v0_keyhash, 3 witness_v0_scripthash, 4 witness_v1_taproot, 5 other
int64_t cx_p2(int64_t n_in, const int64_t *in_tx, const uint8_t *in_type,
              const int32_t *ss_off, const char *ss_data,
              const int32_t *wl_off, const int32_t *wi_off, const char *wi_data,
              int64_t n_out, const int64_t *out_tx, const int32_t *os_off, const char *os_data,
              const int32_t *txh, const int32_t *txsize, const int32_t *txstrip,
              uint64_t *o_h, int32_t *o_ht, int32_t *o_pb, uint8_t *o_cls, uint8_t *o_i, uint8_t *o_enc, uint8_t *o_src,
              int64_t cap, int64_t *counters) {
    init_tables();
    if (!ktab) { ktab = calloc(KCAP, sizeof(slot)); cache = calloc((size_t)2 << CBITS, 8); }
    hit_h = o_h; hit_ht = o_ht; hit_pb = o_pb; hit_cls = o_cls; hit_i = o_i; hit_enc = o_enc; hit_src = o_src;
    hit_n = 0; hit_cap = cap; hit_over = 0; CNT = counters;
    const uint8_t *d; int op, len;
    for (int64_t i = 0; i < n_out; i++) {
        int64_t t = out_tx[i]; int32_t h = txh[t], pb = txstrip[t];
        int hl = os_off[i + 1] - os_off[i]; const char *s = os_data + os_off[i];
        uint8_t *b = getbuf(hl / 2 + 1);
        int bl = unhex(s, hl, b); if (bl <= 0) continue;
        if (bl == 34 && b[0] == 0x51 && b[1] == 0x20) { add_key(b + 2, 64 | 0x80, 32, h, pb); continue; }
        if (bl < 34) continue;
        const uint8_t *p = b, *end = b + bl;
        while (next_op(&p, end, &op, &d, &len)) if (len == 33 || len == 65) cand(d, len, 1, h, pb);
    }
    for (int64_t i = 0; i < n_in; i++) {
        int64_t t = in_tx[i]; int32_t h = txh[t], pbs = txstrip[t], pbw = txsize[t]; int ty = in_type[i];
        int hl = ss_off[i + 1] - ss_off[i];
        int redeem_wsh = 0;
        if (hl > 0) {
            uint8_t *b = getbuf(hl / 2 + 1);
            int bl = unhex(ss_data + ss_off[i], hl, b);
            if (bl > 0) {
                const uint8_t *p = b, *end = b + bl, *last = NULL; int lastlen = 0;
                while (next_op(&p, end, &op, &d, &len)) if (len >= 0) { last = d; lastlen = len; if (len == 33 || len == 65) cand(d, len, 2, h, pbs); }
                if (ty == 1 && last && lastlen > 0) {
                    script_forms(last, lastlen, 0, h, pbs);
                    if (lastlen == 34 && last[0] == 0 && last[1] == 0x20) redeem_wsh = 1;
                    else script_keys(last, lastlen, 0, h, pbs);
                }
            }
        }
        if (!wl_off) continue;
        int w0 = wl_off[i], w1 = wl_off[i + 1], nw = w1 - w0;
        if (nw <= 0) continue;
        for (int j = w0; j < w1; j++) {
            int el = wi_off[j + 1] - wi_off[j];
            if (el == 66 || el == 130) { uint8_t kb[65]; if (unhex(wi_data + wi_off[j], el, kb) > 0) cand(kb, el / 2, 4, h, pbw); }
        }
        if (ty == 3 || (ty == 1 && redeem_wsh)) {
            int j = w1 - 1; int64_t el = wi_off[j + 1] - wi_off[j];
            if (el > 0) {
                uint8_t *b = getbuf(el / 2 + 1); int bl = unhex(wi_data + wi_off[j], el, b);
                if (bl > 0) { script_forms(b, bl, ty == 3 ? 2 : 1, h, pbw); script_keys(b, bl, 0, h, pbw); }
            }
        } else if (ty == 4) {
            int last = w1 - 1;
            if (nw >= 2 && wi_off[last + 1] - wi_off[last] >= 2 && wi_data[wi_off[last]] == '5' && wi_data[wi_off[last] + 1] == '0') { last--; nw--; }
            if (nw >= 2) {
                int64_t cl = wi_off[last + 1] - wi_off[last];
                if (cl >= 66 && (cl / 2 - 33) % 32 == 0 && !(cl & 1)) {
                    uint8_t cb[33];
                    if (unhex(wi_data + wi_off[last], 66, cb) > 0) {
                        add_key(cb + 1, 64, 16, h, pbw);
                        int j = last - 1; int64_t el = wi_off[j + 1] - wi_off[j];
                        if (el > 0) {
                            uint8_t *b = getbuf(el / 2 + 1); int bl = unhex(wi_data + wi_off[j], el, b);
                            if (bl > 0) {
                                if (bl <= 10000) script_forms(b, bl, 3, h, pbw);
                                script_keys(b, bl, (cb[0] & 0xfe) == 0xc0, h, pbw);
                            }
                        }
                    }
                }
            }
        }
    }
    flush_keys();
    counters[6] = hit_over;
    return hit_n;
}

// micro-benchmark: n derivations from pseudo-random x
int64_t cx_bench(int64_t n) {
    init_tables(); uint8_t x[32] = {1}, K[6][20], W[6][20]; int64_t ok = 0;
    for (int64_t i = 0; i < n; i++) { uint64_t v = fmix(i + 1); memcpy(x, &v, 8); memcpy(x + 8, &v, 8); ok += derive12(x, K, W, 0); }
    return ok;
}
