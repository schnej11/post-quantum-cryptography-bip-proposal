# CC0-1.0
"""Shared code of the census: access to the dataset, Arrow helpers, bindings of cx.c."""
import os, re, json, time, ctypes, threading, urllib.request
from concurrent.futures import ThreadPoolExecutor
import numpy as np
import pyarrow as pa, pyarrow.compute as pc, pyarrow.parquet as pq, pyarrow.fs as pafs

HERE = os.path.dirname(os.path.abspath(__file__))
WORK = os.environ.get("CENSUS_WORK", HERE)
BUCKET = "aws-public-blockchain"
LIST = "https://aws-public-blockchain.s3.us-east-2.amazonaws.com/?list-type=2&prefix=v1.0/btc/transactions/"
# Heights at which the tables are also evaluated: duncan0k's census, shridlock's count, the rerun of duncan0k's tools.
SNAPS = [975019, 978760, 981048]
FORMS = ["p2pkh", "p2sh", "p2wpkh", "p2wsh", "p2tr"]
TYPE_FORM = {"pubkeyhash": 0, "scripthash": 1, "witness_v0_keyhash": 2, "witness_v0_scripthash": 3, "witness_v1_taproot": 4}

def part_of(height):
    """Number of snapshot heights below `height` (numpy array in, array out)."""
    return np.searchsorted(np.asarray(SNAPS), height, side="left").astype(np.uint8)

# ---- dataset ---------------------------------------------------------------------------------
def s3():
    kw = dict(anonymous=True, region="us-east-2")
    px = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy")
    if px:
        m = re.match(r"(\w+)://([^:/]+):(\d+)", px)
        kw["proxy_options"] = {"scheme": m.group(1), "host": m.group(2), "port": int(m.group(3))}
    return pafs.S3FileSystem(**kw)

def list_keys():
    kf = WORK + "/keys.json"
    if os.path.exists(kf):
        return json.load(open(kf))
    keys, tok = [], None
    while True:
        u = LIST + ("&continuation-token=" + urllib.request.quote(tok, safe="") if tok else "")
        t = urllib.request.urlopen(u, timeout=120).read().decode()
        keys += re.findall(r"<Key>(.*?)</Key>", t)
        m = re.search(r"<NextContinuationToken>(.*?)</NextContinuationToken>", t)
        if not m:
            break
        tok = m.group(1)
    keys = [k for k in keys if k.endswith(".parquet")]
    json.dump(keys, open(kf + ".tmp%d" % os.getpid(), "w")); os.replace(kf + ".tmp%d" % os.getpid(), kf)
    return keys

def list_prefix(prefix):
    """Current keys under v1.0/btc/transactions/<prefix> (the newest days are rewritten by the publisher)."""
    keys, tok = [], None
    while True:
        u = LIST + urllib.request.quote(prefix, safe="=-") + ("&continuation-token=" + urllib.request.quote(tok, safe="") if tok else "")
        t = urllib.request.urlopen(u, timeout=120).read().decode()
        keys += re.findall(r"<Key>(.*?)</Key>", t)
        m = re.search(r"<NextContinuationToken>(.*?)</NextContinuationToken>", t)
        if not m:
            return sorted(k for k in keys if k.endswith(".parquet"))
        tok = m.group(1)

def months(keys):
    out = {}
    for k in keys:
        m = re.search(r"date=(\d{4}-\d{2})-\d{2}/", k)
        if m:
            out.setdefault(m.group(1), []).append(k)
    return {m: sorted(v) for m, v in out.items()}

_tl = threading.local()
def _handle(fs, key):
    d = getattr(_tl, "h", None)
    if d is None:
        d = _tl.h = {}
    if key not in d:
        d.clear(); d[key] = fs.open_input_file(BUCKET + "/" + key)
    return d[key]

def fetch(fs, key, want, dest, threads=12, piece=8 << 20, alt=None):
    """Copy the footer and the column chunks whose path starts with one of `want` into a sparse
    local file, with `threads` concurrent range requests. Returns the list of top-level columns."""
    for attempt in range(6):
        try:
            f = fs.open_input_file(BUCKET + "/" + key)
            size = f.size()
            tail = f.read_at(min(size, 1 << 16), size - min(size, 1 << 16))
            flen = int.from_bytes(tail[-8:-4], "little") + 8
            if flen > len(tail):
                tail = f.read_at(flen, size - flen)
            fd = os.open(dest, os.O_RDWR | os.O_CREAT | os.O_TRUNC)
            os.ftruncate(fd, size); os.pwrite(fd, tail, size - len(tail)); os.pwrite(fd, b"PAR1", 0)
            md = pq.ParquetFile(dest).metadata
            rng = []
            if alt and want is not None and alt[0] not in [md.schema.column(i).path for i in range(md.num_columns)]:
                want = list(want) + [alt[1]]
            for r in range(md.num_row_groups):
                g = md.row_group(r)
                for c in range(g.num_columns):
                    col = g.column(c)
                    if want is None or any(col.path_in_schema == w or col.path_in_schema.startswith(w + ".") for w in want):
                        st = col.data_page_offset
                        if col.dictionary_page_offset:
                            st = min(st, col.dictionary_page_offset)
                        rng.append((st, st + col.total_compressed_size))
            rng.sort(); merged = []
            for a, b in rng:
                if merged and a <= merged[-1][1]:
                    merged[-1][1] = max(merged[-1][1], b)
                else:
                    merged.append([a, b])
            pieces = [(p, min(piece, b - p)) for a, b in merged for p in range(a, b, piece)]
            def get(pl):
                h = _handle(fs, key); buf = h.read_at(pl[1], pl[0])
                if len(buf) != pl[1]:
                    raise IOError("short read")
                os.pwrite(fd, buf, pl[0]); return pl[1]
            with ThreadPoolExecutor(threads) as ex:
                n = sum(ex.map(get, pieces))
            os.close(fd)
            return n
        except Exception:
            if attempt == 5:
                raise
            time.sleep(5 * (attempt + 1))

class Prefetch:
    """Iterate over (key, local_path), downloading up to `ahead` files in advance in a background thread."""
    def __init__(self, fs, keys, want, tmpdir, tag, ahead=2, alt=None):
        import queue
        self.q = queue.Queue(maxsize=ahead); self.err = None
        def run():
            try:
                for i, k in enumerate(keys):
                    dest = "%s/%s_%d.parquet" % (tmpdir, tag, i % 8)
                    fetch(fs, k, want, dest, alt=alt); self.q.put((k, dest))
            except BaseException as e:
                self.err = e
            self.q.put(None)
        threading.Thread(target=run, daemon=True).start()
    def __iter__(self):
        while True:
            it = self.q.get()
            if it is None:
                if self.err:
                    raise self.err
                return
            yield it
            os.remove(it[1])

# ---- Arrow helpers ---------------------------------------------------------------------------
def strbuf(a):
    """(int32 offsets view, address of the data buffer) of a StringArray."""
    b = a.buffers()
    off = np.frombuffer(b[1], dtype=np.int32, count=len(a) + 1, offset=a.offset * 4)
    return off, (b[2].address if b[2] is not None else 0)

def listbuf(a):
    """(int32 offsets view rebased to the child, child StringArray) of a ListArray<string>."""
    b = a.buffers()
    off = np.frombuffer(b[1], dtype=np.int32, count=len(a) + 1, offset=a.offset * 4)
    return off, a.values

def type_codes(a, other=5):
    d = pc.dictionary_encode(a)
    idx = d.indices.to_numpy(zero_copy_only=False)
    lut = np.array([TYPE_FORM.get(x, other) for x in d.dictionary.to_pylist()] + [other], dtype=np.uint8)
    idx = np.where(np.isnan(idx), len(lut) - 1, idx).astype(np.int64) if idx.dtype.kind == "f" else idx
    return lut[idx], d

def chunks(tb, name):
    """Yield (row offset, ListArray chunk) of a list column."""
    base = 0
    for ch in tb.column(name).chunks:
        yield base, ch
        base += len(ch)

# ---- C library -------------------------------------------------------------------------------
def lib():
    so = HERE + "/cx.so"
    if not os.path.exists(so) or os.path.getmtime(so) < os.path.getmtime(HERE + "/cx.c"):
        r = os.system("gcc -O2 -march=native -shared -fPIC -Wno-deprecated-declarations %s/cx.c -o %s.tmp%d -lsecp256k1 -lcrypto"
                      % (HERE, so, os.getpid()))
        assert r == 0
        os.replace("%s.tmp%d" % (so, os.getpid()), so)
    L = ctypes.CDLL(so)
    P = ctypes.c_void_p; I = ctypes.c_int64
    L.cx_p1_outputs.argtypes = [I, P, P, P, P]; L.cx_p1_outputs.restype = None
    L.cx_p1_inputs.argtypes = [I, P, P, P, P]; L.cx_p1_inputs.restype = None
    L.cx_p1_inputs_ss.argtypes = [I, P, P, P, P, P]; L.cx_p1_inputs_ss.restype = None
    L.cx_p2.argtypes = [I, P, P, P, P, P, P, P, I, P, P, P, P, P, P, P, P, P, P, P, P, P, I, P]; L.cx_p2.restype = I
    L.cx_set_T.argtypes = [P, I, P]; L.cx_set_T.restype = None
    L.cx_set_edges.argtypes = [P, ctypes.c_int]; L.cx_set_edges.restype = None
    L.cx_set_sketch.argtypes = [ctypes.c_int, P, P]; L.cx_set_sketch.restype = None
    L.cx_make_bits.argtypes = [P, I, P]; L.cx_make_bits.restype = None
    L.cx_h20.argtypes = [P]; L.cx_h20.restype = ctypes.c_uint64
    L.cx_h32.argtypes = [P]; L.cx_h32.restype = ctypes.c_uint64
    L.cx_hx.argtypes = [P]; L.cx_hx.restype = ctypes.c_uint64
    L.cx_hash160.argtypes = [P, ctypes.c_size_t, P]; L.cx_hash160.restype = None
    L.cx_derive12.argtypes = [P, P]; L.cx_derive12.restype = ctypes.c_int
    return L

def ptr(a):
    return a.ctypes.data if isinstance(a, np.ndarray) else a

def sats(a):
    return np.rint(a.to_numpy(zero_copy_only=False) * 1e8).astype(np.int64)

def stripped(size, vsize):
    """Size without witness data, from size and virtual size (exact up to the rounding of vsize)."""
    return np.where(size == vsize, size, (4 * vsize - size) // 3).astype(np.int32)
