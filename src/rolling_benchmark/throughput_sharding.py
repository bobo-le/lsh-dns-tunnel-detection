#!/usr/bin/env python3

import argparse
import sys
import time
from collections import defaultdict, deque, namedtuple
from multiprocessing import Barrier, Pool, freeze_support
from pathlib import Path

import numpy as np
import pandas as pd
from nilsimsa import compare_digests

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from config import PROCESSED_DIR, ZIZA_CSV
from utils import (compute_nilsimsa_digest, split_dns_query, compute_statistics,
                   shannon_entropy, casing_and_char_stats)

perf = time.perf_counter

STATS = ["mean", "median", "q1", "q3", "variance", "range", "min", "max"]
GROUPS = ["entropy", "lower_ratio", "upper_ratio", "upper_lower_ratio", "delta_t",
          "single_nilsimsa", "part1_nilsimsa", "part2_nilsimsa"]
FEATURES = [f"{g}_{s}" for g in GROUPS for s in STATS]  
PAIR_GROUPS = ("single_nilsimsa", "part1_nilsimsa", "part2_nilsimsa")

Rec = namedtuple("Rec", "single h1 h2 ent lwr upr ulr")
Stream = namedtuple("Stream", "domain subs ts")


def split_into_parts(subdomain, num_parts=2):
    length = len(subdomain)
    if length == 0:
        return [""] * num_parts
    chunk, rem = divmod(length, num_parts)
    parts, start = [], 0
    for i in range(num_parts):
        end = start + chunk + (1 if i < rem else 0)
        parts.append(subdomain[start:end])
        start = end
    return parts


def add_stats(feat, name, values):
    for k, v in compute_statistics(values).items():
        feat[f"{name}_{k}"] = v


def make_rec(sd):
    """Pro-Query-Arbeit: 3 Nilsimsa-Digests + Zeichen-Features. Gibt (Rec, t_hash, t_char) zurueck."""
    t0 = perf()
    single = compute_nilsimsa_digest(sd)
    p1, p2 = split_into_parts(sd, 2)
    h1 = compute_nilsimsa_digest(p1)
    h2 = compute_nilsimsa_digest(p2)
    t1 = perf()
    cs = casing_and_char_stats(sd)
    ent = shannon_entropy(sd)
    t2 = perf()
    rec = Rec(single, h1, h2, ent, cs["lower_ratio"], cs["upper_ratio"], cs["upper_lower_ratio"])
    return rec, t1 - t0, t2 - t1


def batch_window(subs, ts, tm):
    """Ein Fenster komplett von vorn (inkl. Hashing), wie process_window_3_fast_2 + Hashing + delta_t."""
    recs = []
    for sd in subs:
        r, th, tc = make_rec(sd)
        recs.append(r)
        tm["hash"] += th
        tm["char"] += tc

    t0 = perf()
    n = len(recs)
    ii, jj = np.triu_indices(n, k=1)
    s = [compare_digests(recs[a].single, recs[b].single) for a, b in zip(ii, jj)]
    p1 = [compare_digests(recs[a].h1, recs[b].h1) for a, b in zip(ii, jj)]
    p2 = [compare_digests(recs[a].h2, recs[b].h2) for a, b in zip(ii, jj)]
    t1 = perf()
    tm["pairs"] += t1 - t0

    feat = {}
    add_stats(feat, "entropy", np.fromiter((r.ent for r in recs), float, n))
    add_stats(feat, "lower_ratio", np.fromiter((r.lwr for r in recs), float, n))
    add_stats(feat, "upper_ratio", np.fromiter((r.upr for r in recs), float, n))
    add_stats(feat, "upper_lower_ratio", np.fromiter((r.ulr for r in recs), float, n))
    add_stats(feat, "delta_t", np.diff(np.asarray(ts, dtype=float)))
    add_stats(feat, "single_nilsimsa", s)
    add_stats(feat, "part1_nilsimsa", p1)
    add_stats(feat, "part2_nilsimsa", p2)
    tm["stats"] += perf() - t1
    return feat


class RollingWindow:
    def __init__(self, n):
        self.n = n
        self.pos = 0
        self.count = 0
        self.recs = [None] * n
        self.ts = deque(maxlen=n)          
        self.S = np.zeros((3, n, n), dtype=float)
        self.iu, self.ju = np.triu_indices(n, k=1)

    def update(self, sd, t, tm):
        rec, th, tc = make_rec(sd)
        tm["hash"] += th
        tm["char"] += tc

        t0 = perf()
        slot = self.pos
        S = self.S
        for j, other in enumerate(self.recs):
            if other is None or j == slot: 
                continue
            S[0, slot, j] = S[0, j, slot] = compare_digests(rec.single, other.single)
            S[1, slot, j] = S[1, j, slot] = compare_digests(rec.h1, other.h1)
            S[2, slot, j] = S[2, j, slot] = compare_digests(rec.h2, other.h2)
        self.recs[slot] = rec
        self.pos = (slot + 1) % self.n
        self.count = min(self.count + 1, self.n)
        self.ts.append(t)
        tm["pairs"] += perf() - t0
        return self.count == self.n

    def features(self, tm):
        t0 = perf()
        recs, n = self.recs, self.n
        feat = {}
        add_stats(feat, "entropy", np.fromiter((r.ent for r in recs), float, n))
        add_stats(feat, "lower_ratio", np.fromiter((r.lwr for r in recs), float, n))
        add_stats(feat, "upper_ratio", np.fromiter((r.upr for r in recs), float, n))
        add_stats(feat, "upper_lower_ratio", np.fromiter((r.ulr for r in recs), float, n))
        add_stats(feat, "delta_t", np.diff(np.fromiter(self.ts, float, n)))
        for k, name in enumerate(PAIR_GROUPS):
            add_stats(feat, name, self.S[k][self.iu, self.ju])
        tm["stats"] += perf() - t0
        return feat


def to_vec(feat):
    return np.fromiter((feat[k] for k in FEATURES), float, len(FEATURES))


def _to_seconds(series):
    num = pd.to_numeric(series, errors="coerce")
    if num.notna().all():
        return num.to_numpy(dtype=float)
    dt = pd.to_datetime(series, errors="coerce")
    if dt.notna().all():
        return (dt - dt.min()).dt.total_seconds().to_numpy()
    return None


def streams_from_df(df, ts_col):
    ts = _to_seconds(df[ts_col]) if ts_col in df.columns else None
    if ts is None:
        ts = np.arange(len(df)) * 0.05
        sortable = False
    else:
        sortable = True
    df = df.assign(_ts=ts)
    out = []
    for dom, g in df.groupby("Main_Domain"):
        if sortable:
            g = g.sort_values("_ts", kind="stable")
        out.append(Stream(dom, g["Subdomain"].fillna("").astype(str).tolist(),
                          g["_ts"].to_numpy(dtype=float)))
    return out


def load_real(processed_dir, legitimate_path, per_class, ts_col):
    legit = pd.read_csv(legitimate_path, header=None, usecols=[2, 3, 4], nrows=180000)
    legit = legit[legit[3] == False]  # noqa: E712
    legit = legit.rename({4: "Query_Name", 2: "Timestamp"}, axis="columns").drop(columns=[3])
    legit["Malicious"] = 0
    legit["Malware"] = "None"
    legit["Action"] = "legitimate"

    df = pd.read_csv(Path(processed_dir) / "training.csv")
    df = df.rename(columns={"DNS Query Name": "Query_Name", "Unnamed: 0": "Index"})
    df = df.drop(columns=["Index"], errors="ignore")
    df = pd.concat([df, legit])
    df = df.groupby("Malicious").sample(per_class, random_state=42)

    df[["Subdomain", "Main_Domain"]] = df["Query_Name"].apply(lambda x: pd.Series(split_dns_query(x)))
    df["Subdomain"] = df["Subdomain"].str.replace(".", "", regex=False)

    if ts_col is None:
        for cand in ("Timestamp", "Time", "timestamp", "time"):
            if cand in df.columns:
                ts_col = cand
                break
    print(f"Timestamp-Spalte: {ts_col}")
    return streams_from_df(df, ts_col or "Timestamp")


def summarize(name, ms):
    a = np.asarray(ms, dtype=float)
    print(f"  {name:<28} mean {a.mean():8.3f}  p50 {np.percentile(a, 50):8.3f}  "
          f"p95 {np.percentile(a, 95):8.3f}  p99 {np.percentile(a, 99):8.3f}  max {a.max():8.3f}  [ms]")


def check_equivalence(streams, n, max_streams=15, max_queries=150):
    max_diff, bad, total = 0.0, 0, 0
    for st in streams[:max_streams]:
        rw = RollingWindow(n)
        subs, ts = st.subs[:max_queries], st.ts[:max_queries]
        for i, (sd, t) in enumerate(zip(subs, ts)):
            tm = defaultdict(float)
            if rw.update(sd, float(t), tm):
                a = to_vec(rw.features(tm))
                b = to_vec(batch_window(subs[i - n + 1:i + 1], ts[i - n + 1:i + 1], defaultdict(float)))
                max_diff = max(max_diff, float(np.max(np.abs(a - b))))
                bad += 0 if np.allclose(a, b, rtol=1e-9, atol=1e-9) else 1
                total += 1
    print(f"  verglichene Fenster: {total} | Abweichungen (allclose 1e-9): {bad} | max |diff|: {max_diff:.3e}")
    return bad == 0


def batch_run(streams, n):
    tm = defaultdict(float)
    wins = 0
    t0 = perf()
    for st in streams:
        for s in range(0, len(st.subs) - n + 1, n):
            batch_window(st.subs[s:s + n], st.ts[s:s + n], tm)
            wins += 1
    total = perf() - t0
    excl = total - tm["hash"]
    print(f"  Fenster: {wins} | Gesamtzeit {total:.2f}s")
    print(f"  inkl. Hashing:  {wins / total:8.1f} windows/s  -> {wins * n / total:9.0f} qps (single-threaded)")
    print(f"  ohne Hashing:   {wins / excl:8.1f} windows/s  -> {wins * n / excl:9.0f} qps  "
          f"(vergleichbar mit der urspruenglichen Messung)")
    print("  Zeitanteile:    " + " | ".join(f"{k} {100 * tm[k] / total:.0f}%" for k in ("hash", "char", "pairs", "stats")))


def rolling_latency(streams, n, max_updates, stride=1):
    lat, stage = [], defaultdict(list)
    q_ready, t_ready = 0, 0.0
    for st in streams:
        rw = RollingWindow(n)
        since = 0
        for sd, t in zip(st.subs, st.ts):
            tm = defaultdict(float)
            t0 = perf()
            ready = rw.update(sd, float(t), tm)
            decide = ready and since % stride == 0
            if ready:
                since += 1
            if decide:
                rw.features(tm)
            dt = perf() - t0
            if ready:
                q_ready += 1
                t_ready += dt
            if decide:
                lat.append(dt * 1e3)
                for k, v in tm.items():
                    stage[k].append(v * 1e3)
            if q_ready >= max_updates:
                return lat, stage, q_ready / t_ready
    return lat, stage, q_ready / t_ready


_G = {}


def _init(shards, n, barrier):
    _G.update(shards=shards, n=n)
    barrier.wait() 


def _run_shard(w):
    t_start = time.time()
    n = _G["n"]
    queries = ready = 0
    for st in _G["shards"][w]:
        rw = RollingWindow(n)
        for sd, t in zip(st.subs, st.ts):
            tm = defaultdict(float)
            queries += 1
            if rw.update(sd, float(t), tm):
                rw.features(tm)
                ready += 1
    return queries, ready, t_start, time.time()


def make_shards(streams, w):
    shards, load = [[] for _ in range(w)], [0] * w
    for st in sorted(streams, key=lambda s: -len(s.subs)):
        i = int(np.argmin(load))
        shards[i].append(st)
        load[i] += len(st.subs)
    return shards


def sharding_benchmark(streams, n, workers, budget):
    subset, used = [], 0
    for st in streams:
        if used >= budget:
            break
        take = min(len(st.subs), budget - used)
        subset.append(Stream(st.domain, st.subs[:take], st.ts[:take]))
        used += take
    print(f"  Workload: {used} Queries in {len(subset)} Domains, Rolling + Features pro Update")
    base = None
    for w in workers:
        shards = make_shards(subset, w)
        barrier = Barrier(w)
        with Pool(w, initializer=_init, initargs=(shards, n, barrier)) as pool:
            res = pool.map(_run_shard, range(w), chunksize=1)
        wall = max(r[3] for r in res) - min(r[2] for r in res)
        q = sum(r[0] for r in res)
        qps = q / wall
        base = base or qps
        print(f"  {w:>2} Prozess(e): {wall:7.2f}s  -> {qps:9.0f} qps  (x{qps / base:.1f} ggue. 1 Prozess)")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--processed-dir", type=Path, default=PROCESSED_DIR,
                    help="Folder containing training.csv")
    ap.add_argument("--legitimate-path", type=Path,
                    default=ZIZA_CSV)
    ap.add_argument("--n", type=int, default=20, help="Window size")
    ap.add_argument("--per-class", type=int, default=10000)
    ap.add_argument("--ts-col", default=None)
    ap.add_argument("--max-updates", type=int, default=3000)
    ap.add_argument("--workers", default="1,2,4,8")
    ap.add_argument("--shard-budget", type=int, default=20000)
    args = ap.parse_args()
    n = args.n

    streams = load_real(args.processed_dir, args.legitimate_path, args.per_class, args.ts_col)
    streams = [s for s in streams if len(s.subs) >= n]
    print(f"Nutzbare Domains (>= {n} Queries): {len(streams)} | Queries gesamt: {sum(len(s.subs) for s in streams)}")
    assert streams, "keine Domain mit genug Queries"

    probe = compute_statistics(np.arange(5, dtype=float))
    assert set(probe) == set(STATS), f"compute_statistics liefert andere Keys als erwartet: {sorted(probe)}"

    print("\n[1] Aequivalenz Rolling vs. Batch")
    ok = check_equivalence(streams, n)
    print("  ->", "OK" if ok else "ABWEICHUNGEN, Ergebnisse nicht verwenden")

    print("\n[2] Batch-Referenz (End-to-End, stride = n)")
    batch_run(streams, n)

    strides = sorted({1, 5, n})
    print("\n[3] Rolling: Update + Features, Single-Thread")
    for stv in strides:
        lat, stage, qps = rolling_latency(streams, n, args.max_updates, stride=stv)
        print(f" Stride {stv} (Entscheidung alle {stv} Queries): amortisiert {qps:.0f} qps")
        if stv == 1:
            summarize("Latenz pro Update", lat)
            for k in ("hash", "char", "pairs", "stats"):
                summarize(f"  Stufe {k}", stage[k])

    workers = [int(w) for w in args.workers.split(",") if w.strip()]
    if workers:
        print("\n[6] Sharding nach Domain (Rolling-Pipeline)")
        sharding_benchmark(streams, n, workers, args.shard_budget)


if __name__ == "__main__":
    freeze_support()
    main()