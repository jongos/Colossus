"""Hosted-only survey probes. No project paths, cleanup, or production changes."""
import hashlib
import json
import os
from pathlib import Path
import statistics
import sys
import tempfile
import time
import tracemalloc

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "skills/colossus/scripts"))
import portable_survey as survey


def measure(fn):
    tracemalloc.start()
    begin = time.perf_counter()
    value = fn()
    elapsed = (time.perf_counter() - begin) * 1000
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    return value, elapsed, peak


def checkpoint(state, folder, compact, trial):
    target = folder / f"{trial}-{compact}.json"
    # Isolate formatting with identical exclusive writes inside the fresh fixture.
    options = {"separators": (",", ":")} if compact else {"indent": 2}
    with target.open("x", encoding="utf8") as stream:
        json.dump(state, stream, **options)
    loaded = survey.load(str(target), state["roots"])
    if loaded != state:
        raise ValueError("checkpoint round trip differs")
    return target.stat().st_size


def inspect(path, fused):
    # Compare two adjacent passes against a hypothetical combined pass.
    # Never reuse observations across resume, validation or approval.
    if not fused:
        digest = survey.child_names_digest(path)
        with os.scandir(path) as entries:
            return digest, [entry.path for entry in entries]
    names, paths = [], []
    deadline = time.monotonic() + 1
    with os.scandir(path) as entries:
        for entry in entries:
            if len(names) >= survey.MEMBERSHIP_LIMIT or time.monotonic() >= deadline:
                raise OSError("membership limit")
            names.append(entry.name)
            paths.append(entry.path)
    return hashlib.sha256(json.dumps(sorted(names), ensure_ascii=True).encode("ascii")).hexdigest(), paths


def probe(mode, count):
    folder = Path(tempfile.mkdtemp(dir=os.environ["RUNNER_TEMP"])).resolve()
    root = folder / "data"
    root.mkdir()
    for i in range(count):
        (root / f"file-{i:05}.txt").touch(exist_ok=False)
    state = survey.start([str(root)])
    if mode == "checkpoint":
        survey.run(state, count // 2, 30, count + 2)
        if state["phase"] != "inventory" or len(state["entries"]) != count // 2:
            raise ValueError("unexpected partial fixture")
    samples = {False: [], True: []}
    for trial in range(6):
        results = {}
        for variant in (bool(trial % 2), not bool(trial % 2)):
            if mode == "checkpoint":
                fn = lambda: checkpoint(state, folder, variant, trial)
            else:
                fn = lambda: inspect(str(root), variant)
            value, elapsed, peak = measure(fn)
            results[variant] = value
            samples[variant].append((elapsed, peak))
        if mode == "membership":
            if results[0][0] != results[1][0] or sorted(results[0][1]) != sorted(results[1][1]):
                raise ValueError("membership mismatch")
    if mode == "checkpoint":
        for variant in samples:
            loaded = survey.load(str(folder / f"5-{variant}.json"), state["roots"])
            survey.run(loaded, count * 4, 30, count + 2)
            if loaded["phase"] != "done" or len(loaded["entries"]) != count + 1 or loaded["issues"]:
                raise ValueError("resume failed")
    else:
        (root / "added").touch(exist_ok=False)
        if any(inspect(str(root), v)[0] == results[v][0] for v in samples):
            raise ValueError("missed added file")
    for v, data in samples.items():
        print("RESULT", mode, count, "candidate" if v else "baseline",
              "median_ms", round(statistics.median(t for t, _ in data), 2),
              "peak_python_bytes", max(p for _, p in data),
              "checkpoint_bytes", results[v] if mode == "checkpoint" else 0)


if __name__ == "__main__":
    if os.getenv("RUNNER_ENVIRONMENT") != "github-hosted" or sys.argv[1:] not in (
        ["checkpoint"], ["membership"]
    ):
        raise SystemExit("Requires hosted CI and one known probe")
    for size in (200, 2000):
        probe(sys.argv[1], size)
