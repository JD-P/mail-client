#!/usr/bin/env python3
"""Compare Lizard's isolated render path with pinned Gecko.

The engines have different production lifecycles, so the report keeps two
comparisons separate:

* Lizard creates a disposable sandboxed worker for every message. Its CLI
  reports the time inside the persistent-host boundary as well as total CLI
  wall time.
* Gecko's normal embedding model keeps the browser process alive. Persistent
  session timings cover navigation, image completion, layout, paint,
  screenshot transfer, base64 decoding and PNG writing, but not browser start.
* Gecko cold timings additionally include geckodriver, browser and WebDriver
  session startup. Lizard's total CLI wall time is its cold measurement.

Memory is measured in separate passes so /proc sampling does not distort the
latency samples. Aggregate process-tree PSS is the primary value; aggregate
RSS is retained as a shared-page-double-counting upper bound.
"""

import argparse
import base64
import datetime
import hashlib
import json
import os
import pathlib
import platform
import signal
import statistics
import struct
import subprocess
import tempfile
import threading
import time

from oracle import Gecko, ORACLE_CODE_SHA256, ORACLE_ENVIRONMENT


ROOT = pathlib.Path(__file__).resolve().parents[1]
VIEWPORT = (800, 600)


def percentile(values, fraction):
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    position = (len(ordered) - 1) * fraction
    lower = int(position)
    upper = min(lower + 1, len(ordered) - 1)
    weight = position - lower
    return ordered[lower] * (1.0 - weight) + ordered[upper] * weight


def latency_summary(samples):
    values = [sample["wall_ms"] for sample in samples]
    return {
        "minimum_ms": min(values),
        "median_ms": statistics.median(values),
        "p95_ms": percentile(values, 0.95),
        "maximum_ms": max(values),
    }


def read_process_table():
    table = {}
    for entry in pathlib.Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            # The comm field is parenthesized and may itself contain spaces.
            # Fields after its final ')' begin with state and then PPID.
            fields = (entry / "stat").read_text().rsplit(")", 1)[1].split()
            table[int(entry.name)] = int(fields[1])
        except (FileNotFoundError, PermissionError, ProcessLookupError, ValueError, IndexError):
            continue
    return table


def process_tree(root_pid):
    table = read_process_table()
    selected = {root_pid}
    changed = True
    while changed:
        changed = False
        for pid, parent in table.items():
            if pid not in selected and parent in selected:
                selected.add(pid)
                changed = True
    return selected


def process_memory_kib(pid):
    rss = None
    pss = None
    try:
        for line in pathlib.Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith("VmRSS:"):
                rss = int(line.split()[1])
                break
        for line in pathlib.Path(f"/proc/{pid}/smaps_rollup").read_text().splitlines():
            if line.startswith("Pss:"):
                pss = int(line.split()[1])
                break
    except (FileNotFoundError, PermissionError, ProcessLookupError, ValueError, IndexError):
        return 0, 0
    return pss or 0, rss or 0


def tree_memory_kib(root_pid):
    pss = 0
    rss = 0
    count = 0
    for pid in process_tree(root_pid):
        process_pss, process_rss = process_memory_kib(pid)
        if process_pss or process_rss:
            count += 1
            pss += process_pss
            rss += process_rss
    return {"pss_kib": pss, "rss_kib": rss, "processes": count}


class MemorySampler:
    def __init__(self, root_pid, interval=0.01):
        self.root_pid = root_pid
        self.interval = interval
        self.stop_event = threading.Event()
        self.ready = threading.Event()
        self.peak = {"pss_kib": 0, "rss_kib": 0, "processes": 0}
        self.thread = threading.Thread(target=self.run, daemon=True)

    def start(self):
        self.thread.start()

    def run(self):
        while not self.stop_event.is_set():
            sample = tree_memory_kib(self.root_pid)
            for key in self.peak:
                self.peak[key] = max(self.peak[key], sample[key])
            self.ready.set()
            self.stop_event.wait(self.interval)

    def stop(self):
        self.stop_event.set()
        self.thread.join()
        sample = tree_memory_kib(self.root_pid)
        for key in self.peak:
            self.peak[key] = max(self.peak[key], sample[key])
        return self.peak


class DirectMemorySampler(MemorySampler):
    def run(self):
        while not self.stop_event.is_set():
            pss, rss = process_memory_kib(self.root_pid)
            self.peak["pss_kib"] = max(self.peak["pss_kib"], pss)
            self.peak["rss_kib"] = max(self.peak["rss_kib"], rss)
            self.peak["processes"] = max(self.peak["processes"], int(bool(pss or rss)))
            self.ready.set()
            self.stop_event.wait(self.interval)


def run_lizard(binary, source, output, sample_memory=False):
    command = [str(binary), "render", str(source), str(output), *map(str, VIEWPORT)]
    started = time.perf_counter()
    launch = command
    if sample_memory:
        # The renderer can finish before a /proc sampler thread is scheduled.
        # Stop a tiny exec wrapper first, take the initial sample, then let the
        # same PID exec Lizard. This is used only in the separate memory pass.
        launch = ["bash", "-c", 'kill -STOP "$$"; exec "$@"', "lizard-memory", *command]
    process = subprocess.Popen(launch, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    sampler = MemorySampler(process.pid, interval=0.002) if sample_memory else None
    if sampler:
        for _ in range(1_000):
            try:
                state = pathlib.Path(f"/proc/{process.pid}/status").read_text()
            except FileNotFoundError:
                break
            if "\nState:\tT" in state or "\nState:\tt" in state:
                break
            time.sleep(0.001)
        else:
            process.kill()
            raise RuntimeError("could not pause Lizard for memory sampling")
        sampler.start()
        if not sampler.ready.wait(timeout=2):
            process.kill()
            raise RuntimeError("could not sample Lizard process memory")
        os.kill(process.pid, signal.SIGCONT)
    stdout, stderr = process.communicate()
    elapsed_ms = (time.perf_counter() - started) * 1000.0
    memory = sampler.stop() if sampler else None
    if process.returncode:
        raise RuntimeError(stderr.decode("utf-8", "replace"))
    renderer = json.loads(stdout)
    result = {
        "wall_ms": elapsed_ms,
        "renderer_ms": renderer["elapsed_ms"],
    }
    if memory:
        result["peak_tree_memory"] = memory
    return result


def run_lizard_worker_memory(binary, source):
    job = json.dumps(
        {
            "html": source.read_text(),
            "width": VIEWPORT[0],
            "height": VIEWPORT[1],
            "scroll": 0,
            "resources": [],
            "diagnostic_trace": False,
        },
        separators=(",", ":"),
    ).encode()
    packet = struct.pack("<Q", len(job)) + job
    command = [str(binary), "worker-stdio"]
    launch = ["bash", "-c", 'kill -STOP "$$"; exec "$@"', "lizard-memory", *command]
    process = subprocess.Popen(
        launch,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    for _ in range(1_000):
        try:
            state = pathlib.Path(f"/proc/{process.pid}/status").read_text()
        except FileNotFoundError:
            break
        if "\nState:\tT" in state or "\nState:\tt" in state:
            break
        time.sleep(0.001)
    else:
        process.kill()
        raise RuntimeError("could not pause Lizard worker for memory sampling")
    sampler = DirectMemorySampler(process.pid, interval=0.001)
    sampler.start()
    if not sampler.ready.wait(timeout=2):
        process.kill()
        raise RuntimeError("could not sample Lizard worker memory")
    os.kill(process.pid, signal.SIGCONT)
    stdout, stderr = process.communicate(packet)
    memory = sampler.stop()
    if process.returncode:
        raise RuntimeError(stderr.decode("utf-8", "replace"))
    expected = VIEWPORT[0] * VIEWPORT[1] * 4
    if len(stdout) < 16 or struct.unpack_from("<Q", stdout)[0] != expected:
        raise RuntimeError("Lizard worker returned a malformed surface frame")
    trace_offset = 8 + expected
    trace_length = struct.unpack_from("<Q", stdout, trace_offset)[0]
    if len(stdout) != trace_offset + 8 + trace_length:
        raise RuntimeError("Lizard worker returned malformed metadata framing")
    return memory


def set_gecko_viewport(oracle):
    context = oracle.command("/window", method="GET")
    oracle.bidi(
        "browsingContext.setViewport",
        {
            "context": context,
            "viewport": {"width": VIEWPORT[0], "height": VIEWPORT[1]},
            "devicePixelRatio": 1,
        },
    )


def render_gecko(oracle, source, output, nonce, sample_memory=False):
    sampler = MemorySampler(oracle.proc.pid) if sample_memory else None
    if sampler:
        sampler.start()
    started = time.perf_counter()
    oracle.command("/url", {"url": source.resolve().as_uri() + f"?benchmark={nonce}"})
    for _ in range(100):
        if oracle.js("return Array.from(document.images).every(image => image.complete);"):
            break
        time.sleep(0.02)
    else:
        raise RuntimeError("Gecko image decode did not complete")
    state = oracle.js(
        "return {width: innerWidth, height: innerHeight, scrollHeight: document.documentElement.scrollHeight};"
    )
    if state["width"] != VIEWPORT[0] or state["height"] != VIEWPORT[1]:
        raise RuntimeError(f"Gecko viewport mismatch: {state}")
    encoded = oracle.command("/screenshot", method="GET")
    output.write_bytes(base64.b64decode(encoded))
    elapsed_ms = (time.perf_counter() - started) * 1000.0
    memory = sampler.stop() if sampler else None
    result = {"wall_ms": elapsed_ms, "scroll_height": state["scrollHeight"]}
    if memory:
        result["peak_tree_memory"] = memory
    return result


def gecko_cold_sample(firefox, geckodriver, source, output, scratch, nonce):
    started = time.perf_counter()
    oracle = Gecko(firefox, geckodriver, scratch)
    try:
        set_gecko_viewport(oracle)
        render = render_gecko(oracle, source, output, nonce, sample_memory=True)
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        return {
            "wall_ms": elapsed_ms,
            "post_start_render_ms": render["wall_ms"],
            "peak_tree_memory": render["peak_tree_memory"],
        }
    finally:
        oracle.close()


def hash_file(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def cpu_model():
    try:
        for line in pathlib.Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or "unknown"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", required=True, type=pathlib.Path)
    parser.add_argument("--firefox", type=pathlib.Path)
    parser.add_argument("--geckodriver", type=pathlib.Path)
    parser.add_argument("--iterations", type=int, default=15)
    parser.add_argument("--cold-iterations", type=int, default=3)
    parser.add_argument("--memory-iterations", type=int, default=3)
    parser.add_argument("--one-cpu", action="store_true")
    parser.add_argument("--output", default="results/renderer-gecko-benchmark.json")
    args = parser.parse_args()
    if not 3 <= args.iterations <= 100:
        raise SystemExit("iterations must be 3..100")
    if not 1 <= args.cold_iterations <= 10:
        raise SystemExit("cold iterations must be 1..10")
    if not 1 <= args.memory_iterations <= 10:
        raise SystemExit("memory iterations must be 1..10")
    if (args.firefox is None) != (args.geckodriver is None):
        raise SystemExit("--firefox and --geckodriver must be supplied together")
    if args.one_cpu:
        os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})

    binary = args.binary.resolve()
    firefox = args.firefox.resolve() if args.firefox else None
    geckodriver = args.geckodriver.resolve() if args.geckodriver else None
    output = ROOT / args.output
    output.parent.mkdir(exist_ok=True, parents=True)

    rows = []
    with tempfile.TemporaryDirectory(prefix="lizard-gecko-bench-") as temporary:
        scratch = pathlib.Path(temporary)
        long_text = scratch / "long-text.html"
        long_text.write_text(
            "<!doctype html><meta charset=utf-8><style>body{font:16px/24px sans-serif}p{margin:0}</style>"
            + "".join(
                f"<p>Message paragraph {index}: ordinary email text with a few words.</p>"
                for index in range(300)
            )
        )
        cases = [
            ("simple-text", ROOT / "tests/fixtures/text-basic.html"),
            ("nested-table", ROOT / "tests/fixtures/nested-email-table.html"),
            ("production-template", ROOT / "tests/fuzz-seeds/cerberus-hybrid.html"),
            ("inline-image", ROOT / "tests/fixtures/image-data.html"),
            ("long-text", long_text),
        ]

        persistent_oracle = None
        if firefox:
            persistent_oracle = Gecko(firefox, geckodriver, scratch / "gecko-persistent")
            set_gecko_viewport(persistent_oracle)
        try:
            nonce = 0
            for case_name, source in cases:
                lizard_output = scratch / f"{case_name}-lizard.png"
                gecko_output = scratch / f"{case_name}-gecko.png"

                for _ in range(2):
                    run_lizard(binary, source, lizard_output)
                lizard_samples = [
                    run_lizard(binary, source, lizard_output)
                    for _ in range(args.iterations)
                ]
                lizard_memory = [
                    run_lizard_worker_memory(binary, source)
                    for _ in range(args.memory_iterations)
                ]
                lizard_internal = [
                    {"wall_ms": sample["renderer_ms"]} for sample in lizard_samples
                ]
                row = {
                    "case": case_name,
                    "source": str(source.relative_to(ROOT))
                    if source.is_relative_to(ROOT)
                    else "generated-long-text",
                    "html_bytes": source.stat().st_size,
                    "source_sha256": hash_file(source),
                    "lizard": {
                        "fresh_cli": latency_summary(lizard_samples),
                        "inside_host_boundary": latency_summary(lizard_internal),
                        "peak_worker_pss_kib": max(sample["pss_kib"] for sample in lizard_memory),
                        "peak_worker_rss_kib": max(sample["rss_kib"] for sample in lizard_memory),
                        "samples": lizard_samples,
                    },
                }

                if persistent_oracle:
                    for _ in range(2):
                        nonce += 1
                        render_gecko(persistent_oracle, source, gecko_output, nonce)
                    gecko_samples = []
                    for _ in range(args.iterations):
                        nonce += 1
                        gecko_samples.append(
                            render_gecko(persistent_oracle, source, gecko_output, nonce)
                        )
                    gecko_memory = []
                    for _ in range(args.memory_iterations):
                        nonce += 1
                        gecko_memory.append(
                            render_gecko(
                                persistent_oracle,
                                source,
                                gecko_output,
                                nonce,
                                sample_memory=True,
                            )["peak_tree_memory"]
                        )
                    row["gecko"] = {
                        "persistent_browser": latency_summary(gecko_samples),
                        "persistent_peak_tree_pss_kib": max(
                            sample["pss_kib"] for sample in gecko_memory
                        ),
                        "persistent_peak_tree_rss_kib": max(
                            sample["rss_kib"] for sample in gecko_memory
                        ),
                        "persistent_peak_processes": max(
                            sample["processes"] for sample in gecko_memory
                        ),
                        "samples": gecko_samples,
                    }
                    lizard_median = row["lizard"]["inside_host_boundary"]["median_ms"]
                    gecko_median = row["gecko"]["persistent_browser"]["median_ms"]
                    row["ratios"] = {
                        "persistent_gecko_over_isolated_lizard_latency": gecko_median
                        / lizard_median,
                        "persistent_gecko_over_lizard_pss": row["gecko"][
                            "persistent_peak_tree_pss_kib"
                        ]
                        / row["lizard"]["peak_worker_pss_kib"],
                    }
                rows.append(row)
                concise = {
                    "case": case_name,
                    "lizard_ms": row["lizard"]["inside_host_boundary"]["median_ms"],
                }
                if "gecko" in row:
                    concise.update(
                        gecko_ms=row["gecko"]["persistent_browser"]["median_ms"],
                        speed_ratio=row["ratios"][
                            "persistent_gecko_over_isolated_lizard_latency"
                        ],
                    )
                print(json.dumps(concise), flush=True)
        finally:
            if persistent_oracle:
                persistent_oracle.close()

        # A second live Firefox can make the BiDi endpoint ambiguous on some
        # headless builds. More importantly, it would contaminate both memory
        # and cold-start latency. Perform cold launches only after closing the
        # retained browser used for the per-message comparison.
        if firefox:
            for row, (case_name, source) in zip(rows, cases):
                gecko_output = scratch / f"{case_name}-gecko.png"
                cold_samples = []
                for cold_index in range(args.cold_iterations):
                    nonce += 1
                    cold_samples.append(
                        gecko_cold_sample(
                            firefox,
                            geckodriver,
                            source,
                            gecko_output,
                            scratch / f"gecko-cold-{case_name}-{cold_index}",
                            nonce,
                        )
                    )
                row["gecko"]["cold_browser"] = latency_summary(cold_samples)
                row["gecko"]["cold_post_start_peak_tree_pss_kib"] = max(
                    sample["peak_tree_memory"]["pss_kib"] for sample in cold_samples
                )
                row["gecko"]["cold_samples"] = cold_samples
                row["ratios"]["cold_gecko_over_lizard_cli_latency"] = row["gecko"][
                    "cold_browser"
                ]["median_ms"] / row["lizard"]["fresh_cli"]["median_ms"]
                print(
                    json.dumps(
                        {
                            "case": case_name,
                            "gecko_cold_ms": row["gecko"]["cold_browser"]["median_ms"],
                        }
                    ),
                    flush=True,
                )

    result = {
        "measured_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "environment": {
            "platform": platform.platform(),
            "cpu": cpu_model(),
            "logical_cpus_available": os.cpu_count(),
            "cpu_affinity": sorted(os.sched_getaffinity(0)),
            "viewport": list(VIEWPORT),
            "lizard_binary_sha256": hash_file(binary),
            "firefox_binary_sha256": hash_file(firefox) if firefox else None,
            "geckodriver_binary_sha256": hash_file(geckodriver)
            if geckodriver
            else None,
            "cargo_lock_sha256": hash_file(ROOT / "Cargo.lock"),
            "oracle_code_sha256": ORACLE_CODE_SHA256 if firefox else None,
            "font_freetype_fingerprint": ORACLE_ENVIRONMENT if firefox else None,
        },
        "methodology": {
            "iterations": args.iterations,
            "cold_iterations": args.cold_iterations,
            "memory_iterations": args.memory_iterations,
            "warmups_per_case": 2,
            "lizard": "Release CLI; inside-host time includes disposable sandboxed worker startup, parse, style, layout, SWGL paint, IPC and PNG encoding. Fresh-CLI wall additionally includes supervisor process startup and source read.",
            "gecko_persistent": "Pinned stock Firefox with SWGL in one retained WebDriver session; each sample performs uncached local-file navigation, waits for literal images, flushes layout, captures the viewport, transfers/decodes base64 and writes PNG. DOM diagnostic tracing is excluded.",
            "gecko_cold": "Starts geckodriver, Firefox and a new WebDriver session, then performs the persistent-browser workload. Shutdown is outside the timed interval.",
            "memory": "Maximum proportional set size from /proc/smaps_rollup during separate sampled runs: the disposable sandboxed render worker for Lizard and the complete geckodriver/Firefox descendant tree for Gecko. Aggregate Gecko RSS is retained only as a shared-page-double-counting upper bound. The small persistent Lizard host is excluded; Gecko cold sampling begins after session startup.",
            "limitations": "Single cloud VM, warm filesystem cache, no old-machine emulation. Lizard and Gecko intentionally have different isolation/lifetime models. Screenshot transfer is an automation-facing end-to-end metric, not a pure paint microbenchmark.",
        },
        "results": rows,
    }
    output.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({"output": str(output), "cases": len(rows)}))


if __name__ == "__main__":
    main()
