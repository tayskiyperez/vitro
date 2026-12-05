#!/usr/bin/env python3
"""
Reproducible Vitro benchmark: measures binary size, idle RSS memory,
HTTP proxy throughput, p50/p95 latency, and bounded memory under load.
"""
import concurrent.futures
import http.server
import os
import shutil
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request


class FastHandler(http.server.BaseHTTPRequestHandler):
    PAYLOAD = b'{"ok":true,"service":"bench","items":[1,2,3,4,5]}'

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(self.PAYLOAD)))
        self.end_headers()
        self.wfile.write(self.PAYLOAD)

    def log_message(self, fmt, *args):
        pass


class ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


def get_rss_mb(pid: int) -> float:
    if sys.platform == "win32":
        import ctypes

        class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
            _fields_ = [
                ("cb", ctypes.c_ulong),
                ("PageFaultCount", ctypes.c_ulong),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]

        h = ctypes.windll.kernel32.OpenProcess(0x0400 | 0x0010, False, pid)
        if not h:
            return 0.0
        try:
            pmc = PROCESS_MEMORY_COUNTERS()
            pmc.cb = ctypes.sizeof(pmc)
            if ctypes.windll.psapi.GetProcessMemoryInfo(h, ctypes.byref(pmc), pmc.cb):
                return pmc.WorkingSetSize / (1024 * 1024)
        finally:
            ctypes.windll.kernel32.CloseHandle(h)
        return 0.0
    else:
        try:
            out = subprocess.check_output(["ps", "-o", "rss=", "-p", str(pid)], text=True)
            return int(out.strip()) / 1024.0
        except Exception:
            return 0.0


def main():
    bin_path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
        "target", "release", "vitro.exe" if sys.platform == "win32" else "vitro"
    )
    if not os.path.exists(bin_path):
        print(f"Binary not found: {bin_path}", file=sys.stderr)
        sys.exit(1)

    size_mb = os.path.getsize(bin_path) / (1024 * 1024)

    upstream = ThreadedHTTPServer(("127.0.0.1", 0), FastHandler)
    up_port = upstream.server_address[1]
    threading.Thread(target=upstream.serve_forever, daemon=True).start()

    ca_dir = tempfile.mkdtemp(prefix="vitro-bench-")
    proxy_addr = "127.0.0.1:18080"
    ui_addr = "127.0.0.1:18081"

    t0 = time.perf_counter()
    proc = subprocess.Popen(
        [bin_path, "--proxy", proxy_addr, "--ui", ui_addr, "--ca-dir", ca_dir, "--jsonl"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    try:
        # Measure cold start until /healthz responds
        while True:
            try:
                with urllib.request.urlopen(f"http://{ui_addr}/healthz", timeout=0.5) as r:
                    if r.status == 200:
                        break
            except Exception:
                time.sleep(0.005)
        cold_start_ms = (time.perf_counter() - t0) * 1000.0
        time.sleep(0.15)
        idle_rss = get_rss_mb(proc.pid)

        # Warm + benchmark 1,000 proxied requests across 16 concurrent workers
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": f"http://{proxy_addr}"})
        )
        url = f"http://127.0.0.1:{up_port}/bench"
        for _ in range(20):
            opener.open(url, timeout=2).read()

        n_reqs = 1000
        latencies = []

        def one_req(_):
            s = time.perf_counter()
            with opener.open(url, timeout=5) as resp:
                resp.read()
            return (time.perf_counter() - s) * 1000.0

        t_start = time.perf_counter()
        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
            latencies = list(pool.map(one_req, range(n_reqs)))
        elapsed = time.perf_counter() - t_start
        rps = n_reqs / elapsed
        latencies.sort()
        p50 = latencies[int(n_reqs * 0.50)]
        p95 = latencies[int(n_reqs * 0.95)]
        loaded_rss = get_rss_mb(proc.pid)

        print(f"Binary size:      {size_mb:.2f} MB")
        print(f"Cold start:       {cold_start_ms:.1f} ms")
        print(f"Idle RSS:         {idle_rss:.1f} MB")
        print(f"After {n_reqs} reqs:  {loaded_rss:.1f} MB RSS")
        print(f"Throughput:       {rps:.0f} req/s (16 workers, Python urllib client)")
        print(f"Latency p50/p95:  {p50:.2f} ms / {p95:.2f} ms")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
        upstream.shutdown()
        shutil.rmtree(ca_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
