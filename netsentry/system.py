"""Hardware resource monitor: CPU, memory, disk I/O, GPU (NVIDIA via nvidia-smi if present)."""
from __future__ import annotations

import shutil
import threading
import time
from collections import deque

import psutil

from .util import IS_WINDOWS, run


class Resources:
    def __init__(self):
        self.samples = deque(maxlen=3600)
        self._last_disk = psutil.disk_io_counters()
        self._last_t = time.time()
        self.has_nvidia = shutil.which("nvidia-smi") is not None
        self.gpu = {"util": None, "mem_used_mb": None, "mem_total_mb": None, "name": None}
        psutil.cpu_percent(None)
        if self.has_nvidia:
            threading.Thread(target=self._gpu_loop, daemon=True, name="gpu").start()
        elif IS_WINDOWS:  # Intel/AMD/any GPU via Windows performance counters
            threading.Thread(target=self._win_gpu_loop, daemon=True, name="gpu").start()

    def _win_gpu_loop(self):
        """Stream typeperf output; restart every minute so new GPU-using processes are included."""
        import csv
        import subprocess
        counters = [r"\GPU Engine(*engtype_3D)\Utilization Percentage",
                    r"\GPU Adapter Memory(*)\Dedicated Usage", r"\GPU Adapter Memory(*)\Shared Usage"]
        while True:
            try:
                proc = subprocess.Popen(["typeperf", *counters, "-si", "2", "-sc", "30"], stdout=subprocess.PIPE,
                                        stderr=subprocess.DEVNULL, text=True, creationflags=0x08000000)
                header = None
                for row in csv.reader(proc.stdout):
                    if len(row) < 2:
                        continue
                    if header is None:
                        header = [h.lower() for h in row]
                        continue
                    util = mem = 0.0
                    for h, v in zip(header[1:], row[1:]):
                        try:
                            f = float(v)
                        except ValueError:
                            continue
                        if "utilization percentage" in h:
                            util += f
                        elif "dedicated usage" in h or "shared usage" in h:
                            mem += f
                    self.gpu = {"util": round(min(util, 100.0), 1), "mem_used_mb": round(mem / 1048576),
                                "mem_total_mb": None, "name": "GPU (Windows counters)"}
                proc.wait(timeout=5)
                if header is None:
                    return  # counters unavailable (old Windows / localized names)
            except Exception:
                return

    def _gpu_loop(self):
        while True:
            out = run(["nvidia-smi", "--query-gpu=name,utilization.gpu,memory.used,memory.total",
                       "--format=csv,noheader,nounits"], timeout=5)
            try:
                name, util, used, total = [x.strip() for x in out.splitlines()[0].split(",")]
                self.gpu = {"util": float(util), "mem_used_mb": float(used), "mem_total_mb": float(total), "name": name}
            except Exception:
                pass
            time.sleep(2)

    def tick(self):
        now = time.time()
        dt = max(now - self._last_t, 0.001)
        disk = psutil.disk_io_counters()
        rd = wr = 0.0
        if disk and self._last_disk:
            rd = (disk.read_bytes - self._last_disk.read_bytes) / dt
            wr = (disk.write_bytes - self._last_disk.write_bytes) / dt
        self._last_disk, self._last_t = disk, now
        vm = psutil.virtual_memory()
        self.samples.append({
            "t": now, "cpu": psutil.cpu_percent(None), "mem": vm.percent, "mem_used": vm.used,
            "mem_total": vm.total, "disk_read": max(rd, 0), "disk_write": max(wr, 0),
            "gpu": self.gpu.get("util"),
        })

    def top_processes(self, n=10):
        procs = []
        for p in psutil.process_iter(["pid", "name", "cpu_percent", "memory_info"]):
            try:
                procs.append({"pid": p.info["pid"], "name": p.info["name"], "cpu": p.info["cpu_percent"] or 0,
                              "mem": p.info["memory_info"].rss if p.info["memory_info"] else 0})
            except Exception:
                continue
        procs.sort(key=lambda x: (x["cpu"], x["mem"]), reverse=True)
        return procs[:n]

    def snapshot(self, seconds=300):
        cutoff = time.time() - seconds
        return {"samples": [s for s in self.samples if s["t"] >= cutoff], "gpu": self.gpu,
                "cpu_count": psutil.cpu_count(), "boot_time": psutil.boot_time()}
