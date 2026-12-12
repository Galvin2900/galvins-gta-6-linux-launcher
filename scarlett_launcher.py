#!/usr/bin/env python3
import os
import sys
import json
import shutil
import subprocess
from pathlib import Path
from PySide6.QtCore import Qt, QProcess, QProcessEnvironment
from PySide6.QtGui import QFont
from PySide6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QGridLayout, QLabel, QLineEdit, QPushButton, QComboBox, QCheckBox,
    QFileDialog, QTextEdit, QGroupBox, QSpinBox, QMessageBox
)

CONFIG_PATH = Path.home() / ".config" / "scarlett-native-launcher.json"
ICD_DIR = Path("/usr/share/vulkan/icd.d")

PROFILES = {
    "RTX Performance (dGPU — 60/120 FPS Target)": {
        "icd_hint": "nvidia",
        "width": 1920,
        "height": 1080,
        "refresh": 120,
        "gamescope": True,
        "fsr": False,
        "gamemode": True,
        "mangohud": True,
        "rt_off": True,
        "low_mem": False,
        "cpu_nice": 0,
        "desc": "NVIDIA PRIME offload, uncapped shader caches, RT disabled, helper-thread command resets."
    },
    "Low-End iGPU (Intel ANV / AMD RADV — 8–16 GB RAM)": {
        "icd_hint": "igpu",
        "width": 1280,
        "height": 720,
        "refresh": 60,
        "gamescope": True,
        "fsr": True,
        "gamemode": True,
        "mangohud": True,
        "rt_off": True,
        "low_mem": True,
        "cpu_nice": 0,
        "desc": "720p internal + Gamescope FSR upscale, RT off, MALLOC_ARENA_MAX=2, shader thread cap."
    },
    "Potato Laptop (8 GB RAM + Weak CPU)": {
        "icd_hint": "auto",
        "width": 960,
        "height": 540,
        "refresh": 30,
        "gamescope": True,
        "fsr": True,
        "gamemode": False,
        "mangohud": False,
        "rt_off": True,
        "low_mem": True,
        "cpu_nice": 5,
        "desc": "540p internal, zero overlays, strict RAM arena limits, capped shader workers. Requires 44+ GB swap."
    },
    "No-GPU Software Vulkan (Mesa Lavapipe CPU)": {
        "icd_hint": "lavapipe",
        "width": 854,
        "height": 480,
        "refresh": 30,
        "gamescope": False,
        "fsr": False,
        "gamemode": False,
        "mangohud": False,
        "rt_off": True,
        "low_mem": True,
        "cpu_nice": 10,
        "desc": "Forces CPU Vulkan (lvp_icd) with software VK_EXT_mesh_shader. Boot/debug only (SPF speeds)."
    }
}


def detect_hardware():
    info = {
        "avx2": False,
        "cores": os.cpu_count() or 4,
        "ram_gb": 0.0,
        "swap_gb": 0.0,
        "icds": {}
    }
    try:
        cpuinfo = Path("/proc/cpuinfo").read_text(errors="ignore")
        info["avx2"] = " avx2 " in cpuinfo or "\tavx2" in cpuinfo
    except OSError:
        pass

    try:
        meminfo = Path("/proc/meminfo").read_text(errors="ignore").splitlines()
        vals = {}
        for line in meminfo:
            parts = line.split(":")
            if len(parts) == 2:
                vals[parts[0].strip()] = int(parts[1].strip().split()[0])
        info["ram_gb"] = round(vals.get("MemTotal", 0) / (1024 * 1024), 1)
        info["swap_gb"] = round(vals.get("SwapTotal", 0) / (1024 * 1024), 1)
    except OSError:
        pass

    if ICD_DIR.exists():
        for f in sorted(ICD_DIR.glob("*.json")):
            name = f.name.lower()
            if "nvidia" in name:
                info["icds"]["nvidia"] = str(f)
            elif "intel_icd" in name and "x86_64" in name:
                info["icds"]["intel"] = str(f)
            elif "radeon_icd" in name and "x86_64" in name:
                info["icds"]["amd"] = str(f)
            elif "lvp_icd" in name and "x86_64" in name:
                info["icds"]["lavapipe"] = str(f)
    return info


class ScarlettLauncher(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Scarlett Native Linux Launcher (Arch / KDE)")
        self.resize(920, 720)
        self.hw = detect_hardware()
        self.proc = QProcess(self)
        self.proc.setProcessChannelMode(QProcess.MergedChannels)
        self.proc.readyReadStandardOutput.connect(self.on_output)
        self.proc.finished.connect(self.on_finished)

        self._build_ui()
        self._load_config()
        self.on_profile_changed(self.profile_box.currentText())
        self.refresh_hw_banner()

    def _build_ui(self):
        root = QWidget()
        self.setCentralWidget(root)
        main = QVBoxLayout(root)

        self.hw_label = QLabel()
        self.hw_label.setWordWrap(True)
        self.hw_label.setStyleSheet(
            "padding: 8px; background: #1e222a; color: #e5e9f0; border-radius: 6px;"
        )
        main.addWidget(self.hw_label)

        paths_box = QGroupBox("Game Files & Compatibility Runtime")
        pg = QGridLayout(paths_box)

        self.game_dir_edit = QLineEdit()
        self.game_dir_edit.setPlaceholderText("/path/to/unpacked/scarlett/folder")
        btn_game = QPushButton("Browse Folder")
        btn_game.clicked.connect(self.pick_game_dir)

        self.backend_box = QComboBox()
        self.backend_box.addItems([
            "Custom Native ELF Runtime (Zero-Wine)",
            "OpenScarlett (xsl-run + patched vkd3d-proton)",
            "TuxBox (tuxbox.py)",
            "ScarlettPort / Windows Shim (umu-run Proton)"
        ])

        self.runtime_bin_edit = QLineEdit()
        self.runtime_bin_edit.setPlaceholderText("/path/to/runtime_binary_or_script")
        btn_rt = QPushButton("Browse Runtime")
        btn_rt.clicked.connect(self.pick_runtime_bin)

        self.extra_args_edit = QLineEdit()
        self.extra_args_edit.setPlaceholderText("Optional extra arguments passed to runtime")

        pg.addWidget(QLabel("Scarlett Folder:"), 0, 0)
        pg.addWidget(self.game_dir_edit, 0, 1)
        pg.addWidget(btn_game, 0, 2)
        pg.addWidget(QLabel("Backend Mode:"), 1, 0)
        pg.addWidget(self.backend_box, 1, 1, 1, 2)
        pg.addWidget(QLabel("Runtime Binary:"), 2, 0)
        pg.addWidget(self.runtime_bin_edit, 2, 1)
        pg.addWidget(btn_rt, 2, 2)
        pg.addWidget(QLabel("Extra Args:"), 3, 0)
        pg.addWidget(self.extra_args_edit, 3, 1, 1, 2)
        main.addWidget(paths_box)

        prof_box = QGroupBox("Hardware Profile & Performance Tuning")
        fg = QGridLayout(prof_box)

        self.profile_box = QComboBox()
        self.profile_box.addItems(list(PROFILES.keys()))
        self.profile_box.currentTextChanged.connect(self.on_profile_changed)

        self.profile_desc = QLabel()
        self.profile_desc.setStyleSheet("color: #88c0d0;")

        self.width_spin = QSpinBox()
        self.width_spin.setRange(640, 3840)
        self.height_spin = QSpinBox()
        self.height_spin.setRange(360, 2160)
        self.refresh_spin = QSpinBox()
        self.refresh_spin.setRange(24, 240)

        self.chk_gamescope = QCheckBox("Use Gamescope")
        self.chk_fsr = QCheckBox("Gamescope FSR Upscale")
        self.chk_gamemode = QCheckBox("Use GameMode")
        self.chk_mangohud = QCheckBox("MangoHud Telemetry")
        self.chk_rt_off = QCheckBox("Force Ray Tracing OFF")
        self.chk_low_mem = QCheckBox("Low-RAM / Potato Allocator Caps")
        self.chk_net_block = QCheckBox("Sandbox Network (Block Crash Telemetry)")
        self.chk_net_block.setChecked(True)

        fg.addWidget(QLabel("Profile:"), 0, 0)
        fg.addWidget(self.profile_box, 0, 1, 1, 5)
        fg.addWidget(self.profile_desc, 1, 1, 1, 5)

        fg.addWidget(QLabel("Render WxH @ Hz:"), 2, 0)
        fg.addWidget(self.width_spin, 2, 1)
        fg.addWidget(self.height_spin, 2, 2)
        fg.addWidget(self.refresh_spin, 2, 3)

        fg.addWidget(self.chk_gamescope, 3, 0, 1, 2)
        fg.addWidget(self.chk_fsr, 3, 2, 1, 2)
        fg.addWidget(self.chk_gamemode, 3, 4, 1, 2)

        fg.addWidget(self.chk_mangohud, 4, 0, 1, 2)
        fg.addWidget(self.chk_rt_off, 4, 2, 1, 2)
        fg.addWidget(self.chk_low_mem, 4, 4, 1, 2)
        fg.addWidget(self.chk_net_block, 5, 0, 1, 3)
        main.addWidget(prof_box)

        btn_row = QHBoxLayout()
        self.btn_launch = QPushButton("Launch Scarlett Runtime")
        self.btn_launch.setStyleSheet(
            "padding: 10px; font-weight: bold; background: #2e7d32; color: white;"
        )
        self.btn_launch.clicked.connect(self.launch_game)

        self.btn_stop = QPushButton("Force Kill")
        self.btn_stop.setEnabled(False)
        self.btn_stop.setStyleSheet("padding: 10px; background: #c62828; color: white;")
        self.btn_stop.clicked.connect(self.kill_game)

        self.btn_probe = QPushButton("Run PE32+ Import Probe")
        self.btn_probe.clicked.connect(self.run_pe_probe)

        self.btn_refresh = QPushButton("Re-Scan Hardware / Swap")
        self.btn_refresh.clicked.connect(self.refresh_hw_banner)

        btn_row.addWidget(self.btn_launch, 2)
        btn_row.addWidget(self.btn_stop, 1)
        btn_row.addWidget(self.btn_probe, 1)
        btn_row.addWidget(self.btn_refresh, 1)
        main.addLayout(btn_row)

        self.log_view = QTextEdit()
        self.log_view.setReadOnly(True)
        self.log_view.setFont(QFont("Monospace", 9))
        self.log_view.setStyleSheet("background: #121418; color: #d8dee9;")
        main.addWidget(self.log_view, 1)

    def refresh_hw_banner(self):
        self.hw = detect_hardware()
        total_vmem = round(self.hw["ram_gb"] + self.hw["swap_gb"], 1)
        avx_status = "OK" if self.hw["avx2"] else "MISSING (CPU Unsupported)"
        mem_warn = " [LOW: Need >=52 GB RAM+Swap]" if total_vmem < 52.0 else " [OK]"
        icds = ", ".join(self.hw["icds"].keys()) or "None detected"
        self.hw_label.setText(
            f"CPU: {self.hw['cores']} threads | AVX2: {avx_status} | "
            f"RAM: {self.hw['ram_gb']} GB + Swap: {self.hw['swap_gb']} GB = {total_vmem} GB{mem_warn}\n"
            f"Vulkan ICDs Found: {icds}"
        )

    def on_profile_changed(self, name):
        p = PROFILES[name]
        self.profile_desc.setText(p["desc"])
        self.width_spin.setValue(p["width"])
        self.height_spin.setValue(p["height"])
        self.refresh_spin.setValue(p["refresh"])
        self.chk_gamescope.setChecked(p["gamescope"])
        self.chk_fsr.setChecked(p["fsr"])
        self.chk_gamemode.setChecked(p["gamemode"])
        self.chk_mangohud.setChecked(p["mangohud"])
        self.chk_rt_off.setChecked(p["rt_off"])
        self.chk_low_mem.setChecked(p["low_mem"])

    def pick_game_dir(self):
        d = QFileDialog.getExistingDirectory(self, "Select Unpacked Scarlett Folder")
        if d:
            self.game_dir_edit.setText(d)

    def pick_runtime_bin(self):
        f, _ = QFileDialog.getOpenFileName(self, "Select Runtime Binary / Script")
        if f:
            self.runtime_bin_edit.setText(f)

    def _save_config(self):
        CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
        data = {
            "game_dir": self.game_dir_edit.text(),
            "backend": self.backend_box.currentIndex(),
            "runtime_bin": self.runtime_bin_edit.text(),
            "extra_args": self.extra_args_edit.text(),
            "profile": self.profile_box.currentText()
        }
        CONFIG_PATH.write_text(json.dumps(data, indent=2))

    def _load_config(self):
        if CONFIG_PATH.exists():
            try:
                data = json.loads(CONFIG_PATH.read_text())
                self.game_dir_edit.setText(data.get("game_dir", ""))
                self.backend_box.setCurrentIndex(data.get("backend", 0))
                self.runtime_bin_edit.setText(data.get("runtime_bin", ""))
                self.extra_args_edit.setText(data.get("extra_args", ""))
                prof = data.get("profile")
                if prof in PROFILES:
                    self.profile_box.setCurrentText(prof)
            except Exception:
                pass

    def _resolve_icd(self, hint):
        icds = self.hw["icds"]
        if hint == "nvidia" and "nvidia" in icds:
            return icds["nvidia"]
        if hint == "lavapipe" and "lavapipe" in icds:
            return icds["lavapipe"]
        if hint == "igpu":
            return icds.get("amd") or icds.get("intel") or icds.get("lavapipe")
        return icds.get("nvidia") or icds.get("amd") or icds.get("intel") or icds.get("lavapipe")

    def log(self, text):
        self.log_view.append(text)

    def launch_game(self):
        game_dir = Path(self.game_dir_edit.text().strip())
        runtime_bin = Path(self.runtime_bin_edit.text().strip())

        if not game_dir.is_dir():
            QMessageBox.warning(self, "Missing Folder", "Select a valid unpacked Scarlett game directory.")
            return
        if not runtime_bin.is_file():
            QMessageBox.warning(self, "Missing Runtime", "Select your compatibility runtime binary or script.")
            return
        if not self.hw["avx2"]:
            QMessageBox.critical(self, "No AVX2", "This CPU lacks AVX2, which the Scarlett x86-64 binary requires.")
            return

        total_vmem = self.hw["ram_gb"] + self.hw["swap_gb"]
        if total_vmem < 52.0:
            self.log(f"[WARN] RAM+Swap is {total_vmem} GB (recommended >= 52 GB). Run ./potato_swap.sh if it OOMs.")

        self._save_config()
        prof_name = self.profile_box.currentText()
        prof = PROFILES[prof_name]

        env = QProcessEnvironment.systemEnvironment()
        icd_path = self._resolve_icd(prof["icd_hint"])
        if icd_path:
            env.insert("VK_ICD_FILENAMES", icd_path)
            env.insert("VK_DRIVER_FILES", icd_path)
            self.log(f"[ICD] Selected Vulkan driver: {icd_path}")

        cache_dir = game_dir / ".scarlett_cache"
        cache_dir.mkdir(exist_ok=True)

        if prof["icd_hint"] == "nvidia":
            env.insert("__NV_PRIME_RENDER_OFFLOAD", "1")
            env.insert("__VK_LAYER_NV_optimus", "NVIDIA_only")
            env.insert("__GLX_VENDOR_LIBRARY_NAME", "nvidia")
            env.insert("__GL_SHADER_DISK_CACHE", "1")
            env.insert("__GL_SHADER_DISK_CACHE_SKIP_CLEANUP", "1")
            env.insert("__GL_SHADER_DISK_CACHE_PATH", str(cache_dir / "nv_gl"))

        if prof["icd_hint"] == "lavapipe":
            worker_threads = max(2, self.hw["cores"] - 2)
            env.insert("LP_NUM_THREADS", str(worker_threads))
            env.insert("MESA_VK_DEVICE_SELECT", "force_default_device")
            self.log(f"[LAVAPIPE] Software Vulkan active on {worker_threads} CPU threads.")

        env.insert("VKD3D_SHADER_CACHE_PATH", str(cache_dir / "vkd3d"))
        env.insert("MESA_SHADER_CACHE_DIR", str(cache_dir / "mesa"))
        env.insert("XSL_DISPLAY_SIZE", f"{self.width_spin.value()}x{self.height_spin.value()}")
        env.insert("XSL_LOG", "info")
        env.insert("SCARLETT_LAND_ASIDE", "1")

        if self.chk_rt_off.isChecked():
            env.insert("XSL_RT_PIPELINES", "0")
            env.insert("VKD3D_CONFIG", "no_dxr")

        if self.chk_low_mem.isChecked():
            env.insert("MALLOC_ARENA_MAX", "2")
            env.insert("DXVK_STATE_CACHE_MAX_SIZE", "512")
            env.insert("MESA_SHADER_CACHE_MAX_SIZE", "2G")
            env.insert("VK_LOADER_LAYERS_DISABLE", "all")

        if self.chk_mangohud.isChecked():
            env.insert("MANGOHUD", "1")
            env.insert("MANGOHUD_CONFIG", "fps,frametime=1,gpu_stats,vram,ram,swap,cpu_stats")

        cmd = []
        if prof["cpu_nice"] > 0:
            cmd += ["nice", "-n", str(prof["cpu_nice"])]
        if self.chk_net_block.isChecked() and shutil.which("unshare"):
            cmd += ["unshare", "-r", "-n", "--"]
        if self.chk_gamemode.isChecked() and shutil.which("gamemoderun"):
            cmd += ["gamemoderun"]
        if self.chk_gamescope.isChecked() and shutil.which("gamescope"):
            gs = [
                "gamescope",
                "-w", str(self.width_spin.value()),
                "-h", str(self.height_spin.value()),
                "-r", str(self.refresh_spin.value()),
                "-f", "--adaptive-sync"
            ]
            if self.chk_fsr.isChecked():
                gs += ["-F", "fsr"]
            cmd += gs + ["--"]

        backend = self.backend_box.currentText()
        if "TuxBox" in backend:
            cmd += [sys.executable, str(runtime_bin), "run", str(game_dir)]
        elif "umu-run" in backend:
            prefix = cache_dir / "proton_prefix"
            prefix.mkdir(exist_ok=True)
            env.insert("WINEPREFIX", str(prefix))
            env.insert("GAMEID", "umu-default")
            cmd += ["umu-run", str(runtime_bin)]
        elif "OpenScarlett" in backend:
            env.insert("XSL_BACKEND", "vkd3d-proton-xsl")
            cmd += [str(runtime_bin), str(game_dir)]
        else:
            cmd += [str(runtime_bin), str(game_dir)]

        extra = self.extra_args_edit.text().strip()
        if extra:
            cmd += extra.split()

        self.log(f"\n=== Launching [{prof_name}] ===")
        self.log("$ " + " ".join(cmd))

        self.proc.setProcessEnvironment(env)
        self.proc.setWorkingDirectory(str(game_dir))
        self.proc.start(cmd[0], cmd[1:])
        self.btn_launch.setEnabled(False)
        self.btn_stop.setEnabled(True)

    def kill_game(self):
        if self.proc.state() != QProcess.NotRunning:
            self.log("[KILL] Terminating runtime process...")
            self.proc.kill()

    def on_output(self):
        raw = self.proc.readAllStandardOutput().data().decode("utf-8", errors="replace")
        self.log_view.insertPlainText(raw)
        self.log_view.ensureCursorVisible()

    def on_finished(self, code, _status):
        self.log(f"\n=== Process exited with code {code} ===")
        self.btn_launch.setEnabled(True)
        self.btn_stop.setEnabled(False)

    def run_pe_probe(self):
        probe_bin = Path(__file__).resolve().parent / "pe_boot_probe"
        if not probe_bin.is_file():
            QMessageBox.information(
                self, "Build Probe First",
                "Compile pe_boot_probe.cpp first:\ng++ -O2 -std=c++20 pe_boot_probe.cpp -o pe_boot_probe"
            )
            return
        exe_file, _ = QFileDialog.getOpenFileName(
            self, "Select Scarlett .exe to Inspect", self.game_dir_edit.text(), "Executables (*.exe)"
        )
        if not exe_file:
            return
        self.log(f"\n=== PE32+ Probe: {exe_file} ===")
        res = subprocess.run([str(probe_bin), exe_file], capture_output=True, text=True)
        self.log(res.stdout + res.stderr)


if __name__ == "__main__":
    app = QApplication(sys.argv)
    app.setApplicationName("Scarlett Native Launcher")
    win = ScarlettLauncher()
    win.show()
    sys.exit(app.exec())
