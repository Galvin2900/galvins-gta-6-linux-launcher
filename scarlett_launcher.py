#!/usr/bin/env python3
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

ROOT_DIR = Path(__file__).resolve().parent
DEFAULT_BIN = ROOT_DIR / "scarlett_host"
CONFIG_PATH = Path.home() / ".config" / "scarlett-native" / "launcher.json"
LOG_DIR = Path.home() / ".local" / "share" / "scarlett-native" / "logs"

CANDIDATE_EXES = [
    Path.home() / "Games" / "Grand Theft Auto VI" / "game" / "game_scarlett_master.exe",
    Path.home() / "Games" / "GTA VI" / "game" / "game_scarlett_master.exe",
    ROOT_DIR / "game_scarlett_master.exe",
]

WINDOW_MODES = ["windowed", "fullscreen", "borderless"]
RESOLUTIONS = ["1280x720", "1920x1080", "2560x1440", "3840x2160"]


def load_config() -> dict:
    default_exe = ""
    env_exe = os.environ.get("SCARLETT_GAME_EXE") or os.environ.get("GTA6_EXE") or ""
    if env_exe and Path(env_exe).expanduser().is_file():
        default_exe = str(Path(env_exe).expanduser())
    else:
        for p in CANDIDATE_EXES:
            if p.is_file():
                default_exe = str(p)
                break

    cfg = {
        "game_exe": default_exe,
        "uncapped": True,
        "fps_cap": "120",
        "window_mode": "windowed",
        "resolution": "1920x1080",
        "live_cs": True,
        "no_buddy_free": True,
        "skip_int3": True,
        "soft_anim": True,
    }
    if CONFIG_PATH.is_file():
        try:
            saved = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
            if isinstance(saved, dict):
                cfg.update(saved)
        except OSError:
            pass
    return cfg


def save_config(cfg: dict) -> None:
    CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    CONFIG_PATH.write_text(json.dumps(cfg, indent=2), encoding="utf-8")


def ensure_binary(bin_path: Path) -> bool:
    if bin_path.is_file() and os.access(bin_path, os.X_OK):
        return True
    src = ROOT_DIR / "scarlett_host.cpp"
    if not src.is_file() or not shutil.which("g++"):
        return False
    cmd = [
        "g++", "-O2", "-std=c++20", "-rdynamic", "-pthread",
        str(src), "-o", str(bin_path),
        "-lSDL2", "-lvulkan", "-lz", "-ldl",
    ]
    res = subprocess.run(cmd, cwd=ROOT_DIR)
    return res.returncode == 0 and bin_path.is_file()


def install_desktop_entry() -> Path:
    launcher_path = Path(__file__).resolve()
    apps_dir = Path.home() / ".local" / "share" / "applications"
    apps_dir.mkdir(parents=True, exist_ok=True)
    entry = (
        "[Desktop Entry]\n"
        "Type=Application\n"
        "Version=1.0\n"
        "Name=Galvins GTA 6 Native Linux Launcher\n"
        "Comment=Configure FPS cap/uncap, display mode, resolution, and launch\n"
        f"Exec=python3 {launcher_path}\n"
        f"Path={ROOT_DIR}\n"
        "Icon=applications-games\n"
        "Terminal=false\n"
        "Categories=Game;\n"
        "StartupNotify=true\n"
    )
    app_file = apps_dir / "scarlett-native-launcher.desktop"
    app_file.write_text(entry, encoding="utf-8")
    os.chmod(app_file, 0o755)

    desktop_dir = Path.home() / "Desktop"
    if desktop_dir.is_dir():
        desk_file = desktop_dir / "scarlett-native-launcher.desktop"
        shutil.copyfile(app_file, desk_file)
        os.chmod(desk_file, 0o755)

    if shutil.which("kbuildsycoca6"):
        subprocess.run(["kbuildsycoca6"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)

    return app_file


def parse_resolution(res_str: str) -> tuple[str, str]:
    m = re.match(r"^\s*(\d{3,5})\s*[xX*]\s*(\d{3,5})\s*$", res_str or "")
    if not m:
        return "1920", "1080"
    w = str(max(320, int(m.group(1))))
    h = str(max(240, int(m.group(2))))
    return w, h


def launch_game(cfg: dict) -> tuple[bool, str]:
    exe_str = cfg.get("game_exe", "").strip()
    if not exe_str or not Path(exe_str).is_file():
        return False, "Select a valid game executable first."

    if not ensure_binary(DEFAULT_BIN):
        return False, f"Binary missing at {DEFAULT_BIN} and auto-build failed."

    fps_val = "0" if cfg.get("uncapped", True) else str(max(1, int(cfg.get("fps_cap") or "120")))
    wmode = cfg.get("window_mode", "windowed").strip().lower()
    if wmode not in WINDOW_MODES:
        wmode = "windowed"
    res_w, res_h = parse_resolution(str(cfg.get("resolution", "1920x1080")))

    LOG_DIR.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    log_file = LOG_DIR / f"run_{stamp}.log"
    latest_link = Path("/tmp/scarlett_latest.log")
    try:
        if latest_link.is_symlink() or latest_link.exists():
            latest_link.unlink()
        latest_link.symlink_to(log_file)
    except OSError:
        pass

    env = os.environ.copy()
    env["SCARLETT_WINDOW"] = "1"
    env["SCARLETT_WINDOW_MODE"] = wmode
    env["SCARLETT_FULLSCREEN"] = "1" if wmode == "fullscreen" else "0"
    env["SCARLETT_BORDERLESS"] = "1" if wmode == "borderless" else "0"
    env["SCARLETT_RES"] = f"{res_w}x{res_h}"
    env["SCARLETT_WIDTH"] = res_w
    env["SCARLETT_HEIGHT"] = res_h
    env["SCARLETT_FPS"] = fps_val
    env["SCARLETT_LIVE_CS"] = "1" if cfg.get("live_cs", True) else "0"
    env["SCARLETT_NO_BUDDY_FREE"] = "1" if cfg.get("no_buddy_free", True) else "0"
    env["SCARLETT_SKIP_INT3"] = "1" if cfg.get("skip_int3", True) else "0"
    env["SCARLETT_SOFT_ANIM"] = "1" if cfg.get("soft_anim", True) else "0"

    subprocess.run(["pkill", "-f", str(DEFAULT_BIN)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)

    lf = log_file.open("w", encoding="utf-8", errors="replace")
    subprocess.Popen([str(DEFAULT_BIN), exe_str], cwd=ROOT_DIR, env=env, stdout=lf, stderr=subprocess.STDOUT)
    return True, f"Launched ({wmode}, {res_w}x{res_h}, FPS={fps_val}) -> {log_file.name}"


def apply_modern_theme(root: tk.Tk) -> None:
    bg_dark = "#111319"
    bg_card = "#181c26"
    bg_input = "#222836"
    border_col = "#2d3548"
    fg_text = "#eef2f8"
    fg_muted = "#9aa5b8"
    accent = "#4f7cff"
    accent_hover = "#648cff"

    root.configure(bg=bg_dark)
    style = ttk.Style(root)
    if "clam" in style.theme_names():
        style.theme_use("clam")

    style.configure(".", background=bg_dark, foreground=fg_text, bordercolor=border_col, font=("Sans", 9))
    style.configure("TFrame", background=bg_dark)
    style.configure("Card.TFrame", background=bg_card)
    style.configure("TLabel", background=bg_dark, foreground=fg_text, font=("Sans", 9))
    style.configure("Muted.TLabel", background=bg_dark, foreground=fg_muted, font=("Sans", 8))
    style.configure("Header.TLabel", background=bg_dark, foreground=fg_text, font=("Sans", 13, "bold"))

    style.configure(
        "TLabelframe",
        background=bg_card,
        foreground=fg_text,
        bordercolor=border_col,
        relief="solid",
        borderwidth=1,
    )
    style.configure(
        "TLabelframe.Label",
        background=bg_card,
        foreground="#c7d2fe",
        font=("Sans", 9, "bold"),
    )

    style.configure(
        "TEntry",
        fieldbackground=bg_input,
        foreground=fg_text,
        insertcolor=fg_text,
        bordercolor=border_col,
        padding=4,
    )
    style.configure(
        "TCombobox",
        fieldbackground=bg_input,
        background=bg_input,
        foreground=fg_text,
        arrowcolor=fg_text,
        bordercolor=border_col,
        padding=3,
    )
    style.map(
        "TCombobox",
        fieldbackground=[("readonly", bg_input), ("disabled", "#171a22")],
        foreground=[("disabled", "#647084")],
    )

    style.configure(
        "TButton",
        background=bg_input,
        foreground=fg_text,
        bordercolor=border_col,
        padding=(8, 4),
        font=("Sans", 9, "bold"),
    )
    style.map(
        "TButton",
        background=[("active", "#2d3548"), ("pressed", "#384259")],
    )

    style.configure(
        "Accent.TButton",
        background=accent,
        foreground="#ffffff",
        bordercolor=accent,
        padding=(14, 6),
        font=("Sans", 9, "bold"),
    )
    style.map(
        "Accent.TButton",
        background=[("active", accent_hover), ("pressed", "#3b66e6")],
    )

    style.configure(
        "TCheckbutton",
        background=bg_card,
        foreground=fg_text,
        font=("Sans", 9),
    )
    style.map(
        "TCheckbutton",
        background=[("active", bg_card)],
    )


class LauncherGUI:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("Galvins GTA 6 Native Linux Launcher")
        self.root.minsize(660, 420)
        self.root.geometry("680x440")
        apply_modern_theme(root)

        self.cfg = load_config()
        self.exe_var = tk.StringVar(value=self.cfg.get("game_exe", ""))
        self.uncapped_var = tk.BooleanVar(value=bool(self.cfg.get("uncapped", True)))
        self.fps_var = tk.StringVar(value=str(self.cfg.get("fps_cap", "120")))
        self.wmode_var = tk.StringVar(value=str(self.cfg.get("window_mode", "windowed")))
        self.res_var = tk.StringVar(value=str(self.cfg.get("resolution", "1920x1080")))
        self.live_cs_var = tk.BooleanVar(value=bool(self.cfg.get("live_cs", True)))
        self.no_buddy_var = tk.BooleanVar(value=bool(self.cfg.get("no_buddy_free", True)))
        self.skip_int3_var = tk.BooleanVar(value=bool(self.cfg.get("skip_int3", True)))
        self.soft_anim_var = tk.BooleanVar(value=bool(self.cfg.get("soft_anim", True)))
        self.status_var = tk.StringVar(value="Ready.")

        main = ttk.Frame(root, padding=12)
        main.pack(fill="both", expand=True)

        ttk.Label(main, text="Galvins GTA 6 Native Linux Launcher", style="Header.TLabel").pack(anchor="w")

        # 1. Game executable selector
        exe_row = ttk.Frame(main)
        exe_row.pack(fill="x", pady=(6, 8))
        ttk.Label(exe_row, text="Executable:").pack(side="left", padx=(0, 6))
        ttk.Entry(exe_row, textvariable=self.exe_var).pack(side="left", fill="x", expand=True)
        ttk.Button(exe_row, text="Browse...", command=self.browse_exe).pack(side="left", padx=(6, 0))

        # 2. Display / Window & Resolution options
        disp_box = ttk.LabelFrame(main, text="Window & Resolution", padding=8)
        disp_box.pack(fill="x", pady=(0, 8))

        disp_top = ttk.Frame(disp_box, style="Card.TFrame")
        disp_top.pack(fill="x")

        ttk.Label(disp_top, text="Mode:", background="#181c26").pack(side="left")
        ttk.Combobox(
            disp_top,
            textvariable=self.wmode_var,
            values=WINDOW_MODES,
            state="readonly",
            width=12,
        ).pack(side="left", padx=(6, 16))

        ttk.Label(disp_top, text="Resolution:", background="#181c26").pack(side="left")
        self.res_combo = ttk.Combobox(
            disp_top,
            textvariable=self.res_var,
            values=RESOLUTIONS,
            width=12,
        )
        self.res_combo.pack(side="left", padx=(6, 12))

        for preset in RESOLUTIONS:
            ttk.Button(
                disp_top,
                text=preset,
                width=9,
                command=lambda r=preset: self.res_var.set(r),
            ).pack(side="left", padx=(0, 4))

        # 3. Framerate limit & uncap
        fps_box = ttk.LabelFrame(main, text="Framerate", padding=8)
        fps_box.pack(fill="x", pady=(0, 8))

        fps_row = ttk.Frame(fps_box, style="Card.TFrame")
        fps_row.pack(fill="x")

        ttk.Checkbutton(
            fps_row,
            text="Uncap (FPS=0)",
            variable=self.uncapped_var,
            command=self.toggle_fps_entry,
        ).pack(side="left", padx=(0, 14))

        ttk.Label(fps_row, text="Cap:", background="#181c26").pack(side="left")
        self.fps_entry = ttk.Combobox(
            fps_row,
            textvariable=self.fps_var,
            values=["30", "60", "120", "144", "240"],
            width=7,
        )
        self.fps_entry.pack(side="left", padx=(6, 10))

        for preset in ["60", "120", "144", "240"]:
            ttk.Button(
                fps_row,
                text=preset,
                width=5,
                command=lambda v=preset: self.set_preset_fps(v),
            ).pack(side="left", padx=(0, 4))

        # 4. Runtime flags
        flags_box = ttk.LabelFrame(main, text="Runtime Flags", padding=8)
        flags_box.pack(fill="x", pady=(0, 8))

        f_left = ttk.Frame(flags_box, style="Card.TFrame")
        f_left.pack(side="left", fill="x", expand=True)
        f_right = ttk.Frame(flags_box, style="Card.TFrame")
        f_right.pack(side="left", fill="x", expand=True)

        ttk.Checkbutton(f_left, text="Live CS (SCARLETT_LIVE_CS)", variable=self.live_cs_var).pack(anchor="w")
        ttk.Checkbutton(f_left, text="Skip INT3 (SCARLETT_SKIP_INT3)", variable=self.skip_int3_var).pack(anchor="w", pady=(3, 0))
        ttk.Checkbutton(f_right, text="No Buddy Free (SCARLETT_NO_BUDDY_FREE)", variable=self.no_buddy_var).pack(anchor="w")
        ttk.Checkbutton(f_right, text="Soft Anim (SCARLETT_SOFT_ANIM)", variable=self.soft_anim_var).pack(anchor="w", pady=(3, 0))

        # 5. Action buttons & status bar
        btn_row = ttk.Frame(main)
        btn_row.pack(fill="x", pady=(2, 6))
        ttk.Button(btn_row, text="Install Desktop Shortcut", command=self.install_shortcut).pack(side="left")
        ttk.Button(btn_row, text="Launch Game", style="Accent.TButton", command=self.on_launch).pack(side="right")

        ttk.Label(main, textvariable=self.status_var, style="Muted.TLabel", wraplength=640).pack(anchor="w")
        self.toggle_fps_entry()

    def browse_exe(self) -> None:
        init_dir = str(Path(self.exe_var.get()).parent) if self.exe_var.get() else str(Path.home())
        path = filedialog.askopenfilename(
            title="Select Game Executable",
            initialdir=init_dir,
            filetypes=[("Executable files", "*.exe"), ("All files", "*.*")],
        )
        if path:
            self.exe_var.set(path)

    def set_preset_fps(self, val: str) -> None:
        self.uncapped_var.set(False)
        self.fps_var.set(val)
        self.toggle_fps_entry()

    def toggle_fps_entry(self) -> None:
        state = "disabled" if self.uncapped_var.get() else "normal"
        self.fps_entry.configure(state=state)

    def collect_cfg(self) -> dict:
        raw_fps = self.fps_var.get().strip()
        try:
            fps_num = max(1, int(raw_fps))
        except ValueError:
            fps_num = 120
        wmode = self.wmode_var.get().strip().lower()
        if wmode not in WINDOW_MODES:
            wmode = "windowed"
        w, h = parse_resolution(self.res_var.get())
        return {
            "game_exe": self.exe_var.get().strip(),
            "uncapped": bool(self.uncapped_var.get()),
            "fps_cap": str(fps_num),
            "window_mode": wmode,
            "resolution": f"{w}x{h}",
            "live_cs": bool(self.live_cs_var.get()),
            "no_buddy_free": bool(self.no_buddy_var.get()),
            "skip_int3": bool(self.skip_int3_var.get()),
            "soft_anim": bool(self.soft_anim_var.get()),
        }

    def install_shortcut(self) -> None:
        save_config(self.collect_cfg())
        desktop_file = install_desktop_entry()
        messagebox.showinfo("Shortcut Installed", f"Created launcher entry:\n{desktop_file}")

    def on_launch(self) -> None:
        cfg = self.collect_cfg()
        save_config(cfg)
        ok, msg = launch_game(cfg)
        self.status_var.set(msg)
        if not ok:
            messagebox.showerror("Launch Error", msg)


def main() -> int:
    if "--install-desktop" in sys.argv[1:]:
        desktop_file = install_desktop_entry()
        print(f"Installed launcher entry: {desktop_file}")
        return 0

    if "--headless" in sys.argv[1:]:
        cfg = load_config()
        ok, msg = launch_game(cfg)
        print(msg)
        return 0 if ok else 1

    root = tk.Tk()
    LauncherGUI(root)
    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
