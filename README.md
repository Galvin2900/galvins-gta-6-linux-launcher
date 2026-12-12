# Galvins GTA 6 Launcher (`scarlett-native`)

A free, open-source Linux-first GUI launcher and RDNA2-to-Vulkan/SPIR-V translation prototype built around Linux desktop workflows on Arch Linux and dedicated GPU hardware.

> **Disclaimer:** Independent work-in-progress launcher and environment prototype. It does not include or distribute game or binary files.

## License
Licensed under **GPL-3.0** (free software). You may use, study, modify, and share this project under the terms of the GNU General Public License v3.0.

## What's New: Galvins GTA 6 Launcher (`scarlett_launcher.py`)
* **Clickable Linux GUI & Desktop Entry:** Double-clickable Tkinter interface with a dark `clam` theme, unclipped layout, and `--install-desktop` support to create application menu and desktop shortcuts (`scarlett-native-launcher.desktop`).
* **Game Executable & Persistent Config:** `.exe` file picker saving user settings to `~/.config/scarlett-native/launcher.json`.
* **Display & Framerate Controls:** Window mode selection (`windowed`, `fullscreen`, `borderless`), resolution presets or custom `WxH`, uncapped framerate support (`SCARLETT_FPS=0`), and FPS cap presets.
* **Vulkan Window & Runtime Wiring:** Environment variable hooks for display and runtime behavior (`SCARLETT_WIDTH`, `SCARLETT_HEIGHT`, `SCARLETT_WINDOW_MODE`, `SCARLETT_FULLSCREEN`, `SCARLETT_BORDERLESS`, `SCARLETT_LIVE_CS`, `SCARLETT_NO_BUDDY_FREE`, `SCARLETT_SKIP_INT3`, `SCARLETT_SOFT_ANIM`) paired with `scarlett_vk_window.hpp` and `scarlett_host` builds.

## Repository Files
* `scarlett_launcher.py` — **Galvins GTA 6 Launcher** GUI, config manager, and desktop shortcut installer.
* `scarlett_host.cpp` — Core C++ host runtime.
* `scarlett_vk_window.hpp` & `scarlett_shaders_spv.hpp` — Vulkan windowing, display/window mode handling, and SPIR-V shader plumbing.
* `rdna2_lifter.hpp`, `rdna2_to_spirv.hpp`, `rdna2_3d_runtime.hpp` — Experimental RDNA2 instruction lifting, SPIR-V translation, and 3D runtime headers.
* `pe_boot_probe.cpp` & `apply_patch2.py` — PE boot probing and patch helper utilities.
* `imports_dump.txt` — Import symbol dump reference.

## Current Status
* [x] Iterative C++ / Vulkan / RDNA2 lifter prototypes (`scarlett_host`, `rdna2_to_spirv`, `scarlett_vk_window`)
* [x] **Galvins GTA 6 Launcher** GUI (`scarlett_launcher.py`) with display, FPS, flag toggles, and desktop entry install
* [x] Public GPL-3.0 repository (`Galvin2900/galvins-gta-6-linux-launcher`)
* [ ] Clean build system (`CMakeLists.txt` / `Makefile`) and documented build steps
