# Galvins GTA 6 Native Linux Launcher (`scarlett-native`)

A **native Linux** GUI launcher and RDNA2-to-Vulkan/SPIR-V host runtime prototype—built to run directly on Linux with **no Wine, no Proton, and no DXVK/VKD3D compatibility layers**.

> **Disclaimer:** Independent work-in-progress native Linux launcher and runtime prototype. It does not include or distribute game or binary files.

## Why Native Linux (No Wine / No Proton)?
* **Direct Linux Execution:** Launches and hosts the target environment natively through `scarlett_host` (C++20 + native Linux SDL2 & Vulkan) rather than wrapping calls through Wine or Proton prefixes.
* **Direct RDNA2 -> Vulkan/SPIR-V Pipeline:** Translates RDNA2 shader and command workloads directly to native Linux Vulkan and SPIR-V (`rdna2_lifter.hpp`, `rdna2_to_spirv.hpp`, `scarlett_vk_window.hpp`).
* **Zero Prefix Overhead:** No Wine prefixes, Winetricks dependencies, or Proton compatibility layer setup required.

## License
Licensed under **GPL-3.0** (free software). You may use, study, modify, and share this project under the terms of the GNU General Public License v3.0.

## Features (`scarlett_launcher.py`)
* **Native Linux GUI & Desktop Integration:** Double-clickable Python/Tkinter launcher (`scarlett_launcher.py`) with `--install-desktop` support to register a native application menu and desktop shortcut.
* **Executable Picker & Persistent Config:** `.exe` file selector saved to `~/.config/scarlett-native/launcher.json`.
* **Display & Framerate Controls:** Windowed, fullscreen, and borderless modes, custom resolutions, uncapped FPS (`SCARLETT_FPS=0`), and FPS cap presets.
* **Native Runtime Toggles:** Direct control over `SCARLETT_LIVE_CS`, `SCARLETT_NO_BUDDY_FREE`, `SCARLETT_SKIP_INT3`, and `SCARLETT_SOFT_ANIM`.

## Repository Files
* `scarlett_launcher.py` — **Galvins GTA 6 Linux Launcher** native GUI, config manager, and desktop shortcut installer.
* `scarlett_host.cpp` — Native Linux C++20 host runtime (`-lSDL2 -lvulkan -lz -ldl`).
* `scarlett_vk_window.hpp` & `scarlett_shaders_spv.hpp` — Native Linux Vulkan windowing and SPIR-V shader plumbing.
* `rdna2_lifter.hpp`, `rdna2_to_spirv.hpp`, `rdna2_3d_runtime.hpp` — RDNA2 instruction lifting, SPIR-V translation, and 3D runtime headers.
* `pe_boot_probe.cpp` & `apply_patch2.py` — PE boot probing and patch helper utilities.
* `imports_dump.txt` — Import symbol dump reference.

## Current Status
* [x] Native Linux C++ / Vulkan / RDNA2 lifter runtime (`scarlett_host`, `rdna2_to_spirv`, `scarlett_vk_window`) — zero Wine/Proton dependency
* [x] **Galvins GTA 6 Linux Launcher** native GUI (`scarlett_launcher.py`) with display, FPS, flag toggles, and desktop entry install
* [x] Public GPL-3.0 repository (`Galvin2900/galvins-gta-6-linux-launcher`)
* [ ] Clean build system (`CMakeLists.txt` / `Makefile`) and documented build steps
