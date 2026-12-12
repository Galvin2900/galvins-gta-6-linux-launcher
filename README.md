# Galvins GTA 6 Linux Launcher (`scarlett-native`)

A free, open-source Linux-first launcher and RDNA2-to-Vulkan/SPIR-V translation prototype built around Linux desktop workflows on Arch Linux (including KDE Plasma and Hyprland setups) and dedicated GPU hardware.

> **Disclaimer:** Independent work-in-progress launcher and environment prototype. It does not include or distribute game or binary files.

## License
Licensed under **GPL-3.0** (free software). You may use, study, modify, and share this project under the terms of the GNU General Public License v3.0.

## Current Files in the Repo
* `scarlett_launcher.py` — Launcher entry point and workflow orchestration.
* `scarlett_host.cpp` — Core C++ host runtime.
* `scarlett_vk_window.hpp` & `scarlett_shaders_spv.hpp` — Vulkan windowing and SPIR-V shader plumbing.
* `rdna2_lifter.hpp`, `rdna2_to_spirv.hpp`, `rdna2_3d_runtime.hpp` — Experimental RDNA2 instruction lifting, SPIR-V translation, and 3D runtime headers.
* `pe_boot_probe.cpp` & `apply_patch2.py` — PE boot probing and patch helper utilities.
* `imports_dump.txt` — Import symbol dump reference.

## Current Status
* [x] Iterative C++ / Vulkan / RDNA2 lifter prototypes (`scarlett_host`, `rdna2_to_spirv`, `scarlett_vk_window`)
* [x] GitHub repository (`Galvin2900/galvins-gta-6-linux-launcher`) under GPL-3.0
* [ ] Clean build system (`CMakeLists.txt` / `Makefile`) and documented build steps
* [ ] End-to-end runtime integration and Linux testing
