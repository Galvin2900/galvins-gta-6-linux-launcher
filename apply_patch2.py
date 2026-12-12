#!/usr/bin/env python3
import re
import shutil
import sys
from pathlib import Path

BASE = Path.home() / "scarlett-native"
VK_P = BASE / "scarlett_vk_window.hpp"
HOST_P = BASE / "scarlett_host.cpp"

for req in (BASE / "rdna2_lifter.hpp", BASE / "rdna2_3d_runtime.hpp", VK_P, HOST_P):
    if not req.exists():
        sys.exit(f"ERROR: missing {req}")

vk = VK_P.read_text()
host = HOST_P.read_text()

if "rdna2_3d_runtime.hpp" in vk or "rdna2_3d_runtime.hpp" in host:
    sys.exit("Already patched (rdna2_3d_runtime.hpp already included).")

shutil.copy2(VK_P, BASE / "scarlett_vk_window.hpp.bak_s112")
shutil.copy2(HOST_P, BASE / "scarlett_host.cpp.bak_s112")

# --- 1. Patch scarlett_vk_window.hpp ---
# 1a) Include rdna2_3d_runtime.hpp after <vulkan/vulkan.h>
m_vk_inc = re.search(r'#include\s+<vulkan/vulkan\.h>', vk)
assert m_vk_inc, "ERROR: #include <vulkan/vulkan.h> not found in scarlett_vk_window.hpp"
vk = vk[:m_vk_inc.end()] + '\n#include "rdna2_3d_runtime.hpp"' + vk[m_vk_inc.end():]

# 1b) Detect VkPhysicalDevice variable name in the Vulkan thread
m_phys = re.search(r'vkGetPhysicalDeviceMemoryProperties\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*,', vk)
if not m_phys:
    m_phys = re.search(r'vkCreateDevice\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*,', vk)
assert m_phys, "ERROR: could not detect VkPhysicalDevice variable name in scarlett_vk_window.hpp"
phys_var = m_phys.group(1)
print(f"[PATCH2] Detected VkPhysicalDevice var in scarlett_vk_window.hpp: {phys_var}")

# 1c) Flip 3D pass buffer on present
pres_anchor = "    void on_present(uint64_t frame, double fps, uint64_t bb_w, uint32_t bb_h, uint32_t bb_fmt,\n                    const void* bb_va, size_t bb_size) {"
assert pres_anchor in vk, "ERROR: on_present anchor not found in scarlett_vk_window.hpp"
vk = vk.replace(pres_anchor, pres_anchor + "\n        rdna2::g_3d_pass.on_present_flip();", 1)

# 1d) Draw 3D wireframe pass in RenderPass 2 right before pipe_ui
ui_draw_anchor = "                if (ui_vtx_cnt > 0 && pipe_ui != VK_NULL_HANDLE && !(draw_bink && ui_vtx_cnt <= 120)) {"
assert ui_draw_anchor in vk, "ERROR: pipe_ui draw anchor not found in scarlett_vk_window.hpp"
vk_3d_call = f"                rdna2::g_3d_pass.ensure_and_draw(dev, {phys_var}, rp_sc, cmd, extent);\n"
vk = vk.replace(ui_draw_anchor, vk_3d_call + ui_draw_anchor, 1)

# --- 2. Patch scarlett_host.cpp ---
# 2a) Include rdna2_3d_runtime.hpp right after scarlett_vk_window.hpp
inc_anchor = '#include "scarlett_vk_window.hpp"'
assert inc_anchor in host, 'ERROR: #include "scarlett_vk_window.hpp" not found in scarlett_host.cpp'
host = host.replace(inc_anchor, inc_anchor + '\n#include "rdna2_3d_runtime.hpp"', 1)

# 2b) Guard RVA 0x469594 (DwdStore invalid RAX -> skip branch at 0x4696a4)
dsp_anchor = """        uc->uc_mcontext.gregs[REG_RIP] = static_cast<greg_t>(base_chk + 0x4e5afecULL);
        return;
    }"""
dwd_guard = dsp_anchor + """
    if (sig == SIGSEGV && base_chk && rip == base_chk + 0x469594ULL) {
        static std::atomic<uint64_t> s_dwd_skips{0};
        uint64_t n = s_dwd_skips.fetch_add(1) + 1;
        if (n <= 8 || (n % 500) == 0) {
            std::fprintf(stderr, "[DWD-GUARD #%lu] RVA=0x469594 bad RAX=0x%lx -> skip 0x4696a4\\n",
                         n, static_cast<unsigned long>(uc->uc_mcontext.gregs[REG_RAX]));
            std::fflush(stderr);
        }
        uc->uc_mcontext.gregs[REG_RIP] = static_cast<greg_t>(base_chk + 0x4696a4ULL);
        return;
    }"""
assert dsp_anchor in host, "ERROR: DSP-GUARD anchor not found in scarlett_host.cpp"
host = host.replace(dsp_anchor, dwd_guard, 1)

# 2c) Hook indexed 3D mesh capture right where why=vb_stride is skipped
m_skip = re.search(
    r'([ \t]*)(if\s*\([^\n]*vb_stride[^\n]*\)\s*\{[^}]*?why=vb_stride[^}]*?\})',
    host, re.DOTALL
)
if m_skip:
    block = m_skip.group(0)
    # Detect local variable names around [UI-SIG] / vb_stride
    ctx = host[max(0, m_skip.start() - 2500):m_skip.end()]
    ib_var   = "ib_va"     if "ib_va"     in ctx else None
    vb_var   = "vb_va"     if "vb_va"     in ctx else None
    cbv_var  = "cbv_va"    if "cbv_va"    in ctx else "0ULL"
    pso_var  = "cur_pso"   if "cur_pso"   in ctx else "0ULL"
    idx_var  = next((v for v in ("idx_cnt", "index_count", "num_indices", "icnt") if re.search(rf'\b{v}\b', ctx)), None)
    sidx_var = next((v for v in ("start_idx", "start_index", "first_idx") if re.search(rf'\b{v}\b', ctx)), "0u")
    if ib_var and vb_var and idx_var:
        hook_3d = (
            f"\n{m_skip.group(1)}    rdna2::g_3d_pass.record_indexed_mesh("
            f"{pso_var}, {ib_var}, {vb_var}, vb_stride, {idx_var}, {sidx_var}, {cbv_var}, is_page_mapped);"
        )
        # Insert right after the opening brace of the vb_stride skip block
        brace_pos = block.find("{")
        new_block = block[:brace_pos + 1] + hook_3d + block[brace_pos + 1:]
        host = host[:m_skip.start()] + new_block + host[m_skip.end():]
        print(f"[PATCH2] Hooked 3D wireframe capture at vb_stride ({pso_var}, {ib_var}, {vb_var}, {idx_var})")
    else:
        print(f"[PATCH2] WARN: found vb_stride skip block, but missing vars (ib={ib_var}, vb={vb_var}, idx={idx_var}). Paste lines around 'why=vb_stride' to hook.")
else:
    print("[PATCH2] WARN: 'why=vb_stride' block not matched automatically — paste grep -n -C 15 'why=vb_stride' scarlett_host.cpp")

# 2d) Hook live RDNA2 shader dumper right where [3D-DI # or [3D-DM # logs PSOs
m_dm = re.search(r'std::fprintf\(stderr,\s*"\[3D-DM #[^\n]+\n[^\n]+\n', host)
if m_dm:
    ctx = host[max(0, m_dm.start() - 1200):m_dm.end()]
    m_pso_obj = re.search(r'(\w+)->ps_va\b', ctx) or re.search(r'(\w+)->vs_va\b', ctx)
    if m_pso_obj:
        po = m_pso_obj.group(1)
        dump_call = (
            f"    if ({po} && {po}->kind == 2) {{\n"
            f"        if ({po}->vs_va && {po}->vs_sz) rdna2::dump_shader_once({po}->id, \"VS\", reinterpret_cast<const void*>({po}->vs_va), {po}->vs_sz, is_page_mapped);\n"
            f"        if ({po}->ps_va && {po}->ps_sz) rdna2::dump_shader_once({po}->id, \"PS\", reinterpret_cast<const void*>({po}->ps_va), {po}->ps_sz, is_page_mapped);\n"
            f"    }}\n"
        )
        host = host[:m_dm.start()] + dump_call + host[m_dm.start():]
        print(f"[PATCH2] Hooked RDNA2 shader dumper at [3D-DM] using {po}")

VK_P.write_text(vk)
HOST_P.write_text(host)
print("OK: Patch 2 written (backups -> *.bak_s112)")
