#pragma once
// Vulkan 1.3 Depth-Sorted Solid+Edge 3D Pass + Live RDNA2->SPIR-V GPU Pipeline Compiler

#include "rdna2_to_spirv.hpp"
#include <vulkan/vulkan.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <sys/stat.h>
#include <sys/uio.h>
#include <unistd.h>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace rdna2 {

struct Vtx3D {
    float x, y, z;
    float r, g, b, a;
};
static_assert(sizeof(Vtx3D) == 28, "Vtx3D must match emit_basic_3d_vs_spv() stride");

struct Tri3D {
    Vtx3D v[3];
    float sort_z;
};

struct PendingSpvPipe {
    uint64_t pso_id = 0;
    bool     is_cs  = false;
    uint32_t fallback_ops = 0;
    std::vector<uint32_t> spv;
};

struct CompiledVkPipe {
    VkPipelineLayout layout = VK_NULL_HANDLE;
    VkPipeline       pipe   = VK_NULL_HANDLE;
    bool             is_cs  = false;
    uint32_t         fallback_ops = 0;
};

struct AddrMapEntry {
    uint64_t guest_va;
    uint64_t size;
    uint64_t gpu_bda;
    uint64_t pad;
};

struct ImportedHostArena {
    uint64_t guest_va = 0;
    uint64_t size     = 0;
    VkBuffer       buf = VK_NULL_HANDLE;
    VkDeviceMemory mem = VK_NULL_HANDLE;
    VkDeviceAddress bda = 0;
};

struct QueuedCsDispatch {
    uint64_t pso_id = 0;
    uint32_t gx = 1, gy = 1, gz = 1;
    uint32_t pc16[16] = {};
};

struct QueuedVsDraw {
    uint64_t pso_id   = 0;
    uint64_t vb_va    = 0;
    uint64_t tbl_va   = 0;
    uint32_t stride   = 0;
    uint32_t inst     = 1;
    int32_t  base_vtx = 0;
    std::vector<uint32_t> indices;
};

struct QueuedInstDraw {
    uint64_t pso_id     = 0;
    uint64_t tbl_va     = 0;
    uint64_t cbv_va     = 0;
    uint64_t global_va  = 0;
    uint32_t pm4[16]    = {};
    bool     has_pm4    = false;
    uint32_t vtx        = 0;
    uint32_t inst       = 1;
    uint32_t start_vtx  = 0;
    uint32_t start_inst = 0;
};

inline std::mutex g_spv_q_mtx;
inline std::vector<PendingSpvPipe> g_spv_pending;

inline bool safe_read_mem(uintptr_t addr, void* dst, size_t len) {
    if (addr < 0x10000ULL || (addr >> 47) != 0 || len == 0) return false;
    struct iovec local{dst, len};
    struct iovec remote{reinterpret_cast<void*>(addr), len};
    ssize_t n = process_vm_readv(getpid(), &local, 1, &remote, 1, 0);
    return n == static_cast<ssize_t>(len);
}

inline float fp16_to_f32(uint16_t h) {
    uint32_t sign = (static_cast<uint32_t>(h & 0x8000u)) << 16;
    uint32_t exp  = (h >> 10) & 0x1Fu;
    uint32_t mant = h & 0x3FFu;
    uint32_t bits = 0;
    if (exp == 0) {
        if (mant == 0) {
            bits = sign;
        } else {
            exp = 127u - 14u;
            while ((mant & 0x400u) == 0u) { mant <<= 1; --exp; }
            mant &= 0x3FFu;
            bits = sign | (exp << 23) | (mant << 13);
        }
    } else if (exp == 31u) {
        bits = sign | 0x7F800000u | (mant << 13);
    } else {
        bits = sign | ((exp + 112u) << 23) | (mant << 13);
    }
    float out = 0.0f;
    std::memcpy(&out, &bits, 4);
    return out;
}

inline void pso_to_color(uint64_t pso_id, float out[4]) {
    uint32_t h = static_cast<uint32_t>((pso_id * 2654435761ULL) >> 8);
    out[0] = 0.35f + 0.55f * ((h & 0xFFu) / 255.0f);
    out[1] = 0.35f + 0.55f * (((h >> 8) & 0xFFu) / 255.0f);
    out[2] = 0.35f + 0.55f * (((h >> 16) & 0xFFu) / 255.0f);
    out[3] = 0.94f;
}

inline void dump_shader_once(uint64_t pso_id, const char* stage,
                             const void* code_ptr, uint32_t size_bytes,
                             bool (*)(uintptr_t) = nullptr) {
    if (!code_ptr || size_bytes < 16 || size_bytes > (4u << 20)) return;
    uintptr_t va = reinterpret_cast<uintptr_t>(code_ptr);
    if (va < 0x10000ULL || (va >> 47) != 0) return;

    std::vector<uint8_t> safe_buf(size_bytes);
    if (!safe_read_mem(va, safe_buf.data(), size_bytes)) return;
    code_ptr = safe_buf.data();

    static std::mutex s_mtx;
    static std::unordered_set<uint64_t> s_seen;
    static uint32_t s_dumped = 0;
    uint64_t key = (pso_id << 8) ^ static_cast<uint64_t>(stage[0]) ^ (static_cast<uint64_t>(size_bytes) << 32);
    {
        std::lock_guard<std::mutex> lk(s_mtx);
        if (!s_seen.insert(key).second) return;
        if (s_dumped >= 512) return;
        ++s_dumped;
    }

    mkdir("/tmp/scarlett_shaders", 0755);
    ShaderAnalysis st{};
    auto insts = decode_stream(reinterpret_cast<const uint32_t*>(code_ptr), size_bytes / 4u, &st);

    char bpath[160], tpath[160];
    std::snprintf(bpath, sizeof(bpath), "/tmp/scarlett_shaders/pso_%lu_%s.bin", pso_id, stage);
    std::snprintf(tpath, sizeof(tpath), "/tmp/scarlett_shaders/pso_%lu_%s.txt", pso_id, stage);
    if (FILE* fb = std::fopen(bpath, "wb")) {
        std::fwrite(code_ptr, 1, size_bytes, fb);
        std::fclose(fb);
    }
    if (FILE* ft = std::fopen(tpath, "w")) {
        std::fprintf(ft, "PSO #%lu stage=%s bytes=%u insts=%u unk=%u smem=%u buf=%u img=%u flat=%u ds=%u exp=%u exp_mask=0x%x sgpr=%u vgpr=%u endpgm=%d\n",
                     pso_id, stage, size_bytes, st.total_insts, st.unknown_insts,
                     st.smem_loads, st.buf_ops, st.img_ops, st.flat_ops, st.ds_ops,
                     st.exp_ops, st.exp_targets_mask, st.max_sgpr, st.max_vgpr, st.has_endpgm ? 1 : 0);
        for (const auto& ins : insts) {
            std::fprintf(ft, "  +0x%04x %-6s op=0x%03x (%u dw) w0=%08x",
                         ins.offset_bytes, enc_name(ins.enc), ins.op, ins.size_dwords, ins.w[0]);
            if (ins.size_dwords >= 2) std::fprintf(ft, " w1=%08x", ins.w[1]);
            if (ins.has_literal)      std::fprintf(ft, " lit=0x%08x", ins.literal);
            std::fputc('\n', ft);
        }
        std::fclose(ft);
    }
    if (stage[0] == 'V' || stage[0] == 'C') {
        bool is_cs = (stage[0] == 'C');
        auto lr = lift_rdna2_to_spirv(reinterpret_cast<const uint32_t*>(code_ptr), size_bytes / 4u, is_cs);
        if (lr.ok && !lr.spirv.empty()) {
            char spath[160];
            std::snprintf(spath, sizeof(spath), "/tmp/scarlett_shaders/pso_%lu_%s.spv", pso_id, stage);
            if (FILE* fs = std::fopen(spath, "wb")) {
                std::fwrite(lr.spirv.data(), 4, lr.spirv.size(), fs);
                std::fclose(fs);
            }
            {
                std::lock_guard<std::mutex> lk(g_spv_q_mtx);
                if (g_spv_pending.size() < 2048) {
                    static const bool s_want_cs = (std::getenv("SCARLETT_LIVE_CS") && std::getenv("SCARLETT_LIVE_CS")[0] == '1');
                    static const bool s_want_vs = !(std::getenv("SCARLETT_RAW_VS") && std::getenv("SCARLETT_RAW_VS")[0] == '0');
                if ((is_cs && s_want_cs && lr.fallback_ops <= 8u) || (!is_cs && s_want_vs && lr.has_pos_exp)) g_spv_pending.push_back({pso_id, is_cs, lr.fallback_ops, std::move(lr.spirv)});
                }
            }
        }
        if (s_dumped <= 48 || (s_dumped % 16) == 0) {
            std::fprintf(stderr, "[RDNA2-SPV] pso=#%lu %s %uB -> lifted=%u/%u(fb=%u) pos=%d\n",
                         pso_id, stage, size_bytes, lr.lifted_insts, lr.total_insts, lr.fallback_ops,
                         lr.has_pos_exp ? 1 : 0);
            std::fflush(stderr);
        }
    }
}

inline bool scan_pso_blob_for_rdna2(uint64_t pso_id, const char* stage,
                                    const void* blob, size_t max_bytes,
                                    bool (*)(uintptr_t)) {
    if (!blob || max_bytes < 16 || max_bytes > 4096) return false;
    uintptr_t bva = reinterpret_cast<uintptr_t>(blob);
    std::vector<uint64_t> q(max_bytes / 8u, 0);
    if (!safe_read_mem(bva, q.data(), q.size() * 8u)) return false;

    for (size_t i = 0; i < q.size(); ++i) {
        uint64_t p = q[i];
        if (p < 0x100000000ULL || (p >> 47) != 0 || (p & 3ULL) != 0) continue;
        uint32_t hdr[12] = {};
        if (!safe_read_mem(p, hdr, sizeof(hdr))) continue;
        bool has_hdr = ((hdr[0] & 0xFFFF0000u) == 0xD5800000u && hdr[6] == 0xD5800000u && hdr[8] == 0x00000AC0u);
        if (!has_hdr) continue;

        uint32_t sz = 0;
        if (i + 1 < q.size() && q[i + 1] >= 64 && q[i + 1] <= (1u << 20) && (q[i + 1] & 3ULL) == 0) {
            sz = static_cast<uint32_t>(q[i + 1]);
        } else {
            uint32_t chunk[256];
            for (uint32_t off = 0; off < 65536u; off += sizeof(chunk)) {
                if (!safe_read_mem(p + off, chunk, sizeof(chunk))) break;
                for (uint32_t k = (off == 0 ? 9u : 0u); k < 256u; ++k) {
                    if (chunk[k] == 0xBF810000u) { sz = off + (k + 1u) * 4u; break; }
                }
                if (sz) break;
            }
        }
        if (sz >= 64) {
            dump_shader_once(pso_id, stage, reinterpret_cast<const void*>(p), sz, nullptr);
            return true;
        }
    }
    return false;
}

// Scan CreatePSOX_5 args at creation time (before stack descriptors expire) for REAL Mesh/Amp shaders
inline void scan_mesh_pso_create(uint64_t pso_id, const void* a1, const void* a2, const void* a3) {
    static std::atomic<uint32_t> s_ms_dumped{0};
    if (s_ms_dumped.load() >= 24u) return;

    auto try_code_ptr = [&](uint64_t p, uint64_t maybe_sz) -> bool {
        if (p < 0x100000000ULL || (p >> 47) != 0 || (p & 3ULL) != 0) return false;
        uint32_t hdr[12] = {};
        if (!safe_read_mem(p, hdr, sizeof(hdr))) return false;
        if ((hdr[0] & 0xFFFF0000u) != 0xD5800000u || hdr[6] != 0xD5800000u || hdr[8] != 0x00000AC0u) return false;

        uint32_t sz = 0;
        if (maybe_sz >= 64 && maybe_sz <= (1u << 20) && (maybe_sz & 3ULL) == 0) {
            sz = static_cast<uint32_t>(maybe_sz);
        } else {
            uint32_t chunk[256];
            for (uint32_t off = 0; off < 65536u; off += sizeof(chunk)) {
                if (!safe_read_mem(p + off, chunk, sizeof(chunk))) break;
                for (uint32_t k = (off == 0 ? 9u : 0u); k < 256u; ++k) {
                    if (chunk[k] == 0xBF810000u) { sz = off + (k + 1u) * 4u; break; }
                }
                if (sz) break;
            }
        }
        if (sz < 64) return false;
        std::vector<uint32_t> bin(sz / 4u);
        if (!safe_read_mem(p, bin.data(), sz)) return false;
        ShaderAnalysis st{};
        auto insts = decode_stream(bin.data(), bin.size(), &st);
        bool has_vintrp = false;
        for (const auto& ins : insts) if (ins.enc == Encoding::VINTRP) { has_vintrp = true; break; }
        // Filter out Pixel Shaders (VINTRP or MRT0..7 exports)
        if (has_vintrp || (st.exp_targets_mask & 0xFFu) != 0u) return false;

        uint32_t dn = s_ms_dumped.fetch_add(1) + 1;
        if (dn <= 24u) {
            dump_shader_once(pso_id, "MS_REAL", reinterpret_cast<const void*>(p), sz, nullptr);
            std::fprintf(stderr, "[RDNA2-MS-REAL #%u] pso=#%lu ptr=0x%lx sz=%uB insts=%u smem=%u buf=%u ds=%u exp=%u(mask=0x%x)\n",
                         dn, pso_id, p, sz, st.total_insts, st.smem_loads, st.buf_ops, st.ds_ops, st.exp_ops, st.exp_targets_mask);
            std::fflush(stderr);
        }
        return true;
    };

    auto scan_buf = [&](const void* ptr, int depth) -> bool {
        if (!ptr) return false;
        uintptr_t va = reinterpret_cast<uintptr_t>(ptr);
        uint64_t q[64] = {};
        if (!safe_read_mem(va, q, sizeof(q))) return false;
        for (int i = 0; i < 64; ++i) {
            if (try_code_ptr(q[i], (i + 1 < 64) ? q[i + 1] : 0ULL)) return true;
        }
        if (depth > 0) {
            for (int i = 0; i < 32; ++i) {
                uint64_t sub = q[i];
                if (sub < 0x100000000ULL || (sub >> 47) != 0 || (sub & 7ULL) != 0) continue;
                uint64_t sq[32] = {};
                if (!safe_read_mem(sub, sq, sizeof(sq))) continue;
                for (int j = 0; j < 32; ++j) {
                    if (try_code_ptr(sq[j], (j + 1 < 32) ? sq[j + 1] : 0ULL)) return true;
                }
            }
        }
        return false;
    };

    if (!scan_buf(a2, 1)) {
        if (!scan_buf(a3, 1)) scan_buf(a1, 0);
    }
}

class Scarlett3DPass {
public:
    static constexpr uint32_t kMaxTris      = 65536;
    static constexpr uint32_t kMaxSolidVtx  = kMaxTris * 3u;
    static constexpr uint32_t kMaxEdgeVtx   = kMaxTris * 6u;

    void register_host_region(uint64_t va, uint64_t sz) {
        if (!va || sz < 4096 || (va & 0xFFFull) || (sz & 0xFFFull)) return;
        // Import 0x2d GPU descriptor/indirect/ring arenas + large 0x2c VB/IB heaps (>= 4 MB)
        bool ok_2d = (va >= 0x2d00000000ULL && va < 0x2d27fa0000ULL && sz <= (128ULL << 20));
        bool ok_2c = (va >= 0x2c40000000ULL && va < 0x2d00000000ULL && sz >= (4ULL << 20) && sz <= (256ULL << 20));
        if (!ok_2d && !ok_2c) return;
        std::lock_guard<std::mutex> lk(cs_mtx_);
        for (const auto& r : pending_regs_) if (r.first == va && r.second == sz) return;
        pending_regs_.push_back({va, sz});
    }

    void unregister_host_region(uint64_t va, uint64_t sz) {
        if (!va || sz == 0) return;
        std::lock_guard<std::mutex> lk(cs_mtx_);
        pending_unregs_.push_back({va, sz});
    }

    void ensure_va_imported(uint64_t va) {
        // Patch 37: aligned 4MB non-overlapping BDA import deduplicated against arenas_ & covered_ranges_
        if (va < 0x2000000000ULL || va >= 0x2e00000000ULL) return;
        {
            std::lock_guard<std::mutex> lk(cs_mtx_);
            for (const auto& a : arenas_) {
                if (va >= a.guest_va && va < a.guest_va + a.size) return;
            }
            for (const auto& c : covered_ranges_) {
                if (va >= c.first && va < c.second) return;
            }
            if (covered_ranges_.size() >= 512u) return;
        }
        FILE* f = std::fopen("/proc/self/maps", "r");
        if (!f) return;
        char line[320];
        uint64_t ws = 0, we = 0;
        while (std::fgets(line, sizeof(line), f)) {
            uint64_t s = 0, e = 0;
            char perms[8] = {};
            if (std::sscanf(line, "%lx-%lx %4s", &s, &e, perms) == 3) {
                if (va >= s && va < e) {
                    if (perms[0] == 'r') {
                        constexpr uint64_t kWin = 4ULL << 20;
                        ws = s; we = e;
                        if (we - ws > kWin) {
                            uint64_t b0 = va & ~(kWin - 1ULL);
                            ws = std::max(s, b0) & ~0xFFFULL;
                            we = std::min(e, b0 + kWin) & ~0xFFFULL;
                        }
                    }
                    break;
                }
            }
        }
        std::fclose(f);
        std::lock_guard<std::mutex> lk(cs_mtx_);
        for (const auto& a : arenas_) {
            if (va >= a.guest_va && va < a.guest_va + a.size) return;
            if (ws < a.guest_va + a.size && we > a.guest_va) {
                if (va < a.guest_va) we = std::min(we, a.guest_va);
                else                 ws = std::max(ws, a.guest_va + a.size);
            }
        }
        for (const auto& c : covered_ranges_) {
            if (va >= c.first && va < c.second) return;
            if (ws < c.second && we > c.first) {
                if (va < c.first) we = std::min(we, c.first);
                else              ws = std::max(ws, c.second);
            }
        }
        ws &= ~0xFFFULL; we &= ~0xFFFULL;
        if (we > ws && (we - ws) >= 4096ULL) {
            covered_ranges_.push_back({ws, we});
            pending_regs_.push_back({ws, we - ws});
        } else {
            uint64_t p0 = va & ~0xFFFFULL;
            covered_ranges_.push_back({p0, p0 + 0x10000ULL});
        }
    }

    void import_tbl_descriptors(uint64_t tbl_va) {
        if (tbl_va < 0x2000000000ULL || tbl_va >= 0x2e00000000ULL) return;
        ensure_va_imported(tbl_va);
        auto scan_block = [&](uint64_t base, uint32_t dwords) {
            uint32_t d[128] = {};
            uint32_t n = std::min(dwords, 128u);
            if (!safe_read_mem(base, d, n * 4u)) return;
            for (uint32_t i = 0; i + 3u < n; i += 4u) {
                uint64_t ptr = static_cast<uint64_t>(d[i]) | (static_cast<uint64_t>(d[i + 1] & 0xFFFFu) << 32);
                if (ptr >= 0x2000000000ULL && ptr < 0x2e00000000ULL) ensure_va_imported(ptr);
            }
        };
        scan_block(tbl_va, 128u);
        scan_block(tbl_va + 0x1780ULL, 32u);
    }

    void queue_inst_draw(uint64_t pso_id, uint64_t tbl_va, uint64_t cbv_va,
                         uint32_t vtx, uint32_t inst, uint32_t start_vtx, uint32_t start_inst,
                         uint64_t global_va = 0, const uint32_t* pm4_16 = nullptr) {
        if (!pso_id || !tbl_va || vtx < 3) return;
        bool vs_ready = false;
        {
            std::lock_guard<std::mutex> clk(cs_mtx_);
            vs_ready = (ready_vs_ids_.count(pso_id) != 0);
        }
        if (!vs_ready) return;
        import_tbl_descriptors(tbl_va);
        if (cbv_va && cbv_va != tbl_va) import_tbl_descriptors(cbv_va);
        if (global_va && global_va != tbl_va && global_va != cbv_va) import_tbl_descriptors(global_va);
        if (pm4_16) {
            uint64_t vbuf = static_cast<uint64_t>(pm4_16[8]) | (static_cast<uint64_t>(pm4_16[9] & 0xFFFFu) << 32);
            if (vbuf >= 0x2000000000ULL && vbuf < 0x2e00000000ULL) ensure_va_imported(vbuf);
        }
        std::lock_guard<std::mutex> lk(mtx_);
        if (staging_inst_draws_.size() >= 512u) return;
        QueuedInstDraw q{};
        q.pso_id = pso_id; q.tbl_va = tbl_va; q.cbv_va = cbv_va; q.global_va = global_va;
        q.vtx = std::min(vtx, 131072u);
        q.inst = std::max(1u, std::min(inst, 2048u));
        q.start_vtx = start_vtx; q.start_inst = start_inst;
        if (pm4_16) { std::memcpy(q.pm4, pm4_16, 64); q.has_pm4 = true; }
        staging_inst_draws_.push_back(q);
    }

    bool is_cs_executable(uint64_t pso_id) {
        std::lock_guard<std::mutex> lk(cs_mtx_);
        return ready_cs_ids_.count(pso_id) != 0;
    }

    void queue_cs_dispatch(uint64_t pso_id, uint32_t gx, uint32_t gy, uint32_t gz, const uint32_t pc16[16]) {
        if (!pso_id || gx == 0 || gy == 0 || gz == 0) return;
        std::lock_guard<std::mutex> lk(cs_mtx_);
        if (cs_queue_.size() >= 256) return;
        QueuedCsDispatch q{};
        q.pso_id = pso_id;
        q.gx = std::min(gx, 256u);
        q.gy = std::min(gy, 256u);
        q.gz = std::min(gz, 64u);
        std::memcpy(q.pc16, pc16, 64);
        cs_queue_.push_back(q);
    }

    void flush_compute_dispatches(VkDevice dev, VkPhysicalDevice phys, VkCommandBuffer cmd) {
        static const bool s_live_cs = (std::getenv("SCARLETT_LIVE_CS") && std::getenv("SCARLETT_LIVE_CS")[0] == '1');
        if (!dev || !phys || !cmd) return;
        if (!cs_mem_init_ && !cs_mem_failed_) init_cs_host_mem(dev, phys);
        if (!cs_mem_init_) return;

        // 1. Sync pending XMem arena registrations/unregistrations into zero-copy Vulkan BDA table
        std::vector<std::pair<uint64_t, uint64_t>> regs, unregs;
        std::vector<QueuedCsDispatch> jobs;
        {
            std::lock_guard<std::mutex> lk(cs_mtx_);
            regs.swap(pending_regs_);
            unregs.swap(pending_unregs_);
            jobs.swap(cs_queue_);
        }
        bool tbl_dirty = false;
        if (!unregs.empty()) {
            for (const auto& u : unregs) {
                uint64_t u0 = u.first, u1 = u.first + u.second;
                for (auto it = arenas_.begin(); it != arenas_.end(); ) {
                    uint64_t a0 = it->guest_va, a1 = it->guest_va + it->size;
                    if (a0 < u1 && a1 > u0) {
                        tbl_dirty = true;
                        // Remove from active table (keep VkBuffer alive for in-flight frame safety)
                        retired_arenas_.push_back(*it);
                        it = arenas_.erase(it);
                    } else {
                        ++it;
                    }
                }
            }
        }
        for (const auto& r : regs) {
            if (arenas_.size() >= 256 || imported_bytes_ + r.second > (2048ULL << 20)) continue;
            bool dup = false;
            for (const auto& a : arenas_) {
                if (r.first < a.guest_va + a.size && (r.first + r.second) > a.guest_va) { dup = true; break; }
            }
            if (dup) continue;
            ImportedHostArena ar{};
            ar.guest_va = r.first;
            ar.size = r.second;
            if (import_host_arena(dev, reinterpret_cast<void*>(r.first), r.second, ar.buf, ar.mem, ar.bda)) {
                imported_bytes_ += r.second;
                arenas_.push_back(ar);
                {
                    std::lock_guard<std::mutex> clk(cs_mtx_);
                    covered_ranges_.push_back({ar.guest_va, ar.guest_va + ar.size});
                }
                tbl_dirty = true;
                std::fprintf(stderr, "[VK-HOST-MEM] Zero-copy arena #%zu: guest_va=0x%lx sz=%.1fMB -> gpu_bda=0x%lx\n",
                             arenas_.size(), ar.guest_va, ar.size / (1024.0 * 1024.0), static_cast<unsigned long>(ar.bda));
                std::fflush(stderr);
            } else {
                std::fprintf(stderr, "[VK-HOST-MEM] Import skipped for va=0x%lx sz=%lu\n", r.first, r.second);
                std::fflush(stderr);
            }
        }
        if (tbl_dirty && tbl_ptr_) {
            tbl_ptr_[0] = { 0x2f00000000ULL, 65536ULL, static_cast<uint64_t>(vdesc_bda_), 0ULL };
            for (size_t i = 0; i < arenas_.size() && i < 1023u; ++i) {
                tbl_ptr_[i + 1u] = { arenas_[i].guest_va, arenas_[i].size, static_cast<uint64_t>(arenas_[i].bda), 0ULL };
            }
            active_arena_cnt_ = 1u + static_cast<uint32_t>(std::min<size_t>(arenas_.size(), 1023u));
        }

        if (!s_live_cs || jobs.empty() || active_arena_cnt_ == 0) return;

        uint32_t ran = 0;
        for (const auto& j : jobs) {
            uint64_t key = (j.pso_id << 1) | 1ULL;
            auto it = compiled_pipes_.find(key);
            if (it == compiled_pipes_.end() || !it->second.is_cs || it->second.fallback_ops > 8u) continue;
            uint32_t pc[32] = {};
            std::memcpy(pc, j.pc16, 64);
            pc[24] = static_cast<uint32_t>(tbl_bda_ & 0xFFFFFFFFULL);
            pc[25] = static_cast<uint32_t>(tbl_bda_ >> 32);
            pc[26] = static_cast<uint32_t>(scr_bda_ & 0xFFFFFFFFULL);
            pc[27] = static_cast<uint32_t>(scr_bda_ >> 32);
            pc[28] = active_arena_cnt_;
            pc[29] = 0x2du;
            vkCmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, it->second.pipe);
            vkCmdPushConstants(cmd, it->second.layout, VK_SHADER_STAGE_COMPUTE_BIT, 0, 128, pc);
            vkCmdDispatch(cmd, j.gx, j.gy, j.gz);
            ++ran;
        }
        if (ran > 0) {
            VkMemoryBarrier mb{VK_STRUCTURE_TYPE_MEMORY_BARRIER, nullptr,
                               VK_ACCESS_SHADER_WRITE_BIT,
                               VK_ACCESS_SHADER_READ_BIT | VK_ACCESS_SHADER_WRITE_BIT | VK_ACCESS_HOST_READ_BIT};
            vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT,
                                 VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT | VK_PIPELINE_STAGE_VERTEX_SHADER_BIT | VK_PIPELINE_STAGE_HOST_BIT,
                                 0, 1, &mb, 0, nullptr, 0, nullptr);
            uint64_t tot = cs_exec_total_.fetch_add(ran) + ran;
            static std::atomic<uint64_t> s_cs_log{0};
            uint64_t ln = s_cs_log.fetch_add(1) + 1;
            if (ln <= 8 || (ln % 120) == 0) {
                std::fprintf(stderr, "[VK-CS-EXEC #%lu] RTX executed %u RDNA2 compute dispatches (total=%lu, arenas=%u)\n",
                             ln, ran, tot, active_arena_cnt_);
                std::fflush(stderr);
            }
        }
    }

    void update_camera_from_tbl(uint64_t tbl_va, bool (*page_ok)(uintptr_t)) {
        if (!tbl_va || (page_ok && (!page_ok(tbl_va) || !page_ok(tbl_va + 0x9F)))) return;
        static const uint32_t kSlots[1] = {0x20u};
        for (uint32_t off : kSlots) {
            uint32_t d0 = 0, d1 = 0, d2 = 0;
            std::memcpy(&d0, reinterpret_cast<const void*>(tbl_va + off + 0), 4);
            std::memcpy(&d1, reinterpret_cast<const void*>(tbl_va + off + 4), 4);
            std::memcpy(&d2, reinterpret_cast<const void*>(tbl_va + off + 8), 4);
            uint64_t cbv = static_cast<uint64_t>(d0) | (static_cast<uint64_t>(d1 & 0xFFFFu) << 32);
            // Dynamic per-frame camera CBVs live in the 0x2d ring arena
            if (cbv < 0x2d00000000ULL || cbv >= 0x2d28000000ULL || d2 < 0x1A0u || d2 > 0x20000u) continue;
            if (page_ok && (!page_ok(cbv + 0x160) || !page_ok(cbv + 0x19F))) continue;
            float m[16];
            std::memcpy(m, reinterpret_cast<const void*>(cbv + 0x160), 64);
            bool fin = true;
            for (int k = 0; k < 16; ++k) if (!std::isfinite(m[k]) || std::fabs(m[k]) > 1e6f) fin = false;
            if (!fin) continue;
            float r0_xyz = std::fabs(m[0]) + std::fabs(m[1]) + std::fabs(m[2]);
            float r1_xyz = std::fabs(m[4]) + std::fabs(m[5]) + std::fabs(m[6]);
            float w_len  = std::fabs(m[3]) + std::fabs(m[7]) + std::fabs(m[11]);
            float w_row  = std::fabs(m[12]) + std::fabs(m[13]) + std::fabs(m[14]);
            float off_diag = std::fabs(m[1]) + std::fabs(m[2]) + std::fabs(m[4]) + std::fabs(m[6]);
            bool w_unit = (std::fabs(m[3]) <= 1.05f && std::fabs(m[7]) <= 1.05f && std::fabs(m[11]) <= 1.05f);
            if (w_unit && r0_xyz > 0.6f && r0_xyz < 20.0f && r1_xyz > 0.6f && r1_xyz < 20.0f &&
                w_len > 0.2f && w_len < 2.2f && m[14] > 0.02f && off_diag > 0.01f) {
                std::lock_guard<std::mutex> lk(mtx_);
                std::memcpy(game_vp_, m, 64);
                has_game_vp_ = true;
                last_cam_ms_ = now_ms();
                static std::atomic<uint32_t> s_cam_logs{0};
                if (s_cam_logs.fetch_add(1) < 4) {
                    std::fprintf(stderr, "[VK-3D-CAM] Locked live ViewProj from tbl+0x%x cbv=0x%lx+0x160 | r0=(%.3f,%.3f,%.3f,%.3f) r3=(%.2f,%.2f,%.2f,%.2f)\n",
                                 off, cbv, m[0], m[1], m[2], m[3], m[12], m[13], m[14], m[15]);
                    std::fflush(stderr);
                }
                static std::atomic<uint32_t> s_cam_cbv_once{0};
                if (s_cam_cbv_once.fetch_add(1) == 0) {
                    float cbd[128] = {};
                    if (safe_read_mem(cbv, cbd, sizeof(cbd))) {
                        for (int q = 0; q < 128; q += 4) {
                            bool nz = (std::fabs(cbd[q]) + std::fabs(cbd[q+1]) + std::fabs(cbd[q+2]) + std::fabs(cbd[q+3])) > 1e-4f;
                            if (nz && std::isfinite(cbd[q]) && std::isfinite(cbd[q+1]) && std::isfinite(cbd[q+2]) && std::isfinite(cbd[q+3])) {
                                std::fprintf(stderr, "  [CAM-CBV +0x%03x] %.3f %.3f %.3f %.3f\n",
                                             q * 4, cbd[q], cbd[q+1], cbd[q+2], cbd[q+3]);
                            }
                        }
                        std::fflush(stderr);
                    }
                }
                return;
            }
        }
    }

    void record_indexed_mesh(uint64_t pso_id, uint64_t ib_va, uint64_t vb_va,
                             uint32_t stride, uint32_t idx_cnt, uint32_t start_idx,
                             int32_t base_vtx, uint64_t cbv_va,
                             bool (*page_ok)(uintptr_t), uint32_t inst = 1, uint64_t tbl_va = 0) {
        if (!ib_va || !vb_va || idx_cnt < 3 || idx_cnt > 120000) return;
        if (stride != 8 && stride != 24 && stride != 28 && stride != 32 &&
            stride != 36 && stride != 40 && stride != 48 && stride != 56 && stride != 64) return;
        if (page_ok && (!page_ok(ib_va) || !page_ok(vb_va))) return;

        bool idx32 = false;
        if (idx_cnt >= 6 && (!page_ok || page_ok(ib_va + 15))) {
            const auto* u16 = reinterpret_cast<const uint16_t*>(ib_va);
            if (u16[1] == 0 && u16[3] == 0 && u16[5] == 0 && (u16[0] != 0 || u16[2] != 0 || u16[4] != 0)) {
                idx32 = true;
            }
        }
        const uint64_t idx_sz = idx32 ? 4ULL : 2ULL;
        auto read_idx = [&](uint32_t k) -> int64_t {
            uint64_t addr = ib_va + static_cast<uint64_t>(start_idx + k) * idx_sz;
            if (page_ok && (!page_ok(addr) || !page_ok(addr + idx_sz - 1))) return -1;
            uint32_t raw = idx32 ? *reinterpret_cast<const uint32_t*>(addr)
                                 : static_cast<uint32_t>(*reinterpret_cast<const uint16_t*>(addr));
            int64_t v = static_cast<int64_t>(raw) + static_cast<int64_t>(base_vtx);
            return (v >= 0 && v <= 200000) ? v : -1;
        };

        bool use_cbv_mat = false;
        float m[16] = {};
        if (cbv_va && (!page_ok || (page_ok(cbv_va) && page_ok(cbv_va + 63)))) {
            std::memcpy(m, reinterpret_cast<const void*>(cbv_va), 64);
            bool finite_ok = true;
            for (int k = 0; k < 16; ++k) if (!std::isfinite(m[k]) || std::fabs(m[k]) > 1e5f) finite_ok = false;
            if (finite_ok && std::fabs(m[15] - 1.0f) < 0.01f &&
                std::fabs(m[3]) < 0.01f && std::fabs(m[7]) < 0.01f && std::fabs(m[11]) < 0.01f) {
                float sx = std::fabs(m[0]) + std::fabs(m[1]) + std::fabs(m[2]);
                float sy = std::fabs(m[4]) + std::fabs(m[5]) + std::fabs(m[6]);
                if (sx > 0.01f && sy > 0.01f) use_cbv_mat = true;
            }
        }

        auto read_pos = [&](int64_t vi, float out[3]) -> bool {
            if (vi < 0) return false;
            uint64_t va = vb_va + static_cast<uint64_t>(vi) * stride;
            if (page_ok && (!page_ok(va) || !page_ok(va + stride - 1))) return false;
            float x = 0.0f, y = 0.0f, z = 0.0f;
            if (stride == 8) {
                uint16_t h[4];
                std::memcpy(h, reinterpret_cast<const void*>(va), 8);
                x = fp16_to_f32(h[0]);
                y = fp16_to_f32(h[1]);
                z = fp16_to_f32(h[2]);
            } else {
                const auto* f = reinterpret_cast<const float*>(va);
                x = f[0]; y = f[1]; z = f[2];
            }
            if (!std::isfinite(x) || !std::isfinite(y) || !std::isfinite(z)) return false;
            if (std::fabs(x) > 50000.0f || std::fabs(y) > 50000.0f || std::fabs(z) > 50000.0f) return false;
            if (use_cbv_mat) {
                float tx = x * m[0] + y * m[4] + z * m[8]  + m[12];
                float ty = x * m[1] + y * m[5] + z * m[9]  + m[13];
                float tz = x * m[2] + y * m[6] + z * m[10] + m[14];
                x = tx; y = ty; z = tz;
            }
            out[0] = x; out[1] = y; out[2] = z;
            return true;
        };

        float base_col[4];
        pso_to_color(pso_id, base_col);

        std::vector<Tri3D> local;
        uint32_t tris = std::min(idx_cnt / 3u, 8000u);
        local.reserve(tris);
        for (uint32_t t = 0; t < tris; ++t) {
            int64_t i0 = read_idx(t * 3u + 0u);
            int64_t i1 = read_idx(t * 3u + 1u);
            int64_t i2 = read_idx(t * 3u + 2u);
            float p0[3], p1[3], p2[3];
            if (!read_pos(i0, p0) || !read_pos(i1, p1) || !read_pos(i2, p2)) continue;
            float e1[3] = {p1[0] - p0[0], p1[1] - p0[1], p1[2] - p0[2]};
            float e2[3] = {p2[0] - p0[0], p2[1] - p0[1], p2[2] - p0[2]};
            float nx = e1[1] * e2[2] - e1[2] * e2[1];
            float ny = e1[2] * e2[0] - e1[0] * e2[2];
            float nz = e1[0] * e2[1] - e1[1] * e2[0];
            float l1 = e1[0]*e1[0] + e1[1]*e1[1] + e1[2]*e1[2];
            float l2 = e2[0]*e2[0] + e2[1]*e2[1] + e2[2]*e2[2];
            if (l1 > 62500.0f || l2 > 62500.0f) continue; // skip giant skybox/stretched triangles (>250m)
            float nl = std::sqrt(nx * nx + ny * ny + nz * nz);
            if (nl < 1e-7f) continue; // skip degenerate triangles
            nx /= nl; ny /= nl; nz /= nl;
            float sun = 0.28f + 0.72f * std::fabs(nx * 0.40f + ny * 0.50f + nz * 0.76f);
            float r = base_col[0] * sun;
            float g = base_col[1] * sun;
            float b = base_col[2] * sun;
            Tri3D tri{};
            tri.v[0] = {p0[0], p0[1], p0[2], r, g, b, base_col[3]};
            tri.v[1] = {p1[0], p1[1], p1[2], r, g, b, base_col[3]};
            tri.v[2] = {p2[0], p2[1], p2[2], r, g, b, base_col[3]};
            tri.sort_z = 0.0f;
            local.push_back(tri);
        }
        if (local.empty()) return;

        // Also queue for live RTX lifted RDNA2 VS execution if VB & TBL live in zero-copy 0x2d arenas
        if (pso_id && tbl_va >= 0x2000000000ULL && tbl_va < 0x2e00000000ULL &&
            vb_va  >= 0x2000000000ULL && vb_va  < 0x2e00000000ULL && idx_cnt <= 65536u) {
            bool vs_ready = false;
            {
                std::lock_guard<std::mutex> clk(cs_mtx_);
                vs_ready = (ready_vs_ids_.count(pso_id) != 0);
            }
            if (vs_ready) {
                ensure_va_imported(vb_va);
                import_tbl_descriptors(tbl_va);
                QueuedVsDraw qv{};
                qv.pso_id = pso_id; qv.vb_va = vb_va; qv.tbl_va = tbl_va;
                qv.stride = stride; qv.inst = std::max(1u, std::min(inst, 64u));
                qv.base_vtx = base_vtx;
                qv.indices.reserve(idx_cnt);
                for (uint32_t k = 0; k < idx_cnt; ++k) {
                    int64_t iv = read_idx(k);
                    qv.indices.push_back(iv >= 0 ? static_cast<uint32_t>(iv) : 0u);
                }
                std::lock_guard<std::mutex> lk2(mtx_);
                if (staging_vs_draws_.size() < 256u) staging_vs_draws_.push_back(std::move(qv));
            }
        }

        std::lock_guard<std::mutex> lk(mtx_);
        if (staging_tris_.size() + local.size() <= kMaxTris) {
            staging_tris_.insert(staging_tris_.end(), local.begin(), local.end());
            ++staging_meshes_;
        }
    }

    void on_present_flip() {
        std::lock_guard<std::mutex> lk(mtx_);
        if (!staging_vs_draws_.empty()) {
            render_vs_draws_.swap(staging_vs_draws_);
            staging_vs_draws_.clear();
        }
        if (!staging_inst_draws_.empty()) {
            render_inst_draws_.swap(staging_inst_draws_);
            staging_inst_draws_.clear();
        }
        if (!staging_tris_.empty()) {
            render_tris_.swap(staging_tris_);
            staging_tris_.clear();
            render_meshes_ = staging_meshes_;
            staging_meshes_ = 0;
            last_3d_ms_ = now_ms();
        } else if (now_ms() - last_3d_ms_ > 1500) {
            render_tris_.clear();
            render_vs_draws_.clear();
            render_meshes_ = 0;
        }
    }

    void ensure_and_draw(VkDevice dev, VkPhysicalDevice phys, VkRenderPass rp_sc,
                         VkCommandBuffer cmd, VkExtent2D extent) {
        if (!dev || !phys || !rp_sc || !cmd || extent.width == 0 || extent.height == 0) return;
        if (!init_ok_ && !init_failed_) {
            init_vulkan(dev, phys, rp_sc);
        }
        if (!init_ok_ || !solid_ptr_ || !edge_ptr_) return;
        if (!cs_mem_init_ && !cs_mem_failed_) {
            init_cs_host_mem(dev, phys);
        }

        compile_pending_rdna2_pipes(dev, rp_sc);

        std::vector<Tri3D> tris;
        uint32_t mcnt = 0;
        bool has_cam = false;
        float gvp[16] = {};
        {
            std::lock_guard<std::mutex> lk(mtx_);
            if (render_tris_.empty() && render_vs_draws_.empty() && render_inst_draws_.empty()) return;
            tris = render_tris_;
            mcnt = render_meshes_;
            has_cam = has_game_vp_ && (now_ms() - last_cam_ms_ < 30000);
            if (has_cam) std::memcpy(gvp, game_vp_, 64);
        }
        // Allow lifted RDNA2 VS/Instanced passes to execute even when CPU-extracted tris is empty

        bool use_live_cam = false;
        float mvp[16] = {};
        const char* env_orb = std::getenv("SCARLETT_3D_ORBIT");
        if (has_cam && !(env_orb && env_orb[0] == '1')) {
            float gvp_t[16];
            for (int r = 0; r < 4; ++r)
                for (int c = 0; c < 4; ++c)
                    gvp_t[c * 4 + r] = gvp[r * 4 + c];
            auto score_mat = [&](const float M[16]) -> uint32_t {
                uint32_t hits = 0;
                size_t step = std::max<size_t>(1, tris.size() / 128);
                for (size_t i = 0; i < tris.size(); i += step) {
                    const auto& v = tris[i].v[0];
                    float cx = M[0]*v.x + M[4]*v.y + M[8]*v.z  + M[12];
                    float cy = M[1]*v.x + M[5]*v.y + M[9]*v.z  + M[13];
                    float cw = M[3]*v.x + M[7]*v.y + M[11]*v.z + M[15];
                    if (cw > 0.05f && std::fabs(cx / cw) <= 2.5f && std::fabs(cy / cw) <= 2.5f) ++hits;
                }
                return hits;
            };
            uint32_t tested = static_cast<uint32_t>((tris.size() + std::max<size_t>(1, tris.size() / 128) - 1) / std::max<size_t>(1, tris.size() / 128));
            uint32_t s_col = score_mat(gvp);
            uint32_t s_row = score_mat(gvp_t);
            uint32_t best  = std::max(s_col, s_row);
            if (tested > 0 && best * 10u >= tested) {
                std::memcpy(mvp, (s_row > s_col) ? gvp_t : gvp, 64);
                mvp[1] = -mvp[1]; mvp[5] = -mvp[5]; mvp[9] = -mvp[9]; mvp[13] = -mvp[13];
                use_live_cam = true;
            }
        }

        float radius = 20.0f;
        if (!use_live_cam && !tris.empty()) {
            std::vector<float> sx, sy, sz;
            size_t step = std::max<size_t>(1, tris.size() / 256);
            for (size_t i = 0; i < tris.size(); i += step) {
                sx.push_back(tris[i].v[0].x); sy.push_back(tris[i].v[0].y); sz.push_back(tris[i].v[0].z);
            }
            size_t mid = sx.size() / 2;
            std::nth_element(sx.begin(), sx.begin() + mid, sx.end());
            std::nth_element(sy.begin(), sy.begin() + mid, sy.end());
            std::nth_element(sz.begin(), sz.begin() + mid, sz.end());
            float cx = sx[mid], cy = sy[mid], cz = sz[mid];
            std::vector<float> dists;
            for (size_t i = 0; i < sx.size(); ++i) {
                float dx = sx[i] - cx, dy = sy[i] - cy, dz = sz[i] - cz;
                float d = std::sqrt(dx * dx + dy * dy + dz * dz);
                if (d < 800.0f) dists.push_back(d);
            }
            if (!dists.empty()) {
                size_t p85 = std::min(dists.size() - 1, (dists.size() * 85) / 100);
                std::nth_element(dists.begin(), dists.begin() + p85, dists.end());
                radius = std::max(2.0f, std::min(600.0f, dists[p85]));
            }
            float t = static_cast<float>((now_ms() % 60000LL)) * 0.0005f;
            float dist = radius * 2.2f;
            float eye[3] = {cx + dist * std::cos(t), cy + dist * std::sin(t), cz + radius * 0.65f};
            float tgt[3] = {cx, cy, cz};
            float up[3]  = {0.0f, 0.0f, 1.0f};
            float aspect = static_cast<float>(extent.width) / static_cast<float>(extent.height);
            build_mvp(mvp, eye, tgt, up, 1.0472f, aspect, std::max(0.05f, radius * 0.01f), std::max(2000.0f, radius * 20.0f));
        }

        // Back-to-front painter's depth sort using clip-space W (farther triangles drawn first)
        for (auto& t : tris) {
            float mx = (t.v[0].x + t.v[1].x + t.v[2].x) * 0.333333f;
            float my = (t.v[0].y + t.v[1].y + t.v[2].y) * 0.333333f;
            float mz = (t.v[0].z + t.v[1].z + t.v[2].z) * 0.333333f;
            t.sort_z = mvp[3]*mx + mvp[7]*my + mvp[11]*mz + mvp[15];
        }
        std::sort(tris.begin(), tris.end(), [](const Tri3D& a, const Tri3D& b) {
            return a.sort_z > b.sort_z;
        });

        uint32_t tcnt = static_cast<uint32_t>(std::min<size_t>(tris.size(), kMaxTris));
        uint32_t sv = 0, ev = 0;
        for (uint32_t i = 0; i < tcnt; ++i) {
            const auto& t = tris[i];
            if (t.sort_z < 0.02f) continue; // skip triangles behind camera
            solid_ptr_[sv++] = t.v[0];
            solid_ptr_[sv++] = t.v[1];
            solid_ptr_[sv++] = t.v[2];

            // Crisp dark structural edge overlay
            Vtx3D e0 = t.v[0], e1 = t.v[1], e2 = t.v[2];
            e0.r *= 0.25f; e0.g *= 0.25f; e0.b *= 0.25f; e0.a = 0.85f;
            e1.r *= 0.25f; e1.g *= 0.25f; e1.b *= 0.25f; e1.a = 0.85f;
            e2.r *= 0.25f; e2.g *= 0.25f; e2.b *= 0.25f; e2.a = 0.85f;
            edge_ptr_[ev++] = e0; edge_ptr_[ev++] = e1;
            edge_ptr_[ev++] = e1; edge_ptr_[ev++] = e2;
            edge_ptr_[ev++] = e2; edge_ptr_[ev++] = e0;
        }
        VkViewport vp{0.0f, 0.0f, static_cast<float>(extent.width), static_cast<float>(extent.height), 0.0f, 1.0f};
        VkRect2D sc{{0, 0}, extent};
        vkCmdSetViewport(cmd, 0, 1, &vp);
        vkCmdSetScissor(cmd, 0, 1, &sc);
        VkDeviceSize off = 0;

        if (sv >= 3) {
            vkCmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_GRAPHICS, pipe_solid_);
            vkCmdPushConstants(cmd, layout_, VK_SHADER_STAGE_VERTEX_BIT, 0, 64, mvp);
            vkCmdBindVertexBuffers(cmd, 0, 1, &solid_buf_, &off);
            vkCmdDraw(cmd, sv, 1, 0, 0);

            if (ev >= 2 && pipe_wire_ != VK_NULL_HANDLE) {
                vkCmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_GRAPHICS, pipe_wire_);
                vkCmdPushConstants(cmd, layout_, VK_SHADER_STAGE_VERTEX_BIT, 0, 64, mvp);
                vkCmdBindVertexBuffers(cmd, 0, 1, &edge_buf_, &off);
                vkCmdDraw(cmd, ev, 1, 0, 0);
            }
        }

        // Execute live lifted RDNA2 Vertex Shaders by default (set SCARLETT_RAW_VS=0 to disable)
        static const bool s_raw_vs = !(std::getenv("SCARLETT_RAW_VS") && std::getenv("SCARLETT_RAW_VS")[0] == '0');
        if (s_raw_vs && cs_mem_init_ && active_arena_cnt_ > 1u && vdesc_ptr_ && lifted_ib_ptr_) {
            if (scr_ptr_) {
                static std::atomic<uint32_t> s_pr_dump{0};
                static uint32_t s_pr_tick = 0;
                if ((++s_pr_tick <= 6u) || (s_pr_tick % 120u) == 0u) {
                    const uint32_t* pr = scr_ptr_ + (0x8000u / 4u);
                    uint32_t printed = 0;
                    for (uint32_t ds = 0; ds < 16u && printed < 18u; ++ds) {
                        for (uint32_t v = 0; v < 4u; ++v) {
                            const uint32_t* e = pr + ds * 32u + v * 8u;
                            if (e[0] == 0u) continue;
                            float px, py, pz, pw;
                            std::memcpy(&px, &e[2], 4); std::memcpy(&py, &e[3], 4);
                            std::memcpy(&pz, &e[4], 4); std::memcpy(&pw, &e[5], 4);
                            float iw = (std::fabs(pw) > 1e-7f) ? (1.0f / pw) : 0.0f;
                            if (v == 0u || (std::fabs(px) + std::fabs(py) + std::fabs(pz) > 1e-6f)) {
                                std::fprintf(stderr, "[GPU-VS-PROBE #%u] slot=%u pso=#%u v%u pos=(%.3f,%.3f,%.3f,%.3f) ndc=(%.3f,%.3f,%.3f) s12=0x%08x s13=0x%08x\n",
                                             s_pr_dump.fetch_add(1) + 1, ds, e[0], e[1],
                                             px, py, pz, pw, px * iw, py * iw, pz * iw, e[6], e[7]);
                                ++printed;
                                if (v == 2u) break;
                            }
                        }
                    }
                    if (printed > 0u) std::fflush(stderr);
                }
                std::memset(scr_ptr_ + (0x8000u / 4u), 0, 16384u);
            }
            uint32_t pr_slot = 0u;
            std::vector<QueuedVsDraw> vjobs;
            {
                std::lock_guard<std::mutex> lk(mtx_);
                vjobs = render_vs_draws_;
            }
            uint32_t ib_cur = 0, slot = 0, vs_ran = 0;
            for (const auto& vj : vjobs) {
                if (slot >= 256u || vj.indices.empty() || ib_cur + vj.indices.size() > 524288u) break;
                uint64_t key = (vj.pso_id << 1);
                auto it = compiled_pipes_.find(key);
                if (it == compiled_pipes_.end() || it->second.is_cs || it->second.fallback_ops > 128u) continue;
                // Populate synthetic 16-byte VB V# descriptor at 0x2f00000000 + slot*16
                uint32_t* vd = vdesc_ptr_ + slot * 4u;
                vd[0] = static_cast<uint32_t>(vj.vb_va & 0xFFFFFFFFULL);
                vd[1] = static_cast<uint32_t>(((vj.vb_va >> 32) & 0xFFFFu) | ((vj.stride & 0x3FFFu) << 16));
                vd[2] = 0xFFFFu;
                vd[3] = 0x00020000u;
                std::memcpy(lifted_ib_ptr_ + ib_cur, vj.indices.data(), vj.indices.size() * 4u);

                uint32_t pc[32] = {};
                pc[0]  = slot * 16u;
                pc[1]  = 0x2fu;
                pc[2]  = static_cast<uint32_t>(vj.base_vtx);
                pc[8]  = static_cast<uint32_t>(vj.tbl_va & 0xFFFFFFFFULL);
                pc[9]  = pc[8];
                pc[24] = static_cast<uint32_t>(tbl_bda_ & 0xFFFFFFFFULL);
                pc[25] = static_cast<uint32_t>(tbl_bda_ >> 32);
                pc[26] = static_cast<uint32_t>(scr_bda_ & 0xFFFFFFFFULL);
                pc[27] = static_cast<uint32_t>(scr_bda_ >> 32);
                pc[28] = active_arena_cnt_;
                pc[29] = 0x2du;

                if (pr_slot < 4u) {
                    pc[30] = 0x8000u + pr_slot * 128u;
                    pc[31] = static_cast<uint32_t>(vj.pso_id & 0xFFFFFFFFULL);
                    ++pr_slot;
                }
                vkCmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_GRAPHICS, it->second.pipe);
                vkCmdPushConstants(cmd, it->second.layout, VK_SHADER_STAGE_VERTEX_BIT, 0, 128, pc);
                vkCmdBindIndexBuffer(cmd, lifted_ib_buf_, static_cast<VkDeviceSize>(ib_cur) * 4u, VK_INDEX_TYPE_UINT32);
                vkCmdDrawIndexed(cmd, static_cast<uint32_t>(vj.indices.size()), vj.inst, 0, 0, 0);
                ib_cur += static_cast<uint32_t>(vj.indices.size());
                ++slot;
                ++vs_ran;
            }
            if (vs_ran > 0u) {
                static std::atomic<uint64_t> s_vs_log{0};
                uint64_t vn = s_vs_log.fetch_add(1) + 1;
                if (vn <= 6 || (vn % 120) == 0) {
                    std::fprintf(stderr, "[VK-VS-EXEC #%lu] RTX executed %u live lifted RDNA2 VS draws (idx_tot=%u)\n",
                                 vn, vs_ran, ib_cur);
                    std::fflush(stderr);
                }
            }
            std::vector<QueuedInstDraw> ijobs;
            {
                std::lock_guard<std::mutex> lk(mtx_);
                ijobs = render_inst_draws_;
            }
            uint32_t inst_ran = 0, inst_vtx_tot = 0;
            for (const auto& ij : ijobs) {
                uint64_t key = (ij.pso_id << 1);
                auto it = compiled_pipes_.find(key);
                if (it == compiled_pipes_.end() || it->second.is_cs || it->second.fallback_ops > 128u) continue;
                uint32_t pc[32] = {};
                uint32_t tbl32 = static_cast<uint32_t>(ij.tbl_va & 0xFFFFFFFFULL);
                uint32_t cbv32 = static_cast<uint32_t>(ij.cbv_va & 0xFFFFFFFFULL);
                uint32_t glb32 = static_cast<uint32_t>((ij.global_va ? ij.global_va : ij.tbl_va) & 0xFFFFFFFFULL);
                pc[0] = cbv32 ? cbv32 : tbl32;
                pc[1] = static_cast<uint32_t>((ij.cbv_va ? ij.cbv_va : ij.tbl_va) >> 32);
                pc[2] = cbv32; pc[3] = tbl32;
                pc[4] = tbl32; pc[5] = tbl32;
                pc[8] = glb32;
                pc[9] = tbl32;
                if (ij.has_pm4) {
                    pc[12] = ij.pm4[10];
                    pc[13] = ij.pm4[11];
                    pc[14] = ij.pm4[12];
                    pc[15] = ij.pm4[13];
                    pc[16] = ij.pm4[14];
                    pc[17] = ij.pm4[15];
                    pc[18] = ij.pm4[8];
                    pc[19] = ij.pm4[9];
                }
                pc[24] = static_cast<uint32_t>(tbl_bda_ & 0xFFFFFFFFULL);
                pc[25] = static_cast<uint32_t>(tbl_bda_ >> 32);
                pc[26] = static_cast<uint32_t>(scr_bda_ & 0xFFFFFFFFULL);
                pc[27] = static_cast<uint32_t>(scr_bda_ >> 32);
                pc[28] = active_arena_cnt_;
                pc[29] = 0x2du;
                if (pr_slot < 16u) {
                    pc[30] = 0x8000u + pr_slot * 128u;
                    pc[31] = static_cast<uint32_t>(ij.pso_id & 0xFFFFFFFFULL);
                    ++pr_slot;
                }
                vkCmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_GRAPHICS, it->second.pipe);
                vkCmdPushConstants(cmd, it->second.layout, VK_SHADER_STAGE_VERTEX_BIT, 0, 128, pc);
                vkCmdDraw(cmd, ij.vtx, ij.inst, ij.start_vtx, ij.start_inst);
                ++inst_ran;
                inst_vtx_tot += ij.vtx * ij.inst;
            }
            if (inst_ran > 0u) {
                static std::atomic<uint64_t> s_inst_log{0};
                uint64_t in = s_inst_log.fetch_add(1) + 1;
                if (in <= 8 || (in % 120) == 0) {
                    std::fprintf(stderr, "[VK-INST-EXEC #%lu] RTX executed %u live 3D DrawInstanced passes (total_verts=%u, arenas=%u)\n",
                                 in, inst_ran, inst_vtx_tot, active_arena_cnt_);
                    std::fflush(stderr);
                }
            }
        }

        uint64_t df = drawn_frames_.fetch_add(1) + 1;
        if (df <= 5 || (df % 120) == 0) {
            std::fprintf(stderr, "[VK-3D #%lu] meshes=%u tris=%u cam=%s r=%.1f lifted_pipes=%zu\n",
                         df, mcnt, sv / 3u, use_live_cam ? "GAME" : "ORBIT", radius, compiled_pipes_.size());
            std::fflush(stderr);
        }
    }

private:
    std::mutex mtx_;
    std::vector<Tri3D> staging_tris_;
    std::vector<Tri3D> render_tris_;
    uint32_t staging_meshes_ = 0;
    uint32_t render_meshes_  = 0;
    int64_t  last_3d_ms_     = 0;
    float    game_vp_[16]    = {};
    bool     has_game_vp_    = false;
    int64_t  last_cam_ms_    = 0;
    std::atomic<uint64_t> drawn_frames_{0};

    bool init_ok_     = false;
    bool init_failed_ = false;
    VkPipelineLayout layout_     = VK_NULL_HANDLE;
    VkPipeline       pipe_solid_ = VK_NULL_HANDLE;
    VkPipeline       pipe_wire_  = VK_NULL_HANDLE;
    VkShaderModule   fs_mod_     = VK_NULL_HANDLE;
    VkBuffer         solid_buf_  = VK_NULL_HANDLE;
    VkDeviceMemory   solid_mem_  = VK_NULL_HANDLE;
    Vtx3D*           solid_ptr_  = nullptr;
    VkBuffer         edge_buf_   = VK_NULL_HANDLE;
    VkDeviceMemory   edge_mem_   = VK_NULL_HANDLE;
    Vtx3D*           edge_ptr_   = nullptr;
    std::unordered_map<uint64_t, CompiledVkPipe> compiled_pipes_;

    std::mutex cs_mtx_;
    std::vector<std::pair<uint64_t, uint64_t>> pending_regs_;
    std::vector<std::pair<uint64_t, uint64_t>> pending_unregs_;
    std::vector<QueuedCsDispatch> cs_queue_;
    std::unordered_set<uint64_t> ready_cs_ids_;
    std::unordered_set<uint64_t> ready_vs_ids_;
    std::vector<QueuedVsDraw> staging_vs_draws_, render_vs_draws_;
    std::vector<QueuedInstDraw> staging_inst_draws_, render_inst_draws_;
    std::vector<std::pair<uint64_t, uint64_t>> covered_ranges_;
    std::vector<ImportedHostArena> arenas_;
    std::vector<ImportedHostArena> retired_arenas_;
    uint64_t imported_bytes_ = 0;
    uint32_t active_arena_cnt_ = 0;
    std::atomic<uint64_t> cs_exec_total_{0};

    bool cs_mem_init_ = false;
    bool cs_mem_failed_ = false;
    PFN_vkGetMemoryHostPointerPropertiesEXT pfn_host_props_ = nullptr;
    VkBuffer tbl_buf_ = VK_NULL_HANDLE, scr_buf_ = VK_NULL_HANDLE;
    VkDeviceMemory tbl_mem_ = VK_NULL_HANDLE, scr_mem_ = VK_NULL_HANDLE;
    VkDeviceAddress tbl_bda_ = 0, scr_bda_ = 0;
    AddrMapEntry* tbl_ptr_ = nullptr;
    VkBuffer vdesc_buf_ = VK_NULL_HANDLE, lifted_ib_buf_ = VK_NULL_HANDLE;
    VkDeviceMemory vdesc_mem_ = VK_NULL_HANDLE, lifted_ib_mem_ = VK_NULL_HANDLE;
    VkDeviceAddress vdesc_bda_ = 0;
    uint32_t* vdesc_ptr_ = nullptr;
    uint32_t* scr_ptr_   = nullptr;
    uint32_t* lifted_ib_ptr_ = nullptr;

    bool alloc_bda_buf(VkDevice dev, VkPhysicalDevice phys, size_t sz,
                       VkBuffer& buf, VkDeviceMemory& mem, VkDeviceAddress& bda, void** mapped) {
        VkBufferCreateInfo bci{VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO, nullptr, 0, sz,
                               VK_BUFFER_USAGE_STORAGE_BUFFER_BIT | VK_BUFFER_USAGE_SHADER_DEVICE_ADDRESS_BIT,
                               VK_SHARING_MODE_EXCLUSIVE, 0, nullptr};
        if (vkCreateBuffer(dev, &bci, nullptr, &buf) != VK_SUCCESS) return false;
        VkMemoryRequirements mr{}; vkGetBufferMemoryRequirements(dev, buf, &mr);
        VkPhysicalDeviceMemoryProperties mp{}; vkGetPhysicalDeviceMemoryProperties(phys, &mp);
        uint32_t mtype = 0xFFFFFFFFu;
        const VkMemoryPropertyFlags want = VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT;
        for (uint32_t i = 0; i < mp.memoryTypeCount; ++i) {
            if ((mr.memoryTypeBits & (1u << i)) && (mp.memoryTypes[i].propertyFlags & want) == want) { mtype = i; break; }
        }
        if (mtype == 0xFFFFFFFFu) return false;
        VkMemoryAllocateFlagsInfo mafi{VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_FLAGS_INFO, nullptr, VK_MEMORY_ALLOCATE_DEVICE_ADDRESS_BIT, 0};
        VkMemoryAllocateInfo mai{VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, &mafi, mr.size, mtype};
        if (vkAllocateMemory(dev, &mai, nullptr, &mem) != VK_SUCCESS ||
            vkBindBufferMemory(dev, buf, mem, 0) != VK_SUCCESS) return false;
        if (mapped && vkMapMemory(dev, mem, 0, sz, 0, mapped) != VK_SUCCESS) return false;
        VkBufferDeviceAddressInfo bdai{VK_STRUCTURE_TYPE_BUFFER_DEVICE_ADDRESS_INFO, nullptr, buf};
        bda = vkGetBufferDeviceAddress(dev, &bdai);
        return bda != 0;
    }

    bool import_host_arena(VkDevice dev, void* ptr, size_t sz,
                           VkBuffer& buf, VkDeviceMemory& mem, VkDeviceAddress& bda) {
        if (!pfn_host_props_) return false;
        VkMemoryHostPointerPropertiesEXT mhpp{VK_STRUCTURE_TYPE_MEMORY_HOST_POINTER_PROPERTIES_EXT, nullptr, 0};
        if (pfn_host_props_(dev, VK_EXTERNAL_MEMORY_HANDLE_TYPE_HOST_ALLOCATION_BIT_EXT, ptr, &mhpp) != VK_SUCCESS) return false;
        VkExternalMemoryBufferCreateInfo embci{VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_BUFFER_CREATE_INFO, nullptr,
                                               VK_EXTERNAL_MEMORY_HANDLE_TYPE_HOST_ALLOCATION_BIT_EXT};
        VkBufferCreateInfo bci{VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO, &embci, 0, sz,
                               VK_BUFFER_USAGE_STORAGE_BUFFER_BIT | VK_BUFFER_USAGE_SHADER_DEVICE_ADDRESS_BIT,
                               VK_SHARING_MODE_EXCLUSIVE, 0, nullptr};
        if (vkCreateBuffer(dev, &bci, nullptr, &buf) != VK_SUCCESS) return false;
        VkMemoryRequirements mr{}; vkGetBufferMemoryRequirements(dev, buf, &mr);
        uint32_t mask = mr.memoryTypeBits & mhpp.memoryTypeBits;
        uint32_t mtype = 0xFFFFFFFFu;
        for (uint32_t i = 0; i < 32; ++i) if (mask & (1u << i)) { mtype = i; break; }
        if (mtype == 0xFFFFFFFFu) { vkDestroyBuffer(dev, buf, nullptr); buf = VK_NULL_HANDLE; return false; }
        VkImportMemoryHostPointerInfoEXT imp{VK_STRUCTURE_TYPE_IMPORT_MEMORY_HOST_POINTER_INFO_EXT, nullptr,
                                             VK_EXTERNAL_MEMORY_HANDLE_TYPE_HOST_ALLOCATION_BIT_EXT, ptr};
        VkMemoryAllocateFlagsInfo mafi{VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_FLAGS_INFO, &imp, VK_MEMORY_ALLOCATE_DEVICE_ADDRESS_BIT, 0};
        VkMemoryAllocateInfo mai{VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, &mafi, sz, mtype};
        if (vkAllocateMemory(dev, &mai, nullptr, &mem) != VK_SUCCESS ||
            vkBindBufferMemory(dev, buf, mem, 0) != VK_SUCCESS) {
            if (mem) vkFreeMemory(dev, mem, nullptr);
            vkDestroyBuffer(dev, buf, nullptr);
            buf = VK_NULL_HANDLE; mem = VK_NULL_HANDLE;
            return false;
        }
        VkBufferDeviceAddressInfo bdai{VK_STRUCTURE_TYPE_BUFFER_DEVICE_ADDRESS_INFO, nullptr, buf};
        bda = vkGetBufferDeviceAddress(dev, &bdai);
        return bda != 0;
    }

    void init_cs_host_mem(VkDevice dev, VkPhysicalDevice phys) {
        pfn_host_props_ = reinterpret_cast<PFN_vkGetMemoryHostPointerPropertiesEXT>(
            vkGetDeviceProcAddr(dev, "vkGetMemoryHostPointerPropertiesEXT"));
        void* tp = nullptr;
        void* sp = nullptr;
        void* vp = nullptr;
        if (!pfn_host_props_ ||
            !alloc_bda_buf(dev, phys, 65536, tbl_buf_, tbl_mem_, tbl_bda_, &tp) ||
            !alloc_bda_buf(dev, phys, 65536, scr_buf_, scr_mem_, scr_bda_, &sp) ||
            !alloc_bda_buf(dev, phys, 65536, vdesc_buf_, vdesc_mem_, vdesc_bda_, &vp)) {
            cs_mem_failed_ = true;
            return;
        }
        // Allocate 256KB host-visible index buffer for live lifted RDNA2 VS draws
        {
            VkBufferCreateInfo bci{VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO, nullptr, 0, 2097152,
                                   VK_BUFFER_USAGE_INDEX_BUFFER_BIT, VK_SHARING_MODE_EXCLUSIVE, 0, nullptr};
            if (vkCreateBuffer(dev, &bci, nullptr, &lifted_ib_buf_) == VK_SUCCESS) {
                VkMemoryRequirements mr{}; vkGetBufferMemoryRequirements(dev, lifted_ib_buf_, &mr);
                VkPhysicalDeviceMemoryProperties mp{}; vkGetPhysicalDeviceMemoryProperties(phys, &mp);
                uint32_t mt = 0xFFFFFFFFu;
                const VkMemoryPropertyFlags want = VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT;
                for (uint32_t i = 0; i < mp.memoryTypeCount; ++i)
                    if ((mr.memoryTypeBits & (1u << i)) && (mp.memoryTypes[i].propertyFlags & want) == want) { mt = i; break; }
                if (mt != 0xFFFFFFFFu) {
                    VkMemoryAllocateInfo mai{VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, nullptr, mr.size, mt};
                    if (vkAllocateMemory(dev, &mai, nullptr, &lifted_ib_mem_) == VK_SUCCESS &&
                        vkBindBufferMemory(dev, lifted_ib_buf_, lifted_ib_mem_, 0) == VK_SUCCESS) {
                        vkMapMemory(dev, lifted_ib_mem_, 0, 2097152, 0, reinterpret_cast<void**>(&lifted_ib_ptr_));
                    }
                }
            }
        }
        std::memset(tp, 0, 65536);
        std::memset(sp, 0, 65536);
        std::memset(vp, 0, 65536);
        tbl_ptr_   = reinterpret_cast<AddrMapEntry*>(tp);
        vdesc_ptr_ = reinterpret_cast<uint32_t*>(vp);
        scr_ptr_   = reinterpret_cast<uint32_t*>(sp);
        tbl_ptr_[0] = { 0x2f00000000ULL, 65536ULL, static_cast<uint64_t>(vdesc_bda_), 0ULL };
        active_arena_cnt_ = 1u;
        cs_mem_init_ = true;
        std::fprintf(stderr, "[VK-HOST-MEM] BDA translator table ready (tbl=0x%lx scratch=0x%lx)\n",
                     static_cast<unsigned long>(tbl_bda_), static_cast<unsigned long>(scr_bda_));
        std::fflush(stderr);
    }

    static int64_t now_ms() {
        return std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count();
    }

    bool alloc_vtx_buf(VkDevice dev, VkPhysicalDevice phys, uint32_t max_v,
                       VkBuffer& buf, VkDeviceMemory& mem, Vtx3D*& ptr) {
        VkDeviceSize bsz = static_cast<VkDeviceSize>(max_v) * sizeof(Vtx3D);
        VkBufferCreateInfo bci{VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO, nullptr, 0, bsz,
                               VK_BUFFER_USAGE_VERTEX_BUFFER_BIT, VK_SHARING_MODE_EXCLUSIVE, 0, nullptr};
        if (vkCreateBuffer(dev, &bci, nullptr, &buf) != VK_SUCCESS) return false;
        VkMemoryRequirements mr{};
        vkGetBufferMemoryRequirements(dev, buf, &mr);
        VkPhysicalDeviceMemoryProperties mp{};
        vkGetPhysicalDeviceMemoryProperties(phys, &mp);
        uint32_t mtype = 0xFFFFFFFFu;
        const VkMemoryPropertyFlags want = VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT;
        for (uint32_t i = 0; i < mp.memoryTypeCount; ++i) {
            if ((mr.memoryTypeBits & (1u << i)) && (mp.memoryTypes[i].propertyFlags & want) == want) {
                mtype = i; break;
            }
        }
        if (mtype == 0xFFFFFFFFu) return false;
        VkMemoryAllocateInfo mai{VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, nullptr, mr.size, mtype};
        return vkAllocateMemory(dev, &mai, nullptr, &mem) == VK_SUCCESS &&
               vkBindBufferMemory(dev, buf, mem, 0) == VK_SUCCESS &&
               vkMapMemory(dev, mem, 0, bsz, 0, reinterpret_cast<void**>(&ptr)) == VK_SUCCESS;
    }

    void compile_pending_rdna2_pipes(VkDevice dev, VkRenderPass rp_sc) {
        static const bool s_no_comp = (std::getenv("SCARLETT_NO_LIFT_COMPILE") && std::getenv("SCARLETT_NO_LIFT_COMPILE")[0] == '1');
        if (s_no_comp) return;
        std::vector<PendingSpvPipe> batch;
        {
            std::lock_guard<std::mutex> lk(g_spv_q_mtx);
            if (g_spv_pending.empty()) return;
            size_t take = std::min<size_t>(g_spv_pending.size(), 4u);
            batch.assign(std::make_move_iterator(g_spv_pending.begin()),
                         std::make_move_iterator(g_spv_pending.begin() + take));
            g_spv_pending.erase(g_spv_pending.begin(), g_spv_pending.begin() + take);
        }
        for (const auto& item : batch) {
            uint64_t key = (item.pso_id << 1) | (item.is_cs ? 1ULL : 0ULL);
            if (compiled_pipes_.count(key)) continue;

            VkShaderModuleCreateInfo smci{VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO, nullptr, 0,
                                          item.spv.size() * 4, item.spv.data()};
            VkShaderModule sm = VK_NULL_HANDLE;
            if (vkCreateShaderModule(dev, &smci, nullptr, &sm) != VK_SUCCESS) continue;

            VkPushConstantRange pcr{
                static_cast<VkShaderStageFlags>(item.is_cs ? VK_SHADER_STAGE_COMPUTE_BIT : VK_SHADER_STAGE_VERTEX_BIT),
                0, 128u
            };
            VkPipelineLayoutCreateInfo plci{VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO, nullptr, 0, 0, nullptr, 1, &pcr};
            VkPipelineLayout pl = VK_NULL_HANDLE;
            if (vkCreatePipelineLayout(dev, &plci, nullptr, &pl) != VK_SUCCESS) {
                vkDestroyShaderModule(dev, sm, nullptr);
                continue;
            }

            VkPipeline pipe = VK_NULL_HANDLE;
            VkResult rp = VK_ERROR_INITIALIZATION_FAILED;
            if (item.is_cs) {
                VkComputePipelineCreateInfo cpci{VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO, nullptr, 0,
                    {VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO, nullptr, 0, VK_SHADER_STAGE_COMPUTE_BIT, sm, "main", nullptr},
                    pl, VK_NULL_HANDLE, -1};
                rp = vkCreateComputePipelines(dev, VK_NULL_HANDLE, 1, &cpci, nullptr, &pipe);
            } else if (fs_mod_ != VK_NULL_HANDLE) {
                VkPipelineShaderStageCreateInfo stages[2]{
                    {VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO, nullptr, 0, VK_SHADER_STAGE_VERTEX_BIT, sm, "main", nullptr},
                    {VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO, nullptr, 0, VK_SHADER_STAGE_FRAGMENT_BIT, fs_mod_, "main", nullptr}
                };
                VkPipelineVertexInputStateCreateInfo vis{VK_STRUCTURE_TYPE_PIPELINE_VERTEX_INPUT_STATE_CREATE_INFO, nullptr, 0, 0, nullptr, 0, nullptr};
                VkPipelineInputAssemblyStateCreateInfo ias{VK_STRUCTURE_TYPE_PIPELINE_INPUT_ASSEMBLY_STATE_CREATE_INFO, nullptr, 0, VK_PRIMITIVE_TOPOLOGY_TRIANGLE_LIST, VK_FALSE};
                VkPipelineViewportStateCreateInfo vps{VK_STRUCTURE_TYPE_PIPELINE_VIEWPORT_STATE_CREATE_INFO, nullptr, 0, 1, nullptr, 1, nullptr};
                VkPipelineRasterizationStateCreateInfo rs{VK_STRUCTURE_TYPE_PIPELINE_RASTERIZATION_STATE_CREATE_INFO, nullptr, 0, VK_FALSE, VK_FALSE, VK_POLYGON_MODE_FILL, VK_CULL_MODE_NONE, VK_FRONT_FACE_COUNTER_CLOCKWISE, VK_FALSE, 0, 0, 0, 1.0f};
                VkPipelineMultisampleStateCreateInfo ms{VK_STRUCTURE_TYPE_PIPELINE_MULTISAMPLE_STATE_CREATE_INFO, nullptr, 0, VK_SAMPLE_COUNT_1_BIT, VK_FALSE, 0, nullptr, VK_FALSE, VK_FALSE};
                VkPipelineColorBlendAttachmentState cba{VK_TRUE, VK_BLEND_FACTOR_SRC_ALPHA, VK_BLEND_FACTOR_ONE_MINUS_SRC_ALPHA, VK_BLEND_OP_ADD, VK_BLEND_FACTOR_ONE, VK_BLEND_FACTOR_ZERO, VK_BLEND_OP_ADD, 0xFu};
                VkPipelineColorBlendStateCreateInfo cbs{VK_STRUCTURE_TYPE_PIPELINE_COLOR_BLEND_STATE_CREATE_INFO, nullptr, 0, VK_FALSE, VK_LOGIC_OP_COPY, 1, &cba, {0,0,0,0}};
                VkDynamicState dyn[2] = {VK_DYNAMIC_STATE_VIEWPORT, VK_DYNAMIC_STATE_SCISSOR};
                VkPipelineDynamicStateCreateInfo ds{VK_STRUCTURE_TYPE_PIPELINE_DYNAMIC_STATE_CREATE_INFO, nullptr, 0, 2, dyn};
                VkPipelineDepthStencilStateCreateInfo dss_revz{
                    VK_STRUCTURE_TYPE_PIPELINE_DEPTH_STENCIL_STATE_CREATE_INFO, nullptr, 0,
                    VK_FALSE, VK_FALSE, VK_COMPARE_OP_ALWAYS, VK_FALSE, VK_FALSE, {}, {}, 0.0f, 1.0f};
                VkGraphicsPipelineCreateInfo gpci{
                    VK_STRUCTURE_TYPE_GRAPHICS_PIPELINE_CREATE_INFO, nullptr, 0,
                    2, stages, &vis, &ias, nullptr, &vps, &rs, &ms, &dss_revz, &cbs, &ds,
                    pl, rp_sc, 0, VK_NULL_HANDLE, -1
                };
                rp = vkCreateGraphicsPipelines(dev, VK_NULL_HANDLE, 1, &gpci, nullptr, &pipe);
            }
            vkDestroyShaderModule(dev, sm, nullptr);
            if (rp == VK_SUCCESS && pipe != VK_NULL_HANDLE) {
                compiled_pipes_[key] = {pl, pipe, item.is_cs, item.fallback_ops};
                if (item.is_cs && item.fallback_ops <= 8u) {
                    std::lock_guard<std::mutex> clk(cs_mtx_);
                    ready_cs_ids_.insert(item.pso_id);
                } else if (!item.is_cs && item.fallback_ops <= 128u) {
                    std::lock_guard<std::mutex> clk(cs_mtx_);
                    ready_vs_ids_.insert(item.pso_id);
                }
                size_t tot = compiled_pipes_.size();
                if (tot <= 16 || (tot % 16) == 0) {
                    std::fprintf(stderr, "[VK-RDNA2-PIPE] Compiled pso=#%lu %s (%zuB SPV) -> RTX OK (total=%zu)\n",
                                 item.pso_id, item.is_cs ? "CS" : "VS", item.spv.size() * 4, tot);
                    std::fflush(stderr);
                }
            } else {
                vkDestroyPipelineLayout(dev, pl, nullptr);
            }
        }
    }

    static void build_mvp(float out[16], const float eye[3], const float tgt[3], const float up[3],
                          float fovy, float aspect, float zn, float zf) {
        auto norm = [](float v[3]) {
            float l = std::sqrt(v[0]*v[0] + v[1]*v[1] + v[2]*v[2]);
            if (l > 1e-6f) { v[0] /= l; v[1] /= l; v[2] /= l; }
        };
        float f[3] = {tgt[0] - eye[0], tgt[1] - eye[1], tgt[2] - eye[2]};
        norm(f);
        float s[3] = {f[1]*up[2] - f[2]*up[1], f[2]*up[0] - f[0]*up[2], f[0]*up[1] - f[1]*up[0]};
        norm(s);
        float u[3] = {s[1]*f[2] - s[2]*f[1], s[2]*f[0] - s[0]*f[2], s[0]*f[1] - s[1]*f[0]};

        float V[16] = {};
        V[0]  = s[0];  V[4]  = s[1];  V[8]  = s[2];  V[12] = -(s[0]*eye[0] + s[1]*eye[1] + s[2]*eye[2]);
        V[1]  = u[0];  V[5]  = u[1];  V[9]  = u[2];  V[13] = -(u[0]*eye[0] + u[1]*eye[1] + u[2]*eye[2]);
        V[2]  = -f[0]; V[6]  = -f[1]; V[10] = -f[2]; V[14] =  (f[0]*eye[0] + f[1]*eye[1] + f[2]*eye[2]);
        V[3]  = 0.0f;  V[7]  = 0.0f;  V[11] = 0.0f;  V[15] = 1.0f;

        float tan_h = std::tan(fovy * 0.5f);
        float P[16] = {};
        P[0]  = 1.0f / (aspect * tan_h);
        P[5]  = -1.0f / tan_h;
        P[10] = zn / (zf - zn);
        P[11] = -1.0f;
        P[14] = (zf * zn) / (zf - zn);

        for (int c = 0; c < 4; ++c) {
            for (int r = 0; r < 4; ++r) {
                float sum = 0.0f;
                for (int k = 0; k < 4; ++k) sum += P[k * 4 + r] * V[c * 4 + k];
                out[c * 4 + r] = sum;
            }
        }
    }

    void init_vulkan(VkDevice dev, VkPhysicalDevice phys, VkRenderPass rp_sc) {
        auto vs_spv = emit_basic_3d_vs_spv();
        auto fs_spv = emit_basic_3d_fs_spv();
        VkShaderModuleCreateInfo vsci{VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO, nullptr, 0, vs_spv.size() * 4, vs_spv.data()};
        VkShaderModuleCreateInfo fsci{VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO, nullptr, 0, fs_spv.size() * 4, fs_spv.data()};
        VkShaderModule vm = VK_NULL_HANDLE;
        if (vkCreateShaderModule(dev, &vsci, nullptr, &vm) != VK_SUCCESS ||
            vkCreateShaderModule(dev, &fsci, nullptr, &fs_mod_) != VK_SUCCESS) {
            init_failed_ = true; return;
        }

        VkPushConstantRange pcr{VK_SHADER_STAGE_VERTEX_BIT, 0, 64};
        VkPipelineLayoutCreateInfo plci{VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO, nullptr, 0, 0, nullptr, 1, &pcr};
        if (vkCreatePipelineLayout(dev, &plci, nullptr, &layout_) != VK_SUCCESS) {
            vkDestroyShaderModule(dev, vm, nullptr);
            init_failed_ = true; return;
        }

        VkPipelineShaderStageCreateInfo stages[2]{
            {VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO, nullptr, 0, VK_SHADER_STAGE_VERTEX_BIT,   vm, "main", nullptr},
            {VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO, nullptr, 0, VK_SHADER_STAGE_FRAGMENT_BIT, fs_mod_, "main", nullptr}
        };
        VkVertexInputBindingDescription vbd{0, sizeof(Vtx3D), VK_VERTEX_INPUT_RATE_VERTEX};
        VkVertexInputAttributeDescription vad[2]{
            {0, 0, VK_FORMAT_R32G32B32_SFLOAT,    0},
            {1, 0, VK_FORMAT_R32G32B32A32_SFLOAT, 12}
        };
        VkPipelineVertexInputStateCreateInfo vis{VK_STRUCTURE_TYPE_PIPELINE_VERTEX_INPUT_STATE_CREATE_INFO, nullptr, 0, 1, &vbd, 2, vad};
        VkPipelineInputAssemblyStateCreateInfo ias_tri{VK_STRUCTURE_TYPE_PIPELINE_INPUT_ASSEMBLY_STATE_CREATE_INFO, nullptr, 0, VK_PRIMITIVE_TOPOLOGY_TRIANGLE_LIST, VK_FALSE};
        VkPipelineInputAssemblyStateCreateInfo ias_lin{VK_STRUCTURE_TYPE_PIPELINE_INPUT_ASSEMBLY_STATE_CREATE_INFO, nullptr, 0, VK_PRIMITIVE_TOPOLOGY_LINE_LIST, VK_FALSE};
        VkPipelineViewportStateCreateInfo vps{VK_STRUCTURE_TYPE_PIPELINE_VIEWPORT_STATE_CREATE_INFO, nullptr, 0, 1, nullptr, 1, nullptr};
        VkPipelineRasterizationStateCreateInfo rs{VK_STRUCTURE_TYPE_PIPELINE_RASTERIZATION_STATE_CREATE_INFO, nullptr, 0, VK_FALSE, VK_FALSE, VK_POLYGON_MODE_FILL, VK_CULL_MODE_NONE, VK_FRONT_FACE_COUNTER_CLOCKWISE, VK_FALSE, 0, 0, 0, 1.0f};
        VkPipelineMultisampleStateCreateInfo ms{VK_STRUCTURE_TYPE_PIPELINE_MULTISAMPLE_STATE_CREATE_INFO, nullptr, 0, VK_SAMPLE_COUNT_1_BIT, VK_FALSE, 0, nullptr, VK_FALSE, VK_FALSE};
        VkPipelineColorBlendAttachmentState cba{VK_TRUE, VK_BLEND_FACTOR_SRC_ALPHA, VK_BLEND_FACTOR_ONE_MINUS_SRC_ALPHA, VK_BLEND_OP_ADD, VK_BLEND_FACTOR_ONE, VK_BLEND_FACTOR_ZERO, VK_BLEND_OP_ADD, 0xFu};
        VkPipelineColorBlendStateCreateInfo cbs{VK_STRUCTURE_TYPE_PIPELINE_COLOR_BLEND_STATE_CREATE_INFO, nullptr, 0, VK_FALSE, VK_LOGIC_OP_COPY, 1, &cba, {0,0,0,0}};
        VkDynamicState dyn[2] = {VK_DYNAMIC_STATE_VIEWPORT, VK_DYNAMIC_STATE_SCISSOR};
        VkPipelineDynamicStateCreateInfo ds{VK_STRUCTURE_TYPE_PIPELINE_DYNAMIC_STATE_CREATE_INFO, nullptr, 0, 2, dyn};

        VkPipelineDepthStencilStateCreateInfo dss_solid{
            VK_STRUCTURE_TYPE_PIPELINE_DEPTH_STENCIL_STATE_CREATE_INFO, nullptr, 0,
            VK_TRUE, VK_TRUE, VK_COMPARE_OP_GREATER_OR_EQUAL, VK_FALSE, VK_FALSE, {}, {}, 0.0f, 1.0f};
        VkPipelineDepthStencilStateCreateInfo dss_wire{
            VK_STRUCTURE_TYPE_PIPELINE_DEPTH_STENCIL_STATE_CREATE_INFO, nullptr, 0,
            VK_TRUE, VK_FALSE, VK_COMPARE_OP_GREATER_OR_EQUAL, VK_FALSE, VK_FALSE, {}, {}, 0.0f, 1.0f};
        VkGraphicsPipelineCreateInfo gpci{
            VK_STRUCTURE_TYPE_GRAPHICS_PIPELINE_CREATE_INFO, nullptr, 0,
            2, stages, &vis, &ias_tri, nullptr, &vps, &rs, &ms, &dss_solid, &cbs, &ds,
            layout_, rp_sc, 0, VK_NULL_HANDLE, -1
        };
        VkResult r1 = vkCreateGraphicsPipelines(dev, VK_NULL_HANDLE, 1, &gpci, nullptr, &pipe_solid_);
        gpci.pInputAssemblyState = &ias_lin;
        gpci.pDepthStencilState = &dss_wire;
        vkCreateGraphicsPipelines(dev, VK_NULL_HANDLE, 1, &gpci, nullptr, &pipe_wire_);
        vkDestroyShaderModule(dev, vm, nullptr);
        if (r1 != VK_SUCCESS ||
            !alloc_vtx_buf(dev, phys, kMaxSolidVtx, solid_buf_, solid_mem_, solid_ptr_) ||
            !alloc_vtx_buf(dev, phys, kMaxEdgeVtx,  edge_buf_,  edge_mem_,  edge_ptr_)) {
            init_failed_ = true; return;
        }

        init_ok_ = true;
        std::fprintf(stderr, "[VK-3D] Depth-Sorted Solid+Edge 3D + Live RDNA2 Pipeline Compiler ready\n");
        std::fflush(stderr);
    }
};

inline Scarlett3DPass g_3d_pass;

} // namespace rdna2
