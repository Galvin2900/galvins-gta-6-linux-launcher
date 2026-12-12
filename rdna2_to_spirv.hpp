#pragma once
// Native RDNA2 (GFX10.3) ISA -> SPIR-V 1.5 (PhysicalStorageBuffer64) Compiler
// Translates decoded RDNA2 VS/CS instruction streams into executable Vulkan SPIR-V.

#include "rdna2_lifter.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <unordered_map>
#include <vector>

namespace rdna2 {

struct LiftResult {
    std::vector<uint32_t> spirv;
    uint32_t total_insts  = 0;
    uint32_t lifted_insts = 0;
    uint32_t skipped_nops = 0;
    uint32_t fallback_ops = 0;
    bool     has_pos_exp  = false;
    bool     ok           = false;
};

class Rdna2SpirvCompiler {
public:
    LiftResult compile_vs(const uint32_t* words, size_t dword_count) {
        return compile_stage(words, dword_count, false);
    }

    LiftResult compile_cs(const uint32_t* words, size_t dword_count) {
        return compile_stage(words, dword_count, true);
    }

private:
    SpirvBuilder b;
    uint32_t ext_glsl = 0;
    uint32_t t_void = 0, t_fn = 0, t_bool = 0;
    uint32_t t_u32 = 0, t_i32 = 0, t_u64 = 0, t_f32 = 0;
    uint32_t t_v2f = 0, t_v3u = 0, t_v4f = 0;
    uint32_t s_psb_u32 = 0, p_psb_s = 0, p_psb_u32 = 0;
    uint32_t p_pc_s = 0, p_pc_u32 = 0, v_pc = 0;
    uint32_t p_out_pv = 0, p_out_v4f = 0, v_pv = 0, v_col_out = 0;
    uint32_t v_vid = 0, v_iid = 0, v_gid = 0, v_lid = 0, v_wgid = 0;

    uint32_t c_false = 0, c_true = 0;
    uint32_t p_fn_u32 = 0, p_fn_u64 = 0, t_fn_xlat = 0, fn_xlat = 0;
    uint32_t c_u0 = 0, c_u1 = 0, c_u2 = 0, c_u4 = 0, c_u16 = 0, c_u24 = 0, c_u32_32 = 0;
    uint32_t c_u64_32 = 0;
    uint32_t c_f0 = 0, c_f1 = 0;

    std::unordered_map<uint32_t, uint32_t> const_u32_cache;
    std::unordered_map<uint64_t, uint32_t> const_u64_cache;

    uint32_t sgpr[106] = {};
    uint32_t vgpr[256] = {};
    uint32_t vcc_id = 0; // t_bool
    uint32_t scc_id = 0; // t_bool

    uint32_t get_u32(uint32_t v) {
        auto it = const_u32_cache.find(v);
        if (it != const_u32_cache.end()) return it->second;
        uint32_t r = b.id();
        SpirvBuilder::emit(b.types, 43, {t_u32, r, v});
        const_u32_cache[v] = r;
        return r;
    }

    uint32_t get_u64(uint64_t v) {
        auto it = const_u64_cache.find(v);
        if (it != const_u64_cache.end()) return it->second;
        uint32_t r = b.id();
        SpirvBuilder::emit(b.types, 43, {t_u64, r, static_cast<uint32_t>(v & 0xFFFFFFFFULL),
                                         static_cast<uint32_t>(v >> 32)});
        const_u64_cache[v] = r;
        return r;
    }

    uint32_t bitcast(uint32_t dst_t, uint32_t src_id) {
        uint32_t r = b.id();
        SpirvBuilder::emit(b.funcs, 124, {dst_t, r, src_id});
        return r;
    }

    uint32_t u32_to_f32(uint32_t u) { return bitcast(t_f32, u); }
    uint32_t f32_to_u32(uint32_t f) { return bitcast(t_u32, f); }
    uint32_t u32_to_i32(uint32_t u) { return bitcast(t_i32, u); }
    uint32_t i32_to_u32(uint32_t i) { return bitcast(t_u32, i); }

    uint32_t u32_to_u64(uint32_t u) {
        uint32_t r = b.id();
        SpirvBuilder::emit(b.funcs, 113, {t_u64, r, u}); // OpUConvert
        return r;
    }

    uint32_t glsl_op(uint32_t op, uint32_t rt, std::initializer_list<uint32_t> args) {
        uint32_t r = b.id();
        std::vector<uint32_t> a{rt, r, ext_glsl, op};
        for (uint32_t x : args) a.push_back(x);
        b.funcs.push_back((static_cast<uint32_t>(a.size() + 1u) << 16) | 12u); // OpExtInst
        for (uint32_t x : a) b.funcs.push_back(x);
        return r;
    }

    uint32_t make_addr64(uint32_t lo_u32, uint32_t hi_u32, bool mask_48 = true) {
        uint32_t hi_clean = hi_u32;
        if (mask_48) {
            hi_clean = b.id();
            SpirvBuilder::emit(b.funcs, 199, {t_u32, hi_clean, hi_u32, get_u32(0xFFFFu)});
        }
        uint32_t lo64 = u32_to_u64(lo_u32);
        uint32_t hi64 = u32_to_u64(hi_clean);
        uint32_t sh   = b.id(); SpirvBuilder::emit(b.funcs, 196, {t_u64, sh, hi64, c_u64_32});
        uint32_t res  = b.id(); SpirvBuilder::emit(b.funcs, 197, {t_u64, res, lo64, sh});
        return res;
    }

    uint32_t add_u64(uint32_t a, uint32_t b_id) {
        uint32_t r = b.id();
        SpirvBuilder::emit(b.funcs, 128, {t_u64, r, a, b_id});
        return r;
    }

    uint32_t psb_load_u32_raw(uint32_t bda64) {
        uint32_t ptr_s = b.id(); SpirvBuilder::emit(b.funcs, 120, {p_psb_s, ptr_s, bda64});
        uint32_t ptr_u = b.id(); SpirvBuilder::emit(b.funcs, 65,  {p_psb_u32, ptr_u, ptr_s, c_u0});
        uint32_t val   = b.id(); SpirvBuilder::emit(b.funcs, 61,  {t_u32, val, ptr_u, 2, 4}); // Aligned 4
        return val;
    }

    void psb_store_u32_raw(uint32_t bda64, uint32_t val_u32) {
        uint32_t ptr_s = b.id(); SpirvBuilder::emit(b.funcs, 120, {p_psb_s, ptr_s, bda64});
        uint32_t ptr_u = b.id(); SpirvBuilder::emit(b.funcs, 65,  {p_psb_u32, ptr_u, ptr_s, c_u0});
        SpirvBuilder::emit(b.funcs, 62, {ptr_u, val_u32, 2, 4}); // Aligned 4
    }

    uint32_t call_xlat(uint32_t guest_va64) {
        uint32_t r = b.id();
        SpirvBuilder::emit(b.funcs, 57, {t_u64, r, fn_xlat, guest_va64}); // OpFunctionCall
        return r;
    }

    uint32_t psb_load_u32(uint32_t guest_addr64) {
        return psb_load_u32_raw(call_xlat(guest_addr64));
    }

    void psb_store_u32(uint32_t guest_addr64, uint32_t val_u32) {
        psb_store_u32_raw(call_xlat(guest_addr64), val_u32);
    }

    void emit_xlat_function() {
        // uint64_t fn_xlat(uint64_t va): maps guest VA -> zero-copy gpu_bda (or safe scratch_bda)
        SpirvBuilder::emit(b.funcs, 54, {t_u64, fn_xlat, 0, t_fn_xlat});
        uint32_t p_va = b.id(); SpirvBuilder::emit(b.funcs, 55, {t_u64, p_va});
        uint32_t lbl_e    = b.id();
        uint32_t lbl_hdr  = b.id();
        uint32_t lbl_body = b.id();
        uint32_t lbl_cont = b.id();
        uint32_t lbl_exit = b.id();

        SpirvBuilder::emit(b.funcs, 248, {lbl_e});
        uint32_t var_i   = b.id(); SpirvBuilder::emit(b.funcs, 59, {p_fn_u32, var_i,   7});
        uint32_t var_res = b.id(); SpirvBuilder::emit(b.funcs, 59, {p_fn_u64, var_res, 7});

        auto load_pc = [&](uint32_t idx) {
            uint32_t p = b.id(); SpirvBuilder::emit(b.funcs, 65, {p_pc_u32, p, v_pc, c_u0, get_u32(idx)});
            uint32_t v = b.id(); SpirvBuilder::emit(b.funcs, 61, {t_u32, v, p});
            return v;
        };
        uint32_t tbl_bda = make_addr64(load_pc(24u), load_pc(25u), false);
        uint32_t scr_bda = make_addr64(load_pc(26u), load_pc(27u), false);
        uint32_t cnt_u32 = load_pc(28u);
        uint32_t lo32_hi = load_pc(29u);

        // If 0x10000000 <= va < 0x100000000, apply high 32-bit Scarlett ring prefix (e.g. 0x2d)
        uint32_t c_lt = b.id(); SpirvBuilder::emit(b.funcs, 176, {t_bool, c_lt, p_va, get_u64(0x100000000ULL)});
        uint32_t c_ge = b.id(); SpirvBuilder::emit(b.funcs, 174, {t_bool, c_ge, p_va, get_u64(0x10000000ULL)});
        uint32_t c_lo = b.id(); SpirvBuilder::emit(b.funcs, 167, {t_bool, c_lo, c_lt, c_ge});
        uint32_t hi64 = b.id(); SpirvBuilder::emit(b.funcs, 196, {t_u64, hi64, u32_to_u64(lo32_hi), c_u64_32});
        uint32_t va_o = b.id(); SpirvBuilder::emit(b.funcs, 197, {t_u64, va_o, p_va, hi64});
        uint32_t va_f = b.id(); SpirvBuilder::emit(b.funcs, 169, {t_u64, va_f, c_lo, va_o, p_va});

        SpirvBuilder::emit(b.funcs, 62, {var_i, c_u0});
        SpirvBuilder::emit(b.funcs, 62, {var_res, scr_bda});
        SpirvBuilder::emit(b.funcs, 249, {lbl_hdr});

        // Header
        SpirvBuilder::emit(b.funcs, 248, {lbl_hdr});
        uint32_t i_val = b.id(); SpirvBuilder::emit(b.funcs, 61, {t_u32, i_val, var_i});
        uint32_t cond  = b.id(); SpirvBuilder::emit(b.funcs, 176, {t_bool, cond, i_val, cnt_u32});
        SpirvBuilder::emit(b.funcs, 246, {lbl_exit, lbl_cont, 0}); // OpLoopMerge
        SpirvBuilder::emit(b.funcs, 250, {cond, lbl_body, lbl_exit});

        // Body: each AddrMapEntry is 32 bytes { u64 guest_va, u64 size, u64 gpu_bda, u64 pad }
        SpirvBuilder::emit(b.funcs, 248, {lbl_body});
        uint32_t boff = b.id(); SpirvBuilder::emit(b.funcs, 196, {t_u64, boff, u32_to_u64(i_val), get_u64(5ULL)});
        uint32_t eptr = add_u64(tbl_bda, boff);
        uint32_t g_lo = psb_load_u32_raw(eptr);
        uint32_t g_hi = psb_load_u32_raw(add_u64(eptr, get_u64(4ULL)));
        uint32_t s_lo = psb_load_u32_raw(add_u64(eptr, get_u64(8ULL)));
        uint32_t s_hi = psb_load_u32_raw(add_u64(eptr, get_u64(12ULL)));
        uint32_t b_lo = psb_load_u32_raw(add_u64(eptr, get_u64(16ULL)));
        uint32_t b_hi = psb_load_u32_raw(add_u64(eptr, get_u64(20ULL)));
        uint32_t g_base = make_addr64(g_lo, g_hi, false);
        uint32_t g_size = make_addr64(s_lo, s_hi, false);
        uint32_t b_base = make_addr64(b_lo, b_hi, false);

        uint32_t off  = b.id(); SpirvBuilder::emit(b.funcs, 130, {t_u64, off, va_f, g_base});
        uint32_t ge   = b.id(); SpirvBuilder::emit(b.funcs, 174, {t_bool, ge, va_f, g_base});
        uint32_t lt   = b.id(); SpirvBuilder::emit(b.funcs, 176, {t_bool, lt, off, g_size});
        uint32_t hit  = b.id(); SpirvBuilder::emit(b.funcs, 167, {t_bool, hit, ge, lt});
        uint32_t cand = add_u64(b_base, off);
        uint32_t cur  = b.id(); SpirvBuilder::emit(b.funcs, 61, {t_u64, cur, var_res});
        uint32_t nxt  = b.id(); SpirvBuilder::emit(b.funcs, 169, {t_u64, nxt, hit, cand, cur});
        SpirvBuilder::emit(b.funcs, 62, {var_res, nxt});
        SpirvBuilder::emit(b.funcs, 249, {lbl_cont});

        // Continue
        SpirvBuilder::emit(b.funcs, 248, {lbl_cont});
        uint32_t i_nxt = b.id(); SpirvBuilder::emit(b.funcs, 128, {t_u32, i_nxt, i_val, c_u1});
        SpirvBuilder::emit(b.funcs, 62, {var_i, i_nxt});
        SpirvBuilder::emit(b.funcs, 249, {lbl_hdr});

        // Exit
        SpirvBuilder::emit(b.funcs, 248, {lbl_exit});
        uint32_t ret_v = b.id(); SpirvBuilder::emit(b.funcs, 61, {t_u64, ret_v, var_res});
        SpirvBuilder::emit(b.funcs, 254, {ret_v}); // OpReturnValue
        SpirvBuilder::emit(b.funcs, 56,  {});
    }

    static uint32_t inline_const_bits(uint32_t code) {
        if (code >= 128u && code <= 192u) return code - 128u;
        if (code >= 193u && code <= 208u) return static_cast<uint32_t>(-static_cast<int32_t>(code - 192u));
        switch (code) {
            case 240u: return 0x3F000000u; //  0.5f
            case 241u: return 0xBF000000u; // -0.5f
            case 242u: return 0x3F800000u; //  1.0f
            case 243u: return 0xBF800000u; // -1.0f
            case 244u: return 0x40000000u; //  2.0f
            case 245u: return 0xC0000000u; // -2.0f
            case 246u: return 0x40800000u; //  4.0f
            case 247u: return 0xC0800000u; // -4.0f
            case 248u: return 0x3E22F983u; //  1/(2*pi)
            default:   return 0u;
        }
    }

    // Read a 9-bit RDNA2 source operand as raw t_u32 bits
    uint32_t read_src_u32(uint32_t code, uint32_t lit) {
        if (code < 106u) return sgpr[code];
        if (code == 106u) {
            uint32_t r = b.id(); SpirvBuilder::emit(b.funcs, 169, {t_u32, r, vcc_id, c_u1, c_u0});
            return r;
        }
        if (code >= 256u && code < 512u) return vgpr[code - 256u];
        if (code == 255u) return get_u32(lit);
        if (code == 124u || code == 125u) return c_u0; // M0 / NULL
        return get_u32(inline_const_bits(code));
    }

    uint32_t read_src_f32(uint32_t code, uint32_t lit, bool do_abs = false, bool do_neg = false) {
        uint32_t f = u32_to_f32(read_src_u32(code, lit));
        if (do_abs) f = glsl_op(4u, t_f32, {f}); // FAbs
        if (do_neg) {
            uint32_t nf = b.id();
            SpirvBuilder::emit(b.funcs, 127, {t_f32, nf, f}); // OpFNegate
            f = nf;
        }
        return f;
    }

    uint32_t maybe_clamp_f32(uint32_t f, bool clamp) {
        if (!clamp) return f;
        return glsl_op(43u, t_f32, {f, c_f0, c_f1}); // FClamp(f, 0.0, 1.0)
    }

    // GFX10 V_CMP_CLASS_F16 / V_CMP_CLASS_F32: bitmask test of IEEE-754 float class against mask_u32
    // Bits: 0=sNaN, 1=qNaN, 2=-inf, 3=-norm, 4=-sub, 5=-0, 6=+0, 7=+sub, 8=+norm, 9=+inf
    uint32_t emit_cmp_class(uint32_t s0_code, uint32_t lit, uint32_t mask_u32, bool is_f16) {
        auto classify_const = [&](uint32_t bits) -> uint32_t {
            if (is_f16) {
                uint32_t s = (bits >> 15) & 1u, e = (bits >> 10) & 0x1Fu, m = bits & 0x3FFu;
                if (e == 0x1Fu) return (m == 0u) ? (s ? (1u << 2) : (1u << 9)) : ((m & 0x200u) ? (1u << 1) : (1u << 0));
                if (e == 0u)    return (m == 0u) ? (s ? (1u << 5) : (1u << 6)) : (s ? (1u << 4) : (1u << 7));
                return s ? (1u << 3) : (1u << 8);
            } else {
                uint32_t s = (bits >> 31) & 1u, e = (bits >> 23) & 0xFFu, m = bits & 0x7FFFFFu;
                if (e == 0xFFu) return (m == 0u) ? (s ? (1u << 2) : (1u << 9)) : ((m & 0x400000u) ? (1u << 1) : (1u << 0));
                if (e == 0u)    return (m == 0u) ? (s ? (1u << 5) : (1u << 6)) : (s ? (1u << 4) : (1u << 7));
                return s ? (1u << 3) : (1u << 8);
            }
        };
        if (s0_code == 255u || (s0_code >= 128u && s0_code < 255u)) {
            uint32_t bits = (s0_code == 255u) ? lit : inline_const_bits(s0_code);
            uint32_t cbit = classify_const(bits);
            uint32_t a = b.id(); SpirvBuilder::emit(b.funcs, 199, {t_u32, a, mask_u32, get_u32(cbit)});
            uint32_t r = b.id(); SpirvBuilder::emit(b.funcs, 171, {t_bool, r, a, c_u0});
            return r;
        }
        uint32_t val = read_src_u32(s0_code, lit);
        uint32_t s_sh = is_f16 ? 15u : 31u, e_sh = is_f16 ? 10u : 23u;
        uint32_t e_mk = is_f16 ? 0x1Fu : 0xFFu, m_mk = is_f16 ? 0x3FFu : 0x7FFFFFu, q_mk = is_f16 ? 0x200u : 0x400000u;
        uint32_t s_u = b.id(); SpirvBuilder::emit(b.funcs, 194, {t_u32, s_u, val, get_u32(s_sh)});
        uint32_t s_b = b.id(); SpirvBuilder::emit(b.funcs, 199, {t_u32, s_b, s_u, c_u1});
        uint32_t neg = b.id(); SpirvBuilder::emit(b.funcs, 171, {t_bool, neg, s_b, c_u0});
        uint32_t e_u = b.id(); SpirvBuilder::emit(b.funcs, 194, {t_u32, e_u, val, get_u32(e_sh)});
        uint32_t exp = b.id(); SpirvBuilder::emit(b.funcs, 199, {t_u32, exp, e_u, get_u32(e_mk)});
        uint32_t mnt = b.id(); SpirvBuilder::emit(b.funcs, 199, {t_u32, mnt, val, get_u32(m_mk)});
        uint32_t q_u = b.id(); SpirvBuilder::emit(b.funcs, 199, {t_u32, q_u, mnt, get_u32(q_mk)});
        uint32_t is_e_max = b.id(); SpirvBuilder::emit(b.funcs, 170, {t_bool, is_e_max, exp, get_u32(e_mk)});
        uint32_t is_e_zr  = b.id(); SpirvBuilder::emit(b.funcs, 170, {t_bool, is_e_zr,  exp, c_u0});
        uint32_t is_m_zr  = b.id(); SpirvBuilder::emit(b.funcs, 170, {t_bool, is_m_zr,  mnt, c_u0});
        uint32_t is_qnan  = b.id(); SpirvBuilder::emit(b.funcs, 171, {t_bool, is_qnan,  q_u, c_u0});
        uint32_t b_nan    = b.id(); SpirvBuilder::emit(b.funcs, 169, {t_u32, b_nan,  is_qnan, get_u32(1u << 1), get_u32(1u << 0)});
        uint32_t b_inf    = b.id(); SpirvBuilder::emit(b.funcs, 169, {t_u32, b_inf,  neg,     get_u32(1u << 2), get_u32(1u << 9)});
        uint32_t b_emax   = b.id(); SpirvBuilder::emit(b.funcs, 169, {t_u32, b_emax, is_m_zr, b_inf, b_nan});
        uint32_t b_zero   = b.id(); SpirvBuilder::emit(b.funcs, 169, {t_u32, b_zero, neg,     get_u32(1u << 5), get_u32(1u << 6)});
        uint32_t b_sub    = b.id(); SpirvBuilder::emit(b.funcs, 169, {t_u32, b_sub,  neg,     get_u32(1u << 4), get_u32(1u << 7)});
        uint32_t b_ezr    = b.id(); SpirvBuilder::emit(b.funcs, 169, {t_u32, b_ezr,  is_m_zr, b_zero, b_sub});
        uint32_t b_norm   = b.id(); SpirvBuilder::emit(b.funcs, 169, {t_u32, b_norm, neg,     get_u32(1u << 3), get_u32(1u << 8)});
        uint32_t b_nz     = b.id(); SpirvBuilder::emit(b.funcs, 169, {t_u32, b_nz,   is_e_zr, b_ezr, b_norm});
        uint32_t cbit     = b.id(); SpirvBuilder::emit(b.funcs, 169, {t_u32, cbit,   is_e_max, b_emax, b_nz});
        uint32_t a        = b.id(); SpirvBuilder::emit(b.funcs, 199, {t_u32, a, mask_u32, cbit});
        uint32_t r        = b.id(); SpirvBuilder::emit(b.funcs, 171, {t_bool, r, a, c_u0});
        return r;
    }

    void write_sgpr(uint32_t idx, uint32_t val_u32) {
        if (idx < 106u) sgpr[idx] = val_u32;
    }
    void write_vgpr(uint32_t idx, uint32_t val_u32) {
        if (idx < 256u) vgpr[idx] = val_u32;
    }

    void setup_module(bool is_cs) {
        SpirvBuilder::emit(b.caps, 17, {1});    // Shader
        SpirvBuilder::emit(b.caps, 17, {11});   // Int64
        SpirvBuilder::emit(b.caps, 17, {5347}); // PhysicalStorageBufferAddresses

        // OpExtInstImport "GLSL.std.450"
        ext_glsl = b.id();
        {
            size_t st = b.exts.size();
            b.exts.push_back(0);
            b.exts.push_back(ext_glsl);
            SpirvBuilder::emit_str(b.exts, "GLSL.std.450");
            b.exts[st] = (static_cast<uint32_t>(b.exts.size() - st) << 16) | 11u;
        }
        SpirvBuilder::emit(b.models, 14, {5348, 1}); // PhysicalStorageBuffer64 GLSL450

        t_void = b.id(); SpirvBuilder::emit(b.types, 19, {t_void});
        t_fn   = b.id(); SpirvBuilder::emit(b.types, 33, {t_fn, t_void});
        t_bool = b.id(); SpirvBuilder::emit(b.types, 20, {t_bool});
        t_u32  = b.id(); SpirvBuilder::emit(b.types, 21, {t_u32, 32, 0});
        t_i32  = b.id(); SpirvBuilder::emit(b.types, 21, {t_i32, 32, 1});
        t_u64  = b.id(); SpirvBuilder::emit(b.types, 21, {t_u64, 64, 0});
        t_f32  = b.id(); SpirvBuilder::emit(b.types, 22, {t_f32, 32});
        t_v2f  = b.id(); SpirvBuilder::emit(b.types, 23, {t_v2f, t_f32, 2});
        t_v3u  = b.id(); SpirvBuilder::emit(b.types, 23, {t_v3u, t_u32, 3});
        t_v4f  = b.id(); SpirvBuilder::emit(b.types, 23, {t_v4f, t_f32, 4});

        c_false  = b.id(); SpirvBuilder::emit(b.types, 42, {t_bool, c_false});
        c_true   = b.id(); SpirvBuilder::emit(b.types, 41, {t_bool, c_true});
        c_u0     = get_u32(0u);
        c_u1     = get_u32(1u);
        c_u2     = get_u32(2u);
        c_u4     = get_u32(4u);
        c_u16    = get_u32(16u);
        c_u24    = get_u32(24u);
        c_u32_32 = get_u32(32u);
        c_u64_32 = get_u64(32ULL);
        c_f0     = b.id(); SpirvBuilder::emit(b.types, 43, {t_f32, c_f0, 0x00000000u});
        c_f1     = b.id(); SpirvBuilder::emit(b.types, 43, {t_f32, c_f1, 0x3F800000u});
        p_fn_u32 = b.id(); SpirvBuilder::emit(b.types, 32, {p_fn_u32, 7, t_u32});
        p_fn_u64 = b.id(); SpirvBuilder::emit(b.types, 32, {p_fn_u64, 7, t_u64});
        t_fn_xlat = b.id(); SpirvBuilder::emit(b.types, 33, {t_fn_xlat, t_u64, t_u64});
        fn_xlat   = b.id();

        // PhysicalStorageBuffer u32 block struct
        s_psb_u32 = b.id(); SpirvBuilder::emit(b.types, 30, {s_psb_u32, t_u32});
        SpirvBuilder::emit(b.decors, 71, {s_psb_u32, 2});         // Block
        SpirvBuilder::emit(b.decors, 72, {s_psb_u32, 0, 35, 0});  // Offset 0
        p_psb_s   = b.id(); SpirvBuilder::emit(b.types, 32, {p_psb_s,   5349, s_psb_u32});
        p_psb_u32 = b.id(); SpirvBuilder::emit(b.types, 32, {p_psb_u32, 5349, t_u32});

        // PushConstant { uint sgpr[32]; } (s[0..23] + table_bda[24..25] + scratch_bda[26..27] + count[28] + low32_hi[29])
        uint32_t t_arr24 = b.id(); SpirvBuilder::emit(b.types, 28, {t_arr24, t_u32, c_u32_32});
        SpirvBuilder::emit(b.decors, 71, {t_arr24, 6, 4}); // ArrayStride 4
        uint32_t s_pc = b.id(); SpirvBuilder::emit(b.types, 30, {s_pc, t_arr24});
        SpirvBuilder::emit(b.decors, 71, {s_pc, 2});        // Block
        SpirvBuilder::emit(b.decors, 72, {s_pc, 0, 35, 0}); // Offset 0
        p_pc_s   = b.id(); SpirvBuilder::emit(b.types, 32, {p_pc_s,   9, s_pc});
        p_pc_u32 = b.id(); SpirvBuilder::emit(b.types, 32, {p_pc_u32, 9, t_u32});
        v_pc     = b.id(); SpirvBuilder::emit(b.types, 59, {p_pc_s, v_pc, 9});

        if (!is_cs) {
            uint32_t p_in_i32 = b.id(); SpirvBuilder::emit(b.types, 32, {p_in_i32, 1, t_i32});
            v_vid = b.id(); SpirvBuilder::emit(b.types, 59, {p_in_i32, v_vid, 1});
            v_iid = b.id(); SpirvBuilder::emit(b.types, 59, {p_in_i32, v_iid, 1});
            SpirvBuilder::emit(b.decors, 71, {v_vid, 11, 42}); // BuiltIn VertexIndex
            SpirvBuilder::emit(b.decors, 71, {v_iid, 11, 43}); // BuiltIn InstanceIndex

            uint32_t s_pv = b.id(); SpirvBuilder::emit(b.types, 30, {s_pv, t_v4f});
            SpirvBuilder::emit(b.decors, 71, {s_pv, 2});
            SpirvBuilder::emit(b.decors, 72, {s_pv, 0, 11, 0}); // BuiltIn Position
            p_out_pv  = b.id(); SpirvBuilder::emit(b.types, 32, {p_out_pv,  3, s_pv});
            p_out_v4f = b.id(); SpirvBuilder::emit(b.types, 32, {p_out_v4f, 3, t_v4f});
            v_pv      = b.id(); SpirvBuilder::emit(b.types, 59, {p_out_pv,  v_pv, 3});
            v_col_out = b.id(); SpirvBuilder::emit(b.types, 59, {p_out_v4f, v_col_out, 3});
            SpirvBuilder::emit(b.decors, 71, {v_col_out, 30, 0}); // Location 0
        } else {
            uint32_t p_in_v3u = b.id(); SpirvBuilder::emit(b.types, 32, {p_in_v3u, 1, t_v3u});
            uint32_t p_in_u32 = b.id(); SpirvBuilder::emit(b.types, 32, {p_in_u32, 1, t_u32});
            v_gid  = b.id(); SpirvBuilder::emit(b.types, 59, {p_in_v3u, v_gid,  1});
            v_wgid = b.id(); SpirvBuilder::emit(b.types, 59, {p_in_v3u, v_wgid, 1});
            v_lid  = b.id(); SpirvBuilder::emit(b.types, 59, {p_in_u32, v_lid,  1});
            SpirvBuilder::emit(b.decors, 71, {v_gid,  11, 28}); // GlobalInvocationId
            SpirvBuilder::emit(b.decors, 71, {v_wgid, 11, 26}); // WorkgroupId
            SpirvBuilder::emit(b.decors, 71, {v_lid,  11, 29}); // LocalInvocationIndex
        }
    }

    LiftResult compile_stage(const uint32_t* words, size_t dword_count, bool is_cs) {
        LiftResult res{};
        auto insts = decode_stream(words, dword_count);
        if (insts.empty()) return res;

        setup_module(is_cs);

        uint32_t fn_main = b.id();
        if (!is_cs) {
            b.entry_point(0, fn_main, "main", {v_pc, v_vid, v_iid, v_pv, v_col_out});
        } else {
            b.entry_point(5, fn_main, "main", {v_pc, v_gid, v_wgid, v_lid});
            SpirvBuilder::emit(b.modes, 16, {fn_main, 17, 64, 1, 1}); // LocalSize 64,1,1
        }

        emit_xlat_function();
        SpirvBuilder::emit(b.funcs, 54, {t_void, fn_main, 0, t_fn});
        uint32_t lbl = b.id(); SpirvBuilder::emit(b.funcs, 248, {lbl});

        for (uint32_t i = 0; i < 106u; ++i) sgpr[i] = c_u0;
        for (uint32_t i = 0; i < 256u; ++i) vgpr[i] = c_u0;
        vcc_id = c_false;
        scc_id = c_false;

        // Seed s[0..23] from PushConstant root user-data
        for (uint32_t i = 0; i < 24u; ++i) {
            uint32_t p = b.id(); SpirvBuilder::emit(b.funcs, 65, {p_pc_u32, p, v_pc, c_u0, get_u32(i)});
            uint32_t v = b.id(); SpirvBuilder::emit(b.funcs, 61, {t_u32, v, p});
            sgpr[i] = v;
        }
        if (!is_cs) {
            uint32_t rv = b.id(); SpirvBuilder::emit(b.funcs, 61, {t_i32, rv, v_vid});
            uint32_t ri = b.id(); SpirvBuilder::emit(b.funcs, 61, {t_i32, ri, v_iid});
            vgpr[0] = i32_to_u32(rv);
            vgpr[3] = i32_to_u32(ri);
        } else {
            uint32_t rl = b.id(); SpirvBuilder::emit(b.funcs, 61, {t_u32, rl, v_lid});
            uint32_t rw = b.id(); SpirvBuilder::emit(b.funcs, 61, {t_v3u, rw, v_wgid});
            vgpr[0] = rl;
            uint32_t wx = b.id(); SpirvBuilder::emit(b.funcs, 81, {t_u32, wx, rw, 0});
            uint32_t wy = b.id(); SpirvBuilder::emit(b.funcs, 81, {t_u32, wy, rw, 1});
            uint32_t wz = b.id(); SpirvBuilder::emit(b.funcs, 81, {t_u32, wz, rw, 2});
            sgpr[12] = wx; sgpr[13] = wy; sgpr[14] = wz;
        }

        uint32_t pos_x = c_f0, pos_y = c_f0, pos_z = c_f0, pos_w = c_f1;
        uint32_t col_r = c_f1, col_g = c_f1, col_b = c_f1, col_a = c_f1;

        for (const auto& ins : insts) {
            ++res.total_insts;
            uint32_t w0 = ins.w[0], w1 = ins.w[1], lit = ins.literal;

            // Skip Xbox hash preamble (VOP3 op=0x180) and scheduling hints (SOPP waitcnt/clause/prio)
            if (ins.enc == Encoding::VOP3 && ins.op == 0x180u) { ++res.skipped_nops; continue; }
            if (ins.enc == Encoding::SOPP) {
                if (ins.op == 0x001u) { ++res.lifted_insts; break; } // S_ENDPGM
                if (ins.op == 0x000u || ins.op == 0x00cu || ins.op == 0x00fu ||
                    ins.op == 0x020u || ins.op == 0x021u) {
                    ++res.skipped_nops;
                    continue;
                }
                ++res.fallback_ops;
                continue;
            }

            bool handled = false;

            if (ins.enc == Encoding::SOP1) {
                uint32_t sd = (w0 >> 16) & 0x7Fu;
                uint32_t s0 = w0 & 0xFFu;
                if (ins.op == 0x03u) { // S_MOV_B32
                    write_sgpr(sd, read_src_u32(s0, lit)); handled = true;
                } else if (ins.op == 0x04u) { // S_MOV_B64
                    if (s0 < 105u) {
                        write_sgpr(sd, sgpr[s0]);
                        write_sgpr(sd + 1u, sgpr[s0 + 1u]);
                    } else {
                        uint32_t v = read_src_u32(s0, lit);
                        write_sgpr(sd, v); write_sgpr(sd + 1u, c_u0);
                    }
                    handled = true;
                } else if (ins.op == 0x07u) { // S_NOT_B32
                    uint32_t r = b.id(); SpirvBuilder::emit(b.funcs, 200, {t_u32, r, read_src_u32(s0, lit)});
                    write_sgpr(sd, r); handled = true;
                }
            } else if (ins.enc == Encoding::SOP2) {
                uint32_t sd = (w0 >> 16) & 0x7Fu;
                uint32_t a  = read_src_u32(w0 & 0xFFu, lit);
                uint32_t b2 = read_src_u32((w0 >> 8) & 0xFFu, lit);
                uint32_t r  = 0;
                switch (ins.op) {
                    case 0x00u: case 0x02u: r = b.id(); SpirvBuilder::emit(b.funcs, 128, {t_u32, r, a, b2}); handled = true; break; // S_ADD
                    case 0x01u: case 0x03u: r = b.id(); SpirvBuilder::emit(b.funcs, 130, {t_u32, r, a, b2}); handled = true; break; // S_SUB
                    case 0x07u: r = glsl_op(38u, t_u32, {a, b2}); handled = true; break; // S_MIN_U32
                    case 0x09u: r = glsl_op(41u, t_u32, {a, b2}); handled = true; break; // S_MAX_U32
                    case 0x0Au: r = b.id(); SpirvBuilder::emit(b.funcs, 169, {t_u32, r, scc_id, a, b2}); handled = true; break; // S_CSELECT_B32
                    case 0x0Eu: r = b.id(); SpirvBuilder::emit(b.funcs, 199, {t_u32, r, a, b2}); handled = true; break; // S_AND_B32
                    case 0x0Fu: case 0x11u: case 0x13u: { // S_AND_B64 / S_OR_B64 / S_XOR_B64
                        uint16_t sop = (ins.op == 0x0Fu) ? 199 : ((ins.op == 0x11u) ? 197 : 198);
                        uint32_t s0c = w0 & 0xFFu, s1c = (w0 >> 8) & 0xFFu;
                        uint32_t a_hi = (s0c < 105u) ? sgpr[s0c + 1u] : c_u0;
                        uint32_t b_hi = (s1c < 105u) ? sgpr[s1c + 1u] : c_u0;
                        uint32_t rlo = b.id(); SpirvBuilder::emit(b.funcs, sop, {t_u32, rlo, a, b2});
                        uint32_t rhi = b.id(); SpirvBuilder::emit(b.funcs, sop, {t_u32, rhi, a_hi, b_hi});
                        write_sgpr(sd, rlo); write_sgpr(sd + 1u, rhi);
                        r = 0; handled = true; break;
                    }
                    case 0x10u: r = b.id(); SpirvBuilder::emit(b.funcs, 197, {t_u32, r, a, b2}); handled = true; break; // S_OR_B32
                    case 0x12u: r = b.id(); SpirvBuilder::emit(b.funcs, 198, {t_u32, r, a, b2}); handled = true; break; // S_XOR_B32
                    case 0x0Bu: { // S_CSELECT_B64
                        uint32_t r0 = b.id(); SpirvBuilder::emit(b.funcs, 169, {t_u32, r0, scc_id, a, b2});
                        write_sgpr(sd, r0);
                        if (sd + 1u < 106u) write_sgpr(sd + 1u, c_u0);
                        handled = true; break;
                    }
                    case 0x14u: case 0x15u: { // S_ANDN2_B32 / S_ANDN2_B64: a & ~b2
                        uint32_t nb = b.id(); SpirvBuilder::emit(b.funcs, 200, {t_u32, nb, b2});
                        r = b.id(); SpirvBuilder::emit(b.funcs, 199, {t_u32, r, a, nb});
                        handled = true; break;
                    }
                    case 0x1Eu: { // GFX10 S_LSHL_B32
                        uint32_t sh = b.id(); SpirvBuilder::emit(b.funcs, 199, {t_u32, sh, b2, get_u32(31u)});
                        r = b.id(); SpirvBuilder::emit(b.funcs, 196, {t_u32, r, a, sh});
                        handled = true; break;
                    }
                    case 0x20u: { // GFX10 S_LSHR_B32
                        uint32_t sh = b.id(); SpirvBuilder::emit(b.funcs, 199, {t_u32, sh, b2, get_u32(31u)});
                        r = b.id(); SpirvBuilder::emit(b.funcs, 194, {t_u32, r, a, sh});
                        handled = true; break;
                    }
                    case 0x22u: { // GFX10 S_ASHR_I32
                        uint32_t sh = b.id(); SpirvBuilder::emit(b.funcs, 199, {t_u32, sh, b2, get_u32(31u)});
                        uint32_t sr = b.id(); SpirvBuilder::emit(b.funcs, 195, {t_i32, sr, u32_to_i32(a), sh});
                        r = i32_to_u32(sr); handled = true; break;
                    }
                    case 0x26u: r = b.id(); SpirvBuilder::emit(b.funcs, 132, {t_u32, r, a, b2}); handled = true; break; // S_MUL_I32
                    case 0x27u: { // S_BFE_U32: off = b2 & 31, width = (b2 >> 16) & 127
                        uint32_t off = b.id(); SpirvBuilder::emit(b.funcs, 199, {t_u32, off, b2, get_u32(31u)});
                        uint32_t wsh = b.id(); SpirvBuilder::emit(b.funcs, 194, {t_u32, wsh, b2, c_u16});
                        uint32_t wid = b.id(); SpirvBuilder::emit(b.funcs, 199, {t_u32, wid, wsh, get_u32(127u)});
                        r = b.id(); SpirvBuilder::emit(b.funcs, 203, {t_u32, r, a, off, wid});
                        handled = true; break;
                    }
                    default: break;
                }
                if (handled && r) write_sgpr(sd, r);
            } else if (ins.enc == Encoding::SOPC) {
                uint32_t a  = read_src_u32(w0 & 0xFFu, lit);
                uint32_t b2 = read_src_u32((w0 >> 8) & 0xFFu, lit);
                uint16_t cmp_op = 0;
                switch (ins.op) {
                    case 0x00u: case 0x06u: cmp_op = 170; break; // EQ
                    case 0x01u: case 0x07u: cmp_op = 171; break; // LG / NE
                    case 0x02u: cmp_op = 173; break; // GT_I32
                    case 0x03u: cmp_op = 175; break; // GE_I32
                    case 0x04u: cmp_op = 177; break; // LT_I32
                    case 0x05u: cmp_op = 179; break; // LE_I32
                    case 0x08u: cmp_op = 172; break; // GT_U32
                    case 0x09u: cmp_op = 174; break; // GE_U32
                    case 0x0Au: cmp_op = 176; break; // LT_U32
                    case 0x0Bu: cmp_op = 178; break; // LE_U32
                    default: break;
                }
                if (cmp_op) {
                    uint32_t r = b.id();
                    SpirvBuilder::emit(b.funcs, cmp_op, {t_bool, r, a, b2});
                    scc_id = r;
                    handled = true;
                }
            } else if (ins.enc == Encoding::SOPK) {
                uint32_t sd = (w0 >> 16) & 0x7Fu;
                int16_t simm = static_cast<int16_t>(w0 & 0xFFFFu);
                if (ins.op == 0x00u) { // S_MOVK_I32
                    write_sgpr(sd, get_u32(static_cast<uint32_t>(static_cast<int32_t>(simm)))); handled = true;
                } else if ((ins.op == 0x0Eu || ins.op == 0x0Fu || ins.op == 0x10u) && sd < 106u) { // S_ADDK_I32 / S_MULK_I32 (GCN3 + GFX10)
                    uint32_t r = b.id();
                    uint16_t spv_op = (ins.op == 0x0Eu) ? 128u : 132u;
                    SpirvBuilder::emit(b.funcs, spv_op,
                                       {t_u32, r, sgpr[sd], get_u32(static_cast<uint32_t>(static_cast<int32_t>(simm)))});
                    write_sgpr(sd, r); handled = true;
                }
            } else if (ins.enc == Encoding::SMEM) {
                uint32_t sd = (w0 >> 6) & 0x7Fu;
                uint32_t sb = (w0 & 0x3Fu) * 2u;
                int32_t imm = static_cast<int32_t>(w1 << 11) >> 11; // signed 21-bit offset
                uint32_t soff = (w1 >> 25) & 0x7Fu;
                uint32_t cnt = 0;
                if      (ins.op == 0x00u || ins.op == 0x08u) cnt = 1;
                else if (ins.op == 0x01u || ins.op == 0x09u) cnt = 2;
                else if (ins.op == 0x02u || ins.op == 0x0Au) cnt = 4;
                else if (ins.op == 0x03u || ins.op == 0x0Bu) cnt = 8;
                else if (ins.op == 0x04u || ins.op == 0x0Cu) cnt = 16;
                if (cnt > 0 && sb + 1u < 106u) {
                    uint32_t base_lo = sgpr[sb];
                    if (ins.op < 8u) { // S_LOAD aligns base_lo to 4 bytes
                        uint32_t tmp = b.id();
                        SpirvBuilder::emit(b.funcs, 199, {t_u32, tmp, base_lo, get_u32(0xFFFFFFFCu)});
                        base_lo = tmp;
                    }
                    uint32_t addr = make_addr64(base_lo, sgpr[sb + 1u], true);
                    if (imm != 0) addr = add_u64(addr, get_u64(static_cast<uint64_t>(static_cast<int64_t>(imm))));
                    if (soff < 106u) addr = add_u64(addr, u32_to_u64(sgpr[soff]));
                    for (uint32_t k = 0; k < cnt; ++k) {
                        uint32_t a_k = (k == 0) ? addr : add_u64(addr, get_u64(k * 4ULL));
                        write_sgpr(sd + k, psb_load_u32(a_k));
                    }
                    handled = true;
                }
            } else if (ins.enc == Encoding::VOP1) {
                uint32_t vd = (w0 >> 17) & 0xFFu;
                uint32_t s0 = w0 & 0x1FFu;
                switch (ins.op) {
                    case 0x01u: write_vgpr(vd, read_src_u32(s0, lit)); handled = true; break; // V_MOV_B32
                    case 0x05u: { // V_CVT_F32_I32
                        uint32_t f = b.id(); SpirvBuilder::emit(b.funcs, 111, {t_f32, f, u32_to_i32(read_src_u32(s0, lit))});
                        write_vgpr(vd, f32_to_u32(f)); handled = true; break;
                    }
                    case 0x06u: { // V_CVT_F32_U32
                        uint32_t f = b.id(); SpirvBuilder::emit(b.funcs, 112, {t_f32, f, read_src_u32(s0, lit)});
                        write_vgpr(vd, f32_to_u32(f)); handled = true; break;
                    }
                    case 0x07u: { // V_CVT_U32_F32
                        uint32_t u = b.id(); SpirvBuilder::emit(b.funcs, 109, {t_u32, u, read_src_f32(s0, lit)});
                        write_vgpr(vd, u); handled = true; break;
                    }
                    case 0x08u: { // V_CVT_I32_F32
                        uint32_t i = b.id(); SpirvBuilder::emit(b.funcs, 110, {t_i32, i, read_src_f32(s0, lit)});
                        write_vgpr(vd, i32_to_u32(i)); handled = true; break;
                    }
                    case 0x0Bu: { // V_CVT_F32_F16
                        uint32_t v2 = glsl_op(62u, t_v2f, {read_src_u32(s0, lit)});
                        uint32_t f  = b.id(); SpirvBuilder::emit(b.funcs, 81, {t_f32, f, v2, 0});
                        write_vgpr(vd, f32_to_u32(f)); handled = true; break;
                    }
                    case 0x11u: case 0x12u: case 0x13u: case 0x14u: { // V_CVT_F32_UBYTE0..3
                        uint32_t u = read_src_u32(s0, lit);
                        uint32_t sh_amt = (ins.op - 0x11u) * 8u;
                        if (sh_amt) {
                            uint32_t t = b.id(); SpirvBuilder::emit(b.funcs, 194, {t_u32, t, u, get_u32(sh_amt)});
                            u = t;
                        }
                        uint32_t by = b.id(); SpirvBuilder::emit(b.funcs, 199, {t_u32, by, u, get_u32(0xFFu)});
                        uint32_t f  = b.id(); SpirvBuilder::emit(b.funcs, 112, {t_f32, f, by});
                        write_vgpr(vd, f32_to_u32(f)); handled = true; break;
                    }
                    case 0x20u: write_vgpr(vd, f32_to_u32(glsl_op(10u, t_f32, {read_src_f32(s0, lit)}))); handled = true; break; // V_FRACT_F32
                    case 0x21u: write_vgpr(vd, f32_to_u32(glsl_op(9u,  t_f32, {read_src_f32(s0, lit)}))); handled = true; break; // V_TRUNC_F32
                    case 0x24u: write_vgpr(vd, f32_to_u32(glsl_op(8u,  t_f32, {read_src_f32(s0, lit)}))); handled = true; break; // V_FLOOR_F32
                    case 0x25u: write_vgpr(vd, f32_to_u32(glsl_op(29u, t_f32, {read_src_f32(s0, lit)}))); handled = true; break; // V_EXP_F32
                    case 0x27u: write_vgpr(vd, f32_to_u32(glsl_op(30u, t_f32, {read_src_f32(s0, lit)}))); handled = true; break; // V_LOG_F32
                    case 0x2Au: { // V_RCP_F32
                        uint32_t f = b.id(); SpirvBuilder::emit(b.funcs, 136, {t_f32, f, c_f1, read_src_f32(s0, lit)});
                        write_vgpr(vd, f32_to_u32(f)); handled = true; break;
                    }
                    case 0x2Eu: write_vgpr(vd, f32_to_u32(glsl_op(32u, t_f32, {read_src_f32(s0, lit)}))); handled = true; break; // V_RSQ_F32
                    case 0x33u: write_vgpr(vd, f32_to_u32(glsl_op(31u, t_f32, {read_src_f32(s0, lit)}))); handled = true; break; // V_SQRT_F32
                    case 0x35u: write_vgpr(vd, f32_to_u32(glsl_op(13u, t_f32, {read_src_f32(s0, lit)}))); handled = true; break; // V_SIN_F32
                    case 0x36u: write_vgpr(vd, f32_to_u32(glsl_op(14u, t_f32, {read_src_f32(s0, lit)}))); handled = true; break; // V_COS_F32
                    case 0x37u: { // V_NOT_B32
                        uint32_t r = b.id(); SpirvBuilder::emit(b.funcs, 200, {t_u32, r, read_src_u32(s0, lit)});
                        write_vgpr(vd, r); handled = true; break;
                    }
                    default: break;
                }
            } else if (ins.enc == Encoding::VOP2) {
                uint32_t vd = (w0 >> 17) & 0xFFu;
                uint32_t v1 = (w0 >> 9) & 0xFFu;
                uint32_t s0 = w0 & 0x1FFu;
                switch (ins.op) {
                    case 0x01u: { // V_CNDMASK_B32 (vcc ? v1 : s0)
                        uint32_t r = b.id(); SpirvBuilder::emit(b.funcs, 169, {t_u32, r, vcc_id, vgpr[v1], read_src_u32(s0, lit)});
                        write_vgpr(vd, r); handled = true; break;
                    }
                    case 0x03u: { // V_ADD_F32
                        uint32_t r = b.id(); SpirvBuilder::emit(b.funcs, 129, {t_f32, r, read_src_f32(s0, lit), u32_to_f32(vgpr[v1])});
                        write_vgpr(vd, f32_to_u32(r)); handled = true; break;
                    }
                    case 0x04u: { // V_SUB_F32
                        uint32_t r = b.id(); SpirvBuilder::emit(b.funcs, 131, {t_f32, r, read_src_f32(s0, lit), u32_to_f32(vgpr[v1])});
                        write_vgpr(vd, f32_to_u32(r)); handled = true; break;
                    }
                    case 0x05u: { // V_SUBREV_F32
                        uint32_t r = b.id(); SpirvBuilder::emit(b.funcs, 131, {t_f32, r, u32_to_f32(vgpr[v1]), read_src_f32(s0, lit)});
                        write_vgpr(vd, f32_to_u32(r)); handled = true; break;
                    }
                    case 0x07u: case 0x08u: { // V_MUL_LEGACY_F32 / V_MUL_F32
                        uint32_t r = b.id(); SpirvBuilder::emit(b.funcs, 133, {t_f32, r, read_src_f32(s0, lit), u32_to_f32(vgpr[v1])});
                        write_vgpr(vd, f32_to_u32(r)); handled = true; break;
                    }
                    case 0x0Fu: write_vgpr(vd, f32_to_u32(glsl_op(37u, t_f32, {read_src_f32(s0, lit), u32_to_f32(vgpr[v1])}))); handled = true; break;
                    case 0x10u: write_vgpr(vd, f32_to_u32(glsl_op(40u, t_f32, {read_src_f32(s0, lit), u32_to_f32(vgpr[v1])}))); handled = true; break;
                    case 0x13u: write_vgpr(vd, glsl_op(38u, t_u32, {read_src_u32(s0, lit), vgpr[v1]})); handled = true; break; // GFX10 V_MIN_U32
                    case 0x14u: write_vgpr(vd, glsl_op(41u, t_u32, {read_src_u32(s0, lit), vgpr[v1]})); handled = true; break; // GFX10 V_MAX_U32
                    case 0x16u: { // GFX10 V_LSHRREV_B32
                        uint32_t sh = b.id(); SpirvBuilder::emit(b.funcs, 199, {t_u32, sh, read_src_u32(s0, lit), get_u32(31u)});
                        uint32_t r  = b.id(); SpirvBuilder::emit(b.funcs, 194, {t_u32, r, vgpr[v1], sh});
                        write_vgpr(vd, r); handled = true; break;
                    }
                    case 0x0Bu: { // V_MUL_U32_U24
                        uint32_t a0 = b.id(); SpirvBuilder::emit(b.funcs, 199, {t_u32, a0, read_src_u32(s0, lit), get_u32(0xFFFFFFu)});
                        uint32_t b0 = b.id(); SpirvBuilder::emit(b.funcs, 199, {t_u32, b0, vgpr[v1], get_u32(0xFFFFFFu)});
                        uint32_t r  = b.id(); SpirvBuilder::emit(b.funcs, 132, {t_u32, r, a0, b0});
                        write_vgpr(vd, r); handled = true; break;
                    }
                    case 0x18u: { // GFX10 V_ASHRREV_I32
                        uint32_t sh = b.id(); SpirvBuilder::emit(b.funcs, 199, {t_u32, sh, read_src_u32(s0, lit), get_u32(31u)});
                        uint32_t r  = b.id(); SpirvBuilder::emit(b.funcs, 195, {t_i32, r, u32_to_i32(vgpr[v1]), sh});
                        write_vgpr(vd, i32_to_u32(r)); handled = true; break;
                    }
                    case 0x1Au: { // V_LSHLREV_B32
                        uint32_t sh = b.id(); SpirvBuilder::emit(b.funcs, 199, {t_u32, sh, read_src_u32(s0, lit), get_u32(31u)});
                        uint32_t r  = b.id(); SpirvBuilder::emit(b.funcs, 196, {t_u32, r, vgpr[v1], sh});
                        write_vgpr(vd, r); handled = true; break;
                    }
                    case 0x1Bu: { uint32_t r = b.id(); SpirvBuilder::emit(b.funcs, 199, {t_u32, r, read_src_u32(s0, lit), vgpr[v1]}); write_vgpr(vd, r); handled = true; break; }
                    case 0x1Cu: { uint32_t r = b.id(); SpirvBuilder::emit(b.funcs, 197, {t_u32, r, read_src_u32(s0, lit), vgpr[v1]}); write_vgpr(vd, r); handled = true; break; }
                    case 0x1Du: { uint32_t r = b.id(); SpirvBuilder::emit(b.funcs, 198, {t_u32, r, read_src_u32(s0, lit), vgpr[v1]}); write_vgpr(vd, r); handled = true; break; }
                    case 0x25u: { uint32_t r = b.id(); SpirvBuilder::emit(b.funcs, 128, {t_u32, r, read_src_u32(s0, lit), vgpr[v1]}); write_vgpr(vd, r); handled = true; break; } // V_ADD_NC_U32
                    case 0x26u: { uint32_t r = b.id(); SpirvBuilder::emit(b.funcs, 130, {t_u32, r, read_src_u32(s0, lit), vgpr[v1]}); write_vgpr(vd, r); handled = true; break; } // V_SUB_NC_U32
                    case 0x27u: { uint32_t r = b.id(); SpirvBuilder::emit(b.funcs, 130, {t_u32, r, vgpr[v1], read_src_u32(s0, lit)}); write_vgpr(vd, r); handled = true; break; } // V_SUBREV_NC_U32
                    case 0x2Bu: { // V_FMAC_F32: vdst = s0 * v1 + vdst
                        uint32_t r = glsl_op(50u, t_f32, {read_src_f32(s0, lit), u32_to_f32(vgpr[v1]), u32_to_f32(vgpr[vd])});
                        write_vgpr(vd, f32_to_u32(r)); handled = true; break;
                    }
                    case 0x2Cu: { // V_FMAMK_F32: vdst = s0 * lit + v1
                        uint32_t r = glsl_op(50u, t_f32, {read_src_f32(s0, 0), u32_to_f32(get_u32(lit)), u32_to_f32(vgpr[v1])});
                        write_vgpr(vd, f32_to_u32(r)); handled = true; break;
                    }
                    case 0x2Du: { // V_FMAAK_F32: vdst = s0 * v1 + lit
                        uint32_t r = glsl_op(50u, t_f32, {read_src_f32(s0, 0), u32_to_f32(vgpr[v1]), u32_to_f32(get_u32(lit))});
                        write_vgpr(vd, f32_to_u32(r)); handled = true; break;
                    }
                    default: break;
                }
            } else if (ins.enc == Encoding::VOPC) {
                uint32_t s0 = w0 & 0x1FFu;
                uint32_t v1 = (w0 >> 9) & 0xFFu;
                uint32_t f0 = read_src_f32(s0, lit), f1 = u32_to_f32(vgpr[v1]);
                uint32_t u0 = read_src_u32(s0, lit), u1 = vgpr[v1];
                uint16_t cmp_spv = 0;
                bool is_flt = true;
                switch (ins.op) {
                    case 0x01u: cmp_spv = 184; break; // V_CMP_LT_F32
                    case 0x02u: cmp_spv = 180; break; // V_CMP_EQ_F32
                    case 0x03u: cmp_spv = 188; break; // V_CMP_LE_F32
                    case 0x04u: cmp_spv = 186; break; // V_CMP_GT_F32
                    case 0x06u: cmp_spv = 190; break; // V_CMP_GE_F32
                    case 0x09u: case 0x0Du: cmp_spv = 183; break; // NEQ / NGE
                    case 0x81u: cmp_spv = 177; is_flt = false; break; // LT_I32
                    case 0x82u: cmp_spv = 170; is_flt = false; break; // EQ_I32
                    case 0x84u: cmp_spv = 173; is_flt = false; break; // GT_I32
                    case 0x85u: cmp_spv = 171; is_flt = false; break; // NE_I32
                    case 0xC1u: cmp_spv = 176; is_flt = false; break; // LT_U32
                    case 0xC2u: cmp_spv = 170; is_flt = false; break; // EQ_U32
                    case 0xC4u: cmp_spv = 172; is_flt = false; break; // GT_U32
                    case 0xC5u: cmp_spv = 171; is_flt = false; break; // NE_U32
                    case 0x88u: case 0x8Fu: { vcc_id = emit_cmp_class(s0, lit, u1, ins.op == 0x8Fu); handled = true; break; } // V_CMP_CLASS_F32/F16
                    default: break;
                }
                if (cmp_spv) {
                    uint32_t r = b.id();
                    SpirvBuilder::emit(b.funcs, cmp_spv, {t_bool, r, is_flt ? f0 : u0, is_flt ? f1 : u1});
                    vcc_id = r;
                    handled = true;
                }
            } else if (ins.enc == Encoding::VOP3) {
                uint32_t vd = w0 & 0xFFu;
                bool a0 = (w0 >> 8) & 1u, a1 = (w0 >> 9) & 1u, a2 = (w0 >> 10) & 1u;
                bool clmp = (w0 >> 15) & 1u;
                bool n0 = (w1 >> 29) & 1u, n1 = (w1 >> 30) & 1u, n2 = (w1 >> 31) & 1u;
                uint32_t s0 = w1 & 0x1FFu, s1 = (w1 >> 9) & 0x1FFu, s2 = (w1 >> 18) & 0x1FFu;
                // Patch 38: VOP3 V_CMP_* (op < 0x100) writing arbitrary SGPR sd (or vcc_lo=106)
                if (ins.op < 0x100u) {
                    uint32_t c_sd = w0 & 0x7Fu;
                    uint32_t cmp_spv = 0;
                    bool is_flt = true;
                    switch (ins.op) {
                        case 0x01u: cmp_spv = 184; break; // LT_F32
                        case 0x02u: cmp_spv = 180; break; // EQ_F32
                        case 0x03u: cmp_spv = 188; break; // LE_F32
                        case 0x04u: cmp_spv = 186; break; // GT_F32
                        case 0x05u: cmp_spv = 182; break; // LG_F32
                        case 0x06u: cmp_spv = 190; break; // GE_F32
                        case 0x09u: case 0x0Du: cmp_spv = 183; break; // NGE/NEQ_F32
                        case 0x81u: cmp_spv = 177; is_flt = false; break; // LT_I32
                        case 0x82u: cmp_spv = 170; is_flt = false; break; // EQ_I32
                        case 0x83u: cmp_spv = 179; is_flt = false; break; // LE_I32
                        case 0x84u: cmp_spv = 173; is_flt = false; break; // GT_I32
                        case 0x85u: cmp_spv = 171; is_flt = false; break; // NE_I32
                        case 0x86u: cmp_spv = 175; is_flt = false; break; // GE_I32
                        case 0xC1u: cmp_spv = 176; is_flt = false; break; // LT_U32
                        case 0xC2u: cmp_spv = 170; is_flt = false; break; // EQ_U32
                        case 0xC3u: cmp_spv = 178; is_flt = false; break; // LE_U32
                        case 0xC4u: cmp_spv = 172; is_flt = false; break; // GT_U32
                        case 0xC5u: cmp_spv = 171; is_flt = false; break; // NE_U32
                        case 0xC6u: cmp_spv = 174; is_flt = false; break; // GE_U32
                        default: break;
                    }
                    if (cmp_spv) {
                        uint32_t lhs = is_flt ? read_src_f32(s0, lit, a0, n0) : read_src_u32(s0, lit);
                        uint32_t rhs = is_flt ? read_src_f32(s1, lit, a1, n1) : read_src_u32(s1, lit);
                        uint32_t cb  = b.id(); SpirvBuilder::emit(b.funcs, cmp_spv, {t_bool, cb, lhs, rhs});
                        if (c_sd == 106u) {
                            vcc_id = cb;
                        } else if (c_sd < 106u) {
                            uint32_t cu = b.id(); SpirvBuilder::emit(b.funcs, 169, {t_u32, cu, cb, c_u1, c_u0});
                            write_sgpr(c_sd, cu);
                        }
                        handled = true;
                    } else if (ins.op == 0x88u || ins.op == 0x8Fu) {
                        uint32_t cb = emit_cmp_class(s0, lit, read_src_u32(s1, lit), ins.op == 0x8Fu);
                        if (c_sd == 106u) vcc_id = cb;
                        else if (c_sd < 106u) {
                            uint32_t cu = b.id(); SpirvBuilder::emit(b.funcs, 169, {t_u32, cu, cb, c_u1, c_u0});
                            write_sgpr(c_sd, cu);
                        }
                        handled = true;
                    }
                } else switch (ins.op) {
                    case 0x101u: { // V_CNDMASK_B32 (src2 ? s1 : s0)
                        uint32_t cond = vcc_id;
                        if (s2 != 106u && s2 < 106u) {
                            cond = b.id(); SpirvBuilder::emit(b.funcs, 171, {t_bool, cond, sgpr[s2], c_u0});
                        }
                        uint32_t r = b.id(); SpirvBuilder::emit(b.funcs, 169, {t_u32, r, cond, read_src_u32(s1, lit), read_src_u32(s0, lit)});
                        write_vgpr(vd, r); handled = true; break;
                    }
                    case 0x145u: case 0x146u: case 0x147u: { // V_CUBESC/TC/MA_F32 (UV helper)
                        write_vgpr(vd, f32_to_u32(c_f1)); handled = true; break;
                    }
                    case 0x103u: { // V_ADD_F32
                        uint32_t r = b.id(); SpirvBuilder::emit(b.funcs, 129, {t_f32, r, read_src_f32(s0, lit, a0, n0), read_src_f32(s1, lit, a1, n1)});
                        write_vgpr(vd, f32_to_u32(maybe_clamp_f32(r, clmp))); handled = true; break;
                    }
                    case 0x104u: { // V_SUB_F32
                        uint32_t r = b.id(); SpirvBuilder::emit(b.funcs, 131, {t_f32, r, read_src_f32(s0, lit, a0, n0), read_src_f32(s1, lit, a1, n1)});
                        write_vgpr(vd, f32_to_u32(maybe_clamp_f32(r, clmp))); handled = true; break;
                    }
                    case 0x107u: case 0x108u: { // V_MUL_F32
                        uint32_t r = b.id(); SpirvBuilder::emit(b.funcs, 133, {t_f32, r, read_src_f32(s0, lit, a0, n0), read_src_f32(s1, lit, a1, n1)});
                        write_vgpr(vd, f32_to_u32(maybe_clamp_f32(r, clmp))); handled = true; break;
                    }
                    case 0x10Fu: write_vgpr(vd, f32_to_u32(maybe_clamp_f32(glsl_op(37u, t_f32, {read_src_f32(s0, lit, a0, n0), read_src_f32(s1, lit, a1, n1)}), clmp))); handled = true; break;
                    case 0x110u: write_vgpr(vd, f32_to_u32(maybe_clamp_f32(glsl_op(40u, t_f32, {read_src_f32(s0, lit, a0, n0), read_src_f32(s1, lit, a1, n1)}), clmp))); handled = true; break;
                    case 0x105u: { // V_SUBREV_F32
                        uint32_t r = b.id(); SpirvBuilder::emit(b.funcs, 131, {t_f32, r, read_src_f32(s1, lit, a1, n1), read_src_f32(s0, lit, a0, n0)});
                        write_vgpr(vd, f32_to_u32(maybe_clamp_f32(r, clmp))); handled = true; break;
                    }
                    case 0x113u: write_vgpr(vd, glsl_op(38u, t_u32, {read_src_u32(s0, lit), read_src_u32(s1, lit)})); handled = true; break;
                    case 0x114u: write_vgpr(vd, glsl_op(41u, t_u32, {read_src_u32(s0, lit), read_src_u32(s1, lit)})); handled = true; break;
                    case 0x116u: { // GFX10 V_LSHRREV_B32
                        uint32_t sh = b.id(); SpirvBuilder::emit(b.funcs, 199, {t_u32, sh, read_src_u32(s0, lit), get_u32(31u)});
                        uint32_t r  = b.id(); SpirvBuilder::emit(b.funcs, 194, {t_u32, r, read_src_u32(s1, lit), sh});
                        write_vgpr(vd, r); handled = true; break;
                    }
                    case 0x118u: { // GFX10 V_ASHRREV_I32
                        uint32_t sh = b.id(); SpirvBuilder::emit(b.funcs, 199, {t_u32, sh, read_src_u32(s0, lit), get_u32(31u)});
                        uint32_t r  = b.id(); SpirvBuilder::emit(b.funcs, 195, {t_i32, r, u32_to_i32(read_src_u32(s1, lit)), sh});
                        write_vgpr(vd, i32_to_u32(r)); handled = true; break;
                    }
                    case 0x11Au: { // V_LSHLREV_B32
                        uint32_t sh = b.id(); SpirvBuilder::emit(b.funcs, 199, {t_u32, sh, read_src_u32(s0, lit), get_u32(31u)});
                        uint32_t r  = b.id(); SpirvBuilder::emit(b.funcs, 196, {t_u32, r, read_src_u32(s1, lit), sh});
                        write_vgpr(vd, r); handled = true; break;
                    }
                    case 0x11Bu: { uint32_t r = b.id(); SpirvBuilder::emit(b.funcs, 199, {t_u32, r, read_src_u32(s0, lit), read_src_u32(s1, lit)}); write_vgpr(vd, r); handled = true; break; }
                    case 0x11Cu: { uint32_t r = b.id(); SpirvBuilder::emit(b.funcs, 197, {t_u32, r, read_src_u32(s0, lit), read_src_u32(s1, lit)}); write_vgpr(vd, r); handled = true; break; }
                    case 0x11Du: { uint32_t r = b.id(); SpirvBuilder::emit(b.funcs, 198, {t_u32, r, read_src_u32(s0, lit), read_src_u32(s1, lit)}); write_vgpr(vd, r); handled = true; break; }
                    case 0x125u: { uint32_t r = b.id(); SpirvBuilder::emit(b.funcs, 128, {t_u32, r, read_src_u32(s0, lit), read_src_u32(s1, lit)}); write_vgpr(vd, r); handled = true; break; }
                    case 0x126u: { uint32_t r = b.id(); SpirvBuilder::emit(b.funcs, 130, {t_u32, r, read_src_u32(s0, lit), read_src_u32(s1, lit)}); write_vgpr(vd, r); handled = true; break; }
                    case 0x127u: { uint32_t r = b.id(); SpirvBuilder::emit(b.funcs, 130, {t_u32, r, read_src_u32(s1, lit), read_src_u32(s0, lit)}); write_vgpr(vd, r); handled = true; break; }
                    case 0x14Au: { // V_BFI_B32: (s0 & s1) | (~s0 & s2)
                        uint32_t m  = read_src_u32(s0, lit);
                        uint32_t nm = b.id(); SpirvBuilder::emit(b.funcs, 200, {t_u32, nm, m});
                        uint32_t a_ = b.id(); SpirvBuilder::emit(b.funcs, 199, {t_u32, a_, m,  read_src_u32(s1, lit)});
                        uint32_t b_ = b.id(); SpirvBuilder::emit(b.funcs, 199, {t_u32, b_, nm, read_src_u32(s2, lit)});
                        uint32_t r  = b.id(); SpirvBuilder::emit(b.funcs, 197, {t_u32, r,  a_, b_});
                        write_vgpr(vd, r); handled = true; break;
                    }
                    case 0x151u: { // V_MED3_F32
                        uint32_t f0 = read_src_f32(s0, lit, a0, n0), f1 = read_src_f32(s1, lit, a1, n1), f2 = read_src_f32(s2, lit, a2, n2);
                        uint32_t mn = glsl_op(37u, t_f32, {f0, f1});
                        uint32_t mx = glsl_op(40u, t_f32, {f0, f1});
                        uint32_t r  = glsl_op(37u, t_f32, {mx, glsl_op(40u, t_f32, {mn, f2})});
                        write_vgpr(vd, f32_to_u32(maybe_clamp_f32(r, clmp))); handled = true; break;
                    }
                    case 0x119u: { // V_ASHRREV_I32
                        uint32_t sh = b.id(); SpirvBuilder::emit(b.funcs, 199, {t_u32, sh, read_src_u32(s0, lit), get_u32(31u)});
                        uint32_t s  = b.id(); SpirvBuilder::emit(b.funcs, 195, {t_i32, s, u32_to_i32(read_src_u32(s1, lit)), sh});
                        write_vgpr(vd, i32_to_u32(s)); handled = true; break;
                    }
                    case 0x148u: { // V_BFE_U32
                        uint32_t r = b.id(); SpirvBuilder::emit(b.funcs, 203, {t_u32, r, read_src_u32(s0, lit), read_src_u32(s1, lit), read_src_u32(s2, lit)});
                        write_vgpr(vd, r); handled = true; break;
                    }
                    case 0x149u: { // V_BFE_I32
                        uint32_t s = b.id(); SpirvBuilder::emit(b.funcs, 202, {t_i32, s, u32_to_i32(read_src_u32(s0, lit)), read_src_u32(s1, lit), read_src_u32(s2, lit)});
                        write_vgpr(vd, i32_to_u32(s)); handled = true; break;
                    }
                    case 0x163u: { // V_BFM_B32: ((1u << (s0 & 31)) - 1u) << (s1 & 31)
                        uint32_t w  = b.id(); SpirvBuilder::emit(b.funcs, 199, {t_u32, w, read_src_u32(s0, lit), get_u32(31u)});
                        uint32_t o  = b.id(); SpirvBuilder::emit(b.funcs, 199, {t_u32, o, read_src_u32(s1, lit), get_u32(31u)});
                        uint32_t p2 = b.id(); SpirvBuilder::emit(b.funcs, 196, {t_u32, p2, c_u1, w});
                        uint32_t m  = b.id(); SpirvBuilder::emit(b.funcs, 130, {t_u32, m, p2, c_u1});
                        uint32_t r  = b.id(); SpirvBuilder::emit(b.funcs, 196, {t_u32, r, m, o});
                        write_vgpr(vd, r); handled = true; break;
                    }
                    case 0x14Bu: case 0x141u: { // V_FMA_F32 / V_MAD_LEGACY_F32
                        uint32_t r = glsl_op(50u, t_f32, {read_src_f32(s0, lit, a0, n0), read_src_f32(s1, lit, a1, n1), read_src_f32(s2, lit, a2, n2)});
                        write_vgpr(vd, f32_to_u32(maybe_clamp_f32(r, clmp))); handled = true; break;
                    }
                    case 0x169u: { // V_MUL_LO_U32
                        uint32_t r = b.id(); SpirvBuilder::emit(b.funcs, 132, {t_u32, r, read_src_u32(s0, lit), read_src_u32(s1, lit)});
                        write_vgpr(vd, r); handled = true; break;
                    }
                    case 0x16Au: { // GFX10 V_MUL_HI_U32
                        uint32_t a64  = u32_to_u64(read_src_u32(s0, lit));
                        uint32_t b64  = u32_to_u64(read_src_u32(s1, lit));
                        uint32_t p64  = b.id(); SpirvBuilder::emit(b.funcs, 132, {t_u64, p64, a64, b64});
                        uint32_t hi64 = b.id(); SpirvBuilder::emit(b.funcs, 194, {t_u64, hi64, p64, c_u64_32});
                        uint32_t r    = b.id(); SpirvBuilder::emit(b.funcs, 113, {t_u32, r, hi64});
                        write_vgpr(vd, r); handled = true; break;
                    }
                    case 0x181u: { // VOP3 V_MOV_B32
                        write_vgpr(vd, read_src_u32(s0, lit)); handled = true; break;
                    }
                    case 0x1AAu: { // VOP3 V_RCP_F32
                        uint32_t f = b.id(); SpirvBuilder::emit(b.funcs, 136, {t_f32, f, c_f1, read_src_f32(s0, lit, a0, n0)});
                        write_vgpr(vd, f32_to_u32(maybe_clamp_f32(f, clmp))); handled = true; break;
                    }
                    case 0x300u: { // V_ADD_CO_U32 / lane add
                        uint32_t r = b.id(); SpirvBuilder::emit(b.funcs, 128, {t_u32, r, read_src_u32(s0, lit), read_src_u32(s1, lit)});
                        write_vgpr(vd, r); handled = true; break;
                    }
                    case 0x346u: { // V_LSHL_ADD_U32: (s0 << (s1 & 31)) + s2
                        uint32_t sh = b.id(); SpirvBuilder::emit(b.funcs, 199, {t_u32, sh, read_src_u32(s1, lit), get_u32(31u)});
                        uint32_t ls = b.id(); SpirvBuilder::emit(b.funcs, 196, {t_u32, ls, read_src_u32(s0, lit), sh});
                        uint32_t r  = b.id(); SpirvBuilder::emit(b.funcs, 128, {t_u32, r, ls, read_src_u32(s2, lit)});
                        write_vgpr(vd, r); handled = true; break;
                    }
                    case 0x345u: { // V_AND_OR_B32: (s0 & s1) | s2
                        uint32_t an = b.id(); SpirvBuilder::emit(b.funcs, 199, {t_u32, an, read_src_u32(s0, lit), read_src_u32(s1, lit)});
                        uint32_t r  = b.id(); SpirvBuilder::emit(b.funcs, 197, {t_u32, r, an, read_src_u32(s2, lit)});
                        write_vgpr(vd, r); handled = true; break;
                    }
                    case 0x36Du: case 0x37Fu: { // GFX10 V_ADD3_U32: s0 + s1 + s2
                        uint32_t ab = b.id(); SpirvBuilder::emit(b.funcs, 128, {t_u32, ab, read_src_u32(s0, lit), read_src_u32(s1, lit)});
                        uint32_t r  = b.id(); SpirvBuilder::emit(b.funcs, 128, {t_u32, r, ab, read_src_u32(s2, lit)});
                        write_vgpr(vd, r); handled = true; break;
                    }
                    case 0x176u: { // V_MAD_U32_U24 / V_ADD3_U32
                        uint32_t p = b.id(); SpirvBuilder::emit(b.funcs, 132, {t_u32, p, read_src_u32(s0, lit), read_src_u32(s1, lit)});
                        uint32_t r = b.id(); SpirvBuilder::emit(b.funcs, 128, {t_u32, r, p, read_src_u32(s2, lit)});
                        write_vgpr(vd, r); handled = true; break;
                    }
                    default:
                        if (ins.op < 0x100u) { // VOP3-encoded VOPC comparison
                            uint32_t r = b.id();
                            SpirvBuilder::emit(b.funcs, 184, {t_bool, r, read_src_f32(s0, lit, a0, n0), read_src_f32(s1, lit, a1, n1)});
                            vcc_id = r;
                            handled = true;
                        }
                        break;
                }
            } else if (ins.enc == Encoding::MUBUF || ins.enc == Encoding::MTBUF) {
                uint32_t off12 = w0 & 0xFFFu;
                bool offen = (w0 >> 12) & 1u;
                bool idxen = (w0 >> 13) & 1u;
                uint32_t vaddr = w1 & 0xFFu;
                uint32_t vdata = (w1 >> 8) & 0xFFu;
                uint32_t srsrc = ((w1 >> 16) & 0x1Fu) * 4u;
                uint32_t soff  = (w1 >> 24) & 0xFFu;

                uint32_t cnt = 0;
                bool is_store = false;
                if (ins.enc == Encoding::MUBUF) {
                    if      (ins.op == 0x0Cu) cnt = 1; // BUFFER_LOAD_DWORD
                    else if (ins.op == 0x0Du) cnt = 2; // BUFFER_LOAD_DWORDX2
                    else if (ins.op == 0x0Eu) cnt = 3; // BUFFER_LOAD_DWORDX3
                    else if (ins.op == 0x0Fu) cnt = 4; // BUFFER_LOAD_DWORDX4
                    else if (ins.op >= 0x1Cu && ins.op <= 0x1Fu) { cnt = ins.op - 0x1Bu; is_store = true; }
                } else {
                    uint32_t op3 = (w0 >> 16) & 0x7u;
                    if (op3 <= 3u)      { cnt = op3 + 1u; }
                    else if (op3 <= 7u) { cnt = op3 - 3u; is_store = true; }
                }

                if (cnt > 0 && srsrc + 3u < 106u) {
                    uint32_t addr = make_addr64(sgpr[srsrc], sgpr[srsrc + 1u], true);
                    if (off12) addr = add_u64(addr, get_u64(off12));
                    if (soff != 128u) addr = add_u64(addr, u32_to_u64(read_src_u32(soff, 0)));
                    uint32_t va_reg = vaddr;
                    if (idxen) {
                        uint32_t sh = b.id(); SpirvBuilder::emit(b.funcs, 194, {t_u32, sh, sgpr[srsrc + 1u], c_u16});
                        uint32_t st = b.id(); SpirvBuilder::emit(b.funcs, 199, {t_u32, st, sh, get_u32(0x3FFFu)});
                        uint32_t bo = b.id(); SpirvBuilder::emit(b.funcs, 132, {t_u32, bo, vgpr[va_reg], st});
                        addr = add_u64(addr, u32_to_u64(bo));
                        ++va_reg;
                    }
                    if (offen && va_reg < 256u) {
                        addr = add_u64(addr, u32_to_u64(vgpr[va_reg]));
                    }
                    uint32_t dfmt = (ins.enc == Encoding::MTBUF) ? ((w0 >> 19) & 0x7Fu) : 0u;
                    if (ins.enc == Encoding::MTBUF && !is_store && dfmt == 0x47u) {
                        // GFX10 FORMAT_16_16_16_16_FLOAT (packed FP16 -> FP32 via UnpackHalf2x16)
                        uint32_t d0 = psb_load_u32(addr);
                        uint32_t v01 = glsl_op(62u, t_v2f, {d0});
                        uint32_t fx = b.id(); SpirvBuilder::emit(b.funcs, 81, {t_f32, fx, v01, 0});
                        write_vgpr(vdata & 0xFFu, f32_to_u32(fx));
                        if (cnt >= 2u) {
                            uint32_t fy = b.id(); SpirvBuilder::emit(b.funcs, 81, {t_f32, fy, v01, 1});
                            write_vgpr((vdata + 1u) & 0xFFu, f32_to_u32(fy));
                        }
                        if (cnt >= 3u) {
                            uint32_t d1 = psb_load_u32(add_u64(addr, get_u64(4ULL)));
                            uint32_t v23 = glsl_op(62u, t_v2f, {d1});
                            uint32_t fz = b.id(); SpirvBuilder::emit(b.funcs, 81, {t_f32, fz, v23, 0});
                            write_vgpr((vdata + 2u) & 0xFFu, f32_to_u32(fz));
                            if (cnt >= 4u) {
                                uint32_t fw = b.id(); SpirvBuilder::emit(b.funcs, 81, {t_f32, fw, v23, 1});
                                write_vgpr((vdata + 3u) & 0xFFu, f32_to_u32(fw));
                            }
                        }
                    } else if (ins.enc == Encoding::MTBUF && !is_store && dfmt == 0x38u) {
                        // GFX10 FORMAT_8_8_8_8_UNORM (4x uint8 / 255.0f)
                        uint32_t d0 = psb_load_u32(addr);
                        uint32_t inv255 = u32_to_f32(get_u32(0x3B808081u));
                        for (uint32_t k = 0; k < cnt; ++k) {
                            uint32_t u = d0;
                            if (k > 0u) {
                                uint32_t t = b.id(); SpirvBuilder::emit(b.funcs, 194, {t_u32, t, d0, get_u32(k * 8u)});
                                u = t;
                            }
                            uint32_t by = b.id(); SpirvBuilder::emit(b.funcs, 199, {t_u32, by, u, get_u32(0xFFu)});
                            uint32_t f  = b.id(); SpirvBuilder::emit(b.funcs, 112, {t_f32, f, by});
                            uint32_t fn = b.id(); SpirvBuilder::emit(b.funcs, 133, {t_f32, fn, f, inv255});
                            write_vgpr((vdata + k) & 0xFFu, f32_to_u32(fn));
                        }
                    } else {
                        for (uint32_t k = 0; k < cnt; ++k) {
                            uint32_t a_k = (k == 0) ? addr : add_u64(addr, get_u64(k * 4ULL));
                            if (is_store) psb_store_u32(a_k, vgpr[(vdata + k) & 0xFFu]);
                            else          write_vgpr((vdata + k) & 0xFFu, psb_load_u32(a_k));
                        }
                    }
                    handled = true;
                }
            } else if (ins.enc == Encoding::EXP && !is_cs) {
                uint32_t tgt = (w0 >> 4) & 0x3Fu;
                uint32_t vx = w1 & 0xFFu, vy = (w1 >> 8) & 0xFFu, vz = (w1 >> 16) & 0xFFu, vw = (w1 >> 24) & 0xFFu;
                if (tgt == 12u) { // POS0
                    pos_x = u32_to_f32(vgpr[vx]);
                    pos_y = u32_to_f32(vgpr[vy]);
                    pos_z = u32_to_f32(vgpr[vz]);
                    pos_w = u32_to_f32(vgpr[vw]);
                    res.has_pos_exp = true;
                    handled = true;
                } else if (tgt == 32u) { // PARAM0 -> color/varying
                    col_r = u32_to_f32(vgpr[vx]);
                    col_g = u32_to_f32(vgpr[vy]);
                    col_b = u32_to_f32(vgpr[vz]);
                    col_a = u32_to_f32(vgpr[vw]);
                    handled = true;
                } else {
                    handled = true; // other param exports
                }
            }

            if (handled) ++res.lifted_insts;
            else         ++res.fallback_ops;
        }

        if (!is_cs) {
            uint32_t neg_y  = b.id(); SpirvBuilder::emit(b.funcs, 127, {t_f32, neg_y, pos_y});
            uint32_t r_pos4 = b.id(); SpirvBuilder::emit(b.funcs, 80, {t_v4f, r_pos4, pos_x, neg_y, pos_z, pos_w});
            uint32_t r_pgl  = b.id(); SpirvBuilder::emit(b.funcs, 65, {p_out_v4f, r_pgl, v_pv, c_u0});
            SpirvBuilder::emit(b.funcs, 62, {r_pgl, r_pos4});
            uint32_t c_f25  = b.id(); SpirvBuilder::emit(b.types, 43, {t_f32, c_f25, 0x3E800000u});
            uint32_t cr_v   = glsl_op(43u, t_f32, {glsl_op(4u, t_f32, {col_r}), c_f25, c_f1});
            uint32_t cg_v   = glsl_op(43u, t_f32, {glsl_op(4u, t_f32, {col_g}), c_f25, c_f1});
            uint32_t cb_v   = glsl_op(43u, t_f32, {glsl_op(4u, t_f32, {col_b}), c_f25, c_f1});
            uint32_t r_col4 = b.id(); SpirvBuilder::emit(b.funcs, 80, {t_v4f, r_col4, cr_v, cg_v, cb_v, c_f1});
            SpirvBuilder::emit(b.funcs, 62, {v_col_out, r_col4});

            // Patch 39: GPU VS probe — write (pso_lo, vid, pos.xyzw, s12, s13) for vid < 4 when pc[30] != 0
            auto load_pc_m = [&](uint32_t idx) {
                uint32_t p = b.id(); SpirvBuilder::emit(b.funcs, 65, {p_pc_u32, p, v_pc, c_u0, get_u32(idx)});
                uint32_t v = b.id(); SpirvBuilder::emit(b.funcs, 61, {t_u32, v, p});
                return v;
            };
            uint32_t pr_off  = load_pc_m(30u);
            uint32_t pr_pso  = load_pc_m(31u);
            uint32_t pr_vidi = b.id(); SpirvBuilder::emit(b.funcs, 61, {t_i32, pr_vidi, v_vid});
            uint32_t pr_vidu = i32_to_u32(pr_vidi);
            uint32_t c_vlt   = b.id(); SpirvBuilder::emit(b.funcs, 176, {t_bool, c_vlt, pr_vidu, c_u4});
            uint32_t c_pen   = b.id(); SpirvBuilder::emit(b.funcs, 171, {t_bool, c_pen, pr_off, c_u0});
            uint32_t c_do    = b.id(); SpirvBuilder::emit(b.funcs, 167, {t_bool, c_do, c_vlt, c_pen});
            uint32_t lbl_pt  = b.id();
            uint32_t lbl_pe  = b.id();
            SpirvBuilder::emit(b.funcs, 247, {lbl_pe, 0}); // OpSelectionMerge
            SpirvBuilder::emit(b.funcs, 250, {c_do, lbl_pt, lbl_pe});
            SpirvBuilder::emit(b.funcs, 248, {lbl_pt});
            uint32_t pr_scr  = make_addr64(load_pc_m(26u), load_pc_m(27u), false);
            uint32_t pr_voff = b.id(); SpirvBuilder::emit(b.funcs, 196, {t_u64, pr_voff, u32_to_u64(pr_vidu), get_u64(5ULL)});
            uint32_t pr_base = add_u64(add_u64(pr_scr, u32_to_u64(pr_off)), pr_voff);
            psb_store_u32_raw(pr_base, pr_pso);
            psb_store_u32_raw(add_u64(pr_base, get_u64(4ULL)),  pr_vidu);
            psb_store_u32_raw(add_u64(pr_base, get_u64(8ULL)),  f32_to_u32(pos_x));
            psb_store_u32_raw(add_u64(pr_base, get_u64(12ULL)), f32_to_u32(pos_y));
            psb_store_u32_raw(add_u64(pr_base, get_u64(16ULL)), f32_to_u32(pos_z));
            psb_store_u32_raw(add_u64(pr_base, get_u64(20ULL)), f32_to_u32(pos_w));
            psb_store_u32_raw(add_u64(pr_base, get_u64(24ULL)), sgpr[12]);
            psb_store_u32_raw(add_u64(pr_base, get_u64(28ULL)), sgpr[13]);
            SpirvBuilder::emit(b.funcs, 249, {lbl_pe});
            SpirvBuilder::emit(b.funcs, 248, {lbl_pe});
        }
        SpirvBuilder::emit(b.funcs, 253, {});
        SpirvBuilder::emit(b.funcs, 56,  {});

        res.spirv = b.finish();
        if (res.spirv.size() >= 2) res.spirv[1] = 0x00010500u; // SPIR-V 1.5
        res.ok = !res.spirv.empty();
        return res;
    }
};

inline LiftResult lift_rdna2_to_spirv(const uint32_t* words, size_t dword_count, bool is_cs = false) {
    Rdna2SpirvCompiler cc;
    return is_cs ? cc.compile_cs(words, dword_count) : cc.compile_vs(words, dword_count);
}

} // namespace rdna2
