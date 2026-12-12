#pragma once
// Native RDNA2 (GFX10.3) ISA Decoder + SPIR-V 1.3 Binary Builder for scarlett_host

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <initializer_list>
#include <string>
#include <vector>

namespace rdna2 {

enum class Encoding : uint8_t {
    UNKNOWN = 0,
    SOP2, SOPK, SOP1, SOPC, SOPP, SMEM,
    VOP2, VOP1, VOPC, VOP3, VOP3P, VINTRP,
    DS, FLAT, MUBUF, MTBUF, MIMG, EXP
};

struct Inst {
    uint32_t offset_bytes = 0;
    uint8_t  size_dwords  = 1;
    Encoding enc          = Encoding::UNKNOWN;
    uint16_t op           = 0;
    uint32_t w[5]         = {};
    uint32_t literal      = 0;
    bool     has_literal  = false;
};

struct ShaderAnalysis {
    uint32_t total_insts  = 0;
    uint32_t unknown_insts = 0;
    uint32_t smem_loads   = 0;
    uint32_t buf_ops      = 0;
    uint32_t img_ops      = 0;
    uint32_t flat_ops     = 0;
    uint32_t ds_ops       = 0;
    uint32_t exp_ops      = 0;
    uint32_t exp_targets_mask = 0; // bit i set if EXP target i (pos0=12, param0=32, mrt0=0)
    uint32_t max_sgpr     = 0;
    uint32_t max_vgpr     = 0;
    bool     has_endpgm   = false;
};

inline const char* enc_name(Encoding e) {
    switch (e) {
        case Encoding::SOP2:   return "SOP2";
        case Encoding::SOPK:   return "SOPK";
        case Encoding::SOP1:   return "SOP1";
        case Encoding::SOPC:   return "SOPC";
        case Encoding::SOPP:   return "SOPP";
        case Encoding::SMEM:   return "SMEM";
        case Encoding::VOP2:   return "VOP2";
        case Encoding::VOP1:   return "VOP1";
        case Encoding::VOPC:   return "VOPC";
        case Encoding::VOP3:   return "VOP3";
        case Encoding::VOP3P:  return "VOP3P";
        case Encoding::VINTRP: return "VINTRP";
        case Encoding::DS:     return "DS";
        case Encoding::FLAT:   return "FLAT";
        case Encoding::MUBUF:  return "MUBUF";
        case Encoding::MTBUF:  return "MTBUF";
        case Encoding::MIMG:   return "MIMG";
        case Encoding::EXP:    return "EXP";
        default:               return "UNK";
    }
}

inline bool src_takes_ext_dw(uint32_t src) {
    // 255 = literal32, 249 = SDWA, 250 = DPP16, 233/234 = DPP8
    return src == 255u || src == 249u || src == 250u || src == 233u || src == 234u;
}

inline std::vector<Inst> decode_stream(const uint32_t* words, size_t dword_count, ShaderAnalysis* out_stats = nullptr) {
    std::vector<Inst> out;
    if (!words || dword_count == 0) return out;
    ShaderAnalysis st{};
    size_t i = 0;
    while (i < dword_count) {
        uint32_t w0 = words[i];
        Inst ins{};
        ins.offset_bytes = static_cast<uint32_t>(i * 4u);
        ins.w[0] = w0;
        ins.size_dwords = 1;

        if ((w0 & 0x80000000u) == 0u) {
            uint32_t top7 = (w0 >> 25) & 0x7Fu;
            if (top7 == 0x3Fu) {
                ins.enc = Encoding::VOP1;
                ins.op  = static_cast<uint16_t>((w0 >> 9) & 0xFFu);
                uint32_t s0 = w0 & 0x1FFu;
                uint32_t vd = (w0 >> 17) & 0xFFu;
                if (vd > st.max_vgpr) st.max_vgpr = vd;
                if (src_takes_ext_dw(s0)) { ins.size_dwords = 2; ins.has_literal = (s0 == 255u); }
            } else if (top7 == 0x3Eu) {
                ins.enc = Encoding::VOPC;
                ins.op  = static_cast<uint16_t>((w0 >> 17) & 0xFFu);
                uint32_t s0 = w0 & 0x1FFu;
                if (src_takes_ext_dw(s0)) { ins.size_dwords = 2; ins.has_literal = (s0 == 255u); }
            } else {
                ins.enc = Encoding::VOP2;
                ins.op  = static_cast<uint16_t>((w0 >> 25) & 0x3Fu);
                uint32_t s0 = w0 & 0x1FFu;
                uint32_t vd = (w0 >> 17) & 0xFFu;
                if (vd > st.max_vgpr) st.max_vgpr = vd;
                bool imm_op = (ins.op == 44u || ins.op == 45u || ins.op == 55u || ins.op == 56u); // FMAMK/FMAAK F32/F16
                if (imm_op || src_takes_ext_dw(s0)) {
                    ins.size_dwords = 2;
                    ins.has_literal = (imm_op || s0 == 255u);
                }
            }
        } else if ((w0 >> 30) == 2u) {
            uint32_t top9 = (w0 >> 23) & 0x1FFu;
            if (top9 == 0x17Fu) {
                ins.enc = Encoding::SOPP;
                ins.op  = static_cast<uint16_t>((w0 >> 16) & 0x7Fu);
                if (ins.op == 1u) st.has_endpgm = true; // S_ENDPGM
            } else if (top9 == 0x17Eu) {
                ins.enc = Encoding::SOPC;
                ins.op  = static_cast<uint16_t>((w0 >> 16) & 0x7Fu);
                if ((w0 & 0xFFu) == 255u || ((w0 >> 8) & 0xFFu) == 255u) {
                    ins.size_dwords = 2; ins.has_literal = true;
                }
            } else if (top9 == 0x17Du) {
                ins.enc = Encoding::SOP1;
                ins.op  = static_cast<uint16_t>((w0 >> 8) & 0xFFu);
                uint32_t sd = (w0 >> 16) & 0x7Fu;
                if (sd < 106u && sd > st.max_sgpr) st.max_sgpr = sd;
                if ((w0 & 0xFFu) == 255u) { ins.size_dwords = 2; ins.has_literal = true; }
            } else if ((w0 >> 28) == 0xBu) {
                ins.enc = Encoding::SOPK;
                ins.op  = static_cast<uint16_t>((w0 >> 23) & 0x1Fu);
                uint32_t sd = (w0 >> 16) & 0x7Fu;
                if (sd < 106u && sd > st.max_sgpr) st.max_sgpr = sd;
                if (ins.op == 21u) { ins.size_dwords = 2; ins.has_literal = true; } // S_SETREG_IMM32_B32
            } else {
                ins.enc = Encoding::SOP2;
                ins.op  = static_cast<uint16_t>((w0 >> 23) & 0x7Fu);
                uint32_t sd = (w0 >> 16) & 0x7Fu;
                if (sd < 106u && sd > st.max_sgpr) st.max_sgpr = sd;
                if ((w0 & 0xFFu) == 255u || ((w0 >> 8) & 0xFFu) == 255u) {
                    ins.size_dwords = 2; ins.has_literal = true;
                }
            }
        } else {
            uint32_t top6 = (w0 >> 26) & 0x3Fu;
            switch (top6) {
                case 0x32u: ins.enc = Encoding::VINTRP; ins.op = (w0 >> 16) & 0x3u; ins.size_dwords = 1; break;
                case 0x33u:
                case 0x35u: {
                    ins.enc = (top6 == 0x33u) ? Encoding::VOP3P : Encoding::VOP3;
                    ins.op  = static_cast<uint16_t>((w0 >> 16) & 0x3FFu);
                    ins.size_dwords = 2;
                    uint32_t vd = w0 & 0xFFu;
                    if (vd > st.max_vgpr) st.max_vgpr = vd;
                    if (i + 1 < dword_count) {
                        uint32_t w1 = words[i + 1];
                        uint32_t s0 = w1 & 0x1FFu, s1 = (w1 >> 9) & 0x1FFu, s2 = (w1 >> 18) & 0x1FFu;
                        if (s0 == 255u || s1 == 255u || s2 == 255u) {
                            ins.size_dwords = 3; ins.has_literal = true;
                        }
                    }
                    break;
                }
                case 0x36u: ins.enc = Encoding::DS;    ins.op = (w0 >> 18) & 0xFFu; ins.size_dwords = 2; ++st.ds_ops; break;
                case 0x37u: ins.enc = Encoding::FLAT;  ins.op = (w0 >> 18) & 0x7Fu; ins.size_dwords = 2; ++st.flat_ops; break;
                case 0x38u: ins.enc = Encoding::MUBUF; ins.op = (w0 >> 18) & 0x7Fu; ins.size_dwords = 2; ++st.buf_ops; break;
                case 0x3Au: ins.enc = Encoding::MTBUF; ins.op = (w0 >> 15) & 0xFu;  ins.size_dwords = 2; ++st.buf_ops; break;
                case 0x3Cu: {
                    ins.enc = Encoding::MIMG;
                    ins.op  = static_cast<uint16_t>((w0 >> 18) & 0x7Fu);
                    uint32_t nsa_dw = (w0 >> 1) & 0x3u;
                    ins.size_dwords = static_cast<uint8_t>(2u + nsa_dw);
                    ++st.img_ops;
                    break;
                }
                case 0x3Du: ins.enc = Encoding::SMEM;  ins.op = (w0 >> 18) & 0xFFu; ins.size_dwords = 2; ++st.smem_loads; break;
                case 0x3Eu: {
                    ins.enc = Encoding::EXP;
                    uint32_t tgt = (w0 >> 4) & 0x3Fu;
                    ins.op = static_cast<uint16_t>(tgt);
                    ins.size_dwords = 2;
                    ++st.exp_ops;
                    if (tgt < 32u) st.exp_targets_mask |= (1u << tgt);
                    break;
                }
                default:
                    ins.enc = Encoding::UNKNOWN;
                    ins.size_dwords = 1;
                    ++st.unknown_insts;
                    break;
            }
        }

        if (i + ins.size_dwords > dword_count) {
            ins.size_dwords = static_cast<uint8_t>(dword_count - i);
        }
        for (uint8_t k = 0; k < ins.size_dwords && k < 5u; ++k) ins.w[k] = words[i + k];
        if (ins.has_literal && ins.size_dwords >= 2u) ins.literal = ins.w[ins.size_dwords - 1u];

        out.push_back(ins);
        ++st.total_insts;
        i += ins.size_dwords;
        if (ins.enc == Encoding::SOPP && ins.op == 1u) break; // stop at trailing padding after S_ENDPGM
    }
    if (out_stats) *out_stats = st;
    return out;
}

// ============================================================================
// Minimal SPIR-V 1.3 Binary Builder (for 3D Vulkan passes & lifted RDNA2 shaders)
// ============================================================================
class SpirvBuilder {
public:
    std::vector<uint32_t> caps, exts, models, entries, modes, decors, types, funcs;
    uint32_t next_id = 1;

    uint32_t id() { return next_id++; }

    static void emit(std::vector<uint32_t>& dst, uint16_t op, std::initializer_list<uint32_t> args) {
        dst.push_back((static_cast<uint32_t>(args.size() + 1u) << 16) | op);
        for (uint32_t a : args) dst.push_back(a);
    }

    static void emit_str(std::vector<uint32_t>& dst, const char* s) {
        size_t len = std::strlen(s) + 1u; // include null terminator
        size_t nwords = (len + 3u) / 4u;
        for (size_t w = 0; w < nwords; ++w) {
            uint32_t v = 0;
            for (size_t b = 0; b < 4u; ++b) {
                size_t idx = w * 4u + b;
                if (idx < len) v |= static_cast<uint32_t>(static_cast<uint8_t>(s[idx])) << (b * 8u);
            }
            dst.push_back(v);
        }
    }

    void entry_point(uint32_t exec_model, uint32_t fn_id, const char* name,
                     std::initializer_list<uint32_t> iface_ids) {
        size_t start = entries.size();
        entries.push_back(0); // placeholder header
        entries.push_back(exec_model);
        entries.push_back(fn_id);
        emit_str(entries, name);
        for (uint32_t x : iface_ids) entries.push_back(x);
        uint32_t wc = static_cast<uint32_t>(entries.size() - start);
        entries[start] = (wc << 16) | 15u; // OpEntryPoint
    }

    std::vector<uint32_t> finish() const {
        std::vector<uint32_t> spv;
        spv.reserve(5 + caps.size() + exts.size() + models.size() + entries.size() +
                    modes.size() + decors.size() + types.size() + funcs.size());
        spv.push_back(0x07230203u); // SPIR-V magic
        spv.push_back(0x00010300u); // SPIR-V 1.3
        spv.push_back(0u);          // generator
        spv.push_back(next_id);     // bound
        spv.push_back(0u);          // schema
        auto append = [&](const std::vector<uint32_t>& v) { spv.insert(spv.end(), v.begin(), v.end()); };
        append(caps); append(exts); append(models); append(entries);
        append(modes); append(decors); append(types); append(funcs);
        return spv;
    }
};

// Emit a valid SPIR-V 1.3 3D Vertex Shader:
//   layout(push_constant) uniform PC { mat4 mvp; } pc;
//   layout(location=0) in vec3 in_pos;
//   layout(location=1) in vec4 in_col;
//   layout(location=0) out vec4 out_col;
inline std::vector<uint32_t> emit_basic_3d_vs_spv() {
    SpirvBuilder b;
    SpirvBuilder::emit(b.caps,   17, {1});       // OpCapability Shader
    SpirvBuilder::emit(b.models, 14, {0, 1});    // OpMemoryModel Logical GLSL450

    uint32_t t_void = b.id(); SpirvBuilder::emit(b.types, 19, {t_void});
    uint32_t t_fn   = b.id(); SpirvBuilder::emit(b.types, 33, {t_fn, t_void});
    uint32_t t_f32  = b.id(); SpirvBuilder::emit(b.types, 22, {t_f32, 32});
    uint32_t t_i32  = b.id(); SpirvBuilder::emit(b.types, 21, {t_i32, 32, 1});
    uint32_t t_v3f  = b.id(); SpirvBuilder::emit(b.types, 23, {t_v3f, t_f32, 3});
    uint32_t t_v4f  = b.id(); SpirvBuilder::emit(b.types, 23, {t_v4f, t_f32, 4});
    uint32_t t_mat4 = b.id(); SpirvBuilder::emit(b.types, 24, {t_mat4, t_v4f, 4});

    uint32_t c_i0   = b.id(); SpirvBuilder::emit(b.types, 43, {t_i32, c_i0, 0});
    uint32_t c_1f   = b.id(); SpirvBuilder::emit(b.types, 43, {t_f32, c_1f, 0x3F800000u});

    // PushConstant struct { mat4 mvp; }
    uint32_t s_pc   = b.id(); SpirvBuilder::emit(b.types, 30, {s_pc, t_mat4});
    SpirvBuilder::emit(b.decors, 71, {s_pc, 2});             // Block
    SpirvBuilder::emit(b.decors, 72, {s_pc, 0, 5});          // ColMajor
    SpirvBuilder::emit(b.decors, 72, {s_pc, 0, 35, 0});      // Offset 0
    SpirvBuilder::emit(b.decors, 72, {s_pc, 0, 7, 16});      // MatrixStride 16
    uint32_t p_pc_s = b.id(); SpirvBuilder::emit(b.types, 32, {p_pc_s, 9, s_pc});
    uint32_t p_pc_m = b.id(); SpirvBuilder::emit(b.types, 32, {p_pc_m, 9, t_mat4});
    uint32_t v_pc   = b.id(); SpirvBuilder::emit(b.types, 59, {p_pc_s, v_pc, 9});

    // gl_PerVertex { vec4 gl_Position; }
    uint32_t s_pv   = b.id(); SpirvBuilder::emit(b.types, 30, {s_pv, t_v4f});
    SpirvBuilder::emit(b.decors, 71, {s_pv, 2});             // Block
    SpirvBuilder::emit(b.decors, 72, {s_pv, 0, 11, 0});      // BuiltIn Position
    uint32_t p_out_pv  = b.id(); SpirvBuilder::emit(b.types, 32, {p_out_pv, 3, s_pv});
    uint32_t p_out_v4f = b.id(); SpirvBuilder::emit(b.types, 32, {p_out_v4f, 3, t_v4f});
    uint32_t v_pv      = b.id(); SpirvBuilder::emit(b.types, 59, {p_out_pv, v_pv, 3});

    // Inputs / Outputs
    uint32_t p_in_v3f = b.id(); SpirvBuilder::emit(b.types, 32, {p_in_v3f, 1, t_v3f});
    uint32_t p_in_v4f = b.id(); SpirvBuilder::emit(b.types, 32, {p_in_v4f, 1, t_v4f});
    uint32_t v_pos    = b.id(); SpirvBuilder::emit(b.types, 59, {p_in_v3f, v_pos, 1});
    uint32_t v_col_in = b.id(); SpirvBuilder::emit(b.types, 59, {p_in_v4f, v_col_in, 1});
    uint32_t v_col_out= b.id(); SpirvBuilder::emit(b.types, 59, {p_out_v4f, v_col_out, 3});
    SpirvBuilder::emit(b.decors, 71, {v_pos,     30, 0}); // Location 0
    SpirvBuilder::emit(b.decors, 71, {v_col_in,  30, 1}); // Location 1
    SpirvBuilder::emit(b.decors, 71, {v_col_out, 30, 0}); // Location 0

    uint32_t fn_main = b.id();
    b.entry_point(0, fn_main, "main", {v_pv, v_pos, v_col_in, v_col_out});

    SpirvBuilder::emit(b.funcs, 54, {t_void, fn_main, 0, t_fn});
    uint32_t lbl = b.id(); SpirvBuilder::emit(b.funcs, 248, {lbl});
    uint32_t r_pos3 = b.id(); SpirvBuilder::emit(b.funcs, 61, {t_v3f, r_pos3, v_pos});
    uint32_t rx     = b.id(); SpirvBuilder::emit(b.funcs, 81, {t_f32, rx, r_pos3, 0});
    uint32_t ry     = b.id(); SpirvBuilder::emit(b.funcs, 81, {t_f32, ry, r_pos3, 1});
    uint32_t rz     = b.id(); SpirvBuilder::emit(b.funcs, 81, {t_f32, rz, r_pos3, 2});
    uint32_t r_pos4 = b.id(); SpirvBuilder::emit(b.funcs, 80, {t_v4f, r_pos4, rx, ry, rz, c_1f});
    uint32_t r_pm   = b.id(); SpirvBuilder::emit(b.funcs, 65, {p_pc_m, r_pm, v_pc, c_i0});
    uint32_t r_mvp  = b.id(); SpirvBuilder::emit(b.funcs, 61, {t_mat4, r_mvp, r_pm});
    uint32_t r_clip = b.id(); SpirvBuilder::emit(b.funcs, 145,{t_v4f, r_clip, r_mvp, r_pos4});
    uint32_t r_pgl  = b.id(); SpirvBuilder::emit(b.funcs, 65, {p_out_v4f, r_pgl, v_pv, c_i0});
    SpirvBuilder::emit(b.funcs, 62, {r_pgl, r_clip});
    uint32_t r_col  = b.id(); SpirvBuilder::emit(b.funcs, 61, {t_v4f, r_col, v_col_in});
    SpirvBuilder::emit(b.funcs, 62, {v_col_out, r_col});
    SpirvBuilder::emit(b.funcs, 253, {});
    SpirvBuilder::emit(b.funcs, 56,  {});
    return b.finish();
}

// Emit a valid SPIR-V 1.3 3D Fragment Shader: pass-through vertex color
inline std::vector<uint32_t> emit_basic_3d_fs_spv() {
    SpirvBuilder b;
    SpirvBuilder::emit(b.caps,   17, {1});       // OpCapability Shader
    SpirvBuilder::emit(b.models, 14, {0, 1});    // OpMemoryModel Logical GLSL450

    uint32_t t_void = b.id(); SpirvBuilder::emit(b.types, 19, {t_void});
    uint32_t t_fn   = b.id(); SpirvBuilder::emit(b.types, 33, {t_fn, t_void});
    uint32_t t_f32  = b.id(); SpirvBuilder::emit(b.types, 22, {t_f32, 32});
    uint32_t t_v4f  = b.id(); SpirvBuilder::emit(b.types, 23, {t_v4f, t_f32, 4});
    uint32_t p_in   = b.id(); SpirvBuilder::emit(b.types, 32, {p_in, 1, t_v4f});
    uint32_t p_out  = b.id(); SpirvBuilder::emit(b.types, 32, {p_out, 3, t_v4f});
    uint32_t v_in   = b.id(); SpirvBuilder::emit(b.types, 59, {p_in, v_in, 1});
    uint32_t v_out  = b.id(); SpirvBuilder::emit(b.types, 59, {p_out, v_out, 3});
    SpirvBuilder::emit(b.decors, 71, {v_in,  30, 0});
    SpirvBuilder::emit(b.decors, 71, {v_out, 30, 0});

    uint32_t fn_main = b.id();
    b.entry_point(4, fn_main, "main", {v_in, v_out});
    SpirvBuilder::emit(b.modes, 16, {fn_main, 7}); // OriginUpperLeft

    SpirvBuilder::emit(b.funcs, 54, {t_void, fn_main, 0, t_fn});
    uint32_t lbl = b.id(); SpirvBuilder::emit(b.funcs, 248, {lbl});
    uint32_t r_c = b.id(); SpirvBuilder::emit(b.funcs, 61, {t_v4f, r_c, v_in});
    SpirvBuilder::emit(b.funcs, 62, {v_out, r_c});
    SpirvBuilder::emit(b.funcs, 253, {});
    SpirvBuilder::emit(b.funcs, 56,  {});
    return b.finish();
}

} // namespace rdna2
