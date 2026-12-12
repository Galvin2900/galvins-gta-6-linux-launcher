#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <algorithm>
#include <asm/prctl.h>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <climits>
#include <sys/uio.h>
#include <dirent.h>
#include <dlfcn.h>
#include <cmath>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <linux/futex.h>
#include <memory>
#include <mutex>
#include <pthread.h>
#include <sched.h>
#include <string>
#include <sys/mman.h>
#include <zlib.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <ucontext.h>
#include <unistd.h>
#include <unordered_map>
#include <vector>
#include "scarlett_vk_window.hpp"
#include "rdna2_3d_runtime.hpp"
#include <setjmp.h>
#include <condition_variable>
#include <condition_variable>
static thread_local jmp_buf tl_crt_jmp;
static thread_local volatile sig_atomic_t tl_in_crt_shim = 0;
static thread_local const char* tl_crt_name = "";

static void dump_rdna2_pso_by_id(uint64_t id);

namespace fs = std::filesystem;

#pragma pack(push, 1)
struct DosHeader {
    uint16_t e_magic;
    uint8_t  pad[58];
    uint32_t e_lfanew;
};

struct FileHeader {
    uint16_t machine;
    uint16_t num_sections;
    uint32_t timestamp;
    uint32_t sym_ptr;
    uint32_t num_syms;
    uint16_t opt_hdr_size;
    uint16_t characteristics;
};

struct DataDir {
    uint32_t rva;
    uint32_t size;
};

struct OptHeader64 {
    uint16_t magic;
    uint8_t  pad1[14];
    uint32_t entry_rva;
    uint8_t  pad2[4];
    uint64_t image_base;
    uint32_t section_align;
    uint32_t file_align;
    uint8_t  pad3[16];
    uint32_t size_of_image;
    uint32_t size_of_headers;
    uint8_t  pad4[44];
    uint32_t num_rva_and_sizes;
    DataDir  dirs[16];
};

struct SectionHeader {
    char     name[8];
    uint32_t virtual_size;
    uint32_t virtual_addr;
    uint32_t raw_size;
    uint32_t raw_ptr;
    uint8_t  pad[12];
    uint32_t characteristics;
};

struct ImportDesc {
    uint32_t orig_first_thunk;
    uint32_t timestamp;
    uint32_t forwarder;
    uint32_t name_rva;
    uint32_t first_thunk;
};

struct TlsDir64 {
    uint64_t start_addr_raw;
    uint64_t end_addr_raw;
    uint64_t addr_of_index;
    uint64_t addr_of_callbacks;
    uint32_t size_of_zero_fill;
    uint32_t characteristics;
};

struct CacheDescriptor {
    uint8_t  level;
    uint8_t  associativity;
    uint16_t line_size;
    uint32_t size;
    uint32_t type;
};

struct SysLogicalProcInfo {
    uint64_t processor_mask;
    uint32_t relationship;
    uint32_t pad0;
    union {
        struct { uint8_t flags; uint8_t pad[15]; } core;
        struct { uint32_t node_number; uint32_t pad[3]; } numa;
        struct { CacheDescriptor desc; uint32_t pad; } cache;
        uint64_t reserved[2];
    };
};

struct MemoryStatusEx {
    uint32_t dwLength;
    uint32_t dwMemoryLoad;
    uint64_t ullTotalPhys;
    uint64_t ullAvailPhys;
    uint64_t ullTotalPageFile;
    uint64_t ullAvailPageFile;
    uint64_t ullTotalVirtual;
    uint64_t ullAvailVirtual;
    uint64_t ullAvailExtendedVirtual;
};

struct WinOverlapped {
    uint64_t Internal;
    uint64_t InternalHigh;
    uint32_t Offset;
    uint32_t OffsetHigh;
    void*    hEvent;
};

struct WinFindDataW {
    uint32_t dwFileAttributes;
    uint64_t ftCreationTime;
    uint64_t ftLastAccessTime;
    uint64_t ftLastWriteTime;
    uint32_t nFileSizeHigh;
    uint32_t nFileSizeLow;
    uint32_t dwReserved0;
    uint32_t dwReserved1;
    uint16_t cFileName[260];
    uint16_t cAlternateFileName[14];
};

struct WinFileAttrData {
    uint32_t dwFileAttributes;
    uint64_t ftCreationTime;
    uint64_t ftLastAccessTime;
    uint64_t ftLastWriteTime;
    uint32_t nFileSizeHigh;
    uint32_t nFileSizeLow;
};

struct SystemTime {
    uint16_t wYear, wMonth, wDayOfWeek, wDay;
    uint16_t wHour, wMinute, wSecond, wMilliseconds;
};

struct Guid {
    uint32_t d1;
    uint16_t d2;
    uint16_t d3;
    uint8_t  d4[8];
};
#pragma pack(pop)

static_assert(offsetof(OptHeader64, dirs) == 0x70, "PE32+ dirs offset mismatch");
static_assert(sizeof(SysLogicalProcInfo) == 32, "SLPI size mismatch");
static_assert(sizeof(MemoryStatusEx) == 64, "MEMORYSTATUSEX size mismatch");

struct alignas(64) FakePEB {
    uint8_t  inherited_addr_space;
    uint8_t  read_img_exec_opts;
    uint8_t  being_debugged;
    uint8_t  bit_field;
    uint32_t pad0;
    void*    mutant;
    void*    image_base_address;
    void*    ldr;
    void*    process_parameters;
    uint8_t  pad_rest[0x200];
};

struct alignas(64) FakeTEB {
    void*    seh_frame;
    void*    stack_base;
    void*    stack_limit;
    void*    subsystem_tib;
    void*    fiber_data;
    void*    arbitrary_ptr;
    void*    self_ptr;        // +0x30
    void*    env_ptr;
    uint64_t pid;
    uint64_t tid;
    void*    rpc_handle;
    void**   tls_array;       // +0x58
    FakePEB* peb_ptr;         // +0x60
    uint32_t last_error;      // +0x68
    uint32_t pad_end;
};

static_assert(offsetof(FakeTEB, self_ptr)   == 0x30, "TEB self_ptr mismatch");
static_assert(offsetof(FakeTEB, tls_array)  == 0x58, "TEB tls_array mismatch");
static_assert(offsetof(FakeTEB, peb_ptr)    == 0x60, "TEB peb_ptr mismatch");
static_assert(offsetof(FakeTEB, last_error) == 0x68, "TEB last_error mismatch");

struct ImportEntry {
    std::string dll;
    std::string name;
    bool        net_blocked;
    uint64_t    call_count;
};

// --- Global Runtime State ---
static uint8_t* g_image_base = nullptr;
static size_t   g_image_size = 0;
static fs::path g_game_dir;
static std::string g_exe_path_str;
static std::u16string g_exe_path_wstr;

static uint64_t g_tls_raw_start = 0;
static size_t   g_tls_raw_len   = 0;
static size_t   g_tls_total_len = 0;
static std::vector<uint64_t> g_tls_callbacks;

static FakePEB g_peb{};
static thread_local FakeTEB  t_teb{};
static thread_local void*    t_tls_ptrs[4]{};
static thread_local uint64_t t_tls_slots[1024]{};
static thread_local int      t_crt_errno = 0;
static thread_local uint32_t t_crt_doserrno = 0;

static int g_commode = 0;
static int g_fmode   = 0x4000;
static std::atomic<uint32_t> g_next_tls_slot{1};
static std::atomic<uint64_t> g_va_cursor{0x2000000000ULL}; // Sub-40-bit VA arena
static std::atomic<uint64_t> g_phys_page_cursor{0x1000};
static std::atomic<uint32_t> g_addr_futex[256];
static std::atomic<uint32_t> g_io_log_count{0};

static std::vector<ImportEntry> g_imports;
static std::unordered_map<std::string, void*> g_shims;

static std::mutex g_sync_mtx;
static std::unordered_map<void*, pthread_mutex_t*>  g_cs_map;
static std::unordered_map<void*, pthread_rwlock_t*> g_srw_map;
static std::unordered_map<void*, pthread_cond_t*>   g_cnd_map;
static std::unordered_map<void*, void*>             g_init_once_ctx;

// --- Kernel Handle Table ---
enum class HandleKind { Event, Semaphore, Mutex, Thread, File, Find };

struct ThreadStartGate {
    pthread_mutex_t mtx  = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t  cond = PTHREAD_COND_INITIALIZER;
    uint32_t        suspend_count = 0;
    uint32_t        real_tid = 0;
    bool            tid_ready = false;
};

struct KernelHandle {
    HandleKind      kind;
    pthread_mutex_t mtx;
    pthread_cond_t  cond;
    bool            manual_reset = false;
    bool            signaled     = false;
    int32_t         sem_count    = 0;
    int32_t         sem_max      = 1;
    uint64_t        owner_tid    = 0;
    uint32_t        lock_count   = 0;
    pthread_t       thread_id{};
    std::shared_ptr<ThreadStartGate> thread_gate;
    int             fd           = -1;
    std::vector<fs::path> find_entries;
    size_t          find_idx     = 0;
};

static std::mutex g_handle_mtx;
static std::atomic<uint64_t> g_next_handle{0x10000};
static std::unordered_map<uint64_t, KernelHandle*> g_handles;

static uint64_t alloc_handle(KernelHandle* h) {
    uint64_t id = g_next_handle.fetch_add(4);
    std::lock_guard<std::mutex> lk(g_handle_mtx);
    g_handles[id] = h;
    return id;
}

static KernelHandle* lookup_handle(void* raw) {
    uint64_t id = reinterpret_cast<uint64_t>(raw);
    std::lock_guard<std::mutex> lk(g_handle_mtx);
    auto it = g_handles.find(id);
    return (it != g_handles.end()) ? it->second : nullptr;
}

// --- Per-Thread TEB & .tls Setup ---
static void init_current_thread_teb() {
    if (g_tls_total_len > 0) {
        void* blk = std::calloc(1, g_tls_total_len + 64);
        if (g_tls_raw_len > 0) {
            std::memcpy(blk, reinterpret_cast<const void*>(g_tls_raw_start), g_tls_raw_len);
        }
        t_tls_ptrs[0] = blk;
    }
    int stack_probe = 0;
    t_teb.stack_base  = reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(&stack_probe) + 0x10000);
    t_teb.stack_limit = reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(&stack_probe) - 0x400000);
    t_teb.self_ptr    = &t_teb;
    t_teb.peb_ptr     = &g_peb;
    t_teb.tls_array   = t_tls_ptrs;
    t_teb.pid         = static_cast<uint64_t>(getpid());
    t_teb.tid         = static_cast<uint64_t>(syscall(SYS_gettid));
    syscall(SYS_arch_prctl, ARCH_SET_GS, reinterpret_cast<uintptr_t>(&t_teb));
}

// --- Helpers ---
static std::string utf16_to_utf8(const uint16_t* s) {
    if (!s) return {};
    std::string out;
    while (*s) {
        uint16_t c = *s++;
        if (c < 0x80) out.push_back(static_cast<char>(c));
        else if (c < 0x800) {
            out.push_back(static_cast<char>(0xC0 | (c >> 6)));
            out.push_back(static_cast<char>(0x80 | (c & 0x3F)));
        } else {
            out.push_back(static_cast<char>(0xE0 | (c >> 12)));
            out.push_back(static_cast<char>(0x80 | ((c >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (c & 0x3F)));
        }
    }
    return out;
}

static std::string format_guid(const Guid* g) {
    if (!g) return "{null}";
    char buf[64];
    std::snprintf(buf, sizeof(buf),
                  "{%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x}",
                  g->d1, g->d2, g->d3,
                  g->d4[0], g->d4[1], g->d4[2], g->d4[3],
                  g->d4[4], g->d4[5], g->d4[6], g->d4[7]);
    return std::string(buf);
}

static uint64_t timespec_to_filetime(const struct timespec& ts) {
    return (static_cast<uint64_t>(ts.tv_sec) + 11644473600ULL) * 10000000ULL
           + static_cast<uint64_t>(ts.tv_nsec) / 100ULL;
}

static fs::path resolve_guest_path(const std::string& win_path) {
    std::string p = win_path;
    std::replace(p.begin(), p.end(), '\\', '/');
    if (p.rfind("//?/", 0) == 0) p = p.substr(4);
    if (p.size() >= 2 && p[1] == ':') p = p.substr(2);
    while (!p.empty() && p[0] == '/') p.erase(p.begin());
    if (p.rfind("./", 0) == 0) p = p.substr(2);

    std::error_code ec;
    fs::path direct = g_game_dir / p;
    if (fs::exists(direct, ec)) return direct;

    // Also check parent folder if game/ is nested inside the main dump folder
    fs::path parent_direct = g_game_dir.parent_path() / p;
    if (fs::exists(parent_direct, ec)) return parent_direct;

    // Case-insensitive walk under g_game_dir
    fs::path cur = g_game_dir;
    size_t pos = 0;
    while (pos < p.size()) {
        size_t slash = p.find('/', pos);
        std::string comp = (slash == std::string::npos) ? p.substr(pos) : p.substr(pos, slash - pos);
        pos = (slash == std::string::npos) ? p.size() : slash + 1;
        if (comp.empty() || comp == ".") continue;
        if (comp == "..") { cur = cur.parent_path(); continue; }

        fs::path exact = cur / comp;
        if (fs::exists(exact, ec)) { cur = exact; continue; }

        bool matched = false;
        if (fs::is_directory(cur, ec)) {
            std::string comp_low = comp;
            std::transform(comp_low.begin(), comp_low.end(), comp_low.begin(),
                           [](unsigned char c) { return std::tolower(c); });
            for (const auto& de : fs::directory_iterator(cur, ec)) {
                std::string fn = de.path().filename().string();
                std::string fn_low = fn;
                std::transform(fn_low.begin(), fn_low.end(), fn_low.begin(),
                               [](unsigned char c) { return std::tolower(c); });
                if (fn_low == comp_low) {
                    cur = de.path();
                    matched = true;
                    break;
                }
            }
        }
        if (!matched) cur = exact;
    }
    return cur;
}

static bool wildcard_match(const std::string& pat, const std::string& str) {
    size_t p = 0, s = 0, star = std::string::npos, match = 0;
    while (s < str.size()) {
        if (p < pat.size() && (pat[p] == '?' || std::tolower((unsigned char)pat[p]) == std::tolower((unsigned char)str[s]))) {
            ++p; ++s;
        } else if (p < pat.size() && pat[p] == '*') {
            star = p++; match = s;
        } else if (star != std::string::npos) {
            p = star + 1; s = ++match;
        } else return false;
    }
    while (p < pat.size() && pat[p] == '*') ++p;
    return p == pat.size();
}

// --- Crash / Trap Decoder (with inline string peek for RDX/RCX) ---
static void try_peek_string(const char* reg_name, uint64_t addr, uint64_t rsp) {
    uint64_t base = reinterpret_cast<uint64_t>(g_image_base);
    bool in_img = (addr >= base && addr + 64 < base + g_image_size);
    bool in_stk = (rsp > 4096 && addr >= rsp - 4096 && addr + 64 < rsp + 65536);
    if (!in_img && !in_stk) return;

    const auto* s = reinterpret_cast<const char*>(addr);
    std::string ascii;
    for (int i = 0; i < 120 && s[i] >= 0x20 && s[i] <= 0x7E; ++i) ascii.push_back(s[i]);
    if (ascii.size() >= 3) {
        std::fprintf(stderr, "  Peek %s (ASCII): \"%s\"\n", reg_name, ascii.c_str());
        return;
    }
    const auto* ws = reinterpret_cast<const uint16_t*>(addr);
    std::string wout;
    for (int i = 0; i < 120 && ws[i] >= 0x20 && ws[i] <= 0x7E; ++i) wout.push_back(static_cast<char>(ws[i]));
    if (wout.size() >= 3) {
        std::fprintf(stderr, "  Peek %s (UTF16): \"%s\"\n", reg_name, wout.c_str());
    }
}


static void install_thread_altstack() {
    constexpr size_t kAltSize = 64 * 1024;
    void* mem = mmap(nullptr, kAltSize, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem != MAP_FAILED) {
        stack_t ss{};
        ss.ss_sp = mem;
        ss.ss_size = kAltSize;
        ss.ss_flags = 0;
        sigaltstack(&ss, nullptr);
    }
}

static bool g_skip_int3 = false;
static std::atomic<uint32_t> g_int3_skips{0};

static std::atomic<uint32_t> g_rai_calls{0};
static std::atomic<uint64_t> g_rai_total_bytes{0};

static uint8_t* g_bink_base = nullptr;
static size_t   g_bink_size = 0;

static std::atomic_flag g_trap_print_lock = ATOMIC_FLAG_INIT;
static std::atomic<uint64_t> g_anim_clamp_hits{0};

static bool safe_read_guest(uint64_t addr, void* out, size_t sz) {
    if (addr < 0x100000000ULL || addr > 0x7fffffffffffULL) return false;
    struct iovec local{ out, sz };
    struct iovec remote{ reinterpret_cast<void*>(addr), sz };
    return process_vm_readv(getpid(), &local, 1, &remote, 1, 0) == static_cast<ssize_t>(sz);
}

static void dump_reg_mem(const char* name, uint64_t addr) {
    uint64_t q[8]{};
    if (!safe_read_guest(addr, q, sizeof(q))) return;
    std::fprintf(stderr, "  [MEM %s=0x%016lx] %016lx %016lx %016lx %016lx | %016lx %016lx %016lx %016lx\n",
                 name, addr, q[0], q[1], q[2], q[3], q[4], q[5], q[6], q[7]);
}


struct X64MemDecode {
    uint8_t len       = 0;
    int8_t  zero_greg = -1; // ucontext gregs[] index to zero on bad load / call
    bool    is_cmp    = false;
    bool    is_jmp_ind = false;
    bool    is_rep_str = false;
};

static X64MemDecode decode_x64_mem_inst(const uint8_t* ip) {
    X64MemDecode res{};
    static const int8_t kRegMap[16] = {
        REG_RAX, REG_RCX, REG_RDX, REG_RBX, -1, REG_RBP, REG_RSI, REG_RDI,
        REG_R8,  REG_R9,  REG_R10, REG_R11, REG_R12, REG_R13, REG_R14, REG_R15
    };
    int pos = 0;
    bool has_66 = false, has_67 = false;
    bool rex_r = false;
    while (pos < 8) {
        uint8_t b = ip[pos];
        if (b == 0x66) { has_66 = true; ++pos; }
        else if (b == 0x67) { has_67 = true; ++pos; }
        else if (b == 0xF0 || b == 0xF2 || b == 0xF3 ||
                 b == 0x2E || b == 0x36 || b == 0x3E || b == 0x26 || b == 0x64 || b == 0x65) { ++pos; }
        else break;
    }
    bool is_vex = false;
    uint8_t vex_map = 0;
    if (ip[pos] == 0xC5) { // 2-byte VEX (0F map)
        is_vex = true; vex_map = 1; pos += 2;
    } else if (ip[pos] == 0xC4) { // 3-byte VEX
        is_vex = true; vex_map = ip[pos + 1] & 0x1Fu; pos += 3;
    } else if (ip[pos] == 0x62) { // 4-byte EVEX
        is_vex = true; vex_map = ip[pos + 1] & 0x07u; pos += 4;
    } else if ((ip[pos] & 0xF0u) == 0x40u) {
        rex_r = (ip[pos] & 0x04u) != 0;
        ++pos;
    }

    auto parse_modrm = [&](int& p, uint8_t& out_reg, uint8_t& out_mod) -> bool {
        uint8_t m = ip[p++];
        out_mod = (m >> 6) & 3u;
        out_reg = (m >> 3) & 7u;
        uint8_t rm = m & 7u;
        if (out_mod != 3u) {
            if (rm == 4u) {
                uint8_t sib = ip[p++];
                if (out_mod == 0u && (sib & 7u) == 5u) p += 4;
            } else if (out_mod == 0u && rm == 5u) {
                p += 4;
            }
            if (out_mod == 1u) p += 1;
            else if (out_mod == 2u) p += 4;
        }
        return true;
    };

    uint8_t reg = 0, mod = 0;
    int imm_sz = 0;

    if (is_vex) {
        uint8_t op = ip[pos++];
        parse_modrm(pos, reg, mod);
        if (vex_map == 3u) imm_sz = 1;
        else if (vex_map == 1u && (op == 0x70 || op == 0xC2 || op == 0xC4 || op == 0xC5 || op == 0xC6)) imm_sz = 1;
    } else if (ip[pos] == 0x0F) {
        ++pos;
        uint8_t op2 = ip[pos++];
        if (op2 == 0x38) {
            uint8_t op3 = ip[pos++];
            parse_modrm(pos, reg, mod);
            if (op3 == 0xF0 || op3 == 0xF1) res.zero_greg = kRegMap[(rex_r ? 8 : 0) | reg];
        } else if (op2 == 0x3A) {
            ++pos;
            parse_modrm(pos, reg, mod);
            imm_sz = 1;
        } else {
            parse_modrm(pos, reg, mod);
            if (op2 == 0x70 || op2 == 0xA4 || op2 == 0xAC || op2 == 0xBA ||
                op2 == 0xC2 || op2 == 0xC4 || op2 == 0xC5 || op2 == 0xC6) imm_sz = 1;
            if ((op2 >= 0x40 && op2 <= 0x4F) || op2 == 0xAF || op2 == 0xB6 || op2 == 0xB7 ||
                op2 == 0xBC || op2 == 0xBD || op2 == 0xBE || op2 == 0xBF) {
                res.zero_greg = kRegMap[(rex_r ? 8 : 0) | reg];
            }
        }
    } else {
        uint8_t op = ip[pos++];
        if (op == 0xA4 || op == 0xA5 || op == 0xA6 || op == 0xA7 ||
            op == 0xAA || op == 0xAB || op == 0xAC || op == 0xAD || op == 0xAE || op == 0xAF) {
            res.is_rep_str = true;
            res.len = static_cast<uint8_t>(pos);
            return res;
        }
        if (op >= 0xA0 && op <= 0xA3) {
            pos += has_67 ? 4 : 8;
            if (op == 0xA0 || op == 0xA1) res.zero_greg = REG_RAX;
            res.len = static_cast<uint8_t>(pos <= 15 ? pos : 0);
            return res;
        }
        bool has_modrm =
            (op <= 0x3B && (op & 7u) <= 3u) ||
            op == 0x63 || op == 0x69 || op == 0x6B ||
            (op >= 0x80 && op <= 0x8E) ||
            op == 0xC0 || op == 0xC1 || op == 0xC6 || op == 0xC7 ||
            (op >= 0xD0 && op <= 0xD3) || (op >= 0xD8 && op <= 0xDF) ||
            op == 0xF6 || op == 0xF7 || op == 0xFE || op == 0xFF;
        if (!has_modrm) return res;
        parse_modrm(pos, reg, mod);
        if (op == 0xFF && reg == 6u) return res; // push [mem] alters RSP; do not skip blindly
        if (op == 0x6B || op == 0x80 || op == 0x82 || op == 0x83 || op == 0xC0 || op == 0xC1 || op == 0xC6) imm_sz = 1;
        else if (op == 0x69 || op == 0x81 || op == 0xC7) imm_sz = has_66 ? 2 : 4;
        else if (op == 0xF6 && (reg == 0u || reg == 1u)) { imm_sz = 1; res.is_cmp = true; }
        else if (op == 0xF7 && (reg == 0u || reg == 1u)) { imm_sz = has_66 ? 2 : 4; res.is_cmp = true; }

        if (op == 0x8A || op == 0x8B || op == 0x63 || op == 0x69 || op == 0x6B ||
            op == 0x02 || op == 0x03 || op == 0x0A || op == 0x0B || op == 0x22 || op == 0x23 ||
            op == 0x2A || op == 0x2B || op == 0x32 || op == 0x33) {
            res.zero_greg = kRegMap[(rex_r ? 8 : 0) | reg];
        } else if (op == 0x38 || op == 0x39 || op == 0x3A || op == 0x3B || op == 0x84 || op == 0x85 ||
                   ((op == 0x80 || op == 0x81 || op == 0x83) && reg == 7u)) {
            res.is_cmp = true;
        } else if (op == 0xFF) {
            if (reg == 2u) res.zero_greg = REG_RAX; // call [bad] -> skip & ret 0
            else if (reg == 4u) res.is_jmp_ind = true; // jmp [bad] -> pop ret
        }
    }

    pos += imm_sz;
    if (pos >= 1 && pos <= 15) res.len = static_cast<uint8_t>(pos);
    return res;
}

static int x64_step_len(const uint8_t* ip) {
    int p = 0;
    bool has_66 = false, rex_w = false;
    while (p < 8) {
        uint8_t b = ip[p];
        if (b == 0x66) { has_66 = true; ++p; }
        else if (b == 0x67 || b == 0xF0 || b == 0xF2 || b == 0xF3 ||
                 b == 0x2E || b == 0x36 || b == 0x3E || b == 0x26 || b == 0x64 || b == 0x65) { ++p; }
        else break;
    }
    if (ip[p] == 0xC5 || ip[p] == 0xC4 || ip[p] == 0x62) {
        auto d = decode_x64_mem_inst(ip);
        return d.len ? static_cast<int>(d.len) : 0;
    }
    if ((ip[p] & 0xF0u) == 0x40u) {
        rex_w = (ip[p] & 0x08u) != 0;
        ++p;
    }
    uint8_t op = ip[p];
    // Control-flow / single-byte / immediate opcodes that decode_x64_mem_inst doesn't cover
    if ((op >= 0x50 && op <= 0x5F) || op == 0x90 || op == 0x98 || op == 0x99 || op == 0x9C || op == 0x9D || op == 0xC9) return p + 1;
    if ((op >= 0x70 && op <= 0x7F) || op == 0xEB || op == 0x6A || op == 0xCD) return p + 2;
    if (op == 0xC2) return p + 3;
    if (op == 0xE8 || op == 0xE9 || op == 0x68) return p + 5;
    if (op >= 0xB0 && op <= 0xB7) return p + 2;
    if (op >= 0xB8 && op <= 0xBF) return p + 1 + (rex_w ? 8 : (has_66 ? 2 : 4));
    if (op == 0x04 || op == 0x0C || op == 0x14 || op == 0x1C || op == 0x24 || op == 0x2C || op == 0x34 || op == 0x3C || op == 0xA8) return p + 2;
    if (op == 0x05 || op == 0x0D || op == 0x15 || op == 0x1D || op == 0x25 || op == 0x2D || op == 0x35 || op == 0x3D || op == 0xA9) return p + 1 + (has_66 ? 2 : 4);
    if (op == 0x0F) {
        uint8_t op2 = ip[p + 1];
        if (op2 >= 0x80 && op2 <= 0x8F) return p + 6;
        if (op2 == 0x0B || op2 == 0x31 || op2 == 0x77 || op2 == 0xA2 || (op2 >= 0xC8 && op2 <= 0xCF)) return p + 2;
    }
    auto d = decode_x64_mem_inst(ip);
    return d.len ? static_cast<int>(d.len) : 0;
}



static bool pe_is_exec_addr(uintptr_t base, uintptr_t addr) {
    if (!base || addr < base + 0x1000ULL) return false;
    uint32_t pe_off = 0;
    std::memcpy(&pe_off, reinterpret_cast<const void*>(base + 0x3cULL), 4);
    if (pe_off < 0x40u || pe_off > 0x1000u) return false;
    uint16_t n_sec = 0, opt_sz = 0;
    std::memcpy(&n_sec, reinterpret_cast<const void*>(base + pe_off + 6u), 2);
    std::memcpy(&opt_sz, reinterpret_cast<const void*>(base + pe_off + 20u), 2);
    if (n_sec == 0 || n_sec > 64u) return false;
    uintptr_t sec_base = base + pe_off + 24u + opt_sz;
    uint64_t rva = static_cast<uint64_t>(addr - base);
    for (uint16_t i = 0; i < n_sec; ++i) {
        const uint8_t* sh = reinterpret_cast<const uint8_t*>(sec_base + static_cast<uintptr_t>(i) * 40u);
        uint32_t vsz = 0, va = 0, rsz = 0, chars = 0;
        std::memcpy(&vsz, sh + 8, 4);
        std::memcpy(&va, sh + 12, 4);
        std::memcpy(&rsz, sh + 16, 4);
        std::memcpy(&chars, sh + 36, 4);
        if (chars & 0x20000000u) {
            uint64_t sz = (vsz > rsz) ? vsz : rsz;
            if (rva >= va && rva < static_cast<uint64_t>(va) + sz) return true;
        }
    }
    return false;
}

static void crash_handler(int sig, siginfo_t* info, void* uctx_raw) {
    auto* uc = static_cast<ucontext_t*>(uctx_raw);
    uint64_t rip = static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_RIP]);
    uint64_t base_chk = reinterpret_cast<uint64_t>(g_image_base);

    // Stage 21: Emulate AMD Zen 2 CLZERO (0F 01 FC) on Intel CPUs with bulk-loop fast path
    auto in_exec = [&](size_t len) { return (rip >= base_chk && rip + len <= base_chk + g_image_size) || (g_bink_base && rip >= reinterpret_cast<uint64_t>(g_bink_base) && rip + len <= reinterpret_cast<uint64_t>(g_bink_base) + g_bink_size); };
    if (sig == SIGILL && in_exec(3)) {
        const auto* code = reinterpret_cast<const uint8_t*>(rip);
        if (code[0] == 0x0F && code[1] == 0x01 && code[2] == 0xFC) {
            static std::atomic<uint64_t> g_clzero_traps{0};
            uint64_t rax = static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_RAX]);
            uint64_t bulk_bytes = 0;

            // Accelerate: clzero; add rax, 0x40; cmp rax, rN; jb/jne -12
            if (rip + 12 <= base_chk + g_image_size &&
                code[3] == 0x48 && code[4] == 0x83 && code[5] == 0xC0 && code[6] == 0x40 &&
                (code[7] == 0x48 || code[7] == 0x4C) && code[8] == 0x39 &&
                (code[9] & 0xC7) == 0xC0 &&
                (code[10] == 0x72 || code[10] == 0x75) && code[11] == 0xF4) {
                static constexpr int kRegMap[16] = {
                    REG_RAX, REG_RCX, REG_RDX, REG_RBX, REG_RSP, REG_RBP, REG_RSI, REG_RDI,
                    REG_R8,  REG_R9,  REG_R10, REG_R11, REG_R12, REG_R13, REG_R14, REG_R15
                };
                int ridx = ((code[9] >> 3) & 7) + ((code[7] == 0x4C) ? 8 : 0);
                uint64_t limit = static_cast<uint64_t>(uc->uc_mcontext.gregs[kRegMap[ridx]]);
                if ((rax & 63ULL) == 0 && limit > rax && (limit - rax) <= (512ULL * 1024 * 1024)) {
                    uint64_t diff = limit - rax;
                    if (code[10] == 0x72 || (diff & 63ULL) == 0) {
                        uint64_t bulk_iters = (diff > 64) ? ((diff - 1) / 64) : 0;
                        if (bulk_iters > 0) {
                            bulk_bytes = bulk_iters * 64;
                            std::memset(reinterpret_cast<void*>(rax), 0, bulk_bytes);
                            rax += bulk_bytes;
                            uc->uc_mcontext.gregs[REG_RAX] = static_cast<greg_t>(rax);
                        }
                    }
                }
            }

            std::memset(reinterpret_cast<void*>(rax & ~63ULL), 0, 64);
            uc->uc_mcontext.gregs[REG_RIP] = static_cast<greg_t>(rip + 3);
            uint64_t hit = g_clzero_traps.fetch_add(1) + 1;
            if (hit <= 12) {
                char msg[160];
                int n = std::snprintf(msg, sizeof(msg),
                    "[CLZERO #%lu] RVA=0x%lx rax=0x%lx bulk=%lu bytes\n",
                    hit, rip - base_chk, rax, bulk_bytes + 64);
                if (n > 0) (void)write(2, msg, static_cast<size_t>(n));
            }
            return;
        }
    }

    // Stage 71: Emulate AMD Zen 2 SSE4a (INSERTQ / EXTRQ) on Intel CPUs
    if (sig == SIGILL && in_exec(6) && uc->uc_mcontext.fpregs) {
        const auto* code = reinterpret_cast<const uint8_t*>(rip);
        uint8_t pfx = code[0];
        if (pfx == 0xF2 || pfx == 0x66) {
            size_t pos = 1;
            uint8_t rex = 0;
            if (code[pos] >= 0x40 && code[pos] <= 0x4F) rex = code[pos++];
            if (code[pos] == 0x0F && (code[pos + 1] == 0x78 || code[pos + 1] == 0x79)) {
                uint8_t op = code[pos + 1];
                uint8_t modrm = code[pos + 2];
                if ((modrm & 0xC0) == 0xC0) {
                    bool is_insertq = (pfx == 0xF2);
                    bool is_imm = (op == 0x78);
                    bool valid = is_insertq || !is_imm || (((modrm >> 3) & 7u) == 0);
                    if (valid) {
                        uint32_t reg = ((modrm >> 3) & 7u) | ((rex & 0x04) ? 8u : 0u);
                        uint32_t rm  = (modrm & 7u) | ((rex & 0x01) ? 8u : 0u);
                        size_t inst_len = is_imm ? (pos + 5) : (pos + 3);

                        auto* fp = uc->uc_mcontext.fpregs;
                        auto* fp_bytes = reinterpret_cast<uint8_t*>(fp);
                        uint32_t xmagic = 0;
                        std::memcpy(&xmagic, fp_bytes + 464, 4);
                        if (xmagic == 0x46505853u) {
                            uint64_t xfeat = 0;
                            std::memcpy(&xfeat, fp_bytes + 512, 8);
                            if ((xfeat & 2ULL) == 0) {
                                std::memset(fp->_xmm, 0, sizeof(fp->_xmm));
                                xfeat |= 2ULL;
                                std::memcpy(fp_bytes + 512, &xfeat, 8);
                            }
                        }

                        auto read_xmm = [&](uint32_t idx, uint64_t& lo, uint64_t& hi) {
                            std::memcpy(&lo, reinterpret_cast<const uint8_t*>(&fp->_xmm[idx]), 8);
                            std::memcpy(&hi, reinterpret_cast<const uint8_t*>(&fp->_xmm[idx]) + 8, 8);
                        };
                        auto write_xmm_lo = [&](uint32_t idx, uint64_t lo) {
                            std::memcpy(reinterpret_cast<uint8_t*>(&fp->_xmm[idx]), &lo, 8);
                        };
                        auto make_mask = [](uint32_t bits) -> uint64_t {
                            return (bits >= 64u) ? ~0ULL : ((1ULL << bits) - 1ULL);
                        };

                        uint32_t raw_len = 0, raw_idx = 0;
                        if (is_insertq) {
                            uint64_t dlo = 0, dhi = 0, slo = 0, shi = 0;
                            read_xmm(reg, dlo, dhi);
                            read_xmm(rm, slo, shi);
                            if (is_imm) {
                                raw_len = code[pos + 3] & 0x3Fu;
                                raw_idx = code[pos + 4] & 0x3Fu;
                            } else {
                                raw_len = static_cast<uint32_t>(shi & 0x3Fu);
                                raw_idx = static_cast<uint32_t>((shi >> 8) & 0x3Fu);
                            }
                            uint32_t len = raw_len ? raw_len : 64u;
                            uint32_t eff = (raw_idx < 64u) ? std::min<uint32_t>(len, 64u - raw_idx) : 0u;
                            if (eff > 0) {
                                uint64_t mask = make_mask(eff);
                                dlo = (dlo & ~(mask << raw_idx)) | ((slo & mask) << raw_idx);
                            }
                            write_xmm_lo(reg, dlo);
                        } else {
                            uint32_t dst_idx = is_imm ? rm : reg;
                            uint64_t dlo = 0, dhi = 0, slo = 0, shi = 0;
                            read_xmm(dst_idx, dlo, dhi);
                            if (is_imm) {
                                raw_len = code[pos + 3] & 0x3Fu;
                                raw_idx = code[pos + 4] & 0x3Fu;
                            } else {
                                read_xmm(rm, slo, shi);
                                raw_len = static_cast<uint32_t>(slo & 0x3Fu);
                                raw_idx = static_cast<uint32_t>((slo >> 8) & 0x3Fu);
                            }
                            uint32_t len = raw_len ? raw_len : 64u;
                            uint32_t eff = (raw_idx < 64u) ? std::min<uint32_t>(len, 64u - raw_idx) : 0u;
                            dlo = (eff > 0) ? ((dlo >> raw_idx) & make_mask(eff)) : 0ULL;
                            write_xmm_lo(dst_idx, dlo);
                        }

                        uc->uc_mcontext.gregs[REG_RIP] = static_cast<greg_t>(rip + inst_len);
                        static std::atomic<uint64_t> g_sse4a_hits{0};
                        uint64_t h = g_sse4a_hits.fetch_add(1) + 1;
                        if (h <= 12 || (h % 10000) == 0) {
                            char msg[160];
                            int n = std::snprintf(msg, sizeof(msg),
                                "[SSE4A #%lu] %s(%s) RVA=0x%lx len=%u idx=%u\n",
                                h, is_insertq ? "INSERTQ" : "EXTRQ", is_imm ? "imm" : "reg",
                                rip - base_chk, raw_len ? raw_len : 64u, raw_idx);
                            if (n > 0) (void)write(2, msg, static_cast<size_t>(n));
                        }
                        return;
                    }
                }
            }
        }
    }

    // Stage 30: Emulate AMD MONITORX (0f 01 fa) and MWAITX (0f 01 fb) on Intel CPUs
    if (sig == SIGILL && in_exec(3)) {
        const auto* code = reinterpret_cast<const uint8_t*>(rip);
        if (code[0] == 0x0f && code[1] == 0x01 && (code[2] == 0xfa || code[2] == 0xfb)) {
            if (code[2] == 0xfb) {
                static std::atomic<uint64_t> g_mwaitx_hits{0};
                uint64_t h = g_mwaitx_hits.fetch_add(1) + 1;
                if (h <= 8 || (h % 5000) == 0) {
                    uint64_t r_rdi = static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_RDI]);
                    uint64_t r_rsi = static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_RSI]);
                    uint64_t cur = (r_rdi >= 0x10000ULL) ? *reinterpret_cast<const volatile uint64_t*>(r_rdi) : 0;
                    char mbuf[192];
                    int mlen = std::snprintf(mbuf, sizeof(mbuf),
                        "[MWAITX #%lu] RVA=0x%lx ptr=0x%lx cur=0x%lx target=0x%lx\n",
                        h, rip - base_chk, r_rdi, cur, r_rsi);
                    if (mlen > 0) (void)write(2, mbuf, static_cast<size_t>(mlen));
                }
                struct timespec ts{0, 50000}; // 50 us yield (async-signal-safe)
                nanosleep(&ts, nullptr);
            }
            uc->uc_mcontext.gregs[REG_RIP] = static_cast<greg_t>(rip + 3);
            return;
        }
    }

    // Soft-guard + root-cause dump for [r13+0xb4f0]->obj2->+0x8 faults (RVA 0x4ac77b / 0x5eadab)
    if (sig == SIGSEGV && base_chk && rip > base_chk && rip < base_chk + g_image_size) {
        uint64_t rva = rip - base_chk;
        bool is_4ac = (rva == 0x4ac77bULL && *reinterpret_cast<const uint32_t*>(rip) == 0x6f7a81c4u);
        bool is_5ea = (rva == 0x5eadabULL && *reinterpret_cast<const uint32_t*>(rip) == 0x4410fac5u);
        bool is_213 = (rva == 0x2139090ULL && *reinterpret_cast<const uint16_t*>(rip) == 0x0239u);
        if (is_4ac || is_5ea || is_213) {
            static std::atomic<uint64_t> s_b4f0_skips{0};
            uint64_t n = s_b4f0_skips.fetch_add(1) + 1;
            if (n <= 3 || (n % 5000) == 0) {
                auto mapped = [](uintptr_t a) {
                    return a >= 0x10000ULL && a < 0x7FFFFFFFFFFFULL &&
                           msync(reinterpret_cast<void*>(a & ~0xFFFULL), 4096, MS_ASYNC) == 0;
                };
                uintptr_t mgr = is_4ac ? static_cast<uintptr_t>(uc->uc_mcontext.gregs[REG_R13])
                                       : (mapped(base_chk + 0xa9e88c0ULL)
                                              ? *reinterpret_cast<const uintptr_t*>(base_chk + 0xa9e88c0ULL)
                                              : 0ULL);
                uintptr_t bnd = (mgr && mapped(mgr + 0xb4f0ULL))
                                    ? *reinterpret_cast<const uintptr_t*>(mgr + 0xb4f0ULL)
                                    : 0ULL;
                std::fprintf(stderr, "[B4F0-GUARD #%lu] RVA=0x%lx mgr=0x%lx bundle=0x%lx r10=0x%lx rdi=0x%lx\n",
                             n, rva, mgr, bnd,
                             static_cast<uintptr_t>(uc->uc_mcontext.gregs[REG_R10]),
                             static_cast<uintptr_t>(uc->uc_mcontext.gregs[REG_RDI]));
                if (n <= 3 && bnd && mapped(bnd + 23)) {
                    const auto* b = reinterpret_cast<const uint64_t*>(bnd);
                    std::fprintf(stderr, "  bundle[0..2]: 0x%016lx  0x%016lx  0x%016lx\n", b[0], b[1], b[2]);
                    for (int k = 0; k < 3; ++k) {
                        if (mapped(b[k] + 31)) {
                            const auto* q = reinterpret_cast<const uint64_t*>(b[k]);
                            std::fprintf(stderr, "  obj%d @ 0x%016lx: %016lx %016lx %016lx %016lx\n",
                                         k, b[k], q[0], q[1], q[2], q[3]);
                        }
                    }
                }
                std::fflush(stderr);
            }
            if (is_213) {
                uc->uc_mcontext.gregs[REG_RIP] = static_cast<greg_t>(rip + 0x10);
                return;
            }
            if (uc->uc_mcontext.fpregs) {
                std::memset(&uc->uc_mcontext.fpregs->_xmm[0], 0, 16);
            }
            uc->uc_mcontext.gregs[REG_RIP] = static_cast<greg_t>(rip + (is_4ac ? 7 : 6));
            return;
        }
    }
    // Guard stale/overwritten 0x14a92e8a0 asset derefs in 0x1454a3470 (RVA 0x54a35ff / 0x54a3522)
    if (sig == SIGSEGV && base_chk && (rip == base_chk + 0x54a35ffULL || rip == base_chk + 0x54a3522ULL)) {
        uint64_t r12_v = static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_R12]);
        uint64_t r14_v = static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_R14]);
        static std::atomic<uint64_t> s_psin_skips{0};
        uint64_t n = s_psin_skips.fetch_add(1) + 1;
        if (n <= 12 || (n % 500) == 0) {
            uint32_t head = 0;
            if (r14_v >= 0x10000ULL && r14_v < 0x7FFFFFFFFFFFULL &&
                msync(reinterpret_cast<void*>(r14_v & ~0xFFFULL), 4096, MS_ASYNC) == 0) {
                head = *reinterpret_cast<const uint32_t*>(r14_v);
            }
            std::fprintf(stderr, "[PSIN-GUARD #%lu] RVA=0x%lx r14=0x%lx head=0x%08x r12=0x%lx -> bailout 0x54a3b3e\n",
                         n, rip - base_chk, r14_v, head, r12_v);
            std::fflush(stderr);
        }
        uc->uc_mcontext.gregs[REG_RIP] = static_cast<greg_t>(base_chk + 0x54a3b3eULL);
        return;
    }
    if (sig == SIGSEGV && base_chk && rip == base_chk + 0x4e5ad4dULL && uc->uc_mcontext.gregs[REG_RAX] == 0) {
        static std::atomic<uint64_t> s_dsp_skips{0};
        uint64_t n = s_dsp_skips.fetch_add(1) + 1;
        if (n <= 6 || (n % 500) == 0) {
            std::fprintf(stderr, "[DSP-GUARD #%lu] RVA=0x4e5ad4d RAX=0 -> bailout 0x4e5afec\n", n);
            std::fflush(stderr);
        }
        uc->uc_mcontext.gregs[REG_RIP] = static_cast<greg_t>(base_chk + 0x4e5afecULL);
        return;
    }
    if (sig == SIGSEGV && base_chk && rip == base_chk + 0x469594ULL) {
        static std::atomic<uint64_t> s_dwd_skips{0};
        uint64_t n = s_dwd_skips.fetch_add(1) + 1;
        if (n <= 8 || (n % 500) == 0) {
            std::fprintf(stderr, "[DWD-GUARD #%lu] RVA=0x469594 bad RAX=0x%lx -> skip 0x4696a4\n",
                         n, static_cast<unsigned long>(uc->uc_mcontext.gregs[REG_RAX]));
            std::fflush(stderr);
        }
        uc->uc_mcontext.gregs[REG_RIP] = static_cast<greg_t>(base_chk + 0x4696a4ULL);
        return;
    }
    if (sig == SIGSEGV && base_chk && (rip == base_chk + 0x32629bbULL || rip == base_chk + 0x32629beULL)) {
        static std::atomic<uint64_t> s_326_skips{0};
        uint64_t n = s_326_skips.fetch_add(1) + 1;
        if (n <= 8 || (n % 500) == 0) {
            std::fprintf(stderr, "[SEG-GUARD #%lu] RVA=0x%lx bad RAX=0x%lx -> skip 0x3262b1c\n",
                         n, static_cast<unsigned long>(rip - base_chk),
                         static_cast<unsigned long>(uc->uc_mcontext.gregs[REG_RAX]));
            std::fflush(stderr);
        }
        uc->uc_mcontext.gregs[REG_RIP] = static_cast<greg_t>(base_chk + 0x3262b1cULL);
        return;
    }
    if (sig == SIGSEGV && base_chk && rip == base_chk + 0x28cd253ULL) {
        static std::atomic<uint64_t> s_28c_skips{0};
        uint64_t n = s_28c_skips.fetch_add(1) + 1;
        if (n <= 8 || (n % 500) == 0) {
            std::fprintf(stderr, "[SEARCH-GUARD #%lu] RVA=0x28cd253 oob rcx=0x%lx edx=0x%lx -> ret 0xffff\n",
                         n, static_cast<unsigned long>(uc->uc_mcontext.gregs[REG_RCX]),
                         static_cast<unsigned long>(uc->uc_mcontext.gregs[REG_RDX]));
            std::fflush(stderr);
        }
        uc->uc_mcontext.gregs[REG_RAX] = 0xFFFFULL;
        uc->uc_mcontext.gregs[REG_RIP] = static_cast<greg_t>(base_chk + 0x28cd265ULL);
        return;
    }
    if (sig == SIGSEGV && base_chk && (rip == base_chk + 0x8f92aULL || rip == base_chk + 0x8f92eULL)) {
        static std::atomic<uint64_t> s_8f9_skips{0};
        uint64_t n = s_8f9_skips.fetch_add(1) + 1;
        if (n <= 8 || (n % 500) == 0) {
            std::fprintf(stderr, "[PTR-GUARD #%lu] RVA=0x%lx bad RAX=0x%lx -> skip 0x8f960\n",
                         n, static_cast<unsigned long>(rip - base_chk),
                         static_cast<unsigned long>(uc->uc_mcontext.gregs[REG_RAX]));
            std::fflush(stderr);
        }
        uc->uc_mcontext.gregs[REG_RIP] = static_cast<greg_t>(base_chk + 0x8f960ULL);
        return;
    }
    if (sig == SIGSEGV && base_chk && rip == base_chk + 0xf6349ULL) {
        static std::atomic<uint64_t> s_f63_skips{0};
        uint64_t n = s_f63_skips.fetch_add(1) + 1;
        if (n <= 8 || (n % 500) == 0) {
            std::fprintf(stderr, "[META-GUARD #%lu] RVA=0xf6349 null RAX -> ret 0 (0xf634d)\n", n);
            std::fflush(stderr);
        }
        uc->uc_mcontext.gregs[REG_RAX] = 0ULL;
        uc->uc_mcontext.gregs[REG_RIP] = static_cast<greg_t>(base_chk + 0xf634dULL);
        return;
    }
    if (sig == SIGSEGV && base_chk && rip == base_chk + 0x1330b51ULL) {
        static std::atomic<uint64_t> s_133_skips{0};
        uint64_t n = s_133_skips.fetch_add(1) + 1;
        if (n <= 8 || (n % 500) == 0) {
            std::fprintf(stderr, "[META2-GUARD #%lu] RVA=0x1330b51 null RAX -> ret 0 (0x1330b31)\n", n);
            std::fflush(stderr);
        }
        uc->uc_mcontext.gregs[REG_RAX] = 0ULL;
        uc->uc_mcontext.gregs[REG_RIP] = static_cast<greg_t>(base_chk + 0x1330b31ULL);
        return;
    }
    if (sig == SIGSEGV && base_chk && rip > base_chk + 0x40ULL && rip < base_chk + g_image_size - 0x40ULL &&
        uc->uc_mcontext.gregs[REG_RAX] == 0) {
        const auto* ip = reinterpret_cast<const uint8_t*>(rip);
        if (ip[-6] == 0xff && ip[-5] == 0x90 && ip[-4] == 0xf8 && ip[-3] == 0x03 && ip[-2] == 0x00 && ip[-1] == 0x00) {
            static const uint8_t kEpi[7] = {0x48, 0x83, 0xc4, 0x28, 0x5f, 0x5e, 0xc3};
            for (int off = -48; off <= 16; ++off) {
                if (std::memcmp(ip + off, kEpi, sizeof(kEpi)) == 0) {
                    static std::atomic<uint64_t> s_mgen{0};
                    uint64_t n = s_mgen.fetch_add(1) + 1;
                    if (n <= 12 || (n % 500) == 0) {
                        std::fprintf(stderr, "[META-GEN-GUARD #%lu] RVA=0x%lx call[+0x3f8]=NULL -> ret 0 (RVA=0x%lx)\n",
                                     n, static_cast<unsigned long>(rip - base_chk),
                                     static_cast<unsigned long>((rip + off) - base_chk));
                        std::fflush(stderr);
                    }
                    uc->uc_mcontext.gregs[REG_RAX] = 0ULL;
                    uc->uc_mcontext.gregs[REG_RIP] = static_cast<greg_t>(rip + off);
                    return;
                }
            }
        }
    }
    if (sig == SIGSEGV && base_chk && rip > base_chk + 0x20ULL && rip < base_chk + g_image_size - 0x20ULL) {
        const auto* ip = reinterpret_cast<const uint8_t*>(rip);
        // Pattern: 4c 8b 7f 48 (mov r15,[rdi+0x48]) | 4d 85 ff (test r15,r15) | 74 rel8 (je exit) | [RIP] 49 8b 4f 08
        if (ip[0] == 0x49 && ip[1] == 0x8b && ip[2] == 0x4f && ip[3] == 0x08 &&
            ip[-9] == 0x4c && ip[-8] == 0x8b && ip[-7] == 0x7f && ip[-6] == 0x48 &&
            ip[-5] == 0x4d && ip[-4] == 0x85 && ip[-3] == 0xff && ip[-2] == 0x74) {
            int8_t rel = static_cast<int8_t>(ip[-1]);
            uintptr_t dst = rip + static_cast<intptr_t>(rel);
            static std::atomic<uint64_t> s_list_skips{0};
            uint64_t n = s_list_skips.fetch_add(1) + 1;
            if (n <= 12 || (n % 500) == 0) {
                std::fprintf(stderr, "[LIST-GUARD #%lu] RVA=0x%lx bad R15=0x%lx -> exit loop 0x%lx\n",
                             n, static_cast<unsigned long>(rip - base_chk),
                             static_cast<unsigned long>(uc->uc_mcontext.gregs[REG_R15]),
                             static_cast<unsigned long>(dst - base_chk));
                std::fflush(stderr);
            }
            uc->uc_mcontext.gregs[REG_RIP] = static_cast<greg_t>(dst);
            return;
        }
    }
    if (sig == SIGSEGV && base_chk && rip == base_chk + 0x4b6ba0ULL) {
        uintptr_t sp = static_cast<uintptr_t>(uc->uc_mcontext.gregs[REG_RSP]);
        uint64_t ret_ip = 0;
        if (rdna2::safe_read_mem(sp, &ret_ip, 8)) {
            static std::atomic<uint64_t> s_4b6_skips{0};
            uint64_t n = s_4b6_skips.fetch_add(1) + 1;
            if (n <= 8 || (n % 500) == 0) {
                std::fprintf(stderr, "[ENTRY-GUARD #%lu] RVA=0x4b6ba0 bad RCX=0x%lx -> ret 0 (0x%lx)\n",
                             n, static_cast<unsigned long>(uc->uc_mcontext.gregs[REG_RCX]),
                             static_cast<unsigned long>(ret_ip - base_chk));
                std::fflush(stderr);
            }
            uc->uc_mcontext.gregs[REG_RSP] = static_cast<greg_t>(sp + 8ULL);
            uc->uc_mcontext.gregs[REG_RAX] = 0ULL;
            uc->uc_mcontext.gregs[REG_RIP] = static_cast<greg_t>(ret_ip);
            return;
        }
    }
    if (sig == SIGSEGV && base_chk && rip == base_chk + 0x4e9b54aULL) {
        static std::atomic<uint64_t> s_54a_skips{0};
        uint64_t n = s_54a_skips.fetch_add(1) + 1;
        if (n <= 8 || (n % 500) == 0) {
            std::fprintf(stderr, "[LIST2-GUARD #%lu] RVA=0x4e9b54a bad RCX=0x%lx -> epilogue 0x4e9b5fc\n",
                         n, static_cast<unsigned long>(uc->uc_mcontext.gregs[REG_RCX]));
            std::fflush(stderr);
        }
        uc->uc_mcontext.gregs[REG_RIP] = static_cast<greg_t>(base_chk + 0x4e9b5fcULL);
        return;
    }
    if (sig == SIGSEGV && base_chk && rip == base_chk + 0x4da63f8ULL) {
        static thread_local uint8_t s_dummy_4da[4096];
        static std::atomic<uint64_t> s_4da_skips{0};
        uint64_t n = s_4da_skips.fetch_add(1) + 1;
        if (n <= 8 || (n % 500) == 0) {
            std::fprintf(stderr, "[WRITE-GUARD #%lu] RVA=0x4da63f8 bad RDX=0x%lx -> scratch buf\n",
                         n, static_cast<unsigned long>(uc->uc_mcontext.gregs[REG_RDX]));
            std::fflush(stderr);
        }
        uc->uc_mcontext.gregs[REG_RDX] = reinterpret_cast<greg_t>(s_dummy_4da);
        return;
    }
    if (sig == SIGSEGV && base_chk && rip >= base_chk + 0x381c5ULL && rip <= base_chk + 0x3826eULL) {
        static std::atomic<uint64_t> s_381_skips{0};
        uint64_t n = s_381_skips.fetch_add(1) + 1;
        if (n <= 8 || (n % 500) == 0) {
            std::fprintf(stderr, "[CUTSCENE-GUARD #%lu] RVA=0x%lx -> clean epilogue 0x381d5 (ret 0xffff)\n",
                         n, static_cast<unsigned long>(rip - base_chk));
            std::fflush(stderr);
        }
        uc->uc_mcontext.gregs[REG_RCX] = 0xFFFFULL;
        uc->uc_mcontext.gregs[REG_RIP] = static_cast<greg_t>(base_chk + 0x381d5ULL);
        return;
    }
    if (sig == SIGSEGV && base_chk && rip >= base_chk + 0x52ec9f5ULL && rip < base_chk + 0x52ecaadULL) {
        static std::atomic<uint64_t> s_52e_skips{0};
        uint64_t n = s_52e_skips.fetch_add(1) + 1;
        if (n <= 8 || (n % 500) == 0) {
            std::fprintf(stderr, "[RES-GUARD #%lu] RVA=0x%lx bad RAX=0x%lx -> epilogue 0x52ecaad\n",
                         n, static_cast<unsigned long>(rip - base_chk),
                         static_cast<unsigned long>(uc->uc_mcontext.gregs[REG_RAX]));
            std::fflush(stderr);
        }
        uc->uc_mcontext.gregs[REG_RAX] = 0ULL;
        uc->uc_mcontext.gregs[REG_RIP] = static_cast<greg_t>(base_chk + 0x52ecaadULL);
        return;
    }
    if (sig == SIGSEGV && tl_in_crt_shim) {
        uintptr_t fa = info ? reinterpret_cast<uintptr_t>(info->si_addr) : 0ULL;
        // If glibc hit an uncommitted 64KB streaming page in 0x20..0x2c, demand-commit and retry
        if (fa >= 0x2000000000ULL && fa < 0x2c00000000ULL) {
            uint8_t pr = 0;
            if (!rdna2::safe_read_mem(fa, &pr, 1)) {
                uintptr_t pg64 = fa & ~0xFFFFULL;
                if (mprotect(reinterpret_cast<void*>(pg64), 0x10000, PROT_READ | PROT_WRITE) == 0) return;
            }
        }
        tl_in_crt_shim = 0;
        static std::atomic<uint64_t> s_crt_skips{0};
        uint64_t n = s_crt_skips.fetch_add(1) + 1;
        if (n <= 20 || (n % 500) == 0) {
            std::fprintf(stderr, "[CRT-GUARD #%lu] %s faulted in host libc (RIP=0x%lx fault=0x%lx) -> safe return\n",
                         n, tl_crt_name ? tl_crt_name : "?",
                         static_cast<unsigned long>(rip), static_cast<unsigned long>(fa));
            std::fflush(stderr);
        }
        sigset_t ss;
        sigemptyset(&ss);
        sigaddset(&ss, SIGSEGV);
        pthread_sigmask(SIG_UNBLOCK, &ss, nullptr);
        _longjmp(tl_crt_jmp, 1);
    }
    // Universal BADCALL-GUARD: catches null, unmapped, and NX (.rdata/.data) indirect calls/jumps
    if (sig == SIGSEGV && base_chk && !pe_is_exec_addr(base_chk, rip)) {
        uintptr_t faddr = info ? reinterpret_cast<uintptr_t>(info->si_addr) : 0ULL;
        uint64_t  perr  = static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_ERR]);
        bool is_exec    = (perr & 0x10ULL) != 0ULL;
        bool bad_ip     = is_exec || (rip < 0x10000ULL) || ((rip >> 47) != 0ULL) || (rip == faddr);
        if (bad_ip) {
            uintptr_t sp = static_cast<uintptr_t>(uc->uc_mcontext.gregs[REG_RSP]);
            for (uintptr_t off = 0; off <= 0x40ULL; off += 8ULL) {
                uint64_t ret_ip = 0;
                if (rdna2::safe_read_mem(sp + off, &ret_ip, 8) && pe_is_exec_addr(base_chk, ret_ip)) {
                    static std::atomic<uint64_t> s_bc_skips{0};
                    uint64_t n = s_bc_skips.fetch_add(1) + 1;
                    if (n <= 16 || (n % 500) == 0) {
                        std::fprintf(stderr, "[BADCALL-GUARD #%lu] bad RIP=0x%lx (exec=%d sp+0x%lx) -> ret 0 to RVA=0x%lx\n",
                                     n, static_cast<unsigned long>(rip), is_exec ? 1 : 0,
                                     static_cast<unsigned long>(off),
                                     static_cast<unsigned long>(ret_ip - base_chk));
                        std::fflush(stderr);
                    }
                    uc->uc_mcontext.gregs[REG_RSP] = static_cast<greg_t>(sp + off + 8ULL);
                    uc->uc_mcontext.gregs[REG_RAX] = 0ULL;
                    uc->uc_mcontext.gregs[REG_RIP] = static_cast<greg_t>(ret_ip);
                    return;
                }
            }
        }
    }
    if (sig == SIGSEGV && base_chk && rip >= base_chk + 0x1000ULL && rip < base_chk + g_image_size) {
        uintptr_t faddr = info ? reinterpret_cast<uintptr_t>(info->si_addr) : 0ULL;
        uint64_t  perr  = static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_ERR]);
        bool is_exec  = (perr & 0x10ULL) != 0ULL;
        bool is_write = (perr & 0x02ULL) != 0ULL;

        // 1. Thread-safe 64KB demand commit for 0x20..0x2c streaming arenas (virtual + physical)
        if (!is_exec && faddr >= 0x2000000000ULL && faddr < 0x2c00000000ULL) {
            static std::atomic_flag s_pdc_lock = ATOMIC_FLAG_INIT;
            static std::atomic<uint32_t> s_dc_pages{0};
            while (s_pdc_lock.test_and_set(std::memory_order_acquire)) {}

            uint8_t pr = 0;
            bool readable = rdna2::safe_read_mem(faddr, &pr, 1);
            bool committed = false;
            bool raced_ok  = false;
            uint32_t pn    = 0;
            uintptr_t pg64 = faddr & ~0xFFFFULL;

            if (!readable) {
                uint32_t cur = s_dc_pages.load(std::memory_order_relaxed);
                if (cur < 65536u) {
                    bool ok_map = (mprotect(reinterpret_cast<void*>(pg64), 0x10000, PROT_READ | PROT_WRITE) == 0);
                    if (ok_map) {
                        pn = s_dc_pages.fetch_add(1, std::memory_order_relaxed) + 1;
                        committed = true;
                    }
                }
            } else if (!is_write) {
                raced_ok = true;
            } else {
                struct iovec li{&pr, 1}, ri{reinterpret_cast<void*>(faddr), 1};
                if (process_vm_writev(getpid(), &li, 1, &ri, 1, 0) == 1) {
                    raced_ok = true;
                } else if (mprotect(reinterpret_cast<void*>(pg64), 0x10000, PROT_READ | PROT_WRITE) == 0) {
                    raced_ok = true;
                }
            }

            s_pdc_lock.clear(std::memory_order_release);

            if (committed) {
                if (pn <= 16u || (pn % 200u) == 0u) {
                    std::fprintf(stderr, "[PHYS-DEMAND-COMMIT #%u] committed 64KB 0x%lx (RVA=0x%lx fault=0x%lx)\n",
                                 pn, static_cast<unsigned long>(pg64),
                                 static_cast<unsigned long>(rip - base_chk),
                                 static_cast<unsigned long>(faddr));
                    std::fflush(stderr);
                }
                return;
            }
            if (raced_ok) {
                static thread_local uintptr_t tl_r_rip = 0, tl_r_addr = 0;
                static thread_local uint32_t  tl_r_cnt = 0;
                if (rip == tl_r_rip && faddr == tl_r_addr) ++tl_r_cnt;
                else { tl_r_rip = rip; tl_r_addr = faddr; tl_r_cnt = 1; }
                if (tl_r_cnt <= 3u) {
                    static std::atomic<uint64_t> s_rr{0};
                    uint64_t rn = s_rr.fetch_add(1) + 1;
                    if (rn <= 12u || (rn % 500u) == 0u) {
                        std::fprintf(stderr, "[RACE-RETRY #%lu] RVA=0x%lx fault=0x%lx (w=%d)\n",
                                     rn, static_cast<unsigned long>(rip - base_chk),
                                     static_cast<unsigned long>(faddr), is_write ? 1 : 0);
                        std::fflush(stderr);
                    }
                    return;
                }
            }
        }

        // 2. General concurrent-heal retry for any other guest address that became accessible mid-fault
        if (!is_exec && faddr >= 0x10000ULL && (faddr >> 47) == 0ULL) {
            uint8_t pr = 0;
            bool ok_now = rdna2::safe_read_mem(faddr, &pr, 1);
            if (ok_now && is_write) {
                struct iovec li{&pr, 1}, ri{reinterpret_cast<void*>(faddr), 1};
                ok_now = (process_vm_writev(getpid(), &li, 1, &ri, 1, 0) == 1);
            }
            if (ok_now) {
                static thread_local uintptr_t tl_g_rip = 0, tl_g_addr = 0;
                static thread_local uint32_t  tl_g_cnt = 0;
                if (rip == tl_g_rip && faddr == tl_g_addr) ++tl_g_cnt;
                else { tl_g_rip = rip; tl_g_addr = faddr; tl_g_cnt = 1; }
                if (tl_g_cnt <= 2u) {
                    static std::atomic<uint64_t> s_grr{0};
                    uint64_t rn = s_grr.fetch_add(1) + 1;
                    if (rn <= 12u || (rn % 500u) == 0u) {
                        std::fprintf(stderr, "[RACE-RETRY #%lu] RVA=0x%lx fault=0x%lx (gen w=%d)\n",
                                     rn, static_cast<unsigned long>(rip - base_chk),
                                     static_cast<unsigned long>(faddr), is_write ? 1 : 0);
                        std::fflush(stderr);
                    }
                    return;
                }
            }
        }
    }
    if (sig == SIGSEGV && base_chk && rip == base_chk + 0x47bc5dULL) {
        static std::atomic<uint64_t> s_47b_skips{0};
        uint64_t n = s_47b_skips.fetch_add(1) + 1;
        if (n <= 8 || (n % 500) == 0) {
            std::fprintf(stderr, "[LOOP-47BC #%lu] RVA=0x47bc5d bad R15=0x%lx -> clean exit 0x47bcbd\n",
                         n, static_cast<unsigned long>(uc->uc_mcontext.gregs[REG_R15]));
            std::fflush(stderr);
        }
        uc->uc_mcontext.gregs[REG_RIP] = static_cast<greg_t>(base_chk + 0x47bcbdULL);
        return;
    }
    if (sig == SIGSEGV && base_chk && rip == base_chk + 0x4fceed4ULL) {
        static std::atomic<uint64_t> s_vis_skips{0};
        uint64_t n = s_vis_skips.fetch_add(1) + 1;
        if (n <= 12 || (n % 1000) == 0) {
            std::fprintf(stderr, "[VISITOR-GUARD #%lu] RVA=0x4fceed4 bad RDX=0x%lx -> ret 0 (0x4fceef4)\n",
                         n, static_cast<unsigned long>(uc->uc_mcontext.gregs[REG_RDX]));
            std::fflush(stderr);
        }
        uc->uc_mcontext.gregs[REG_RAX] = 0ULL;
        uc->uc_mcontext.gregs[REG_RIP] = static_cast<greg_t>(base_chk + 0x4fceef4ULL);
        return;
    }
    if (sig == SIGSEGV && base_chk && rip == base_chk + 0x3de23b3ULL) {
        uintptr_t sp  = static_cast<uintptr_t>(uc->uc_mcontext.gregs[REG_RSP]);
        uintptr_t rbx = static_cast<uintptr_t>(uc->uc_mcontext.gregs[REG_RBX]);
        uint64_t saved[4] = {};
        if (rdna2::safe_read_mem(sp + 0x20ULL, saved, sizeof(saved)) &&
            saved[3] >= base_chk + 0x1000ULL && saved[3] < base_chk + g_image_size) {
            uint64_t frm = 0;
            if (rbx >= 0x10000ULL && (rbx >> 47) == 0ULL &&
                rdna2::safe_read_mem(rbx + 0x48ULL, &frm, 8) && frm >= 0x10038ULL) {
                uint64_t prev = frm - 0x38ULL;
                std::memcpy(reinterpret_cast<void*>(rbx + 0x48ULL), &prev, 8);
            }
            static std::atomic<uint64_t> s_scrpush_skips{0};
            uint64_t n = s_scrpush_skips.fetch_add(1) + 1;
            if (n <= 12 || (n % 500) == 0) {
                std::fprintf(stderr, "[SCR-VM-GUARD #%lu] RVA=0x3de23b3 null scrProgram* -> unwind frame to RVA=0x%lx\n",
                             n, static_cast<unsigned long>(saved[3] - base_chk));
                std::fflush(stderr);
            }
            uc->uc_mcontext.gregs[REG_RBX] = static_cast<greg_t>(saved[0]);
            uc->uc_mcontext.gregs[REG_RDI] = static_cast<greg_t>(saved[1]);
            uc->uc_mcontext.gregs[REG_RSI] = static_cast<greg_t>(saved[2]);
            uc->uc_mcontext.gregs[REG_RSP] = static_cast<greg_t>(sp + 0x40ULL);
            uc->uc_mcontext.gregs[REG_RAX] = 0ULL;
            uc->uc_mcontext.gregs[REG_RIP] = static_cast<greg_t>(saved[3]);
            return;
        }
    }
    if (sig == SIGSEGV && base_chk &&
        ((rip >= base_chk + 0x3de2586ULL && rip <= base_chk + 0x3de25c1ULL) ||
         rip == base_chk + 0x3de266bULL || rip == base_chk + 0x3de9625ULL)) {
        static std::atomic<uint64_t> s_scrrun_skips{0};
        uint64_t n = s_scrrun_skips.fetch_add(1) + 1;
        if (n <= 12 || (n % 500) == 0) {
            std::fprintf(stderr, "[SCR-VM-GUARD #%lu] RVA=0x%lx null/bad script PC -> early exit 0x3de7d6e\n",
                         n, static_cast<unsigned long>(rip - base_chk));
            std::fflush(stderr);
        }
        uc->uc_mcontext.gregs[REG_RCX] = uc->uc_mcontext.gregs[REG_RBP];
        uc->uc_mcontext.gregs[REG_RAX] = 0ULL;
        uc->uc_mcontext.gregs[REG_RIP] = static_cast<greg_t>(base_chk + 0x3de7d6eULL);
        return;
    }
    if (sig == SIGSEGV && base_chk && rip > base_chk + 0x30ULL && rip < base_chk + g_image_size - 0x40ULL) {
        const auto* ip = reinterpret_cast<const uint8_t*>(rip);
        static const int kRegLo[8] = { REG_RAX, REG_RCX, REG_RDX, REG_RBX, -1, REG_RBP, REG_RSI, REG_RDI };
        static const int kRegHi[8] = { REG_R8,  REG_R9,  REG_R10, REG_R11, REG_R12, REG_R13, REG_R14, REG_R15 };
        for (int back = 4; back <= 28; ++back) {
            const uint8_t* q = ip - back;
            if ((q[0] != 0x48 && q[0] != 0x4d) || q[1] != 0x85) continue;
            uint8_t mr = q[2];
            if ((mr & 0xC0u) != 0xC0u) continue;
            uint8_t r = mr & 7u;
            if (((mr >> 3) & 7u) != r) continue;
            int greg = (q[0] == 0x48) ? kRegLo[r] : kRegHi[r];
            if (greg < 0) continue;

            uintptr_t je_end = 0;
            uintptr_t dst = 0;
            if (q[3] == 0x74 && back >= 5) {
                int8_t rel8 = static_cast<int8_t>(q[4]);
                if (rel8 < 2) continue;
                je_end = reinterpret_cast<uintptr_t>(q + 5);
                dst = je_end + static_cast<intptr_t>(rel8);
            } else if (q[3] == 0x0f && q[4] == 0x84 && back >= 9) {
                int32_t rel32 = 0;
                std::memcpy(&rel32, q + 5, 4);
                if (rel32 < 2 || rel32 > 0x600) continue;
                je_end = reinterpret_cast<uintptr_t>(q + 9);
                dst = je_end + static_cast<intptr_t>(rel32);
            } else {
                continue;
            }
            if (je_end > rip || dst <= rip || dst >= base_chk + g_image_size) continue;

            bool clean_span = true;
            for (uintptr_t a = je_end; a < rip; ++a) {
                uint8_t b = *reinterpret_cast<const uint8_t*>(a);
                if (b == 0xe8 || b == 0xc3 || b == 0xcc) { clean_span = false; break; }
                if (a + 2 < rip && b == 0x48 && *reinterpret_cast<const uint8_t*>(a + 1) == 0x83) {
                    uint8_t b2 = *reinterpret_cast<const uint8_t*>(a + 2);
                    if (b2 == 0xc4 || b2 == 0xec) { clean_span = false; break; }
                }
            }
            if (!clean_span) continue;

            uint64_t rval = static_cast<uint64_t>(uc->uc_mcontext.gregs[greg]);
            bool bad_reg = (rval < 0x10000ULL) || ((rval >> 47) != 0ULL);
            if (!bad_reg) {
                uint8_t probe = 0;
                bad_reg = !rdna2::safe_read_mem(rval, &probe, 1);
            }
            if (!bad_reg) continue;

            // Reject retry-loop je targets (e.g. 0x20557e9: call ...; jmp 0x20557a0) that jump back <= rip
            bool loops_back = false;
            for (uintptr_t d2 = 0; d2 < 24ULL && (dst + d2 + 2ULL) < base_chk + g_image_size; ++d2) {
                uint8_t tb = *reinterpret_cast<const uint8_t*>(dst + d2);
                if (tb == 0xc3 || tb == 0xcc) break;
                if (tb == 0xeb) {
                    int8_t r8 = static_cast<int8_t>(*reinterpret_cast<const uint8_t*>(dst + d2 + 1ULL));
                    if (r8 < 0 && (dst + d2 + 2ULL + static_cast<intptr_t>(r8)) <= rip) { loops_back = true; break; }
                } else if (tb == 0xe9 && (dst + d2 + 5ULL) < base_chk + g_image_size) {
                    int32_t r32 = 0; std::memcpy(&r32, reinterpret_cast<const void*>(dst + d2 + 1ULL), 4);
                    if (r32 < 0 && (dst + d2 + 5ULL + static_cast<intptr_t>(r32)) <= rip) { loops_back = true; break; }
                }
            }
            if (loops_back) continue;

            static thread_local uintptr_t tl_nc_last_rip = 0;
            static thread_local uint32_t  tl_nc_rep_cnt  = 0;
            if (tl_nc_last_rip == rip) {
                if (++tl_nc_rep_cnt > 16u) continue; // fall through to X64-SAFE-SKIP / LOOP-BREAK
            } else {
                tl_nc_last_rip = rip;
                tl_nc_rep_cnt  = 1u;
            }

            static std::atomic<uint64_t> s_nc_skips{0};
            uint64_t n = s_nc_skips.fetch_add(1) + 1;
            if (n <= 16 || (n % 500) == 0) {
                std::fprintf(stderr, "[NULLCHK-GUARD #%lu] RVA=0x%lx bad reg=0x%lx -> je target 0x%lx\n",
                             n, static_cast<unsigned long>(rip - base_chk),
                             static_cast<unsigned long>(rval),
                             static_cast<unsigned long>(dst - base_chk));
                std::fflush(stderr);
            }
            uc->uc_mcontext.gregs[greg] = 0ULL;
            uc->uc_mcontext.gregs[REG_RIP] = static_cast<greg_t>(dst);
            return;
        }
    }

    // Universal X64-SAFE-SKIP: exact instruction-length recovery for unguarded bad-pointer faults in guest code
    if (sig == SIGSEGV && base_chk && rip >= base_chk + 0x1000ULL && rip < base_chk + g_image_size - 16ULL) {
        uintptr_t faddr = info ? reinterpret_cast<uintptr_t>(info->si_addr) : 0ULL;
        uintptr_t sp    = static_cast<uintptr_t>(uc->uc_mcontext.gregs[REG_RSP]);
        bool near_stack = (faddr >= sp - 0x40000ULL && faddr <= sp + 0x40000ULL);
        uint8_t fprobe  = 0;
        bool ro_write   = info && (info->si_code == SEGV_ACCERR) &&
                          ((static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_ERR]) & 2ULL) != 0ULL) &&
                          (faddr >= base_chk && faddr < base_chk + g_image_size);
        bool bad_fault  = !near_stack && ((faddr < 0x10000ULL) || ((faddr >> 47) != 0ULL) ||
                                          ro_write || !rdna2::safe_read_mem(faddr, &fprobe, 1));
        if (bad_fault) {
            static thread_local uintptr_t tl_ring_rip[16] = {};
            static thread_local uint32_t  tl_ring_cnt[16] = {};
            static thread_local uint32_t  tl_ring_next    = 0;
            int slot = -1;
            for (int k = 0; k < 16; ++k) {
                if (tl_ring_rip[k] && rip >= tl_ring_rip[k] - 64ULL && rip <= tl_ring_rip[k] + 64ULL) {
                    slot = k; break;
                }
            }
            if (slot < 0) {
                slot = static_cast<int>(tl_ring_next++ & 15u);
                tl_ring_rip[slot] = rip;
                tl_ring_cnt[slot] = 1;
            } else {
                tl_ring_rip[slot] = rip;
                ++tl_ring_cnt[slot];
            }
            uint32_t& tl_rep_cnt = tl_ring_cnt[slot];

            auto dec = decode_x64_mem_inst(reinterpret_cast<const uint8_t*>(rip));
            if (dec.len > 0 && tl_rep_cnt >= 6u) {
                const auto* ip = reinterpret_cast<const uint8_t*>(rip);
                uintptr_t loop_exit = 0;
                for (int pass = 0; pass < 2 && !loop_exit; ++pass) {
                    for (int d = dec.len; d < 256 && (rip + d + 6) < base_chk + g_image_size; ) {
                        uint8_t b = ip[d];
                        if (b == 0xc3 || b == 0xcc) break;
                        int step = x64_step_len(ip + d);
                        if (step <= 0 || step > 15) break;
                        int br_end = -1;
                        intptr_t tgt = 1;
                        if ((b >= 0x70 && b <= 0x7f) || b == 0xeb) {
                            int8_t rel8 = static_cast<int8_t>(ip[d + 1]);
                            if (rel8 < 0) { br_end = d + 2; tgt = br_end + rel8; }
                        } else if (b == 0x0f && ip[d + 1] >= 0x80 && ip[d + 1] <= 0x8f) {
                            int32_t rel32 = 0;
                            std::memcpy(&rel32, ip + d + 2, 4);
                            if (rel32 < 0) { br_end = d + 6; tgt = br_end + rel32; }
                        }
                        if (br_end > 0 && ((pass == 0 && tgt == 0) || (pass == 1 && tgt >= -96 && tgt <= 0))) {
                            loop_exit = rip + static_cast<uintptr_t>(br_end);
                            break;
                        }
                                            d += step;
                    }
                }
                if (loop_exit) {
                    static std::atomic<uint64_t> s_lb_skips{0};
                    uint64_t n = s_lb_skips.fetch_add(1) + 1;
                    if (n <= 16 || (n % 500) == 0) {
                        std::fprintf(stderr, "[LOOP-BREAK #%lu] RVA=0x%lx fault=0x%lx -> exit loop 0x%lx\n",
                                     n, static_cast<unsigned long>(rip - base_chk),
                                     static_cast<unsigned long>(faddr),
                                     static_cast<unsigned long>(loop_exit - base_chk));
                        std::fflush(stderr);
                    }
                    if (dec.zero_greg >= 0) uc->uc_mcontext.gregs[dec.zero_greg] = 0ULL;
                    tl_rep_cnt = 0;
                    uc->uc_mcontext.gregs[REG_RIP] = static_cast<greg_t>(loop_exit);
                    return;
                }
            }
            if (dec.len > 0 && tl_rep_cnt >= 16u) {
                static const int8_t kPopLo[8] = { REG_RAX, REG_RCX, REG_RDX, REG_RBX, -1, REG_RBP, REG_RSI, REG_RDI };
                static const int8_t kPopHi[8] = { REG_R8,  REG_R9,  REG_R10, REG_R11, REG_R12, REG_R13, REG_R14, REG_R15 };
                uintptr_t sim_sp = sp;
                uintptr_t cur_ip = rip + dec.len;
                std::pair<int8_t, uint64_t> pops[32];
                int n_pops = 0;

                auto unwind_one = [&](uintptr_t start_ip, uint64_t& out_ret) -> bool {
                    const uint8_t* ep = reinterpret_cast<const uint8_t*>(start_ip);
                    for (int step = 0; step < 16; ++step) {
                        if (ep[0] == 0x48 && ep[1] == 0x83 && ep[2] == 0xc4) {
                            int8_t adj = static_cast<int8_t>(ep[3]);
                            if (adj <= 0) return false;
                            sim_sp += static_cast<uintptr_t>(adj);
                            ep += 4;
                        } else if (ep[0] == 0x48 && ep[1] == 0x81 && ep[2] == 0xc4) {
                            int32_t adj = 0; std::memcpy(&adj, ep + 3, 4);
                            if (adj <= 0 || adj > 0x4000) return false;
                            sim_sp += static_cast<uintptr_t>(adj);
                            ep += 7;
                        } else if ((ep[0] == 0x48 || ep[0] == 0x49 || ep[0] == 0x4c || ep[0] == 0x4d) &&
                                   ep[1] == 0x89 && (ep[2] & 0xC0u) == 0xC0u) {
                            ep += 3; // mov r64, r64
                        } else if (ep[0] == 0x89 && (ep[1] & 0xC0u) == 0xC0u) {
                            ep += 2; // mov r32, r32
                        } else if (ep[0] == 0x31 && (ep[1] & 0xC0u) == 0xC0u) {
                            ep += 2; // xor r32, r32
                        } else if (ep[0] == 0xb8) {
                            ep += 5; // mov eax, imm32
                        } else if (ep[0] >= 0x58 && ep[0] <= 0x5f && n_pops < 32) {
                            int8_t g = kPopLo[ep[0] - 0x58];
                            uint64_t val = 0;
                            if (g < 0 || !rdna2::safe_read_mem(sim_sp, &val, 8)) return false;
                            pops[n_pops++] = {g, val};
                            sim_sp += 8ULL;
                            ep += 1;
                        } else if (ep[0] == 0x41 && ep[1] >= 0x58 && ep[1] <= 0x5f && n_pops < 32) {
                            int8_t g = kPopHi[ep[1] - 0x58];
                            uint64_t val = 0;
                            if (!rdna2::safe_read_mem(sim_sp, &val, 8)) return false;
                            pops[n_pops++] = {g, val};
                            sim_sp += 8ULL;
                            ep += 2;
                        } else if (ep[0] == 0xc3) {
                            if (!rdna2::safe_read_mem(sim_sp, &out_ret, 8)) return false;
                            sim_sp += 8ULL;
                            return (out_ret >= base_chk + 0x1000ULL && out_ret < base_chk + g_image_size - 256ULL);
                        } else {
                            return false;
                        }
                    }
                    return false;
                };

                for (int frame = 0; frame < 5; ++frame) {
                    uint64_t ret_ip = 0;
                    if (!unwind_one(cur_ip, ret_ip)) break;
                    const uint8_t* cip = reinterpret_cast<const uint8_t*>(ret_ip);
                    uintptr_t caller_exit = 0;
                    for (int pass = 0; pass < 2 && !caller_exit; ++pass) {
                        for (int d = 0; d < 220 && (ret_ip + d + 6) < base_chk + g_image_size; ) {
                            uint8_t b = cip[d];
                            if (b == 0xcc || b == 0xc3) break;
                            int step = x64_step_len(cip + d);
                            if (step <= 0 || step > 15) break;
                            int br_end = -1;
                            intptr_t tgt = 1;
                            bool is_loop_jcc = (b == 0x72 || b == 0x75 || b == 0x76 || b == 0x7c || b == 0x7e);
                            bool is_any_jcc  = ((b >= 0x70 && b <= 0x7f) || b == 0xeb);
                            if ((pass == 0 && is_loop_jcc) || (pass == 1 && is_any_jcc)) {
                                int8_t rel8 = static_cast<int8_t>(cip[d + 1]);
                                if (rel8 < 0) { br_end = d + 2; tgt = br_end + rel8; }
                            } else if (b == 0x0f) {
                                uint8_t b2 = cip[d + 1];
                                bool is_loop_jcc32 = (b2 == 0x82 || b2 == 0x85 || b2 == 0x86 || b2 == 0x8c || b2 == 0x8e);
                                bool is_any_jcc32  = (b2 >= 0x80 && b2 <= 0x8f);
                                if ((pass == 0 && is_loop_jcc32) || (pass == 1 && is_any_jcc32)) {
                                    int32_t rel32 = 0; std::memcpy(&rel32, cip + d + 2, 4);
                                    if (rel32 < 0) { br_end = d + 6; tgt = br_end + rel32; }
                                }
                            }
                            if (br_end > 0 && tgt >= -220 && tgt <= -2) {
                                caller_exit = ret_ip + static_cast<uintptr_t>(br_end);
                                break;
                            }
                                                    d += step;
                        }
                    }
                    if (caller_exit) {
                        static std::atomic<uint64_t> s_clb_skips{0};
                        uint64_t n = s_clb_skips.fetch_add(1) + 1;
                        if (n <= 16 || (n % 500) == 0) {
                            std::fprintf(stderr, "[CALLER-LOOP-BREAK #%lu] f=%d helper=0x%lx caller=0x%lx -> exit loop 0x%lx\n",
                                         n, frame + 1, static_cast<unsigned long>(rip - base_chk),
                                         static_cast<unsigned long>(ret_ip - base_chk),
                                         static_cast<unsigned long>(caller_exit - base_chk));
                            std::fflush(stderr);
                        }
                        for (int k = 0; k < n_pops; ++k) uc->uc_mcontext.gregs[pops[k].first] = static_cast<greg_t>(pops[k].second);
                        uc->uc_mcontext.gregs[REG_RSP] = static_cast<greg_t>(sim_sp);
                        uc->uc_mcontext.gregs[REG_RAX] = 0ULL;
                        uc->uc_mcontext.gregs[REG_RIP] = static_cast<greg_t>(caller_exit);
                        tl_rep_cnt = 0;
                        return;
                    }
                    cur_ip = ret_ip;
                }
            }
            if (dec.len > 0 && tl_rep_cnt <= 262144u) {
                static std::atomic<uint64_t> s_x64_skips{0};
                uint64_t n = s_x64_skips.fetch_add(1) + 1;
                if (n <= 20 || (n % 5000) == 0) {
                    std::fprintf(stderr, "[X64-SAFE-SKIP #%lu] RVA=0x%lx fault=0x%lx len=%u zreg=%d\n",
                                 n, static_cast<unsigned long>(rip - base_chk),
                                 static_cast<unsigned long>(faddr), dec.len, static_cast<int>(dec.zero_greg));
                    std::fflush(stderr);
                }
                if (dec.is_jmp_ind) {
                    uint64_t ret_ip = 0;
                    if (rdna2::safe_read_mem(sp, &ret_ip, 8) && ret_ip >= base_chk && ret_ip < base_chk + g_image_size) {
                        uc->uc_mcontext.gregs[REG_RSP] = static_cast<greg_t>(sp + 8ULL);
                        uc->uc_mcontext.gregs[REG_RAX] = 0ULL;
                        uc->uc_mcontext.gregs[REG_RIP] = static_cast<greg_t>(ret_ip);
                        return;
                    }
                }
                if (dec.is_rep_str) uc->uc_mcontext.gregs[REG_RCX] = 0ULL;
                if (dec.zero_greg >= 0) uc->uc_mcontext.gregs[dec.zero_greg] = 0ULL;
                if (dec.is_cmp) uc->uc_mcontext.gregs[REG_EFL] |= 0x40ULL; // ZF=1
                uc->uc_mcontext.gregs[REG_RIP] = static_cast<greg_t>(rip + dec.len);
                return;
            }
        }
    }

    if (sig == SIGTRAP && g_skip_int3 && rip > base_chk && rip < base_chk + g_image_size &&
        *reinterpret_cast<const uint8_t*>(rip - 1) == 0xCC) {
        if (g_image_base && (rip - 1) == reinterpret_cast<uintptr_t>(g_image_base) + 0x4dcbc9dULL) {
            return; // non-fatal 96KB telemetry ring overflow; instruction after int3 returns false cleanly
        }
        if (g_image_base && (rip - 1) == base_chk + 0x4f8f11fULL) {
            static std::atomic<uint64_t> s_subpage_heals{0};
            uint64_t h = s_subpage_heals.fetch_add(1) + 1;
            uint32_t page_idx = static_cast<uint32_t>(uc->uc_mcontext.gregs[REG_RSI]);
            uint32_t sub_idx  = static_cast<uint32_t>(uc->uc_mcontext.gregs[REG_RDI]);
            uint32_t sub_cnt  = static_cast<uint32_t>(uc->uc_mcontext.gregs[REG_RBX]);
            uint64_t desc     = static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_R13]);
            auto* table       = reinterpret_cast<uint64_t*>(uc->uc_mcontext.gregs[REG_R14]);
            auto* heads       = reinterpret_cast<uint32_t*>(base_chk + 0x71bfb7cULL);
            int found_b = -1;
            if (table && page_idx < 0x1fffffu) {
                for (int b = 0; b < 16 && found_b < 0; ++b) {
                    uint32_t cur = heads[b] & 0x1fffffu;
                    uint32_t prev = 0x1fffffu;
                    for (uint32_t step = 0; step < 65536u && cur != 0x1fffffu; ++step) {
                        uint32_t nxt = static_cast<uint32_t>((table[cur] >> 41) & 0x1fffffu);
                        if (cur == page_idx) {
                            found_b = b;
                            if (prev == 0x1fffffu) {
                                heads[b] = nxt;
                            } else {
                                table[prev] = (table[prev] & 0xc00001ffffffffffULL) | (static_cast<uint64_t>(nxt) << 41);
                            }
                            break;
                        }
                        prev = cur;
                        cur = nxt;
                    }
                }
            }
            if (h <= 12 || (h % 500) == 0) {
                std::fprintf(stderr, "[SUBPAGE-HEAL #%lu] page=0x%x sub=0x%x cnt=%u desc=0x%016lx found_bucket=%d\n",
                             h, page_idx, sub_idx, sub_cnt, desc, found_b);
                std::fflush(stderr);
            }
            uc->uc_mcontext.gregs[REG_RIP] = static_cast<greg_t>(base_chk + 0x4f8f144ULL);
            return;
        }
        uint32_t n = g_int3_skips.fetch_add(1) + 1;
        if (n <= 1000000) {
            uint64_t s_rax = static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_RAX]);
            uint64_t s_rcx = static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_RCX]);
            uint64_t s_rdx = static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_RDX]);
            uint64_t s_rsp = static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_RSP]);
            if ((rip - 1) == base_chk + 0x2219650) {
                uint64_t s_rbx = static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_RBX]);
                uint64_t s_rdi = static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_RDI]);
                uint64_t s_rsi = static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_RSI]);
                const auto* tbl = reinterpret_cast<const uint64_t*>(base_chk + 0xaad45b0);
                std::fprintf(stderr, "  [RAI-SUM] calls=%u total=%.1f MB\n", g_rai_calls.load(), g_rai_total_bytes.load() / 1048576.0);
                std::fprintf(stderr, "  [OOM 0x2219650] alloc=0x%lx size=0x%lx (%lu) align=0x%lx | tbl[1]=0x%lx tbl[3]=0x%lx\n",
                             s_rbx, s_rdi, s_rdi, s_rsi, tbl[1], tbl[3]);
                if (s_rbx >= 0x10000ULL) {
                    const auto* a = reinterpret_cast<const uint64_t*>(s_rbx);
                    uint64_t vtbl_rva = (a[0] >= base_chk && a[0] < base_chk + g_image_size) ? (a[0] - base_chk) : a[0];
                    std::fprintf(stderr, "  [OOM-OBJ] vtbl=0x%lx q1=0x%lx q2=0x%lx q3=0x%lx q4=0x%lx q5=0x%lx q6=0x%lx q7=0x%lx\n",
                                 vtbl_rva, a[1], a[2], a[3], a[4], a[5], a[6], a[7]);
                    std::fprintf(stderr, "  [OOM-SUB] q8(nodes)=0x%lx q9(head|fnode)=0x%lx q10=0x%lx q11=0x%lx q12=0x%lx q13(minA)=0x%lx q14=0x%lx q15(r13)=0x%lx\n",
                                 a[8], a[9], a[10], a[11], a[12], a[13], a[14], a[15]);
                    const uint8_t* nodes = reinterpret_cast<const uint8_t*>(a[8]);
                    uint32_t idx = static_cast<uint32_t>(a[9] & 0xFFFFFFFFULL);
                    uint32_t fnode = static_cast<uint32_t>(a[9] >> 32);
                    if (false) /* OOM-SUB raw-walk disabled (Patch 30) */ { if (nodes >= reinterpret_cast<const uint8_t*>(0x10000ULL) && idx != 0) {
                        uint64_t free_sum = 0, used_sum = 0, max_free = 0;
                        uint32_t free_cnt = 0, used_cnt = 0, steps = 0;
                        while (idx != 0 && steps < 200000) {
                            const uint32_t* nd = reinterpret_cast<const uint32_t*>(nodes + static_cast<uint64_t>(idx) * 20ULL);
                            uint32_t w2 = nd[2];
                            uint32_t off = nd[3];
                            uint32_t sz  = nd[4];
                            bool used = (w2 & (1u << 26)) != 0;
                            if (used) { used_sum += sz; ++used_cnt; }
                            else { free_sum += sz; ++free_cnt; if (sz > max_free) max_free = sz; }
                            if (steps < 8) {
                                std::fprintf(stderr, "    node[%u]: %s off=0x%x sz=0x%x next=%u\n",
                                             idx, used ? "USED" : "FREE", off, sz, w2 & 0x3ffffffu);
                            }
                            idx = w2 & 0x3ffffffu;
                            ++steps;
                        }
                        std::fprintf(stderr, "  [OOM-WALK] steps=%u fnode=%u | USED: %u (0x%lx = %.1f MB) | FREE: %u (0x%lx = %.1f MB, max=0x%lx = %.2f MB)\n",
                                     steps, fnode, used_cnt, used_sum, used_sum / 1048576.0,
                                     free_cnt, free_sum, free_sum / 1048576.0, max_free, max_free / 1048576.0);
                    } }
                }
            }
            if (n <= 16 || (n % 1000) == 0) { std::fprintf(stderr, "[ASSERT-SKIP #%u] int3 @ RVA 0x%lx (RAX=0x%lx RCX=0x%lx)\n",
                         n, (rip - 1) - base_chk, s_rax, s_rcx); }
            // (skipped try_peek_string here: unsafe on unmapped regs)
            std::fflush(stderr);
            return;
        }
    }
    {
        uint64_t r_rsp = static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_RSP]);
        uint64_t r_rcx = static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_RCX]);
        uint64_t r_rdx = static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_RDX]);
        uint64_t r_rva = (rip >= base_chk && rip < base_chk + g_image_size) ? (rip - base_chk) : 0;
        char buf[256];
        int len = std::snprintf(buf, sizeof(buf),
            "\n[CRASH-RAW] sig=%d rip=0x%lx (RVA=0x%lx) fault=%p rsp=0x%lx rcx=0x%lx rdx=0x%lx\n",
            sig, rip, r_rva, info ? info->si_addr : nullptr, r_rsp, r_rcx, r_rdx);
        if (len > 0) { (void)write(2, buf, static_cast<size_t>(len)); }
    }


    uint64_t rsp = static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_RSP]);
    uint64_t rbp = static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_RBP]);
    uint64_t rax = static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_RAX]);
    uint64_t rbx = static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_RBX]);
    uint64_t rcx = static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_RCX]);
    uint64_t rdx = static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_RDX]);
    uint64_t rsi = static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_RSI]);
    uint64_t rdi = static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_RDI]);
    uint64_t r8  = static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_R8]);
    uint64_t r9  = static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_R9]);
    uint64_t base = reinterpret_cast<uint64_t>(g_image_base);
    uint64_t r10 = static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_R10]);
    uint64_t r11 = static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_R11]);
    uint64_t r12 = static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_R12]);
    uint64_t r13 = static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_R13]);
    uint64_t r14 = static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_R14]);
    uint64_t r15 = static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_R15]);

    static const bool s_soft_anim = []() {
        const char* e = std::getenv("SCARLETT_SOFT_ANIM");
        return e && e[0] == '1';
    }();
    if (sig == SIGSEGV && s_soft_anim) {
        bool hit_a = (rip == base + 0x4f64587ULL && (rax & 0xFFFFFFFFULL) == 0xFFFFFFFFULL);
        bool hit_b = (rip == base + 0x4f64b46ULL && (r14 == 0x2fffffffdULL || (rsi & 0xFFFFFFFFULL) == 0xFFFFFFFFULL));
        bool hit_c = (rip == base + 0xceb6fULL && r15 == 0 && r14 >= 0x100000000ULL && (rbp & 0xFFFFFFFFULL) == 0xFFFFFFFFULL);
        if (hit_a || hit_b || hit_c) {
            uint64_t h = g_anim_clamp_hits.fetch_add(1) + 1;
            if (h <= 6 || (h % 5000) == 0) {
                while (g_trap_print_lock.test_and_set(std::memory_order_acquire)) {}
                std::fprintf(stderr, "[ANIM-CLAMP #%lu] RVA=0x%lx rcx=0x%lx rdx=0x%lx r12=0x%lx r14=0x%lx r15=0x%lx\n",
                             h, rip - base, rcx, rdx, r12, r14, r15);
                std::fflush(stderr);
                g_trap_print_lock.clear(std::memory_order_release);
            }
            if (hit_a) {
                uc->uc_mcontext.gregs[REG_RAX] = 0;
                uc->uc_mcontext.gregs[REG_RDX] = 0;
            } else if (hit_b) {
                uc->uc_mcontext.gregs[REG_R14] = 0;
                uc->uc_mcontext.gregs[REG_RSI] = 0;
                uc->uc_mcontext.gregs[REG_RDX] = 0;
            } else {
                uc->uc_mcontext.gregs[REG_R15] = static_cast<greg_t>(r14);
                uc->uc_mcontext.gregs[REG_RBP] = 0;
                uc->uc_mcontext.gregs[REG_RAX] = 0;
            }
            return;
        }
    }

    while (g_trap_print_lock.test_and_set(std::memory_order_acquire)) {}

    const char* sname = (sig == SIGILL)  ? "SIGILL (#UD / Unsupported CPU Opcode)"
                      : (sig == SIGSEGV) ? "SIGSEGV (Memory Fault)"
                      : (sig == SIGTRAP) ? "SIGTRAP (int3 / __debugbreak)"
                      : (sig == SIGABRT) ? "SIGABRT (Abort)"
                      : (sig == SIGFPE)  ? "SIGFPE (Arithmetic Fault)"
                      : "FATAL SIGNAL";

    std::fprintf(stderr, "\n================ GUEST TRAP: %s (%d) ================\n", sname, sig);
    std::fprintf(stderr, "RIP: 0x%016lx", rip);
    if (rip >= base && rip < base + g_image_size) std::fprintf(stderr, "  (Image RVA: 0x%lx)", rip - base);
    std::fprintf(stderr, "\nFault Addr: 0x%016lx | RSP: 0x%016lx | RBP: 0x%016lx\n",
                 reinterpret_cast<uint64_t>(info->si_addr), rsp, rbp);
    std::fprintf(stderr, "RAX: 0x%016lx | RBX: 0x%016lx | RCX: 0x%016lx | RDX: 0x%016lx\n", rax, rbx, rcx, rdx);
    std::fprintf(stderr, "RSI: 0x%016lx | RDI: 0x%016lx | R8 : 0x%016lx | R9 : 0x%016lx\n", rsi, rdi, r8, r9);
    std::fprintf(stderr, "R10: 0x%016lx | R11: 0x%016lx | R12: 0x%016lx | R13: 0x%016lx\n", r10, r11, r12, r13);
    std::fprintf(stderr, "R14: 0x%016lx | R15: 0x%016lx | anim_clamps=%lu\n", r14, r15, g_anim_clamp_hits.load());
    dump_reg_mem("RAX", rax);
    dump_reg_mem("RBX", rbx);
    dump_reg_mem("RCX", rcx);
    dump_reg_mem("RDX", rdx);
    dump_reg_mem("RSI", rsi);
    dump_reg_mem("RDI", rdi);
    dump_reg_mem("R12", r12);
    dump_reg_mem("R15", r15);
    try_peek_string("RDX", rdx, rsp);
    try_peek_string("RCX", rcx, rsp);
    try_peek_string("RSI", rsi, rsp);
    try_peek_string("R8 ", r8, rsp);

    if (rip >= base && rip < base + g_image_size) {
        uint64_t s0 = (rip > base + 48) ? (rip - 48) : base;
        uint64_t s1 = std::min(base + g_image_size, rip + 16);
        std::fprintf(stderr, "Bytes around RIP: ");
        for (uint64_t a = s0; a < s1; ++a) {
            if (a == rip) std::fprintf(stderr, "[RIP] ");
            std::fprintf(stderr, "%02x ", *reinterpret_cast<const uint8_t*>(a));
        }
        std::fprintf(stderr, "\n");
    }

    if (rip == base + 0x532c9fb && rcx >= 0x100000000ULL) {
        std::fprintf(stderr, "[CRASH-DUMP 0x532c9fb] rcx=0x%lx (+0x00..+0x38):\n", rcx);
        for (int i = 0; i < 8; ++i) {
            uint64_t v = *reinterpret_cast<const uint64_t*>(rcx + i * 8);
            std::fprintf(stderr, "  +0x%02x: 0x%016lx\n", i * 8, v);
        }
        if (rax >= 0x100000000ULL) {
            uint64_t a0 = *reinterpret_cast<const uint64_t*>(rax + 0x1a0);
            uint64_t a8 = *reinterpret_cast<const uint64_t*>(rax + 0x1a8);
            uint64_t b8 = *reinterpret_cast<const uint64_t*>(rax + 0x1b8);
            std::fprintf(stderr, "  rax+0x1a0=0x%lx +0x1a8=0x%lx +0x1b8=0x%lx\n", a0, a8, b8);
        }
    }
    if (rip == base + 0x247af2e) {
        uint64_t v70 = *reinterpret_cast<const uint64_t*>(rsp + 0x70);
        uint64_t v78 = *reinterpret_cast<const uint64_t*>(rsp + 0x78);
        uint64_t gval = *reinterpret_cast<const uint64_t*>(base + 0x75e6ff0);
        std::fprintf(stderr, "  [0x247af2e] [rsp+0x70]=0x%lx [rsp+0x78]=0x%lx diff=0x%lx [g+0x75e6ff0]=0x%lx\n",
                     v70, v78, v78 - v70, gval);
    }
    int stack_marker = 0;
    intptr_t diff = static_cast<intptr_t>(rsp) - reinterpret_cast<intptr_t>(&stack_marker);
    if (diff > -0x400000 && diff < 0x400000) {
        std::fprintf(stderr, "Guest stack RVAs: ");
        const auto* sp = reinterpret_cast<const uint64_t*>(rsp & ~7ULL);
        int printed = 0;
        for (int i = 0; i < 64 && printed < 10; ++i) {
            uint64_t v = sp[i];
            if (v >= base && v < base + g_image_size) {
                std::fprintf(stderr, "0x%lx ", v - base);
                ++printed;
            }
        }
        std::fprintf(stderr, "\n");
    }
    if (rsp >= 0x10000ULL) {
        std::fprintf(stderr, "Stack guest RVAs:");
        int found = 0;
        const auto* st = reinterpret_cast<const uint64_t*>(rsp);
        for (int i = 0; i < 64 && found < 12; ++i) {
            uint64_t v = st[i];
            if (v >= base && v < base + g_image_size) {
                std::fprintf(stderr, " [+%#x]=0x%lx", i * 8, v - base);
                ++found;
            }
        }
        std::fprintf(stderr, "\n");
    }
    std::fprintf(stderr, "=====================================================================\n");
    std::fflush(stderr);
    _exit(128 + sig);
}

static void install_signal_handlers() {
    install_thread_altstack();
    struct sigaction sa{};
    sa.sa_sigaction = crash_handler;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGSEGV, &sa, nullptr);
    sigaction(SIGTRAP, &sa, nullptr);
    sigaction(SIGILL,  &sa, nullptr);
    sigaction(SIGBUS,  &sa, nullptr);
    sigaction(SIGFPE,  &sa, nullptr);
    sigaction(SIGABRT, &sa, nullptr);
}

// --- Unimplemented Import Dispatcher ---
extern "C" uint64_t scarlett_handle_unimplemented(
    ImportEntry* entry, uint64_t rcx, uint64_t rdx, uint64_t r8, uint64_t r9, uint64_t ret_addr)
{
    entry->call_count++;
    if (entry->net_blocked) {
        if (entry->call_count <= 1) {
            std::fprintf(stderr, "[NET-BLOCK] %s!%s -> offline error\n",
                         entry->dll.c_str(), entry->name.c_str());
        }
        t_teb.last_error = 10051;
        return 0;
    }

    uint64_t base = reinterpret_cast<uint64_t>(g_image_base);
    uint64_t rva = (ret_addr >= base && ret_addr < base + g_image_size) ? (ret_addr - base) : ret_addr;

    static std::atomic<uint64_t> s_stub_seen[4096]{};
    uint64_t sig_key = (reinterpret_cast<uint64_t>(entry) * 0x9e3779b97f4a7c15ULL) ^ (rva * 0xbf58476d1ce4e5b9ULL);
    if (sig_key == 0) sig_key = 1;
    bool is_new_site = false;
    uint32_t slot = static_cast<uint32_t>(sig_key) & 4095u;
    for (uint32_t p = 0; p < 16; ++p) {
        uint32_t idx = (slot + p) & 4095u;
        uint64_t cur = s_stub_seen[idx].load(std::memory_order_relaxed);
        if (cur == sig_key) break;
        if (cur == 0) {
            uint64_t z = 0;
            if (s_stub_seen[idx].compare_exchange_strong(z, sig_key, std::memory_order_relaxed)) {
                is_new_site = true;
                break;
            }
            if (z == sig_key) break;
        }
    }
    if (is_new_site || entry->call_count <= 2) {
        std::fprintf(stderr, "[STUB #%lu%s] %s!%s (rcx=0x%lx rdx=0x%lx r8=0x%lx r9=0x%lx) from RVA 0x%lx\n",
                     entry->call_count, is_new_site ? " NEW" : "",
                     entry->dll.c_str(), entry->name.c_str(),
                     rcx, rdx, r8, r9, rva);
        std::fflush(stderr);
    }
    return 0;
}

extern "C" void scarlett_common_thunk();
asm(
    ".text\n"
    ".globl scarlett_common_thunk\n"
    ".type scarlett_common_thunk, @function\n"
    "scarlett_common_thunk:\n"
    "  pushq %rbp\n"
    "  movq %rsp, %rbp\n"
    "  pushq %rdi\n"
    "  pushq %rsi\n"
    "  subq $160, %rsp\n"
    "  movdqu %xmm6, 0(%rsp)\n"
    "  movdqu %xmm7, 16(%rsp)\n"
    "  movdqu %xmm8, 32(%rsp)\n"
    "  movdqu %xmm9, 48(%rsp)\n"
    "  movdqu %xmm10, 64(%rsp)\n"
    "  movdqu %xmm11, 80(%rsp)\n"
    "  movdqu %xmm12, 96(%rsp)\n"
    "  movdqu %xmm13, 112(%rsp)\n"
    "  movdqu %xmm14, 128(%rsp)\n"
    "  movdqu %xmm15, 144(%rsp)\n"
    "  movq %r11, %rdi\n"
    "  movq %rcx, %rsi\n"
    "  movq %r8, %rcx\n"
    "  movq %r9, %r8\n"
    "  movq 8(%rbp), %r9\n"
    "  call scarlett_handle_unimplemented\n"
    "  movdqu 0(%rsp), %xmm6\n"
    "  movdqu 16(%rsp), %xmm7\n"
    "  movdqu 32(%rsp), %xmm8\n"
    "  movdqu 48(%rsp), %xmm9\n"
    "  movdqu 64(%rsp), %xmm10\n"
    "  movdqu 80(%rsp), %xmm11\n"
    "  movdqu 96(%rsp), %xmm12\n"
    "  movdqu 112(%rsp), %xmm13\n"
    "  movdqu 128(%rsp), %xmm14\n"
    "  movdqu 144(%rsp), %xmm15\n"
    "  addq $160, %rsp\n"
    "  popq %rsi\n"
    "  popq %rdi\n"
    "  popq %rbp\n"
    "  ret\n"
);

// --- MS x64 va_list Formatters ---
static int ms_format_to_buf(char* buf, size_t max_len, const char* fmt, const uint64_t* va) {
    if (!fmt) return 0;
    std::string out;
    size_t ai = 0;
    for (const char* p = fmt; *p; ++p) {
        if (*p != '%') { out.push_back(*p); continue; }
        ++p;
        if (*p == '%') { out.push_back('%'); continue; }
        std::string spec = "%";
        while (*p && std::strchr("-+ #0", *p)) spec.push_back(*p++);
        if (*p == '*') { spec += std::to_string(static_cast<int>(va[ai++])); ++p; }
        else while (*p && std::isdigit((unsigned char)*p)) spec.push_back(*p++);
        if (*p == '.') {
            spec.push_back(*p++);
            if (*p == '*') { spec += std::to_string(static_cast<int>(va[ai++])); ++p; }
            else while (*p && std::isdigit((unsigned char)*p)) spec.push_back(*p++);
        }
        bool is_long = false;
        if (*p == 'l' || *p == 'z' || *p == 'j' || *p == 't') {
            is_long = true; spec.push_back(*p++);
            if (*p == 'l') spec.push_back(*p++);
        } else if (*p == 'h') {
            spec.push_back(*p++);
            if (*p == 'h') spec.push_back(*p++);
        } else if (*p == 'I' && p[1] == '6' && p[2] == '4') {
            is_long = true; spec += "ll"; p += 3;
        }
        char conv = *p;
        if (!conv) break;
        spec.push_back(conv);

        char tmp[512];
        uint64_t arg = va ? va[ai++] : 0;
        if (conv == 's') {
            const char* s = reinterpret_cast<const char*>(arg);
            std::snprintf(tmp, sizeof(tmp), spec.c_str(), s ? s : "(null)");
        } else if (conv == 'S') {
            std::string ws = utf16_to_utf8(reinterpret_cast<const uint16_t*>(arg));
            std::snprintf(tmp, sizeof(tmp), "%s", ws.c_str());
        } else if (conv == 'f' || conv == 'F' || conv == 'e' || conv == 'E' || conv == 'g' || conv == 'G') {
            double d; std::memcpy(&d, &arg, sizeof(d));
            std::snprintf(tmp, sizeof(tmp), spec.c_str(), d);
        } else if (conv == 'p') {
            std::snprintf(tmp, sizeof(tmp), spec.c_str(), reinterpret_cast<void*>(arg));
        } else if (conv == 'c') {
            std::snprintf(tmp, sizeof(tmp), spec.c_str(), static_cast<int>(arg));
        } else if (is_long) {
            std::snprintf(tmp, sizeof(tmp), spec.c_str(), arg);
        } else {
            std::snprintf(tmp, sizeof(tmp), spec.c_str(), static_cast<uint32_t>(arg));
        }
        out += tmp;
    }
    if (buf && max_len > 0) {
        size_t copy_n = std::min(out.size(), max_len - 1);
        std::memcpy(buf, out.data(), copy_n);
        buf[copy_n] = '\0';
    }
    return static_cast<int>(out.size());
}

// =========================================================================
// Native Linux MS-ABI Shims
// =========================================================================
#define MS_SHIM extern "C" __attribute__((ms_abi, force_align_arg_pointer))

// --- Traced COM Factory ---
struct TracedComObj {
    void**      vtbl;
    std::string tag;
};

static std::mutex g_vtbl_mtx;
static std::unordered_map<std::string, void**> g_shared_vtbls;
static TracedComObj* get_dxgi_device_singleton();

MS_SHIM int32_t s_ComQueryInterface(TracedComObj* self, const Guid* iid, void** out) {
    if (self && self->tag == "ID3D12DeviceX" && iid) {
        uint32_t d1 = iid->d1;
        if (d1 == 0x54ec77fa || d1 == 0x77db970f || d1 == 0x05008617 ||
            d1 == 0x6007896c || d1 == 0x95b4f95f) {
            std::fprintf(stderr, "[COM-QI] ID3D12DeviceX -> IDXGIDevice (%s)\n", format_guid(iid).c_str());
            if (out) *out = get_dxgi_device_singleton();
            return 0;
        }
    }
    if (out) {
        uintptr_t oa = reinterpret_cast<uintptr_t>(out);
        if (oa >= 0x10000ULL) {
            *out = self;
        } else {
            static std::atomic<uint32_t> qi_bad{0};
            if (qi_bad.fetch_add(1) < 8) {
                std::fprintf(stderr, "[COM] Non-pointer out=0x%lx on %s!slot_0 (self=%p)\n",
                             oa, self ? self->tag.c_str() : "?", self);
            }
            return 0;
        }
    }
    return 0;
}
MS_SHIM uint32_t s_ComAddRef(TracedComObj*)  { return 2; }
MS_SHIM uint32_t s_ComRelease(TracedComObj*) { return 1; }

static void** get_shared_vtbl(const std::string& tag, size_t num_slots) {
    std::lock_guard<std::mutex> lk(g_vtbl_mtx);
    auto it = g_shared_vtbls.find(tag);
    if (it != g_shared_vtbls.end()) return it->second;

    constexpr size_t STRIDE = 32;
    size_t code_bytes = ((num_slots * STRIDE) + 4095) & ~4095ULL;
    uint8_t* pool = static_cast<uint8_t*>(
        mmap(nullptr, code_bytes, PROT_READ | PROT_WRITE | PROT_EXEC,
             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0)
    );
    auto** vtbl = new void*[num_slots];
    vtbl[0] = reinterpret_cast<void*>(s_ComQueryInterface);
    vtbl[1] = reinterpret_cast<void*>(s_ComAddRef);
    vtbl[2] = reinterpret_cast<void*>(s_ComRelease);

    uint64_t thunk_ptr = reinterpret_cast<uint64_t>(&scarlett_common_thunk);
    for (size_t s = 3; s < num_slots; ++s) {
        auto* entry = new ImportEntry{tag, "slot_" + std::to_string(s), false, 0};
        uint8_t* code = pool + s * STRIDE;
        uint64_t entry_ptr = reinterpret_cast<uint64_t>(entry);
        code[0] = 0x49; code[1] = 0xBB;
        std::memcpy(code + 2, &entry_ptr, 8);
        code[10] = 0x49; code[11] = 0xBA;
        std::memcpy(code + 12, &thunk_ptr, 8);
        code[20] = 0x41; code[21] = 0xFF; code[22] = 0xE2;
        vtbl[s] = code;
    }
    g_shared_vtbls[tag] = vtbl;
    return vtbl;
}

static TracedComObj* make_traced_com(const std::string& tag, size_t num_slots) {
    return new TracedComObj{get_shared_vtbl(tag, num_slots), tag};
}

// --- Process / Thread / Time / SysInfo ---
static uint32_t get_reported_logical_count(uint32_t& phys_out, uint32_t& smt_out) {
    long online = sysconf(_SC_NPROCESSORS_ONLN);
    if (online < 2) online = 2;
    if (online >= 16) { phys_out = 8; smt_out = 2; }
    else if (online >= 4) { phys_out = static_cast<uint32_t>(online / 2); smt_out = 2; }
    else { phys_out = static_cast<uint32_t>(online); smt_out = 1; }
    return phys_out * smt_out;
}

MS_SHIM uint32_t s_GetCurrentProcessId() { return static_cast<uint32_t>(getpid()); }
MS_SHIM uint32_t s_GetCurrentThreadId()  { return static_cast<uint32_t>(syscall(SYS_gettid)); }
MS_SHIM void*    s_GetCurrentProcess()   { return reinterpret_cast<void*>(-1ULL); }
MS_SHIM void*    s_GetCurrentThread()    { return reinterpret_cast<void*>(-2ULL); }
MS_SHIM uint32_t s_GetLastError()        { return t_teb.last_error; }
MS_SHIM void     s_SetLastError(uint32_t e) { t_teb.last_error = e; }
MS_SHIM int      s_IsDebuggerPresent()   { return 0; }
MS_SHIM void*    s_EncodePointer(void* p){ return p; }
MS_SHIM void*    s_DecodePointer(void* p){ return p; }
MS_SHIM void     s_InitializeSListHead(void* h) { if (h) std::memset(h, 0, 16); }
MS_SHIM void     s_Sleep(uint32_t ms)    { usleep(ms * 1000); }
MS_SHIM int      s_SwitchToThread()      { sched_yield(); return 1; }

MS_SHIM int s_IsProcessorFeaturePresent(uint32_t feat) {
    switch (feat) {
        case 6: case 10: case 12: case 13: case 14: case 17:
        case 23: case 28: case 39: case 40: return 1;
        default: return 0;
    }
}

MS_SHIM int s_QueryPerformanceFrequency(int64_t* out) { if (out) *out = 1000000000LL; return 1; }
MS_SHIM int s_QueryPerformanceCounter(int64_t* out) {
    struct timespec ts{}; clock_gettime(CLOCK_MONOTONIC, &ts);
    if (out) *out = static_cast<int64_t>(ts.tv_sec) * 1000000000LL + ts.tv_nsec;
    return 1;
}
MS_SHIM uint64_t s_GetTickCount64() {
    struct timespec ts{}; clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000ULL + ts.tv_nsec / 1000000ULL;
}
MS_SHIM uint32_t s_GetTickCount() { return static_cast<uint32_t>(s_GetTickCount64()); }

MS_SHIM void s_GetSystemTimeAsFileTime(uint64_t* ft) {
    struct timespec ts{}; clock_gettime(CLOCK_REALTIME, &ts);
    if (ft) *ft = timespec_to_filetime(ts);
}

static void tm_to_systime(const struct tm& t, uint16_t ms, SystemTime* out) {
    out->wYear         = static_cast<uint16_t>(t.tm_year + 1900);
    out->wMonth        = static_cast<uint16_t>(t.tm_mon + 1);
    out->wDayOfWeek    = static_cast<uint16_t>(t.tm_wday);
    out->wDay          = static_cast<uint16_t>(t.tm_mday);
    out->wHour         = static_cast<uint16_t>(t.tm_hour);
    out->wMinute       = static_cast<uint16_t>(t.tm_min);
    out->wSecond       = static_cast<uint16_t>(t.tm_sec);
    out->wMilliseconds = ms;
}

MS_SHIM void s_GetSystemTime(SystemTime* st) {
    if (!st) return;
    struct timespec ts{}; clock_gettime(CLOCK_REALTIME, &ts);
    struct tm t{}; gmtime_r(&ts.tv_sec, &t);
    tm_to_systime(t, static_cast<uint16_t>(ts.tv_nsec / 1000000), st);
}
MS_SHIM void s_GetLocalTime(SystemTime* st) {
    if (!st) return;
    struct timespec ts{}; clock_gettime(CLOCK_REALTIME, &ts);
    struct tm t{}; localtime_r(&ts.tv_sec, &t);
    tm_to_systime(t, static_cast<uint16_t>(ts.tv_nsec / 1000000), st);
}
MS_SHIM int s_FileTimeToSystemTime(const uint64_t* ft, SystemTime* st) {
    if (!ft || !st) return 0;
    uint64_t ticks = *ft;
    time_t sec = static_cast<time_t>(ticks / 10000000ULL - 11644473600ULL);
    uint16_t ms = static_cast<uint16_t>((ticks / 10000ULL) % 1000ULL);
    struct tm t{}; gmtime_r(&sec, &t);
    tm_to_systime(t, ms, st);
    return 1;
}
MS_SHIM int s_SystemTimeToFileTime(const SystemTime* st, uint64_t* ft) {
    if (!st || !ft) return 0;
    struct tm t{};
    t.tm_year = st->wYear - 1900; t.tm_mon = st->wMonth - 1; t.tm_mday = st->wDay;
    t.tm_hour = st->wHour; t.tm_min = st->wMinute; t.tm_sec = st->wSecond;
    time_t sec = timegm(&t);
    *ft = (static_cast<uint64_t>(sec) + 11644473600ULL) * 10000000ULL + static_cast<uint64_t>(st->wMilliseconds) * 10000ULL;
    return 1;
}
MS_SHIM uint32_t s_GetTimeZoneInformation(void* tz) {
    if (tz) std::memset(tz, 0, 172);
    return 0;
}

MS_SHIM void s_GetSystemInfo(void* info_ptr) {
    if (!info_ptr) return;
    std::memset(info_ptr, 0, 48);
    auto* p = static_cast<uint8_t*>(info_ptr);
    *reinterpret_cast<uint16_t*>(p + 0)  = 9;
    *reinterpret_cast<uint32_t*>(p + 4)  = 4096;
    *reinterpret_cast<uint64_t*>(p + 8)  = 0x10000ULL;
    *reinterpret_cast<uint64_t*>(p + 16) = 0x7FFFFFFEFFFFULL;
    *reinterpret_cast<uint32_t*>(p + 32) = static_cast<uint32_t>(sysconf(_SC_NPROCESSORS_ONLN));
    *reinterpret_cast<uint32_t*>(p + 40) = 65536;
}

MS_SHIM int s_GetLogicalProcessorInformation(void* buf, uint32_t* return_len) {
    if (!return_len) { t_teb.last_error = 87; return 0; }
    uint32_t phys = 8, smt = 2;
    uint32_t logical = get_reported_logical_count(phys, smt);
    uint64_t all_mask = (logical >= 64) ? ~0ULL : ((1ULL << logical) - 1ULL);
    std::vector<SysLogicalProcInfo> out;
    out.reserve(phys * 4 + 3);
    for (uint32_t c = 0; c < phys; ++c) {
        uint64_t mask = (smt == 2) ? (3ULL << (c * 2)) : (1ULL << c);
        SysLogicalProcInfo core{}; core.processor_mask = mask; core.relationship = 0; core.core.flags = (smt > 1) ? 1 : 0;
        out.push_back(core);
        SysLogicalProcInfo l1d{}; l1d.processor_mask = mask; l1d.relationship = 2; l1d.cache.desc = {1, 8, 64, 32 * 1024, 2};
        out.push_back(l1d);
        SysLogicalProcInfo l1i{}; l1i.processor_mask = mask; l1i.relationship = 2; l1i.cache.desc = {1, 8, 64, 32 * 1024, 1};
        out.push_back(l1i);
        SysLogicalProcInfo l2{};  l2.processor_mask  = mask; l2.relationship  = 2; l2.cache.desc  = {2, 8, 64, 512 * 1024, 0};
        out.push_back(l2);
    }
    SysLogicalProcInfo l3{};   l3.processor_mask = all_mask; l3.relationship = 2; l3.cache.desc = {3, 16, 64, 8 * 1024 * 1024, 0};
    out.push_back(l3);
    SysLogicalProcInfo numa{}; numa.processor_mask = all_mask; numa.relationship = 1; numa.numa.node_number = 0;
    out.push_back(numa);
    SysLogicalProcInfo pkg{};  pkg.processor_mask = all_mask; pkg.relationship = 3;
    out.push_back(pkg);

    uint32_t needed = static_cast<uint32_t>(out.size() * sizeof(SysLogicalProcInfo));
    if (!buf || *return_len < needed) { *return_len = needed; t_teb.last_error = 122; return 0; }
    std::memcpy(buf, out.data(), needed);
    *return_len = needed;
    std::fprintf(stderr, "[SYSINFO] GetLogicalProcessorInformation -> %u phys / %u logical\n", phys, logical);
    return 1;
}

MS_SHIM int s_GlobalMemoryStatusEx(MemoryStatusEx* ms) {
    if (!ms || ms->dwLength < sizeof(MemoryStatusEx)) { t_teb.last_error = 87; return 0; }
    uint64_t pages = static_cast<uint64_t>(sysconf(_SC_PHYS_PAGES));
    uint64_t avail = static_cast<uint64_t>(sysconf(_SC_AVPHYS_PAGES));
    uint64_t pg_sz = static_cast<uint64_t>(sysconf(_SC_PAGESIZE));
    uint64_t total_phys = pages * pg_sz;
    uint64_t avail_phys = avail * pg_sz;
    ms->dwMemoryLoad            = total_phys ? static_cast<uint32_t>(((total_phys - avail_phys) * 100ULL) / total_phys) : 25;
    ms->ullTotalPhys            = total_phys;
    ms->ullAvailPhys            = avail_phys;
    ms->ullTotalPageFile        = total_phys * 2;
    ms->ullAvailPageFile        = avail_phys + total_phys;
    ms->ullTotalVirtual         = 0x7FFFFFFE0000ULL;
    ms->ullAvailVirtual         = 0x7F0000000000ULL;
    ms->ullAvailExtendedVirtual = 0;
    return 1;
}

MS_SHIM uint32_t s_GetCurrentProcessorNumber() { int c = sched_getcpu(); return c >= 0 ? static_cast<uint32_t>(c) : 0; }
MS_SHIM int s_GetProcessAffinityMask(void*, uint64_t* pm, uint64_t* sm) {
    uint32_t p, s; uint64_t m = (1ULL << get_reported_logical_count(p, s)) - 1ULL;
    if (pm) *pm = m; if (sm) *sm = m; return 1;
}
MS_SHIM uint64_t s_SetThreadAffinityMask(void*, uint64_t mask) { return mask ? mask : 1ULL; }
MS_SHIM int      s_SetThreadPriority(void*, int) { return 1; }
MS_SHIM int      s_GetThreadPriority(void*) { return 0; }
MS_SHIM uint32_t s_SetThreadIdealProcessor(void*, uint32_t) { return 0; }
static std::atomic<uint32_t> g_resume_logs{0};
MS_SHIM uint32_t s_ResumeThread(void* raw) {
    auto* h = lookup_handle(raw);
    if (!h || h->kind != HandleKind::Thread || !h->thread_gate) return 0;
    auto gate = h->thread_gate;
    pthread_mutex_lock(&gate->mtx);
    uint32_t prev = gate->suspend_count;
    if (gate->suspend_count > 0) {
        gate->suspend_count--;
        if (gate->suspend_count == 0) pthread_cond_broadcast(&gate->cond);
    }
    pthread_mutex_unlock(&gate->mtx);
    if (g_resume_logs.fetch_add(1) < 24) {
        std::fprintf(stderr, "[THREAD-RESUME] handle=%p prev=%u\n", raw, prev);
    }
    return prev;
}
MS_SHIM uint32_t s_SuspendThread(void* raw) {
    auto* h = lookup_handle(raw);
    if (!h || h->kind != HandleKind::Thread || !h->thread_gate) return 0;
    auto gate = h->thread_gate;
    pthread_mutex_lock(&gate->mtx);
    uint32_t prev = gate->suspend_count++;
    pthread_mutex_unlock(&gate->mtx);
    return prev;
}
MS_SHIM int      s_GetExitCodeThread(void*, uint32_t* code) { if (code) *code = 259; return 1; }
MS_SHIM int32_t  s_SetThreadDescription(void*, const uint16_t* desc) {
    if (desc) std::fprintf(stderr, "[THREAD] %s\n", utf16_to_utf8(desc).c_str());
    return 0;
}
MS_SHIM int s_GetThreadGroupAffinity(void*, void* ga) {
    if (!ga) return 0;
    uint32_t p, s; std::memset(ga, 0, 16);
    *reinterpret_cast<uint64_t*>(ga) = (1ULL << get_reported_logical_count(p, s)) - 1ULL;
    return 1;
}
MS_SHIM int s_SetThreadGroupAffinity(void*, const void* ga, void* prev) { if (prev && ga) std::memcpy(prev, ga, 16); return 1; }
MS_SHIM int s_GetProcessGroupAffinity(void*, uint16_t* count, uint16_t* arr) {
    if (!count) return 0;
    if (*count < 1 || !arr) { *count = 1; t_teb.last_error = 122; return 0; }
    arr[0] = 0; *count = 1; return 1;
}
MS_SHIM void* s_OpenThread(uint32_t, int, uint32_t) { return reinterpret_cast<void*>(-2ULL); }
MS_SHIM int   s_SetProcessPriorityBoost(void*, int) { return 1; }

MS_SHIM const char*     s_GetCommandLineA() { return g_exe_path_str.c_str(); }
MS_SHIM const uint16_t* s_GetCommandLineW() { return reinterpret_cast<const uint16_t*>(g_exe_path_wstr.c_str()); }
MS_SHIM uint32_t s_GetModuleFileNameA(void*, char* buf, uint32_t sz) {
    if (!buf || sz == 0) return 0;
    size_t n = std::min<size_t>(g_exe_path_str.size(), sz - 1);
    std::memcpy(buf, g_exe_path_str.data(), n); buf[n] = '\0'; return static_cast<uint32_t>(n);
}
MS_SHIM uint32_t s_GetModuleFileNameW(void*, uint16_t* buf, uint32_t sz) {
    if (!buf || sz == 0) return 0;
    size_t n = std::min<size_t>(g_exe_path_wstr.size(), sz - 1);
    std::memcpy(buf, g_exe_path_wstr.data(), n * 2); buf[n] = 0; return static_cast<uint32_t>(n);
}
MS_SHIM void s_GetStartupInfoW(void* p) { if (p) { std::memset(p, 0, 104); *reinterpret_cast<uint32_t*>(p) = 104; } }
MS_SHIM uint32_t s_GetEnvironmentVariableA(const char*, char*, uint32_t) { t_teb.last_error = 203; return 0; }
MS_SHIM uint32_t s_GetEnvironmentVariableW(const uint16_t*, uint16_t*, uint32_t) { t_teb.last_error = 203; return 0; }

// --- Memory / Heap / Full XMem ---
static int win_prot_to_linux(uint32_t fl) {
    switch (fl & 0xFF) {
        case 0x01: return PROT_NONE;
        case 0x02: return PROT_READ;
        case 0x04: case 0x08: return PROT_READ | PROT_WRITE;
        case 0x10: case 0x20: return PROT_READ | PROT_EXEC;
        case 0x40: case 0x80: return PROT_READ | PROT_WRITE | PROT_EXEC;
        default:   return PROT_READ | PROT_WRITE;
    }
}

MS_SHIM void* s_GetProcessHeap() { return reinterpret_cast<void*>(0x1001); }
MS_SHIM void* s_HeapAlloc(void*, uint32_t flags, size_t sz) { size_t n = sz ? sz : 1; return (flags & 0x08) ? std::calloc(1, n) : std::malloc(n); }
MS_SHIM void* s_HeapReAlloc(void*, uint32_t, void* p, size_t sz) { return std::realloc(p, sz ? sz : 1); }
MS_SHIM int   s_HeapFree(void*, uint32_t, void* p) { std::free(p); return 1; }
MS_SHIM void* s_malloc(size_t sz) { return std::malloc(sz ? sz : 1); }
MS_SHIM void* s_calloc(size_t n, size_t sz) { return std::calloc(n ? n : 1, sz ? sz : 1); }
MS_SHIM void* s_realloc(void* p, size_t sz) { return std::realloc(p, sz ? sz : 1); }
MS_SHIM void  s_free(void* p) { std::free(p); }
MS_SHIM void* s_aligned_malloc(size_t sz, size_t align) {
    void* p = nullptr; if (align < sizeof(void*)) align = sizeof(void*);
    return posix_memalign(&p, align, sz ? sz : align) == 0 ? p : nullptr;
}
MS_SHIM void s_aligned_free(void* p) { std::free(p); }
MS_SHIM void* s_CoTaskMemAlloc(size_t sz) { return std::malloc(sz ? sz : 1); }
MS_SHIM void* s_CoTaskMemRealloc(void* p, size_t sz) { return std::realloc(p, sz ? sz : 1); }
MS_SHIM void  s_CoTaskMemFree(void* p) { std::free(p); }

MS_SHIM void* s_VirtualAlloc(void* addr, size_t size, uint32_t type, uint32_t prot) {
    size_t aligned = (size + 0xFFFFULL) & ~0xFFFFULL;
    if (aligned == 0) aligned = 0x10000;
    int lprot = win_prot_to_linux(prot);
    if (addr != nullptr && (type & 0x1000) && !(type & 0x2000)) {
        uintptr_t pstart = reinterpret_cast<uintptr_t>(addr) & ~0xFFFULL;
        size_t plen = ((reinterpret_cast<uintptr_t>(addr) + size + 0xFFFULL) & ~0xFFFULL) - pstart;
        mprotect(reinterpret_cast<void*>(pstart), plen, lprot);
        return addr;
    }
    void* hint = addr ? addr : reinterpret_cast<void*>(g_va_cursor.fetch_add(aligned + 0x10000));
    void* p = mmap(hint, aligned, (type & 0x1000) ? lprot : PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    return (p == MAP_FAILED) ? nullptr : p;
}
MS_SHIM int s_VirtualFree(void* addr, size_t size, uint32_t type) {
    if (!addr || size == 0) return 1;
    if (type & 0x8000) {
        munmap(addr, size);
    } else if (type & 0x4000) {
        uintptr_t pstart = reinterpret_cast<uintptr_t>(addr) & ~0xFFFULL;
        size_t plen = ((reinterpret_cast<uintptr_t>(addr) + size + 0xFFFULL) & ~0xFFFULL) - pstart;
        static std::atomic<uint32_t> s_decom_logs{0};
        if (s_decom_logs.fetch_add(1) < 8) {
            std::fprintf(stderr, "[VFREE-DECOMMIT] addr=%p len=0x%zx\n", reinterpret_cast<void*>(pstart), plen);
        }
        if (pstart < 0x2457600000ULL && (pstart + plen) > 0x2457500000ULL) {
            std::fprintf(stderr, "[WATCH-24575] VFREE-DECOMMIT va=0x%lx..0x%lx tid=%ld\n",
                         pstart, pstart + plen, (long)syscall(SYS_gettid));
            std::fflush(stderr);
        }
        mmap(reinterpret_cast<void*>(pstart), plen, PROT_NONE,
             MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    }
    return 1;
}
MS_SHIM int s_VirtualProtect(void* addr, size_t size, uint32_t new_prot, uint32_t* old_prot) {
    if (old_prot) *old_prot = 0x04;
    uintptr_t pstart = reinterpret_cast<uintptr_t>(addr) & ~0xFFFULL;
    size_t plen = ((reinterpret_cast<uintptr_t>(addr) + size + 0xFFFULL) & ~0xFFFULL) - pstart;
    return mprotect(reinterpret_cast<void*>(pstart), plen, win_prot_to_linux(new_prot)) == 0 ? 1 : 0;
}

// Complete xmem.dll (all 12 Scarlett exports)
MS_SHIM void* s_XMemAlloc(size_t sz, uint64_t) {
    void* p = nullptr;
    if (posix_memalign(&p, 64, sz ? sz : 64) != 0) return nullptr;
    std::memset(p, 0, sz); return p;
}
MS_SHIM void s_XMemFree(void* p, uint64_t) { std::free(p); }
MS_SHIM int  s_XMemIsToolsMemAvailable() { return 0; }
static std::atomic<uint32_t> g_xmem_xfer_logs{0};
MS_SHIM int s_XMemTransferMemory(uint32_t direction, size_t bytes) {
    if (g_xmem_xfer_logs.fetch_add(1) < 8) {
        std::fprintf(stderr, "[XMEM] TransferMemory(dir=%u, bytes=0x%zx) -> 1\n", direction, bytes);
    }
    return 1;
}
static int g_xmem_phys_fd = -1;
static std::mutex g_xmem_phys_mtx;
static std::atomic<uint64_t> g_xmem_phys_cap_pages{0};

static int xmem_ensure_phys_fd(uint64_t need_pages) {
    if (need_pages > 0 && need_pages <= g_xmem_phys_cap_pages.load(std::memory_order_acquire)) {
        return g_xmem_phys_fd;
    }
    std::lock_guard<std::mutex> lk(g_xmem_phys_mtx);
    if (g_xmem_phys_fd < 0) {
        g_xmem_phys_fd = memfd_create("scarlett_xmem_phys", MFD_CLOEXEC);
        if (g_xmem_phys_fd < 0) {
            std::fprintf(stderr, "[XMEM] ERROR: memfd_create failed (errno=%d)\n", errno);
            return -1;
        }
    }
    uint64_t cur = g_xmem_phys_cap_pages.load(std::memory_order_relaxed);
    if (need_pages > cur) {
        uint64_t next_cap = (need_pages + 0x3FFFULL) & ~0x3FFFULL; // 1 GB (16384 * 64KB) chunks
        if (ftruncate(g_xmem_phys_fd, static_cast<off_t>(next_cap) * 0x10000LL) != 0) {
            std::fprintf(stderr, "[XMEM] ERROR: ftruncate(%lu pages) failed (errno=%d)\n", next_cap, errno);
            return -1;
        }
        g_xmem_phys_cap_pages.store(next_cap, std::memory_order_release);
    }
    return g_xmem_phys_fd;
}

static std::atomic<uint32_t> g_xmem_logs{0};
MS_SHIM int  s_XMemAllocatePhysicalPages(uint64_t flags, size_t* num_pages, uint64_t* page_array) {
    if (!num_pages || !page_array) return 0;
    size_t n = *num_pages;
    if (g_xmem_logs.fetch_add(1) < 16) {
        std::fprintf(stderr, "[XMEM] AllocatePhysicalPages(flags=0x%lx, pages=%zu)\n", flags, n);
    }
    uint64_t start = g_phys_page_cursor.fetch_add(n);
    if (xmem_ensure_phys_fd(start + n) < 0) return 0;
    // Scarlett XMem returns 4KB PFNs; 64KB physical pages step by 0x10 (16).
    for (size_t i = 0; i < n; ++i) page_array[i] = (start + i) << 4;
    return 1;
}
MS_SHIM int s_XMemFreePhysicalPages(uint64_t, size_t, const uint64_t*) { return 1; }
static std::mutex g_xmem_heaps_mtx;
static std::unordered_map<uintptr_t, std::vector<uint64_t>> g_xmem_mapped_heaps;
static std::mutex g_xmem_va_mtx;
static std::unordered_map<uintptr_t, uint64_t> g_xmem_va_pfn;
static std::atomic<uint64_t> g_xmem_migrate_copies{0};

static void xmem_va_erase_range(uintptr_t va0, size_t bytes) {
    uintptr_t cur = va0 & ~0xFFFFULL;
    uintptr_t end = (va0 + bytes + 0xFFFFULL) & ~0xFFFFULL;
    std::lock_guard<std::mutex> lk(g_xmem_va_mtx);
    for (uintptr_t a = cur; a < end; a += 0x10000ULL) g_xmem_va_pfn.erase(a);
}
static void xmem_va_record_run(uintptr_t va0, uint64_t pg0, size_t run_pages) {
    std::lock_guard<std::mutex> lk(g_xmem_va_mtx);
    for (size_t k = 0; k < run_pages; ++k) {
        g_xmem_va_pfn[va0 + k * 0x10000ULL] = pg0 + static_cast<uint64_t>(k) * 0x10ULL;
    }
}
static void xmem_preserve_on_remap(int fd, uintptr_t va0, uint64_t pg0, size_t run_pages) {
    std::vector<uint8_t> buf;
    for (size_t k = 0; k < run_pages; ++k) {
        uintptr_t va = va0 + k * 0x10000ULL;
        uint64_t new_pfn = pg0 + static_cast<uint64_t>(k) * 0x10ULL;
        uint64_t old_pfn = ~0ULL;
        {
            std::lock_guard<std::mutex> lk(g_xmem_va_mtx);
            auto it = g_xmem_va_pfn.find(va);
            if (it != g_xmem_va_pfn.end()) old_pfn = it->second;
        }
        if (old_pfn == ~0ULL || old_pfn == new_pfn) continue;
        if (buf.empty()) buf.resize(0x10000);
        off_t new_off = static_cast<off_t>(new_pfn) * 0x1000LL;
        if (pread(fd, buf.data(), 0x10000, new_off) != 0x10000) continue;
        bool new_is_zero = true;
        const auto* q = reinterpret_cast<const uint64_t*>(buf.data());
        for (size_t i = 0; i < 0x10000 / 8; ++i) {
            if (q[i] != 0) { new_is_zero = false; break; }
        }
        if (!new_is_zero) continue;
        off_t old_off = static_cast<off_t>(old_pfn) * 0x1000LL;
        if (pread(fd, buf.data(), 0x10000, old_off) != 0x10000) continue;
        bool old_has_data = false;
        for (size_t i = 0; i < 0x10000 / 8; ++i) {
            if (q[i] != 0) { old_has_data = true; break; }
        }
        if (!old_has_data) continue;
        size_t done = 0;
        while (done < 0x10000) {
            ssize_t w = pwrite(fd, buf.data() + done, 0x10000 - done, new_off + static_cast<off_t>(done));
            if (w <= 0) break;
            done += static_cast<size_t>(w);
        }
        uint64_t mc = g_xmem_migrate_copies.fetch_add(1) + 1;
        if (mc <= 16 || (mc % 500) == 0) {
            std::fprintf(stderr, "[XMEM-MIGRATE #%lu] va=0x%lx old_pfn=0x%lx -> new_pfn=0x%lx (64KB preserved)\n",
                         mc, va, old_pfn, new_pfn);
            std::fflush(stderr);
        }
    }
}

static std::atomic<uint32_t> g_xmem_map_logs{0};
MS_SHIM void* s_XMemMapPhysicalPages(void* base_addr, size_t num_pages, const uint64_t* page_array) {
    if (!base_addr || num_pages == 0) return nullptr;
    uint32_t seq = g_xmem_map_logs.fetch_add(1) + 1;
    if (seq <= 10) {
        std::fprintf(stderr, "[XMEM] MapPhysicalPages #%u(va=%p, pages=%zu, pg0=0x%lx)\n",
                     seq, base_addr, num_pages, page_array ? page_array[0] : 0ULL);
    }
    constexpr size_t page_sz = 0x10000;
    uintptr_t base_va = reinterpret_cast<uintptr_t>(base_addr) & ~0xFFFFULL;
    if (!page_array) {
        size_t ubytes = num_pages * page_sz;
        if (base_va < 0x2457600000ULL && (base_va + ubytes) > 0x2457500000ULL) {
            std::fprintf(stderr, "[WATCH-24575] MapPhys NULL-UNMAP va=0x%lx..0x%lx tid=%ld\n",
                         base_va, base_va + ubytes, (long)syscall(SYS_gettid));
            std::fflush(stderr);
        }
        void* p = mmap(reinterpret_cast<void*>(base_va), ubytes, PROT_NONE,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        if (p != MAP_FAILED) { xmem_va_erase_range(base_va, ubytes); std::lock_guard<std::mutex> hlk(g_xmem_heaps_mtx); g_xmem_mapped_heaps.erase(base_va); } if (p != MAP_FAILED) rdna2::g_3d_pass.unregister_host_region(base_va, ubytes);
        return (p != MAP_FAILED) ? base_addr : nullptr;
    }
    size_t i = 0;
    while (i < num_pages) {
        uint64_t pg0 = page_array[i];
        bool is_unmap = (pg0 == 0 || pg0 == ~0ULL);
        size_t run = 1;
        while (i + run < num_pages) {
            uint64_t pgn = page_array[i + run];
            if (is_unmap ? (pgn != 0 && pgn != ~0ULL) : (pgn != pg0 + static_cast<uint64_t>(run) * 0x10ULL)) break;
            ++run;
        }
        uintptr_t va = base_va + i * page_sz;
        size_t bytes = run * page_sz;
        if (va < 0x2457600000ULL && (va + bytes) > 0x2457500000ULL) {
            std::fprintf(stderr, "[WATCH-24575] MapPhys %s va=0x%lx..0x%lx pg0=0x%lx tid=%ld\n",
                         is_unmap ? "UNMAP" : "MAP", va, va + bytes, pg0, (long)syscall(SYS_gettid));
            std::fflush(stderr);
        }
        if (is_unmap) {
            void* p = mmap(reinterpret_cast<void*>(va), bytes, PROT_NONE,
                           MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
            if (p == MAP_FAILED) return nullptr;
            xmem_va_erase_range(va, bytes);
            rdna2::g_3d_pass.unregister_host_region(va, bytes);
        } else {
            uint64_t end_64k = ((pg0 + static_cast<uint64_t>(run) * 0x10ULL) + 0xFULL) >> 4;
            int fd = xmem_ensure_phys_fd(end_64k);
            if (fd < 0) return nullptr;
            xmem_preserve_on_remap(fd, va, pg0, run);
            void* p = mmap(reinterpret_cast<void*>(va), bytes, PROT_READ | PROT_WRITE,
                           MAP_SHARED | MAP_FIXED, fd, static_cast<off_t>(pg0) * 0x1000LL);
            if (p == MAP_FAILED) return nullptr;
            xmem_va_record_run(va, pg0, run);
        }
        i += run;
    }
    {
        std::lock_guard<std::mutex> hlk(g_xmem_heaps_mtx);
        g_xmem_mapped_heaps[base_va].assign(page_array, page_array + num_pages);
    }
    rdna2::g_3d_pass.register_host_region(base_va, num_pages * page_sz);
    return base_addr;
}
static std::atomic<uint64_t> g_xmem_scatter_calls{0};
MS_SHIM int s_XMemMapPhysicalPagesScatter(void** base_addrs, uint32_t count, const uint64_t* page_array) {
    uint64_t seq = g_xmem_scatter_calls.fetch_add(1) + 1;
    if (seq <= 20) {
        std::fprintf(stderr, "[XMEM] MapPhysicalPagesScatter #%lu(vas=%p, count=%u, va0=%p, pg0=0x%lx)\n",
                     seq, base_addrs, count,
                     (base_addrs && count > 0) ? base_addrs[0] : nullptr,
                     (page_array && count > 0) ? page_array[0] : 0ULL);
        std::fflush(stderr);
    }
    if (!base_addrs || count == 0) return 1;
    uint32_t i = 0;
    while (i < count) {
        uintptr_t va0 = reinterpret_cast<uintptr_t>(base_addrs[i]) & ~0xFFFFULL;
        if (!va0) { ++i; continue; }
        uint64_t pg0 = page_array ? page_array[i] : 0ULL;
        bool is_unmap = (pg0 == 0 || pg0 == ~0ULL);
        uint32_t run = 1;
        while (i + run < count) {
            uintptr_t van = reinterpret_cast<uintptr_t>(base_addrs[i + run]) & ~0xFFFFULL;
            if (van != va0 + static_cast<uintptr_t>(run) * 0x10000ULL) break;
            uint64_t pgn = page_array ? page_array[i + run] : 0ULL;
            if (is_unmap ? (pgn != 0 && pgn != ~0ULL) : (pgn != pg0 + static_cast<uint64_t>(run) * 0x10ULL)) break;
            ++run;
        }
        size_t bytes = static_cast<size_t>(run) * 0x10000ULL;
        if (va0 < 0x2457600000ULL && (va0 + bytes) > 0x2457500000ULL) {
            std::fprintf(stderr, "[WATCH-24575] Scatter %s va=0x%lx..0x%lx pg0=0x%lx tid=%ld\n",
                         is_unmap ? "UNMAP" : "MAP", va0, va0 + bytes, pg0, (long)syscall(SYS_gettid));
            std::fflush(stderr);
        }
        if (is_unmap) {
            void* r = mmap(reinterpret_cast<void*>(va0), bytes, PROT_NONE,
                           MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
            if (r == MAP_FAILED) {
                std::fprintf(stderr, "[XMEM] ERROR: scatter unmap failed at va=0x%lx len=0x%zx (errno=%d)\n",
                             va0, bytes, errno);
                return 0;
            }
            xmem_va_erase_range(va0, bytes);
        } else {
            uint64_t end_64k = ((pg0 + static_cast<uint64_t>(run) * 0x10ULL) + 0xFULL) >> 4;
            int fd = xmem_ensure_phys_fd(end_64k);
            if (fd < 0) return 0;
            xmem_preserve_on_remap(fd, va0, pg0, run);
            void* r = mmap(reinterpret_cast<void*>(va0), bytes, PROT_READ | PROT_WRITE,
                           MAP_SHARED | MAP_FIXED, fd, static_cast<off_t>(pg0) * 0x1000LL);
            if (r == MAP_FAILED) {
                std::fprintf(stderr, "[XMEM] ERROR: scatter map failed at va=0x%lx pg=0x%lx len=0x%zx (errno=%d)\n",
                             va0, pg0, bytes, errno);
                return 0;
            }
            xmem_va_record_run(va0, pg0, run);
        }
        i += run;
    }
    return 1;
}
static void format_guid_raw(const void* ptr, char out[40]) {
    if (!ptr) { std::snprintf(out, 40, "null"); return; }
    const auto* b = reinterpret_cast<const uint8_t*>(ptr);
    uint32_t d1; uint16_t d2, d3;
    std::memcpy(&d1, b + 0, 4); std::memcpy(&d2, b + 4, 2); std::memcpy(&d3, b + 6, 2);
    std::snprintf(out, 40, "%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
                  d1, d2, d3, b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
}
// --- Stage 28: MSVCP140.dll iostream ctor shims (prevent stack garbage in _Mystrbuf/_Tiestr) ---
MS_SHIM void* s_msvcp_basic_ios_ctor(void* self) {
    if (self) {
        auto* b = reinterpret_cast<uint8_t*>(self);
        std::memset(b + 0x08, 0, 0x58); // zero ios_base + _Mystrbuf (+0x48) + _Tiestr (+0x50) + _Fillch (+0x58)
        *reinterpret_cast<uint32_t*>(b + 0x10) = 4; // ios_base::badbit so good() == false
    }
    return self;
}
MS_SHIM void* s_msvcp_basic_streambuf_ctor(void* self) {
    if (self) {
        auto* b = reinterpret_cast<uint8_t*>(self);
        std::memset(b + 0x08, 0, 0x60);
        // MSVC x64 std::basic_streambuf<char> indirect self-pointers:
        *reinterpret_cast<void**>(b + 0x18) = b + 0x08; // _IGfirst -> &_Gfirst
        *reinterpret_cast<void**>(b + 0x20) = b + 0x10; // _IPfirst -> &_Pfirst
        *reinterpret_cast<void**>(b + 0x38) = b + 0x28; // _IGnext  -> &_Gnext
        *reinterpret_cast<void**>(b + 0x40) = b + 0x30; // _IPnext  -> &_Pnext
        *reinterpret_cast<void**>(b + 0x50) = b + 0x48; // _IGcount -> &_Gcount
        *reinterpret_cast<void**>(b + 0x58) = b + 0x4c; // _IPcount -> &_Pcount
    }
    return self;
}
MS_SHIM void* s_msvcp_basic_iostream_ctor(void* self, void* /*strbuf*/, int /*is_most_derived*/) {
    return self;
}
MS_SHIM void* s_msvcp_ret_self(void* self) { return self; }
MS_SHIM void* s_msvcp_ios_base_ctor(void* self) {
    if (self) {
        auto* b = reinterpret_cast<uint8_t*>(self);
        std::memset(b + 0x08, 0, 0x40);
        *reinterpret_cast<uint32_t*>(b + 0x10) = 4;
    }
    return self;
}
MS_SHIM void s_msvcp_basic_ios_init(void* self, void* /*strbuf*/, uint8_t /*is_std*/) {
    if (self) {
        auto* b = reinterpret_cast<uint8_t*>(self);
        std::memset(b + 0x08, 0, 0x58);
        *reinterpret_cast<uint32_t*>(b + 0x10) = 4;
    }
}

// --- Stage 31: UCRT 64-bit time shims (_gmtime64 / _localtime64) ---
struct WinTm {
    int tm_sec, tm_min, tm_hour, tm_mday, tm_mon, tm_year, tm_wday, tm_yday, tm_isdst;
};
static void fill_win_tm(const struct tm& src, WinTm& dst) {
    dst.tm_sec = src.tm_sec; dst.tm_min = src.tm_min; dst.tm_hour = src.tm_hour;
    dst.tm_mday = src.tm_mday; dst.tm_mon = src.tm_mon; dst.tm_year = src.tm_year;
    dst.tm_wday = src.tm_wday; dst.tm_yday = src.tm_yday; dst.tm_isdst = src.tm_isdst;
}
MS_SHIM WinTm* s_gmtime64(const int64_t* timer) {
    thread_local WinTm tl_tm{};
    time_t t = timer ? static_cast<time_t>(*timer) : time(nullptr);
    struct tm out{};
    if (!gmtime_r(&t, &out)) return nullptr;
    fill_win_tm(out, tl_tm);
    return &tl_tm;
}
MS_SHIM WinTm* s_localtime64(const int64_t* timer) {
    thread_local WinTm tl_tm{};
    time_t t = timer ? static_cast<time_t>(*timer) : time(nullptr);
    struct tm out{};
    if (!localtime_r(&t, &out)) return nullptr;
    fill_win_tm(out, tl_tm);
    return &tl_tm;
}

MS_SHIM float s_nextafterf(float x, float y) { return std::nextafterf(x, y); }
MS_SHIM int32_t s_lroundf(float x) { return static_cast<int32_t>(std::lroundf(x)); }
MS_SHIM void s_GetCurrentThreadStackLimits(uint64_t* low, uint64_t* high) {
    pthread_attr_t attr;
    if (pthread_getattr_np(pthread_self(), &attr) == 0) {
        void* addr = nullptr;
        size_t sz = 0;
        if (pthread_attr_getstack(&attr, &addr, &sz) == 0 && addr && sz) {
            uintptr_t lo = reinterpret_cast<uintptr_t>(addr);
            if (low) *low = lo;
            if (high) *high = lo + sz;
            pthread_attr_destroy(&attr);
            return;
        }
        pthread_attr_destroy(&attr);
    }
    uintptr_t sp = reinterpret_cast<uintptr_t>(&attr);
    if (low) *low = (sp > 0x200000ULL) ? (sp - 0x200000ULL) : 0x10000ULL;
    if (high) *high = sp + 0x10000ULL;
}

static void* create_wasapi_enumerator();
MS_SHIM int32_t s_CoCreateInstance(const void* clsid, void*, uint32_t ctx, const void* iid, void** ppv) {
    char cstr[40], istr[40];
    format_guid_raw(clsid, cstr);
    format_guid_raw(iid, istr);
    static std::atomic<uint32_t> s_mmdev_logs{0};
    bool is_mmdev = (std::strcmp(cstr, "bcde0395-e52f-467c-8e3d-c4579291692e") == 0);
    if (is_mmdev && ppv) {
        *ppv = create_wasapi_enumerator();
        if (s_mmdev_logs.fetch_add(1) < 4) {
            std::fprintf(stderr, "[WASAPI] CoCreateInstance(MMDeviceEnumerator, iid={%s}) -> S_OK (%p)\n",
                         istr, *ppv);
            std::fflush(stderr);
        }
        return 0;
    }
    if (s_mmdev_logs.fetch_add(1) < 6) {
        std::fprintf(stderr, "[COM] CoCreateInstance(clsid={%s}, ctx=0x%x, iid={%s}) -> REGDB_E_CLASSNOTREG\n",
                     cstr, ctx, istr);
    }
    if (ppv) *ppv = nullptr;
    return static_cast<int32_t>(0x80040154);
}
MS_SHIM int s_XMemGetWorkingSetStatistics(uint64_t flags, void* stats) {
    static std::atomic<uint32_t> s_ws_logs{0};
    if (s_ws_logs.fetch_add(1) < 8) {
        std::fprintf(stderr, "[XMEM] GetWorkingSetStatistics(flags=0x%lx, stats=%p)\n", flags, stats);
    }
    if (!stats) return 0;
    auto* q = reinterpret_cast<uint64_t*>(stats);
    if ((flags & 0xFFULL) == 0x01ULL) {
        q[0] = 12ULL << 30; // total available working set
        q[1] = 1ULL << 30;  // currently used
    } else {
        std::memset(stats, 0, 0x78);
        q[0] = 12ULL << 30;
        q[1] = 1ULL << 30;
    }
    return 1;
}

// --- Sync / Threads / Handles ---
static pthread_mutex_t* get_cs(void* key) {
    std::lock_guard<std::mutex> lk(g_sync_mtx);
    auto it = g_cs_map.find(key);
    if (it != g_cs_map.end()) return it->second;
    auto* m = new pthread_mutex_t;
    pthread_mutexattr_t attr; pthread_mutexattr_init(&attr);
    pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
    pthread_mutex_init(m, &attr); pthread_mutexattr_destroy(&attr);
    g_cs_map[key] = m; return m;
}
static pthread_rwlock_t* get_srw(void* key) {
    std::lock_guard<std::mutex> lk(g_sync_mtx);
    auto it = g_srw_map.find(key);
    if (it != g_srw_map.end()) return it->second;
    auto* rw = new pthread_rwlock_t; pthread_rwlock_init(rw, nullptr);
    g_srw_map[key] = rw; return rw;
}
static pthread_cond_t* get_cnd(void* key) {
    std::lock_guard<std::mutex> lk(g_sync_mtx);
    auto it = g_cnd_map.find(key);
    if (it != g_cnd_map.end()) return it->second;
    auto* c = new pthread_cond_t; pthread_cond_init(c, nullptr);
    g_cnd_map[key] = c; return c;
}

MS_SHIM void s_InitializeCriticalSection(void* cs) { get_cs(cs); }
MS_SHIM int  s_InitializeCriticalSectionAndSpinCount(void* cs, uint32_t) { get_cs(cs); return 1; }
MS_SHIM int  s_InitializeCriticalSectionEx(void* cs, uint32_t, uint32_t) { get_cs(cs); return 1; }
MS_SHIM void s_EnterCriticalSection(void* cs) { pthread_mutex_lock(get_cs(cs)); }
MS_SHIM int  s_TryEnterCriticalSection(void* cs) { return pthread_mutex_trylock(get_cs(cs)) == 0 ? 1 : 0; }
MS_SHIM void s_LeaveCriticalSection(void* cs) { pthread_mutex_unlock(get_cs(cs)); }
MS_SHIM void s_DeleteCriticalSection(void* cs) {
    std::lock_guard<std::mutex> lk(g_sync_mtx);
    auto it = g_cs_map.find(cs);
    if (it != g_cs_map.end()) { pthread_mutex_destroy(it->second); delete it->second; g_cs_map.erase(it); }
}

MS_SHIM void s_InitializeSRWLock(void* srw) { get_srw(srw); }
MS_SHIM void s_AcquireSRWLockExclusive(void* srw) { pthread_rwlock_wrlock(get_srw(srw)); }
MS_SHIM void s_ReleaseSRWLockExclusive(void* srw) { pthread_rwlock_unlock(get_srw(srw)); }
MS_SHIM void s_AcquireSRWLockShared(void* srw)    { pthread_rwlock_rdlock(get_srw(srw)); }
MS_SHIM void s_ReleaseSRWLockShared(void* srw)    { pthread_rwlock_unlock(get_srw(srw)); }
MS_SHIM int  s_TryAcquireSRWLockExclusive(void* srw) { return pthread_rwlock_trywrlock(get_srw(srw)) == 0 ? 1 : 0; }
MS_SHIM int  s_TryAcquireSRWLockShared(void* srw)    { return pthread_rwlock_tryrdlock(get_srw(srw)) == 0 ? 1 : 0; }

MS_SHIM void s_InitializeConditionVariable(void* cv) { get_cnd(cv); }
MS_SHIM void s_WakeConditionVariable(void* cv) { pthread_cond_signal(get_cnd(cv)); }
MS_SHIM void s_WakeAllConditionVariable(void* cv) { pthread_cond_broadcast(get_cnd(cv)); }
struct ActiveWaitEntry {
    uint64_t    tid = 0;
    bool        is_main = false;
    const char* kind = "";
    uint64_t    target = 0;
    uint64_t    aux = 0;
    uint64_t    since_ms = 0;
    uint64_t    rvas[5]{};
    int         nrvas = 0;
};
static std::mutex g_wait_track_mtx;
static std::unordered_map<uint64_t, ActiveWaitEntry> g_active_waits;

static uint64_t wait_now_ms() {
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000ULL + static_cast<uint64_t>(ts.tv_nsec) / 1000000ULL;
}

struct ScopedWaitTrack {
    uint64_t tid = 0;
    bool active = false;
    ScopedWaitTrack(const char* kind, uint64_t target, uint64_t aux, uint32_t ms) {
        if (ms < 50 && ms != 0xFFFFFFFFu) return;
        tid = static_cast<uint64_t>(syscall(SYS_gettid));
        ActiveWaitEntry e{};
        e.tid = tid;
        e.is_main = (tid == static_cast<uint64_t>(getpid()));
        e.kind = kind;
        e.target = target;
        e.aux = aux;
        e.since_ms = wait_now_ms();
        uintptr_t base = reinterpret_cast<uintptr_t>(g_image_base);
        uintptr_t end  = base + g_image_size;
        if (base && g_image_size) {
            volatile uintptr_t local_anchor = 0;
            const auto* sp = reinterpret_cast<const uintptr_t*>(const_cast<uintptr_t*>(&local_anchor));
            uintptr_t last_pg = 0;
            bool pg_ok = true;
            for (int i = 0; i < 48 && e.nrvas < 5; ++i) {
                uintptr_t a = reinterpret_cast<uintptr_t>(&sp[i]);
                uintptr_t pg = a & ~0xFFFULL;
                if (pg != last_pg) {
                    last_pg = pg;
                    pg_ok = (msync(reinterpret_cast<void*>(pg), 4096, MS_ASYNC) == 0);
                }
                if (!pg_ok) break;
                uintptr_t v = sp[i];
                if (v >= base && v < end) {
                    uint64_t rva = v - base;
                    bool dup = false;
                    for (int k = 0; k < e.nrvas; ++k) if (e.rvas[k] == rva) { dup = true; break; }
                    if (!dup) e.rvas[e.nrvas++] = rva;
                }
            }
        }
        std::lock_guard<std::mutex> lk(g_wait_track_mtx);
        g_active_waits[tid] = e;
        active = true;
    }
    ~ScopedWaitTrack() {
        if (!active) return;
        std::lock_guard<std::mutex> lk(g_wait_track_mtx);
        g_active_waits.erase(tid);
    }
};

static std::atomic<uint64_t> g_diag_draw_idx{0};
static std::atomic<uint64_t> g_diag_q31{0};
static std::atomic<uint64_t> g_live_frame{0};
static std::atomic<uint64_t> g_cap_frame{0};
static std::atomic<uint64_t> g_ei_total{0};
static std::atomic<uint64_t> g_dm_total{0};
static std::atomic<uint32_t> g_cap_di_cnt{0};
static std::atomic<uint32_t> g_cap_ei_cnt{0};
static std::atomic<uint32_t> g_cap_dm_cnt{0};
static std::atomic<uint32_t> g_cap_disp_cnt{0};
static std::atomic<uint32_t> g_cap_draw_cnt{0};
static std::atomic<uint32_t> g_cap_draw_logged{0};
static std::atomic<uint32_t> g_cap_di_logged{0};
static std::atomic<uint32_t> g_cap_ei_logged{0};
static std::atomic<uint32_t> g_cap_dm_logged{0};
static inline bool is_cap_3d_frame() {
    uint64_t cf = g_cap_frame.load(std::memory_order_relaxed);
    return cf != 0 && g_live_frame.load(std::memory_order_relaxed) == cf;
}
static void dump_stalled_waits(uint64_t frame) {
    uint64_t now = wait_now_ms();
    std::vector<ActiveWaitEntry> snap;
    {
        std::lock_guard<std::mutex> lk(g_wait_track_mtx);
        for (const auto& kv : g_active_waits) {
            if (now >= kv.second.since_ms && (now - kv.second.since_ms) >= 500) {
                snap.push_back(kv.second);
            }
        }
    }
    std::fprintf(stderr, "\n=== [STALLED-WAITS @ Frame #%lu] count=%zu ===\n", frame, snap.size());
    for (const auto& e : snap) {
        std::fprintf(stderr, "  TID=%lu%s kind=%-8s target=0x%lx aux=0x%lx held=%lums stack=[",
                     e.tid, e.is_main ? "(MAIN)" : "", e.kind, e.target, e.aux, now - e.since_ms);
        for (int k = 0; k < e.nrvas; ++k) {
            std::fprintf(stderr, "%s0x%lx", k ? " <- " : "", e.rvas[k]);
        }
        std::fprintf(stderr, "]\n");
    }
    std::fflush(stderr);
}

struct ThreadSnap {
    uint64_t tid = 0;
    uint64_t rip = 0;
    uint64_t rsp = 0;
    uint64_t rcx = 0;
    uint64_t rdx = 0;
    uint64_t rvas[5]{};
    int nrvas = 0;
};
static ThreadSnap g_tsnaps[128];
static std::atomic<uint32_t> g_tsnap_cnt{0};
static std::atomic<uint32_t> g_initonce_calls{0};

static void sigusr2_snap_handler(int, siginfo_t*, void* uctx) {
    if (!uctx) return;
    uint32_t idx = g_tsnap_cnt.fetch_add(1, std::memory_order_relaxed);
    if (idx >= 128) return;
    auto* uc = reinterpret_cast<ucontext_t*>(uctx);
    ThreadSnap& s = g_tsnaps[idx];
    s.tid = static_cast<uint64_t>(syscall(SYS_gettid));
    s.rip = static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_RIP]);
    s.rsp = static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_RSP]);
    s.rcx = static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_RCX]);
    s.rdx = static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_RDX]);
    s.nrvas = 0;
    uint64_t base = reinterpret_cast<uint64_t>(g_image_base);
    uint64_t end  = base + g_image_size;
    if (s.rsp >= 0x10000ULL && (s.rsp & 7ULL) == 0) {
        uint64_t page_end = (s.rsp & ~0xFFFULL) + 0x1000ULL;
        for (uint64_t p = s.rsp; p + 8ULL <= page_end && s.nrvas < 5; p += 8ULL) {
            uint64_t v = *reinterpret_cast<const uint64_t*>(p);
            if (v >= base && v < end) s.rvas[s.nrvas++] = v - base;
        }
    }
}

static void dump_all_threads_snapshot(uint64_t frame) {
    static bool s_sig_ready = false;
    if (!s_sig_ready) {
        struct sigaction sa{};
        sa.sa_sigaction = sigusr2_snap_handler;
        sa.sa_flags = SA_SIGINFO | SA_RESTART;
        sigemptyset(&sa.sa_mask);
        sigaction(SIGUSR2, &sa, nullptr);
        s_sig_ready = true;
    }
    g_tsnap_cnt.store(0, std::memory_order_release);
    pid_t pid = getpid();
    uint64_t me = static_cast<uint64_t>(syscall(SYS_gettid));
    if (DIR* d = opendir("/proc/self/task")) {
        while (struct dirent* e = readdir(d)) {
            if (e->d_name[0] < '0' || e->d_name[0] > '9') continue;
            pid_t tid = static_cast<pid_t>(std::atoi(e->d_name));
            if (tid > 0 && static_cast<uint64_t>(tid) != me) {
                syscall(SYS_tgkill, pid, tid, SIGUSR2);
            }
        }
        closedir(d);
    }
    usleep(50000);
    uint32_t n = std::min<uint32_t>(g_tsnap_cnt.load(std::memory_order_acquire), 128u);
    uint64_t base = reinterpret_cast<uint64_t>(g_image_base);
    uint64_t end  = base + g_image_size;
    std::fprintf(stderr, "\n=== [THREAD-SNAP @ Frame #%lu] captured=%u initonce_calls=%u ===\n",
                 frame, n, g_initonce_calls.load());
    for (uint32_t i = 0; i < n; ++i) {
        const auto& s = g_tsnaps[i];
        if (s.rip >= base && s.rip < end) {
            std::fprintf(stderr, "  TID=%-6lu GUEST RVA=0x%lx rcx=0x%lx rdx=0x%lx stack=[",
                         s.tid, s.rip - base, s.rcx, s.rdx);
        } else {
            Dl_info di{};
            if (dladdr(reinterpret_cast<void*>(s.rip), &di) && di.dli_sname) {
                std::fprintf(stderr, "  TID=%-6lu HOST  %s+0x%lx rcx=0x%lx stack=[",
                             s.tid, di.dli_sname, s.rip - reinterpret_cast<uint64_t>(di.dli_saddr), s.rcx);
            } else {
                std::fprintf(stderr, "  TID=%-6lu HOST  0x%lx (%s) stack=[",
                             s.tid, s.rip, di.dli_fname ? di.dli_fname : "?");
            }
        }
        for (int k = 0; k < s.nrvas; ++k) {
            std::fprintf(stderr, "%s0x%lx", k ? " <- " : "", s.rvas[k]);
        }
        std::fprintf(stderr, "]\n");
    }
    std::fflush(stderr);
}

MS_SHIM int  s_SleepConditionVariableCS(void* cv, void* cs, uint32_t ms) {
    ScopedWaitTrack _wt("CV_CS", reinterpret_cast<uint64_t>(cv), reinterpret_cast<uint64_t>(cs), ms);
    if (ms == 0xFFFFFFFF) return pthread_cond_wait(get_cnd(cv), get_cs(cs)) == 0 ? 1 : 0;
    struct timespec ts{}; clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += ms / 1000; ts.tv_nsec += (ms % 1000) * 1000000L;
    if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
    int rc = pthread_cond_timedwait(get_cnd(cv), get_cs(cs), &ts);
    if (rc == ETIMEDOUT) { t_teb.last_error = 1460; return 0; }
    return rc == 0 ? 1 : 0;
}

MS_SHIM void s_Mtx_init_in_situ(void* mtx, int) { get_cs(mtx); }
MS_SHIM void s_Mtx_destroy_in_situ(void* mtx) { s_DeleteCriticalSection(mtx); }
MS_SHIM int  s_Mtx_lock(void* mtx) { pthread_mutex_lock(get_cs(mtx)); return 0; }
MS_SHIM int  s_Mtx_trylock(void* mtx) { return pthread_mutex_trylock(get_cs(mtx)) == 0 ? 0 : 3; }
MS_SHIM int  s_Mtx_unlock(void* mtx) { pthread_mutex_unlock(get_cs(mtx)); return 0; }
MS_SHIM void s_Cnd_init_in_situ(void* cnd) { get_cnd(cnd); }
MS_SHIM void s_Cnd_destroy_in_situ(void* cnd) {
    std::lock_guard<std::mutex> lk(g_sync_mtx);
    auto it = g_cnd_map.find(cnd);
    if (it != g_cnd_map.end()) { pthread_cond_destroy(it->second); delete it->second; g_cnd_map.erase(it); }
}
MS_SHIM int s_Cnd_wait(void* cnd, void* mtx) { pthread_cond_wait(get_cnd(cnd), get_cs(mtx)); return 0; }
MS_SHIM int s_Cnd_signal(void* cnd) { pthread_cond_signal(get_cnd(cnd)); return 0; }
MS_SHIM int s_Cnd_broadcast(void* cnd) { pthread_cond_broadcast(get_cnd(cnd)); return 0; }
MS_SHIM uint32_t s_Thrd_id() { return static_cast<uint32_t>(syscall(SYS_gettid)); }
MS_SHIM uint32_t s_Thrd_hardware_concurrency() { return static_cast<uint32_t>(sysconf(_SC_NPROCESSORS_ONLN)); }

static inline bool woa_equals_atomic(const volatile void* addr, const void* cmp, size_t sz) {
    switch (sz) {
        case 1: return __atomic_load_n(reinterpret_cast<const uint8_t*>(const_cast<const void*>(addr)), __ATOMIC_SEQ_CST) == *reinterpret_cast<const uint8_t*>(cmp);
        case 2: return __atomic_load_n(reinterpret_cast<const uint16_t*>(const_cast<const void*>(addr)), __ATOMIC_SEQ_CST) == *reinterpret_cast<const uint16_t*>(cmp);
        case 4: return __atomic_load_n(reinterpret_cast<const uint32_t*>(const_cast<const void*>(addr)), __ATOMIC_SEQ_CST) == *reinterpret_cast<const uint32_t*>(cmp);
        case 8: return __atomic_load_n(reinterpret_cast<const uint64_t*>(const_cast<const void*>(addr)), __ATOMIC_SEQ_CST) == *reinterpret_cast<const uint64_t*>(cmp);
        default: return std::memcmp(const_cast<const void*>(addr), cmp, sz) == 0;
    }
}
MS_SHIM int s_WaitOnAddress(volatile void* addr, void* cmp, size_t sz, uint32_t ms) {
    ScopedWaitTrack _wt("WOA", reinterpret_cast<uint64_t>(addr), sz, ms);
    size_t idx = (reinterpret_cast<uintptr_t>(addr) >> 3) & 255;
    uint32_t seq = g_addr_futex[idx].load(std::memory_order_seq_cst);
    if (!woa_equals_atomic(addr, cmp, sz)) return 1;
    struct timespec ts{}; struct timespec* tsp = nullptr;
    if (ms != 0xFFFFFFFF) { ts.tv_sec = ms / 1000; ts.tv_nsec = (ms % 1000) * 1000000L; tsp = &ts; }
    long rc = syscall(SYS_futex, reinterpret_cast<uint32_t*>(&g_addr_futex[idx]), FUTEX_WAIT_PRIVATE, seq, tsp, nullptr, 0);
    if (rc < 0 && errno == ETIMEDOUT) { t_teb.last_error = 1460; return 0; }
    return 1;
}
MS_SHIM void s_WakeByAddressSingle(void* addr) {
    size_t idx = (reinterpret_cast<uintptr_t>(addr) >> 3) & 255;
    g_addr_futex[idx].fetch_add(1, std::memory_order_seq_cst);
    syscall(SYS_futex, reinterpret_cast<uint32_t*>(&g_addr_futex[idx]), FUTEX_WAKE_PRIVATE, INT_MAX, nullptr, nullptr, 0);
}
MS_SHIM void s_WakeByAddressAll(void* addr) { s_WakeByAddressSingle(addr); }

static std::condition_variable g_init_once_cv;
static std::unordered_set<void*> g_init_once_in_progress;

using InitOnceFn = int (__attribute__((ms_abi)) *)(void*, void*, void**);
MS_SHIM int s_InitOnceExecuteOnce(uint64_t* once, void* fn, void* param, void** ctx) {
    g_initonce_calls.fetch_add(1, std::memory_order_relaxed);
    if (!once || !fn) return 0;
    std::unique_lock<std::mutex> lk(g_sync_mtx);
    while (true) {
        if ((*once & 1ULL) != 0) {
            if (ctx) *ctx = g_init_once_ctx[once];
            return 1;
        }
        if (g_init_once_in_progress.find(once) == g_init_once_in_progress.end()) {
            g_init_once_in_progress.insert(once);
            break;
        }
        g_init_once_cv.wait(lk);
    }
    lk.unlock();
    void* local_ctx = nullptr;
    int ok = reinterpret_cast<InitOnceFn>(fn)(once, param, &local_ctx);
    lk.lock();
    g_init_once_in_progress.erase(once);
    if (ok) {
        *once |= 1ULL;
        g_init_once_ctx[once] = local_ctx;
        if (ctx) *ctx = local_ctx;
    }
    g_init_once_cv.notify_all();
    return ok;
}
MS_SHIM int s_InitOnceBeginInitialize(uint64_t* once, uint32_t flags, int* pending, void** ctx) {
    g_initonce_calls.fetch_add(1, std::memory_order_relaxed);
    if (!once || !pending) return 0;
    std::unique_lock<std::mutex> lk(g_sync_mtx);
    if (flags & 1u) { // INIT_ONCE_CHECK_ONLY
        if ((*once & 1ULL) != 0) {
            *pending = 0;
            if (ctx) *ctx = g_init_once_ctx[once];
            return 1;
        }
        *pending = 0;
        return 0;
    }
    while (true) {
        if ((*once & 1ULL) != 0) {
            *pending = 0;
            if (ctx) *ctx = g_init_once_ctx[once];
            return 1;
        }
        if (g_init_once_in_progress.find(once) == g_init_once_in_progress.end()) {
            g_init_once_in_progress.insert(once);
            *pending = 1;
            return 1;
        }
        g_init_once_cv.wait(lk);
    }
}
MS_SHIM int s_InitOnceComplete(uint64_t* once, uint32_t flags, void* ctx) {
    if (!once) return 0;
    std::lock_guard<std::mutex> lk(g_sync_mtx);
    g_init_once_in_progress.erase(once);
    if ((flags & 4u) == 0u) { // not INIT_ONCE_INIT_FAILED
        *once |= 1ULL;
        g_init_once_ctx[once] = ctx;
    }
    g_init_once_cv.notify_all();
    return 1;
}

MS_SHIM void* s_CreateEventExW(void*, const uint16_t*, uint32_t flags, uint32_t) {
    auto* h = new KernelHandle{}; h->kind = HandleKind::Event;
    pthread_mutex_init(&h->mtx, nullptr); pthread_cond_init(&h->cond, nullptr);
    h->manual_reset = (flags & 1) != 0; h->signaled = (flags & 2) != 0;
    return reinterpret_cast<void*>(alloc_handle(h));
}
MS_SHIM void* s_CreateEventW(void* sa, int manual, int init, const uint16_t* name) { return s_CreateEventExW(sa, name, (manual ? 1u : 0u) | (init ? 2u : 0u), 0); }
MS_SHIM void* s_CreateEventA(void* sa, int manual, int init, const char*) { return s_CreateEventExW(sa, nullptr, (manual ? 1u : 0u) | (init ? 2u : 0u), 0); }
MS_SHIM int s_SetEvent(void* raw) {
    auto* h = lookup_handle(raw);
    if (!h || h->kind != HandleKind::Event) return 0;
    pthread_mutex_lock(&h->mtx);
    h->signaled = true;
    if (h->manual_reset) pthread_cond_broadcast(&h->cond); else pthread_cond_signal(&h->cond);
    pthread_mutex_unlock(&h->mtx); return 1;
}
MS_SHIM int s_ResetEvent(void* raw) {
    auto* h = lookup_handle(raw);
    if (!h || h->kind != HandleKind::Event) return 0;
    pthread_mutex_lock(&h->mtx); h->signaled = false; pthread_mutex_unlock(&h->mtx); return 1;
}
MS_SHIM void* s_CreateSemaphoreExW(void*, int32_t init, int32_t max_c, const uint16_t*, uint32_t, uint32_t) {
    auto* h = new KernelHandle{}; h->kind = HandleKind::Semaphore;
    pthread_mutex_init(&h->mtx, nullptr); pthread_cond_init(&h->cond, nullptr);
    h->sem_count = init; h->sem_max = max_c;
    return reinterpret_cast<void*>(alloc_handle(h));
}
MS_SHIM void* s_CreateSemaphoreW(void* sa, int32_t init, int32_t max_c, const uint16_t* name) { return s_CreateSemaphoreExW(sa, init, max_c, name, 0, 0); }
MS_SHIM int s_ReleaseSemaphore(void* raw, int32_t rel, int32_t* prev) {
    auto* h = lookup_handle(raw);
    if (!h || h->kind != HandleKind::Semaphore) return 0;
    pthread_mutex_lock(&h->mtx);
    if (prev) *prev = h->sem_count;
    h->sem_count = std::min(h->sem_max, h->sem_count + rel);
    pthread_cond_broadcast(&h->cond);
    pthread_mutex_unlock(&h->mtx); return 1;
}
MS_SHIM void* s_CreateMutexExW(void*, const uint16_t*, uint32_t flags, uint32_t) {
    auto* h = new KernelHandle{}; h->kind = HandleKind::Mutex;
    pthread_mutex_init(&h->mtx, nullptr); pthread_cond_init(&h->cond, nullptr);
    if (flags & 1) { h->owner_tid = static_cast<uint64_t>(syscall(SYS_gettid)); h->lock_count = 1; }
    return reinterpret_cast<void*>(alloc_handle(h));
}
MS_SHIM void* s_CreateMutexW(void* sa, int init, const uint16_t* name) { return s_CreateMutexExW(sa, name, init ? 1u : 0u, 0); }
MS_SHIM void* s_CreateMutexA(void* sa, int init, const char*) { return s_CreateMutexExW(sa, nullptr, init ? 1u : 0u, 0); }
MS_SHIM void* s_CreateMutexExA(void* sa, const char*, uint32_t flags, uint32_t acc) { return s_CreateMutexExW(sa, nullptr, flags, acc); }
MS_SHIM int s_ReleaseMutex(void* raw) {
    auto* h = lookup_handle(raw);
    if (!h || h->kind != HandleKind::Mutex) return 0;
    pthread_mutex_lock(&h->mtx);
    if (h->lock_count > 0 && --h->lock_count == 0) { h->owner_tid = 0; pthread_cond_signal(&h->cond); }
    pthread_mutex_unlock(&h->mtx); return 1;
}

static std::atomic<uint32_t> g_wait_miss_logs{0};
MS_SHIM uint32_t s_WaitForSingleObjectEx(void* raw, uint32_t ms, int) {
    ScopedWaitTrack _wt("WFSO", reinterpret_cast<uint64_t>(raw), ms, ms);
    auto* h = lookup_handle(raw);
    if (!h) {
        if (raw && g_wait_miss_logs.fetch_add(1) < 16) {
            uint64_t ra = reinterpret_cast<uint64_t>(__builtin_return_address(0));
            uint64_t base = reinterpret_cast<uint64_t>(g_image_base);
            uint64_t rva = (ra >= base && ra < base + g_image_size) ? (ra - base) : ra;
            std::fprintf(stderr, "[WAIT-MISS] handle=%p ms=%u from RVA 0x%lx\n", raw, ms, rva);
        }
        return 0;
    }
    if (h->kind == HandleKind::Thread) { pthread_join(h->thread_id, nullptr); return 0; }
    pthread_mutex_lock(&h->mtx);
    struct timespec ts{};
    if (ms != 0xFFFFFFFF) {
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_sec += ms / 1000; ts.tv_nsec += (ms % 1000) * 1000000L;
        if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
    }
    uint32_t res = 0;
    while (true) {
        if (h->kind == HandleKind::Event && h->signaled) { if (!h->manual_reset) h->signaled = false; break; }
        if (h->kind == HandleKind::Semaphore && h->sem_count > 0) { h->sem_count--; break; }
        if (h->kind == HandleKind::Mutex) {
            uint64_t me = static_cast<uint64_t>(syscall(SYS_gettid));
            if (h->lock_count == 0 || h->owner_tid == me) { h->owner_tid = me; h->lock_count++; break; }
        }
        if (ms == 0) { res = 0x102; break; }
        int rc = (ms == 0xFFFFFFFF) ? pthread_cond_wait(&h->cond, &h->mtx) : pthread_cond_timedwait(&h->cond, &h->mtx, &ts);
        if (rc == ETIMEDOUT) { res = 0x102; break; }
    }
    pthread_mutex_unlock(&h->mtx);
    return res;
}
MS_SHIM uint32_t s_WaitForSingleObject(void* raw, uint32_t ms) { return s_WaitForSingleObjectEx(raw, ms, 0); }

MS_SHIM uint32_t s_WaitForMultipleObjectsEx(uint32_t count, void** handles, int wait_all, uint32_t ms, int) {
    ScopedWaitTrack _wt("WFMO", handles ? reinterpret_cast<uint64_t>(handles[0]) : 0, count, ms);
    if (!handles || count == 0) return 0xFFFFFFFF;
    if (wait_all) {
        for (uint32_t i = 0; i < count; ++i) {
            uint32_t r = s_WaitForSingleObjectEx(handles[i], ms, 0);
            if (r != 0) return r;
        }
        return 0;
    }
    uint64_t start = s_GetTickCount64();
    while (true) {
        for (uint32_t i = 0; i < count; ++i) {
            if (s_WaitForSingleObjectEx(handles[i], 0, 0) == 0) return i;
        }
        if (ms != 0xFFFFFFFF && (s_GetTickCount64() - start) >= ms) return 0x102;
        usleep(500);
    }
}
MS_SHIM uint32_t s_WaitForMultipleObjects(uint32_t count, void** handles, int wait_all, uint32_t ms) {
    return s_WaitForMultipleObjectsEx(count, handles, wait_all, ms, 0);
}

MS_SHIM int s_CloseHandle(void* raw) {
    uint64_t id = reinterpret_cast<uint64_t>(raw);
    KernelHandle* h = nullptr;
    {
        std::lock_guard<std::mutex> lk(g_handle_mtx);
        auto it = g_handles.find(id);
        if (it == g_handles.end()) return 1;
        h = it->second; g_handles.erase(it);
    }
    if (h->kind == HandleKind::File && h->fd >= 0) close(h->fd);
    pthread_mutex_destroy(&h->mtx); pthread_cond_destroy(&h->cond);
    delete h; return 1;
}

using GuestThreadStart = uint32_t (__attribute__((ms_abi)) *)(void*);
struct ThreadTrampolineArg {
    GuestThreadStart                 fn;
    void*                            param;
    std::shared_ptr<ThreadStartGate> gate;
};
static void* host_thread_entry(void* raw) {
    auto* arg = static_cast<ThreadTrampolineArg*>(raw);
    GuestThreadStart fn = arg->fn;
    void* param = arg->param;
    auto gate = arg->gate;
    delete arg;

    init_current_thread_teb();
    install_thread_altstack();

    if (gate) {
        pthread_mutex_lock(&gate->mtx);
        gate->real_tid = static_cast<uint32_t>(t_teb.tid);
        gate->tid_ready = true;
        pthread_cond_broadcast(&gate->cond);
        while (gate->suspend_count > 0) {
            pthread_cond_wait(&gate->cond, &gate->mtx);
        }
        pthread_mutex_unlock(&gate->mtx);
        gate.reset();
    }
    using TlsCbFn = void (__attribute__((ms_abi)) *)(void*, uint32_t, void*);
    for (uint64_t cb : g_tls_callbacks) reinterpret_cast<TlsCbFn>(cb)(g_image_base, 2, nullptr);
    auto ret_val = fn(param);
    for (uint64_t cb : g_tls_callbacks) reinterpret_cast<TlsCbFn>(cb)(g_image_base, 3, nullptr);
    return reinterpret_cast<void*>(static_cast<uintptr_t>(ret_val));
}
static std::atomic<uint32_t> g_tcreate_logs{0};
MS_SHIM void* s_CreateThread(void*, size_t stack_sz, void* start_addr, void* param, uint32_t flags, uint32_t* tid_out) {
    auto* h = new KernelHandle{}; h->kind = HandleKind::Thread;
    pthread_mutex_init(&h->mtx, nullptr); pthread_cond_init(&h->cond, nullptr);
    auto gate = std::make_shared<ThreadStartGate>();
    if (flags & 0x4) gate->suspend_count = 1; // CREATE_SUSPENDED
    h->thread_gate = gate;

    if (g_tcreate_logs.fetch_add(1) < 24) {
        uint64_t sa = reinterpret_cast<uint64_t>(start_addr);
        uint64_t base = reinterpret_cast<uint64_t>(g_image_base);
        uint64_t rva = (sa >= base && sa < base + g_image_size) ? (sa - base) : sa;
        std::fprintf(stderr, "[THREAD-CREATE] start=0x%lx flags=0x%x%s\n",
                     rva, flags, (flags & 0x4) ? " (SUSPENDED)" : "");
    }

    pthread_attr_t attr; pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, std::max<size_t>(stack_sz, 2 * 1024 * 1024));
    auto* targ = new ThreadTrampolineArg{reinterpret_cast<GuestThreadStart>(start_addr), param, gate};
    if (pthread_create(&h->thread_id, &attr, host_thread_entry, targ) != 0) {
        delete targ; delete h; pthread_attr_destroy(&attr); return nullptr;
    }
    pthread_attr_destroy(&attr);
    pthread_mutex_lock(&gate->mtx);
    while (!gate->tid_ready) {
        pthread_cond_wait(&gate->cond, &gate->mtx);
    }
    uint32_t real_tid = gate->real_tid;
    pthread_mutex_unlock(&gate->mtx);
    if (tid_out) *tid_out = real_tid;
    return reinterpret_cast<void*>(alloc_handle(h));
}

MS_SHIM uint32_t s_TlsAlloc() { return g_next_tls_slot.fetch_add(1); }
MS_SHIM void*    s_TlsGetValue(uint32_t idx) { return (idx < 1024) ? reinterpret_cast<void*>(t_tls_slots[idx]) : nullptr; }
MS_SHIM int      s_TlsSetValue(uint32_t idx, void* v) { if (idx < 1024) { t_tls_slots[idx] = reinterpret_cast<uint64_t>(v); return 1; } return 0; }
MS_SHIM int      s_TlsFree(uint32_t) { return 1; }
MS_SHIM uint32_t s_FlsAlloc(void*) { return s_TlsAlloc(); }
MS_SHIM void*    s_FlsGetValue(uint32_t idx) { return s_TlsGetValue(idx); }
MS_SHIM int      s_FlsSetValue(uint32_t idx, void* v) { return s_TlsSetValue(idx, v); }
MS_SHIM int      s_FlsFree(uint32_t idx) { return s_TlsFree(idx); }

// --- File I/O (OVERLAPPED pread/pwrite + FindFirst/Next + Live IO Trace) ---
static void* open_guest_file(const std::string& win_path, uint32_t access, uint32_t disp) {
    fs::path p = resolve_guest_path(win_path);
    int flags = (access & 0x40000000) ? O_RDWR : O_RDONLY;
    if (disp == 2) flags |= O_CREAT | O_TRUNC;
    else if (disp == 1) flags |= O_CREAT | O_EXCL;
    else if (disp == 4) flags |= O_CREAT;

    int fd = open(p.c_str(), flags, 0644);
    uint32_t nlog = g_io_log_count.fetch_add(1);
    if (fd < 0) {
        std::fprintf(stderr, "[IO-MISS] \"%s\" (resolved: %s)\n", win_path.c_str(), p.c_str());
    } else if (nlog < 60) {
        std::fprintf(stderr, "[IO] Open \"%s\" -> OK (fd=%d)\n", win_path.c_str(), fd);
    }
    if (fd < 0) { t_teb.last_error = 2; return reinterpret_cast<void*>(-1ULL); }
    auto* h = new KernelHandle{}; h->kind = HandleKind::File; h->fd = fd;
    pthread_mutex_init(&h->mtx, nullptr); pthread_cond_init(&h->cond, nullptr);
    return reinterpret_cast<void*>(alloc_handle(h));
}

MS_SHIM void* s_CreateFileA(const char* name, uint32_t acc, uint32_t, void*, uint32_t disp, uint32_t, void*) {
    return open_guest_file(name ? name : "", acc, disp);
}
MS_SHIM void* s_CreateFileW(const uint16_t* name, uint32_t acc, uint32_t, void*, uint32_t disp, uint32_t, void*) {
    return open_guest_file(utf16_to_utf8(name), acc, disp);
}
MS_SHIM void* s_CreateFile2(const uint16_t* name, uint32_t acc, uint32_t, uint32_t disp, void*) {
    return open_guest_file(utf16_to_utf8(name), acc, disp);
}

MS_SHIM int s_ReadFile(void* raw, void* buf, uint32_t len, uint32_t* read_out, WinOverlapped* ov) {
    auto* h = lookup_handle(raw);
    if (!h || h->kind != HandleKind::File) {
        static std::atomic<uint32_t> c_rfm{0};
        if (c_rfm.fetch_add(1) < 12) std::fprintf(stderr, "[READFILE-ERR] bad handle=%p len=%u\n", raw, len);
        return 0;
    }
    ssize_t n = 0;
    if (ov) {
        off_t off = static_cast<off_t>((static_cast<uint64_t>(ov->OffsetHigh) << 32) | ov->Offset);
        n = pread(h->fd, buf, len, off);
        if (n < 0) return 0;
        ov->Internal = 0;
        ov->InternalHigh = static_cast<uint64_t>(n);
        if (ov->hEvent) s_SetEvent(ov->hEvent);
    } else {
        n = read(h->fd, buf, len);
        if (n < 0) return 0;
    }
    if (read_out) *read_out = static_cast<uint32_t>(n);
    return 1;
}

MS_SHIM int s_WriteFile(void* raw, const void* buf, uint32_t len, uint32_t* written_out, WinOverlapped* ov) {
    auto* h = lookup_handle(raw);
    if (!h || h->kind != HandleKind::File) return 0;
    ssize_t n = 0;
    if (ov) {
        off_t off = static_cast<off_t>((static_cast<uint64_t>(ov->OffsetHigh) << 32) | ov->Offset);
        n = pwrite(h->fd, buf, len, off);
        if (n < 0) return 0;
        ov->Internal = 0;
        ov->InternalHigh = static_cast<uint64_t>(n);
        if (ov->hEvent) s_SetEvent(ov->hEvent);
    } else {
        n = write(h->fd, buf, len);
        if (n < 0) return 0;
    }
    if (written_out) *written_out = static_cast<uint32_t>(n);
    return 1;
}

MS_SHIM int s_GetOverlappedResult(void*, WinOverlapped* ov, uint32_t* transferred, int) {
    if (!ov) return 0;
    if (transferred) *transferred = static_cast<uint32_t>(ov->InternalHigh);
    return 1;
}
MS_SHIM int s_SetFilePointerEx(void* raw, int64_t dist, int64_t* new_pos, uint32_t method) {
    auto* h = lookup_handle(raw);
    if (!h || h->kind != HandleKind::File) return 0;
    int whence = (method == 1) ? SEEK_CUR : (method == 2 ? SEEK_END : SEEK_SET);
    off_t off = lseek(h->fd, dist, whence);
    if (off < 0) return 0;
    if (new_pos) *new_pos = static_cast<int64_t>(off);
    return 1;
}
// Stage 60: Real MSVC x64 _wstat64 (56-byte struct __stat64)
MS_SHIM int s__wstat64(const uint16_t* wpath, uint8_t* st_buf) {
    static std::atomic<uint64_t> c_stat{0};
    uint64_t n = c_stat.fetch_add(1) + 1;
    std::string wp = utf16_to_utf8(wpath);
    fs::path p = resolve_guest_path(wp);
    struct stat st{};
    int rc = ::stat(p.c_str(), &st);
    if (rc != 0) {
        if (n <= 20) {
            std::fprintf(stderr, "[WSTAT64 #%lu] \"%s\" -> ENOENT (%s)\n", n, wp.c_str(), p.c_str());
        }
        return -1;
    }
    if (st_buf) {
        std::memset(st_buf, 0, 0x38);
        uint16_t mode = S_ISDIR(st.st_mode) ? 0x41FF : 0x81B6;
        *reinterpret_cast<uint32_t*>(st_buf + 0x00) = static_cast<uint32_t>(st.st_dev);
        *reinterpret_cast<uint16_t*>(st_buf + 0x06) = mode;
        *reinterpret_cast<int16_t*>(st_buf + 0x08)  = 1;
        *reinterpret_cast<int64_t*>(st_buf + 0x18)  = static_cast<int64_t>(st.st_size);
        *reinterpret_cast<int64_t*>(st_buf + 0x20)  = static_cast<int64_t>(st.st_atime);
        *reinterpret_cast<int64_t*>(st_buf + 0x28)  = static_cast<int64_t>(st.st_mtime);
        *reinterpret_cast<int64_t*>(st_buf + 0x30)  = static_cast<int64_t>(st.st_ctime);
    }
    if (n <= 20) {
        std::fprintf(stderr, "[WSTAT64 #%lu] \"%s\" -> OK (size=%ld, dir=%d)\n",
                     n, wp.c_str(), static_cast<long>(st.st_size), S_ISDIR(st.st_mode) ? 1 : 0);
    }
    return 0;
}

// Stage 61: Bink2Scarlett.dll playback stub (valid BINK struct + frame progression)
struct FakeBink {
    uint32_t Width;        // +0x00
    uint32_t Height;       // +0x04
    uint32_t Frames;       // +0x08
    uint32_t FrameNum;     // +0x0c (1-based)
    uint32_t LastFrameNum; // +0x10
    uint32_t FrameRate;    // +0x14
    uint32_t FrameRateDiv; // +0x18
    uint32_t ReadError;    // +0x1c
    uint32_t OpenFlags;    // +0x20
    uint32_t BinkType;     // +0x24
    uint32_t Size;         // +0x28
    uint32_t FrameSize;    // +0x2c
    uint32_t smushsize;    // +0x30
    uint32_t FrameChangePercent; // +0x34
    int32_t  NumTracks;    // +0x38
    uint8_t  pad[1024];
};

MS_SHIM void* s_BinkOpenWithOptions(const void* name_or_mem, const void* opts, uint32_t flags) {
    static std::atomic<uint64_t> c_bink{0};
    uint64_t n = c_bink.fetch_add(1) + 1;
    uint64_t va = reinterpret_cast<uint64_t>(name_or_mem);
    auto* bk = new FakeBink{};
    bk->Width = 1920; bk->Height = 1080; bk->Frames = 60;
    bk->FrameNum = 1; bk->LastFrameNum = 0;
    bk->FrameRate = 30; bk->FrameRateDiv = 1;
    bk->OpenFlags = flags; bk->NumTracks = 0;

    if ((flags & 0x04000000u) != 0 && va >= 0x10000ULL &&
        msync(reinterpret_cast<void*>(va & ~0xFFFULL), 4096, MS_ASYNC) == 0) {
        const auto* b = reinterpret_cast<const uint8_t*>(name_or_mem);
        const auto* u = reinterpret_cast<const uint32_t*>(name_or_mem);
        char cc[5] = {
            (b[0] >= 32 && b[0] < 127) ? static_cast<char>(b[0]) : '.',
            (b[1] >= 32 && b[1] < 127) ? static_cast<char>(b[1]) : '.',
            (b[2] >= 32 && b[2] < 127) ? static_cast<char>(b[2]) : '.',
            (b[3] >= 32 && b[3] < 127) ? static_cast<char>(b[3]) : '.', 0
        };
        if (u[5] > 0 && u[5] <= 7680 && u[6] > 0 && u[6] <= 4320) {
            bk->Size = u[1];
            bk->Frames = u[2] ? u[2] : 60;
            bk->Width = u[5];
            bk->Height = u[6];
            bk->FrameRate = u[7] ? u[7] : 30;
            bk->FrameRateDiv = u[8] ? u[8] : 1;
        }
        std::fprintf(stderr,
            "[BINK-OPEN #%lu] MEM ptr=%p flags=0x%x -> FakeBink=%p | fourcc='%s' frames=%u %ux%u fps=%u/%u\n",
            n, name_or_mem, flags, static_cast<void*>(bk), cc, bk->Frames, bk->Width, bk->Height,
            bk->FrameRate, bk->FrameRateDiv);
    } else {
        std::fprintf(stderr, "[BINK-OPEN #%lu] ptr=%p flags=0x%x -> FakeBink=%p\n",
                     n, name_or_mem, flags, static_cast<void*>(bk));
    }
    std::fflush(stderr);
    return bk;
}

struct BinkPlane64 {
    void*    Buffer;      // +0x00
    int32_t  Allocate;    // +0x08
    uint32_t BufferPitch; // +0x0c
};
struct BinkFramePlaneSet64 {
    BinkPlane64 YPlane;   // +0x00
    BinkPlane64 cRPlane;  // +0x10
    BinkPlane64 cBPlane;  // +0x20
    BinkPlane64 APlane;   // +0x30
    BinkPlane64 HPlane;   // +0x40
};
struct BinkFrameBuffers64 {
    int32_t  TotalFrames;      // +0x00
    uint32_t YABufferWidth;    // +0x04
    uint32_t YABufferHeight;   // +0x08
    uint32_t cRcBBufferWidth;  // +0x0c
    uint32_t cRcBBufferHeight; // +0x10
    uint32_t FrameNum;         // +0x14
    BinkFramePlaneSet64 Frames[2]; // +0x18 (0x50 * 2 = 0xA0, total = 0xB8)
};
static_assert(sizeof(BinkFrameBuffers64) == 0xB8, "BinkFrameBuffers64 size mismatch");

static std::mutex g_bink_mtx;
static std::unordered_map<void*, BinkFrameBuffers64*> g_bink_fbs;

static bool is_page_mapped(uintptr_t addr);
MS_SHIM void s_BinkGetFrameBuffersInfo(FakeBink* bk, void* raw_info) {
    if (!bk || !raw_info) return;
    auto* info = reinterpret_cast<BinkFrameBuffers64*>(raw_info);
    std::memset(info, 0, sizeof(BinkFrameBuffers64));
    info->TotalFrames      = 2;
    info->YABufferWidth    = bk->Width;
    info->YABufferHeight   = bk->Height;
    info->cRcBBufferWidth  = bk->Width / 2;
    info->cRcBBufferHeight = bk->Height / 2;
    info->FrameNum         = 0;
    for (int i = 0; i < 2; ++i) {
        info->Frames[i].YPlane.Allocate  = 1;
        info->Frames[i].cRPlane.Allocate = 1;
        info->Frames[i].cBPlane.Allocate = 1;
        info->Frames[i].APlane.Allocate  = 0;
        info->Frames[i].HPlane.Allocate  = 0;
    }
    static std::atomic<uint32_t> c_info{0};
    uint32_t n = c_info.fetch_add(1) + 1;
    if (n <= 8) {
        std::fprintf(stderr, "[BINK-FBINFO #%u] bk=%p info=%p %ux%u frames=2 (Y/cR/cB Alloc=1)\n",
                     n, static_cast<void*>(bk), raw_info, bk->Width, bk->Height);
        std::fflush(stderr);
    }
    if (n == 3) {
        uintptr_t movie_va = reinterpret_cast<uintptr_t>(raw_info) - 0x58;
        std::thread([movie_va]() {
            std::this_thread::sleep_for(std::chrono::seconds(3));
            if (is_page_mapped(movie_va) && is_page_mapped(movie_va + 0x240)) {
                const auto* m = reinterpret_cast<const uint8_t*>(movie_va);
                auto r32 = [&](size_t off) { uint32_t v; std::memcpy(&v, m + off, 4); return v; };
                auto r64 = [&](size_t off) { uint64_t v; std::memcpy(&v, m + off, 8); return v; };
                auto r16 = [&](size_t off) { uint16_t v; std::memcpy(&v, m + off, 2); return v; };
                std::fprintf(stderr,
                    "[BINK-STATE @+3s] movie=0x%lx bk=0x%lx async_cnt=%u tot_frames=%u\n"
                    "  state_1c4=%u play_1c7=%u prev_1c8=%u loop_1c9=%u loop_cur_1e5=%u fin_1e4=%u\n"
                    "  f198=%u f1b4=%u f1b5=%u f1b6=%u f1b7=%u f1b8=%u planes_160=0x%lx(cnt=%u)\n",
                    movie_va, r64(0x50), r32(0x18), r32(0x208),
                    m[0x1c4], m[0x1c7], m[0x1c8], m[0x1c9], m[0x1e5], m[0x1e4],
                    m[0x198], m[0x1b4], m[0x1b5], m[0x1b6], m[0x1b7], m[0x1b8],
                    r64(0x160), r16(0x168));
            }
            auto dump_pool = [](const char* name, uintptr_t cnt_va, uintptr_t arr_va) {
                if (!is_page_mapped(cnt_va)) return;
                uint32_t cnt = *reinterpret_cast<const uint32_t*>(cnt_va);
                std::fprintf(stderr, "[RES-POOL %s] count=%u\n", name, cnt);
                uint32_t lim = std::min<uint32_t>(cnt, 12u);
                for (uint32_t i = 0; i < lim; ++i) {
                    uintptr_t e = arr_va + static_cast<uintptr_t>(i) * 0x90;
                    if (!is_page_mapped(e + 0x8f)) break;
                    uint32_t id = *reinterpret_cast<const uint32_t*>(e);
                    uint64_t p58 = *reinterpret_cast<const uint64_t*>(e + 0x58);
                    uint8_t  f75 = *reinterpret_cast<const uint8_t*>(e + 0x75);
                    std::fprintf(stderr, "  [%u] id=0x%08x ptr_58=0x%lx flags_75=0x%02x\n", i, id, p58, f75);
                }
            };
            dump_pool("P0", 0x14765f9dcULL, 0x14765f9e0ULL);
            dump_pool("P1", 0x147660be4ULL, 0x147660be8ULL);
            std::fflush(stderr);
        }).detach();
    }
}

MS_SHIM void s_BinkRegisterFrameBuffers(FakeBink* bk, void* raw_fb) {
    {
        std::lock_guard<std::mutex> lk(g_bink_mtx);
        g_bink_fbs[bk] = reinterpret_cast<BinkFrameBuffers64*>(raw_fb);
    }
    static std::atomic<uint32_t> c_reg{0};
    uint32_t n = c_reg.fetch_add(1) + 1;
    if (n <= 8) {
        auto* fb = reinterpret_cast<BinkFrameBuffers64*>(raw_fb);
        std::fprintf(stderr, "[BINK-REGFB #%u] bk=%p fb=%p Y0=%p(pitch=%u) cR0=%p cB0=%p\n",
                     n, static_cast<void*>(bk), raw_fb,
                     fb ? fb->Frames[0].YPlane.Buffer : nullptr,
                     fb ? fb->Frames[0].YPlane.BufferPitch : 0u,
                     fb ? fb->Frames[0].cRPlane.Buffer : nullptr,
                     fb ? fb->Frames[0].cBPlane.Buffer : nullptr);
        std::fflush(stderr);
    }
}

static void bink_mark_decoded(FakeBink* bk) {
    if (!bk) return;
    bk->LastFrameNum = bk->FrameNum;
    std::lock_guard<std::mutex> lk(g_bink_mtx);
    auto it = g_bink_fbs.find(bk);
    if (it != g_bink_fbs.end() && it->second && it->second->TotalFrames > 0) {
        it->second->FrameNum = (it->second->FrameNum + 1u) % static_cast<uint32_t>(it->second->TotalFrames);
    }
}

MS_SHIM int32_t s_BinkWait(FakeBink* bk) {
    static std::atomic<uint32_t> c_wait{0};
    uint32_t n = c_wait.fetch_add(1) + 1;
    if (n <= 4) {
        std::fprintf(stderr, "[BINK-WAIT #%u] bk=%p frame=%u/%u -> 0\n",
                     n, static_cast<void*>(bk), bk ? bk->FrameNum : 0, bk ? bk->Frames : 0);
        std::fflush(stderr);
    }
    return 0;
}
MS_SHIM int32_t s_BinkDoFrame(FakeBink* bk) {
    bink_mark_decoded(bk);
    static std::atomic<uint32_t> c_do{0};
    uint32_t n = c_do.fetch_add(1) + 1;
    if (n <= 4) {
        std::fprintf(stderr, "[BINK-DOFRAME #%u] bk=%p frame=%u/%u\n",
                     n, static_cast<void*>(bk), bk ? bk->FrameNum : 0, bk ? bk->Frames : 0);
        std::fflush(stderr);
    }
    return 0;
}
MS_SHIM int32_t s_BinkDoFrameAsyncMulti(FakeBink* bk, uint32_t*, int32_t) {
    bink_mark_decoded(bk);
    static std::atomic<uint32_t> c_doa{0};
    uint32_t n = c_doa.fetch_add(1) + 1;
    if (n <= 4) {
        std::fprintf(stderr, "[BINK-DOASYNC #%u] bk=%p frame=%u/%u\n",
                     n, static_cast<void*>(bk), bk ? bk->FrameNum : 0, bk ? bk->Frames : 0);
        std::fflush(stderr);
    }
    return 1;
}
MS_SHIM int32_t s_BinkDoFrameAsyncWait(FakeBink*, int64_t) { return 1; }
MS_SHIM int32_t s_BinkShouldSkip(FakeBink*) { return 0; }
MS_SHIM int32_t s_BinkStartAsyncThread(int32_t thread_num, const void*) {
    std::fprintf(stderr, "[BINK-ASYNC-THREAD] BinkStartAsyncThread(%d) -> 1\n", thread_num);
    std::fflush(stderr);
    return 1;
}
MS_SHIM int32_t s_BinkPause(FakeBink* bk, int32_t pause) {
    static std::atomic<uint32_t> c{0};
    if (c.fetch_add(1) < 8) {
        std::fprintf(stderr, "[BINK-PAUSE] bk=%p pause=%d\n", static_cast<void*>(bk), pause);
        std::fflush(stderr);
    }
    return 0;
}
MS_SHIM void s_BinkSetWillLoop(FakeBink* bk, int32_t loop) {
    static std::atomic<uint32_t> c{0};
    if (c.fetch_add(1) < 8) {
        std::fprintf(stderr, "[BINK-LOOP] bk=%p loop=%d\n", static_cast<void*>(bk), loop);
        std::fflush(stderr);
    }
}
MS_SHIM void s_BinkSetVolume(FakeBink*, uint32_t, int32_t) {}
MS_SHIM uint32_t s_BinkGetKeyFrame(FakeBink*, uint32_t f, int32_t) { return f ? f : 1; }
MS_SHIM void s_BinkGoto(FakeBink* bk, uint32_t f, int32_t) {
    if (bk) bk->FrameNum = f ? f : 1;
    std::fprintf(stderr, "[BINK-GOTO] bk=%p frame=%u\n", static_cast<void*>(bk), f);
    std::fflush(stderr);
}

MS_SHIM void s_BinkNextFrame(FakeBink* bk) {
    if (!bk) return;
    if (bk->FrameNum < bk->Frames) bk->FrameNum++;
    if (bk->FrameNum == 2 || (bk->FrameNum % 100) == 0 || bk->FrameNum == bk->Frames) {
        std::fprintf(stderr, "[BINK-FRAME] bk=%p frame=%u/%u\n", static_cast<void*>(bk), bk->FrameNum, bk->Frames);
        std::fflush(stderr);
    }
}

MS_SHIM void s_BinkClose(FakeBink* bk) {
    std::fprintf(stderr, "[BINK-CLOSE] bk=%p (frame=%u/%u)\n",
                 static_cast<void*>(bk), bk ? bk->FrameNum : 0, bk ? bk->Frames : 0);
    std::fflush(stderr);
    delete bk;
}

MS_SHIM int s_GetFileSizeEx(void* raw, int64_t* out_sz) {
    auto* h = lookup_handle(raw);
    if (!h || h->kind != HandleKind::File) return 0;
    struct stat st{}; if (fstat(h->fd, &st) != 0) return 0;
    if (out_sz) *out_sz = static_cast<int64_t>(st.st_size);
    return 1;
}
MS_SHIM int s_GetFileTime(void* raw, void* c, void* a, void* w) {
    auto* h = lookup_handle(raw);
    if (!h || h->kind != HandleKind::File) return 0;
    struct stat st{}; if (fstat(h->fd, &st) != 0) return 0;
    uint64_t ct = timespec_to_filetime(st.st_ctim), at = timespec_to_filetime(st.st_atim), mt = timespec_to_filetime(st.st_mtim);
    if (c) std::memcpy(c, &ct, 8); if (a) std::memcpy(a, &at, 8); if (w) std::memcpy(w, &mt, 8);
    return 1;
}
MS_SHIM int s_GetFileInformationByHandle(void* raw, void* info_ptr) {
    auto* h = lookup_handle(raw);
    if (!h || h->kind != HandleKind::File || !info_ptr) return 0;
    struct stat st{}; if (fstat(h->fd, &st) != 0) return 0;
    std::memset(info_ptr, 0, 52);
    auto* b = static_cast<uint8_t*>(info_ptr);
    uint64_t ct = timespec_to_filetime(st.st_ctim), at = timespec_to_filetime(st.st_atim), mt = timespec_to_filetime(st.st_mtim);
    uint64_t sz = static_cast<uint64_t>(st.st_size);
    *reinterpret_cast<uint32_t*>(b + 0)  = S_ISDIR(st.st_mode) ? 0x10 : 0x80;
    std::memcpy(b + 4, &ct, 8); std::memcpy(b + 12, &at, 8); std::memcpy(b + 20, &mt, 8);
    *reinterpret_cast<uint32_t*>(b + 32) = static_cast<uint32_t>(sz >> 32);
    *reinterpret_cast<uint32_t*>(b + 36) = static_cast<uint32_t>(sz & 0xFFFFFFFFULL);
    *reinterpret_cast<uint32_t*>(b + 40) = 1;
    return 1;
}
MS_SHIM int s_FlushFileBuffers(void* raw) { auto* h = lookup_handle(raw); if (h && h->fd >= 0) fsync(h->fd); return 1; }
MS_SHIM int s_SetEndOfFile(void* raw) {
    auto* h = lookup_handle(raw);
    if (!h || h->fd < 0) return 0;
    off_t cur = lseek(h->fd, 0, SEEK_CUR);
    return (cur >= 0 && ftruncate(h->fd, cur) == 0) ? 1 : 0;
}
MS_SHIM uint32_t s_GetFileType(void*) { return 1; } // FILE_TYPE_DISK

MS_SHIM uint32_t s_GetFileAttributesW(const uint16_t* name) {
    std::error_code ec; fs::path p = resolve_guest_path(utf16_to_utf8(name));
    if (!fs::exists(p, ec)) { t_teb.last_error = 2; return 0xFFFFFFFF; }
    return fs::is_directory(p, ec) ? 0x10 : 0x80;
}
MS_SHIM uint32_t s_GetFileAttributesA(const char* name) {
    std::error_code ec; fs::path p = resolve_guest_path(name ? name : "");
    if (!fs::exists(p, ec)) { t_teb.last_error = 2; return 0xFFFFFFFF; }
    return fs::is_directory(p, ec) ? 0x10 : 0x80;
}
MS_SHIM int s_GetFileAttributesExW(const uint16_t* name, int, WinFileAttrData* out) {
    if (!out) return 0;
    fs::path p = resolve_guest_path(utf16_to_utf8(name));
    struct stat st{};
    if (stat(p.c_str(), &st) != 0) { t_teb.last_error = 2; return 0; }
    out->dwFileAttributes = S_ISDIR(st.st_mode) ? 0x10 : 0x80;
    out->ftCreationTime   = timespec_to_filetime(st.st_ctim);
    out->ftLastAccessTime = timespec_to_filetime(st.st_atim);
    out->ftLastWriteTime  = timespec_to_filetime(st.st_mtim);
    uint64_t sz = static_cast<uint64_t>(st.st_size);
    out->nFileSizeHigh = static_cast<uint32_t>(sz >> 32);
    out->nFileSizeLow  = static_cast<uint32_t>(sz & 0xFFFFFFFFULL);
    return 1;
}
MS_SHIM int s_CreateDirectoryW(const uint16_t* name, void*) {
    std::error_code ec; fs::create_directories(resolve_guest_path(utf16_to_utf8(name)), ec); return 1;
}
MS_SHIM int s_CreateDirectoryA(const char* name, void*) {
    std::error_code ec; fs::create_directories(resolve_guest_path(name ? name : ""), ec); return 1;
}
MS_SHIM int s_DeleteFileW(const uint16_t* name) {
    std::error_code ec; return fs::remove(resolve_guest_path(utf16_to_utf8(name)), ec) ? 1 : 0;
}
MS_SHIM int s_GetDiskFreeSpaceExW(const uint16_t*, uint64_t* avail, uint64_t* total, uint64_t* free_b) {
    struct statvfs v{};
    if (statvfs(g_game_dir.c_str(), &v) != 0) return 0;
    if (avail)  *avail  = static_cast<uint64_t>(v.f_bavail) * v.f_frsize;
    if (total)  *total  = static_cast<uint64_t>(v.f_blocks) * v.f_frsize;
    if (free_b) *free_b = static_cast<uint64_t>(v.f_bfree)  * v.f_frsize;
    return 1;
}
MS_SHIM uint32_t s_GetCurrentDirectoryA(uint32_t len, char* buf) {
    if (!buf || len < 4) return 4; std::memcpy(buf, "G:\\", 4); return 3;
}
MS_SHIM uint32_t s_GetCurrentDirectoryW(uint32_t len, uint16_t* buf) {
    static const uint16_t cur[] = {'G',':','\\',0};
    if (!buf || len < 4) return 4; std::memcpy(buf, cur, sizeof(cur)); return 3;
}
MS_SHIM uint32_t s_GetFullPathNameW(const uint16_t* fn, uint32_t len, uint16_t* buf, uint16_t** part) {
    std::string s = utf16_to_utf8(fn);
    if (s.size() < 2 || s[1] != ':') s = "G:\\" + s;
    std::replace(s.begin(), s.end(), '/', '\\');
    if (!buf || len < s.size() + 1) return static_cast<uint32_t>(s.size() + 1);
    for (size_t i = 0; i < s.size(); ++i) buf[i] = static_cast<uint8_t>(s[i]);
    buf[s.size()] = 0;
    if (part) {
        size_t sl = s.rfind('\\');
        *part = (sl != std::string::npos) ? (buf + sl + 1) : buf;
    }
    return static_cast<uint32_t>(s.size());
}

static void fill_find_data(const fs::path& p, WinFindDataW* out) {
    std::memset(out, 0, sizeof(*out));
    struct stat st{};
    if (stat(p.c_str(), &st) == 0) {
        out->dwFileAttributes = S_ISDIR(st.st_mode) ? 0x10 : 0x80;
        out->ftCreationTime   = timespec_to_filetime(st.st_ctim);
        out->ftLastAccessTime = timespec_to_filetime(st.st_atim);
        out->ftLastWriteTime  = timespec_to_filetime(st.st_mtim);
        uint64_t sz = static_cast<uint64_t>(st.st_size);
        out->nFileSizeHigh = static_cast<uint32_t>(sz >> 32);
        out->nFileSizeLow  = static_cast<uint32_t>(sz & 0xFFFFFFFFULL);
    }
    std::string name = p.filename().string();
    size_t n = std::min<size_t>(name.size(), 259);
    for (size_t i = 0; i < n; ++i) out->cFileName[i] = static_cast<uint8_t>(name[i]);
    out->cFileName[n] = 0;
}

MS_SHIM void* s_FindFirstFileExW(const uint16_t* wpat, int, WinFindDataW* out, int, void*, uint32_t) {
    std::string full = utf16_to_utf8(wpat);
    std::replace(full.begin(), full.end(), '\\', '/');
    size_t slash = full.rfind('/');
    std::string dir_part = (slash == std::string::npos) ? "" : full.substr(0, slash);
    std::string pat_part = (slash == std::string::npos) ? full : full.substr(slash + 1);
    fs::path dir = resolve_guest_path(dir_part);

    std::error_code ec;
    std::vector<fs::path> matches;
    if (fs::is_directory(dir, ec)) {
        for (const auto& de : fs::directory_iterator(dir, ec)) {
            if (wildcard_match(pat_part, de.path().filename().string())) matches.push_back(de.path());
        }
    }
    if (matches.empty()) { t_teb.last_error = 2; return reinterpret_cast<void*>(-1ULL); }
    auto* h = new KernelHandle{}; h->kind = HandleKind::Find;
    pthread_mutex_init(&h->mtx, nullptr); pthread_cond_init(&h->cond, nullptr);
    h->find_entries = std::move(matches); h->find_idx = 1;
    if (out) fill_find_data(h->find_entries[0], out);
    return reinterpret_cast<void*>(alloc_handle(h));
}
MS_SHIM void* s_FindFirstFileW(const uint16_t* wpat, WinFindDataW* out) { return s_FindFirstFileExW(wpat, 0, out, 0, nullptr, 0); }
MS_SHIM int s_FindNextFileW(void* raw, WinFindDataW* out) {
    auto* h = lookup_handle(raw);
    if (!h || h->kind != HandleKind::Find || h->find_idx >= h->find_entries.size()) { t_teb.last_error = 18; return 0; }
    if (out) fill_find_data(h->find_entries[h->find_idx], out);
    h->find_idx++; return 1;
}
MS_SHIM int s_FindClose(void* raw) { return s_CloseHandle(raw); }

// --- CRT Startup / Stdio / String / Convert / Math ---
MS_SHIM int*      s_p__commode() { return &g_commode; }
MS_SHIM int*      s_p__fmode()   { return &g_fmode; }
MS_SHIM int       s_set_fmode(int m) { g_fmode = m; return 0; }
MS_SHIM int       s_get_fmode(int* o) { if (o) *o = g_fmode; return 0; }
MS_SHIM int*      s_errno() { return &t_crt_errno; }
// --- Stage 32: Missing UCRT shims (_set_errno, _fdtest, erff) ---
MS_SHIM int s_set_errno(int v) { t_crt_errno = v; return 0; }
MS_SHIM int s_get_errno(int* out) { if (!out) return 22; *out = t_crt_errno; return 0; }
static short win_fpclassify_f(float v) {
    switch (std::fpclassify(v)) {
        case FP_NAN:       return 2;  // _NANCODE
        case FP_INFINITE:  return 1;  // _INFCODE
        case FP_ZERO:      return 0;  // FP_ZERO
        case FP_SUBNORMAL: return -2; // _DENORM
        default:           return -1; // _FINITE
    }
}
static short win_fpclassify_d(double v) {
    switch (std::fpclassify(v)) {
        case FP_NAN:       return 2;
        case FP_INFINITE:  return 1;
        case FP_ZERO:      return 0;
        case FP_SUBNORMAL: return -2;
        default:           return -1;
    }
}
MS_SHIM short  s_fdtest(float* px)  { return px ? win_fpclassify_f(*px) : 0; }
MS_SHIM short  s_dtest(double* px)  { return px ? win_fpclassify_d(*px) : 0; }
MS_SHIM short  s_fdclass(float x)   { return win_fpclassify_f(x); }
MS_SHIM short  s_dclass(double x)   { return win_fpclassify_d(x); }
MS_SHIM float  s_erff(float x)      { return std::erff(x); }
MS_SHIM double s_erf(double x)      { return std::erf(x); }

MS_SHIM uint32_t* s_doserrno() { return &t_crt_doserrno; }
MS_SHIM int       s_configthreadlocale(int) { return 0; }
MS_SHIM FILE*     s_acrt_iob_func(uint32_t idx) { return idx == 0 ? stdin : (idx == 1 ? stdout : stderr); }

MS_SHIM int s_stdio_common_vsprintf(uint64_t, char* buf, size_t count, const char* fmt, void*, const uint64_t* va) {
    return ms_format_to_buf(buf, count, fmt, va);
}
MS_SHIM int s_stdio_common_vsprintf_s(uint64_t, char* buf, size_t count, const char* fmt, void*, const uint64_t* va) {
    return ms_format_to_buf(buf, count, fmt, va);
}
MS_SHIM int s_stdio_common_vsnprintf_s(uint64_t, char* buf, size_t count, size_t max_c, const char* fmt, void*, const uint64_t* va) {
    size_t lim = (max_c == static_cast<size_t>(-1)) ? count : std::min(count, max_c + 1);
    return ms_format_to_buf(buf, lim, fmt, va);
}
MS_SHIM int s_stdio_common_vfprintf(uint64_t, FILE* stream, const char* fmt, void*, const uint64_t* va) {
    char tmp[2048];
    int n = ms_format_to_buf(tmp, sizeof(tmp), fmt, va);
    FILE* f = (stream == stdin || stream == stdout || stream == stderr) ? stream : stderr;
    std::fwrite(tmp, 1, std::min<size_t>(n, sizeof(tmp) - 1), f);
    std::fflush(f); return n;
}

MS_SHIM int s_stdio_common_vsscanf(uint64_t, const char* buf, size_t buf_count,
                                   const char* fmt, void*, const uint64_t* va) {
    if (!buf || !fmt) return -1;
    std::string tmp_s;
    const char* s = buf;
    if (buf_count != static_cast<size_t>(-1)) {
        size_t n = strnlen(buf, buf_count);
        tmp_s.assign(buf, n);
        s = tmp_s.c_str();
    }
    const char* start = s;
    int matched = 0;
    size_t ai = 0;

    for (const char* f = fmt; *f; ++f) {
        if (std::isspace(static_cast<unsigned char>(*f))) {
            while (*s && std::isspace(static_cast<unsigned char>(*s))) ++s;
            continue;
        }
        if (*f != '%') {
            if (*s != *f) break;
            ++s;
            continue;
        }
        ++f;
        if (*f == '%') { if (*s != '%') break; ++s; continue; }

        bool suppress = false;
        if (*f == '*') { suppress = true; ++f; }

        int width = 0;
        while (*f && std::isdigit(static_cast<unsigned char>(*f))) {
            width = width * 10 + (*f - '0');
            ++f;
        }

        int len_mod = 0; // -2=hh, -1=h, 0=default, 1=l, 2=ll/I64
        if (*f == 'h') { len_mod = -1; ++f; if (*f == 'h') { len_mod = -2; ++f; } }
        else if (*f == 'l') { len_mod = 1; ++f; if (*f == 'l') { len_mod = 2; ++f; } }
        else if (*f == 'z' || *f == 'j' || *f == 't') { len_mod = 2; ++f; }
        else if (*f == 'I' && f[1] == '6' && f[2] == '4') { len_mod = 2; f += 3; }

        char conv = *f;
        if (!conv) break;

        if (conv == 'n') {
            if (!suppress && va) {
                void* out = reinterpret_cast<void*>(va[ai++]);
                if (out) *reinterpret_cast<int*>(out) = static_cast<int>(s - start);
            }
            continue;
        }

        if (conv != 'c' && conv != '[') {
            while (*s && std::isspace(static_cast<unsigned char>(*s))) ++s;
        }
        if (!*s) break;

        if (conv == 'd' || conv == 'i' || conv == 'u' || conv == 'x' || conv == 'X' || conv == 'o') {
            int base = (conv == 'x' || conv == 'X') ? 16 : (conv == 'o' ? 8 : (conv == 'i' ? 0 : 10));
            std::string tok;
            if (width > 0) {
                for (int k = 0; k < width && s[k]; ++k) tok.push_back(s[k]);
            }
            const char* src_p = width > 0 ? tok.c_str() : s;
            char* end_p = nullptr;
            if (conv == 'u' || conv == 'x' || conv == 'X' || conv == 'o') {
                unsigned long long v = std::strtoull(src_p, &end_p, base);
                if (end_p == src_p) break;
                s += (end_p - src_p);
                if (!suppress && va) {
                    void* out = reinterpret_cast<void*>(va[ai++]);
                    if (out) {
                        if (len_mod == 2) *reinterpret_cast<uint64_t*>(out) = v;
                        else if (len_mod == -1) *reinterpret_cast<uint16_t*>(out) = static_cast<uint16_t>(v);
                        else if (len_mod == -2) *reinterpret_cast<uint8_t*>(out) = static_cast<uint8_t>(v);
                        else *reinterpret_cast<uint32_t*>(out) = static_cast<uint32_t>(v);
                    }
                    matched++;
                }
            } else {
                long long v = std::strtoll(src_p, &end_p, base);
                if (end_p == src_p) break;
                s += (end_p - src_p);
                if (!suppress && va) {
                    void* out = reinterpret_cast<void*>(va[ai++]);
                    if (out) {
                        if (len_mod == 2) *reinterpret_cast<int64_t*>(out) = v;
                        else if (len_mod == -1) *reinterpret_cast<int16_t*>(out) = static_cast<int16_t>(v);
                        else if (len_mod == -2) *reinterpret_cast<int8_t*>(out) = static_cast<int8_t>(v);
                        else *reinterpret_cast<int32_t*>(out) = static_cast<int32_t>(v);
                    }
                    matched++;
                }
            }
        } else if (conv == 'f' || conv == 'F' || conv == 'e' || conv == 'E' || conv == 'g' || conv == 'G') {
            std::string tok;
            if (width > 0) for (int k = 0; k < width && s[k]; ++k) tok.push_back(s[k]);
            const char* src_p = width > 0 ? tok.c_str() : s;
            char* end_p = nullptr;
            double v = std::strtod(src_p, &end_p);
            if (end_p == src_p) break;
            s += (end_p - src_p);
            if (!suppress && va) {
                void* out = reinterpret_cast<void*>(va[ai++]);
                if (out) {
                    if (len_mod >= 1) *reinterpret_cast<double*>(out) = v;
                    else *reinterpret_cast<float*>(out) = static_cast<float>(v);
                }
                matched++;
            }
        } else if (conv == 's') {
            int lim = width > 0 ? width : 4095;
            char* out = (!suppress && va) ? reinterpret_cast<char*>(va[ai++]) : nullptr;
            int k = 0;
            while (*s && !std::isspace(static_cast<unsigned char>(*s)) && k < lim) {
                if (out) out[k] = *s;
                ++s; ++k;
            }
            if (k == 0) break;
            if (out) out[k] = '\0';
            if (!suppress) matched++;
        } else if (conv == 'c') {
            int lim = width > 0 ? width : 1;
            char* out = (!suppress && va) ? reinterpret_cast<char*>(va[ai++]) : nullptr;
            int k = 0;
            while (*s && k < lim) { if (out) out[k] = *s; ++s; ++k; }
            if (k < lim) break;
            if (!suppress) matched++;
        } else {
            break;
        }
    }
    return matched;
}

MS_SHIM uint32_t s_LocaleNameToLCID(const uint16_t*, uint32_t) { return 0x0409; }
MS_SHIM void     s_srand(uint32_t seed) { std::srand(seed); }
MS_SHIM int      s_rand() { return std::rand() & 0x7FFF; }

MS_SHIM int s_stdio_common_vswprintf_s(uint64_t, uint16_t* buf, size_t count,
                                       const uint16_t* wfmt, void*, const uint64_t* va) {
    if (!wfmt || !buf || count == 0) return -1;
    std::string fmt = utf16_to_utf8(wfmt), out;
    size_t ai = 0;
    for (const char* p = fmt.c_str(); *p; ++p) {
        if (*p != '%') { out.push_back(*p); continue; }
        ++p; if (*p == '%') { out.push_back('%'); continue; }
        std::string spec = "%";
        while (*p && std::strchr("-+ #0", *p)) spec.push_back(*p++);
        if (*p == '*') { spec += std::to_string(static_cast<int>(va[ai++])); ++p; }
        else while (*p && std::isdigit((unsigned char)*p)) spec.push_back(*p++);
        if (*p == '.') {
            spec.push_back(*p++);
            if (*p == '*') { spec += std::to_string(static_cast<int>(va[ai++])); ++p; }
            else while (*p && std::isdigit((unsigned char)*p)) spec.push_back(*p++);
        }
        bool is_long = false, is_narrow = false;
        if (*p == 'h') { is_narrow = true; ++p; }
        else if (*p == 'l' || *p == 'z') { is_long = true; spec.push_back(*p++); if (*p == 'l') spec.push_back(*p++); }
        else if (*p == 'I' && p[1] == '6' && p[2] == '4') { is_long = true; spec += "ll"; p += 3; }
        char conv = *p; if (!conv) break; spec.push_back(conv);
        char tmp[512]; uint64_t arg = va ? va[ai++] : 0;
        if (conv == 's' && !is_narrow) out += utf16_to_utf8(reinterpret_cast<const uint16_t*>(arg));
        else if (conv == 's' || conv == 'S') { const char* s = reinterpret_cast<const char*>(arg); out += (s ? s : "(null)"); }
        else if (conv == 'f' || conv == 'F' || conv == 'g' || conv == 'G' || conv == 'e' || conv == 'E') {
            double d; std::memcpy(&d, &arg, sizeof(d)); std::snprintf(tmp, sizeof(tmp), spec.c_str(), d); out += tmp;
        } else if (conv == 'p') { std::snprintf(tmp, sizeof(tmp), spec.c_str(), reinterpret_cast<void*>(arg)); out += tmp; }
        else if (conv == 'c') out.push_back(static_cast<char>(arg & 0xFF));
        else if (is_long) { std::snprintf(tmp, sizeof(tmp), spec.c_str(), arg); out += tmp; }
        else { std::snprintf(tmp, sizeof(tmp), spec.c_str(), static_cast<uint32_t>(arg)); out += tmp; }
    }
    size_t n = std::min(out.size(), count - 1);
    for (size_t i = 0; i < n; ++i) buf[i] = static_cast<uint8_t>(out[i]);
    buf[n] = 0; return static_cast<int>(n);
}

using VoidInitFn = void (__attribute__((ms_abi)) *)();
using IntInitFn  = int  (__attribute__((ms_abi)) *)();
MS_SHIM void s_initterm(VoidInitFn* start, VoidInitFn* end) { for (auto* p = start; p < end; ++p) if (*p) (*p)(); }
MS_SHIM int  s_initterm_e(IntInitFn* start, IntInitFn* end) {
    for (auto* p = start; p < end; ++p) if (*p) { int rc = (*p)(); if (rc != 0) return rc; }
    return 0;
}

static int   g_fake_argc = 1;
static char  g_arg0[] = "game_scarlett_master.exe";
static char* g_fake_argv[] = { g_arg0, nullptr };
MS_SHIM int*    s_p___argc() { return &g_fake_argc; }
MS_SHIM char*** s_p___argv() { static char** p = g_fake_argv; return &p; }
MS_SHIM int     s_configure_narrow_argv(int) { return 0; }
MS_SHIM int     s_configure_wide_argv(int) { return 0; }
MS_SHIM int     s_initialize_narrow_environment() { return 0; }
MS_SHIM int     s_initialize_wide_environment() { return 0; }
MS_SHIM char**  s_get_initial_narrow_environment() { static char* env[] = { nullptr }; return env; }
MS_SHIM const char*     s_get_narrow_winmain_command_line() { return ""; }
MS_SHIM const uint16_t* s_get_wide_winmain_command_line() { static uint16_t e = 0; return &e; }
MS_SHIM void  s_set_app_type(int) {}
MS_SHIM int   s_set_new_mode(int) { return 0; }
MS_SHIM int   s_crt_atexit(void*) { return 0; }
MS_SHIM int   s_crt_at_quick_exit(void*) { return 0; }
MS_SHIM int   s_initialize_onexit_table(void* t) { if (t) std::memset(t, 0, 24); return 0; }
MS_SHIM int   s_register_onexit_function(void*, void*) { return 0; }
MS_SHIM void  s_register_thread_local_exe_atexit_callback(void*) {}
MS_SHIM void* s_set_invalid_parameter_handler(void*) { return nullptr; }
MS_SHIM void* s_set_purecall_handler(void*) { return nullptr; }
MS_SHIM void  s_cexit() {}
MS_SHIM void  s_c_exit() {}
MS_SHIM void  s_exit(int code) { std::fprintf(stderr, "[GUEST EXIT] code=%d\n", code); std::exit(code); }
MS_SHIM void  s_abort() { std::fprintf(stderr, "[GUEST ABORT]\n"); std::abort(); }
MS_SHIM void  s_OutputDebugStringA(const char* s) { if (s) std::fprintf(stderr, "[DBG] %s", s); }
MS_SHIM void  s_OutputDebugStringW(const uint16_t* s) { if (s) std::fprintf(stderr, "[DBG] %s", utf16_to_utf8(s).c_str()); }

// String / Wide / Convert / Sort / Math
MS_SHIM void*       s_memcpy(void* d, const void* s, size_t n)  { return std::memcpy(d, s, n); }
MS_SHIM void*       s_memmove(void* d, const void* s, size_t n) { return std::memmove(d, s, n); }
MS_SHIM void*       s_memset(void* d, int c, size_t n)          { return std::memset(d, c, n); }
MS_SHIM int         s_memcmp(const void* a, const void* b, size_t n) { return std::memcmp(a, b, n); }
MS_SHIM const void* s_memchr(const void* s, int c, size_t n)    { return std::memchr(s, c, n); }
MS_SHIM size_t      s_strlen(const char* s)  { return std::strlen(s); }
MS_SHIM size_t      s_strnlen(const char* s, size_t m) { return strnlen(s, m); }
MS_SHIM int         s_strcmp(const char* a, const char* b) { return std::strcmp(a, b); }
MS_SHIM int         s_strncmp(const char* a, const char* b, size_t n) { return std::strncmp(a, b, n); }
MS_SHIM int         s_stricmp(const char* a, const char* b) { return strcasecmp(a, b); }
MS_SHIM int         s_strnicmp(const char* a, const char* b, size_t n) { return strncasecmp(a, b, n); }
MS_SHIM char*       s_strcpy(char* d, const char* s) { return std::strcpy(d, s); }
MS_SHIM char*       s_strncpy(char* d, const char* s, size_t n) { return std::strncpy(d, s, n); }
MS_SHIM char*       s_strcat(char* d, const char* s) { return std::strcat(d, s); }
MS_SHIM char*       s_strncat(char* d, const char* s, size_t n) { return std::strncat(d, s, n); }
MS_SHIM const char* s_strchr(const char* s, int c) { return std::strchr(s, c); }
MS_SHIM const char* s_strrchr(const char* s, int c) { return std::strrchr(s, c); }
MS_SHIM const char* s_strstr(const char* a, const char* b) { return std::strstr(a, b); }
MS_SHIM size_t      s_strcspn(const char* s, const char* r) { return std::strcspn(s, r); }
MS_SHIM size_t      s_strspn(const char* s, const char* a) { return std::strspn(s, a); }
MS_SHIM const char* s_strpbrk(const char* s, const char* a) { return std::strpbrk(s, a); }
MS_SHIM char*       s_strtok_s(char* s, const char* d, char** c) { return (d && c) ? strtok_r(s, d, c) : nullptr; }

MS_SHIM int s_strcpy_s(char* d, size_t m, const char* s) {
    if (!d || !s || m == 0) return 22; size_t n = std::strlen(s);
    if (n + 1 > m) { d[0] = 0; return 34; } std::memcpy(d, s, n + 1); return 0;
}
MS_SHIM int s_strncpy_s(char* d, size_t m, const char* s, size_t c) {
    if (!d || !s || m == 0) return 22; size_t sl = std::strlen(s);
    size_t n = (c == static_cast<size_t>(-1)) ? std::min(sl, m - 1) : std::min(sl, c);
    if (n + 1 > m) { d[0] = 0; return 34; } std::memcpy(d, s, n); d[n] = 0; return 0;
}
MS_SHIM int s_strcat_s(char* d, size_t m, const char* s) {
    if (!d || !s || m == 0) return 22; size_t dl = strnlen(d, m), sl = std::strlen(s);
    if (dl + sl + 1 > m) { d[0] = 0; return 34; } std::memcpy(d + dl, s, sl + 1); return 0;
}

MS_SHIM size_t s_wcslen(const uint16_t* s) { size_t n = 0; while (s && s[n]) ++n; return n; }
MS_SHIM size_t s_wcsnlen(const uint16_t* s, size_t m) { size_t n = 0; while (s && n < m && s[n]) ++n; return n; }
MS_SHIM const uint16_t* s_wcschr(const uint16_t* s, uint16_t c) { if (!s) return nullptr; for (;; ++s) { if (*s == c) return s; if (!*s) return nullptr; } }
MS_SHIM const uint16_t* s_wcsrchr(const uint16_t* s, uint16_t c) { const uint16_t* l = nullptr; if (!s) return nullptr; for (;; ++s) { if (*s == c) l = s; if (!*s) break; } return l; }
MS_SHIM int s_wcscmp(const uint16_t* a, const uint16_t* b) { while (*a && *a == *b) { ++a; ++b; } return (int)*a - (int)*b; }
MS_SHIM int s_wcsncmp(const uint16_t* a, const uint16_t* b, size_t n) {
    for (size_t i = 0; i < n; ++i) if (a[i] != b[i] || !a[i]) return (int)a[i] - (int)b[i];
    return 0;
}
MS_SHIM int s_wcsicmp(const uint16_t* a, const uint16_t* b) {
    while (*a && std::tolower(*a & 0xFF) == std::tolower(*b & 0xFF)) { ++a; ++b; }
    return std::tolower(*a & 0xFF) - std::tolower(*b & 0xFF);
}
MS_SHIM uint16_t* s_wcscpy(uint16_t* d, const uint16_t* s) { uint16_t* o = d; while ((*d++ = *s++) != 0) {} return o; }
MS_SHIM uint16_t* s_wcsncpy(uint16_t* d, const uint16_t* s, size_t n) {
    size_t i = 0; for (; i < n && s[i]; ++i) d[i] = s[i]; for (; i < n; ++i) d[i] = 0; return d;
}
MS_SHIM int s_wcscpy_s(uint16_t* d, size_t m, const uint16_t* s) {
    if (!d || !s || m == 0) return 22; size_t n = s_wcslen(s);
    if (n + 1 > m) { d[0] = 0; return 34; } std::memcpy(d, s, (n + 1) * 2); return 0;
}
MS_SHIM int s_wcsncpy_s(uint16_t* d, size_t m, const uint16_t* s, size_t c) {
    if (!d || !s || m == 0) return 22; size_t sl = s_wcslen(s);
    size_t n = (c == static_cast<size_t>(-1)) ? std::min(sl, m - 1) : std::min(sl, c);
    if (n + 1 > m) { d[0] = 0; return 34; } std::memcpy(d, s, n * 2); d[n] = 0; return 0;
}
MS_SHIM int s_wcscat_s(uint16_t* d, size_t m, const uint16_t* s) {
    if (!d || !s || m == 0) return 22; size_t dl = s_wcsnlen(d, m), sl = s_wcslen(s);
    if (dl + sl + 1 > m) { d[0] = 0; return 34; } std::memcpy(d + dl, s, (sl + 1) * 2); return 0;
}
MS_SHIM size_t s_wcscspn(const uint16_t* s, const uint16_t* r) {
    if (!s || !r) return 0; size_t i = 0;
    for (; s[i]; ++i) for (size_t j = 0; r[j]; ++j) if (s[i] == r[j]) return i;
    return i;
}
MS_SHIM size_t s_wcsspn(const uint16_t* s, const uint16_t* a) {
    if (!s || !a) return 0; size_t i = 0;
    for (; s[i]; ++i) { bool ok = false; for (size_t j = 0; a[j]; ++j) if (s[i] == a[j]) { ok = true; break; } if (!ok) break; }
    return i;
}

MS_SHIM int      s_atoi(const char* s) { return s ? std::atoi(s) : 0; }
MS_SHIM int32_t  s_atol(const char* s) { return s ? static_cast<int32_t>(std::strtol(s, nullptr, 10)) : 0; }
MS_SHIM int64_t  s_atoi64(const char* s) { return s ? std::strtoll(s, nullptr, 10) : 0; }
MS_SHIM double   s_atof(const char* s) { return s ? std::atof(s) : 0.0; }
MS_SHIM int32_t  s_strtol(const char* s, char** e, int b) { return static_cast<int32_t>(std::strtol(s, e, b)); }
MS_SHIM uint32_t s_strtoul(const char* s, char** e, int b) { return static_cast<uint32_t>(std::strtoul(s, e, b)); }
MS_SHIM int64_t  s_strtoll(const char* s, char** e, int b) { return std::strtoll(s, e, b); }
MS_SHIM uint64_t s_strtoull(const char* s, char** e, int b) { return std::strtoull(s, e, b); }
MS_SHIM double   s_strtod(const char* s, char** e) { return std::strtod(s, e); }
MS_SHIM float    s_strtof(const char* s, char** e) { return std::strtof(s, e); }
MS_SHIM int s_tolower(int c) { return std::tolower(c & 0xFF); }
MS_SHIM int s_toupper(int c) { return std::toupper(c & 0xFF); }
MS_SHIM int s_isspace(int c) { return std::isspace(c & 0xFF); }
MS_SHIM int s_isdigit(int c) { return std::isdigit(c & 0xFF); }
MS_SHIM int s_isalpha(int c) { return std::isalpha(c & 0xFF); }
MS_SHIM int s_isalnum(int c) { return std::isalnum(c & 0xFF); }
MS_SHIM int s_isxdigit(int c){ return std::isxdigit(c & 0xFF); }

using MsCmpFn = int (__attribute__((ms_abi)) *)(const void*, const void*);
static int qsort_ms_tramp(const void* a, const void* b, void* ctx) { return reinterpret_cast<MsCmpFn>(ctx)(a, b); }
MS_SHIM void s_qsort(void* base, size_t n, size_t sz, void* cmp) { if (base && n > 1 && cmp) qsort_r(base, n, sz, qsort_ms_tramp, cmp); }

MS_SHIM int64_t s_time64(int64_t* d) { int64_t now = static_cast<int64_t>(std::time(nullptr)); if (d) *d = now; return now; }
MS_SHIM int32_t s_time32(int32_t* d) { int32_t now = static_cast<int32_t>(std::time(nullptr)); if (d) *d = now; return now; }
MS_SHIM int s_localtime64_s(struct tm* o, const int64_t* t) { if (!o || !t) return 22; time_t tt = *t; return localtime_r(&tt, o) ? 0 : 22; }
MS_SHIM int s_gmtime64_s(struct tm* o, const int64_t* t) { if (!o || !t) return 22; time_t tt = *t; return gmtime_r(&tt, o) ? 0 : 22; }
MS_SHIM uint32_t s_std_Random_device() {
    uint32_t v = 0x5A17C3D9u; int fd = open("/dev/urandom", O_RDONLY);
    if (fd >= 0) { ssize_t n = read(fd, &v, sizeof(v)); (void)n; close(fd); } return v;
}

// Localization
MS_SHIM int s_MultiByteToWideChar(uint32_t, uint32_t, const char* src, int src_len, uint16_t* dst, int dst_len) {
    if (!src) return 0;
    bool inc_nul = (src_len < 0); size_t in_len = inc_nul ? std::strlen(src) : static_cast<size_t>(src_len);
    std::vector<uint16_t> out; out.reserve(in_len + 1);
    for (size_t i = 0; i < in_len; ) {
        unsigned char c = static_cast<unsigned char>(src[i]);
        if (c < 0x80) { out.push_back(c); ++i; }
        else if ((c & 0xE0) == 0xC0 && i + 1 < in_len) { out.push_back(((c & 0x1F) << 6) | (src[i+1] & 0x3F)); i += 2; }
        else if ((c & 0xF0) == 0xE0 && i + 2 < in_len) { out.push_back(((c & 0x0F) << 12) | ((src[i+1] & 0x3F) << 6) | (src[i+2] & 0x3F)); i += 3; }
        else { out.push_back(c); ++i; }
    }
    if (inc_nul) out.push_back(0);
    if (dst_len == 0 || !dst) return static_cast<int>(out.size());
    if (static_cast<size_t>(dst_len) < out.size()) { t_teb.last_error = 122; return 0; }
    std::memcpy(dst, out.data(), out.size() * 2); return static_cast<int>(out.size());
}
MS_SHIM int s_WideCharToMultiByte(uint32_t, uint32_t, const uint16_t* src, int src_len, char* dst, int dst_len, const char*, int* ud) {
    if (ud) *ud = 0; if (!src) return 0;
    bool inc_nul = (src_len < 0); size_t in_len = inc_nul ? s_wcslen(src) : static_cast<size_t>(src_len);
    std::string out; out.reserve(in_len + 1);
    for (size_t i = 0; i < in_len; ++i) {
        uint16_t c = src[i];
        if (c < 0x80) out.push_back(static_cast<char>(c));
        else if (c < 0x800) { out.push_back(0xC0 | (c >> 6)); out.push_back(0x80 | (c & 0x3F)); }
        else { out.push_back(0xE0 | (c >> 12)); out.push_back(0x80 | ((c >> 6) & 0x3F)); out.push_back(0x80 | (c & 0x3F)); }
    }
    if (inc_nul) out.push_back('\0');
    if (dst_len == 0 || !dst) return static_cast<int>(out.size());
    if (static_cast<size_t>(dst_len) < out.size()) { t_teb.last_error = 122; return 0; }
    std::memcpy(dst, out.data(), out.size()); return static_cast<int>(out.size());
}
MS_SHIM int s_GetUserDefaultLocaleName(uint16_t* b, int c) { static const uint16_t l[]={'e','n','-','U','S',0}; if (!b || c < 6) return 6; std::memcpy(b, l, sizeof(l)); return 6; }
MS_SHIM int s_GetUserDefaultGeoName(uint16_t* b, int c) { static const uint16_t g[]={'U','S',0}; if (!b || c < 3) return 3; std::memcpy(b, g, sizeof(g)); return 3; }

// Math
MS_SHIM double s_sin(double x){return std::sin(x);} MS_SHIM double s_cos(double x){return std::cos(x);} MS_SHIM double s_tan(double x){return std::tan(x);}
MS_SHIM double s_asin(double x){return std::asin(x);} MS_SHIM double s_acos(double x){return std::acos(x);} MS_SHIM double s_atan(double x){return std::atan(x);}
MS_SHIM double s_atan2(double y,double x){return std::atan2(y,x);} MS_SHIM double s_sinh(double x){return std::sinh(x);} MS_SHIM double s_cosh(double x){return std::cosh(x);}
MS_SHIM double s_tanh(double x){return std::tanh(x);} MS_SHIM double s_exp(double x){return std::exp(x);} MS_SHIM double s_exp2(double x){return std::exp2(x);}
MS_SHIM double s_log(double x){return std::log(x);} MS_SHIM double s_log10(double x){return std::log10(x);} MS_SHIM double s_log2(double x){return std::log2(x);}
MS_SHIM double s_pow(double x,double y){return std::pow(x,y);} MS_SHIM double s_sqrt(double x){return std::sqrt(x);} MS_SHIM double s_cbrt(double x){return std::cbrt(x);}
MS_SHIM double s_floor(double x){return std::floor(x);} MS_SHIM double s_ceil(double x){return std::ceil(x);} MS_SHIM double s_round(double x){return std::round(x);}
MS_SHIM double s_trunc(double x){return std::trunc(x);} MS_SHIM double s_fmod(double x,double y){return std::fmod(x,y);} MS_SHIM double s_hypot(double x,double y){return std::hypot(x,y);}
MS_SHIM double s_fma(double a,double b,double c){return std::fma(a,b,c);} MS_SHIM double s_log1p(double x){return std::log1p(x);} MS_SHIM double s_expm1(double x){return std::expm1(x);}
MS_SHIM double s_copysign(double x,double y){return std::copysign(x,y);} MS_SHIM double s_fabs(double x){return std::fabs(x);} MS_SHIM double s_ldexp(double x,int e){return std::ldexp(x,e);}
MS_SHIM double s_frexp(double x,int* e){return std::frexp(x,e);} MS_SHIM double s_modf(double x,double* i){return std::modf(x,i);}
MS_SHIM float s_sinf(float x){return std::sin(x);} MS_SHIM float s_cosf(float x){return std::cos(x);} MS_SHIM float s_tanf(float x){return std::tan(x);}
MS_SHIM float s_asinf(float x){return std::asin(x);} MS_SHIM float s_acosf(float x){return std::acos(x);} MS_SHIM float s_atanf(float x){return std::atan(x);}
MS_SHIM float s_atan2f(float y,float x){return std::atan2(y,x);} MS_SHIM float s_sinhf(float x){return std::sinh(x);} MS_SHIM float s_coshf(float x){return std::cosh(x);}
MS_SHIM float s_tanhf(float x){return std::tanh(x);} MS_SHIM float s_expf(float x){return std::exp(x);} MS_SHIM float s_exp2f(float x){return std::exp2(x);}
MS_SHIM float s_logf(float x){return std::log(x);} MS_SHIM float s_log10f(float x){return std::log10(x);} MS_SHIM float s_log2f(float x){return std::log2(x);}
MS_SHIM float s_powf(float x,float y){return std::pow(x,y);} MS_SHIM float s_sqrtf(float x){return std::sqrt(x);} MS_SHIM float s_cbrtf(float x){return std::cbrt(x);}
MS_SHIM float s_floorf(float x){return std::floor(x);} MS_SHIM float s_ceilf(float x){return std::ceil(x);} MS_SHIM float s_roundf(float x){return std::round(x);}
MS_SHIM float s_truncf(float x){return std::trunc(x);} MS_SHIM float s_fmodf(float x,float y){return std::fmod(x,y);} MS_SHIM float s_hypotf(float x,float y){return std::hypot(x,y);}
MS_SHIM float s_fmaf(float a,float b,float c){return std::fma(a,b,c);} MS_SHIM float s_log1pf(float x){return std::log1p(x);} MS_SHIM float s_expm1f(float x){return std::expm1(x);}
MS_SHIM float s_copysignf(float x,float y){return std::copysign(x,y);} MS_SHIM float s_fabsf(float x){return std::fabs(x);} MS_SHIM float s_ldexpf(float x,int e){return std::ldexp(x,e);}
MS_SHIM float s_frexpf(float x,int* e){return std::frexp(x,e);} MS_SHIM float s_modff(float x,float* i){return std::modf(x,i);}

// --- Registry / Crypto / COM / Exceptions / Loader ---
MS_SHIM int32_t s_RegOpenKeyW(void*, const uint16_t* sk, void** out) {
    if (out) *out = nullptr;
    std::fprintf(stderr, "[REG] Open(\"%s\") -> NOT_FOUND\n", utf16_to_utf8(sk).c_str()); return 2;
}
MS_SHIM int32_t s_RegOpenKeyExW(void* h, const uint16_t* sk, uint32_t, uint32_t, void** o) { return s_RegOpenKeyW(h, sk, o); }
MS_SHIM int32_t s_RegOpenKeyA(void*, const char*, void** o) { if (o) *o = nullptr; return 2; }
MS_SHIM int32_t s_RegQueryValueExW(void*, const uint16_t*, void*, void*, void*, void*) { return 2; }
MS_SHIM int32_t s_RegQueryValueExA(void*, const char*, void*, void*, void*, void*) { return 2; }
MS_SHIM int32_t s_RegCloseKey(void*) { return 0; }

MS_SHIM int32_t s_BCryptGenRandom(void*, uint8_t* buf, uint32_t len, uint32_t) {
    if (!buf || len == 0) return 0;
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd >= 0) {
        size_t done = 0;
        while (done < len) { ssize_t n = read(fd, buf + done, len - done); if (n <= 0) break; done += n; }
        close(fd);
    }
    return 0;
}
MS_SHIM int32_t s_UuidCreate(uint8_t* out) {
    if (!out) return 87; s_BCryptGenRandom(nullptr, out, 16, 0);
    out[7] = (out[7] & 0x0F) | 0x40; out[8] = (out[8] & 0x3F) | 0x80; return 0;
}
MS_SHIM int     s_MiniDumpWriteDump() { return 0; }
MS_SHIM int32_t s_CoInitializeEx(void*, uint32_t) { return 0; }
MS_SHIM void    s_CoUninitialize() {}
MS_SHIM uint32_t s_RegisterAppStateChangeNotification(void*, void*, void** r) { if (r) *r = reinterpret_cast<void*>(0x30001); return 0; }
MS_SHIM void     s_UnregisterAppStateChangeNotification(void*) {}
MS_SHIM void s_RaiseException(uint32_t code, uint32_t flags, uint32_t nargs, const uint64_t* args) {
    if (code == 0x406D1388 && nargs >= 2 && args) {
        std::fprintf(stderr, "[THREAD] %s\n", args[1] ? reinterpret_cast<const char*>(args[1]) : "(null)");
        return;
    }
    std::fprintf(stderr, "[EXC] RaiseException(0x%x, flags=0x%x)\n", code, flags);
}
MS_SHIM void  s_CxxThrowException(void* o, void* i) { std::fprintf(stderr, "[EXC] _CxxThrowException(%p, %p)\n", o, i); }
MS_SHIM void* s_SetUnhandledExceptionFilter(void*) { return nullptr; }
MS_SHIM int32_t s_UnhandledExceptionFilter(void*) { return 1; }

MS_SHIM void* s_GetModuleHandleA(const char* n) { return n ? reinterpret_cast<void*>(0x20001) : g_image_base; }
MS_SHIM void* s_GetModuleHandleW(const uint16_t* n) { return n ? reinterpret_cast<void*>(0x20001) : g_image_base; }
MS_SHIM int   s_GetModuleHandleExW(uint32_t, const uint16_t* n, void** o) { if (o) *o = n ? reinterpret_cast<void*>(0x20001) : g_image_base; return 1; }
MS_SHIM void* s_LoadLibraryExW(const uint16_t* n, void*, uint32_t) { std::fprintf(stderr, "[DLL] Load(%s)\n", utf16_to_utf8(n).c_str()); return reinterpret_cast<void*>(0x20002); }
MS_SHIM void* s_LoadLibraryW(const uint16_t* n) { std::fprintf(stderr, "[DLL] Load(%s)\n", utf16_to_utf8(n).c_str()); return reinterpret_cast<void*>(0x20002); }
MS_SHIM void* s_LoadLibraryA(const char* n) { std::fprintf(stderr, "[DLL] Load(%s)\n", n ? n : ""); return reinterpret_cast<void*>(0x20002); }
MS_SHIM void* s_LoadLibraryExA(const char* n, void*, uint32_t) { std::fprintf(stderr, "[DLL] Load(%s)\n", n ? n : ""); return reinterpret_cast<void*>(0x20002); }
MS_SHIM int   s_FreeLibrary(void*) { return 1; }
MS_SHIM void* s_GetProcAddress(void* mod, const char* proc) {
    if (!proc || reinterpret_cast<uintptr_t>(proc) < 0x10000) return nullptr;
    auto it = g_shims.find(proc);
    if (it != g_shims.end()) return it->second;
    std::fprintf(stderr, "[GetProcAddress MISS] mod=%p sym=%s\n", mod, proc);
    return nullptr;
}

// --- Scarlett GDK: xgameruntime, GameInput, DirectStorage, Audio, Bink, D3D12 ---
MS_SHIM int32_t s_InitializeApiImpl() { return 0; }
MS_SHIM int32_t s_InitializeApiImplEx(uint32_t) { return 0; }
MS_SHIM int32_t s_InitializeApiImplEx2(uint32_t opts, void*) { std::fprintf(stderr, "[XGR] InitEx2(0x%x) -> S_OK\n", opts); return 0; }
MS_SHIM void    s_UninitializeApiImpl() {}
MS_SHIM int     s_XErrorReport(int32_t hr, const char* m) { std::fprintf(stderr, "[XERROR] 0x%08x %s\n", hr, m ? m : ""); return 0; }
// Stage 54: XGR Async Sign-In (XUser), XTaskQueue, & XSystemDeviceType
struct XAsyncBlockGuest {
    void* queue;
    void* context;
    void (__attribute__((ms_abi)) *callback)(void*);
    uint8_t internal[32];
};

using XAsyncWorkFn = int32_t (__attribute__((ms_abi)) *)(void*);

struct PendingXAsync {
    XAsyncBlockGuest* async = nullptr;
    uint64_t ready_ms = 0;
    XAsyncWorkFn work = nullptr;
};

static std::mutex g_xasync_mtx;
static std::vector<PendingXAsync> g_pending_xasync;
static uint64_t g_fake_xuser_handle[16] = { 0x5855534552303031ULL, 1 };
static uint64_t g_fake_proc_tqueue[16]  = { 0x58545150524F4330ULL, 1 };

static void pump_pending_xasync() {
    std::vector<PendingXAsync> due;
    uint64_t now = wait_now_ms();
    {
        std::lock_guard<std::mutex> lk(g_xasync_mtx);
        auto it = g_pending_xasync.begin();
        while (it != g_pending_xasync.end()) {
            if (now >= it->ready_ms) {
                due.push_back(*it);
                it = g_pending_xasync.erase(it);
            } else {
                ++it;
            }
        }
    }
    uint64_t base = reinterpret_cast<uint64_t>(g_image_base);
    for (const auto& item : due) {
        auto* ab = item.async;
        if (item.work && ab) {
            uint64_t w_va = reinterpret_cast<uint64_t>(item.work);
            std::fprintf(stderr, "[XGR-ASYNC] Running XAsyncRun work RVA=0x%lx (async=%p ctx=%p)\n",
                         (w_va >= base && w_va < base + g_image_size) ? (w_va - base) : w_va,
                         static_cast<void*>(ab), ab->context);
            std::fflush(stderr);
            int32_t hr = item.work(ab);
            std::fprintf(stderr, "[XGR-ASYNC] XAsyncRun work returned hr=0x%08x\n", static_cast<uint32_t>(hr));
            std::fflush(stderr);
        }
        if (ab && ab->callback) {
            uint64_t cb_va = reinterpret_cast<uint64_t>(ab->callback);
            std::fprintf(stderr, "[XGR-ASYNC] Firing callback RVA=0x%lx (async=%p ctx=%p)\n",
                         (cb_va >= base && cb_va < base + g_image_size) ? (cb_va - base) : cb_va,
                         static_cast<void*>(ab), ab->context);
            std::fflush(stderr);
            ab->callback(ab);
            std::fprintf(stderr, "[XGR-ASYNC] Callback returned cleanly!\n");
            std::fflush(stderr);
        }
    }
}

MS_SHIM int32_t s_XUser_AddAsync_7(void*, uint32_t opts, XAsyncBlockGuest* ab) {
    uint64_t cb_va = (ab && ab->callback) ? reinterpret_cast<uint64_t>(ab->callback) : 0;
    uint64_t base  = reinterpret_cast<uint64_t>(g_image_base);
    std::fprintf(stderr, "[XGR-USER] XUserAddAsync(opts=0x%x, async=%p, ctx=%p, cb=0x%lx)\n",
                 opts, static_cast<void*>(ab), ab ? ab->context : nullptr,
                 (cb_va >= base && cb_va < base + g_image_size) ? (cb_va - base) : cb_va);
    std::fflush(stderr);
    if (ab && ab->callback) {
        std::lock_guard<std::mutex> lk(g_xasync_mtx);
        g_pending_xasync.push_back({ab, wait_now_ms() + 30});
    }
    return 0;
}

MS_SHIM int32_t s_XUser_DuplicateHandle_3(void*, void* user, void** out_user) {
    if (out_user) *out_user = user ? user : g_fake_xuser_handle;
    static std::atomic<uint64_t> c_dup{0}; if (c_dup.fetch_add(1) < 6) std::fprintf(stderr, "[XGR-USER] XUserDuplicateHandle(user=%p) -> %p\n", user, out_user ? *out_user : nullptr);
    return 0;
}

MS_SHIM void s_XUser_CloseHandle_4(void*, void*) {}

MS_SHIM int32_t s_XUser_Slot9(void*, void* user, uint64_t* out_val) {
    // Low 32 bits = 0 (XUserState::SignedIn), full 64-bit = valid non-zero XUID
    if (out_val) *out_val = 0x0009000000000000ULL;
    static std::atomic<uint64_t> c_s9{0}; if (c_s9.fetch_add(1) < 6) std::fprintf(stderr, "[XGR-USER] XUser_Slot9(user=%p, out=%p) -> 0x0009000000000000\n", user, static_cast<void*>(out_val));
    return 0;
}

MS_SHIM int32_t s_XUser_Slot11(void*, void* user, uint64_t* out_val) {
    if (out_val) *out_val = 1ULL;
    static std::atomic<uint64_t> c_s11{0}; if (c_s11.fetch_add(1) < 6) std::fprintf(stderr, "[XGR-USER] XUser_Slot11(user=%p, out=%p) -> 1\n", user, static_cast<void*>(out_val));
    return 0;
}

static bool xgr_addr_ok(uintptr_t a) {
    return a >= 0x10000ULL && msync(reinterpret_cast<void*>(a & ~0xFFFULL), 4096, MS_ASYNC) == 0;
}

MS_SHIM int32_t s_XUser_GetGamertag_3(void*, void* user, uint32_t comp, size_t buf_sz, char* buf, size_t* used) {
    static const char kTag[] = "Player1";
    size_t len = sizeof(kTag) - 1;
    if (buf && buf_sz > 0 && xgr_addr_ok(reinterpret_cast<uintptr_t>(buf))) {
        size_t copy_n = (len < buf_sz - 1) ? len : (buf_sz - 1);
        std::memcpy(buf, kTag, copy_n);
        buf[copy_n] = '\0';
        if (used && xgr_addr_ok(reinterpret_cast<uintptr_t>(used))) *used = copy_n + 1;
    } else if (used && xgr_addr_ok(reinterpret_cast<uintptr_t>(used))) {
        *used = len + 1;
    }
    static std::atomic<uint64_t> c_gt{0}; if (c_gt.fetch_add(1) < 6) std::fprintf(stderr, "[XGR-USER] XUserGetGamertag(user=%p, comp=%u, sz=%zu) -> \"%s\"\n",
                 user, comp, buf_sz, kTag);
    return 0;
}

MS_SHIM int32_t s_XGameSave_InitProviderAsync_4(void*, void* user, const char* scid, uint8_t sync_on_demand, XAsyncBlockGuest* ab) {
    const char* scid_s = (scid && xgr_addr_ok(reinterpret_cast<uintptr_t>(scid))) ? scid : "(null)";
    uint64_t cb_va = (ab && xgr_addr_ok(reinterpret_cast<uintptr_t>(ab)) && ab->callback)
                     ? reinterpret_cast<uint64_t>(ab->callback) : 0;
    uint64_t base  = reinterpret_cast<uint64_t>(g_image_base);
    uint64_t cb_rva = (cb_va >= base && cb_va < base + g_image_size) ? (cb_va - base) : cb_va;
    std::fprintf(stderr, "[XGR-SAVE] XGameSaveInitializeProviderAsync(user=%p, scid=\"%s\", sync=%u, async=%p, cb=0x%lx)\n",
                 user, scid_s, sync_on_demand, static_cast<void*>(ab), cb_rva);
    std::fflush(stderr);
    if (cb_va >= base && cb_va < base + g_image_size) {
        std::lock_guard<std::mutex> lk(g_xasync_mtx);
        g_pending_xasync.push_back({ab, wait_now_ms() + 30});
    }
    return 0;
}

static uint64_t g_fake_xgs_provider[16] = { 0x58475350524F5631ULL, 1 };
static uint64_t g_fake_tq_port[8]       = { 0x585451504F525431ULL, 1 };

MS_SHIM int32_t s_XGameSave_InitProviderResult_5(void*, XAsyncBlockGuest* ab, void** out_provider) {
    if (out_provider && xgr_addr_ok(reinterpret_cast<uintptr_t>(out_provider))) {
        *out_provider = g_fake_xgs_provider;
    }
    std::fprintf(stderr, "[XGR-SAVE] XGameSaveInitializeProviderResult(async=%p) -> provider=%p (S_OK)\n",
                 static_cast<void*>(ab), static_cast<void*>(g_fake_xgs_provider));
    std::fflush(stderr);
    return 0;
}

static uint64_t g_fake_xstore_ctx[8] = { 0x5853544F52454354ULL, 1 };

MS_SHIM int32_t s_XStore_CreateContext_3(void*, void* user, void** out_ctx) {
    if (out_ctx && xgr_addr_ok(reinterpret_cast<uintptr_t>(out_ctx))) {
        *out_ctx = g_fake_xstore_ctx;
    }
    std::fprintf(stderr, "[XGR-STORE] slot_3 CreateContext(user=%p) -> ctx=%p (S_OK)\n",
                 user, static_cast<void*>(g_fake_xstore_ctx));
    std::fflush(stderr);
    return 0;
}

MS_SHIM int32_t s_XStore_AsyncSlot_71(void*, void* ctx, void* arg2, void* arg3) {
    uint64_t base = reinterpret_cast<uint64_t>(g_image_base);
    XAsyncBlockGuest* ab = nullptr;
    uint64_t cb_rva = 0;
    for (void* cand : {arg3, arg2}) {
        auto* p = reinterpret_cast<XAsyncBlockGuest*>(cand);
        if (p && xgr_addr_ok(reinterpret_cast<uintptr_t>(p))) {
            uint64_t cb = reinterpret_cast<uint64_t>(p->callback);
            if (cb >= base && cb < base + g_image_size) {
                ab = p;
                cb_rva = cb - base;
                break;
            }
        }
    }
    std::fprintf(stderr, "[XGR-STORE] slot_71(ctx=%p, a2=%p, a3=%p) -> ab=%p cb=0x%lx (S_OK)\n",
                 ctx, arg2, arg3, static_cast<void*>(ab), cb_rva);
    std::fflush(stderr);
    if (ab) {
        std::lock_guard<std::mutex> lk(g_xasync_mtx);
        g_pending_xasync.push_back({ab, wait_now_ms() + 15});
    }
    return 0;
}

static uint64_t g_fake_xstore_license[8] = { 0x5853544F52454C49ULL, 1 };

MS_SHIM int32_t s_XStore_AcquireLicenseResult_72(void*, void* async_block, void** out_license) {
    if (out_license && xgr_addr_ok(reinterpret_cast<uintptr_t>(out_license))) {
        *out_license = g_fake_xstore_license;
    }
    std::fprintf(stderr, "[XGR-STORE] slot_72 AcquireLicenseResult(ab=%p) -> lic=%p (S_OK)\n",
                 async_block, static_cast<void*>(g_fake_xstore_license));
    std::fflush(stderr);
    return 0;
}

MS_SHIM uint8_t s_XStore_IsLicenseValid_22(void*, void* license) {
    std::fprintf(stderr, "[XGR-STORE] slot_22 IsLicenseValid(lic=%p) -> 1 (VALID)\n", license);
    std::fflush(stderr);
    return 1;
}

static uint64_t g_fake_xgs_container[8] = { 0x584753434F4E5431ULL, 1 };
static uint64_t g_fake_xgs_update[8]    = { 0x5847535550445431ULL, 1 };

MS_SHIM int32_t s_XGameSave_CreateContainer_16(void*, void* provider, const char* name, void** out_container) {
    const char* ns = (name && xgr_addr_ok(reinterpret_cast<uintptr_t>(name))) ? name : "(null)";
    if (out_container && xgr_addr_ok(reinterpret_cast<uintptr_t>(out_container))) {
        *out_container = g_fake_xgs_container;
    }
    std::fprintf(stderr, "[XGR-SAVE] slot_16 CreateContainer(prov=%p, name=\"%s\") -> %p (S_OK)\n",
                 provider, ns, static_cast<void*>(g_fake_xgs_container));
    std::fflush(stderr);
    return 0;
}

MS_SHIM int32_t s_XGameSave_CreateUpdate_23(void*, void* container, const char* display_name, void** out_update) {
    const char* ns = (display_name && xgr_addr_ok(reinterpret_cast<uintptr_t>(display_name))) ? display_name : "(null)";
    if (out_update && xgr_addr_ok(reinterpret_cast<uintptr_t>(out_update))) {
        *out_update = g_fake_xgs_update;
    }
    std::fprintf(stderr, "[XGR-SAVE] slot_23 CreateUpdate(cont=%p, name=\"%s\") -> %p (S_OK)\n",
                 container, ns, static_cast<void*>(g_fake_xgs_update));
    std::fflush(stderr);
    return 0;
}

MS_SHIM int32_t s_XGameSave_SubmitUpdate_28(void*, void* update, XAsyncBlockGuest* ab) {
    uint64_t base = reinterpret_cast<uint64_t>(g_image_base);
    uint64_t cb_va = (ab && xgr_addr_ok(reinterpret_cast<uintptr_t>(ab)) && ab->callback)
                     ? reinterpret_cast<uint64_t>(ab->callback) : 0;
    uint64_t cb_rva = (cb_va >= base && cb_va < base + g_image_size) ? (cb_va - base) : cb_va;
    std::fprintf(stderr, "[XGR-SAVE] slot_28 SubmitUpdate(upd=%p, ab=%p, cb=0x%lx) -> S_OK\n",
                 update, static_cast<void*>(ab), cb_rva);
    std::fflush(stderr);
    if (cb_va >= base && cb_va < base + g_image_size) {
        std::lock_guard<std::mutex> lk(g_xasync_mtx);
        g_pending_xasync.push_back({ab, wait_now_ms() + 15});
    }
    return 0;
}

MS_SHIM int32_t s_XTaskQueue_CreateComposite_13(void*, void*, void*, void** out_q) {
    auto* q = new uint64_t[8]{ 0x585451434F4D5021ULL, 1, 0, 0 };
    if (out_q && xgr_addr_ok(reinterpret_cast<uintptr_t>(out_q))) *out_q = q;
    return 0;
}

MS_SHIM int32_t s_XTaskQueue_GetPort_14(void*, void*, uint32_t, void** out_port) {
    if (out_port && xgr_addr_ok(reinterpret_cast<uintptr_t>(out_port))) *out_port = g_fake_tq_port;
    return 0;
}

MS_SHIM void s_XTaskQueue_CloseHandle_17(void*, void*) {}

MS_SHIM int32_t s_XUser_AddResult_8(void*, XAsyncBlockGuest* ab, void** out_user) {
    if (out_user) *out_user = g_fake_xuser_handle;
    std::fprintf(stderr, "[XGR-USER] XUserAddResult(async=%p) -> user=%p (S_OK)\n",
                 static_cast<void*>(ab), static_cast<void*>(g_fake_xuser_handle));
    std::fflush(stderr);
    return 0;
}

MS_SHIM int32_t s_XAsync_Run_6(void*, XAsyncBlockGuest* ab, XAsyncWorkFn work) {
    uint64_t base  = reinterpret_cast<uint64_t>(g_image_base);
    uint64_t w_va  = reinterpret_cast<uint64_t>(work);
    uint64_t cb_va = (ab && xgr_addr_ok(reinterpret_cast<uintptr_t>(ab)) && ab->callback)
                     ? reinterpret_cast<uint64_t>(ab->callback) : 0;
    std::fprintf(stderr, "[XGR-ASYNC] XAsyncRun(async=%p, ctx=%p, work=0x%lx, cb=0x%lx)\n",
                 static_cast<void*>(ab),
                 (ab && xgr_addr_ok(reinterpret_cast<uintptr_t>(ab))) ? ab->context : nullptr,
                 (w_va >= base && w_va < base + g_image_size) ? (w_va - base) : w_va,
                 (cb_va >= base && cb_va < base + g_image_size) ? (cb_va - base) : cb_va);
    std::fflush(stderr);
    if (ab && xgr_addr_ok(reinterpret_cast<uintptr_t>(ab))) {
        std::lock_guard<std::mutex> lk(g_xasync_mtx);
        g_pending_xasync.push_back({ab, wait_now_ms() + 20, work});
    }
    return 0;
}

MS_SHIM int32_t s_XUser_CheckPrivilege_20(void*, void* user, uint32_t opts, uint32_t priv, uint8_t* has_priv, uint32_t* reason) {
    if (has_priv && xgr_addr_ok(reinterpret_cast<uintptr_t>(has_priv))) *has_priv = 1;
    if (reason   && xgr_addr_ok(reinterpret_cast<uintptr_t>(reason)))   *reason   = 0;
    static std::atomic<uint64_t> c_priv{0};
    if (c_priv.fetch_add(1) < 8) {
        std::fprintf(stderr, "[XGR-USER] XUserCheckPrivilege(user=%p, opts=0x%x, priv=0x%x) -> ALLOW\n", user, opts, priv);
    }
    return 0;
}

MS_SHIM int32_t s_CoCreateGuid(uint8_t* out) {
    return s_UuidCreate(out);
}

MS_SHIM int s_StringFromGUID2(const Guid* g, uint16_t* dst, int cch_max) {
    if (!g || !dst || cch_max < 39) return 0;
    std::string s = format_guid(g);
    if (s.size() + 1 > static_cast<size_t>(cch_max)) return 0;
    for (size_t i = 0; i < s.size(); ++i) dst[i] = static_cast<uint16_t>(s[i]);
    dst[s.size()] = 0;
    return static_cast<int>(s.size() + 1);
}

MS_SHIM int32_t s_XTaskQueue_Create_12(void*, uint32_t work, uint32_t comp, void** out_q) {
    auto* q = new uint64_t[8]{ 0x5854515545554521ULL, work, comp, 0 };
    if (out_q) *out_q = q;
    std::fprintf(stderr, "[XGR-TQ] XTaskQueueCreate(work=%u, comp=%u) -> %p\n", work, comp, static_cast<void*>(q));
    return 0;
}

MS_SHIM uint8_t s_XTaskQueue_GetCurrentProcess_25(void*, void** out_q) {
    if (out_q) *out_q = g_fake_proc_tqueue;
    std::fprintf(stderr, "[XGR-TQ] XTaskQueueGetCurrentProcessTaskQueue -> %p (true)\n", static_cast<void*>(g_fake_proc_tqueue));
    return 1;
}

MS_SHIM int32_t s_XSystem_GetDeviceType_15(void*, uint32_t* out_type) {
    if (out_type) *out_type = 4; // XSystemDeviceType::XboxScarlettAnaconda (Series X)
    return 0;
}

static TracedComObj* make_custom_xgr(const std::string& tag) {
    static std::mutex mtx;
    static std::unordered_map<std::string, void**> custom_vtbls;
    std::lock_guard<std::mutex> lk(mtx);
    auto it = custom_vtbls.find(tag);
    if (it == custom_vtbls.end()) {
        void** base_vt = get_shared_vtbl(tag, 128);
        void** vt = new void*[128];
        std::memcpy(vt, base_vt, 128 * sizeof(void*));
        if (tag == "XGR:01acd177") {
            vt[3]  = reinterpret_cast<void*>(s_XUser_DuplicateHandle_3);
            vt[4]  = reinterpret_cast<void*>(s_XUser_CloseHandle_4);
            vt[7]  = reinterpret_cast<void*>(s_XUser_AddAsync_7);
            vt[8]  = reinterpret_cast<void*>(s_XUser_AddResult_8);
            vt[9]  = reinterpret_cast<void*>(s_XUser_Slot9);
            vt[11] = reinterpret_cast<void*>(s_XUser_Slot11);
            vt[20] = reinterpret_cast<void*>(s_XUser_CheckPrivilege_20);
        } else if (tag.rfind("XGR:01acd177:", 0) == 0) {
            vt[3]  = reinterpret_cast<void*>(s_XUser_GetGamertag_3);
        } else if (tag == "XGR:073b7dcb") {
            vt[6]  = reinterpret_cast<void*>(s_XAsync_Run_6);
            vt[12] = reinterpret_cast<void*>(s_XTaskQueue_Create_12);
            vt[13] = reinterpret_cast<void*>(s_XTaskQueue_CreateComposite_13);
            vt[14] = reinterpret_cast<void*>(s_XTaskQueue_GetPort_14);
            vt[17] = reinterpret_cast<void*>(s_XTaskQueue_CloseHandle_17);
            vt[25] = reinterpret_cast<void*>(s_XTaskQueue_GetCurrentProcess_25);
        } else if (tag.rfind("XGR:37e56907", 0) == 0) {
            vt[15] = reinterpret_cast<void*>(s_XSystem_GetDeviceType_15);
        } else if (tag.rfind("XGR:704c3f58", 0) == 0) {
            vt[4]  = reinterpret_cast<void*>(s_XGameSave_InitProviderAsync_4);
            vt[5]  = reinterpret_cast<void*>(s_XGameSave_InitProviderResult_5);
            vt[16] = reinterpret_cast<void*>(s_XGameSave_CreateContainer_16);
            vt[23] = reinterpret_cast<void*>(s_XGameSave_CreateUpdate_23);
            vt[28] = reinterpret_cast<void*>(s_XGameSave_SubmitUpdate_28);
        } else if (tag.rfind("XGR:0dd112ac", 0) == 0) {
            vt[3]  = reinterpret_cast<void*>(s_XStore_CreateContext_3);
            vt[22] = reinterpret_cast<void*>(s_XStore_IsLicenseValid_22);
            vt[71] = reinterpret_cast<void*>(s_XStore_AsyncSlot_71);
            vt[72] = reinterpret_cast<void*>(s_XStore_AcquireLicenseResult_72);
        }
        custom_vtbls[tag] = vt;
        return new TracedComObj{vt, tag};
    }
    return new TracedComObj{it->second, tag};
}

MS_SHIM int32_t s_QueryApiImpl(const Guid* p, const Guid* iid, void** out) {
    std::string ps = format_guid(p);
    bool same = (!p || !iid || std::memcmp(p, iid, 16) == 0);
    std::string tag = same ? ("XGR:" + ps.substr(1, 8))
                           : ("XGR:" + ps.substr(1, 8) + ":" + format_guid(iid).substr(1, 8));
    if (out) {
        if (tag == "XGR:01acd177" || tag.rfind("XGR:01acd177:", 0) == 0 ||
            tag == "XGR:073b7dcb" || tag.rfind("XGR:37e56907", 0) == 0 ||
            tag.rfind("XGR:704c3f58", 0) == 0 ||
            tag.rfind("XGR:0dd112ac", 0) == 0) {
            *out = make_custom_xgr(tag);
        } else {
            *out = make_traced_com(tag, 128);
        }
    }
    return 0;
}

// Stage 69: Virtual IGameInput / IGameInputDevice / IGameInputReading (SDL2 -> Xbox Gamepad & Keyboard)
struct VirtualGameInputDeviceInfo {
    uint32_t infoSize;
    uint16_t vendorId;
    uint16_t productId;
    uint16_t revisionNumber;
    uint8_t  interfaceNumber;
    uint8_t  collectionNumber;
    uint16_t usagePage;
    uint16_t usageId;
    uint16_t hwVer[4];
    uint16_t fwVer[4];
    uint8_t  deviceId[32];      // +0x20
    uint8_t  deviceRootId[32];  // +0x40
    uint32_t deviceFamily;      // +0x60 (4 = XboxOne/Scarlett)
    uint32_t capabilities;      // +0x64
    uint32_t supportedInput;    // +0x68
    uint32_t supportedRumble;   // +0x6c
    uint8_t  pad[0x190];
};
static_assert(offsetof(VirtualGameInputDeviceInfo, deviceId) == 0x20, "deviceId offset mismatch");

struct VirtualGamepadState {
    uint32_t buttons;
    float leftTrigger, rightTrigger;
    float leftThumbstickX, leftThumbstickY;
    float rightThumbstickX, rightThumbstickY;
};

struct VirtualUiNavState {
    uint32_t buttons;
};

struct VirtualKeyState {
    uint32_t scanCode;
    uint32_t codePoint;
    uint8_t  virtualKey;
    uint8_t  isDeadKey;
    uint8_t  pad[2];
};

struct VirtualReadingSnap {
    void*    com_obj = nullptr;
    void*    device = nullptr;
    uint32_t kind = 0x40000;
    uint32_t buttons = 0;
    uint8_t  vk = 0;
    uint64_t seq = 1;
    uint64_t ts_us = 1;
};

static VirtualGameInputDeviceInfo g_gi_pad_info{};
static VirtualGameInputDeviceInfo g_gi_kbd_info{};
static void* g_gi_pad_dev = nullptr;
static void* g_gi_kbd_dev = nullptr;
static void* g_gi_instance = nullptr;
static std::mutex g_gi_mtx;
static constexpr size_t kGiReadingPool = 64;
static VirtualReadingSnap g_gi_readings[kGiReadingPool];
static size_t g_gi_reading_next = 0;
static std::atomic<uint64_t> g_gi_cb_token{1};

static uint64_t gi_now_us() {
    using namespace std::chrono;
    return static_cast<uint64_t>(duration_cast<microseconds>(steady_clock::now().time_since_epoch()).count());
}

static VirtualReadingSnap* gi_find_reading(void* self) {
    for (size_t i = 0; i < kGiReadingPool; ++i) {
        if (g_gi_readings[i].com_obj == self) return &g_gi_readings[i];
    }
    return &g_gi_readings[0];
}

MS_SHIM uint32_t s_GI_AddRefKeep(void*) { return 1; }
MS_SHIM uint32_t s_GI_ReleaseKeep(void*) { return 1; }

// IGameInputDevice methods
MS_SHIM const void* s_GIDev_GetDeviceInfo(void* self) {
    return (self == g_gi_kbd_dev) ? static_cast<const void*>(&g_gi_kbd_info)
                                  : static_cast<const void*>(&g_gi_pad_info);
}
MS_SHIM uint32_t s_GIDev_GetDeviceStatus(void*) { return 1; } // GameInputDeviceConnected
MS_SHIM void     s_GIDev_SetRumbleState(void*, const void*) {}

// IGameInputReading methods
MS_SHIM uint32_t s_GIRead_GetInputKind(void* self) { return gi_find_reading(self)->kind; }
MS_SHIM uint64_t s_GIRead_GetSequenceNumber(void* self, uint32_t) { return gi_find_reading(self)->seq; }
MS_SHIM uint64_t s_GIRead_GetTimestamp(void* self) { return gi_find_reading(self)->ts_us; }
MS_SHIM void     s_GIRead_GetDevice(void* self, void** out_dev) {
    if (out_dev) *out_dev = gi_find_reading(self)->device;
}
MS_SHIM uint32_t s_GIRead_GetKeyCount(void* self) {
    auto* r = gi_find_reading(self);
    return (r->vk != 0) ? 1u : 0u;
}
MS_SHIM uint32_t s_GIRead_GetKeyState(void* self, uint32_t count, VirtualKeyState* arr) {
    auto* r = gi_find_reading(self);
    if (!arr || count == 0 || r->vk == 0) return 0;
    arr[0] = { r->vk, r->vk, r->vk, 0, {0, 0} };
    return 1;
}
MS_SHIM uint8_t  s_GIRead_GetGamepadState(void* self, VirtualGamepadState* st) {
    static std::atomic<uint32_t> log_n{0};
    auto* r = gi_find_reading(self);
    if (!st || !(r->kind & 0x40000)) return 0;
    std::memset(st, 0, sizeof(*st));
    st->buttons = r->buttons;
    uint32_t n = log_n.fetch_add(1);
    if (n < 3 || r->buttons != 0) {
        static std::atomic<uint32_t> nz_n{0};
        if (n < 3 || nz_n.fetch_add(1) < 12) {
            std::fprintf(stderr, "[GAMEINPUT-POLL] GetGamepadState buttons=0x%04x seq=%lu\n",
                         st->buttons, static_cast<unsigned long>(r->seq));
            std::fflush(stderr);
        }
    }
    return 1;
}
MS_SHIM uint8_t  s_GIRead_GetUiNavState(void* self, VirtualUiNavState* st) {
    auto* r = gi_find_reading(self);
    if (!st) return 0;
    uint32_t b = r->buttons;
    uint32_t u = 0;
    if (b & 0x0001) u |= 0x01; // Menu
    if (b & 0x0002) u |= 0x02; // View
    if (b & 0x0004) u |= 0x04; // Accept (A)
    if (b & 0x0008) u |= 0x08; // Cancel (B)
    if (b & 0x0040) u |= 0x10; // Up
    if (b & 0x0080) u |= 0x20; // Down
    if (b & 0x0100) u |= 0x40; // Left
    if (b & 0x0200) u |= 0x80; // Right
    st->buttons = u;
    return 1;
}

static void gi_init_objects() {
    if (g_gi_pad_dev) return;
    std::memset(&g_gi_pad_info, 0, sizeof(g_gi_pad_info));
    g_gi_pad_info.infoSize = sizeof(g_gi_pad_info);
    g_gi_pad_info.vendorId = 0x045E;
    g_gi_pad_info.productId = 0x0B12;
    g_gi_pad_info.deviceFamily = 4;
    g_gi_pad_info.supportedInput = 0x40000 | 0x00000800; // Gamepad + UiNavigation
    for (int i = 0; i < 32; ++i) g_gi_pad_info.deviceId[i] = static_cast<uint8_t>(0xA1 + i);
    std::memcpy(g_gi_pad_info.deviceRootId, g_gi_pad_info.deviceId, 32);

    std::memset(&g_gi_kbd_info, 0, sizeof(g_gi_kbd_info));
    g_gi_kbd_info.infoSize = sizeof(g_gi_kbd_info);
    g_gi_kbd_info.vendorId = 0x045E;
    g_gi_kbd_info.productId = 0x0001;
    g_gi_kbd_info.deviceFamily = 1;
    g_gi_kbd_info.supportedInput = 0x10; // Keyboard
    for (int i = 0; i < 32; ++i) g_gi_kbd_info.deviceId[i] = static_cast<uint8_t>(0xB1 + i);
    std::memcpy(g_gi_kbd_info.deviceRootId, g_gi_kbd_info.deviceId, 32);

    static void* dev_vtbl[32];
    g_gi_pad_dev = make_traced_com("IGameInputDevice_Pad", 32);
    g_gi_kbd_dev = make_traced_com("IGameInputDevice_Kbd", 32);
    std::memcpy(dev_vtbl, *reinterpret_cast<void***>(g_gi_pad_dev), sizeof(dev_vtbl));
    dev_vtbl[1]  = reinterpret_cast<void*>(s_GI_AddRefKeep);
    dev_vtbl[2]  = reinterpret_cast<void*>(s_GI_ReleaseKeep);
    dev_vtbl[3]  = reinterpret_cast<void*>(s_GIDev_GetDeviceInfo);
    dev_vtbl[4]  = reinterpret_cast<void*>(s_GIDev_GetDeviceStatus);
    dev_vtbl[10] = reinterpret_cast<void*>(s_GIDev_SetRumbleState);
    *reinterpret_cast<void***>(g_gi_pad_dev) = dev_vtbl;
    *reinterpret_cast<void***>(g_gi_kbd_dev) = dev_vtbl;

    static void* read_vtbl[32];
    for (size_t i = 0; i < kGiReadingPool; ++i) {
        g_gi_readings[i].com_obj = make_traced_com("IGameInputReading", 32);
        if (i == 0) {
            std::memcpy(read_vtbl, *reinterpret_cast<void***>(g_gi_readings[0].com_obj), sizeof(read_vtbl));
            read_vtbl[1]  = reinterpret_cast<void*>(s_GI_AddRefKeep);
            read_vtbl[2]  = reinterpret_cast<void*>(s_GI_ReleaseKeep);
            read_vtbl[3]  = reinterpret_cast<void*>(s_GIRead_GetInputKind);
            read_vtbl[4]  = reinterpret_cast<void*>(s_GIRead_GetSequenceNumber);
            read_vtbl[5]  = reinterpret_cast<void*>(s_GIRead_GetTimestamp);
            read_vtbl[6]  = reinterpret_cast<void*>(s_GIRead_GetDevice);
            read_vtbl[14] = reinterpret_cast<void*>(s_GIRead_GetKeyCount);
            read_vtbl[15] = reinterpret_cast<void*>(s_GIRead_GetKeyState);
            read_vtbl[22] = reinterpret_cast<void*>(s_GIRead_GetGamepadState);
            read_vtbl[24] = reinterpret_cast<void*>(s_GIRead_GetUiNavState);
        }
        *reinterpret_cast<void***>(g_gi_readings[i].com_obj) = read_vtbl;
    }
}

static void* gi_alloc_reading(uint32_t kind, void* device) {
    std::lock_guard<std::mutex> lk(g_gi_mtx);
    auto& r = g_gi_readings[g_gi_reading_next % kGiReadingPool];
    ++g_gi_reading_next;
    bool is_kbd = (device == g_gi_kbd_dev) || ((kind & 0x10) && !(kind & 0x40000));
    r.device  = is_kbd ? g_gi_kbd_dev : g_gi_pad_dev;
    r.kind    = is_kbd ? 0x10u : 0x40000u;
    r.buttons = g_virtual_pad_buttons.load(std::memory_order_acquire);
    r.vk      = g_virtual_kbd_vk.load(std::memory_order_acquire);
    r.seq     = g_virtual_pad_seq.load(std::memory_order_acquire);
    r.ts_us   = gi_now_us();
    return r.com_obj;
}

// IGameInput methods
MS_SHIM uint64_t s_GI_GetCurrentTimestamp(void*) { return gi_now_us(); }

MS_SHIM int32_t s_GI_GetCurrentReading(void*, uint32_t inputKind, void* device, void** out_reading) {
    static std::atomic<uint32_t> n{0};
    if (!out_reading) return static_cast<int32_t>(0x80070057u);
    *out_reading = gi_alloc_reading(inputKind, device);
    if (n.fetch_add(1) < 6) {
        std::fprintf(stderr, "[GAMEINPUT] GetCurrentReading(kind=0x%x, dev=%p) -> %p\n",
                     inputKind, device, *out_reading);
        std::fflush(stderr);
    }
    return 0;
}

MS_SHIM int32_t s_GI_GetNextReading(void*, void* ref_reading, uint32_t inputKind, void* device, void** out_reading) {
    if (!out_reading) return static_cast<int32_t>(0x80070057u);
    uint64_t cur_seq = g_virtual_pad_seq.load(std::memory_order_acquire);
    uint64_t ref_seq = ref_reading ? gi_find_reading(ref_reading)->seq : 0;
    if (ref_reading && ref_seq >= cur_seq) {
        *out_reading = nullptr;
        return static_cast<int32_t>(0x838A0005u); // GAMEINPUT_E_READING_NOT_FOUND
    }
    *out_reading = gi_alloc_reading(inputKind, device);
    return 0;
}

MS_SHIM int32_t s_GI_GetPreviousReading(void*, void*, uint32_t, void*, void** out_reading) {
    if (out_reading) *out_reading = nullptr;
    return static_cast<int32_t>(0x838A0005u);
}

using GIDevCallbackFn = void (__attribute__((ms_abi)) *)(uint64_t token, void* ctx, void* dev, uint64_t ts, uint32_t curStatus, uint32_t prevStatus);

MS_SHIM int32_t s_GI_RegisterDeviceCallback(void*, void* device, uint32_t inputKind, uint32_t statusFilter,
                                            uint32_t enumKind, void* context, void* cb_fn, uint64_t* out_token) {
    uint64_t tok = g_gi_cb_token.fetch_add(1);
    if (out_token) *out_token = tok;
    std::fprintf(stderr, "[GAMEINPUT-REG] RegisterDeviceCallback(kind=0x%x status=0x%x enum=%u ctx=%p cb=%p) -> tok=%lu\n",
                 inputKind, statusFilter, enumKind, context, cb_fn, static_cast<unsigned long>(tok));
    std::fflush(stderr);
    if (cb_fn && (statusFilter & 1)) {
        auto fn = reinterpret_cast<GIDevCallbackFn>(cb_fn);
        if ((inputKind & 0x40000) && (!device || device == g_gi_pad_dev)) {
            std::fprintf(stderr, "[GAMEINPUT-CB] Firing Gamepad connected callback -> dev=%p\n", g_gi_pad_dev);
            std::fflush(stderr);
            fn(tok, context, g_gi_pad_dev, gi_now_us(), 1u, 0u);
            std::fprintf(stderr, "[GAMEINPUT-CB] Gamepad callback returned cleanly!\n");
            std::fflush(stderr);
        }
        if ((inputKind & 0x10) && (!device || device == g_gi_kbd_dev)) {
            std::fprintf(stderr, "[GAMEINPUT-CB] Firing Keyboard connected callback -> dev=%p\n", g_gi_kbd_dev);
            std::fflush(stderr);
            fn(tok, context, g_gi_kbd_dev, gi_now_us(), 1u, 0u);
            std::fprintf(stderr, "[GAMEINPUT-CB] Keyboard callback returned cleanly!\n");
            std::fflush(stderr);
        }
    }
    return 0;
}

MS_SHIM uint8_t s_GI_UnregisterCallback(void*, uint64_t, uint64_t) { return 1; }

MS_SHIM int32_t s_GI_FindDeviceFromId(void*, const void* id_ptr, void** out_dev) {
    if (!out_dev) return static_cast<int32_t>(0x80070057u);
    if (id_ptr && std::memcmp(id_ptr, g_gi_pad_info.deviceId, 32) == 0) {
        *out_dev = g_gi_pad_dev;
        return 0;
    }
    if (id_ptr && std::memcmp(id_ptr, g_gi_kbd_info.deviceId, 32) == 0) {
        *out_dev = g_gi_kbd_dev;
        return 0;
    }
    *out_dev = nullptr;
    return static_cast<int32_t>(0x838A0001u);
}

MS_SHIM int32_t s_GameInputCreate(void** out) {
    gi_init_objects();
    if (!g_gi_instance) {
        g_gi_instance = make_traced_com("IGameInput", 64);
        static void* gi_vtbl[64];
        std::memcpy(gi_vtbl, *reinterpret_cast<void***>(g_gi_instance), sizeof(gi_vtbl));
        gi_vtbl[1]  = reinterpret_cast<void*>(s_GI_AddRefKeep);
        gi_vtbl[2]  = reinterpret_cast<void*>(s_GI_ReleaseKeep);
        gi_vtbl[3]  = reinterpret_cast<void*>(s_GI_GetCurrentTimestamp);
        gi_vtbl[4]  = reinterpret_cast<void*>(s_GI_GetCurrentReading);
        gi_vtbl[5]  = reinterpret_cast<void*>(s_GI_GetNextReading);
        gi_vtbl[6]  = reinterpret_cast<void*>(s_GI_GetPreviousReading);
        gi_vtbl[9]  = reinterpret_cast<void*>(s_GI_RegisterDeviceCallback);
        gi_vtbl[13] = reinterpret_cast<void*>(s_GI_UnregisterCallback);
        gi_vtbl[16] = reinterpret_cast<void*>(s_GI_FindDeviceFromId);
        *reinterpret_cast<void***>(g_gi_instance) = gi_vtbl;
    }
    std::fprintf(stderr, "[SCARLETT] GameInputCreate -> Virtual IGameInput (%p, pad=%p, kbd=%p)\n",
                 g_gi_instance, g_gi_pad_dev, g_gi_kbd_dev);
    std::fflush(stderr);
    if (out) *out = g_gi_instance;
    return 0;
}

// DirectStorage (Stage 19: File/Memory reads + ZLIB/Deflate + StatusArray + Fence)
MS_SHIM int32_t s_D3D12Fence_Signal(void* self, uint64_t val);

struct DSFileRecord {
    fs::path path;
    uint64_t size = 0;
    int fd = -1;
};

struct DSStatusArrayState {
    std::mutex mtx;
    std::vector<uint8_t> completed;
    std::vector<int32_t> hr;
};

struct DStorageRequestX {
    uint64_t options;     // +0x00: bits 0..7 = compression (0=none, 1=zlib/deflate), bit 22 (0x400000) = memory src
    void*    dest;        // +0x08
    uint64_t dest_pad;    // +0x10
    uint32_t dest_size;   // +0x18
    uint32_t pad1c;       // +0x1c
    void*    source;      // +0x20: IDStorageFileX* (file) or const void* (memory)
    uint64_t file_offset; // +0x28
    uint32_t source_size; // +0x30
    uint32_t pad34;       // +0x34
};
static_assert(sizeof(DStorageRequestX) == 0x38, "DStorageRequestX layout mismatch");

struct DSQueueOp {
    enum class Kind : uint8_t { Request, Status, Signal } kind;
    DStorageRequestX req{};
    void* target = nullptr;
    uint64_t val_or_idx = 0;
};

struct DSQueueState {
    std::mutex mtx;
    std::recursive_mutex exec_mtx;
    std::vector<DSQueueOp> ops;
};

static std::mutex g_ds_mtx;
static std::unordered_map<void*, DSFileRecord> g_ds_files;
static std::unordered_map<void*, DSStatusArrayState*> g_ds_status;
static std::unordered_map<void*, DSQueueState*> g_ds_queues;
static std::atomic<uint64_t> g_ds_req_count{0};
static std::atomic<uint64_t> g_ds_submit_count{0};

static void* ds_safe_write_guest(void* dst_ptr, const void* src_ptr, size_t n) {
    if (!dst_ptr || !src_ptr || n == 0) return dst_ptr;
    pid_t pid = getpid();
    struct iovec liov{const_cast<void*>(src_ptr), n};
    struct iovec riov{dst_ptr, n};
    if (process_vm_writev(pid, &liov, 1, &riov, 1, 0) == static_cast<ssize_t>(n)) {
        return dst_ptr;
    }
    // Slow path: page-by-page copy with 64KB streaming page auto-commit for 0x24..0x2c VA range
    const auto* s = reinterpret_cast<const uint8_t*>(src_ptr);
    auto d_va = reinterpret_cast<uintptr_t>(dst_ptr);
    size_t done = 0;
    while (done < n) {
        uintptr_t cur = d_va + done;
        size_t chunk = std::min<size_t>(n - done, 0x1000u - (cur & 0xFFFu));
        struct iovec li{const_cast<uint8_t*>(s + done), chunk};
        struct iovec ri{reinterpret_cast<void*>(cur), chunk};
        if (process_vm_writev(pid, &li, 1, &ri, 1, 0) != static_cast<ssize_t>(chunk)) {
            if (cur >= 0x2000000000ULL && cur < 0x2c00000000ULL) {
                uintptr_t pg64 = cur & ~0xFFFFULL;
                void* mp = (mprotect(reinterpret_cast<void*>(pg64), 0x10000, PROT_READ | PROT_WRITE) == 0)
                               ? reinterpret_cast<void*>(pg64)
                               : mmap(reinterpret_cast<void*>(pg64), 0x10000, PROT_READ | PROT_WRITE,
                                      MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
                static std::atomic<uint64_t> s_ds_heals{0};
                uint64_t hn = s_ds_heals.fetch_add(1) + 1;
                if (hn <= 16 || (hn % 200) == 0) {
                    std::fprintf(stderr, "[DS-HEAL #%lu] committed 64KB streaming page 0x%lx (dst=0x%lx len=0x%zx ok=%d)\n",
                                 hn, static_cast<unsigned long>(pg64), static_cast<unsigned long>(cur), n, mp != MAP_FAILED ? 1 : 0);
                    std::fflush(stderr);
                }
                if (mp != MAP_FAILED) {
                    (void)process_vm_writev(pid, &li, 1, &ri, 1, 0);
                }
            } else {
                static std::atomic<uint64_t> s_ds_skips{0};
                uint64_t sn = s_ds_skips.fetch_add(1) + 1;
                if (sn <= 12 || (sn % 200) == 0) {
                    std::fprintf(stderr, "[DS-SKIP #%lu] unmapped dst=0x%lx chunk=0x%zx\n",
                                 sn, static_cast<unsigned long>(cur), chunk);
                    std::fflush(stderr);
                }
            }
        }
        done += chunk;
    }
    return dst_ptr;
}

static bool ds_inflate_buffer_raw(const uint8_t* src, uint32_t src_sz, uint8_t* dst, uint32_t dst_sz, int* out_rc) {
    // Xbox DirectStorage ZLIB is raw deflate (-MAX_WBITS); fallback to zlib-wrapped (+MAX_WBITS)
    for (int wbits : {-MAX_WBITS, MAX_WBITS}) {
        z_stream zs{};
        zs.next_in = const_cast<Bytef*>(src);
        zs.avail_in = src_sz;
        zs.next_out = dst;
        zs.avail_out = dst_sz;
        int rc = inflateInit2(&zs, wbits);
        if (rc != Z_OK) { *out_rc = rc; continue; }
        rc = inflate(&zs, Z_FINISH);
        inflateEnd(&zs);
        *out_rc = rc;
        if (rc == Z_STREAM_END || ((rc == Z_OK || rc == Z_BUF_ERROR) && dst_sz > 0 && zs.avail_out == 0)) return true;
    }
    return false;
}

static bool ds_inflate_buffer(const uint8_t* src, uint32_t src_sz, uint8_t* dst, uint32_t dst_sz, int* out_rc) {
    if (!dst || dst_sz == 0) return ds_inflate_buffer_raw(src, src_sz, dst, dst_sz, out_rc);
    std::vector<uint8_t> tmp(dst_sz, 0);
    bool ok = ds_inflate_buffer_raw(src, src_sz, tmp.data(), dst_sz, out_rc);
    ds_safe_write_guest(dst, tmp.data(), dst_sz);
    return ok;
}

static std::atomic<uint64_t> g_ds_phys_writes{0};
static bool ds_write_phys_pages(const uint64_t* pfns, uint32_t first_off,
                                const uint8_t* data, size_t len, uint64_t seq) {
    if (!pfns || len == 0) return true;
    uint64_t pseq = g_ds_phys_writes.fetch_add(1) + 1;
    if (pseq <= 12) {
        std::fprintf(stderr, "[DSTORAGE-PHYS #%lu] req=#%lu pfns=%p pfn0=0x%lx off=0x%x len=0x%zx\n",
                     pseq, seq, pfns, pfns[0], first_off & 0xFFFFu, len);
    }
    size_t written = 0;
    size_t page_i = 0;
    size_t off_in_page = first_off & 0xFFFFu;
    while (written < len) {
        size_t chunk = std::min<size_t>(0x10000u - off_in_page, len - written);
        uint64_t pfn = pfns[page_i];
        if (pfn == 0 || pfn == ~0ULL || (pfn & 0xFULL) != 0) {
            static std::atomic<uint32_t> s_bad_pfn{0};
            if (s_bad_pfn.fetch_add(1) < 16) {
                std::fprintf(stderr, "[DSTORAGE-PHYS] WARN: invalid pfn=0x%lx at page_i=%zu req=#%lu\n",
                             pfn, page_i, seq);
            }
            return false;
        }
        int fd = xmem_ensure_phys_fd((pfn >> 4) + 1);
        if (fd < 0) return false;
        off_t foff = static_cast<off_t>(pfn) * 0x1000LL + static_cast<off_t>(off_in_page);
        size_t done = 0;
        while (done < chunk) {
            ssize_t w = pwrite(fd, data + written + done, chunk - done, foff + static_cast<off_t>(done));
            if (w <= 0) return false;
            done += static_cast<size_t>(w);
        }
        written += chunk;
        ++page_i;
        off_in_page = 0;
    }
    return true;
}

static std::atomic<uint64_t> g_ds_phys_reads{0};
static bool ds_read_phys_pages(const uint64_t* pfns, uint32_t first_off,
                               uint8_t* out, size_t len, uint64_t seq) {
    if (!pfns || len == 0) return true;
    uint64_t rseq = g_ds_phys_reads.fetch_add(1) + 1;
    if (rseq <= 16) {
        std::fprintf(stderr, "[DSTORAGE-SRC-PHYS #%lu] req=#%lu pfns=%p pfn0=0x%lx off=0x%x len=0x%zx\n",
                     rseq, seq, pfns, pfns[0], first_off & 0xFFFFu, len);
    }
    size_t got = 0;
    size_t page_i = 0;
    size_t off_in_page = first_off & 0xFFFFu;
    while (got < len) {
        size_t chunk = std::min<size_t>(0x10000u - off_in_page, len - got);
        uint64_t pfn = pfns[page_i];
        if (pfn == 0 || pfn == ~0ULL || (pfn & 0xFULL) != 0) {
            std::fprintf(stderr, "[DSTORAGE-SRC-PHYS] WARN: invalid pfn=0x%lx at page_i=%zu req=#%lu\n",
                         pfn, page_i, seq);
            return false;
        }
        int fd = xmem_ensure_phys_fd((pfn >> 4) + 1);
        if (fd < 0) return false;
        off_t foff = static_cast<off_t>(pfn) * 0x1000LL + static_cast<off_t>(off_in_page);
        size_t done = 0;
        while (done < chunk) {
            ssize_t r = pread(fd, out + got + done, chunk - done, foff + static_cast<off_t>(done));
            if (r <= 0) {
                std::memset(out + got + done, 0, chunk - done);
                break;
            }
            done += static_cast<size_t>(r);
        }
        got += chunk;
        ++page_i;
        off_in_page = 0;
    }
    return true;
}

static bool ds_execute_request(const DStorageRequestX& req, uint64_t seq) {
    const bool is_mem = (req.options & 0x400000ULL) != 0;
    const bool is_src_phys = (req.options & 0x800000ULL) != 0;
    const bool is_phys_pages = (req.options & 0x200000ULL) != 0;
    const uint32_t comp = static_cast<uint32_t>(req.options & 0x1FULL);
    if (is_mem || is_src_phys) {
        static std::atomic<uint32_t> s_mem_logs{0};
        uint32_t mn = s_mem_logs.fetch_add(1) + 1;
        if (mn <= 16) {
            std::fprintf(stderr, "[DSTORAGE-MEM #%u] req=#%lu opt=0x%lx src=%p(+0x%lx) src_sz=0x%x -> dst=%p(+0x%lx) dst_sz=0x%x\n",
                         mn, seq, req.options, req.source, req.file_offset, req.source_size,
                         req.dest, req.dest_pad & 0xFFFFULL, req.dest_size);
            std::fflush(stderr);
        }
    }

    if (seq <= 20) {
        std::fprintf(stderr,
            "[DSTORAGE-REQ #%lu] %s%s comp=%u src=%p off=0x%lx src_sz=0x%x -> dst=%p(+0x%lx) dst_sz=0x%x opt=0x%lx\n",
            seq, is_mem ? "MEM" : "FILE", is_phys_pages ? "+PHYS" : "", comp, req.source, req.file_offset,
            req.source_size, req.dest, req.dest_pad & 0xFFFFULL, req.dest_size, req.options);
    }

    if (!req.dest || req.source_size == 0 || req.dest_size == 0) return true;

    std::vector<uint8_t> file_buf;
    const uint8_t* src_ptr = nullptr;

    if (is_mem || is_src_phys) {
        if (!req.source) return false;
        if (is_src_phys) {
            file_buf.resize(req.source_size, 0);
            if (!ds_read_phys_pages(reinterpret_cast<const uint64_t*>(req.source),
                                    static_cast<uint32_t>(req.file_offset & 0xFFFFULL),
                                    file_buf.data(), req.source_size, seq)) {
                return false;
            }
            src_ptr = file_buf.data();
        } else {
            src_ptr = reinterpret_cast<const uint8_t*>(req.source);
        }
    } else {
        int fd = -1;
        {
            std::lock_guard<std::mutex> lk(g_ds_mtx);
            auto it = g_ds_files.find(req.source);
            if (it != g_ds_files.end()) fd = it->second.fd;
        }
        if (fd < 0) {
            std::fprintf(stderr, "[DSTORAGE] WARN: unknown IDStorageFileX=%p on req #%lu\n", req.source, seq);
            if (!is_phys_pages) std::memset(req.dest, 0, req.dest_size);
            return false;
        }
        file_buf.resize(req.source_size);
        size_t done = 0;
        while (done < req.source_size) {
            ssize_t n = pread(fd, file_buf.data() + done, req.source_size - done,
                              static_cast<off_t>(req.file_offset + done));
            if (n <= 0) break;
            done += static_cast<size_t>(n);
        }
        if (done < req.source_size) {
            std::memset(file_buf.data() + done, 0, req.source_size - done);
        }
        src_ptr = file_buf.data();
    }

    auto commit_out = [&](const uint8_t* buf, size_t len) -> bool {
        if (is_phys_pages) {
            return ds_write_phys_pages(reinterpret_cast<const uint64_t*>(req.dest),
                                       static_cast<uint32_t>(req.dest_pad & 0xFFFFULL),
                                       buf, len, seq);
        }
        uintptr_t dst_u = reinterpret_cast<uintptr_t>(req.dest);
        if (dst_u < 0x2457600000ULL && (dst_u + len) > 0x2457500000ULL) {
            uint32_t h0 = (len >= 4) ? *reinterpret_cast<const uint32_t*>(buf) : 0u;
            std::fprintf(stderr, "[WATCH-24575] DS-MEMCPY req=#%lu dst=0x%lx len=0x%zx comp=%u head=0x%08x\n",
                         seq, dst_u, len, comp, h0);
            std::fflush(stderr);
        }
        ds_safe_write_guest(req.dest, buf, len);
        return true;
    };

    if (comp == 0) {
        return commit_out(src_ptr, std::min(req.source_size, req.dest_size));
    }
    if (comp == 1) {
        int rc = 0;
        if (is_phys_pages) {
            std::vector<uint8_t> out_buf(req.dest_size, 0);
            bool ok = ds_inflate_buffer(src_ptr, req.source_size, out_buf.data(), req.dest_size, &rc);
            if (!ok || seq <= 10) {
                std::fprintf(stderr, "[DSTORAGE-ZLIB #%lu] PHYS %u -> %u bytes ok=%d (rc=%d)\n",
                             seq, req.source_size, req.dest_size, ok ? 1 : 0, rc);
            }
            if (!ok) return false;
            return commit_out(out_buf.data(), req.dest_size);
        } else {
            uintptr_t zdst_pre = reinterpret_cast<uintptr_t>(req.dest);
            if (zdst_pre >= 0x2a00000000ULL && zdst_pre < 0x2c00000000ULL) {
                uintptr_t p0 = zdst_pre & ~0xFFFULL;
                size_t plen = ((zdst_pre + req.dest_size + 0xFFFULL) & ~0xFFFULL) - p0;
                if (mprotect(reinterpret_cast<void*>(p0), plen, PROT_READ | PROT_WRITE) != 0) {
                    mmap(reinterpret_cast<void*>(p0), plen, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
                }
                static std::atomic<uint32_t> s_2a_logs{0};
                uint32_t n2a = s_2a_logs.fetch_add(1) + 1;
                if (n2a <= 12) {
                    std::fprintf(stderr, "[DS-2A-RW #%u] req=#%lu promoted va=0x%lx len=0x%zx to RW\n",
                                 n2a, seq, p0, plen);
                    std::fflush(stderr);
                }
            }
            bool ok = ds_inflate_buffer(src_ptr, req.source_size,
                                        reinterpret_cast<uint8_t*>(req.dest), req.dest_size, &rc);
            uintptr_t zdst = reinterpret_cast<uintptr_t>(req.dest);
            if (zdst < 0x2457600000ULL && (zdst + req.dest_size) > 0x2457500000ULL) {
                std::string zf;
                if (!is_mem) {
                    std::lock_guard<std::mutex> lk(g_ds_mtx);
                    auto it = g_ds_files.find(req.source);
                    if (it != g_ds_files.end()) zf = it->second.path.filename().string();
                }
                uint32_t h0 = (req.dest_size >= 4) ? *reinterpret_cast<const uint32_t*>(req.dest) : 0u;
                std::fprintf(stderr, "[WATCH-24575] DS-ZLIB req=#%lu dst=0x%lx len=0x%x ok=%d rc=%d head=0x%08x file=%s off=0x%lx\n",
                             seq, zdst, req.dest_size, ok ? 1 : 0, rc, h0, zf.c_str(), req.file_offset);
                std::fflush(stderr);
            }
            if (!ok || seq <= 10) {
                std::fprintf(stderr, "[DSTORAGE-ZLIB #%lu] %u -> %u bytes ok=%d (rc=%d)\n",
                             seq, req.source_size, req.dest_size, ok ? 1 : 0, rc);
            }
            return ok;
        }
    }

    static std::atomic<uint32_t> s_cx_logs{0};
    static std::atomic<uint32_t> s_cx_nonttpf{0};
    std::string fname;
    if (!is_mem) {
        std::lock_guard<std::mutex> lk(g_ds_mtx);
        auto it = g_ds_files.find(req.source);
        if (it != g_ds_files.end()) fname = it->second.path.string();
    }
    bool is_ttpf = (fname.size() >= 5 && fname.compare(fname.size() - 5, 5, ".ttpf") == 0);
    if ((!is_ttpf && s_cx_nonttpf.fetch_add(1) < 8) || s_cx_logs.fetch_add(1) < 6) {
        std::fprintf(stderr, "[DSTORAGE-CX] comp=%u%s req=#%lu file=\"%s\" off=0x%lx src=0x%x dst=0x%x opt=0x%lx\n",
                     comp, is_phys_pages ? "+PHYS" : "", seq, fname.c_str(), req.file_offset,
                     req.source_size, req.dest_size, req.options);
    }
    return commit_out(src_ptr, std::min(req.source_size, req.dest_size));
}

MS_SHIM void s_DSFile_Close(TracedComObj* self) {
    std::lock_guard<std::mutex> lk(g_ds_mtx);
    auto it = g_ds_files.find(self);
    if (it != g_ds_files.end()) {
        if (it->second.fd >= 0) close(it->second.fd);
        g_ds_files.erase(it);
    }
}

MS_SHIM int32_t s_DSFile_GetFileInformation(TracedComObj* self, void* info_ptr) {
    if (!info_ptr) return static_cast<int32_t>(0x80070057);
    uint64_t sz = 0;
    {
        std::lock_guard<std::mutex> lk(g_ds_mtx);
        auto it = g_ds_files.find(self);
        if (it != g_ds_files.end()) sz = it->second.size;
    }
    std::memset(info_ptr, 0, 52);
    auto* b = static_cast<uint8_t*>(info_ptr);
    *reinterpret_cast<uint32_t*>(b + 0)  = 0x80;
    *reinterpret_cast<uint32_t*>(b + 32) = static_cast<uint32_t>(sz >> 32);
    *reinterpret_cast<uint32_t*>(b + 36) = static_cast<uint32_t>(sz & 0xFFFFFFFFULL);
    *reinterpret_cast<uint32_t*>(b + 40) = 1;
    return 0;
}

MS_SHIM uint8_t s_DSStatus_IsComplete(void* self, uint32_t idx) {
    DSStatusArrayState* st = nullptr;
    {
        std::lock_guard<std::mutex> lk(g_ds_mtx);
        auto it = g_ds_status.find(self);
        if (it != g_ds_status.end()) st = it->second;
    }
    if (!st) return 1;
    std::lock_guard<std::mutex> slk(st->mtx);
    if (idx < st->completed.size()) return st->completed[idx];
    return 1;
}

MS_SHIM int32_t s_DSStatus_GetHResult(void* self, uint32_t idx) {
    DSStatusArrayState* st = nullptr;
    {
        std::lock_guard<std::mutex> lk(g_ds_mtx);
        auto it = g_ds_status.find(self);
        if (it != g_ds_status.end()) st = it->second;
    }
    if (!st) return 0;
    std::lock_guard<std::mutex> slk(st->mtx);
    if (idx < st->hr.size()) return st->hr[idx];
    return 0;
}

MS_SHIM void s_DSQueue_EnqueueRequest(void* self, const DStorageRequestX* req) {
    if (!req) return;
    DSQueueState* q = nullptr;
    {
        std::lock_guard<std::mutex> lk(g_ds_mtx);
        auto it = g_ds_queues.find(self);
        if (it != g_ds_queues.end()) q = it->second;
    }
    if (!q) return;
    std::lock_guard<std::mutex> qlk(q->mtx);
    DSQueueOp op{};
    op.kind = DSQueueOp::Kind::Request;
    op.req = *req;
    q->ops.push_back(op);
}

MS_SHIM void s_DSQueue_EnqueueStatus(void* self, void* status_arr, uint32_t idx) {
    if (status_arr) {
        DSStatusArrayState* st = nullptr;
        {
            std::lock_guard<std::mutex> lk(g_ds_mtx);
            auto it = g_ds_status.find(status_arr);
            if (it != g_ds_status.end()) st = it->second;
        }
        if (st) {
            std::lock_guard<std::mutex> slk(st->mtx);
            if (idx < st->completed.size()) st->completed[idx] = 0;
        }
    }
    DSQueueState* q = nullptr;
    {
        std::lock_guard<std::mutex> lk(g_ds_mtx);
        auto it = g_ds_queues.find(self);
        if (it != g_ds_queues.end()) q = it->second;
    }
    if (!q) return;
    std::lock_guard<std::mutex> qlk(q->mtx);
    DSQueueOp op{};
    op.kind = DSQueueOp::Kind::Status;
    op.target = status_arr;
    op.val_or_idx = idx;
    q->ops.push_back(op);
}

MS_SHIM void s_DSQueue_EnqueueSignal(void* self, void* fence, uint64_t val) {
    DSQueueState* q = nullptr;
    {
        std::lock_guard<std::mutex> lk(g_ds_mtx);
        auto it = g_ds_queues.find(self);
        if (it != g_ds_queues.end()) q = it->second;
    }
    if (!q) return;
    std::lock_guard<std::mutex> qlk(q->mtx);
    DSQueueOp op{};
    op.kind = DSQueueOp::Kind::Signal;
    op.target = fence;
    op.val_or_idx = val;
    q->ops.push_back(op);
}

MS_SHIM void s_DSQueue_Submit(void* self) {
    DSQueueState* q = nullptr;
    {
        std::lock_guard<std::mutex> lk(g_ds_mtx);
        auto it = g_ds_queues.find(self);
        if (it != g_ds_queues.end()) q = it->second;
    }
    if (!q) return;

    std::unique_lock<std::recursive_mutex> elk(q->exec_mtx, std::try_to_lock);
    if (!elk.owns_lock()) {
        static std::atomic<uint32_t> s_ds_race_logs{0};
        uint32_t rn = s_ds_race_logs.fetch_add(1) + 1;
        if (rn <= 16 || (rn % 100) == 0) {
            std::fprintf(stderr, "[DS-QUEUE-RACE #%u] concurrent Submit() serialized on queue=%p\n", rn, self);
            std::fflush(stderr);
        }
        elk.lock();
    }

    std::vector<DSQueueOp> batch;
    {
        std::lock_guard<std::mutex> qlk(q->mtx);
        batch.swap(q->ops);
    }

    uint64_t snum = g_ds_submit_count.fetch_add(1) + 1;
    if (snum <= 16) {
        std::fprintf(stderr, "[DSTORAGE-SUBMIT #%lu] queue=%p ops=%zu\n", snum, self, batch.size());
    }

    for (const auto& op : batch) {
        if (op.kind == DSQueueOp::Kind::Request) {
            uint64_t seq = g_ds_req_count.fetch_add(1) + 1;
            ds_execute_request(op.req, seq);
        } else if ((std::atomic_thread_fence(std::memory_order_seq_cst), op.kind == DSQueueOp::Kind::Status)) {
            DSStatusArrayState* st = nullptr;
            {
                std::lock_guard<std::mutex> lk(g_ds_mtx);
                auto it = g_ds_status.find(op.target);
                if (it != g_ds_status.end()) st = it->second;
            }
            if (st) {
                std::lock_guard<std::mutex> slk(st->mtx);
                uint32_t idx = static_cast<uint32_t>(op.val_or_idx);
                if (idx < st->completed.size()) {
                    st->hr[idx] = 0;
                    st->completed[idx] = 1;
                }
            }
        } else if (op.kind == DSQueueOp::Kind::Signal) {
            if (op.target) s_D3D12Fence_Signal(op.target, op.val_or_idx);
        }
    }
}

MS_SHIM void s_DSQueue_NoopVoid() {}
MS_SHIM void* s_DSQueue_GetErrorEvent(void*) { return nullptr; }
MS_SHIM void s_DSQueue_RetrieveErrorRecord(void*, void* rec) { if (rec) std::memset(rec, 0, 128); }
MS_SHIM void s_DSQueue_Query(void*, void* info) {
    if (!info) return;
    std::memset(info, 0, 64);
    // EmptySlotCount near end of DSTORAGE_QUEUE_INFO; provide generous capacity
    *reinterpret_cast<uint32_t*>(reinterpret_cast<uint8_t*>(info) + 40) = 4096;
}

MS_SHIM int32_t s_DSFactory_CreateQueue(TracedComObj*, const void*, const Guid*, void** ppv) {
    auto* obj = make_traced_com("IDStorageQueueX", 32);
    auto* st = new DSQueueState();
    obj->vtbl[3]  = reinterpret_cast<void*>(s_DSQueue_EnqueueRequest);
    obj->vtbl[4]  = reinterpret_cast<void*>(s_DSQueue_EnqueueStatus);
    obj->vtbl[5]  = reinterpret_cast<void*>(s_DSQueue_EnqueueSignal);
    obj->vtbl[6]  = reinterpret_cast<void*>(s_DSQueue_Submit);
    obj->vtbl[7]  = reinterpret_cast<void*>(s_DSQueue_NoopVoid);
    obj->vtbl[8]  = reinterpret_cast<void*>(s_DSQueue_NoopVoid);
    obj->vtbl[9]  = reinterpret_cast<void*>(s_DSQueue_GetErrorEvent);
    obj->vtbl[10] = reinterpret_cast<void*>(s_DSQueue_RetrieveErrorRecord);
    obj->vtbl[11] = reinterpret_cast<void*>(s_DSQueue_Query);
    {
        std::lock_guard<std::mutex> lk(g_ds_mtx);
        g_ds_queues[obj] = st;
    }
    std::fprintf(stderr, "[DSTORAGE] CreateQueue -> IDStorageQueueX (%p)\n", obj);
    if (ppv) *ppv = obj;
    return 0;
}

MS_SHIM int32_t s_DSFactory_OpenFile(TracedComObj*, const uint16_t* wpath, const Guid*, void** ppv) {
    std::string rel = utf16_to_utf8(wpath);
    fs::path resolved = resolve_guest_path(rel);
    std::error_code ec;
    if (!fs::is_regular_file(resolved, ec)) {
        std::fprintf(stderr, "[DSTORAGE] OpenFile(\"%s\") -> NOT_FOUND\n", rel.c_str());
        if (ppv) *ppv = nullptr;
        return static_cast<int32_t>(0x80070002);
    }
    uint64_t sz = fs::file_size(resolved, ec);
    int fd = open(resolved.c_str(), O_RDONLY);
    auto* obj = make_traced_com("IDStorageFileX", 16);
    obj->vtbl[3] = reinterpret_cast<void*>(s_DSFile_Close);
    obj->vtbl[4] = reinterpret_cast<void*>(s_DSFile_GetFileInformation);
    {
        std::lock_guard<std::mutex> lk(g_ds_mtx);
        g_ds_files[obj] = {resolved, sz, fd};
    }
    std::fprintf(stderr, "[DSTORAGE] OpenFile(\"%s\") -> OK (%lu bytes, fd=%d)\n", rel.c_str(), sz, fd);
    if (ppv) *ppv = obj;
    return 0;
}

MS_SHIM int32_t s_DSFactory_CreateStatusArray(TracedComObj*, uint32_t cap, const char*, const Guid*, void** ppv) {
    auto* obj = make_traced_com("IDStorageStatusArrayX", 16);
    auto* st = new DSStatusArrayState();
    uint32_t n = cap ? cap : 64;
    st->completed.assign(n, 1);
    st->hr.assign(n, 0);
    obj->vtbl[3] = reinterpret_cast<void*>(s_DSStatus_IsComplete);
    obj->vtbl[4] = reinterpret_cast<void*>(s_DSStatus_GetHResult);
    {
        std::lock_guard<std::mutex> lk(g_ds_mtx);
        g_ds_status[obj] = st;
    }
    if (ppv) *ppv = obj;
    return 0;
}

MS_SHIM int32_t s_DSFactory_SetStagingBufferSize(TracedComObj*, uint32_t sz) {
    std::fprintf(stderr, "[DSTORAGE] SetStagingBufferSize(%u MB)\n", sz / (1024 * 1024));
    return 0;
}
static TracedComObj* g_ds_factory = nullptr;

// --- Stage 18A: IDStorageFactoryX::slot_10 (CreateQueue1 / CreateQueueX) ---
static std::atomic<uint32_t> g_ds_s10_logs{0};
MS_SHIM int32_t s_DStorageFactory_Slot10(void*, const void* desc, const void* iid_raw, void** out) {
    if (g_ds_s10_logs.fetch_add(1) < 12) {
        if (iid_raw) {
            const auto* b = reinterpret_cast<const uint8_t*>(iid_raw);
            uint32_t d1 = 0; uint16_t d2 = 0, d3 = 0;
            std::memcpy(&d1, b, 4); std::memcpy(&d2, b + 4, 2); std::memcpy(&d3, b + 6, 2);
            std::fprintf(stderr,
                "[DSTORAGE] Factory::slot_10(desc=%p, iid={%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x}, out=%p)\n",
                desc, d1, d2, d3, b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15], out);
        } else {
            std::fprintf(stderr, "[DSTORAGE] Factory::slot_10(desc=%p, iid=(null), out=%p)\n", desc, out);
        }
    }
    if (out) {
        *out = make_traced_com("IDStorageQueueX", 32);
    }
    return 0;
}

MS_SHIM int32_t s_DStorageGetFactory(const Guid*, void** ppv) {
    if (!g_ds_factory) {
        g_ds_factory = make_traced_com("IDStorageFactoryX", 32);
        g_ds_factory->vtbl[3] = reinterpret_cast<void*>(s_DSFactory_CreateQueue);
    g_ds_factory->vtbl[10] = reinterpret_cast<void*>(s_DSFactory_CreateQueue);
        g_ds_factory->vtbl[4] = reinterpret_cast<void*>(s_DSFactory_OpenFile);
        g_ds_factory->vtbl[5] = reinterpret_cast<void*>(s_DSFactory_CreateStatusArray);
        g_ds_factory->vtbl[8] = reinterpret_cast<void*>(s_DSFactory_SetStagingBufferSize);
    }
    std::fprintf(stderr, "[SCARLETT] DStorageGetFactory -> IDStorageFactoryX\n");
    if (ppv) *ppv = g_ds_factory;
    return 0;
}

// Audio / DSP / Bink / BVH / XG / D3D12 Hooks
MS_SHIM int32_t s_AcpHalCreate(void** out) { if (out) *out = make_traced_com("IAcpHal", 32); return 0; }
MS_SHIM int32_t s_AcpHalAllocateShapeContexts(void* ctx) {
    if (!ctx) return 0;
    auto* counts = reinterpret_cast<uint32_t*>(ctx);
    auto** ptrs  = reinterpret_cast<void**>(static_cast<uint8_t*>(ctx) + 0x18);
    for (int i = 0; i < 6; ++i) {
        size_t n = std::max<uint32_t>(counts[i], 1u);
        void* buf = nullptr;
        if (posix_memalign(&buf, 64, n * 256) == 0 && buf) std::memset(buf, 0, n * 256);
        ptrs[i] = buf;
    }
    std::fprintf(stderr, "[ACP] AcpHalAllocateShapeContexts -> OK\n");
    return 0;
}
MS_SHIM int32_t s_AcpHalReleaseShapeContexts(void*) { return 0; }
MS_SHIM int32_t s_ApuCreateHeap(uint32_t, uint32_t) { return 0; }
MS_SHIM int32_t s_ApuAlloc(void** out, void*, uint32_t sz, uint32_t align) {
    if (out) *out = s_aligned_malloc(sz, std::max(align, 64u));
    return (out && *out) ? 0 : static_cast<int32_t>(0x8007000E);
}
MS_SHIM int32_t s_ApuFree(void* p) { std::free(p); return 0; }
MS_SHIM int     s_ApuIsVirtualAddressValid(void* p) { return p != nullptr ? 1 : 0; }
MS_SHIM uint32_t s_ApuMapVirtualAddress(void* p) { return static_cast<uint32_t>(reinterpret_cast<uintptr_t>(p) & 0xFFFFFFFF); }
MS_SHIM void*   s_ApuMapApuAddress(uint32_t a) { return reinterpret_cast<void*>(static_cast<uintptr_t>(a)); }
// --- Stage 15: XboxBvhBuilder.dll (all 7 exports, MS-ABI ctor returns this) ---
MS_SHIM void* s_XboxBvh_Ctor(void* self, void*, uint8_t) {
    std::fprintf(stderr, "[BVH] XboxBvhBuilder::ctor(this=%p) -> this\n", self);
    // Pre-seed linear bump allocator 0x1475ddba0 if 0x14374f390 has not run yet
    auto* base_u8 = reinterpret_cast<uint8_t*>(g_image_base);
    auto* q = reinterpret_cast<uint64_t*>(base_u8 + 0x75ddba0);
    if (q[4] == 0 && q[5] == 0) {
        constexpr size_t kEarlyPoolSize = 64ULL * 1024ULL * 1024ULL;
        void* slab = mmap(nullptr, kEarlyPoolSize, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (slab != MAP_FAILED) {
            q[4] = reinterpret_cast<uint64_t>(slab); // +0x20 pool_base
            q[5] = kEarlyPoolSize;                   // +0x28 pool_size
            q[6] = 0;                                // +0x30 pool_offset
            std::fprintf(stderr, "[ALLOC-SEED] 0x1475ddba0 -> slab=%p (64 MB)\n", slab);
        }
    }
    return self;
}
MS_SHIM void s_XboxBvh_Dtor(void*) {}
MS_SHIM void s_XboxBvh_Prebuild(void*, const void*, const void*, uint64_t* info) {
    if (info) { info[0] = 65536; info[1] = 65536; info[2] = 65536; }
}
MS_SHIM void    s_XboxBvh_NoopVoid() {}
MS_SHIM int32_t s_XboxBvh_Rehydrate() { return 0; }

// Stage 70: Scarlett xg_xs.dll IXGTextureAddressComputer (AddRef=0, Release=1, GetResourceLayout=2, CopyIntoSubresource=8)
struct XGResourceDesc {
    uint32_t Dimension;        // +0x00
    uint32_t Pad0;             // +0x04
    uint64_t Alignment;        // +0x08
    uint64_t Width;            // +0x10
    uint32_t Height;           // +0x18
    uint16_t DepthOrArraySize; // +0x1c
    uint16_t MipLevels;        // +0x1e
    uint32_t Format;           // +0x20
    uint32_t SampleCount;      // +0x24
    uint32_t SampleQuality;    // +0x28
    uint32_t SwizzleMode;      // +0x2c
    uint32_t Flags;            // +0x30
    uint32_t Pad1;             // +0x34
};
static_assert(sizeof(XGResourceDesc) == 0x38, "XGResourceDesc size mismatch");

struct XGMipLevelLayout {
    uint64_t SizeBytes;               // +0x00
    uint64_t OffsetBytes;             // +0x08
    uint64_t Slice2DSizeBytes;        // +0x10
    uint32_t PitchPixels;             // +0x18
    uint32_t PitchBytes;              // +0x1c
    uint32_t PaddedWidthElements;     // +0x20
    uint32_t PaddedHeightElements;    // +0x24
    uint32_t PaddedDepthOrArraySize;  // +0x28
    uint32_t WidthElements;           // +0x2c
    uint32_t HeightElements;          // +0x30
    uint32_t DepthOrArraySize;        // +0x34
    uint8_t  Reserved[0x38];          // +0x38..0x6f
};
static_assert(sizeof(XGMipLevelLayout) == 0x70, "XGMipLevelLayout size mismatch");

struct XGPlaneLayout {
    uint32_t Usage;                   // +0x00
    uint32_t Pad0;                    // +0x04
    uint64_t SizeBytes;               // +0x08
    uint64_t SlicePitchBytes;         // +0x10
    uint64_t BaseOffsetBytes;         // +0x18
    uint64_t BaseAlignmentBytes;      // +0x20
    uint32_t BytesPerElement;         // +0x28
    uint32_t Pad1[3];                 // +0x2c..0x37
    XGMipLevelLayout MipData[15];     // +0x38..0x6c7
};
static_assert(sizeof(XGPlaneLayout) == 0x6c8, "XGPlaneLayout size mismatch");

struct XGResourceLayout {
    uint64_t SizeBytes;               // +0x00
    uint64_t BaseAlignmentBytes;      // +0x08
    uint32_t MipLevels;               // +0x10
    uint32_t Planes;                  // +0x14
    XGPlaneLayout Plane[4];           // +0x18
};
static_assert(offsetof(XGResourceLayout, Plane) == 0x18, "XGResourceLayout Plane offset mismatch");

struct XGComputerObj {
    void**           vtbl;
    std::atomic<uint32_t> ref_count;
    XGResourceDesc   desc;
    XGResourceLayout layout;
};

static void xg_format_block_info(uint32_t fmt, uint32_t& block_dim, uint32_t& bpb) {
    block_dim = 1;
    if ((fmt >= 70 && fmt <= 72) || (fmt >= 79 && fmt <= 81)) { block_dim = 4; bpb = 8; return; }
    if ((fmt >= 73 && fmt <= 78) || (fmt >= 82 && fmt <= 84) || (fmt >= 94 && fmt <= 99)) { block_dim = 4; bpb = 16; return; }
    if (fmt >= 1 && fmt <= 4)   { bpb = 16; return; }
    if (fmt >= 5 && fmt <= 8)   { bpb = 12; return; }
    if (fmt >= 9 && fmt <= 14)  { bpb = 8;  return; }
    if (fmt >= 60 && fmt <= 66) { bpb = 1;  return; }
    if ((fmt >= 48 && fmt <= 59) || fmt == 85 || fmt == 86) { bpb = 2; return; }
    bpb = 4;
}

static void xg_build_layout(const XGResourceDesc& d, XGResourceLayout& out) {
    std::memset(&out, 0, sizeof(out));
    uint32_t block_dim = 1, bpb = 4;
    xg_format_block_info(d.Format, block_dim, bpb);

    uint32_t w0 = static_cast<uint32_t>(d.Width ? d.Width : 1);
    uint32_t h0 = d.Height ? d.Height : 1;
    uint32_t d0 = d.DepthOrArraySize ? d.DepthOrArraySize : 1;
    uint32_t mips = d.MipLevels ? d.MipLevels : 1;
    if (mips > 15) mips = 15;
    bool is_3d = (d.Dimension == 4);
    uint32_t arr_slices = is_3d ? 1u : d0;
    uint32_t depth0 = is_3d ? d0 : 1u;

    out.BaseAlignmentBytes = 65536ULL;
    out.MipLevels = mips;
    out.Planes = 1;

    auto& pl = out.Plane[0];
    pl.Usage = 0;
    pl.BaseOffsetBytes = 0;
    pl.BaseAlignmentBytes = 65536ULL;
    pl.BytesPerElement = bpb;

    uint64_t cur_off = 0;
    for (uint32_t m = 0; m < mips; ++m) {
        uint32_t mw = std::max(1u, w0 >> m);
        uint32_t mh = std::max(1u, h0 >> m);
        uint32_t md = std::max(1u, depth0 >> m);
        uint32_t we = (mw + block_dim - 1u) / block_dim;
        uint32_t he = (mh + block_dim - 1u) / block_dim;
        uint32_t pitch_bytes = (we * bpb + 255u) & ~255u;
        uint32_t pitch_px = (pitch_bytes / bpb) * block_dim;
        uint64_t slice2d = static_cast<uint64_t>(pitch_bytes) * he;
        uint64_t msz = slice2d * md;

        auto& ml = pl.MipData[m];
        ml.SizeBytes              = msz;
        ml.OffsetBytes            = cur_off;
        ml.Slice2DSizeBytes       = slice2d;
        ml.PitchPixels            = pitch_px;
        ml.PitchBytes             = pitch_bytes;
        ml.PaddedWidthElements    = pitch_bytes / bpb;
        ml.PaddedHeightElements   = he;
        ml.PaddedDepthOrArraySize = md;
        ml.WidthElements          = we;
        ml.HeightElements         = he;
        ml.DepthOrArraySize       = md;
        cur_off = (cur_off + msz + 255ULL) & ~255ULL;
    }
    pl.SlicePitchBytes = (cur_off + 4095ULL) & ~4095ULL;
    pl.SizeBytes       = pl.SlicePitchBytes * arr_slices;
    out.SizeBytes      = (pl.SizeBytes + 65535ULL) & ~65535ULL;
}

MS_SHIM uint32_t s_XG_AddRef(XGComputerObj* self) {
    return self ? (self->ref_count.fetch_add(1) + 1) : 1;
}
MS_SHIM uint32_t s_XG_Release(XGComputerObj* self) {
    if (!self) return 0;
    uint32_t prev = self->ref_count.fetch_sub(1);
    if (prev <= 1) { delete self; return 0; }
    return prev - 1;
}
MS_SHIM int32_t s_XG_GetResourceLayout(XGComputerObj* self, XGResourceLayout* out_layout) {
    if (!self || !out_layout) return static_cast<int32_t>(0x80070057u);
    std::memcpy(out_layout, &self->layout, sizeof(XGResourceLayout));
    return 0;
}
MS_SHIM uint64_t s_XG_GetResourceSizeBytes(XGComputerObj* self) {
    return self ? self->layout.SizeBytes : 0;
}
MS_SHIM uint64_t s_XG_GetResourceBaseAlignmentBytes(XGComputerObj* self) {
    return self ? self->layout.BaseAlignmentBytes : 65536ULL;
}
MS_SHIM uint64_t s_XG_GetMipLevelOffsetBytes(XGComputerObj* self, uint32_t plane, uint32_t mip) {
    if (!self || plane >= 4 || mip >= 15) return 0;
    return self->layout.Plane[plane].MipData[mip].OffsetBytes;
}
MS_SHIM uint64_t s_XG_GetTexelElementOffsetBytes(XGComputerObj*, uint32_t, uint32_t, uint64_t, uint32_t, uint32_t, uint32_t) {
    return 0;
}
MS_SHIM int32_t s_XG_GetTexelCoordinate(XGComputerObj*, uint64_t, uint32_t*, uint32_t*, uint64_t*, uint32_t*, uint32_t*, uint32_t*) {
    return 0;
}
MS_SHIM int32_t s_XG_CopyIntoSubresource(XGComputerObj* self, void* dst_base, uint32_t plane, uint32_t subresource,
                                         const void* src, uint32_t src_row_pitch, uint32_t src_slice_pitch) {
    if (!self || !dst_base || !src || plane >= 4) return 0;
    uint32_t mips = std::max(1u, self->layout.MipLevels);
    uint32_t mip = subresource % mips;
    uint32_t slice = subresource / mips;
    const auto& pl = self->layout.Plane[plane];
    const auto& ml = pl.MipData[mip];
    uintptr_t dst_va = reinterpret_cast<uintptr_t>(dst_base) + pl.BaseOffsetBytes + slice * pl.SlicePitchBytes + ml.OffsetBytes;
    uintptr_t src_va = reinterpret_cast<uintptr_t>(src);
    uint32_t copy_w = std::min(src_row_pitch ? src_row_pitch : ml.PitchBytes, ml.PitchBytes);
    uint32_t rows = ml.HeightElements;
    uint32_t depth = std::max(1u, ml.DepthOrArraySize);
    if (!is_page_mapped(dst_va) || !is_page_mapped(src_va)) return 0;
    for (uint32_t z = 0; z < depth; ++z) {
        uintptr_t dz = dst_va + z * ml.Slice2DSizeBytes;
        uintptr_t sz = src_va + z * (src_slice_pitch ? src_slice_pitch : static_cast<uint64_t>(src_row_pitch) * rows);
        for (uint32_t y = 0; y < rows; ++y) {
            uintptr_t drow = dz + y * ml.PitchBytes;
            uintptr_t srow = sz + y * (src_row_pitch ? src_row_pitch : copy_w);
            if (!is_page_mapped(drow) || !is_page_mapped(srow)) return 0;
            std::memcpy(reinterpret_cast<void*>(drow), reinterpret_cast<const void*>(srow), copy_w);
        }
    }
    return 0;
}
MS_SHIM int32_t s_XG_CopyFromSubresource(XGComputerObj*, void*, uint32_t, uint32_t, const void*, uint32_t, uint32_t) {
    return 0;
}
MS_SHIM int32_t s_XG_NoopZero() { return 0; }

MS_SHIM int32_t s_XGCreateTextureComputer(const void* raw_desc, void** out) {
    static void* xg_vtbl[24] = {
        reinterpret_cast<void*>(s_XG_AddRef),
        reinterpret_cast<void*>(s_XG_Release),
        reinterpret_cast<void*>(s_XG_GetResourceLayout),
        reinterpret_cast<void*>(s_XG_GetResourceSizeBytes),
        reinterpret_cast<void*>(s_XG_GetResourceBaseAlignmentBytes),
        reinterpret_cast<void*>(s_XG_GetMipLevelOffsetBytes),
        reinterpret_cast<void*>(s_XG_GetTexelElementOffsetBytes),
        reinterpret_cast<void*>(s_XG_GetTexelCoordinate),
        reinterpret_cast<void*>(s_XG_CopyIntoSubresource),
        reinterpret_cast<void*>(s_XG_CopyFromSubresource),
        reinterpret_cast<void*>(s_XG_CopyIntoSubresource),
        reinterpret_cast<void*>(s_XG_NoopZero),
        reinterpret_cast<void*>(s_XG_NoopZero),
        reinterpret_cast<void*>(s_XG_NoopZero),
        reinterpret_cast<void*>(s_XG_NoopZero),
        reinterpret_cast<void*>(s_XG_NoopZero),
        reinterpret_cast<void*>(s_XG_NoopZero),
        reinterpret_cast<void*>(s_XG_NoopZero),
        reinterpret_cast<void*>(s_XG_NoopZero),
        reinterpret_cast<void*>(s_XG_NoopZero),
        reinterpret_cast<void*>(s_XG_NoopZero),
        reinterpret_cast<void*>(s_XG_NoopZero),
        reinterpret_cast<void*>(s_XG_NoopZero),
        reinterpret_cast<void*>(s_XG_NoopZero),
    };
    auto* obj = new XGComputerObj{};
    obj->vtbl = xg_vtbl;
    obj->ref_count.store(1);
    if (raw_desc) std::memcpy(&obj->desc, raw_desc, sizeof(XGResourceDesc));
    xg_build_layout(obj->desc, obj->layout);
    static std::atomic<uint32_t> xg_logs{0};
    uint32_t n = xg_logs.fetch_add(1) + 1;
    if (n <= 12) {
        std::fprintf(stderr, "[XG-COMP #%u] dim=%u %lux%u d=%u mips=%u fmt=%u swiz=%u -> size=0x%lx pitch0=%u\n",
                     n, obj->desc.Dimension, obj->desc.Width, obj->desc.Height, obj->desc.DepthOrArraySize,
                     obj->desc.MipLevels, obj->desc.Format, obj->desc.SwizzleMode,
                     obj->layout.SizeBytes, obj->layout.Plane[0].MipData[0].PitchBytes);
        std::fflush(stderr);
    }
    if (out) *out = obj;
    return 0;
}
MS_SHIM uint32_t s_XGSuggestSwizzleMode(const void*) { return 0; }

// --- Stage 9: Win32 Window & Message Loop Shims (ntuser) ---
static void* g_fake_hwnd = reinterpret_cast<void*>(0x40001);
static int32_t g_win_w = 1920;
static int32_t g_win_h = 1080;

MS_SHIM uint16_t s_RegisterClassExA(const void* wc) {
    std::fprintf(stderr, "[WIN] RegisterClassExA(wc=%p) -> ATOM 0xC001\n", wc);
    return 0xC001;
}
MS_SHIM uint16_t s_RegisterClassExW(const void* wc) {
    std::fprintf(stderr, "[WIN] RegisterClassExW(wc=%p) -> ATOM 0xC002\n", wc);
    return 0xC002;
}
MS_SHIM int s_UnregisterClassA(const char*, void*) { return 1; }
MS_SHIM int s_UnregisterClassW(const uint16_t*, void*) { return 1; }

MS_SHIM void* s_CreateWindowExA(uint32_t ex_style, const char* cls, const char* title,
                                uint32_t style, int x, int y, int w, int h,
                                void* parent, void* menu, void* inst, void* param) {
    (void)ex_style; (void)style; (void)x; (void)y; (void)parent; (void)menu; (void)inst; (void)param;
    if (w > 0 && w < 8192) g_win_w = w;
    if (h > 0 && h < 8192) g_win_h = h;
    const char* cls_str = (reinterpret_cast<uintptr_t>(cls) > 0xFFFF) ? cls : "(atom)";
    std::fprintf(stderr, "[WIN] CreateWindowExA(class=\"%s\", title=\"%s\", %dx%d) -> HWND %p\n",
                 cls_str, title ? title : "", g_win_w, g_win_h, g_fake_hwnd);
    std::fflush(stderr);
    return g_fake_hwnd;
}

MS_SHIM void* s_CreateWindowExW(uint32_t ex_style, const uint16_t* cls, const uint16_t* title,
                                uint32_t style, int x, int y, int w, int h,
                                void* parent, void* menu, void* inst, void* param) {
    (void)ex_style; (void)style; (void)x; (void)y; (void)parent; (void)menu; (void)inst; (void)param;
    if (w > 0 && w < 8192) g_win_w = w;
    if (h > 0 && h < 8192) g_win_h = h;
    std::string t = utf16_to_utf8(title);
    std::string c = (reinterpret_cast<uintptr_t>(cls) > 0xFFFF) ? utf16_to_utf8(cls) : "(atom)";
    std::fprintf(stderr, "[WIN] CreateWindowExW(class=\"%s\", title=\"%s\", %dx%d) -> HWND %p\n",
                 c.c_str(), t.c_str(), g_win_w, g_win_h, g_fake_hwnd);
    std::fflush(stderr);
    return g_fake_hwnd;
}

MS_SHIM int64_t s_DefWindowProcA(void*, uint32_t, uint64_t, int64_t) { return 0; }
MS_SHIM int64_t s_DefWindowProcW(void*, uint32_t, uint64_t, int64_t) { return 0; }
MS_SHIM int     s_DestroyWindow(void*) { return 1; }
MS_SHIM int     s_ShowWindow(void*, int) { return 1; }
MS_SHIM int     s_UpdateWindow(void*) { return 1; }
MS_SHIM int     s_IsWindow(void* hw) { return hw != nullptr ? 1 : 0; }
MS_SHIM int     s_SetWindowPos(void*, void*, int, int, int, int, uint32_t) { return 1; }
MS_SHIM int     s_MoveWindow(void*, int, int, int, int, int) { return 1; }
MS_SHIM int     s_AdjustWindowRectEx(void*, uint32_t, int, uint32_t) { return 1; }
MS_SHIM int     s_GetClientRect(void*, int32_t* r) {
    if (!r) return 0;
    r[0] = 0; r[1] = 0; r[2] = g_win_w; r[3] = g_win_h;
    return 1;
}
MS_SHIM int     s_GetWindowRect(void* hw, int32_t* r) { return s_GetClientRect(hw, r); }
MS_SHIM void*   s_GetForegroundWindow() { return g_fake_hwnd; }
MS_SHIM void*   s_GetActiveWindow() { return g_fake_hwnd; }
MS_SHIM int     s_SetForegroundWindow(void*) { return 1; }
MS_SHIM void*   s_SetFocus(void*) { return g_fake_hwnd; }
MS_SHIM int64_t s_SetWindowLongPtrA(void*, int, int64_t) { return 0; }
MS_SHIM int64_t s_GetWindowLongPtrA(void*, int) { return 0; }

MS_SHIM int     s_PeekMessageA(void* msg, void*, uint32_t, uint32_t, uint32_t) {
    if (msg) std::memset(msg, 0, 48);
    return 0;
}
MS_SHIM int     s_PeekMessageW(void* msg, void*, uint32_t, uint32_t, uint32_t) {
    if (msg) std::memset(msg, 0, 48);
    return 0;
}
MS_SHIM int     s_GetMessageA(void* msg, void*, uint32_t, uint32_t) {
    if (msg) std::memset(msg, 0, 48);
    return 0;
}
MS_SHIM int     s_GetMessageW(void* msg, void*, uint32_t, uint32_t) {
    if (msg) std::memset(msg, 0, 48);
    return 0;
}
MS_SHIM int     s_TranslateMessage(const void*) { return 0; }
MS_SHIM int64_t s_DispatchMessageA(const void*) { return 0; }
MS_SHIM int64_t s_DispatchMessageW(const void*) { return 0; }
MS_SHIM int     s_PostMessageA(void*, uint32_t, uint64_t, int64_t) { return 1; }
MS_SHIM int     s_PostMessageW(void*, uint32_t, uint64_t, int64_t) { return 1; }
MS_SHIM int64_t s_SendMessageA(void*, uint32_t, uint64_t, int64_t) { return 0; }
MS_SHIM int64_t s_SendMessageW(void*, uint32_t, uint64_t, int64_t) { return 0; }
MS_SHIM void    s_PostQuitMessage(int) {}

MS_SHIM int32_t s_D3D12ConfigureVirtualMemoryX(void* cfg) {
    std::fprintf(stderr, "[SCARLETT] D3D12ConfigureVirtualMemoryX(%p) -> S_OK\n", cfg);
    return 0;
}
// --- Stage 10: Native ID3D12DeviceX Core COM Runtime ---
#pragma pack(push, 1)
struct D3D12HeapProps {
    uint32_t Type;
    uint32_t CPUPageProperty;
    uint32_t MemoryPoolPreference;
    uint32_t CreationNodeMask;
    uint32_t VisibleNodeMask;
};

struct D3D12ResourceAllocInfo {
    uint64_t SizeInBytes;
    uint64_t Alignment;
};

struct D3D12ResourceDesc {
    uint32_t Dimension;
    uint32_t pad0;
    uint64_t Alignment;
    uint64_t Width;
    uint32_t Height;
    uint16_t DepthOrArraySize;
    uint16_t MipLevels;
    uint32_t Format;
    uint32_t SampleCount;
    uint32_t SampleQuality;
    uint32_t Layout;
    uint32_t Flags;
    uint32_t pad1;
};

struct D3D12DescriptorHeapDesc {
    uint32_t Type;
    uint32_t NumDescriptors;
    uint32_t Flags;
    uint32_t NodeMask;
};

struct D3D12HeapDesc {
    uint64_t       SizeInBytes;
    D3D12HeapProps Properties;
    uint32_t       pad0;
    uint64_t       Alignment;
    uint32_t       Flags;
    uint32_t       pad1;
};

struct D3D12PlacedSubresourceFootprint {
    uint64_t Offset;
    uint32_t Format;
    uint32_t Width;
    uint32_t Height;
    uint32_t Depth;
    uint32_t RowPitch;
};
#pragma pack(pop)

static_assert(sizeof(D3D12HeapProps) == 20, "D3D12HeapProps must be 20 bytes");
static_assert(sizeof(D3D12ResourceDesc) == 56, "D3D12ResourceDesc must be 56 bytes");

static TracedComObj* g_d3d_device = nullptr;
static std::atomic<uint64_t> g_gpu_va_cursor{0x4000000000ULL}; // Sub-40-bit GPU VA arena (256 GB..1 TB)
static std::atomic<uint64_t> g_desc_va_cursor{0x6000000000ULL};
static std::mutex g_d3d_mtx;

static void* alloc_gpu_va(size_t bytes) {
    size_t aligned = (bytes + 0xFFFFULL) & ~0xFFFFULL;
    if (aligned == 0) aligned = 0x10000;
    // Clamp absurd single allocations while keeping MAP_NORESERVE lazy paging
    if (aligned > (4ULL * 1024 * 1024 * 1024)) aligned = 256ULL * 1024 * 1024;
    void* hint = reinterpret_cast<void*>(g_gpu_va_cursor.fetch_add(aligned + 0x10000));
    void* p = mmap(hint, aligned, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    return (p == MAP_FAILED) ? nullptr : p;
}

static uint64_t dxgi_surface_bytes(uint32_t fmt, uint64_t w, uint64_t h, uint64_t depth) {
    // BC1 (70-72), BC4 (79-81): 8 bytes per 4x4 block (0.5 Bpp)
    if ((fmt >= 70 && fmt <= 72) || (fmt >= 79 && fmt <= 81)) {
        return ((w + 3) / 4) * ((h + 3) / 4) * 8ULL * depth;
    }
    // BC2/BC3 (73-78), BC5 (82-84), BC6H/BC7 (94-99): 16 bytes per 4x4 block (1 Bpp)
    if ((fmt >= 73 && fmt <= 78) || (fmt >= 82 && fmt <= 84) || (fmt >= 94 && fmt <= 99)) {
        return ((w + 3) / 4) * ((h + 3) / 4) * 16ULL * depth;
    }
    uint64_t bpp = 4;
    if (fmt >= 1 && fmt <= 4) bpp = 16;          // R32G32B32A32
    else if (fmt >= 5 && fmt <= 8) bpp = 12;     // R32G32B32
    else if (fmt >= 9 && fmt <= 18) bpp = 8;     // R16G16B16A16 / R32G32
    else if ((fmt >= 48 && fmt <= 59) || fmt == 85 || fmt == 86 || fmt == 115) bpp = 2; // R16 / R8G8 / D16
    else if (fmt >= 60 && fmt <= 66) bpp = 1;    // R8 / A8
    return w * h * depth * bpp;
}
static size_t estimate_resource_bytes(const D3D12ResourceDesc* d) {
    if (!d) return 4096;
    if (d->Dimension == 1) return std::max<size_t>(d->Width, 4096);
    uint64_t w = std::max<uint64_t>(d->Width, 1);
    uint64_t h = std::max<uint64_t>(d->Height, 1);
    uint64_t depth = std::max<uint64_t>(d->DepthOrArraySize, 1);
    uint64_t sz = dxgi_surface_bytes(d->Format, w, h, depth);
    if (d->MipLevels != 1) sz = (sz * 4ULL) / 3ULL;
    return static_cast<size_t>(std::max<uint64_t>(sz, 4096));
}

MS_SHIM int32_t s_D3D12Obj_SetName(void*, const uint16_t*) { return 0; }
MS_SHIM int32_t s_D3D12Child_GetDevice(void*, const Guid*, void** out) {
    if (out) *out = g_d3d_device;
    return 0;
}

// --- ID3DBlob ---
struct D3DBlobState {
    std::vector<uint8_t> data;
};
static std::unordered_map<void*, D3DBlobState*> g_blobs;

MS_SHIM void* s_D3DBlob_GetBufferPointer(void* self) {
    std::lock_guard<std::mutex> lk(g_d3d_mtx);
    auto it = g_blobs.find(self);
    return (it != g_blobs.end()) ? it->second->data.data() : nullptr;
}
MS_SHIM size_t s_D3DBlob_GetBufferSize(void* self) {
    std::lock_guard<std::mutex> lk(g_d3d_mtx);
    auto it = g_blobs.find(self);
    return (it != g_blobs.end()) ? it->second->data.size() : 0;
}
static TracedComObj* make_d3d_blob(size_t sz) {
    auto* obj = make_traced_com("ID3DBlob", 8);
    auto* st = new D3DBlobState{};
    st->data.resize(sz ? sz : 64, 0);
    { std::lock_guard<std::mutex> lk(g_d3d_mtx); g_blobs[obj] = st; }
    obj->vtbl[3] = reinterpret_cast<void*>(s_D3DBlob_GetBufferPointer);
    obj->vtbl[4] = reinterpret_cast<void*>(s_D3DBlob_GetBufferSize);
    return obj;
}

// --- ID3D12Fence ---
struct D3DFenceState {
    std::atomic<uint64_t> value{0};
    std::mutex mtx;
    std::vector<std::pair<uint64_t, void*>> waiters;
};
static std::unordered_map<void*, D3DFenceState*> g_fences;

MS_SHIM uint64_t s_D3D12Fence_GetCompletedValue(void* self) {
    std::lock_guard<std::mutex> lk(g_d3d_mtx);
    auto it = g_fences.find(self);
    return (it != g_fences.end()) ? it->second->value.load(std::memory_order_acquire) : 0;
}
MS_SHIM int32_t s_D3D12Fence_SetEventOnCompletion(void* self, uint64_t val, void* hEvent) {
    D3DFenceState* st = nullptr;
    { std::lock_guard<std::mutex> lk(g_d3d_mtx); auto it = g_fences.find(self); if (it != g_fences.end()) st = it->second; }
    if (!st) return 0;
    std::lock_guard<std::mutex> flk(st->mtx);
    if (st->value.load(std::memory_order_acquire) >= val) {
        if (hEvent) s_SetEvent(hEvent);
    } else if (hEvent) {
        st->waiters.push_back({val, hEvent});
    }
    return 0;
}
MS_SHIM int32_t s_D3D12Fence_Signal(void* self, uint64_t val) {
    D3DFenceState* st = nullptr;
    { std::lock_guard<std::mutex> lk(g_d3d_mtx); auto it = g_fences.find(self); if (it != g_fences.end()) st = it->second; }
    if (!st) return 0;
    std::lock_guard<std::mutex> flk(st->mtx);
    st->value.store(val, std::memory_order_release);
    auto it = st->waiters.begin();
    while (it != st->waiters.end()) {
        if (val >= it->first) {
            s_SetEvent(it->second);
            it = st->waiters.erase(it);
        } else {
            ++it;
        }
    }
    return 0;
}
MS_SHIM const uint64_t* s_D3D12Fence_GetCompletedValuePtr(void* self) {
    static uint64_t g_fallback_fence_val = 0;
    D3DFenceState* st = nullptr;
    {
        std::lock_guard<std::mutex> lk(g_d3d_mtx);
        auto it = g_fences.find(self);
        if (it != g_fences.end()) st = it->second;
    }
    if (!st) return &g_fallback_fence_val;
    static_assert(sizeof(st->value) == sizeof(uint64_t), "atomic<uint64_t> must be 8 bytes");
    return reinterpret_cast<const uint64_t*>(&st->value);
}
static TracedComObj* make_d3d_fence(uint64_t init_val) {
    auto* obj = make_traced_com("ID3D12Fence", 16);
    auto* st = new D3DFenceState{};
    st->value.store(init_val);
    { std::lock_guard<std::mutex> lk(g_d3d_mtx); g_fences[obj] = st; }
    obj->vtbl[6]  = reinterpret_cast<void*>(s_D3D12Obj_SetName);
    obj->vtbl[7]  = reinterpret_cast<void*>(s_D3D12Child_GetDevice);
    obj->vtbl[8]  = reinterpret_cast<void*>(s_D3D12Fence_GetCompletedValue);
    obj->vtbl[9]  = reinterpret_cast<void*>(s_D3D12Fence_SetEventOnCompletion);
    obj->vtbl[10] = reinterpret_cast<void*>(s_D3D12Fence_Signal);
    obj->vtbl[12] = reinterpret_cast<void*>(s_D3D12Fence_GetCompletedValuePtr);
    return obj;
}

// --- ID3D12CommandQueue ---
static std::atomic<uint64_t> g_exec_cmd_count{0};
MS_SHIM void s_D3D12Queue_ExecuteCommandLists(void*, uint32_t num, void**) {
    uint64_t c = g_exec_cmd_count.fetch_add(1) + 1;
    if (c <= 5 || (c % 100) == 0) {
        std::fprintf(stderr, "[D3D12-QUEUE] ExecuteCommandLists #%lu (count=%u)\n", c, num);
    }
}
static std::atomic<uint32_t> g_qsig_logs{0};
MS_SHIM int32_t s_D3D12Queue_Signal(void* q, void* fence, uint64_t val) {
    uint32_t n = g_qsig_logs.fetch_add(1) + 1;
    if (n <= 12) {
        std::fprintf(stderr, "[D3D12-QUEUE] Signal #%u(q=%p, fence=%p, val=%lu)\n", n, q, fence, val);
    }
    return fence ? s_D3D12Fence_Signal(fence, val) : 0;
}
MS_SHIM int32_t s_D3D12Queue_Wait(void*, void*, uint64_t) { return 0; }
static std::atomic<uint32_t> g_ts_freq_logs{0};
MS_SHIM int32_t s_D3D12Queue_GetTimestampFrequency(void* self, uint64_t* out) {
    uint32_t n = g_ts_freq_logs.fetch_add(1) + 1;
    if (n <= 12) {
        std::fprintf(stderr, "[D3D12] Queue::GetTimestampFrequency #%u(self=%p, out=%p)\n", n, self, out);
    }
    if (out && reinterpret_cast<uintptr_t>(out) >= 0x10000ULL) {
        *out = 100000000ULL;
    }
    return 0;
}
MS_SHIM int32_t s_D3D12Queue_GetClockCalibration(void*, uint64_t* gpu, uint64_t* cpu) {
    int64_t now = 0; s_QueryPerformanceCounter(&now);
    if (gpu) *gpu = static_cast<uint64_t>(now) / 10ULL;
    if (cpu) *cpu = static_cast<uint64_t>(now);
    return 0;
}
static std::atomic<uint64_t> g_present_count{0};
static std::atomic<int64_t>  g_present_start_ns{0};
static std::atomic<uint32_t> g_q35_logs{0};
static bool lookup_d3d_resource_info(void* res, uint64_t& w, uint32_t& h, uint32_t& fmt, void*& va, size_t& sz);
static std::atomic<uint64_t> g_draw_inst_count{0};
MS_SHIM int32_t s_D3D12Queue_PresentX_32(void*, uint32_t plane_count, const void* pPlanes, const void* pParams) {
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    int64_t now_ns = static_cast<int64_t>(ts.tv_sec) * 1000000000LL + ts.tv_nsec;
    int64_t expected = 0;
    g_present_start_ns.compare_exchange_strong(expected, now_ns);
    int64_t start_ns = g_present_start_ns.load();
    uint64_t frame = g_present_count.fetch_add(1) + 1;
    if (frame <= 3) {
        std::fprintf(stderr, "[PRESENTX-PROBE #%lu] planes=%u pPlanes=%p pParams=%p\n",
                     frame, plane_count, pPlanes, pParams);
        if (pPlanes && reinterpret_cast<uintptr_t>(pPlanes) >= 0x10000ULL) {
            const auto* q = reinterpret_cast<const uint64_t*>(pPlanes);
            std::fprintf(stderr, "  pPlanes[0..7]: %016lx %016lx %016lx %016lx | %016lx %016lx %016lx %016lx\n",
                         q[0], q[1], q[2], q[3], q[4], q[5], q[6], q[7]);
        }
        if (pParams && reinterpret_cast<uintptr_t>(pParams) >= 0x10000ULL) {
            const auto* q = reinterpret_cast<const uint64_t*>(pParams);
            std::fprintf(stderr, "  pParams[0..7]: %016lx %016lx %016lx %016lx | %016lx %016lx %016lx %016lx\n",
                         q[0], q[1], q[2], q[3], q[4], q[5], q[6], q[7]);
        }
    }
    pump_pending_xasync();
    if (frame % 300 == 0 || frame == 120) {
        static uint64_t p_di = 0, p_dr = 0, p_dp = 0, p_q31 = 0, p_ac = 0;
        uint64_t c_di = g_diag_draw_idx.load(), c_dr = g_ds_req_count.load();
        uint64_t c_dp = g_ds_phys_writes.load(), c_q31 = g_diag_q31.load(), c_ac = g_anim_clamp_hits.load();
        std::fprintf(stderr, "[HEARTBEAT @ Frame #%lu] draw_idx=%lu(+%lu) ds_req=%lu(+%lu) ds_phys=%lu(+%lu) q31=%lu(+%lu) ei=%lu dm=%lu anim_clamps=%lu(+%lu)\n",
                     frame, c_di, c_di - p_di, c_dr, c_dr - p_dr, c_dp, c_dp - p_dp, c_q31, c_q31 - p_q31,
                     g_ei_total.load(std::memory_order_relaxed), g_dm_total.load(std::memory_order_relaxed), c_ac, c_ac - p_ac);
        uint64_t d_dr = c_dr - p_dr;
        p_di = c_di; p_dr = c_dr; p_dp = c_dp; p_q31 = c_q31; p_ac = c_ac;
        if (frame == 120 || frame == 1800 || frame == 2400 || frame == 3000) dump_stalled_waits(frame);
        static uint32_t s_snaps_done = 0;
        if (g_ei_total.load(std::memory_order_relaxed) == 0 && c_dr > 20000 && d_dr == 0 && s_snaps_done < 2) {
            ++s_snaps_done;
            dump_stalled_waits(frame);
            dump_all_threads_snapshot(frame);
        }
        std::fflush(stderr);
    }
    if (frame <= 10 || (frame % 30) == 0) {
        double secs = (now_ns > start_ns) ? (static_cast<double>(now_ns - start_ns) / 1e9) : 0.0;
        double fps = (secs > 0.001) ? (static_cast<double>(frame) / secs) : 0.0;
        std::fprintf(stderr, "[PRESENTX] Frame #%lu (planes=%u, elapsed=%.2fs, avg_fps=%.1f, draws=%lu)\n",
                     frame, plane_count, secs, fps, g_draw_inst_count.load());
        std::fflush(stderr);
    }
    ScarlettVkWindow::instance().start_if_enabled();
    uint64_t bb_w = 0; uint32_t bb_h = 0, bb_fmt = 0; void* bb_va = nullptr; size_t bb_sz = 0;
    if (plane_count > 0 && pPlanes && reinterpret_cast<uintptr_t>(pPlanes) >= 0x10000ULL) {
        const auto* pq = reinterpret_cast<const uint64_t*>(pPlanes);
        uintptr_t pp_res = pq[2];
        if (pp_res >= 0x10000ULL && msync(reinterpret_cast<void*>(pp_res & ~0xFFFULL), 4096, MS_ASYNC) == 0) {
            void* res_ptr = *reinterpret_cast<void* const*>(pp_res);
            if (!lookup_d3d_resource_info(res_ptr, bb_w, bb_h, bb_fmt, bb_va, bb_sz)) {
                lookup_d3d_resource_info(reinterpret_cast<void*>(pp_res), bb_w, bb_h, bb_fmt, bb_va, bb_sz);
            }
            if (frame <= 3) {
                std::fprintf(stderr, "  [PRESENTX-BB #%lu] ppRes=0x%lx -> res=%p (%lux%u fmt=%u va=%p sz=%zu)\n",
                             frame, pp_res, res_ptr, bb_w, bb_h, bb_fmt, bb_va, bb_sz);
            }
        }
    }
    double secs_live = (now_ns > start_ns) ? (static_cast<double>(now_ns - start_ns) / 1e9) : 0.0;
    double fps_live = (secs_live > 0.001) ? (static_cast<double>(frame) / secs_live) : 0.0;
    g_live_frame.store(frame, std::memory_order_relaxed);
    {
        uint64_t cf = g_cap_frame.load(std::memory_order_relaxed);
        if (cf == 0 && (g_ei_total.load(std::memory_order_relaxed) >= 1 || g_dm_total.load(std::memory_order_relaxed) >= 1)) {
            uint64_t target = frame + 1;
            if (g_cap_frame.compare_exchange_strong(cf, target)) {
                std::fprintf(stderr, "\n[3D-CAP] Armed single-frame 3D capture for Frame #%lu (ei_total=%lu dm_total=%lu)\n",
                             target, g_ei_total.load(), g_dm_total.load());
                std::fflush(stderr);
            }
        } else if (cf != 0 && frame == cf + 1) {
            std::fprintf(stderr,
                "\n=== [3D-FRAME-SUMMARY Frame #%lu] DrawInst=%u DrawIndexed=%u ExecuteIndirect=%u DispatchMesh=%u Dispatch=%u ===\n",
                cf, g_cap_draw_cnt.load(), g_cap_di_cnt.load(), g_cap_ei_cnt.load(), g_cap_dm_cnt.load(), g_cap_disp_cnt.load());
            std::fflush(stderr);
        }
        static bool s_ei_recap = false;
        if (!s_ei_recap && cf != 0 && frame > cf + 2 && g_ei_total.load(std::memory_order_relaxed) >= 1) {
            s_ei_recap = true;
            g_cap_draw_cnt.store(0); g_cap_di_cnt.store(0); g_cap_ei_cnt.store(0); g_cap_dm_cnt.store(0); g_cap_disp_cnt.store(0);
            g_cap_draw_logged.store(0); g_cap_di_logged.store(0); g_cap_ei_logged.store(0); g_cap_dm_logged.store(0);
            g_cap_frame.store(frame + 1, std::memory_order_relaxed);
            std::fprintf(stderr, "\n[3D-CAP] Re-armed live 3D capture for Frame #%lu (ei_total=%lu dm_total=%lu)\n",
                         frame + 1, g_ei_total.load(), g_dm_total.load());
            std::fflush(stderr);
        }
    }
    ScarlettVkWindow::instance().on_present(frame, fps_live, bb_w, bb_h, bb_fmt, bb_va, bb_sz);
    return 0;
}
MS_SHIM int32_t s_D3D12Queue_FrameToken_35(void*, uint32_t count, const void*, uint64_t token, uint32_t flags) {
    uint32_t n = g_q35_logs.fetch_add(1) + 1;
    if (n <= 4) {
        std::fprintf(stderr, "[D3D12X] Queue::slot_35 #%u(count=%u, token=0x%lx, flags=0x%x)\n",
                     n, count, token, flags);
    }
    return 0;
}
struct TileRangeX {
    uint32_t op;        // 1 = MAP, 2 = UNMAP
    uint32_t src_page;  // 64KB page index in heap_va
    uint32_t num_pages; // count of 64KB pages
};
struct TileMappingDescX {
    uint64_t dest_va;
    uint32_t num_ranges;
    uint32_t pad0c;
    const TileRangeX* ranges;
};
static std::atomic<uint64_t> g_q31_calls{0};
MS_SHIM int32_t s_D3D12Queue_UpdatePageMappings_31(void*, uint32_t desc_count, const TileMappingDescX* descs,
                                                   void* heap_va, uint32_t flags, uint64_t) {
    uint64_t seq = g_q31_calls.fetch_add(1) + 1;
    g_diag_q31.fetch_add(1);
    if (!descs || desc_count == 0) return 0;

    uintptr_t heap_base = reinterpret_cast<uintptr_t>(heap_va) & ~0xFFFFULL;
    const std::vector<uint64_t>* heap_pfns_ptr = nullptr;
    std::vector<uint64_t> heap_pfns_copy;
    {
        std::lock_guard<std::mutex> hlk(g_xmem_heaps_mtx);
        auto it = g_xmem_mapped_heaps.find(heap_base);
        if (it != g_xmem_mapped_heaps.end()) heap_pfns_ptr = &it->second;
    }

    uint64_t mapped_pgs = 0, unmapped_pgs = 0;
    for (uint32_t d = 0; d < desc_count; ++d) {
        uintptr_t cur_va = descs[d].dest_va & ~0xFFFFULL;
        const TileRangeX* ranges = descs[d].ranges;
        uint32_t nr = descs[d].num_ranges;
        if (!cur_va || !ranges || nr == 0) continue;
        if (cur_va >= 0x2457000000ULL && cur_va < 0x2458000000ULL) {
            std::fprintf(stderr, "[WATCH-24575] Q31 va=0x%lx nr=%u op0=%u pgs0=%u heap=%p\n",
                         cur_va, nr, ranges[0].op, ranges[0].num_pages, heap_va);
            std::fflush(stderr);
        }

        uint32_t r = 0;
        while (r < nr) {
            uint32_t op = ranges[r].op;
            if (op == 2) {
                uint64_t pgs = ranges[r].num_pages;
                while (r + 1 < nr && ranges[r + 1].op == 2) {
                    ++r;
                    pgs += ranges[r].num_pages;
                }
                size_t bytes = static_cast<size_t>(pgs) * 0x10000ULL;
                void* p = mmap(reinterpret_cast<void*>(cur_va), bytes, PROT_NONE,
                               MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
                if (p == MAP_FAILED) {
                    std::fprintf(stderr, "[D3D12X-VMAP] ERROR: unmap va=0x%lx pgs=%lu errno=%d\n", cur_va, pgs, errno);
                }
                cur_va += bytes;
                unmapped_pgs += pgs;
                ++r;
            } else if (op == 1) {
                // Collect contiguous PFN runs across adjacent MAP ranges
                std::vector<uint64_t> pfns;
                {
                    std::lock_guard<std::mutex> hlk(g_xmem_heaps_mtx);
                    auto it = g_xmem_mapped_heaps.find(heap_base);
                    if (it != g_xmem_mapped_heaps.end()) {
                        const auto& hp = it->second;
                        while (r < nr && ranges[r].op == 1) {
                            uint32_t sp = ranges[r].src_page;
                            uint32_t np = ranges[r].num_pages;
                            for (uint32_t k = 0; k < np; ++k) {
                                pfns.push_back((sp + k < hp.size()) ? hp[sp + k] : 0ULL);
                            }
                            ++r;
                        }
                    } else {
                        while (r < nr && ranges[r].op == 1) {
                            cur_va += static_cast<size_t>(ranges[r].num_pages) * 0x10000ULL;
                            ++r;
                        }
                    }
                }
                size_t i = 0;
                while (i < pfns.size()) {
                    uint64_t p0 = pfns[i];
                    size_t run = 1;
                    if (p0 == 0 || p0 == ~0ULL) {
                        while (i + run < pfns.size() && (pfns[i + run] == 0 || pfns[i + run] == ~0ULL)) ++run;
                        cur_va += run * 0x10000ULL;
                    } else {
                        while (i + run < pfns.size() && pfns[i + run] == p0 + static_cast<uint64_t>(run) * 0x10ULL) ++run;
                        int fd = xmem_ensure_phys_fd(((p0 + static_cast<uint64_t>(run) * 0x10ULL) + 0xFULL) >> 4);
                        if (fd >= 0) {
                            void* p = mmap(reinterpret_cast<void*>(cur_va), run * 0x10000ULL,
                                           PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED,
                                           fd, static_cast<off_t>(p0) * 0x1000LL);
                            if (p == MAP_FAILED) {
                                std::fprintf(stderr, "[D3D12X-VMAP] ERROR: map va=0x%lx pfn=0x%lx run=%zu errno=%d\n",
                                             cur_va, p0, run, errno);
                            }
                        }
                        cur_va += run * 0x10000ULL;
                        mapped_pgs += run;
                    }
                    i += run;
                }
            } else {
                static std::atomic<uint32_t> s_unk_op{0};
                if (s_unk_op.fetch_add(1) < 8) {
                    std::fprintf(stderr, "[D3D12X-VMAP] WARN: unknown op=%u src=%u np=%u\n",
                                 op, ranges[r].src_page, ranges[r].num_pages);
                }
                cur_va += static_cast<size_t>(ranges[r].num_pages) * 0x10000ULL;
                ++r;
            }
        }
    }
    if (seq <= 12) {
        std::fprintf(stderr, "[D3D12X-VMAP #%lu] descs=%u heap=%p flags=0x%x va0=0x%lx mapped=%lu unmapped=%lu\n",
                     seq, desc_count, heap_va, flags, descs[0].dest_va, mapped_pgs, unmapped_pgs);
    }
    (void)heap_pfns_ptr; (void)heap_pfns_copy;
    return 0;
}
static TracedComObj* make_d3d_queue() {
    auto* obj = make_traced_com("ID3D12CommandQueueX", 48);
    obj->vtbl[6]  = reinterpret_cast<void*>(s_D3D12Obj_SetName);
    obj->vtbl[7]  = reinterpret_cast<void*>(s_D3D12Child_GetDevice);
    obj->vtbl[10] = reinterpret_cast<void*>(s_D3D12Queue_ExecuteCommandLists);
    obj->vtbl[11] = reinterpret_cast<void*>(s_D3D12Obj_SetName);
    obj->vtbl[12] = reinterpret_cast<void*>(s_D3D12Obj_SetName);
    obj->vtbl[13] = reinterpret_cast<void*>(s_D3D12Obj_SetName);
    // Xbox Scarlett ID3D12CommandQueue shifts Signal..GetClockCalibration by +2 (slots 16..19).
    obj->vtbl[16] = reinterpret_cast<void*>(s_D3D12Queue_Signal);
    obj->vtbl[17] = reinterpret_cast<void*>(s_D3D12Queue_Wait);
    obj->vtbl[18] = reinterpret_cast<void*>(s_D3D12Queue_GetTimestampFrequency);
    obj->vtbl[19] = reinterpret_cast<void*>(s_D3D12Queue_GetClockCalibration);
    obj->vtbl[31] = reinterpret_cast<void*>(s_D3D12Queue_UpdatePageMappings_31);
    obj->vtbl[32] = reinterpret_cast<void*>(s_D3D12Queue_PresentX_32);
    obj->vtbl[35] = reinterpret_cast<void*>(s_D3D12Queue_FrameToken_35);
    return obj;
}

// --- ID3D12DescriptorHeap ---
struct D3DDescHeapState {
    D3D12DescriptorHeapDesc desc;
    uint64_t start_va;
};
static std::unordered_map<void*, D3DDescHeapState*> g_desc_heaps;

MS_SHIM void* s_D3D12DescHeap_GetDesc(void* a1, void* a2) {
    std::lock_guard<std::mutex> lk(g_d3d_mtx);
    bool a2_is_self = (g_desc_heaps.count(a2) != 0);
    void* self = a2_is_self ? a2 : a1;
    void* sret = a2_is_self ? a1 : a2;
    auto it = g_desc_heaps.find(self);
    if (it != g_desc_heaps.end() && sret) std::memcpy(sret, &it->second->desc, sizeof(D3D12DescriptorHeapDesc));
    return sret;
}
static std::atomic<uint32_t> g_ghs_logs{0};
MS_SHIM uint64_t s_D3D12DescHeap_GetHandleStart(void* a1, void* a2) {
    std::lock_guard<std::mutex> lk(g_d3d_mtx);
    auto it2 = g_desc_heaps.find(a2);
    if (it2 != g_desc_heaps.end() && a1) {
        *reinterpret_cast<uint64_t*>(a1) = it2->second->start_va;
        if (g_ghs_logs.fetch_add(1) < 8) {
            std::fprintf(stderr, "[D3D12] DescHeap::GetHandleStart(sret=%p, this=%p) -> 0x%lx\n",
                         a1, a2, it2->second->start_va);
        }
        return reinterpret_cast<uint64_t>(a1);
    }
    auto it1 = g_desc_heaps.find(a1);
    uint64_t va = (it1 != g_desc_heaps.end()) ? it1->second->start_va : 0x6000000000ULL;
    if (g_ghs_logs.fetch_add(1) < 8) {
        std::fprintf(stderr, "[D3D12] DescHeap::GetHandleStart(this=%p) -> 0x%lx\n", a1, va);
    }
    return va;
}
static TracedComObj* make_d3d_desc_heap(const D3D12DescriptorHeapDesc* d) {
    auto* obj = make_traced_com("ID3D12DescriptorHeap", 16);
    auto* st = new D3DDescHeapState{};
    if (d) st->desc = *d;
    uint64_t title_va = 0;
    if (d) {
        uint64_t cand = *reinterpret_cast<const uint64_t*>(reinterpret_cast<const uint8_t*>(d) + 0x10);
        if (cand >= 0x100000000ULL && cand < 0x10000000000ULL && (cand & 0x3F) == 0) {
            title_va = cand;
        }
    }
    if (title_va) {
        st->start_va = title_va;
    } else {
        size_t span = std::max<size_t>(st->desc.NumDescriptors, 64) * 32ULL;
        size_t aligned = (span + 0xFFFFULL) & ~0xFFFFULL;
        uint64_t hint = g_desc_va_cursor.fetch_add(aligned + 0x10000);
        void* mapped = mmap(reinterpret_cast<void*>(hint), aligned, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
        st->start_va = (mapped != MAP_FAILED) ? reinterpret_cast<uint64_t>(mapped) : hint;
    }
    { std::lock_guard<std::mutex> lk(g_d3d_mtx); g_desc_heaps[obj] = st; }
    obj->vtbl[6]  = reinterpret_cast<void*>(s_D3D12Obj_SetName);
    obj->vtbl[7]  = reinterpret_cast<void*>(s_D3D12Child_GetDevice);
    obj->vtbl[8]  = reinterpret_cast<void*>(s_D3D12DescHeap_GetDesc);
    obj->vtbl[9]  = reinterpret_cast<void*>(s_D3D12DescHeap_GetHandleStart);
    obj->vtbl[10] = reinterpret_cast<void*>(s_D3D12DescHeap_GetHandleStart);
    return obj;
}

// --- ID3D12Heap & ID3D12Resource ---
struct D3DHeapState {
    D3D12HeapDesc desc;
    void*         base_va;
};
struct D3DResourceState {
    D3D12ResourceDesc desc;
    void*             va;
    size_t            size;
};
static std::unordered_map<void*, D3DHeapState*>     g_d3d_heaps;
static std::unordered_map<void*, D3DResourceState*> g_d3d_resources;
static bool find_d3d_resource_by_va(uint64_t target_va, void*& out_res, uint64_t& w, uint32_t& h, uint32_t& fmt, size_t& sz) {
    if (!target_va) return false;
    std::lock_guard<std::mutex> lk(g_d3d_mtx);
    for (const auto& kv : g_d3d_resources) {
        if (!kv.second || !kv.second->va) continue;
        uint64_t base = reinterpret_cast<uint64_t>(kv.second->va);
        if (target_va >= base && target_va < base + std::max<size_t>(kv.second->size, 4096)) {
            out_res = kv.first;
            w = kv.second->desc.Width;
            h = kv.second->desc.Height;
            fmt = kv.second->desc.Format;
            sz = kv.second->size;
            return true;
        }
    }
    return false;
}
static bool lookup_d3d_resource_info(void* res, uint64_t& w, uint32_t& h, uint32_t& fmt, void*& va, size_t& sz) {
    if (!res) return false;
    std::lock_guard<std::mutex> lk(g_d3d_mtx);
    auto it = g_d3d_resources.find(res);
    if (it == g_d3d_resources.end() || !it->second) return false;
    w = it->second->desc.Width;
    h = it->second->desc.Height;
    fmt = it->second->desc.Format;
    va = it->second->va;
    sz = it->second->size;
    return true;
}

MS_SHIM int32_t s_D3D12Res_Map(void* self, uint32_t, const void*, void** ppData) {
    std::lock_guard<std::mutex> lk(g_d3d_mtx);
    auto it = g_d3d_resources.find(self);
    if (ppData) *ppData = (it != g_d3d_resources.end()) ? it->second->va : nullptr;
    return 0;
}
MS_SHIM void s_D3D12Res_Unmap(void*, uint32_t, const void*) {}
MS_SHIM void* s_D3D12Res_GetDesc(void* a1, void* a2) {
    std::lock_guard<std::mutex> lk(g_d3d_mtx);
    bool a2_is_self = (g_d3d_resources.count(a2) != 0);
    void* self = a2_is_self ? a2 : a1;
    void* sret = a2_is_self ? a1 : a2;
    auto it = g_d3d_resources.find(self);
    if (it != g_d3d_resources.end() && sret) std::memcpy(sret, &it->second->desc, sizeof(D3D12ResourceDesc));
    return sret;
}
MS_SHIM uint64_t s_D3D12Res_GetGPUVA(void* self) {
    std::lock_guard<std::mutex> lk(g_d3d_mtx);
    auto it = g_d3d_resources.find(self);
    return (it != g_d3d_resources.end()) ? reinterpret_cast<uint64_t>(it->second->va) : 0;
}
static TracedComObj* make_d3d_resource(const D3D12ResourceDesc* d, void* existing_va) {
    auto* obj = make_traced_com("ID3D12ResourceX", 24);
    auto* st = new D3DResourceState{};
    if (d) st->desc = *d;
    st->size = estimate_resource_bytes(d);
    st->va   = existing_va ? existing_va : alloc_gpu_va(st->size);
    { std::lock_guard<std::mutex> lk(g_d3d_mtx); g_d3d_resources[obj] = st; }
    obj->vtbl[6]  = reinterpret_cast<void*>(s_D3D12Obj_SetName);
    obj->vtbl[7]  = reinterpret_cast<void*>(s_D3D12Child_GetDevice);
    obj->vtbl[8]  = reinterpret_cast<void*>(s_D3D12Res_Map);
    obj->vtbl[9]  = reinterpret_cast<void*>(s_D3D12Res_Unmap);
    obj->vtbl[10] = reinterpret_cast<void*>(s_D3D12Res_GetDesc);
    obj->vtbl[11] = reinterpret_cast<void*>(s_D3D12Res_GetGPUVA);
    return obj;
}

MS_SHIM int32_t s_D3D12CmdAlloc_Reset(void*) { return 0; }
struct D3DCmdListObj {
    void**   vtbl;
    uint64_t inline_fields[511]{}; // 4 KB total so Scarlett inline cmdlist writes never clobber adjacent vtbls
};
static std::unordered_map<void*, uintptr_t> g_cmdlist_pm4_base;
static void reset_cmdlist_pm4(void* self) {
    if (!self) return;
    uintptr_t base_va = 0;
    {
        std::lock_guard<std::mutex> lk(g_d3d_mtx);
        auto it = g_cmdlist_pm4_base.find(self);
        if (it != g_cmdlist_pm4_base.end()) base_va = it->second;
    }
    if (base_va) {
        auto* obj = reinterpret_cast<D3DCmdListObj*>(self);
        obj->inline_fields[2] = base_va; // +0x18: m_pCurrent
        obj->inline_fields[5] = base_va + (2ULL * 1024 * 1024) - 65536; // +0x30: m_pLimit
    }
}
MS_SHIM int32_t s_D3D12CmdList_QueryInterface(void* self, const Guid*, void** out) {
    if (out) *out = self;
    return 0;
}
static std::atomic<uint64_t> g_pm4_closes{0};
static std::atomic<uint64_t> g_pm4_nonempty{0};
static std::atomic<uint64_t> g_pm4_bytes_total{0};
MS_SHIM int32_t s_D3D12CmdList_Close(void* self) {
    uint64_t cc = g_pm4_closes.fetch_add(1) + 1;
    if (self) {
        uintptr_t base_va = 0;
        {
            std::lock_guard<std::mutex> lk(g_d3d_mtx);
            auto it = g_cmdlist_pm4_base.find(self);
            if (it != g_cmdlist_pm4_base.end()) base_va = it->second;
        }
        if (base_va) {
            auto* obj = reinterpret_cast<D3DCmdListObj*>(self);
            uintptr_t cur = obj->inline_fields[2];
            uint64_t written = (cur > base_va && cur <= base_va + (2ULL * 1024 * 1024)) ? (cur - base_va) : 0;
            if (written > 0) {
                uint64_t ne = g_pm4_nonempty.fetch_add(1) + 1;
                uint64_t tot = g_pm4_bytes_total.fetch_add(written) + written;
                if (ne <= 6 || (ne % 200) == 0) {
                    const auto* dw = reinterpret_cast<const uint32_t*>(base_va);
                    uint32_t n = static_cast<uint32_t>(std::min<uint64_t>(written / 4, 8));
                    std::fprintf(stderr, "[PM4-CLOSE #%lu/%lu] bytes=%lu (total=%.2f MB) dw:", ne, cc, written, tot / 1048576.0);
                    for (uint32_t i = 0; i < n; ++i) std::fprintf(stderr, " %08x", dw[i]);
                    std::fprintf(stderr, "\n");
                }
            } else if (cc <= 3) {
                std::fprintf(stderr, "[PM4-CLOSE empty #%lu] base=0x%lx cur=0x%lx f0=0x%lx f1=0x%lx f3=0x%lx f4=0x%lx\n",
                             cc, base_va, cur, obj->inline_fields[0], obj->inline_fields[1], obj->inline_fields[3], obj->inline_fields[4]);
            }
        }
    }
    reset_cmdlist_pm4(self);
    return 0;
}
MS_SHIM int32_t s_D3D12CmdList_Reset(void* self, void*, void*) {
    reset_cmdlist_pm4(self);
    return 0;
}

// --- ID3D12DeviceX Methods ---
MS_SHIM uint32_t s_D3D12Dev_GetNodeCount(void*) { return 1; }

MS_SHIM int32_t s_D3D12Dev_CreateCommandQueue(void*, const void* desc, const Guid* iid, void** out) {
    uint32_t qtype = desc ? *reinterpret_cast<const uint32_t*>(desc) : 0;
    std::fprintf(stderr, "[D3D12] CreateCommandQueue(type=%u, iid=%s)\n", qtype, format_guid(iid).c_str());
    if (out) *out = make_d3d_queue();
    return 0;
}

MS_SHIM int32_t s_D3D12Dev_CreateCommandAllocator(void*, uint32_t, const Guid*, void** out) {
    auto* obj = make_traced_com("ID3D12CommandAllocator", 16);
    obj->vtbl[6] = reinterpret_cast<void*>(s_D3D12Obj_SetName);
    obj->vtbl[7] = reinterpret_cast<void*>(s_D3D12Child_GetDevice);
    obj->vtbl[8] = reinterpret_cast<void*>(s_D3D12CmdAlloc_Reset);
    if (out) *out = obj;
    return 0;
}

MS_SHIM int32_t s_D3D12Dev_CreateGraphicsPSO(void*, const void*, const Guid*, void** out) {
    auto* obj = make_traced_com("ID3D12PipelineState", 16);
    obj->vtbl[6] = reinterpret_cast<void*>(s_D3D12Obj_SetName);
    obj->vtbl[7] = reinterpret_cast<void*>(s_D3D12Child_GetDevice);
    if (out) *out = obj;
    return 0;
}

static bool is_page_mapped(uintptr_t addr);
static std::unordered_map<uint64_t, void*> g_rtv_map;
static std::unordered_map<void*, uint64_t> g_cmdlist_rtv0;
static std::atomic<uint64_t> g_rtv_create_count{0};
static std::atomic<uint64_t> g_rtv_clear_count{0};
static std::atomic<uint64_t> g_rtv_clear_bb_hits{0};
static std::atomic<uint64_t> g_om_set_rt_count{0};
static std::atomic<uint64_t> g_dispatch_count{0};

static void* resolve_rtv_resource(uint64_t handle) {
    std::lock_guard<std::mutex> lk(g_d3d_mtx);
    auto it = g_rtv_map.find(handle);
    return (it != g_rtv_map.end()) ? it->second : nullptr;
}

static bool lookup_pso_info(uint64_t id, uint32_t& kind, uint32_t& vs_s, uint32_t& ps_s);
static void dump_pso_for_draw(uint64_t id, uint64_t draw_n);
static std::unordered_map<uint64_t, void*> g_srv_map;
static std::atomic<uint64_t> g_srv_create_count{0};

static void capture_draw_for_vulkan(void* self, uint32_t vtx, uint64_t draw_n) {
    if (!self || vtx == 0) return;
    uint64_t rtv_h = 0;
    uintptr_t base_va = 0;
    {
        std::lock_guard<std::mutex> lk(g_d3d_mtx);
        auto it = g_cmdlist_rtv0.find(self);
        if (it != g_cmdlist_rtv0.end()) rtv_h = it->second;
        auto pit = g_cmdlist_pm4_base.find(self);
        if (pit != g_cmdlist_pm4_base.end()) base_va = pit->second;
    }
    uint64_t pso_magic = 0, pso_id = 0;
    const auto* raw = reinterpret_cast<const uint8_t*>(self);
    std::memcpy(&pso_magic, raw + 0x544, 8);
    std::memcpy(&pso_id,    raw + 0x54c, 8);
    if (pso_magic != 0x5343415250534F21ULL || !base_va) return;

    auto* obj = reinterpret_cast<D3DCmdListObj*>(self);
    uintptr_t cur = obj->inline_fields[2];
    if (cur <= base_va || cur > base_va + (2ULL * 1024 * 1024)) return;
    size_t dws = (cur - base_va) / 4;
    size_t scan = std::min<size_t>(dws, 64);
    const auto* p32 = reinterpret_cast<const uint32_t*>(base_va) + (dws - scan);

    void* rtv_res = resolve_rtv_resource(rtv_h);
    uint64_t rw = 0; uint32_t rh = 0, rfmt = 0; void* rva = nullptr; size_t rsz = 0;
    lookup_d3d_resource_info(rtv_res, rw, rh, rfmt, rva, rsz);

    ScarlettDrawCmd dc{};
    dc.pso_id = pso_id;
    dc.rtv_va = reinterpret_cast<uint64_t>(rva);

    for (int i = static_cast<int>(scan) - 2; i >= 0; --i) {
        uint64_t raw64 = static_cast<uint64_t>(p32[i]) | (static_cast<uint64_t>(p32[i + 1]) << 32);
        uint64_t va = raw64 & 0x0000FFFFFFFFFFFFULL;
        uint16_t hi = static_cast<uint16_t>(raw64 >> 48);
        if (va < 0x2c00000000ULL || va >= 0x4100000000ULL || (va & 0x3) != 0 || !is_page_mapped(va)) continue;

        if (pso_id == 4 && hi == 0x0000) {
            const auto* d = reinterpret_cast<const uint32_t*>(va);
            if (d[0] == 0x000008e3u && is_page_mapped(va + 0x64)) {
                const auto* b = reinterpret_cast<const uint8_t*>(va);
                for (int v = 0; v < 3; ++v) {
                    const float* vp = reinterpret_cast<const float*>(b + 0x10 + v * 28);
                    const float* vc = reinterpret_cast<const float*>(b + 0x1c + v * 28);
                    dc.verts[v] = {vp[0], vp[1], vp[2], vc[0], vc[1], vc[2], vc[3], 0.f, 0.f};
                }
                dc.vtx_count = 3;
                dc.is_composite = false;
                ScarlettVkWindow::instance().record_draw(dc);
                return;
            }
        } else if ((pso_id == 51842 || pso_id == 74) && hi == 0x0018 && is_page_mapped(va + 71)) {
            const auto* b = reinterpret_cast<const uint8_t*>(va);
            ScarlettDrawVertex v3[3]{};
            for (int v = 0; v < 3; ++v) {
                const float* vp = reinterpret_cast<const float*>(b + v * 24);
                uint32_t rgba = *reinterpret_cast<const uint32_t*>(b + v * 24 + 12);
                const float* uv = reinterpret_cast<const float*>(b + v * 24 + 16);
                v3[v] = {
                    vp[0], vp[1], vp[2],
                    (rgba & 0xFFu) / 255.0f,
                    ((rgba >> 8) & 0xFFu) / 255.0f,
                    ((rgba >> 16) & 0xFFu) / 255.0f,
                    ((rgba >> 24) & 0xFFu) / 255.0f,
                    uv[0], uv[1]
                };
            }
            ScarlettDrawVertex c3 = v3[0];
            c3.px = v3[0].px + v3[2].px - v3[1].px;
            c3.py = v3[0].py + v3[2].py - v3[1].py;
            c3.pz = v3[0].pz + v3[2].pz - v3[1].pz;
            c3.u  = v3[0].u  + v3[2].u  - v3[1].u;
            c3.v  = v3[0].v  + v3[2].v  - v3[1].v;
            dc.verts[0] = v3[0]; dc.verts[1] = v3[1]; dc.verts[2] = v3[2];
            dc.verts[3] = v3[0]; dc.verts[4] = v3[2]; dc.verts[5] = c3;
            dc.vtx_count = 6;
            dc.is_composite = (pso_id == 74);

            if (i + 3 < static_cast<int>(scan) && p32[i + 2] == 0 && p32[i + 3] != 0) {
                uint64_t tbl_va = (va & ~0xFFFFFFFFULL) | static_cast<uint64_t>(p32[i + 3]);
                if (is_page_mapped(tbl_va + 79)) {
                    const auto* t = reinterpret_cast<const uint32_t*>(tbl_va);
                    uint64_t v0_va = static_cast<uint64_t>(t[0]) | (static_cast<uint64_t>(t[1] & 0xFFFFu) << 32);
                    uint64_t v1_va = static_cast<uint64_t>(t[16]) | (static_cast<uint64_t>(t[17] & 0xFFFFu) << 32);
                    dc.tex_va = (static_cast<uint64_t>(t[8]) | (static_cast<uint64_t>(t[9] & 0xFFu) << 32)) << 8;
                    if (pso_id == 51842 && is_page_mapped(v0_va + 0x2f)) {
                        std::memcpy(dc.tint, reinterpret_cast<const void*>(v0_va + 0x20), 16);
                        if (dc.tint[0] != 0.f || dc.tint[1] != 0.f || dc.tint[2] != 0.f || dc.tint[3] != 0.f) {
                            static std::atomic<uint32_t> s_nz_tint{0};
                            if (s_nz_tint.fetch_add(1) < 8) {
                                std::fprintf(stderr, "[PASS2-TINT-NZ draw=#%lu] rgba=(%.3f,%.3f,%.3f,%.3f)\n",
                                             draw_n, dc.tint[0], dc.tint[1], dc.tint[2], dc.tint[3]);
                            }
                        }
                    } else if (pso_id == 74) {
                        if (is_page_mapped(v0_va + 63)) std::memcpy(dc.m_world, reinterpret_cast<const void*>(v0_va), 64);
                        if (is_page_mapped(v1_va + 0x19f)) std::memcpy(dc.m_ortho, reinterpret_cast<const void*>(v1_va + 0x160), 64);
                    }
                }
            }
            ScarlettVkWindow::instance().record_draw(dc);
            return;
        }
    }
}

static std::atomic<uint64_t> g_draw_indexed_count{0};

MS_SHIM void s_D3D12CmdList_DrawIndexedInstanced_13(void* self, uint32_t idx_cnt, uint32_t inst,
                                                     uint32_t start_idx, int32_t base_vtx, uint32_t start_inst) {
    (void)inst; (void)start_inst;
    uint64_t n = g_draw_indexed_count.fetch_add(1) + 1;
    g_diag_draw_idx.fetch_add(1);
    if (!self || idx_cnt < 3) return;

    uintptr_t base_va = 0;
    {
        std::lock_guard<std::mutex> lk(g_d3d_mtx);
        auto pit = g_cmdlist_pm4_base.find(self);
        if (pit != g_cmdlist_pm4_base.end()) base_va = pit->second;
    }
    if (!base_va) return;

    auto* obj = reinterpret_cast<D3DCmdListObj*>(self);
    uintptr_t cur = obj->inline_fields[2];
    if (cur <= base_va || cur > base_va + (2ULL * 1024 * 1024)) return;

    size_t dws = (cur - base_va) / 4;
    size_t scan = std::min<size_t>(dws, 512);
    const auto* p32 = reinterpret_cast<const uint32_t*>(base_va) + (dws - scan);

    static std::atomic<uint32_t> s_skip_logs{0};
    auto log_skip = [&](const char* why, uint64_t a = 0, uint64_t b = 0) {
        if (s_skip_logs.fetch_add(1) < 10) {
            std::fprintf(stderr, "[UI-SKIP #%lu] idx=%u startIdx=%u why=%s (a=0x%lx b=0x%lx dws=%zu) tail:",
                         n, idx_cnt, start_idx, why, a, b, dws);
            size_t t0 = (scan > 14) ? (scan - 14) : 0;
            for (size_t q = t0; q < scan; ++q) std::fprintf(stderr, " %08x", p32[q]);
            std::fprintf(stderr, "\n");
            std::fflush(stderr);
        }
    };

    // High 32-bit page of the dynamic ring buffer (typically 0x2d00000000)
    uint64_t ring_hi = 0x2d00000000ULL;
    for (size_t k = 0; k + 1 < scan; ++k) {
        uint64_t r64 = static_cast<uint64_t>(p32[k]) | (static_cast<uint64_t>(p32[k + 1]) << 32);
        uint64_t v = r64 & 0x0000FFFFFFFFFFFFULL;
        uint64_t hi32 = v >> 32;
        if (hi32 >= 0x2cULL && hi32 <= 0x40ULL && (v & 0xF0000000ULL) == 0x10000000ULL) {
            ring_hi = hi32 << 32;
        }
    }

    auto valid_tbl = [&](uint64_t cand, uint64_t& out_cbv, uint32_t& out_sz) -> bool {
        if (!cand || (cand & 0xF) != 0 || !is_page_mapped(cand + 15)) return false;
        const auto* t = reinterpret_cast<const uint32_t*>(cand);
        uint64_t cva = static_cast<uint64_t>(t[0]) | (static_cast<uint64_t>(t[1] & 0xFFFFu) << 32);
        uint32_t csz = t[2];
        if (cva < 0x2000000000ULL || cva >= 0x4100000000ULL || (cva & 0xF) != 0 || csz < 64 || csz > 0x100000u) return false;
        out_cbv = cva;
        out_sz = csz;
        return true;
    };

    // Independently locate the latest IB (4001b739), VB (4001c600), and descriptor table
    uint64_t ib_va = 0, vb_va = 0, tbl_va = 0, direct_tbl_va = 0, cbv_va = 0;
    uint32_t vb_stride = 16, cbv_sz = 0;

    for (int k = static_cast<int>(scan) - 3; k >= 0; --k) {
        if (!ib_va && p32[k] == 0x4001b739u) {
            ib_va = static_cast<uint64_t>(p32[k + 1]) | (static_cast<uint64_t>(p32[k + 2] & 0xFFFFu) << 32);
        }
        if (!vb_va && p32[k] == 0x4001c600u) {
            vb_va = static_cast<uint64_t>(p32[k + 1]) | (static_cast<uint64_t>(p32[k + 2] & 0xFFFFu) << 32);
            uint32_t st = p32[k + 2] >> 16;
            if (st >= 4 && st <= 64) vb_stride = st;
            if (k + 4 < static_cast<int>(scan) && p32[k + 3] == 0 && p32[k + 4] != 0) {
                uint64_t cand = ring_hi | static_cast<uint64_t>(p32[k + 4]);
                direct_tbl_va = cand;
                if (!tbl_va && valid_tbl(cand, cbv_va, cbv_sz)) tbl_va = cand;
            }
        }
        // Catch descriptor-table-only updates emitted after the last VB packet
        if (!tbl_va && k >= 1 && p32[k - 1] == 0 && p32[k] >= 0x01000000u && (p32[k] & 0xF) == 0) {
            uint64_t cand = ring_hi | static_cast<uint64_t>(p32[k]);
            if (valid_tbl(cand, cbv_va, cbv_sz)) tbl_va = cand;
        }
        if (ib_va && vb_va && tbl_va) break;
    }

    if (is_cap_3d_frame()) {
        g_cap_di_cnt.fetch_add(1);
        uint32_t lg = g_cap_di_logged.fetch_add(1) + 1;
        if (lg <= 24) {
            uint64_t pm = 0, pid = 0;
            uint32_t pk = 0, vs_s = 0, ps_s = 0;
            const auto* raw = reinterpret_cast<const uint8_t*>(self);
            std::memcpy(&pm, raw + 0x544, 8);
            if (pm == 0x5343415250534F21ULL) {
                std::memcpy(&pid, raw + 0x54c, 8);
                lookup_pso_info(pid, pk, vs_s, ps_s);
            }
            std::fprintf(stderr,
                "[3D-DI #%u] idx=%u inst=%u startIdx=%u baseVtx=%d pso=#%lu(k=%u vs=%u ps=%u) ib=0x%lx vb=0x%lx(st=%u) tbl=0x%lx dws=%zu\n",
                lg, idx_cnt, inst, start_idx, base_vtx, pid, pk, vs_s, ps_s, ib_va, vb_va, vb_stride, tbl_va, dws);
            if (!ib_va || !vb_va || !tbl_va) {
                size_t t0 = (scan > 24) ? (scan - 24) : 0;
                std::fprintf(stderr, "  pm4_tail:");
                for (size_t q = t0; q < scan; ++q) std::fprintf(stderr, " %08x", p32[q]);
                std::fprintf(stderr, "\n");
            }
            std::fflush(stderr);
        }
    }
    if (!ib_va || !vb_va || !tbl_va) { log_skip("missing_ib_vb_tbl", ib_va, vb_va ? vb_va : tbl_va); return; }
    if (vb_stride != 12 && vb_stride != 16) {
        uint64_t pid3d = 0, pm3d = 0;
        if (self) {
            const auto* raw3d = reinterpret_cast<const uint8_t*>(self);
            std::memcpy(&pm3d, raw3d + 0x544, 8);
            if (pm3d == 0x5343415250534F21ULL) std::memcpy(&pid3d, raw3d + 0x54c, 8);
        }
        uint64_t cbv3d = 0;
        if (is_page_mapped(tbl_va) && is_page_mapped(tbl_va + 15)) {
            uint32_t td0 = 0, td1 = 0;
            std::memcpy(&td0, reinterpret_cast<const void*>(tbl_va + 0), 4);
            std::memcpy(&td1, reinterpret_cast<const void*>(tbl_va + 4), 4);
            uint64_t cand = static_cast<uint64_t>(td0) | (static_cast<uint64_t>(td1 & 0xFFFFu) << 32);
            if (cand >= 0x10000000ULL && (cand >> 47) == 0) cbv3d = cand;
        }
        rdna2::g_3d_pass.update_camera_from_tbl(tbl_va, is_page_mapped);
        rdna2::g_3d_pass.record_indexed_mesh(pid3d, ib_va, vb_va, vb_stride, idx_cnt, start_idx, base_vtx, cbv3d, is_page_mapped, inst, tbl_va);
        if (pid3d) dump_rdna2_pso_by_id(pid3d);
    }

    uint64_t cur_pso = 0;
    uint32_t cur_pk = 0, cur_vs = 0, cur_ps = 0;
    {
        uint64_t pm = 0;
        const auto* raw = reinterpret_cast<const uint8_t*>(self);
        std::memcpy(&pm, raw + 0x544, 8);
        if (pm == 0x5343415250534F21ULL) {
            std::memcpy(&cur_pso, raw + 0x54c, 8);
            lookup_pso_info(cur_pso, cur_pk, cur_vs, cur_ps);
        }
    }

    // Stage 74: Log each unique (vs, ps, stride) signature once with 3 sample vertices at true stride
    {
        static std::mutex s_uipso_mtx;
        static std::unordered_map<uint64_t, uint32_t> s_uipso_seen;
        uint64_t sig = (static_cast<uint64_t>(cur_vs) << 24) | (static_cast<uint64_t>(cur_ps) << 8) | (vb_stride & 0xFFu);
        bool first = false;
        {
            std::lock_guard<std::mutex> lk(s_uipso_mtx);
            if (s_uipso_seen.find(sig) == s_uipso_seen.end()) {
                s_uipso_seen[sig] = 1;
                first = true;
            }
        }
        if (first) {
            std::fprintf(stderr, "[UI-SIG] pso=#%lu(kind=%u vs=%uB ps=%uB) stride=%u idx=%u cbv=%uB\n",
                         cur_pso, cur_pk, cur_vs, cur_ps, vb_stride, idx_cnt, cbv_sz);
            if (vb_stride != 12 && vb_stride != 16 && vb_stride != 20 && cbv_va && cbv_sz >= 64 && is_page_mapped(cbv_va + 63)) {
                const auto* f = reinterpret_cast<const float*>(cbv_va);
                std::fprintf(stderr, "  cbv[0..15]: %.3f %.3f %.3f %.3f | %.3f %.3f %.3f %.3f | %.3f %.3f %.3f %.3f | %.3f %.3f %.3f %.3f\n",
                             f[0], f[1], f[2], f[3], f[4], f[5], f[6], f[7],
                             f[8], f[9], f[10], f[11], f[12], f[13], f[14], f[15]);
            }
            if (is_page_mapped(ib_va + start_idx * 2ULL) && is_page_mapped(vb_va)) {
                const auto* i16 = reinterpret_cast<const uint16_t*>(ib_va) + start_idx;
                for (uint32_t q = 0; q < 3 && q < idx_cnt; ++q) {
                    uint32_t vi = static_cast<uint32_t>(base_vtx + static_cast<int32_t>(i16[q]));
                    uint64_t vp = vb_va + static_cast<uint64_t>(vi) * vb_stride;
                    if (is_page_mapped(vp + vb_stride - 1)) {
                        uint32_t u[5] = {};
                        std::memcpy(u, reinterpret_cast<const void*>(vp), std::min<uint32_t>(vb_stride, 20u));
                        std::fprintf(stderr, "  v[%u] (vi=%u): %08x %08x %08x %08x %08x\n",
                                     q, vi, u[0], u[1], u[2], u[3], u[4]);
                    }
                }
            }
            std::fflush(stderr);
        }
    }

    // Stage 76: Render stride=20 textured UI glyph quads using dtbl[0..3] (A8_UNORM atlas) + dtbl[8..11] (CBV)
    if (vb_stride == 20 && direct_tbl_va && is_page_mapped(direct_tbl_va) && is_page_mapped(direct_tbl_va + 47)) {
        const auto* td = reinterpret_cast<const uint32_t*>(direct_tbl_va);
        uint64_t tva = (static_cast<uint64_t>(td[0]) | (static_cast<uint64_t>(td[1] & 0xFFu) << 32)) << 8;
        uint32_t tfmt = (td[1] >> 20) & 0xFFu;
        uint32_t tw = (td[2] & 0x3FFFu) + 1u;
        uint32_t th = ((td[2] >> 14) & 0x3FFFu) + 1u;
        uint64_t t_cbv = static_cast<uint64_t>(td[8]) | (static_cast<uint64_t>(td[9] & 0xFFFFu) << 32);
        uint32_t t_cbv_sz = td[10];
        if (t_cbv < 0x2400000000ULL || t_cbv_sz < 64 || t_cbv_sz > 65536 || !is_page_mapped(t_cbv + 63)) {
            t_cbv = cbv_va;
            t_cbv_sz = cbv_sz;
        }
        if (tfmt == 65 && tw == 2048 && th == 2048 && tva >= 0x2400000000ULL &&
            is_page_mapped(tva) && is_page_mapped(tva + 2048ULL * 2048ULL - 1) &&
            t_cbv >= 0x2400000000ULL && t_cbv_sz >= 64 && is_page_mapped(t_cbv + 63)) {
            uint64_t ib_s = ib_va + static_cast<uint64_t>(start_idx) * 2ULL;
            uint64_t ib_e = ib_s + static_cast<uint64_t>(idx_cnt) * 2ULL;
            if (is_page_mapped(ib_s) && is_page_mapped(ib_e - 1)) {
                const auto* idx16 = reinterpret_cast<const uint16_t*>(ib_va) + start_idx;
                uint32_t tri_verts = (idx_cnt / 3u) * 3u;
                uint32_t max_vi = 0;
                bool ok_vi = true;
                for (uint32_t j = 0; j < tri_verts; ++j) {
                    int32_t vi = base_vtx + static_cast<int32_t>(idx16[j]);
                    if (vi < 0) { ok_vi = false; break; }
                    if (static_cast<uint32_t>(vi) > max_vi) max_vi = static_cast<uint32_t>(vi);
                }
                if (ok_vi && is_page_mapped(vb_va) && is_page_mapped(vb_va + (static_cast<uint64_t>(max_vi) + 1ULL) * 20ULL - 1)) {
                    const auto* cf = reinterpret_cast<const float*>(t_cbv);
                    auto clamp01 = [](float v) { return v < 0.f ? 0.f : (v > 1.f ? 1.f : v); };
                    std::vector<ScarlettDrawVertex> tout;
                    tout.reserve(tri_verts);
                    for (uint32_t j = 0; j < tri_verts; ++j) {
                        uint32_t vi = static_cast<uint32_t>(base_vtx + static_cast<int32_t>(idx16[j]));
                        const uint8_t* vp = reinterpret_cast<const uint8_t*>(vb_va) + static_cast<uint64_t>(vi) * 20ULL;
                        const auto* vu = reinterpret_cast<const uint32_t*>(vp);
                        const auto* vf = reinterpret_cast<const float*>(vp);
                        uint32_t col = vu[0];
                        float r = (col & 0xFFu) / 255.0f;
                        float g = ((col >> 8) & 0xFFu) / 255.0f;
                        float b = ((col >> 16) & 0xFFu) / 255.0f;
                        float a = ((col >> 24) & 0xFFu) / 255.0f;
                        float u = vf[1], v = vf[2];
                        float x = vf[3], y = vf[4];
                        float nx = x * cf[8]  + y * cf[9]  + cf[11];
                        float ny = -(x * cf[12] + y * cf[13] + cf[15]);
                        float or_ = clamp01(r * cf[4] + cf[0]);
                        float og_ = clamp01(g * cf[5] + cf[1]);
                        float ob_ = clamp01(b * cf[6] + cf[2]);
                        float oa_ = clamp01(a * cf[7] + cf[3]);
                        tout.push_back({nx, ny, 0.0f, or_, og_, ob_, oa_, u, v});
                    }
                    ScarlettVkWindow::instance().record_ui_text(tout, reinterpret_cast<const uint8_t*>(tva), tw, th);
                    static std::atomic<uint32_t> s_txt_logs{0};
                    uint32_t tn = s_txt_logs.fetch_add(1) + 1;
                    if (tn <= 6) {
                        uint32_t nz = 0;
                        const auto* ab = reinterpret_cast<const uint8_t*>(tva);
                        for (size_t q = 0; q < 65536; q += 16) if (ab[q]) ++nz;
                        std::fprintf(stderr, "[UI-TEXT #%u] verts=%u atlas=0x%lx(%ux%u fmt=%u nz=%u) mulA=%.3f\n",
                                     tn, tri_verts, tva, tw, th, tfmt, nz, cf[7]);
                        if (tn == 1) {
                            std::fprintf(stderr, "  [ATLAS-DESC] td= %08x %08x %08x %08x %08x %08x %08x %08x (sw_mode=%u)\n",
                                         td[0], td[1], td[2], td[3], td[4], td[5], td[6], td[7], (td[3] >> 20) & 0x1Fu);
                            std::fprintf(stderr, "  [TEXT-CBV] add=(%.2f,%.2f,%.2f,%.2f) mul=(%.2f,%.2f,%.2f,%.2f) m0=(%.5f,%.5f,%.5f,%.5f) m1=(%.5f,%.5f,%.5f,%.5f)\n",
                                         cf[0], cf[1], cf[2], cf[3], cf[4], cf[5], cf[6], cf[7],
                                         cf[8], cf[9], cf[10], cf[11], cf[12], cf[13], cf[14], cf[15]);
                            // Dump 24x16 linear ASCII preview at top-left of atlas (rows 0..15, cols 0..31)
                            std::fprintf(stderr, "  [ATLAS-TOPLEFT 32x12 linear]:\n");
                            for (int ry = 0; ry < 12; ++ry) {
                                char line[36];
                                for (int rx = 0; rx < 32; ++rx) {
                                    uint8_t px = ab[ry * 2048 + rx];
                                    line[rx] = (px > 180) ? '#' : (px > 80) ? '+' : (px > 16) ? '.' : ' ';
                                }
                                line[32] = '\0';
                                std::fprintf(stderr, "    |%s|\n", line);
                            }
                        }
                        std::fflush(stderr);
                    }
                    return;
                }
            }
        }
    }

    if (vb_stride == 20) {
        static std::atomic<uint32_t> s_s20_miss{0};
        if (s_s20_miss.fetch_add(1) < 5) {
            uint64_t tva = 0, t_cbv = 0; uint32_t tfmt = 0, tw = 0, th = 0, t_cbv_sz = 0;
            if (direct_tbl_va && is_page_mapped(direct_tbl_va + 47)) {
                const auto* td = reinterpret_cast<const uint32_t*>(direct_tbl_va);
                tva = (static_cast<uint64_t>(td[0]) | (static_cast<uint64_t>(td[1] & 0xFFu) << 32)) << 8;
                tfmt = (td[1] >> 20) & 0xFFu;
                tw = (td[2] & 0x3FFFu) + 1u;
                th = ((td[2] >> 14) & 0x3FFFu) + 1u;
                t_cbv = static_cast<uint64_t>(td[8]) | (static_cast<uint64_t>(td[9] & 0xFFFFu) << 32);
                t_cbv_sz = td[10];
            }
            std::fprintf(stderr, "[UI-S20-MISS] pso=#%lu idx=%u dtbl=0x%lx tva=0x%lx(%ux%u fmt=%u) cbv=0x%lx(%uB)\n",
                         cur_pso, idx_cnt, direct_tbl_va, tva, tw, th, tfmt, t_cbv, t_cbv_sz);
            std::fflush(stderr);
        }
    }
    // Stage 79: Support both stride=12 ([rgba, x, y]) and stride=16 ([rgba, aux, x, y]) UI draws
    if (vb_stride != 16 && vb_stride != 12) { log_skip("vb_stride", vb_stride, vb_va); return; }
    if (cur_vs == 512 && (cur_ps == 448 || cur_ps == 576)) return;

    uint32_t cbv_slots = std::min<uint32_t>(cbv_sz / 64u, 64u);
    if (!is_page_mapped(cbv_va + cbv_slots * 64ULL - 1)) { log_skip("cbv_unmapped", cbv_va, cbv_sz); return; }

    uint64_t ib_start = ib_va + static_cast<uint64_t>(start_idx) * 2ULL;
    uint64_t ib_end   = ib_start + static_cast<uint64_t>(idx_cnt) * 2ULL;
    if (!is_page_mapped(ib_start) || !is_page_mapped(ib_end - 1)) { log_skip("ib_unmapped", ib_start, ib_end); return; }

    const auto* idx16 = reinterpret_cast<const uint16_t*>(ib_va) + start_idx;
    uint32_t tri_verts = (idx_cnt / 3u) * 3u;
    uint32_t max_vi = 0;
    for (uint32_t j = 0; j < tri_verts; ++j) {
        int32_t vi = base_vtx + static_cast<int32_t>(idx16[j]);
        if (vi < 0) { log_skip("neg_vi", static_cast<uint64_t>(vi), 0); return; }
        if (static_cast<uint32_t>(vi) > max_vi) max_vi = static_cast<uint32_t>(vi);
    }
    if (!is_page_mapped(vb_va) || !is_page_mapped(vb_va + (static_cast<uint64_t>(max_vi) + 1ULL) * vb_stride - 1)) {
        log_skip("vb_unmapped", vb_va, max_vi);
        return;
    }

    std::vector<ScarlettDrawVertex> out;
    out.reserve(tri_verts);

    uint32_t max_slot_seen = 0;
    float min_nx = 1e9f, max_nx = -1e9f, min_ny = 1e9f, max_ny = -1e9f;
    float sample_rgba[4] = {0, 0, 0, 0};

    auto clamp01 = [](float v) { return v < 0.f ? 0.f : (v > 1.f ? 1.f : v); };

    for (uint32_t j = 0; j < tri_verts; ++j) {
        uint32_t vi = static_cast<uint32_t>(base_vtx + static_cast<int32_t>(idx16[j]));
        const uint8_t* vp = reinterpret_cast<const uint8_t*>(vb_va) + static_cast<uint64_t>(vi) * vb_stride;
        const auto* vu = reinterpret_cast<const uint32_t*>(vp);
        const auto* vf = reinterpret_cast<const float*>(vp);

        uint32_t col = vu[0];
        float r = (col & 0xFFu) / 255.0f;
        float g = ((col >> 8) & 0xFFu) / 255.0f;
        float b = ((col >> 16) & 0xFFu) / 255.0f;
        float a = ((col >> 24) & 0xFFu) / 255.0f;
        float aa = 1.0f;
        uint32_t slot = 0u;
        float x = 0.0f, y = 0.0f;
        if (vb_stride == 16) {
            uint32_t aux = vu[1];
            aa = ((aux >> 24) & 0xFFu) / 255.0f;
            slot = (cbv_slots > 1u) ? ((aux >> 16) & 0xFFu) : 0u;
            x = vf[2];
            y = vf[3];
        } else {
            x = vf[1];
            y = vf[2];
        }
        if (slot >= cbv_slots) slot = 0u;
        if (slot > max_slot_seen) max_slot_seen = slot;

        const auto* cf = reinterpret_cast<const float*>(cbv_va + static_cast<uint64_t>(slot) * 64ULL);
        float nx = x * cf[8]  + y * cf[9]  + cf[11];
        float ny = x * cf[12] + y * cf[13] + cf[15];

        float or_ = clamp01(r * cf[4] + cf[0]);
        float og_ = clamp01(g * cf[5] + cf[1]);
        float ob_ = clamp01(b * cf[6] + cf[2]);
        float oa_ = clamp01((a * cf[7] + cf[3]) * aa);

        if (nx < min_nx) min_nx = nx;
        if (nx > max_nx) max_nx = nx;
        if (ny < min_ny) min_ny = ny;
        if (ny > max_ny) max_ny = ny;
        if (j == 0) { sample_rgba[0] = or_; sample_rgba[1] = og_; sample_rgba[2] = ob_; sample_rgba[3] = oa_; }

        out.push_back({nx, ny, 0.0f, or_, og_, ob_, oa_, 0.0f, 0.0f});
    }

    ScarlettVkWindow::instance().record_ui_verts(out);

    if (g_ei_total.load(std::memory_order_relaxed) >= 1) {
        static std::atomic<uint32_t> s_ui3d_logs{0};
        uint32_t u3 = s_ui3d_logs.fetch_add(1) + 1;
        if (u3 <= 16) {
            const auto* cf0 = reinterpret_cast<const float*>(cbv_va);
            std::fprintf(stderr,
                "[UI-VK-3D #%u] pso=#%lu st=%u verts=%u ndc_x=[%.3f..%.3f] ndc_y=[%.3f..%.3f] v0=(%.2f,%.2f,%.2f,%.2f) m0=(%.3f,%.3f,%.3f) m1=(%.3f,%.3f,%.3f)\n",
                u3, cur_pso, vb_stride, tri_verts, min_nx, max_nx, min_ny, max_ny,
                sample_rgba[0], sample_rgba[1], sample_rgba[2], sample_rgba[3],
                cf0[8], cf0[9], cf0[11], cf0[12], cf0[13], cf0[15]);
            std::fflush(stderr);
        }
    }

    if (n <= 25) {
        const auto* cf0 = reinterpret_cast<const float*>(cbv_va);
        std::fprintf(stderr,
            "[UI-VK #%lu] verts=%u slots=%u(max=%u) ndc_x=[%.3f..%.3f] ndc_y=[%.3f..%.3f] v0=(%.2f,%.2f,%.2f,%.2f) add0=(%.2f,%.2f,%.2f,%.2f) mul0=(%.2f,%.2f,%.2f,%.2f)\n",
            n, tri_verts, cbv_slots, max_slot_seen, min_nx, max_nx, min_ny, max_ny,
            sample_rgba[0], sample_rgba[1], sample_rgba[2], sample_rgba[3],
            cf0[0], cf0[1], cf0[2], cf0[3], cf0[4], cf0[5], cf0[6], cf0[7]);
        std::fflush(stderr);
    }
}

// ============================================================================
// WASAPI (IMMDeviceEnumerator -> IMMDevice -> IAudioClient -> IAudioRenderClient) -> SDL2
// ============================================================================
namespace wasapi {

struct WaveFmtExt {
    uint16_t tag;
    uint16_t channels;
    uint32_t sample_rate;
    uint32_t avg_bps;
    uint16_t block_align;
    uint16_t bits;
    uint16_t cb_size;
    uint16_t valid_bits;
    uint32_t ch_mask;
    uint8_t  subformat[16];
};
static_assert(sizeof(WaveFmtExt) == 40, "WaveFmtExt size");

static WaveFmtExt* alloc_mix_format(uint32_t rate = 48000, uint16_t ch = 2) {
    auto* f = reinterpret_cast<WaveFmtExt*>(std::calloc(1, sizeof(WaveFmtExt)));
    f->tag         = 0xFFFE;
    f->channels    = ch;
    f->sample_rate = rate;
    f->bits        = 32;
    f->block_align = static_cast<uint16_t>(ch * 4);
    f->avg_bps     = rate * f->block_align;
    f->cb_size     = 22;
    f->valid_bits  = 32;
    f->ch_mask     = (ch == 2) ? 0x3u : ((ch == 6) ? 0x3Fu : 0x63Fu);
    static const uint8_t kFloatSub[16] = {
        0x03,0x00,0x00,0x00, 0x00,0x00, 0x10,0x00, 0x80,0x00, 0x00,0xAA,0x00,0x38,0x9B,0x71
    };
    std::memcpy(f->subformat, kFloatSub, 16);
    return f;
}

static uint16_t* alloc_utf16(const char* ascii) {
    size_t n = std::strlen(ascii);
    auto* w = reinterpret_cast<uint16_t*>(std::calloc(n + 1, sizeof(uint16_t)));
    for (size_t i = 0; i < n; ++i) w[i] = static_cast<uint8_t>(ascii[i]);
    return w;
}

static bool guid_eq(const void* g, const char* expect) {
    if (!g) return false;
    char buf[40];
    format_guid_raw(g, buf);
    return std::strcmp(buf, expect) == 0;
}

struct ComBase {
    void** vtbl;
    std::atomic<uint32_t> refs{1};
    explicit ComBase(void** v = nullptr) : vtbl(v) {}
};

MS_SHIM uint32_t com_addref(void* s) { return ++reinterpret_cast<ComBase*>(s)->refs; }
MS_SHIM uint32_t com_release_noop(void* s) {
    auto& r = reinterpret_cast<ComBase*>(s)->refs;
    uint32_t prev = r.load();
    return (prev > 1) ? r.fetch_sub(1) - 1 : 1;
}

// --- IPropertyStore ---
struct PropStore : ComBase { explicit PropStore(void** v) : ComBase(v) {} };
MS_SHIM int32_t ps_qi(void* s, const void* iid, void** ppv) {
    if (!ppv) return static_cast<int32_t>(0x80004003);
    if (guid_eq(iid, "00000000-0000-0000-c000-000000000046") ||
        guid_eq(iid, "886d8eeb-8cf2-4446-8d02-cdba1dbdcf99")) {
        com_addref(s); *ppv = s; return 0;
    }
    *ppv = nullptr; return static_cast<int32_t>(0x80004002);
}
MS_SHIM int32_t ps_get_count(void*, uint32_t* c) { if (c) *c = 0; return 0; }
MS_SHIM int32_t ps_get_at(void*, uint32_t, void*) { return static_cast<int32_t>(0x80070057); }
MS_SHIM int32_t ps_get_value(void*, const void* key, void* pv) {
    if (!pv) return static_cast<int32_t>(0x80004003);
    std::memset(pv, 0, 24);
    if (!key) return 0;
    uint32_t pid = 0;
    std::memcpy(&pid, reinterpret_cast<const uint8_t*>(key) + 16, 4);
    if (guid_eq(key, "a45c254e-df1c-4efd-8020-67d146a850e0") && pid == 14) {
        *reinterpret_cast<uint16_t*>(pv) = 31; // VT_LPWSTR
        uint16_t* s = alloc_utf16("Scarlett SDL2 Audio");
        std::memcpy(reinterpret_cast<uint8_t*>(pv) + 8, &s, 8);
    } else if (guid_eq(key, "f19f064d-082c-4e27-bc73-6882a1bb8e4c") && pid == 0) {
        *reinterpret_cast<uint16_t*>(pv) = 65; // VT_BLOB
        uint32_t sz = sizeof(WaveFmtExt);
        void* blob = alloc_mix_format(48000, 2);
        std::memcpy(reinterpret_cast<uint8_t*>(pv) + 8, &sz, 4);
        std::memcpy(reinterpret_cast<uint8_t*>(pv) + 16, &blob, 8);
    }
    return 0;
}
MS_SHIM int32_t ps_set_value(void*, const void*, const void*) { return 0; }
MS_SHIM int32_t ps_commit(void*) { return 0; }
static void* g_ps_vtbl[8] = {
    reinterpret_cast<void*>(ps_qi), reinterpret_cast<void*>(com_addref), reinterpret_cast<void*>(com_release_noop),
    reinterpret_cast<void*>(ps_get_count), reinterpret_cast<void*>(ps_get_at),
    reinterpret_cast<void*>(ps_get_value), reinterpret_cast<void*>(ps_set_value), reinterpret_cast<void*>(ps_commit)
};
static PropStore g_prop_store(g_ps_vtbl);

// --- AudioClient + RenderClient + Clock + Volume ---
struct AudioClient;
struct AudioRenderClient : ComBase { AudioClient* owner = nullptr; };
struct AudioClock        : ComBase { AudioClient* owner = nullptr; };
struct SimpleVolume      : ComBase { float vol = 1.0f; int mute = 0; };

struct AudioClient : ComBase {
    std::mutex mtx;
    SDL_AudioDeviceID dev = 0;
    uint32_t sample_rate = 48000;
    uint16_t channels = 2;
    uint16_t bits = 32;
    uint16_t block_align = 8;
    bool     is_float = true;
    uint32_t buffer_frames = 1920;
    bool     started = false;
    void*    event_handle = nullptr;
    std::atomic<bool> pacer_running{false};
    std::atomic<uint64_t> frames_written{0};
    std::vector<uint8_t> staging;
    std::vector<float>   stereo_tmp;
    AudioRenderClient render_client;
    AudioClock        clock;
    SimpleVolume      volume;
};

static std::mutex g_sdl_audio_init_mtx;
static void ensure_sdl_audio_init() {
    std::lock_guard<std::mutex> lk(g_sdl_audio_init_mtx);
    if (!SDL_WasInit(SDL_INIT_AUDIO)) {
        if (SDL_InitSubSystem(SDL_INIT_AUDIO) != 0) {
            std::fprintf(stderr, "[WASAPI] SDL_InitSubSystem(AUDIO) failed: %s\n", SDL_GetError());
            std::fflush(stderr);
        }
    }
}

// IAudioRenderClient
MS_SHIM int32_t rc_qi(void* s, const void* iid, void** ppv) {
    if (!ppv) return static_cast<int32_t>(0x80004003);
    if (guid_eq(iid, "00000000-0000-0000-c000-000000000046") ||
        guid_eq(iid, "f294acfc-3146-4483-a7bf-addca7c260e2")) {
        com_addref(s); *ppv = s; return 0;
    }
    *ppv = nullptr; return static_cast<int32_t>(0x80004002);
}
MS_SHIM int32_t rc_get_buffer(void* s, uint32_t num_frames, uint8_t** ppData) {
    if (!ppData) return static_cast<int32_t>(0x80004003);
    auto* c = reinterpret_cast<AudioRenderClient*>(s)->owner;
    std::lock_guard<std::mutex> lk(c->mtx);
    size_t need = static_cast<size_t>(num_frames) * c->block_align;
    if (need == 0) need = 64;
    if (c->staging.size() < need) c->staging.resize(need);
    std::memset(c->staging.data(), 0, need);
    *ppData = c->staging.data();
    return 0;
}
MS_SHIM int32_t rc_release_buffer(void* s, uint32_t num_frames, uint32_t flags) {
    auto* c = reinterpret_cast<AudioRenderClient*>(s)->owner;
    if (num_frames == 0) return 0;
    std::lock_guard<std::mutex> lk(c->mtx);
    c->frames_written.fetch_add(num_frames, std::memory_order_relaxed);
    c->stereo_tmp.resize(static_cast<size_t>(num_frames) * 2);
    float peak = 0.0f;
    const bool silent = (flags & 2u) != 0;
    if (silent || c->staging.size() < static_cast<size_t>(num_frames) * c->block_align) {
        std::memset(c->stereo_tmp.data(), 0, c->stereo_tmp.size() * sizeof(float));
    } else {
        const uint16_t ch = c->channels ? c->channels : 2;
        const float gain = c->volume.mute ? 0.0f : c->volume.vol;
        auto read_sample = [&](uint32_t fi, uint16_t ci) -> float {
            const uint8_t* base = c->staging.data() + static_cast<size_t>(fi) * c->block_align;
            if (c->is_float && c->bits == 32) {
                float v = 0.0f;
                std::memcpy(&v, base + ci * 4, 4);
                return (v == v && v > -1e6f && v < 1e6f) ? v : 0.0f;
            } else if (c->bits == 16) {
                int16_t v = 0;
                std::memcpy(&v, base + ci * 2, 2);
                return static_cast<float>(v) / 32768.0f;
            } else if (c->bits == 32) {
                int32_t v = 0;
                std::memcpy(&v, base + ci * 4, 4);
                return static_cast<float>(v) / 2147483648.0f;
            }
            return 0.0f;
        };
        for (uint32_t i = 0; i < num_frames; ++i) {
            float l = 0.0f, r = 0.0f;
            if (ch == 1) {
                l = r = read_sample(i, 0);
            } else if (ch == 2) {
                l = read_sample(i, 0);
                r = read_sample(i, 1);
            } else {
                l = read_sample(i, 0);
                r = read_sample(i, 1);
                if (ch >= 3) { float fc = read_sample(i, 2) * 0.707f; l += fc; r += fc; }
                if (ch >= 6) { l += read_sample(i, 4) * 0.707f; r += read_sample(i, 5) * 0.707f; }
                if (ch >= 8) { l += read_sample(i, 6) * 0.5f;   r += read_sample(i, 7) * 0.5f;   }
            }
            l *= gain; r *= gain;
            if (l < -1.0f) l = -1.0f; else if (l > 1.0f) l = 1.0f;
            if (r < -1.0f) r = -1.0f; else if (r > 1.0f) r = 1.0f;
            c->stereo_tmp[i * 2 + 0] = l;
            c->stereo_tmp[i * 2 + 1] = r;
            float al = l < 0.0f ? -l : l;
            float ar = r < 0.0f ? -r : r;
            float a = al > ar ? al : ar;
            if (a > peak) peak = a;
        }
    }
    if (c->dev != 0) {
        uint32_t max_q_bytes = (c->sample_rate / 5) * 8;
        uint32_t cur_q = SDL_GetQueuedAudioSize(c->dev);
        if (cur_q < max_q_bytes) {
            SDL_QueueAudio(c->dev, c->stereo_tmp.data(), num_frames * 8);
        }
    }
    static std::atomic<uint64_t> s_rel_cnt{0};
    static std::atomic<uint32_t> s_nz_logs{0};
    uint64_t n = s_rel_cnt.fetch_add(1) + 1;
    if (n <= 3 || (peak > 0.0005f && s_nz_logs.fetch_add(1) < 8) || (n % 500) == 0) {
        uint32_t qms = (c->dev && c->sample_rate) ? (SDL_GetQueuedAudioSize(c->dev) * 1000u) / (c->sample_rate * 8u) : 0;
        std::fprintf(stderr, "[WASAPI-PLAY #%lu] frames=%u peak=%.4f queued=%ums total_frames=%lu\n",
                     n, num_frames, peak, qms, c->frames_written.load());
        std::fflush(stderr);
    }
    return 0;
}
static void* g_rc_vtbl[5] = {
    reinterpret_cast<void*>(rc_qi), reinterpret_cast<void*>(com_addref), reinterpret_cast<void*>(com_release_noop),
    reinterpret_cast<void*>(rc_get_buffer), reinterpret_cast<void*>(rc_release_buffer)
};

// IAudioClock
MS_SHIM int32_t clk_qi(void* s, const void* iid, void** ppv) {
    if (!ppv) return static_cast<int32_t>(0x80004003);
    if (guid_eq(iid, "00000000-0000-0000-c000-000000000046") ||
        guid_eq(iid, "cd63314f-3fba-4a1b-812c-ef96358728e7")) {
        com_addref(s); *ppv = s; return 0;
    }
    *ppv = nullptr; return static_cast<int32_t>(0x80004002);
}
MS_SHIM int32_t clk_get_freq(void* s, uint64_t* f) {
    auto* c = reinterpret_cast<AudioClock*>(s)->owner;
    if (f) *f = c->sample_rate;
    return 0;
}
MS_SHIM int32_t clk_get_pos(void* s, uint64_t* pos, uint64_t* qpc) {
    auto* c = reinterpret_cast<AudioClock*>(s)->owner;
    if (pos) *pos = c->frames_written.load(std::memory_order_relaxed);
    if (qpc) {
        struct timespec ts{}; clock_gettime(CLOCK_MONOTONIC, &ts);
        *qpc = static_cast<uint64_t>(ts.tv_sec) * 10000000ULL + static_cast<uint64_t>(ts.tv_nsec) / 100ULL;
    }
    return 0;
}
MS_SHIM int32_t clk_get_chars(void*, uint32_t* ch) { if (ch) *ch = 0; return 0; }
static void* g_clk_vtbl[6] = {
    reinterpret_cast<void*>(clk_qi), reinterpret_cast<void*>(com_addref), reinterpret_cast<void*>(com_release_noop),
    reinterpret_cast<void*>(clk_get_freq), reinterpret_cast<void*>(clk_get_pos), reinterpret_cast<void*>(clk_get_chars)
};

// ISimpleAudioVolume
MS_SHIM int32_t vol_qi(void* s, const void* iid, void** ppv) {
    if (!ppv) return static_cast<int32_t>(0x80004003);
    if (guid_eq(iid, "00000000-0000-0000-c000-000000000046") ||
        guid_eq(iid, "87ce5498-68d6-44e5-9215-6da47ef883d8")) {
        com_addref(s); *ppv = s; return 0;
    }
    *ppv = nullptr; return static_cast<int32_t>(0x80004002);
}
MS_SHIM int32_t vol_set_mv(void* s, float v, const void*) { reinterpret_cast<SimpleVolume*>(s)->vol = v; return 0; }
MS_SHIM int32_t vol_get_mv(void* s, float* v) { if (v) *v = reinterpret_cast<SimpleVolume*>(s)->vol; return 0; }
MS_SHIM int32_t vol_set_mute(void* s, int m, const void*) { reinterpret_cast<SimpleVolume*>(s)->mute = m; return 0; }
MS_SHIM int32_t vol_get_mute(void* s, int* m) { if (m) *m = reinterpret_cast<SimpleVolume*>(s)->mute; return 0; }
static void* g_vol_vtbl[7] = {
    reinterpret_cast<void*>(vol_qi), reinterpret_cast<void*>(com_addref), reinterpret_cast<void*>(com_release_noop),
    reinterpret_cast<void*>(vol_set_mv), reinterpret_cast<void*>(vol_get_mv),
    reinterpret_cast<void*>(vol_set_mute), reinterpret_cast<void*>(vol_get_mute)
};

// IAudioClient / IAudioClient2 / IAudioClient3
MS_SHIM int32_t ac_qi(void* s, const void* iid, void** ppv) {
    if (!ppv) return static_cast<int32_t>(0x80004003);
    if (guid_eq(iid, "00000000-0000-0000-c000-000000000046") ||
        guid_eq(iid, "1cb9ad4c-dbfa-4c32-b178-c2f568a703b2") ||
        guid_eq(iid, "726778cd-f60a-4eda-82de-e47610cd78aa") ||
        guid_eq(iid, "7ed4ee07-8e67-4cd4-8c1a-2b7a5987ad42")) {
        com_addref(s); *ppv = s; return 0;
    }
    *ppv = nullptr; return static_cast<int32_t>(0x80004002);
}
MS_SHIM int32_t ac_initialize(void* s, uint32_t share_mode, uint32_t stream_flags,
                              int64_t hns_buf, int64_t hns_per, const void* fmt, const void*) {
    auto* c = reinterpret_cast<AudioClient*>(s);
    std::lock_guard<std::mutex> lk(c->mtx);
    uint16_t tag = 3, ch = 2, align = 8, bits = 32;
    uint32_t rate = 48000;
    bool is_flt = true;
    if (fmt) {
        const auto* b = reinterpret_cast<const uint8_t*>(fmt);
        std::memcpy(&tag, b + 0, 2);
        std::memcpy(&ch, b + 2, 2);
        std::memcpy(&rate, b + 4, 4);
        std::memcpy(&align, b + 12, 2);
        std::memcpy(&bits, b + 14, 2);
        if (tag == 0xFFFE) {
            uint32_t sub = 3;
            std::memcpy(&sub, b + 24, 4);
            is_flt = (sub == 3);
        } else {
            is_flt = (tag == 3);
        }
    }
    if (rate < 8000 || rate > 192000) rate = 48000;
    if (ch == 0 || ch > 8) ch = 2;
    if (align == 0) align = static_cast<uint16_t>(ch * (bits / 8));
    c->sample_rate = rate;
    c->channels    = ch;
    c->bits        = bits;
    c->block_align = align;
    c->is_float    = is_flt;
    uint32_t bf = (hns_buf > 0) ? static_cast<uint32_t>((hns_buf * rate + 9999999LL) / 10000000LL) : (rate / 25);
    if (bf < 960) bf = 960;
    if (bf > rate) bf = rate;
    c->buffer_frames = (bf + 63u) & ~63u;

    ensure_sdl_audio_init();
    if (c->dev != 0) { SDL_CloseAudioDevice(c->dev); c->dev = 0; }
    SDL_AudioSpec want{}, have{};
    want.freq     = static_cast<int>(rate);
    want.format   = AUDIO_F32LSB;
    want.channels = 2;
    want.samples  = 512;
    want.callback = nullptr;
    c->dev = SDL_OpenAudioDevice(nullptr, 0, &want, &have, 0);
    std::fprintf(stderr,
        "[WASAPI] AudioClient::Initialize(share=%u flags=0x%x buf=%ld per=%ld fmt=%uHz %uch %ubit %s) -> dev=%u buf_frames=%u (err=%s)\n",
        share_mode, stream_flags, hns_buf, hns_per, rate, ch, bits, is_flt ? "F32" : "PCM",
        c->dev, c->buffer_frames, c->dev ? "OK" : SDL_GetError());
    std::fflush(stderr);
    return 0;
}
MS_SHIM int32_t ac_get_buf_size(void* s, uint32_t* out) {
    if (out) *out = reinterpret_cast<AudioClient*>(s)->buffer_frames;
    return 0;
}
MS_SHIM int32_t ac_get_latency(void*, int64_t* out) { if (out) *out = 100000; return 0; }
MS_SHIM int32_t ac_get_padding(void* s, uint32_t* out) {
    auto* c = reinterpret_cast<AudioClient*>(s);
    uint32_t pad = 0;
    if (c->dev != 0) {
        uint32_t qframes = SDL_GetQueuedAudioSize(c->dev) / 8u;
        pad = qframes < c->buffer_frames ? qframes : c->buffer_frames;
    }
    if (out) *out = pad;
    return 0;
}
MS_SHIM int32_t ac_is_fmt_supported(void*, uint32_t, const void* fmt, void** closest) {
    if (closest) *closest = nullptr;
    if (!fmt) return static_cast<int32_t>(0x80004003);
    uint16_t tag = 0, ch = 0, bits = 0;
    uint32_t rate = 0;
    const auto* b = reinterpret_cast<const uint8_t*>(fmt);
    std::memcpy(&tag, b + 0, 2); std::memcpy(&ch, b + 2, 2);
    std::memcpy(&rate, b + 4, 4); std::memcpy(&bits, b + 14, 2);
    if ((bits == 16 || bits == 32) && ch >= 1 && ch <= 8 && rate >= 8000 && rate <= 192000) return 0;
    if (closest) *closest = alloc_mix_format(48000, 2);
    return 1;
}
MS_SHIM int32_t ac_get_mix_fmt(void*, void** ppFmt) {
    if (!ppFmt) return static_cast<int32_t>(0x80004003);
    *ppFmt = alloc_mix_format(48000, 2);
    return 0;
}
MS_SHIM int32_t ac_get_period(void*, int64_t* def_p, int64_t* min_p) {
    if (def_p) *def_p = 100000;
    if (min_p) *min_p = 53333;
    return 0;
}
MS_SHIM int32_t ac_start(void* s) {
    auto* c = reinterpret_cast<AudioClient*>(s);
    {
        std::lock_guard<std::mutex> lk(c->mtx);
        c->started = true;
        if (c->dev != 0) SDL_PauseAudioDevice(c->dev, 0);
    }
    std::fprintf(stderr, "[WASAPI] AudioClient::Start(dev=%u ev=%p)\n", c->dev, c->event_handle);
    std::fflush(stderr);
    if (!c->pacer_running.exchange(true)) {
        std::thread([c]() {
            while (c->pacer_running.load(std::memory_order_relaxed)) {
                std::this_thread::sleep_for(std::chrono::milliseconds(8));
                void* ev = nullptr;
                bool active = false;
                uint32_t qframes = 0;
                {
                    std::lock_guard<std::mutex> lk(c->mtx);
                    ev = c->event_handle;
                    active = c->started;
                    if (c->dev != 0) qframes = SDL_GetQueuedAudioSize(c->dev) / 8u;
                }
                if (active && ev && qframes < c->buffer_frames) {
                    s_SetEvent(ev);
                }
            }
        }).detach();
    }
    return 0;
}
MS_SHIM int32_t ac_stop(void* s) {
    auto* c = reinterpret_cast<AudioClient*>(s);
    std::lock_guard<std::mutex> lk(c->mtx);
    c->started = false;
    if (c->dev != 0) SDL_PauseAudioDevice(c->dev, 1);
    return 0;
}
MS_SHIM int32_t ac_reset(void* s) {
    auto* c = reinterpret_cast<AudioClient*>(s);
    std::lock_guard<std::mutex> lk(c->mtx);
    if (c->dev != 0) SDL_ClearQueuedAudio(c->dev);
    return 0;
}
MS_SHIM int32_t ac_set_event(void* s, void* ev) {
    auto* c = reinterpret_cast<AudioClient*>(s);
    std::lock_guard<std::mutex> lk(c->mtx);
    c->event_handle = ev;
    std::fprintf(stderr, "[WASAPI] AudioClient::SetEventHandle(ev=%p)\n", ev);
    std::fflush(stderr);
    return 0;
}
MS_SHIM int32_t ac_get_service(void* s, const void* riid, void** ppv) {
    if (!ppv) return static_cast<int32_t>(0x80004003);
    auto* c = reinterpret_cast<AudioClient*>(s);
    if (guid_eq(riid, "f294acfc-3146-4483-a7bf-addca7c260e2")) {
        com_addref(&c->render_client); *ppv = &c->render_client; return 0;
    }
    if (guid_eq(riid, "cd63314f-3fba-4a1b-812c-ef96358728e7")) {
        com_addref(&c->clock); *ppv = &c->clock; return 0;
    }
    if (guid_eq(riid, "87ce5498-68d6-44e5-9215-6da47ef883d8")) {
        com_addref(&c->volume); *ppv = &c->volume; return 0;
    }
    char istr[40]; format_guid_raw(riid, istr);
    std::fprintf(stderr, "[WASAPI] GetService({%s}) -> E_NOINTERFACE\n", istr);
    *ppv = nullptr; return static_cast<int32_t>(0x80004002);
}
MS_SHIM int32_t ac2_is_offload(void*, uint32_t, int* pb) { if (pb) *pb = 0; return 0; }
MS_SHIM int32_t ac2_set_props(void*, const void*) { return 0; }
MS_SHIM int32_t ac2_buf_limits(void*, const void*, int, int64_t* mn, int64_t* mx) {
    if (mn) *mn = 100000; if (mx) *mx = 2000000; return 0;
}
MS_SHIM int32_t ac3_shared_period(void*, const void*, uint32_t* d, uint32_t* f, uint32_t* mn, uint32_t* mx) {
    if (d) *d = 480; if (f) *f = 480; if (mn) *mn = 480; if (mx) *mx = 480; return 0;
}
MS_SHIM int32_t ac3_cur_period(void*, void** pf, uint32_t* cur) {
    if (pf) *pf = alloc_mix_format(48000, 2); if (cur) *cur = 480; return 0;
}
MS_SHIM int32_t ac3_init_shared(void* s, uint32_t flags, uint32_t per_frames, const void* fmt, const void* sg) {
    int64_t hns = static_cast<int64_t>(per_frames) * 10000000LL / 48000LL;
    return ac_initialize(s, 0, flags, hns * 2, hns, fmt, sg);
}
static void* g_ac_vtbl[21] = {
    reinterpret_cast<void*>(ac_qi), reinterpret_cast<void*>(com_addref), reinterpret_cast<void*>(com_release_noop),
    reinterpret_cast<void*>(ac_initialize), reinterpret_cast<void*>(ac_get_buf_size),
    reinterpret_cast<void*>(ac_get_latency), reinterpret_cast<void*>(ac_get_padding),
    reinterpret_cast<void*>(ac_is_fmt_supported), reinterpret_cast<void*>(ac_get_mix_fmt),
    reinterpret_cast<void*>(ac_get_period), reinterpret_cast<void*>(ac_start),
    reinterpret_cast<void*>(ac_stop), reinterpret_cast<void*>(ac_reset),
    reinterpret_cast<void*>(ac_set_event), reinterpret_cast<void*>(ac_get_service),
    reinterpret_cast<void*>(ac2_is_offload), reinterpret_cast<void*>(ac2_set_props), reinterpret_cast<void*>(ac2_buf_limits),
    reinterpret_cast<void*>(ac3_shared_period), reinterpret_cast<void*>(ac3_cur_period), reinterpret_cast<void*>(ac3_init_shared)
};

static AudioClient* create_audio_client() {
    auto* c = new AudioClient();
    c->vtbl = g_ac_vtbl;
    c->render_client.vtbl = g_rc_vtbl; c->render_client.owner = c;
    c->clock.vtbl         = g_clk_vtbl; c->clock.owner = c;
    c->volume.vtbl        = g_vol_vtbl;
    return c;
}

// --- ISpatialAudioClient / ISpatialAudioObjectRenderStream -> SDL2 ---
static WaveFmtExt* alloc_spatial_mono_fmt(uint32_t rate = 48000) {
    auto* f = reinterpret_cast<WaveFmtExt*>(std::calloc(1, sizeof(WaveFmtExt)));
    f->tag         = 3; // WAVE_FORMAT_IEEE_FLOAT
    f->channels    = 1;
    f->sample_rate = rate;
    f->bits        = 32;
    f->block_align = 4;
    f->avg_bps     = rate * 4;
    f->cb_size     = 0;
    return f;
}

struct FormatEnum : ComBase {
    WaveFmtExt* fmt = nullptr;
    explicit FormatEnum(void** v) : ComBase(v) { fmt = alloc_spatial_mono_fmt(48000); }
};
MS_SHIM int32_t fe_qi(void* s, const void* iid, void** ppv) {
    if (!ppv) return static_cast<int32_t>(0x80004003);
    if (guid_eq(iid, "00000000-0000-0000-c000-000000000046") ||
        guid_eq(iid, "dcdaa858-895a-4a22-a5eb-67bda506096d")) {
        com_addref(s); *ppv = s; return 0;
    }
    *ppv = nullptr; return static_cast<int32_t>(0x80004002);
}
MS_SHIM int32_t fe_count(void*, uint32_t* c) { if (c) *c = 1; return 0; }
MS_SHIM int32_t fe_get(void* s, uint32_t idx, void** ppFmt) {
    if (!ppFmt) return static_cast<int32_t>(0x80004003);
    if (idx != 0) { *ppFmt = nullptr; return static_cast<int32_t>(0x80070057); }
    *ppFmt = reinterpret_cast<FormatEnum*>(s)->fmt;
    return 0;
}
static void* g_fe_vtbl[5] = {
    reinterpret_cast<void*>(fe_qi), reinterpret_cast<void*>(com_addref), reinterpret_cast<void*>(com_release_noop),
    reinterpret_cast<void*>(fe_count), reinterpret_cast<void*>(fe_get)
};

struct SpatialStream;
struct SpatialObj : ComBase {
    SpatialStream* stream = nullptr;
    uint32_t type = 0;
    float px = 0.0f, py = 0.0f, pz = -1.0f;
    float vol = 1.0f;
    bool  active = true;
    bool  dirty = false;
    std::vector<float> buf;
    explicit SpatialObj(void** v) : ComBase(v) {}
};

struct SpatialStream : ComBase {
    std::mutex mtx;
    SDL_AudioDeviceID dev = 0;
    uint32_t sample_rate = 48000;
    uint32_t frame_count = 480;
    uint32_t max_dyn = 32;
    void*    event_handle = nullptr;
    bool     started = false;
    std::atomic<bool> pacer_running{false};
    std::atomic<uint64_t> frames_mixed{0};
    std::vector<SpatialObj*> objs;
    std::vector<float> stereo_mix;
    explicit SpatialStream(void** v) : ComBase(v) {}
};

MS_SHIM int32_t so_qi(void* s, const void* iid, void** ppv) {
    if (!ppv) return static_cast<int32_t>(0x80004003);
    if (guid_eq(iid, "00000000-0000-0000-c000-000000000046") ||
        guid_eq(iid, "cce0b8f2-8d4d-4efb-a8cf-3d6ecf1c30e0") ||
        guid_eq(iid, "dde28967-521b-46e5-8f00-bd6f2bc8ab1d")) {
        com_addref(s); *ppv = s; return 0;
    }
    *ppv = nullptr; return static_cast<int32_t>(0x80004002);
}
MS_SHIM int32_t so_get_buf(void* s, uint8_t** ppBuf, uint32_t* pLen) {
    auto* o = reinterpret_cast<SpatialObj*>(s);
    uint32_t fc = o->stream ? o->stream->frame_count : 480;
    if (o->buf.size() < fc) o->buf.resize(fc, 0.0f);
    std::memset(o->buf.data(), 0, fc * sizeof(float));
    o->dirty = true;
    if (ppBuf) *ppBuf = reinterpret_cast<uint8_t*>(o->buf.data());
    if (pLen)  *pLen  = fc * sizeof(float);
    return 0;
}
MS_SHIM int32_t so_eos(void* s, uint32_t) { reinterpret_cast<SpatialObj*>(s)->active = false; return 0; }
MS_SHIM int32_t so_is_active(void* s, int* pAct) { if (pAct) *pAct = reinterpret_cast<SpatialObj*>(s)->active ? 1 : 0; return 0; }
MS_SHIM int32_t so_get_type(void* s, uint32_t* pType) { if (pType) *pType = reinterpret_cast<SpatialObj*>(s)->type; return 0; }
MS_SHIM int32_t so_set_pos(void* s, float x, float y, float z) {
    auto* o = reinterpret_cast<SpatialObj*>(s);
    o->px = x; o->py = y; o->pz = z;
    return 0;
}
MS_SHIM int32_t so_set_vol(void* s, float v) { reinterpret_cast<SpatialObj*>(s)->vol = v; return 0; }
static void* g_so_vtbl[9] = {
    reinterpret_cast<void*>(so_qi), reinterpret_cast<void*>(com_addref), reinterpret_cast<void*>(com_release_noop),
    reinterpret_cast<void*>(so_get_buf), reinterpret_cast<void*>(so_eos),
    reinterpret_cast<void*>(so_is_active), reinterpret_cast<void*>(so_get_type),
    reinterpret_cast<void*>(so_set_pos), reinterpret_cast<void*>(so_set_vol)
};

MS_SHIM int32_t ss_qi(void* s, const void* iid, void** ppv) {
    if (!ppv) return static_cast<int32_t>(0x80004003);
    if (guid_eq(iid, "00000000-0000-0000-c000-000000000046") ||
        guid_eq(iid, "feaaf403-c1d8-450d-aa05-e0ccee7502a8") ||
        guid_eq(iid, "bab5f473-b423-477b-85f5-b5a332a04153")) {
        com_addref(s); *ppv = s; return 0;
    }
    *ppv = nullptr; return static_cast<int32_t>(0x80004002);
}
MS_SHIM int32_t ss_avail_dyn(void* s, uint32_t* pCnt) {
    auto* st = reinterpret_cast<SpatialStream*>(s);
    if (pCnt) *pCnt = st->max_dyn;
    return 0;
}
MS_SHIM int32_t ss_get_service(void*, const void*, void** ppv) {
    if (ppv) *ppv = nullptr;
    return static_cast<int32_t>(0x80004002);
}
MS_SHIM int32_t ss_start(void* s) {
    auto* st = reinterpret_cast<SpatialStream*>(s);
    {
        std::lock_guard<std::mutex> lk(st->mtx);
        st->started = true;
        if (st->dev != 0) SDL_PauseAudioDevice(st->dev, 0);
    }
    std::fprintf(stderr, "[SPATIAL] Stream::Start(dev=%u ev=%p drv=%s)\n",
                 st->dev, st->event_handle, SDL_GetCurrentAudioDriver() ? SDL_GetCurrentAudioDriver() : "none");
    std::fflush(stderr);
    if (!st->pacer_running.exchange(true)) {
        std::thread([st]() {
            while (st->pacer_running.load(std::memory_order_relaxed)) {
                std::this_thread::sleep_for(std::chrono::milliseconds(9));
                void* ev = nullptr;
                bool active = false;
                uint32_t qframes = 0;
                {
                    std::lock_guard<std::mutex> lk(st->mtx);
                    ev = st->event_handle;
                    active = st->started;
                    if (st->dev != 0) qframes = SDL_GetQueuedAudioSize(st->dev) / 8u;
                }
                if (active && ev && qframes < st->frame_count * 4u) {
                    s_SetEvent(ev);
                }
            }
        }).detach();
    }
    return 0;
}
MS_SHIM int32_t ss_stop(void* s) {
    auto* st = reinterpret_cast<SpatialStream*>(s);
    std::lock_guard<std::mutex> lk(st->mtx);
    st->started = false;
    if (st->dev != 0) SDL_PauseAudioDevice(st->dev, 1);
    return 0;
}
MS_SHIM int32_t ss_reset(void* s) {
    auto* st = reinterpret_cast<SpatialStream*>(s);
    std::lock_guard<std::mutex> lk(st->mtx);
    if (st->dev != 0) SDL_ClearQueuedAudio(st->dev);
    return 0;
}
MS_SHIM int32_t ss_begin(void* s, uint32_t* pDyn, uint32_t* pFrames) {
    auto* st = reinterpret_cast<SpatialStream*>(s);
    if (pDyn) *pDyn = st->max_dyn;
    if (pFrames) *pFrames = st->frame_count;
    return 0;
}
MS_SHIM int32_t ss_end(void* s) {
    auto* st = reinterpret_cast<SpatialStream*>(s);
    std::lock_guard<std::mutex> lk(st->mtx);
    uint32_t fc = st->frame_count;
    st->stereo_mix.assign(static_cast<size_t>(fc) * 2, 0.0f);
    uint32_t active_objs = 0;
    for (SpatialObj* o : st->objs) {
        if (!o || !o->dirty || o->buf.size() < fc) continue;
        o->dirty = false;
        ++active_objs;
        float gL = 0.707f, gR = 0.707f;
        switch (o->type) {
            case 2u:   gL = 1.0f;  gR = 0.0f;  break; // FrontLeft
            case 4u:   gL = 0.0f;  gR = 1.0f;  break; // FrontRight
            case 8u:   gL = 0.707f; gR = 0.707f; break; // FrontCenter
            case 16u:  gL = 0.5f;  gR = 0.5f;  break; // LFE
            case 32u:
            case 128u: gL = 0.85f; gR = 0.15f; break; // Side/BackLeft
            case 64u:
            case 256u: gL = 0.15f; gR = 0.85f; break; // Side/BackRight
            case 1u: { // Dynamic
                float d = o->px * o->px + o->py * o->py + o->pz * o->pz;
                float pan = (d > 1e-6f) ? (o->px / std::sqrt(d)) : 0.0f;
                if (pan < -1.0f) pan = -1.0f; else if (pan > 1.0f) pan = 1.0f;
                gL = 0.5f * (1.0f - pan);
                gR = 0.5f * (1.0f + pan);
                break;
            }
            default: break;
        }
        gL *= o->vol; gR *= o->vol;
        for (uint32_t i = 0; i < fc; ++i) {
            float v = o->buf[i];
            if (!(v == v) || v < -1e6f || v > 1e6f) v = 0.0f;
            st->stereo_mix[i * 2 + 0] += v * gL;
            st->stereo_mix[i * 2 + 1] += v * gR;
        }
    }
    float peak = 0.0f;
    for (size_t i = 0; i < st->stereo_mix.size(); ++i) {
        float v = st->stereo_mix[i];
        if (v < -1.0f) v = -1.0f; else if (v > 1.0f) v = 1.0f;
        st->stereo_mix[i] = v;
        float a = v < 0.0f ? -v : v;
        if (a > peak) peak = a;
    }
    if (st->dev != 0) {
        uint32_t max_q = (st->sample_rate / 5u) * 8u;
        if (SDL_GetQueuedAudioSize(st->dev) < max_q) {
            SDL_QueueAudio(st->dev, st->stereo_mix.data(), fc * 8u);
        }
    }
    st->frames_mixed.fetch_add(fc, std::memory_order_relaxed);
    static std::atomic<uint64_t> s_sp_cnt{0};
    static std::atomic<uint32_t> s_sp_nz{0};
    uint64_t n = s_sp_cnt.fetch_add(1) + 1;
    if (n <= 3 || (peak > 0.0005f && s_sp_nz.fetch_add(1) < 8) || (n % 500) == 0) {
        std::fprintf(stderr, "[SPATIAL-PLAY #%lu] objs=%u frames=%u peak=%.4f\n", n, active_objs, fc, peak);
        std::fflush(stderr);
    }
    return 0;
}
MS_SHIM int32_t ss_activate_obj(void* s, uint32_t type, void** ppObj) {
    if (!ppObj) return static_cast<int32_t>(0x80004003);
    auto* st = reinterpret_cast<SpatialStream*>(s);
    std::lock_guard<std::mutex> lk(st->mtx);
    for (SpatialObj* o : st->objs) {
        if (type != 1u && o->type == type) {
            o->active = true;
            com_addref(o);
            *ppObj = o;
            return 0;
        }
        if (type == 1u && !o->active && o->type == 1u) {
            o->active = true; o->vol = 1.0f;
            com_addref(o);
            *ppObj = o;
            return 0;
        }
    }
    auto* o = new SpatialObj(g_so_vtbl);
    o->stream = st;
    o->type = type;
    st->objs.push_back(o);
    *ppObj = o;
    return 0;
}
static void* g_ss_vtbl[11] = {
    reinterpret_cast<void*>(ss_qi), reinterpret_cast<void*>(com_addref), reinterpret_cast<void*>(com_release_noop),
    reinterpret_cast<void*>(ss_avail_dyn), reinterpret_cast<void*>(ss_get_service),
    reinterpret_cast<void*>(ss_start), reinterpret_cast<void*>(ss_stop), reinterpret_cast<void*>(ss_reset),
    reinterpret_cast<void*>(ss_begin), reinterpret_cast<void*>(ss_end), reinterpret_cast<void*>(ss_activate_obj)
};

struct SpatialClient : ComBase { explicit SpatialClient(void** v) : ComBase(v) {} };
MS_SHIM int32_t sc_qi(void* s, const void* iid, void** ppv) {
    if (!ppv) return static_cast<int32_t>(0x80004003);
    if (guid_eq(iid, "00000000-0000-0000-c000-000000000046") ||
        guid_eq(iid, "bbf8e066-aaaa-49be-9a4d-fd2a858ea27f") ||
        guid_eq(iid, "caabe452-a66a-4bee-a93e-e320463f6a53")) {
        com_addref(s); *ppv = s; return 0;
    }
    *ppv = nullptr; return static_cast<int32_t>(0x80004002);
}
MS_SHIM int32_t sc_static_pos(void*, uint32_t type, float* x, float* y, float* z) {
    float vx = 0.0f, vy = 0.0f, vz = -1.0f;
    if (type == 2u) { vx = -0.707f; vz = -0.707f; }
    else if (type == 4u) { vx = 0.707f; vz = -0.707f; }
    if (x) *x = vx; if (y) *y = vy; if (z) *z = vz;
    return 0;
}
MS_SHIM int32_t sc_native_mask(void*, uint32_t* m) { if (m) *m = 0x6u; return 0; } // FL | FR
MS_SHIM int32_t sc_max_dyn(void*, uint32_t* v) { if (v) *v = 32; return 0; }
MS_SHIM int32_t sc_fmt_enum(void*, void** ppEnum) {
    if (!ppEnum) return static_cast<int32_t>(0x80004003);
    *ppEnum = new FormatEnum(g_fe_vtbl);
    return 0;
}
MS_SHIM int32_t sc_max_frames(void*, const void*, uint32_t* v) { if (v) *v = 480; return 0; }
MS_SHIM int32_t sc_is_fmt_ok(void*, const void* fmt) {
    if (!fmt) return static_cast<int32_t>(0x80004003);
    uint16_t ch = 0, bits = 0; uint32_t rate = 0;
    const auto* b = reinterpret_cast<const uint8_t*>(fmt);
    std::memcpy(&ch, b + 2, 2); std::memcpy(&rate, b + 4, 4); std::memcpy(&bits, b + 14, 2);
    return (ch == 1 && bits == 32 && rate == 48000) ? 0 : static_cast<int32_t>(0x88890008);
}
MS_SHIM int32_t sc_is_stream_avail(void*, const void*, const void*) { return 0; }
MS_SHIM int32_t sc_activate_stream(void*, const void* pv, const void*, void** ppStream) {
    if (!ppStream) return static_cast<int32_t>(0x80004003);
    auto* st = new SpatialStream(g_ss_vtbl);
    uint32_t static_mask = 0x6u;
    if (pv) {
        uint16_t vt = 0; uint32_t cbsz = 0; const uint8_t* blob = nullptr;
        const auto* pb = reinterpret_cast<const uint8_t*>(pv);
        std::memcpy(&vt, pb, 2);
        std::memcpy(&cbsz, pb + 8, 4);
        std::memcpy(&blob, pb + 16, 8);
        if (vt == 65 && blob && cbsz >= 32) {
            std::memcpy(&static_mask, blob + 8, 4);
            std::memcpy(&st->max_dyn, blob + 16, 4);
            std::memcpy(&st->event_handle, blob + 24, 8);
            const uint8_t* fmt = nullptr;
            std::memcpy(&fmt, blob + 0, 8);
            if (fmt) {
                uint32_t r = 48000;
                std::memcpy(&r, fmt + 4, 4);
                if (r >= 8000 && r <= 192000) st->sample_rate = r;
            }
        }
    }
    ensure_sdl_audio_init();
    SDL_AudioSpec want{}, have{};
    want.freq = static_cast<int>(st->sample_rate);
    want.format = AUDIO_F32LSB;
    want.channels = 2;
    want.samples = 512;
    want.callback = nullptr;
    st->dev = SDL_OpenAudioDevice(nullptr, 0, &want, &have, 0);
    std::fprintf(stderr, "[SPATIAL] ActivateSpatialAudioStream(mask=0x%x max_dyn=%u rate=%u ev=%p) -> dev=%u (drv=%s err=%s)\n",
                 static_mask, st->max_dyn, st->sample_rate, st->event_handle, st->dev,
                 SDL_GetCurrentAudioDriver() ? SDL_GetCurrentAudioDriver() : "none",
                 st->dev ? "OK" : SDL_GetError());
    std::fflush(stderr);
    *ppStream = st;
    return 0;
}
MS_SHIM int32_t sc2_offload(void*, uint32_t, int* pb) { if (pb) *pb = 0; return 0; }
MS_SHIM int32_t sc2_max_frames_cat(void*, uint32_t, int, const void*, uint32_t* v) { if (v) *v = 480; return 0; }
static void* g_sc_vtbl[13] = {
    reinterpret_cast<void*>(sc_qi), reinterpret_cast<void*>(com_addref), reinterpret_cast<void*>(com_release_noop),
    reinterpret_cast<void*>(sc_static_pos), reinterpret_cast<void*>(sc_native_mask),
    reinterpret_cast<void*>(sc_max_dyn), reinterpret_cast<void*>(sc_fmt_enum),
    reinterpret_cast<void*>(sc_max_frames), reinterpret_cast<void*>(sc_is_fmt_ok),
    reinterpret_cast<void*>(sc_is_stream_avail), reinterpret_cast<void*>(sc_activate_stream),
    reinterpret_cast<void*>(sc2_offload), reinterpret_cast<void*>(sc2_max_frames_cat)
};
static SpatialClient g_spatial_client(g_sc_vtbl);

// --- IMMDevice ---
struct MMDevice : ComBase { explicit MMDevice(void** v) : ComBase(v) {} };
MS_SHIM int32_t dev_qi(void* s, const void* iid, void** ppv) {
    if (!ppv) return static_cast<int32_t>(0x80004003);
    if (guid_eq(iid, "00000000-0000-0000-c000-000000000046") ||
        guid_eq(iid, "d666063f-1587-4e43-81f1-b948e807363f")) {
        com_addref(s); *ppv = s; return 0;
    }
    *ppv = nullptr; return static_cast<int32_t>(0x80004002);
}
MS_SHIM int32_t dev_activate(void*, const void* iid, uint32_t, void*, void** ppv) {
    if (!ppv) return static_cast<int32_t>(0x80004003);
    static std::atomic<uint32_t> s_act_logs{0};
    if (guid_eq(iid, "1cb9ad4c-dbfa-4c32-b178-c2f568a703b2") ||
        guid_eq(iid, "726778cd-f60a-4eda-82de-e47610cd78aa") ||
        guid_eq(iid, "7ed4ee07-8e67-4cd4-8c1a-2b7a5987ad42")) {
        *ppv = create_audio_client();
        if (s_act_logs.fetch_add(1) < 8) {
            std::fprintf(stderr, "[WASAPI] IMMDevice::Activate(IAudioClient) -> %p\n", *ppv);
            std::fflush(stderr);
        }
        return 0;
    }
    if (guid_eq(iid, "bbf8e066-aaaa-49be-9a4d-fd2a858ea27f") ||
        guid_eq(iid, "caabe452-a66a-4bee-a93e-e320463f6a53")) {
        com_addref(&g_spatial_client);
        *ppv = &g_spatial_client;
        if (s_act_logs.fetch_add(1) < 12) {
            std::fprintf(stderr, "[SPATIAL] IMMDevice::Activate(ISpatialAudioClient) -> %p\n", *ppv);
            std::fflush(stderr);
        }
        return 0;
    }
    char istr[40]; format_guid_raw(iid, istr);
    if (s_act_logs.fetch_add(1) < 12) {
        std::fprintf(stderr, "[WASAPI] IMMDevice::Activate({%s}) -> E_NOINTERFACE\n", istr);
    }
    *ppv = nullptr; return static_cast<int32_t>(0x80004002);
}
MS_SHIM int32_t dev_open_props(void*, uint32_t, void** ppv) {
    if (!ppv) return static_cast<int32_t>(0x80004003);
    com_addref(&g_prop_store); *ppv = &g_prop_store; return 0;
}
MS_SHIM int32_t dev_get_id(void*, uint16_t** ppstr) {
    if (!ppstr) return static_cast<int32_t>(0x80004003);
    *ppstr = alloc_utf16("{0.0.0.00000000}.{scarlett-sdl2}");
    return 0;
}
MS_SHIM int32_t dev_get_state(void*, uint32_t* st) { if (st) *st = 1; return 0; }
static void* g_dev_vtbl[7] = {
    reinterpret_cast<void*>(dev_qi), reinterpret_cast<void*>(com_addref), reinterpret_cast<void*>(com_release_noop),
    reinterpret_cast<void*>(dev_activate), reinterpret_cast<void*>(dev_open_props),
    reinterpret_cast<void*>(dev_get_id), reinterpret_cast<void*>(dev_get_state)
};
static MMDevice g_render_dev(g_dev_vtbl);

// --- IMMDeviceCollection ---
struct MMCollection : ComBase {
    uint32_t count;
    MMCollection(void** v, uint32_t c) : ComBase(v), count(c) {}
};
MS_SHIM int32_t col_qi(void* s, const void* iid, void** ppv) {
    if (!ppv) return static_cast<int32_t>(0x80004003);
    if (guid_eq(iid, "00000000-0000-0000-c000-000000000046") ||
        guid_eq(iid, "0bd7a1be-7a1a-44db-8397-cc5392387b5e")) {
        com_addref(s); *ppv = s; return 0;
    }
    *ppv = nullptr; return static_cast<int32_t>(0x80004002);
}
MS_SHIM int32_t col_get_count(void* s, uint32_t* c) {
    if (c) *c = reinterpret_cast<MMCollection*>(s)->count;
    return 0;
}
MS_SHIM int32_t col_item(void* s, uint32_t idx, void** ppv) {
    if (!ppv) return static_cast<int32_t>(0x80004003);
    if (idx < reinterpret_cast<MMCollection*>(s)->count) {
        com_addref(&g_render_dev); *ppv = &g_render_dev; return 0;
    }
    *ppv = nullptr; return static_cast<int32_t>(0x80070057);
}
static void* g_col_vtbl[5] = {
    reinterpret_cast<void*>(col_qi), reinterpret_cast<void*>(com_addref), reinterpret_cast<void*>(com_release_noop),
    reinterpret_cast<void*>(col_get_count), reinterpret_cast<void*>(col_item)
};
static MMCollection g_col_one(g_col_vtbl, 1);
static MMCollection g_col_empty(g_col_vtbl, 0);

// --- IMMDeviceEnumerator ---
struct MMEnumerator : ComBase { explicit MMEnumerator(void** v) : ComBase(v) {} };
MS_SHIM int32_t en_qi(void* s, const void* iid, void** ppv) {
    if (!ppv) return static_cast<int32_t>(0x80004003);
    if (guid_eq(iid, "00000000-0000-0000-c000-000000000046") ||
        guid_eq(iid, "a95664d2-9614-4f35-a746-de8db63617e6")) {
        com_addref(s); *ppv = s; return 0;
    }
    *ppv = nullptr; return static_cast<int32_t>(0x80004002);
}
MS_SHIM int32_t en_enum(void*, uint32_t flow, uint32_t, void** ppv) {
    if (!ppv) return static_cast<int32_t>(0x80004003);
    MMCollection* col = (flow == 1) ? &g_col_empty : &g_col_one;
    com_addref(col); *ppv = col; return 0;
}
MS_SHIM int32_t en_default(void*, uint32_t flow, uint32_t, void** ppv) {
    if (!ppv) return static_cast<int32_t>(0x80004003);
    if (flow == 1) { *ppv = nullptr; return static_cast<int32_t>(0x80070490); }
    com_addref(&g_render_dev); *ppv = &g_render_dev; return 0;
}
MS_SHIM int32_t en_get_dev(void*, const uint16_t*, void** ppv) {
    if (!ppv) return static_cast<int32_t>(0x80004003);
    com_addref(&g_render_dev); *ppv = &g_render_dev; return 0;
}
MS_SHIM int32_t en_reg_cb(void*, void*) { return 0; }
MS_SHIM int32_t en_unreg_cb(void*, void*) { return 0; }
static void* g_en_vtbl[8] = {
    reinterpret_cast<void*>(en_qi), reinterpret_cast<void*>(com_addref), reinterpret_cast<void*>(com_release_noop),
    reinterpret_cast<void*>(en_enum), reinterpret_cast<void*>(en_default), reinterpret_cast<void*>(en_get_dev),
    reinterpret_cast<void*>(en_reg_cb), reinterpret_cast<void*>(en_unreg_cb)
};
static MMEnumerator g_enumerator(g_en_vtbl);

} // namespace wasapi

static void* create_wasapi_enumerator() {
    wasapi::com_addref(&wasapi::g_enumerator);
    return &wasapi::g_enumerator;
}

// --- chad.dll (Scarlett HW audio DSP): return E_FAIL so RAGE avoids NULL DSP pointers ---
static std::atomic<uint32_t> g_chad_logs{0};
MS_SHIM uint32_t s_XDspConnectWithMaximumStreamLimit(uint32_t, void*, void**) {
    if (g_chad_logs.fetch_add(1) < 4) {
        std::fprintf(stderr, "[CHAD] XDspConnectWithMaximumStreamLimit -> S_OK\n");
        std::fflush(stderr);
    }
    return 0;
}
MS_SHIM uint32_t s_XDspActivate(void*, void*, void** out_a, void** out_b) {
    if (out_a) *out_a = nullptr;
    if (out_b) *out_b = nullptr;
    if (g_chad_logs.fetch_add(1) < 8) {
        std::fprintf(stderr, "[CHAD] XDspActivate -> E_FAIL\n");
        std::fflush(stderr);
    }
    return 0x80004005u;
}
MS_SHIM uint32_t s_XDspSubmitCommand(void*, void*, void*, uint64_t) { return 0x80004005u; }
MS_SHIM uint32_t s_XDspDeactivate(void*) { return 0; }
MS_SHIM uint32_t s_XDspDisconnect(void*) { return 0; }
MS_SHIM uint32_t s_XApuConnect(void*, void*, void*, uint32_t) {
    const char* env = std::getenv("SCARLETT_NO_XAPU");
    bool fail = (env && env[0] == '1');
    std::fprintf(stderr, "[XAPU] XApuConnect -> %s\n", fail ? "E_FAIL (SCARLETT_NO_XAPU=1)" : "S_OK");
    std::fflush(stderr);
    return fail ? 0x80004005u : 0u;
}

// --- UCRT localeconv() shim ---
struct WinLconv {
    char* decimal_point; char* thousands_sep; char* grouping;
    char* int_curr_symbol; char* currency_symbol;
    char* mon_decimal_point; char* mon_thousands_sep; char* mon_grouping;
    char* positive_sign; char* negative_sign;
    char int_frac_digits, frac_digits, p_cs_precedes, p_sep_by_space;
    char n_cs_precedes, n_sep_by_space, p_sign_posn, n_sign_posn;
    uint16_t* _W_decimal_point; uint16_t* _W_thousands_sep;
    uint16_t* _W_int_curr_symbol; uint16_t* _W_currency_symbol;
    uint16_t* _W_mon_decimal_point; uint16_t* _W_mon_thousands_sep;
    uint16_t* _W_positive_sign; uint16_t* _W_negative_sign;
};
MS_SHIM void* s_localeconv() {
    static char dot[] = ".";
    static char emp[] = "";
    static uint16_t wdot[] = {'.', 0};
    static uint16_t wemp[] = {0};
    static WinLconv lc = {
        dot, emp, emp, emp, emp, emp, emp, emp, emp, emp,
        127, 127, 127, 127, 127, 127, 127, 127,
        wdot, wemp, wemp, wemp, wemp, wemp, wemp, wemp
    };
    return &lc;
}

MS_SHIM char* s__itoa(int val, char* buf, int radix) {
    if (!buf) return nullptr;
    if (radix == 16) std::snprintf(buf, 32, "%x", static_cast<unsigned int>(val));
    else if (radix == 8) std::snprintf(buf, 32, "%o", static_cast<unsigned int>(val));
    else std::snprintf(buf, 32, "%d", val);
    return buf;
}

MS_SHIM void s_D3D12CmdList_DrawInstanced_12(void* self, uint32_t vtx, uint32_t inst, uint32_t sv, uint32_t si) {
    if (self && (vtx >= 12u || inst >= 8u)) {
        uint64_t pm_i = 0, pid_i = 0;
        const auto* raw_i = reinterpret_cast<const uint8_t*>(self);
        std::memcpy(&pm_i, raw_i + 0x544, 8);
        if (pm_i == 0x5343415250534F21ULL) {
            std::memcpy(&pid_i, raw_i + 0x54c, 8);
            if (pid_i) {
                dump_rdna2_pso_by_id(pid_i);
                auto* obj_i = reinterpret_cast<D3DCmdListObj*>(self);
                uintptr_t cur_i = obj_i->inline_fields[2];
                if (cur_i >= 0x100000ULL && (cur_i & 3ULL) == 0 && is_page_mapped(cur_i - 64) && is_page_mapped(cur_i - 4)) {
                    const auto* tail_i = reinterpret_cast<const uint32_t*>(cur_i - 64);
                    uint64_t ptrs[4] = {};
                    int nptrs = 0;
                    for (int k = 15; k >= 0 && nptrs < 4; --k) {
                        uint32_t dw = tail_i[k];
                        if ((dw & 0xF0000000u) == 0x10000000u && (dw & 0xFu) == 0u) {
                            uint64_t cand = 0x2d00000000ULL | static_cast<uint64_t>(dw);
                            bool seen = false;
                            for (int p = 0; p < nptrs; ++p) if (ptrs[p] == cand) { seen = true; break; }
                            if (!seen) ptrs[nptrs++] = cand;
                        }
                    }
                    auto looks_like_desc_tbl = [&](uint64_t va) -> bool {
                        uint32_t d[40] = {};
                        if (!va || !rdna2::safe_read_mem(va, d, sizeof(d))) return false;
                        int hits = 0;
                        for (int s = 0; s < 40; s += 8) {
                            uint64_t b = static_cast<uint64_t>(d[s]) | (static_cast<uint64_t>(d[s + 1] & 0xFFFFu) << 32);
                            if (b >= 0x2000000000ULL && b < 0x2e00000000ULL && d[s + 2] > 0u) ++hits;
                        }
                        return hits >= 2;
                    };
                    uint64_t cbv_i = (nptrs >= 1) ? ptrs[0] : 0;
                    uint64_t tbl_i = (nptrs >= 2) ? ptrs[1] : cbv_i;
                    uint64_t glb_i = (nptrs >= 3) ? ptrs[2] : tbl_i;
                    if (nptrs >= 2 && looks_like_desc_tbl(cbv_i) && !looks_like_desc_tbl(tbl_i)) {
                        glb_i = tbl_i;
                        tbl_i = cbv_i;
                    }
                    if (tbl_i) {
                        rdna2::g_3d_pass.update_camera_from_tbl(tbl_i, is_page_mapped);
                        if (vtx >= 1000u) {
                            static std::mutex s_bm_mtx;
                            static std::unordered_set<uint64_t> s_bm_seen;
                            bool do_log = false;
                            {
                                std::lock_guard<std::mutex> blk(s_bm_mtx);
                                if (s_bm_seen.size() < 8u && s_bm_seen.insert(pid_i).second) do_log = true;
                            }
                            if (do_log) {
                                uint32_t td[64] = {};
                                if (rdna2::safe_read_mem(tbl_i, td, sizeof(td))) {
                                    std::fprintf(stderr, "[BIG-MESH] pso=#%lu vtx=%u inst=%u tbl=0x%lx cbv=0x%lx pm4:",
                                                 pid_i, vtx, inst, tbl_i, cbv_i);
                                    for (int pk = 0; pk < 16; ++pk) std::fprintf(stderr, " %08x", tail_i[pk]);
                                    std::fputc('\n', stderr);
                                    for (int s = 0; s < 64; s += 4) {
                                        uint64_t bva = static_cast<uint64_t>(td[s]) | (static_cast<uint64_t>(td[s + 1] & 0xFFFFu) << 32);
                                        uint32_t st  = (td[s + 1] >> 16) & 0x3FFFu;
                                        if (bva >= 0x2000000000ULL && bva < 0x2e00000000ULL) {
                                            float fv[6] = {};
                                            rdna2::safe_read_mem(bva, fv, sizeof(fv));
                                            std::fprintf(stderr, "  slot+0x%02x: va=0x%lx stride=%u cnt=%u f0..5=(%.2f,%.2f,%.2f | %.2f,%.2f,%.2f)\n",
                                                         s * 4, bva, st, td[s + 2], fv[0], fv[1], fv[2], fv[3], fv[4], fv[5]);
                                        }
                                    }
                                    std::fflush(stderr);
                                }
                            }
                        }
                        rdna2::g_3d_pass.queue_inst_draw(pid_i, tbl_i, cbv_i, vtx, inst, sv, si, glb_i, tail_i);
                    }
                }
            }
        }
    }
    if (is_cap_3d_frame()) {
        g_cap_draw_cnt.fetch_add(1);
        uint32_t lg = g_cap_draw_logged.fetch_add(1) + 1;
        if (lg <= 16 && self) {
            uint64_t pm = 0, pid = 0;
            uint32_t pk = 0, vs_s = 0, ps_s = 0;
            const auto* raw = reinterpret_cast<const uint8_t*>(self);
            std::memcpy(&pm, raw + 0x544, 8);
            if (pm == 0x5343415250534F21ULL) {
                std::memcpy(&pid, raw + 0x54c, 8);
                lookup_pso_info(pid, pk, vs_s, ps_s);
            }
            std::fprintf(stderr, "[3D-DRAW #%u] vtx=%u inst=%u sv=%u si=%u pso=#%lu(k=%u vs=%u ps=%u)\n",
                         lg, vtx, inst, sv, si, pid, pk, vs_s, ps_s);
            std::fflush(stderr);
        }
    }
    uint64_t n = g_draw_inst_count.fetch_add(1) + 1;
    capture_draw_for_vulkan(self, vtx, n);
    if (self && n > 12) {
        uint64_t pm = 0, pid = 0;
        const auto* raw = reinterpret_cast<const uint8_t*>(self);
        std::memcpy(&pm, raw + 0x544, 8);
        std::memcpy(&pid, raw + 0x54c, 8);
        if (pm == 0x5343415250534F21ULL && pid != 4 && pid != 51842 && pid != 74) {
            static std::atomic<uint32_t> s_new_pso_logs{0};
            uint32_t c = s_new_pso_logs.fetch_add(1) + 1;
            if (c <= 20) {
                uint32_t pk = 0, vs_s = 0, ps_s = 0;
                lookup_pso_info(pid, pk, vs_s, ps_s);
                std::fprintf(stderr, "[DRAW-NEW-PSO #%lu] vtx=%u inst=%u PSO=#%lu(kind=%u vs=%uB ps=%uB)\n",
                             n, vtx, inst, pid, pk, vs_s, ps_s);
            }
        }
    }
    if (n <= 12 || (n % 5000) == 0) {
        uint64_t rtv_h = 0;
        uintptr_t base_va = 0;
        {
            std::lock_guard<std::mutex> lk(g_d3d_mtx);
            auto it = g_cmdlist_rtv0.find(self);
            if (it != g_cmdlist_rtv0.end()) rtv_h = it->second;
            auto pit = g_cmdlist_pm4_base.find(self);
            if (pit != g_cmdlist_pm4_base.end()) base_va = pit->second;
        }
        uint64_t pso_magic = 0, pso_id = 0;
        uint32_t pso_kind = 0, vs_s = 0, ps_s = 0;
        if (self) {
            const auto* raw = reinterpret_cast<const uint8_t*>(self);
            std::memcpy(&pso_magic, raw + 0x544, 8);
            std::memcpy(&pso_id,    raw + 0x54c, 8);
            if (pso_magic == 0x5343415250534F21ULL) {
                lookup_pso_info(pso_id, pso_kind, vs_s, ps_s);
            }
        }
        void* res = resolve_rtv_resource(rtv_h);
        uint64_t w = 0; uint32_t h = 0, fmt = 0; void* va = nullptr; size_t sz = 0;
        lookup_d3d_resource_info(res, w, h, fmt, va, sz);
        const char* kstr = (pso_kind == 1) ? "DXIL" : (pso_kind == 2) ? "RDNA2" : "UNK";
        std::fprintf(stderr, "[DRAW #%lu] vtx=%u inst=%u | PSO=#%lu(%s vs=%uB ps=%uB magic_ok=%d) | rtv=0x%lx (%lux%u fmt=%u)\n",
                     n, vtx, inst, pso_id, kstr, vs_s, ps_s, (pso_magic == 0x5343415250534F21ULL ? 1 : 0),
                     rtv_h, w, h, fmt);
        if (n <= 4 && pso_magic == 0x5343415250534F21ULL) dump_pso_for_draw(pso_id, n);
        if (pso_magic == 0x5343415250534F21ULL && (vtx >= 12 || inst >= 8)) dump_rdna2_pso_by_id(pso_id);
        if (n <= 4 && base_va && self) {
            auto* obj = reinterpret_cast<D3DCmdListObj*>(self);
            uintptr_t cur = obj->inline_fields[2];
            if (cur > base_va && cur <= base_va + (2ULL * 1024 * 1024)) {
                size_t dws = (cur - base_va) / 4;
                size_t show = (n == 4) ? std::min<size_t>(dws, 64) : std::min<size_t>(dws, 24);
                const auto* p32 = reinterpret_cast<const uint32_t*>(base_va) + (dws - show);
                std::fprintf(stderr, "  [PM4-TAIL #%lu] total_dws=%zu last_%zu:", n, dws, show);
                for (size_t i = 0; i < show; ++i) std::fprintf(stderr, " %08x", p32[i]);
                std::fprintf(stderr, "\n");
                // Decode 48-bit GPU VAs embedded in trailing PM4 root-binding packets (0x2c..0x40 range)
                for (size_t i = 0; i + 1 < show; ++i) {
                    uint64_t raw64 = static_cast<uint64_t>(p32[i]) | (static_cast<uint64_t>(p32[i + 1]) << 32);
                    uint64_t va = raw64 & 0x0000FFFFFFFFFFFFULL;
                    uint16_t hi = static_cast<uint16_t>(raw64 >> 48);
                    if (va >= 0x2c00000000ULL && va < 0x4100000000ULL && (va & 0x3) == 0 && is_page_mapped(va)) {
                        const auto* d = reinterpret_cast<const uint32_t*>(va);
                        const auto* f = reinterpret_cast<const float*>(va);
                        std::fprintf(stderr, "    [ROOT-VA #%lu @idx=%zu] va=0x%012lx (hi=0x%04x) dw0..7: %08x %08x %08x %08x | %08x %08x %08x %08x\n",
                                     n, i, va, hi, d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]);
                        std::fprintf(stderr, "      as_f32[0..7]: %.3f %.3f %.3f %.3f | %.3f %.3f %.3f %.3f\n",
                                     f[0], f[1], f[2], f[3], f[4], f[5], f[6], f[7]);
                        if (n == 1 && i == 12) {
                            const auto* base = reinterpret_cast<const uint8_t*>(va);
                            for (int v = 0; v < 3; ++v) {
                                const float* vp = reinterpret_cast<const float*>(base + 0x10 + v * 28);
                                const float* vc = reinterpret_cast<const float*>(base + 0x1c + v * 28);
                                std::fprintf(stderr, "      [PASS1-V%d] pos=(%.3f,%.3f,%.3f) col=(%.3f,%.3f,%.3f,%.3f)\n",
                                             v, vp[0], vp[1], vp[2], vc[0], vc[1], vc[2], vc[3]);
                            }
                        } else if ((n == 3 || n == 4) && hi == 0x0018) {
                            const auto* base = reinterpret_cast<const uint8_t*>(va);
                            for (int v = 0; v < 3; ++v) {
                                const float* vp = reinterpret_cast<const float*>(base + v * 24);
                                uint32_t rgba = *reinterpret_cast<const uint32_t*>(base + v * 24 + 12);
                                const float* uv = reinterpret_cast<const float*>(base + v * 24 + 16);
                                std::fprintf(stderr, "      [PASS%lu-V%d] pos=(%.2f,%.2f,%.2f) rgba=0x%08x uv=(%.3f,%.3f)\n",
                                             n, v, vp[0], vp[1], vp[2], rgba, uv[0], uv[1]);
                            }
                            if (i + 3 < show && p32[i + 2] == 0 && p32[i + 3] != 0) {
                                uint64_t tbl_va = (va & ~0xFFFFFFFFULL) | static_cast<uint64_t>(p32[i + 3]);
                                if (is_page_mapped(tbl_va)) {
                                    const auto* t = reinterpret_cast<const uint32_t*>(tbl_va);
                                    std::fprintf(stderr, "      [ROOT-TBL #%lu] tbl_va=0x%012lx\n", n, tbl_va);
                                    std::fprintf(stderr, "        +0x00 (V#0): %08x %08x %08x %08x\n", t[0], t[1], t[2], t[3]);
                                    std::fprintf(stderr, "        +0x20 (T#0): %08x %08x %08x %08x | %08x %08x %08x %08x\n",
                                                 t[8], t[9], t[10], t[11], t[12], t[13], t[14], t[15]);
                                    std::fprintf(stderr, "        +0x40 (V#1): %08x %08x %08x %08x\n", t[16], t[17], t[18], t[19]);
                                    // Decode V#0 base VA (GFX10 48-bit VA in d0 + low 16b of d1)
                                    uint64_t cbv0_va = static_cast<uint64_t>(t[0]) | (static_cast<uint64_t>(t[1] & 0xFFFFu) << 32);
                                    if (is_page_mapped(cbv0_va)) {
                                        const auto* cf = reinterpret_cast<const float*>(cbv0_va);
                                        std::fprintf(stderr, "        [CBV0 @ 0x%012lx] +0x00=(%.3f,%.3f,%.3f,%.3f) +0x20=(%.3f,%.3f,%.3f,%.3f)\n",
                                                     cbv0_va, cf[0], cf[1], cf[2], cf[3], cf[8], cf[9], cf[10], cf[11]);
                                    }
                                    // Decode T#0 base VA (GFX10 IMG_RSRC: ((w1[7:0]<<32)|w0)<<8)
                                    uint64_t tex_va = (static_cast<uint64_t>(t[8]) | (static_cast<uint64_t>(t[9] & 0xFFu) << 32)) << 8;
                                    void* tres = nullptr; uint64_t tw = 0; uint32_t th = 0, tfmt = 0; size_t tsz = 0;
                                    bool matched = find_d3d_resource_by_va(tex_va, tres, tw, th, tfmt, tsz);
                                    uint32_t nz = 0;
                                    if (is_page_mapped(tex_va)) {
                                        const auto* px = reinterpret_cast<const uint32_t*>(tex_va);
                                        for (size_t k = 0; k < 1024; ++k) if (px[k] != 0) ++nz;
                                    }
                                    std::fprintf(stderr, "        [T#0 tex_va=0x%012lx] match=%d res=%p (%lux%u fmt=%u sz=%zu) first4KB_nz=%u\n",
                                                 tex_va, matched ? 1 : 0, tres, tw, th, tfmt, tsz, nz);
                                    uint64_t cbv1_va = static_cast<uint64_t>(t[16]) | (static_cast<uint64_t>(t[17] & 0xFFFFu) << 32);
                                    if (is_page_mapped(cbv1_va)) {
                                        const auto* mf = reinterpret_cast<const float*>(cbv1_va + 0x160);
                                        std::fprintf(stderr, "        [CBV1 @ 0x%012lx] +0x160 row0=(%.4f,%.4f,%.4f,%.4f) row3=(%.4f,%.4f,%.4f,%.4f)\n",
                                                     cbv1_va, mf[0], mf[1], mf[2], mf[3], mf[12], mf[13], mf[14], mf[15]);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

static std::atomic<uint64_t> g_copy_mem_cnt{0};
MS_SHIM void s_D3D12CmdList_CopyMemoryToMemory_62(void*, uint64_t dst_va, uint64_t src_va, uint64_t size, uint32_t flags) {
    uint64_t n = g_copy_mem_cnt.fetch_add(1) + 1;
    if (n <= 10 || (n % 500) == 0) {
        std::fprintf(stderr, "[COPY-MEM #%lu] dst=0x%lx src=0x%lx sz=0x%lx flags=0x%x\n", n, dst_va, src_va, size, flags);
    }
    if (dst_va && src_va && size > 0 && size <= (64ULL * 1024 * 1024)) {
        if (is_page_mapped(dst_va) && is_page_mapped(dst_va + size - 1) &&
            is_page_mapped(src_va) && is_page_mapped(src_va + size - 1)) {
            std::memcpy(reinterpret_cast<void*>(dst_va), reinterpret_cast<const void*>(src_va), size);
        }
    }
}

MS_SHIM void s_D3D12CmdList_CopyBufferRegion_15(void*, void* dst_res, uint64_t dst_off,
                                                 void* src_res, uint64_t src_off, uint64_t num_bytes) {
    uint64_t dw = 0, sw = 0; uint32_t dh = 0, dfmt = 0, sh = 0, sfmt = 0;
    void *dva = nullptr, *sva = nullptr; size_t dsz = 0, ssz = 0;
    bool dok = lookup_d3d_resource_info(dst_res, dw, dh, dfmt, dva, dsz);
    bool sok = lookup_d3d_resource_info(src_res, sw, sh, sfmt, sva, ssz);
    if (dok && sok && dva && sva && num_bytes > 0 && num_bytes <= (64ULL * 1024 * 1024)) {
        uintptr_t d = reinterpret_cast<uintptr_t>(dva) + dst_off;
        uintptr_t s = reinterpret_cast<uintptr_t>(sva) + src_off;
        if (is_page_mapped(d) && is_page_mapped(d + num_bytes - 1) &&
            is_page_mapped(s) && is_page_mapped(s + num_bytes - 1)) {
            std::memcpy(reinterpret_cast<void*>(d), reinterpret_cast<const void*>(s), num_bytes);
        }
    }
}

MS_SHIM void s_D3D12CmdList_Dispatch_14(void* self, uint32_t x, uint32_t y, uint32_t z) {
    if (is_cap_3d_frame()) g_cap_disp_cnt.fetch_add(1);
    uint64_t n = g_dispatch_count.fetch_add(1) + 1;
    if (self) {
        uint64_t pm = 0, pid = 0;
        const auto* raw = reinterpret_cast<const uint8_t*>(self);
        std::memcpy(&pm, raw + 0x544, 8);
        if (pm == 0x5343415250534F21ULL) {
            std::memcpy(&pid, raw + 0x54c, 8);
            if (pid) {
                if (n <= 256 || (n % 250) == 0) dump_rdna2_pso_by_id(pid);
                bool exec_ok = rdna2::g_3d_pass.is_cs_executable(pid);
                static std::atomic<uint32_t> s_pm4_logs{0};
                bool want_log = exec_ok && (s_pm4_logs.load() < 16);
                if (exec_ok) {
                    auto* obj = reinterpret_cast<D3DCmdListObj*>(self);
                    uintptr_t cur = obj->inline_fields[2];
                    if (cur >= 0x100000ULL && (cur & 3ULL) == 0 && is_page_mapped(cur - 128) && is_page_mapped(cur - 4)) {
                        const auto* tail = reinterpret_cast<const uint32_t*>(cur - 128);
                        int pso_pos = -1;
                        for (int k = 30; k >= 0; --k) {
                            if (tail[k] == 0x50534f21u && tail[k + 1] == 0x53434152u) { pso_pos = k; break; }
                        }
                        uint32_t pc16[16] = {};
                        int start = (pso_pos >= 0) ? (pso_pos + 8) : 16;
                        uint32_t found_tbl = 0;
                        for (int k = start; k < 32; ++k) {
                            uint32_t dw = tail[k];
                            if ((dw & 0xF0000000u) == 0x10000000u && (dw & 0xFu) == 0u) found_tbl = dw;
                        }
                        if (want_log) {
                            uint32_t ln = s_pm4_logs.fetch_add(1) + 1;
                            if (ln <= 16) {
                                std::fprintf(stderr, "[CS-PM4 #%u] pso=#%lu (%u,%u,%u) pso_pos=%d tbl32=0x%08x dws:",
                                             ln, pid, x, y, z, pso_pos, found_tbl);
                                for (int k = std::max(0, start - 2); k < 32; ++k) std::fprintf(stderr, " %08x", tail[k]);
                                std::fputc('\n', stderr);
                                std::fflush(stderr);
                            }
                        }
                        if (found_tbl) {
                            pc16[4] = found_tbl;
                            pc16[5] = found_tbl;
                            rdna2::g_3d_pass.queue_cs_dispatch(pid, x, y, z, pc16);
                        }
                    }
                }
            }
        }
    }
    if (n <= 6 || (n % 5000) == 0) {
        std::fprintf(stderr, "[DISPATCH #%lu] Dispatch(%u, %u, %u)\n", n, x, y, z);
    }
}

static std::atomic<uint64_t> g_cl_extra_log{0};
template<int Slot>
static __attribute__((ms_abi)) void s_D3D12CmdList_TraceSlot(void* self, uint64_t a1, uint64_t a2, uint64_t a3) {
    uint64_t c = g_cl_extra_log.fetch_add(1) + 1;
    if (c <= 28) {
        std::fprintf(stderr, "[CL-SLOT_%d #%lu] self=%p a1=0x%lx a2=0x%lx a3=0x%lx\n", Slot, c, self, a1, a2, a3);
        if (Slot == 126 && is_page_mapped(a2)) {
            const auto* q = reinterpret_cast<const uint64_t*>(a2);
            std::fprintf(stderr, "    slot_126 *a2: q0=0x%lx q1=0x%lx q2=0x%lx q3=0x%lx\n", q[0], q[1], q[2], q[3]);
        }
    }
}
MS_SHIM void s_D3D12CmdList_NoopState(void*) {}

MS_SHIM void s_D3D12CmdList_OMSetRenderTargets_50(void* self, uint32_t num_rtvs, const uint64_t* p_rtvs,
                                                  int32_t single_handle, const uint64_t* p_dsv) {
    uint64_t rtv0 = 0;
    if (num_rtvs > 0 && p_rtvs && is_page_mapped(reinterpret_cast<uintptr_t>(p_rtvs))) {
        rtv0 = p_rtvs[0];
    }
    {
        std::lock_guard<std::mutex> lk(g_d3d_mtx);
        g_cmdlist_rtv0[self] = rtv0;
    }
    uint64_t n = g_om_set_rt_count.fetch_add(1) + 1;
    if (n <= 10) {
        void* res = resolve_rtv_resource(rtv0);
        uint64_t w = 0; uint32_t h = 0, fmt = 0; void* va = nullptr; size_t sz = 0;
        lookup_d3d_resource_info(res, w, h, fmt, va, sz);
        std::fprintf(stderr, "[OM-SET-RT #%lu] num=%u rtv0=0x%lx single=%d dsv=%p -> res=%p (%lux%u fmt=%u)\n",
                     n, num_rtvs, rtv0, single_handle, p_dsv, res, w, h, fmt);
    }
}

MS_SHIM void s_D3D12CmdList_ClearRTV_52(void*, uint64_t rtv_handle, const float* color_rgba,
                                        uint32_t num_rects, const int32_t* p_rects) {
    uint64_t n = g_rtv_clear_count.fetch_add(1) + 1;
    void* res = resolve_rtv_resource(rtv_handle);
    uint64_t w = 0; uint32_t h = 0, fmt = 0; void* va = nullptr; size_t sz = 0;
    bool ok = lookup_d3d_resource_info(res, w, h, fmt, va, sz);

    float r = 0.f, g = 0.f, b = 0.f, a = 1.f;
    if (color_rgba && is_page_mapped(reinterpret_cast<uintptr_t>(color_rgba))) {
        r = color_rgba[0]; g = color_rgba[1]; b = color_rgba[2]; a = color_rgba[3];
    }
    bool is_bb = (ok && w == 3840 && h == 2160 && fmt == 28);
    uint64_t bbh = is_bb ? (g_rtv_clear_bb_hits.fetch_add(1) + 1) : 0;

    if (n <= 15 || (is_bb && bbh <= 6) || (n % 2000) == 0) {
        std::fprintf(stderr, "[RTV-CLEAR #%lu] handle=0x%lx -> res=%p (%lux%u fmt=%u) rgba=(%.3f,%.3f,%.3f,%.3f) rects=%u%s\n",
                     n, rtv_handle, res, w, h, fmt, r, g, b, a, num_rects, is_bb ? " [BACKBUFFER]" : "");
    }

    // Execute real RGBA8 fill on 4-byte color targets
    if (ok && va && w > 0 && h > 0 && sz >= w * h * 4ULL &&
        (fmt == 28 || fmt == 29 || fmt == 87 || fmt == 91)) {
        auto to_u8 = [](float f) -> uint32_t {
            if (f <= 0.f) return 0u;
            if (f >= 1.f) return 255u;
            return static_cast<uint32_t>(f * 255.0f + 0.5f);
        };
        uint32_t ur = to_u8(r), ug = to_u8(g), ub = to_u8(b), ua = to_u8(a);
        bool bgra = (fmt == 87 || fmt == 91);
        uint32_t px = bgra
            ? ((ua << 24) | (ur << 16) | (ug << 8) | ub)
            : ((ua << 24) | (ub << 16) | (ug << 8) | ur);
        auto* dst = reinterpret_cast<uint32_t*>(va);
        if (num_rects == 0 || !p_rects || !is_page_mapped(reinterpret_cast<uintptr_t>(p_rects))) {
            std::fill_n(dst, static_cast<size_t>(w * h), px);
        } else {
            for (uint32_t ri = 0; ri < std::min(num_rects, 16u); ++ri) {
                int32_t x0 = std::clamp(p_rects[ri * 4 + 0], 0, static_cast<int32_t>(w));
                int32_t y0 = std::clamp(p_rects[ri * 4 + 1], 0, static_cast<int32_t>(h));
                int32_t x1 = std::clamp(p_rects[ri * 4 + 2], x0, static_cast<int32_t>(w));
                int32_t y1 = std::clamp(p_rects[ri * 4 + 3], y0, static_cast<int32_t>(h));
                for (int32_t y = y0; y < y1; ++y) {
                    std::fill_n(dst + static_cast<size_t>(y) * w + x0, static_cast<size_t>(x1 - x0), px);
                }
            }
        }
    }
}

MS_SHIM void s_D3D12CmdList_WriteValueImm_71(void*, uint64_t dest_va, uint32_t val, uint32_t flags) {
    static std::atomic<uint64_t> s_cnt{0};
    uint64_t n = s_cnt.fetch_add(1) + 1;
    if (dest_va >= 0x10000ULL && is_page_mapped(dest_va)) {
        *reinterpret_cast<volatile uint32_t*>(dest_va) = val;
    }
    if (n <= 8) {
        std::fprintf(stderr, "[CL-WRITE32 #%lu] va=0x%lx <- 0x%x (flags=0x%x)\n", n, dest_va, val, flags);
    }
}
MS_SHIM void s_D3D12CmdList_WriteTimestamp_72(void*, uint64_t dest_va, uint32_t, uint32_t) {
    static std::atomic<uint64_t> s_cnt{0};
    uint64_t n = s_cnt.fetch_add(1) + 1;
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    uint64_t ticks = static_cast<uint64_t>(ts.tv_sec) * 100000000ULL + static_cast<uint64_t>(ts.tv_nsec) / 10ULL;
    if (dest_va >= 0x10000ULL && is_page_mapped(dest_va)) {
        *reinterpret_cast<volatile uint64_t*>(dest_va) = ticks;
    }
    if (n <= 6) {
        std::fprintf(stderr, "[CL-TS64 #%lu] va=0x%lx <- 0x%lx\n", n, dest_va, ticks);
    }
}
MS_SHIM void s_D3D12CmdList_WaitMem_74(void*, uint64_t, uint32_t, uint64_t) {}

struct CmdSigInfo {
    uint32_t stride = 0;
    uint32_t num_args = 0;
    uint32_t arg_types[8]{};
};
static std::unordered_map<void*, CmdSigInfo> g_cmdsig_map;

static uint64_t try_res_gpu_va(void* res) {
    uintptr_t p = reinterpret_cast<uintptr_t>(res);
    if (!res || !is_page_mapped(p)) return 0;
    void** vtbl = *reinterpret_cast<void***>(res);
    if (!vtbl || !is_page_mapped(reinterpret_cast<uintptr_t>(vtbl + 11))) return 0;
    using GetVaFn = uint64_t(__attribute__((ms_abi))*)(void*);
    auto fn = reinterpret_cast<GetVaFn>(vtbl[11]);
    return fn ? fn(res) : 0;
}

MS_SHIM void s_D3D12CmdList_ExecuteIndirect_61(void* self, void* cmd_sig, uint32_t max_cnt,
                                               void* arg_buf, uint64_t arg_off,
                                               void* cnt_buf, uint64_t cnt_off) {
    // Patch 33: ExecuteIndirect forwarding for Draw (0), DrawIndexed (1), and Dispatch (2)
    uint64_t ei_seq = g_ei_total.fetch_add(1, std::memory_order_relaxed) + 1;
    {
        static thread_local bool tl_in_ei = false;
        if (self && cmd_sig && arg_buf && max_cnt > 0 && !tl_in_ei) {
            CmdSigInfo esig{};
            bool has_sig = false;
            {
                std::lock_guard<std::mutex> lk(g_d3d_mtx);
                auto it = g_cmdsig_map.find(cmd_sig);
                if (it != g_cmdsig_map.end()) { esig = it->second; has_sig = true; }
            }
            if (has_sig && esig.num_args == 1u && (esig.arg_types[0] <= 2u) && esig.stride >= 12u && esig.stride <= 256u) {
                uint64_t ava = try_res_gpu_va(arg_buf);
                uint32_t actual_cnt = std::min(max_cnt, 128u);
                if (cnt_buf) {
                    uint64_t cva = try_res_gpu_va(cnt_buf);
                    if (cva && is_page_mapped(cva + cnt_off + 3)) {
                        uint32_t cv = *reinterpret_cast<const uint32_t*>(cva + cnt_off);
                        actual_cnt = std::min(actual_cnt, cv);
                    } else {
                        actual_cnt = 0;
                    }
                }
                if (ava && actual_cnt > 0) {
                    tl_in_ei = true;
                    static std::atomic<uint64_t> s_ei_fwd_draw{0}, s_ei_fwd_di{0}, s_ei_fwd_disp{0};
                    for (uint32_t i = 0; i < actual_cnt; ++i) {
                        uint64_t aptr = ava + arg_off + static_cast<uint64_t>(i) * esig.stride;
                        if (!is_page_mapped(aptr) || !is_page_mapped(aptr + 19)) break;
                        const auto* dw = reinterpret_cast<const uint32_t*>(aptr);
                        if (esig.arg_types[0] == 0u) { // DrawInstanced
                            if (dw[0] >= 3u && dw[0] <= 500000u && dw[1] >= 1u && dw[1] <= 8192u) {
                                s_ei_fwd_draw.fetch_add(1, std::memory_order_relaxed);
                                s_D3D12CmdList_DrawInstanced_12(self, dw[0], dw[1], dw[2], dw[3]);
                            }
                        } else if (esig.arg_types[0] == 1u) { // DrawIndexedInstanced
                            if (dw[0] >= 3u && dw[0] <= 500000u && dw[1] >= 1u && dw[1] <= 8192u) {
                                s_ei_fwd_di.fetch_add(1, std::memory_order_relaxed);
                                s_D3D12CmdList_DrawIndexedInstanced_13(self, dw[0], dw[1], dw[2], static_cast<int32_t>(dw[3]), dw[4]);
                            }
                        } else if (esig.arg_types[0] == 2u) { // Dispatch
                            if (dw[0] >= 1u && dw[0] <= 65535u && dw[1] >= 1u && dw[1] <= 65535u && dw[2] >= 1u && dw[2] <= 65535u) {
                                s_ei_fwd_disp.fetch_add(1, std::memory_order_relaxed);
                                s_D3D12CmdList_Dispatch_14(self, dw[0], dw[1], dw[2]);
                            }
                        }
                    }
                    tl_in_ei = false;
                    if (ei_seq == 5000 || (ei_seq % 200000) == 0) {
                        std::fprintf(stderr, "[EI-FWD #%lu] draw=%lu drawIdx=%lu dispatch=%lu\n",
                                     ei_seq, s_ei_fwd_draw.load(), s_ei_fwd_di.load(), s_ei_fwd_disp.load());
                        std::fflush(stderr);
                    }
                }
            }
        }
    }
    if (!is_cap_3d_frame() && ei_seq > 12) return;
    g_cap_ei_cnt.fetch_add(1);
    uint32_t lg = g_cap_ei_logged.fetch_add(1) + 1;
    if (lg > 24) return;

    CmdSigInfo sig{};
    {
        std::lock_guard<std::mutex> lk(g_d3d_mtx);
        auto it = g_cmdsig_map.find(cmd_sig);
        if (it != g_cmdsig_map.end()) sig = it->second;
    }
    uint64_t pm = 0, pid = 0;
    uint32_t pk = 0, vs_s = 0, ps_s = 0;
    if (self) {
        const auto* raw = reinterpret_cast<const uint8_t*>(self);
        std::memcpy(&pm, raw + 0x544, 8);
        if (pm == 0x5343415250534F21ULL) {
            std::memcpy(&pid, raw + 0x54c, 8);
            lookup_pso_info(pid, pk, vs_s, ps_s);
        }
    }
    uint64_t ava = try_res_gpu_va(arg_buf);
    uint64_t cva = try_res_gpu_va(cnt_buf);
    uint32_t cnt_val = 0xFFFFFFFFu;
    if (cva && is_page_mapped(cva + cnt_off + 3)) {
        cnt_val = *reinterpret_cast<const uint32_t*>(cva + cnt_off);
    }
    std::fprintf(stderr,
        "[3D-EI #%u] max=%u pso=#%lu(k=%u vs=%u ps=%u) sig(stride=%u n=%u t0=%u t1=%u) arg_va=0x%lx+0x%lx cnt_va=0x%lx+0x%lx(val=%u)",
        lg, max_cnt, pid, pk, vs_s, ps_s, sig.stride, sig.num_args,
        sig.arg_types[0], sig.arg_types[1], ava, arg_off, cva, cnt_off, cnt_val);
    if (ava && is_page_mapped(ava + arg_off + 31)) {
        const auto* dw = reinterpret_cast<const uint32_t*>(ava + arg_off);
        std::fprintf(stderr, " args=[%u %u %u %u %u %u]", dw[0], dw[1], dw[2], dw[3], dw[4], dw[5]);
    }
    std::fprintf(stderr, "\n");
    std::fflush(stderr);
}

MS_SHIM void s_D3D12CmdList_DispatchMesh_129(void* self, uint32_t x, uint32_t y, uint32_t z) {
    uint64_t dm_seq = g_dm_total.fetch_add(1, std::memory_order_relaxed) + 1;
    if (!is_cap_3d_frame() && dm_seq > 12) return;
    g_cap_dm_cnt.fetch_add(1);
    uint32_t lg = g_cap_dm_logged.fetch_add(1) + 1;
    if (lg <= 16) {
        uint64_t pm = 0, pid = 0;
        uint32_t pk = 0, vs_s = 0, ps_s = 0;
        if (self) {
            const auto* raw = reinterpret_cast<const uint8_t*>(self);
            std::memcpy(&pm, raw + 0x544, 8);
            if (pm == 0x5343415250534F21ULL) {
                std::memcpy(&pid, raw + 0x54c, 8);
                lookup_pso_info(pid, pk, vs_s, ps_s);
            }
        }
        if (pid) dump_rdna2_pso_by_id(pid);
        std::fprintf(stderr, "[3D-DM #%u] (%u,%u,%u) pso=#%lu(k=%u vs=%u ps=%u)\n", lg, x, y, z, pid, pk, vs_s, ps_s);
        std::fflush(stderr);
    }
}

static TracedComObj* make_d3d_cmd_list() {
    void** vtbl = get_shared_vtbl("ID3D12GraphicsCommandListX", 256);
    vtbl[0]   = reinterpret_cast<void*>(s_D3D12CmdList_QueryInterface);
    vtbl[6]   = reinterpret_cast<void*>(s_D3D12Obj_SetName);
    vtbl[7]   = reinterpret_cast<void*>(s_D3D12Child_GetDevice);
    vtbl[9]   = reinterpret_cast<void*>(s_D3D12CmdList_Close);
    vtbl[10]  = reinterpret_cast<void*>(s_D3D12CmdList_Reset);
    vtbl[20]  = reinterpret_cast<void*>(s_D3D12CmdList_Reset);
    vtbl[139] = reinterpret_cast<void*>(s_D3D12CmdList_Reset);
    vtbl[12]  = reinterpret_cast<void*>(s_D3D12CmdList_DrawInstanced_12);
    vtbl[13]  = reinterpret_cast<void*>(s_D3D12CmdList_DrawIndexedInstanced_13);
    vtbl[14]  = reinterpret_cast<void*>(s_D3D12CmdList_Dispatch_14);
    vtbl[61]  = reinterpret_cast<void*>(s_D3D12CmdList_ExecuteIndirect_61);
    vtbl[62]  = reinterpret_cast<void*>(s_D3D12CmdList_CopyMemoryToMemory_62);
    vtbl[129] = reinterpret_cast<void*>(s_D3D12CmdList_DispatchMesh_129);
    vtbl[15]  = reinterpret_cast<void*>(s_D3D12CmdList_CopyBufferRegion_15);
    vtbl[21]  = reinterpret_cast<void*>(s_D3D12CmdList_NoopState);
    vtbl[22]  = reinterpret_cast<void*>(s_D3D12CmdList_NoopState);
    vtbl[23]  = reinterpret_cast<void*>(s_D3D12CmdList_NoopState);
    vtbl[32]  = reinterpret_cast<void*>(s_D3D12CmdList_NoopState);
    vtbl[33]  = reinterpret_cast<void*>(s_D3D12CmdList_NoopState);
    vtbl[34]  = reinterpret_cast<void*>(s_D3D12CmdList_NoopState);
    vtbl[50]  = reinterpret_cast<void*>(s_D3D12CmdList_OMSetRenderTargets_50);
    vtbl[52]  = reinterpret_cast<void*>(s_D3D12CmdList_ClearRTV_52);
    vtbl[71]  = reinterpret_cast<void*>(s_D3D12CmdList_WriteValueImm_71);
    vtbl[72]  = reinterpret_cast<void*>(s_D3D12CmdList_WriteTimestamp_72);
    vtbl[74]  = reinterpret_cast<void*>(s_D3D12CmdList_WaitMem_74);
    vtbl[75]  = reinterpret_cast<void*>(s_D3D12CmdList_TraceSlot<75>);
    vtbl[126] = reinterpret_cast<void*>(s_D3D12CmdList_TraceSlot<126>);
    vtbl[142] = reinterpret_cast<void*>(s_D3D12CmdList_TraceSlot<142>);
    vtbl[146] = reinterpret_cast<void*>(s_D3D12CmdList_TraceSlot<146>);
    auto* obj = new D3DCmdListObj{vtbl, {}};
    constexpr size_t kPm4BufBytes = 2 * 1024 * 1024;
    void* pm4 = mmap(nullptr, kPm4BufBytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (pm4 != MAP_FAILED) {
        uintptr_t base_va = reinterpret_cast<uintptr_t>(pm4);
        obj->inline_fields[2]  = base_va;                        // +0x18: m_pCurrent
        obj->inline_fields[5]  = base_va + kPm4BufBytes - 65536; // +0x30: m_pLimit
        { std::lock_guard<std::mutex> lk(g_d3d_mtx); g_cmdlist_pm4_base[obj] = base_va; }
    }
    return reinterpret_cast<TracedComObj*>(obj);
}

MS_SHIM int32_t s_D3D12Dev_CreateCommandList(void*, uint32_t, uint32_t, void*, void*, const Guid*, void** out) {
    if (out) *out = make_d3d_cmd_list();
    return 0;
}

// --- DXGI Chain (IDXGIDevice -> IDXGIAdapter -> IDXGIOutput) ---
MS_SHIM int32_t s_DXGIOutput_GetDesc(void*, void* desc) {
    if (desc) {
        std::memset(desc, 0, 96);
        auto* b = static_cast<uint8_t*>(desc);
        static const uint16_t nm[] = {'S','c','a','r','l','e','t','t','O','u','t',0};
        std::memcpy(b, nm, sizeof(nm));
        *reinterpret_cast<int32_t*>(b + 72) = g_win_w;
        *reinterpret_cast<int32_t*>(b + 76) = g_win_h;
        *reinterpret_cast<int32_t*>(b + 80) = 1;
    }
    return 0;
}
MS_SHIM int32_t s_DXGIOutput_GetDisplayModeList(void*, uint32_t, uint32_t, uint32_t* pNumModes, void*) {
    if (pNumModes) *pNumModes = 0;
    return 0;
}
MS_SHIM int32_t s_DXGIAdapter_EnumOutputs(void*, uint32_t idx, void** ppOut) {
    if (idx > 0) { if (ppOut) *ppOut = nullptr; return static_cast<int32_t>(0x887A0002); } // DXGI_ERROR_NOT_FOUND
    auto* out = make_traced_com("IDXGIOutput", 32);
    out->vtbl[7]  = reinterpret_cast<void*>(s_DXGIOutput_GetDesc);
    out->vtbl[8]  = reinterpret_cast<void*>(s_DXGIOutput_GetDisplayModeList);
    out->vtbl[21] = reinterpret_cast<void*>(s_DXGIOutput_GetDisplayModeList);
    if (ppOut) *ppOut = out;
    return 0;
}
MS_SHIM int32_t s_DXGIDevice_GetAdapter(void*, void** ppAdapter) {
    auto* adp = make_traced_com("IDXGIAdapter", 32);
    adp->vtbl[7] = reinterpret_cast<void*>(s_DXGIAdapter_EnumOutputs);
    if (ppAdapter) *ppAdapter = adp;
    return 0;
}
static TracedComObj* get_dxgi_device_singleton() {
    static TracedComObj* s_dev = nullptr;
    if (!s_dev) {
        s_dev = make_traced_com("IDXGIDevice", 32);
        s_dev->vtbl[7] = reinterpret_cast<void*>(s_DXGIDevice_GetAdapter);
    }
    return s_dev;
}

// --- Xbox ID3D12DeviceX Extension Creators (slots 55..133) ---
static std::atomic<uint64_t> g_pso_count{0};
static constexpr uint64_t kPsoTagMagic = 0x5343415250534F21ULL; // "SCARPSO!"
struct alignas(16) D3DPsoObj {
    void**    vtbl;        // +0x00
    uint64_t  pad08;       // +0x08
    uint64_t  tag_magic;   // +0x10 -> copied to [cmdlist+0x544] & PM4
    uint64_t  pso_id;      // +0x18 -> copied to [cmdlist+0x54c]
    uint32_t  kind_flags;  // +0x20 (bit 20 -> [cmdlist+0x141], keep 0; low bits: 1=DXIL, 2=RDNA2)
    uint32_t  vs_size;     // +0x24
    uint32_t  ps_size;     // +0x28
    uint32_t  reserved;    // +0x2c
    uintptr_t vs_ptr;      // +0x30
    uintptr_t ps_ptr;      // +0x38
};
static std::unordered_map<uint64_t, D3DPsoObj*> g_pso_by_id;
struct PsoRawDesc { uint32_t src_fn; uint64_t q[12]; };
static std::unordered_map<uint64_t, PsoRawDesc> g_pso_raw_desc;

static void dump_mem_file(const char* path, uintptr_t addr, size_t len);
static void dump_pso_for_draw(uint64_t id, uint64_t draw_n) {
    D3DPsoObj* obj = nullptr;
    PsoRawDesc raw{};
    bool has_raw = false;
    {
        std::lock_guard<std::mutex> lk(g_d3d_mtx);
        auto it = g_pso_by_id.find(id);
        if (it != g_pso_by_id.end()) obj = it->second;
        auto rit = g_pso_raw_desc.find(id);
        if (rit != g_pso_raw_desc.end()) { raw = rit->second; has_raw = true; }
    }
    if (!obj) return;
    if (obj->kind_flags == 2) {
        char vp[64], pp[64];
        std::snprintf(vp, sizeof(vp), "/tmp/draw%lu_pso%lu_vs.bin", draw_n, id);
        std::snprintf(pp, sizeof(pp), "/tmp/draw%lu_pso%lu_ps.bin", draw_n, id);
        dump_mem_file(vp, obj->vs_ptr, obj->vs_size);
        dump_mem_file(pp, obj->ps_ptr, obj->ps_size);
        dump_rdna2_pso_by_id(id);
        std::fprintf(stderr, "  [DUMP-DRAW-PSO #%lu] id=%lu (RDNA2) VS=0x%lx(%uB) PS=0x%lx(%uB)\n",
                     draw_n, id, obj->vs_ptr, obj->vs_size, obj->ps_ptr, obj->ps_size);
    } else if (obj->kind_flags == 0 && has_raw) {
        std::fprintf(stderr, "  [RAW-UNK-PSO #%lu] id=%lu src_fn=%u q0..7: %016lx %016lx %016lx %016lx | %016lx %016lx %016lx %016lx\n",
                     draw_n, id, raw.src_fn, raw.q[0], raw.q[1], raw.q[2], raw.q[3], raw.q[4], raw.q[5], raw.q[6], raw.q[7]);
    }
}
static bool lookup_pso_info(uint64_t id, uint32_t& kind, uint32_t& vs_s, uint32_t& ps_s) {
    std::lock_guard<std::mutex> lk(g_d3d_mtx);
    auto it = g_pso_by_id.find(id);
    if (it == g_pso_by_id.end() || !it->second) return false;
    kind = it->second->kind_flags;
    vs_s = it->second->vs_size;
    ps_s = it->second->ps_size;
    return true;
}
static void dump_rdna2_pso_by_id(uint64_t id) {
    if (!id) return;
    {
        static std::mutex s_scan_mtx;
        static std::unordered_set<uint64_t> s_scanned;
        std::lock_guard<std::mutex> lk(s_scan_mtx);
        if (!s_scanned.insert(id).second) return;
    }
    decltype(g_pso_by_id)::mapped_type obj = nullptr;
    decltype(g_pso_raw_desc)::mapped_type raw{};
    bool has_raw = false;
    {
        std::lock_guard<std::mutex> lk(g_d3d_mtx);
        auto it = g_pso_by_id.find(id);
        if (it != g_pso_by_id.end()) obj = it->second;
        auto rit = g_pso_raw_desc.find(id);
        if (rit != g_pso_raw_desc.end()) { raw = rit->second; has_raw = true; }
    }
    if (!obj) return;
    if (obj->kind_flags == 2) {
        if (obj->vs_ptr && obj->vs_size)
            rdna2::dump_shader_once(id, "VS", reinterpret_cast<const void*>(obj->vs_ptr), obj->vs_size, is_page_mapped);
        if (obj->ps_ptr && obj->ps_size)
            rdna2::dump_shader_once(id, "PS", reinterpret_cast<const void*>(obj->ps_ptr), obj->ps_size, is_page_mapped);
    }
    if ((obj->kind_flags == 0 || obj->vs_size == 0) && has_raw) {
        const char* stg = (obj->kind_flags == 0) ? "CS" : "MS";
        bool found = rdna2::scan_pso_blob_for_rdna2(id, stg, raw.q, sizeof(raw.q), is_page_mapped);
        if (!found && raw.src_fn == 5 && raw.q[2] >= 0x100000000ULL) {
            found = rdna2::scan_pso_blob_for_rdna2(id, stg, reinterpret_cast<const void*>(raw.q[2]), 512, is_page_mapped);
        }
        if (!found && raw.src_fn == 5 && raw.q[0] >= 0x100000000ULL) {
            found = rdna2::scan_pso_blob_for_rdna2(id, stg, reinterpret_cast<const void*>(raw.q[0]), 512, is_page_mapped);
        }
        if (!found) {
            static std::atomic<uint32_t> s_raw_miss{0};
            if (s_raw_miss.fetch_add(1) < 8) {
                std::fprintf(stderr, "[RDNA2-SCAN-MISS] pso=#%lu kind=%u src_fn=%u q0..5: %016lx %016lx %016lx | %016lx %016lx %016lx\n",
                             id, obj->kind_flags, raw.src_fn, raw.q[0], raw.q[1], raw.q[2], raw.q[3], raw.q[4], raw.q[5]);
                std::fflush(stderr);
            }
        }
    }
}

static D3DPsoObj* make_d3d_pso(uint32_t kind = 0) {
    uint64_t c = g_pso_count.fetch_add(1) + 1;
    if (c <= 6 || (c % 5000) == 0) std::fprintf(stderr, "[D3D12] Created PSO #%lu (kind=%u)\n", c, kind);
    void** vtbl = get_shared_vtbl("ID3D12PipelineState", 16);
    vtbl[0] = reinterpret_cast<void*>(s_D3D12CmdList_QueryInterface);
    vtbl[6] = reinterpret_cast<void*>(s_D3D12Obj_SetName);
    vtbl[7] = reinterpret_cast<void*>(s_D3D12Child_GetDevice);
    auto* obj = new D3DPsoObj{vtbl, 0, kPsoTagMagic, c, kind, 0, 0, 0, 0, 0};
    {
        std::lock_guard<std::mutex> lk(g_d3d_mtx);
        g_pso_by_id[c] = obj;
    }
    return obj;
}

static bool is_page_mapped(uintptr_t addr) {
    if (addr < 0x10000ULL || addr >= 0x7FFFFFFFFFFFULL) return false;
    return msync(reinterpret_cast<void*>(addr & ~0xFFFULL), 4096, MS_ASYNC) == 0;
}
static void dump_mem_file(const char* path, uintptr_t addr, size_t len) {
    if (!is_page_mapped(addr) || len == 0) return;
    if (FILE* f = std::fopen(path, "wb")) {
        std::fwrite(reinterpret_cast<const void*>(addr), 1, len, f);
        std::fclose(f);
    }
}
static std::atomic<uint32_t> g_dxil_pso_count{0};
static std::atomic<uint32_t> g_rdna_pso_count{0};

MS_SHIM int32_t s_D3D12Dev_CreatePSOX_3(void*, const void* desc, const Guid*, void** out) {
    uint32_t kind = 0;
    uintptr_t vs_p = 0, ps_p = 0;
    uint32_t vs_s = 0, ps_s = 0;
    if (is_page_mapped(reinterpret_cast<uintptr_t>(desc))) {
        const auto* q = reinterpret_cast<const uint64_t*>(desc);
        if (q[0] == 0x2b0 && is_page_mapped(q[1])) {
            kind = 1; // DXIL Stream PSO
            const auto* st = reinterpret_cast<const uint64_t*>(q[1]);
            vs_p = st[3]; vs_s = static_cast<uint32_t>(std::min<uint64_t>(st[4], 1048576));
            ps_p = st[6]; ps_s = static_cast<uint32_t>(std::min<uint64_t>(st[7], 1048576));
        } else if (q[2] >= 64 && q[2] <= 4096 && is_page_mapped(q[1])) {
            kind = 2; // Precompiled RDNA2 HW PSO
            ps_p = q[5]; ps_s = static_cast<uint32_t>(std::min<uint64_t>(q[6], 1048576));
            vs_p = q[9]; vs_s = static_cast<uint32_t>(std::min<uint64_t>(q[10], 1048576));
        }
    }
    auto* pso = make_d3d_pso(kind);
    pso->vs_ptr = vs_p; pso->vs_size = vs_s;
    pso->ps_ptr = ps_p; pso->ps_size = ps_s;
    if (kind == 1) {
        uint32_t dn = g_dxil_pso_count.fetch_add(1) + 1;
        if (dn <= 8) {
            char vp[64], pp[64];
            std::snprintf(vp, sizeof(vp), "/tmp/dxil_pso_%lu_vs.bin", pso->pso_id);
            std::snprintf(pp, sizeof(pp), "/tmp/dxil_pso_%lu_ps.bin", pso->pso_id);
            dump_mem_file(vp, vs_p, vs_s);
            dump_mem_file(pp, ps_p, ps_s);
            std::fprintf(stderr, "[PSO-DXIL #%u] id=%lu VS=%uB PS=%uB\n", dn, pso->pso_id, vs_s, ps_s);
        }
    } else if (kind == 2) {
        g_rdna_pso_count.fetch_add(1);
    } else if (kind == 0 && is_page_mapped(reinterpret_cast<uintptr_t>(desc))) {
        PsoRawDesc rd{3, {}};
        std::memcpy(rd.q, desc, sizeof(rd.q));
        std::lock_guard<std::mutex> lk(g_d3d_mtx);
        g_pso_raw_desc[pso->pso_id] = rd;
    }
    if (out) *out = pso;
    return 0;
}
static void probe_pso_arg(const char*, uint64_t, const char*, const void*) {}
MS_SHIM int32_t s_D3D12Dev_CreatePSOX_5(void*, const void* a1, const void* a2, const void* a3, const Guid*, void** out) {
    uint32_t kind = 0;
    uintptr_t vs_p = 0, ps_p = 0;
    uint32_t vs_s = 0, ps_s = 0;
    if (is_page_mapped(reinterpret_cast<uintptr_t>(a1))) {
        const auto* base = reinterpret_cast<const D3DPsoObj*>(a1);
        if (base->tag_magic == kPsoTagMagic) {
            kind = base->kind_flags;
            vs_p = base->vs_ptr; vs_s = base->vs_size;
            ps_p = base->ps_ptr; ps_s = base->ps_size;
        }
    }
    auto* pso = make_d3d_pso(kind);
    pso->vs_ptr = vs_p; pso->vs_size = vs_s;
    pso->ps_ptr = ps_p; pso->ps_size = ps_s;
    uint64_t c = g_pso_count.load();
    {
        PsoRawDesc rd{5, {}};
        rd.q[0] = reinterpret_cast<uint64_t>(a1);
        rd.q[1] = reinterpret_cast<uint64_t>(a2);
        rd.q[2] = reinterpret_cast<uint64_t>(a3);
        if (is_page_mapped(rd.q[0])) std::memcpy(&rd.q[3], a1, 9 * sizeof(uint64_t));
        std::lock_guard<std::mutex> lk(g_d3d_mtx);
        g_pso_raw_desc[pso->pso_id] = rd;
    }
    if (vs_s == 0 && kind == 2) {
        rdna2::scan_mesh_pso_create(pso->pso_id, a1, a2, a3);
    }
    if (c <= 4 || c == 1000 || c == 1001) {
        probe_pso_arg("PSOX_5", c, "a1", a1);
        probe_pso_arg("PSOX_5", c, "a2", a2);
        probe_pso_arg("PSOX_5", c, "a3", a3);
    }
    if (out) *out = pso;
    return 0;
}
MS_SHIM int32_t s_D3D12Dev_Slot70(void*, void*, void*, void* out_struct) {
    if (out_struct) std::memset(out_struct, 0, 64);
    return 0;
}
static std::atomic<uint64_t> g_clx_count{0};

static bool is_in_image_ptr(uint64_t x) {
    uint64_t base = reinterpret_cast<uint64_t>(g_image_base);
    return x >= base && (x + 16) <= (base + g_image_size);
}
static bool is_valid_out_ptr(uint64_t x) {
    return x >= 0x100000ULL && x < 0x0000800000000000ULL;
}

static TracedComObj* make_d3d_obj_for_guid(const Guid* iid) {
    if (iid) {
        switch (iid->d1) {
            case 0x0ec870a6: return make_d3d_queue();
            case 0x0a753dcf: return make_d3d_fence(0);
            case 0x5b160d0f:
            case 0xc3827890: return make_d3d_cmd_list();
            case 0x765a30f3: return reinterpret_cast<TracedComObj*>(make_d3d_pso());
            case 0x6102dee4: {
                auto* obj = make_traced_com("ID3D12CommandAllocator", 16);
                obj->vtbl[6] = reinterpret_cast<void*>(s_D3D12Obj_SetName);
                obj->vtbl[7] = reinterpret_cast<void*>(s_D3D12Child_GetDevice);
                obj->vtbl[8] = reinterpret_cast<void*>(s_D3D12CmdAlloc_Reset);
                return obj;
            }
            default: break;
        }
    }
    auto* obj = make_traced_com("ID3D12ObjectX", 128);
    obj->vtbl[6] = reinterpret_cast<void*>(s_D3D12Obj_SetName);
    obj->vtbl[7] = reinterpret_cast<void*>(s_D3D12Child_GetDevice);
    return obj;
}

MS_SHIM int32_t s_D3D12Dev_CreateCommandListX_73(void*, const void*, void*, void*, const Guid* iid, void** out) {
    uint64_t c = g_clx_count.fetch_add(1) + 1;
    if (c <= 3 || (c % 100) == 0) {
        std::fprintf(stderr, "[D3D12X] CreateCommandListX #%lu (iid=%s)\n", c, format_guid(iid).c_str());
    }
    if (out) *out = make_d3d_cmd_list();
    return 0;
}

// Stage 59: ID3D12DeviceX::slot_78 = SetFrameIntervalX, slot_79 = ScheduleFrameEventX (strictly 5 args; never write stack a6/a7)
MS_SHIM int32_t s_D3D12Dev_CreateAllocatorX_78(void*, uint64_t p_out, uint32_t interval_us, uint32_t period, uint32_t flags) {
    static std::atomic<uint64_t> c{0};
    if (c.fetch_add(1) < 4) {
        std::fprintf(stderr, "[D3D12X] SetFrameIntervalX(out=0x%lx, interval_us=%u, period=%u, flags=0x%x) -> S_OK\n",
                     p_out, interval_us, period, flags);
    }
    return 0;
}

MS_SHIM int32_t s_D3D12Dev_Slot79_Smart(void*, uint32_t ev, uint32_t offset_us, uint64_t p_out, uint32_t flags) {
    static std::atomic<uint64_t> c{0};
    if (c.fetch_add(1) < 4) {
        std::fprintf(stderr, "[D3D12X] ScheduleFrameEventX(ev=%u, offset_us=%u, out=0x%lx, flags=0x%x) -> S_OK\n",
                     ev, offset_us, p_out, flags);
    }
    return 0;
}
MS_SHIM void* s_D3D12Dev_GetResourceAllocInfo1(void* a1, void* a2, uint32_t vm, uint32_t num,
                                               const D3D12ResourceDesc* descs, D3D12ResourceAllocInfo* infos) {
    bool a2_is_self = (a2 == g_d3d_device);
    auto* out = reinterpret_cast<D3D12ResourceAllocInfo*>(a2_is_self ? a1 : a2);
    uint64_t total = 0;
    for (uint32_t i = 0; i < num && descs; ++i) {
        uint64_t sz = (estimate_resource_bytes(&descs[i]) + 0xFFFFULL) & ~0xFFFFULL;
        if (infos) { infos[i].SizeInBytes = sz; infos[i].Alignment = 65536; }
        total += sz;
    }
    if (total == 0) total = 65536;
    g_rai_calls.fetch_add(1);
    g_rai_total_bytes.fetch_add(total);
    if (out) { out->SizeInBytes = total; out->Alignment = (total < 65536) ? 4096 : 65536; }
    (void)vm;
    return out;
}
static std::atomic<uint32_t> g_c127_logs{0};
MS_SHIM int32_t s_D3D12Dev_CreateCommittedResourceX_127(void*, const void*, uint32_t, const D3D12ResourceDesc* desc,
                                                        uint32_t, const void*, void*, uint32_t, const void*,
                                                        const Guid*, void** out) {
    if (g_c127_logs.fetch_add(1) < 12) {
        std::fprintf(stderr, "[D3D12X] CreateCommittedResourceX_127(dim=%u, w=%lu, h=%u, fmt=%u)\n",
                     desc ? desc->Dimension : 0, desc ? desc->Width : 0ULL,
                     desc ? desc->Height : 0u, desc ? desc->Format : 0u);
    }
    if (out) *out = make_d3d_resource(desc, nullptr);
    return 0;
}
static std::atomic<uint32_t> g_prx_logs{0};
static std::atomic<uint64_t> g_frame_token{1};
MS_SHIM int32_t s_D3D12Dev_WaitFrameEventX_80(void*, uint32_t ev, uint32_t timeout_ms, void*,
                                              uint32_t flags, uint64_t* out_token) {
    static int s_wait_us = []() {
        const char* env = std::getenv("SCARLETT_FPS");
        if (!env) return 16000; // default ~30 FPS (2 waits/frame)
        int fps = std::atoi(env);
        if (fps <= 0) return 0; // uncapped
        return std::max(100, 500000 / fps); // 2 WaitFrameEventX calls per PresentX
    }();
    if (s_wait_us > 0) usleep(static_cast<useconds_t>(s_wait_us));
    uint64_t tok = g_frame_token.fetch_add(1);
    if (out_token && reinterpret_cast<uintptr_t>(out_token) >= 0x10000ULL) {
        *out_token = tok;
    }
    if (tok <= 5 || (tok % 60) == 0) {
        std::fprintf(stderr, "[WAIT-FRAME] WaitFrameEventX(ev=%u, timeout=%u, flags=0x%x) -> token=%lu\n",
                     ev, timeout_ms, flags, tok);
    }
    return 0;
}
MS_SHIM int32_t s_D3D12Dev_CreatePlacedResourceX_133(void*, uint64_t gpu_va, const D3D12ResourceDesc* desc,
                                                     uint32_t, const void*, const Guid*, void** out) {
    if (g_prx_logs.fetch_add(1) < 12) {
        std::fprintf(stderr, "[D3D12X] CreatePlacedResourceX(va=0x%lx, dim=%u, w=%lu, h=%u, fmt=%u)\n",
                     gpu_va, desc ? desc->Dimension : 0, desc ? desc->Width : 0ULL,
                     desc ? desc->Height : 0u, desc ? desc->Format : 0u);
    }
    void* va = (gpu_va >= 0x100000000ULL && gpu_va < 0x10000000000ULL) ? reinterpret_cast<void*>(gpu_va) : nullptr;
    if (out) *out = make_d3d_resource(desc, va);
    return 0;
}

MS_SHIM int32_t s_D3D12Dev_CheckFeatureSupport(void*, uint32_t feature, void* data, uint32_t sz) {
    if (!data || sz == 0) return 0;
    std::fprintf(stderr, "[D3D12] CheckFeatureSupport(feature=%u, size=%u)\n", feature, sz);
    auto* u32 = reinterpret_cast<uint32_t*>(data);
    if (feature == 0 && sz >= 40) { // D3D12_OPTIONS
        u32[2] = 3; // ResourceBindingTier = TIER_3
        u32[4] = 3; // TiledResourcesTier = TIER_3
        u32[9] = 2; // ResourceHeapTier = TIER_2
    } else if (feature == 7 && sz >= 4) { // SHADER_MODEL
        u32[0] = 0x66; // SM 6.6
    } else if (feature == 12 && sz >= 4) { // ROOT_SIGNATURE
        u32[0] = 2; // VERSION_1_1
    } else if (feature == 16 && sz >= 16) { // ARCHITECTURE1
        u32[2] = 1; // UMA = TRUE
        u32[3] = 1; // CacheCoherentUMA = TRUE
    } else if (feature == 27 && sz >= 12) { // OPTIONS5 (RaytracingTier = 0 to keep RT off)
        u32[2] = 0;
    } else if (feature == 32 && sz >= 8) { // OPTIONS7 (MeshShaderTier = TIER_1)
        u32[0] = 10; // D3D12_MESH_SHADER_TIER_1
        u32[1] = 10; // D3D12_SAMPLER_FEEDBACK_TIER_0_9
    }
    return 0;
}

static std::atomic<uint32_t> g_cdh_logs{0};
MS_SHIM int32_t s_D3D12Dev_CreateDescriptorHeap(void*, const D3D12DescriptorHeapDesc* d, const Guid*, void** out) {
    if (d && g_cdh_logs.fetch_add(1) < 12) {
        std::fprintf(stderr, "[D3D12] CreateDescriptorHeap(type=%u, num=%u, flags=0x%x)\n",
                     d->Type, d->NumDescriptors, d->Flags);
    }
    if (out) *out = make_d3d_desc_heap(d);
    return 0;
}

static std::atomic<uint32_t> g_inc_logs{0};
MS_SHIM uint32_t s_D3D12Dev_GetDescIncSize(void*, uint32_t type) {
    uint32_t sz = (type == 1) ? 16 : 32; // Scarlett RDNA2: Sampler=16B, CBV/SRV/UAV/RTV/DSV=32B
    if (g_inc_logs.fetch_add(1) < 8) {
        std::fprintf(stderr, "[D3D12] GetDescriptorHandleIncrementSize(type=%u) -> %u\n", type, sz);
    }
    return sz;
}

MS_SHIM int32_t s_D3D12Dev_CreateRootSignature(void*, uint32_t, const void*, size_t, const Guid*, void** out) {
    auto* obj = make_traced_com("ID3D12RootSignature", 12);
    obj->vtbl[6] = reinterpret_cast<void*>(s_D3D12Obj_SetName);
    obj->vtbl[7] = reinterpret_cast<void*>(s_D3D12Child_GetDevice);
    if (out) *out = obj;
    return 0;
}

MS_SHIM void s_D3D12Dev_NoopVoid() {}

static std::atomic<uint32_t> g_rai_logs{0};
MS_SHIM void* s_D3D12Dev_GetResourceAllocInfo(void* a1, void* a2, uint32_t, uint32_t num, const D3D12ResourceDesc* descs) {
    bool a2_is_self = (a2 == g_d3d_device);
    auto* out = reinterpret_cast<D3D12ResourceAllocInfo*>(a2_is_self ? a1 : a2);
    uint64_t total = 0;
    for (uint32_t i = 0; i < num && descs; ++i) {
        size_t sz = estimate_resource_bytes(&descs[i]);
        uint64_t am = (sz < 65536) ? 0xFFFULL : 0xFFFFULL;
        total += (sz + am) & ~am;
    }
    if (total == 0) total = 65536;
    if (g_rai_logs.fetch_add(1) < 12) {
        std::fprintf(stderr, "[D3D12] GetResourceAllocInfo(num=%u, dim=%u, w=%lu, h=%u, depth=%u, mip=%u, fmt=%u, flags=0x%x) -> 0x%lx\n",
                     num, (descs && num) ? descs[0].Dimension : 0,
                     (descs && num) ? descs[0].Width : 0ULL,
                     (descs && num) ? descs[0].Height : 0u,
                     (descs && num) ? descs[0].DepthOrArraySize : 0u,
                     (descs && num) ? descs[0].MipLevels : 0u,
                     (descs && num) ? descs[0].Format : 0u,
                     (descs && num) ? descs[0].Flags : 0u, total);
    }
    g_rai_calls.fetch_add(1);
    g_rai_total_bytes.fetch_add(total);
    if (out) { out->SizeInBytes = total; out->Alignment = (total < 65536) ? 4096 : 65536; }
    return out;
}

MS_SHIM void* s_D3D12Dev_GetCustomHeapProperties(void* a1, void* a2, uint32_t node_mask, uint32_t heap_type) {
    bool a2_is_self = (a2 == g_d3d_device);
    auto* out = reinterpret_cast<D3D12HeapProps*>(a2_is_self ? a1 : a2);
    if (out) {
        out->Type                 = 4; // D3D12_HEAP_TYPE_CUSTOM
        out->CPUPageProperty      = (heap_type == 2) ? 2 : (heap_type == 3 ? 3 : 1);
        out->MemoryPoolPreference = (heap_type == 1) ? 2 : 1;
        out->CreationNodeMask     = node_mask ? node_mask : 1;
        out->VisibleNodeMask      = node_mask ? node_mask : 1;
    }
    return out;
}

static std::atomic<uint32_t> g_res_logs{0};
MS_SHIM int32_t s_D3D12Dev_CreateCommittedResource(void*, const void*, uint32_t, const D3D12ResourceDesc* desc,
                                                   uint32_t, const void*, const Guid*, void** out) {
    if (desc && g_res_logs.fetch_add(1) < 12) {
        std::fprintf(stderr, "[D3D12] CreateCommittedResource(dim=%u, w=%lu, h=%u, fmt=%u)\n",
                     desc->Dimension, desc->Width, desc->Height, desc->Format);
    }
    if (out) *out = make_d3d_resource(desc, nullptr);
    return 0;
}

static std::atomic<uint32_t> g_heap_logs{0};
MS_SHIM int32_t s_D3D12Dev_CreateHeap(void*, const D3D12HeapDesc* desc, const Guid*, void** out) {
    auto* obj = make_traced_com("ID3D12Heap", 16);
    auto* st = new D3DHeapState{};
    if (desc) st->desc = *desc;
    if (g_heap_logs.fetch_add(1) < 12) {
        std::fprintf(stderr, "[D3D12] CreateHeap(size=0x%lx, flags=0x%x)\n", st->desc.SizeInBytes, st->desc.Flags);
    }
    st->base_va = alloc_gpu_va(st->desc.SizeInBytes ? st->desc.SizeInBytes : 65536);
    { std::lock_guard<std::mutex> lk(g_d3d_mtx); g_d3d_heaps[obj] = st; }
    obj->vtbl[6] = reinterpret_cast<void*>(s_D3D12Obj_SetName);
    obj->vtbl[7] = reinterpret_cast<void*>(s_D3D12Child_GetDevice);
    if (out) *out = obj;
    return 0;
}

static std::atomic<uint32_t> g_pr_logs{0};
MS_SHIM int32_t s_D3D12Dev_CreatePlacedResource(void*, void* heap, uint64_t offset, const D3D12ResourceDesc* desc,
                                                uint32_t, const void*, const Guid*, void** out) {
    if (g_pr_logs.fetch_add(1) < 12) {
        std::fprintf(stderr, "[D3D12] CreatePlacedResource(heap=%p, off=0x%lx, dim=%u, w=%lu, h=%u, fmt=%u)\n",
                     heap, offset, desc ? desc->Dimension : 0, desc ? desc->Width : 0ULL,
                     desc ? desc->Height : 0u, desc ? desc->Format : 0u);
    }
    void* base = nullptr;
    {
        std::lock_guard<std::mutex> lk(g_d3d_mtx);
        auto it = g_d3d_heaps.find(heap);
        if (it != g_d3d_heaps.end() && it->second->base_va) {
            base = static_cast<uint8_t*>(it->second->base_va) + offset;
        }
    }
    if (out) *out = make_d3d_resource(desc, base);
    return 0;
}

MS_SHIM int32_t s_D3D12Dev_CreateReservedResource(void*, const D3D12ResourceDesc* desc, uint32_t, const void*, const Guid*, void** out) {
    if (out) *out = make_d3d_resource(desc, nullptr);
    return 0;
}

MS_SHIM int32_t s_D3D12Dev_CreateFence(void*, uint64_t init_val, uint32_t flags, const Guid* iid, void** out) {
    std::fprintf(stderr, "[D3D12] CreateFence(init=%lu, flags=0x%x, iid=%s)\n",
                 init_val, flags, format_guid(iid).c_str());
    if (out) *out = make_d3d_fence(init_val);
    return 0;
}

MS_SHIM int32_t s_D3D12Dev_GetDeviceRemovedReason(void*) { return 0; }

MS_SHIM void s_D3D12Dev_GetCopyableFootprints(void*, const D3D12ResourceDesc* desc, uint32_t first_sub,
                                              uint32_t num_sub, uint64_t base_off,
                                              D3D12PlacedSubresourceFootprint* layouts,
                                              uint32_t* num_rows, uint64_t* row_sizes, uint64_t* total_bytes) {
    uint64_t cur_off = base_off;
    uint64_t w0 = desc ? std::max<uint64_t>(desc->Width, 1) : 1;
    uint32_t h0 = desc ? std::max<uint32_t>(desc->Height, 1) : 1;
    uint32_t fmt = desc ? desc->Format : 28;
    for (uint32_t i = 0; i < num_sub; ++i) {
        uint32_t mip = first_sub + i;
        uint32_t w = static_cast<uint32_t>(std::max<uint64_t>(1, w0 >> std::min(mip, 15u)));
        uint32_t h = std::max<uint32_t>(1, h0 >> std::min(mip, 15u));
        uint32_t row_bytes = w * 4u;
        uint32_t pitch = (row_bytes + 255u) & ~255u;
        if (layouts) {
            layouts[i].Offset   = cur_off;
            layouts[i].Format   = fmt;
            layouts[i].Width    = w;
            layouts[i].Height   = h;
            layouts[i].Depth    = 1;
            layouts[i].RowPitch = pitch;
        }
        if (num_rows)  num_rows[i]  = h;
        if (row_sizes) row_sizes[i] = row_bytes;
        cur_off = ((cur_off + static_cast<uint64_t>(pitch) * h) + 511ULL) & ~511ULL;
    }
    if (total_bytes) *total_bytes = cur_off - base_off;
}

MS_SHIM int32_t s_D3D12Dev_CreateQueryHeap(void*, const void*, const Guid*, void** out) {
    auto* obj = make_traced_com("ID3D12QueryHeap", 12);
    obj->vtbl[6] = reinterpret_cast<void*>(s_D3D12Obj_SetName);
    if (out) *out = obj;
    return 0;
}

MS_SHIM int32_t s_D3D12Dev_CreateCommandSignature(void*, const void* desc, void*, const Guid*, void** out) {
    auto* obj = make_traced_com("ID3D12CommandSignature", 12);
    if (desc && is_page_mapped(reinterpret_cast<uintptr_t>(desc) + 23)) {
        const auto* u32 = reinterpret_cast<const uint32_t*>(desc);
        const auto* u64 = reinterpret_cast<const uint64_t*>(desc);
        CmdSigInfo info{};
        info.stride = u32[0];
        info.num_args = u32[1];
        uintptr_t arr = static_cast<uintptr_t>(u64[1]);
        if (arr && info.num_args > 0 && info.num_args <= 16 && is_page_mapped(arr)) {
            uint32_t n = std::min<uint32_t>(info.num_args, 8u);
            for (uint32_t i = 0; i < n; ++i) {
                info.arg_types[i] = *reinterpret_cast<const uint32_t*>(arr + static_cast<uintptr_t>(i) * 16ULL);
            }
        }
        {
            std::lock_guard<std::mutex> lk(g_d3d_mtx);
            g_cmdsig_map[obj] = info;
        }
        static std::atomic<uint32_t> s_cs_logs{0};
        uint32_t cn = s_cs_logs.fetch_add(1) + 1;
        if (cn <= 20) {
            std::fprintf(stderr, "[CMDSIG #%u] obj=%p stride=%u num=%u types=[%u,%u,%u,%u]\n",
                         cn, obj, info.stride, info.num_args,
                         info.arg_types[0], info.arg_types[1], info.arg_types[2], info.arg_types[3]);
            std::fflush(stderr);
        }
    }
    obj->vtbl[6] = reinterpret_cast<void*>(s_D3D12Obj_SetName);
    if (out) *out = obj;
    return 0;
}

MS_SHIM void* s_D3D12Dev_GetAdapterLuid(void* a1, void* a2) {
    bool a2_is_self = (a2 == g_d3d_device);
    uint64_t* out = reinterpret_cast<uint64_t*>(a2_is_self ? a1 : a2);
    if (out) *out = 0x0000000100000001ULL;
    return out;
}

static std::atomic<uint64_t> g_cbv_create_count{0};
static std::atomic<uint64_t> g_srvx70_create_count{0};
static std::atomic<uint64_t> g_copy_desc_count{0};

struct D3D12CbvDesc {
    uint64_t BufferLocation;
    uint32_t SizeInBytes;
};

static void heal_zero_freelist_if_needed(uint64_t base, uint64_t head) {
    if (head != 0 || !base || !is_page_mapped(base)) return;
    if (!is_page_mapped(0x14a94393cULL) || !is_page_mapped(0x14a943940ULL) || !is_page_mapped(0x1475e74f0ULL)) return;
    uint32_t total = *reinterpret_cast<const uint32_t*>(0x14a94393cULL) +
                     *reinterpret_cast<const uint32_t*>(0x14a943940ULL);
    if (total <= 20 || total > 2000000) return;

    static uint32_t s_scan_start = 19;
    static uint32_t s_heal_count = 0;
    uint32_t pick = 0;
    for (uint32_t i = s_scan_start; i + 1 < total; ++i) {
        uint64_t addr = base + static_cast<uint64_t>(i) * 32ULL;
        if (!is_page_mapped(addr)) break;
        if (*reinterpret_cast<const uint32_t*>(addr) == i + 1) {
            pick = i;
            break;
        }
    }
    if (!pick) return;
    s_scan_start = pick + 1;
    *reinterpret_cast<uint64_t*>(0x1475e74f0ULL) = static_cast<uint64_t>(pick);
    if (++s_heal_count <= 8) {
        std::fprintf(stderr, "[FL-HEAL #%u] head 0x0 -> slot %u (0x%lx)\n",
                     s_heal_count, pick, base + static_cast<uint64_t>(pick) * 32ULL);
    }
}

static bool desc_collides_freelist_head(uint64_t handle, uint64_t& out_base, uint64_t& out_head, uint32_t& out_slot0) {
    out_base = 0; out_head = 0; out_slot0 = 0;
    if (!is_page_mapped(0x1475e74e8ULL) || !is_page_mapped(0x1475e74f0ULL)) return false;
    out_base = *reinterpret_cast<const uint64_t*>(0x1475e74e8ULL);
    out_head = *reinterpret_cast<const uint64_t*>(0x1475e74f0ULL);
    heal_zero_freelist_if_needed(out_base, out_head);
    out_head = *reinterpret_cast<const uint64_t*>(0x1475e74f0ULL);
    if (out_base && is_page_mapped(out_base)) {
        out_slot0 = *reinterpret_cast<const uint32_t*>(out_base);
    }
    uint32_t hidx = static_cast<uint32_t>(out_head & 0xFFFFFFFFULL);
    if (!out_base || hidx == 0xFFFFFFFFu) return false;
    uint64_t head_slot = out_base + static_cast<uint64_t>(hidx) * 32ULL;
    return handle == head_slot;
}

MS_SHIM void s_D3D12Dev_CreateConstantBufferView(void*, const D3D12CbvDesc* pDesc, uint64_t dest_handle) {
    uint64_t n = g_cbv_create_count.fetch_add(1) + 1;
    uint64_t loc = 0; uint32_t sz = 0;
    if (pDesc && is_page_mapped(reinterpret_cast<uintptr_t>(pDesc))) {
        loc = pDesc->BufferLocation;
        sz  = pDesc->SizeInBytes;
    }
    uint64_t fbase = 0, fhead = 0; uint32_t s0 = 0;
    bool col = desc_collides_freelist_head(dest_handle, fbase, fhead, s0);
    if (!col && is_page_mapped(dest_handle) && is_page_mapped(dest_handle + 31)) {
        auto* d = reinterpret_cast<uint32_t*>(dest_handle);
        d[0] = static_cast<uint32_t>(loc & 0xFFFFFFFFULL);
        d[1] = static_cast<uint32_t>((loc >> 32) & 0xFFFFULL);
        d[2] = sz;
        d[3] = loc ? 0x00020000u : 0u;
        d[4] = d[5] = d[6] = d[7] = 0u;
    }
    if (n <= 12 || col) {
        uintptr_t ret = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
        uint64_t rva = (ret >= 0x140000000ULL && ret < 0x150000000ULL) ? (ret - 0x140000000ULL) : ret;
        std::fprintf(stderr, "[CBV-CREATE #%lu] rva=0x%lx handle=0x%lx <- loc=0x%lx sz=%u col=%d head=0x%lx s0=%u\n",
                     n, rva, dest_handle, loc, sz, col ? 1 : 0, fhead, s0);
    }
}

MS_SHIM void s_D3D12Dev_CreateShaderResourceView(void*, void* pResource, const void* pDesc, uint64_t dest_handle) {
    {
        std::lock_guard<std::mutex> lk(g_d3d_mtx);
        g_srv_map[dest_handle] = pResource;
    }
    uint64_t w = 0; uint32_t h = 0, fmt = 0; void* va = nullptr; size_t sz = 0;
    bool ok = lookup_d3d_resource_info(pResource, w, h, fmt, va, sz);
    uint64_t fbase = 0, fhead = 0; uint32_t s0 = 0;
    bool col = desc_collides_freelist_head(dest_handle, fbase, fhead, s0);
    if (!col && is_page_mapped(dest_handle) && is_page_mapped(dest_handle + 31)) {
        auto* t = reinterpret_cast<uint32_t*>(dest_handle);
        std::memset(t, 0, 32);
        if (ok && va) {
            uint64_t addr256 = reinterpret_cast<uint64_t>(va) >> 8;
            t[0] = static_cast<uint32_t>(addr256 & 0xFFFFFFFFULL);
            t[1] = static_cast<uint32_t>((addr256 >> 32) & 0xFFULL) | ((fmt & 0xFFu) << 20);
            t[2] = static_cast<uint32_t>((w > 0 ? (w - 1) : 0) & 0x3FFFu) |
                   (static_cast<uint32_t>((h > 0 ? (h - 1) : 0) & 0x3FFFu) << 14);
            t[3] = 0x00000001u;
        }
    }
    uint64_t n = g_srv_create_count.fetch_add(1) + 1;
    if (n <= 12 || (col && n <= 25)) {
        uintptr_t ret = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
        uint64_t rva = (ret >= 0x140000000ULL && ret < 0x150000000ULL) ? (ret - 0x140000000ULL) : ret;
        std::fprintf(stderr, "[SRV-CREATE #%lu] rva=0x%lx handle=0x%lx <- res=%p (%lux%u fmt=%u va=%p) col=%d head=0x%lx s0=%u\n",
                     n, rva, dest_handle, pResource, w, h, fmt, va, col ? 1 : 0, fhead, s0);
    }
}

MS_SHIM void s_D3D12Dev_CreateSRVX_70(void*, const void* a1, const void* a2, uint64_t dest_handle) {
    uint64_t n = g_srvx70_create_count.fetch_add(1) + 1;
    if (dest_handle < 0x10000ULL) return;
    uint32_t dim = 0, h = 0, fmt = 0;
    uint64_t w = 0, gpu_va = 0;
    if (a1 && is_page_mapped(reinterpret_cast<uintptr_t>(a1)) &&
        is_page_mapped(reinterpret_cast<uintptr_t>(a1) + 0x24)) {
        const auto* b1 = reinterpret_cast<const uint8_t*>(a1);
        dim = *reinterpret_cast<const uint32_t*>(b1 + 0x00);
        w   = *reinterpret_cast<const uint64_t*>(b1 + 0x10);
        h   = *reinterpret_cast<const uint32_t*>(b1 + 0x18);
        fmt = *reinterpret_cast<const uint32_t*>(b1 + 0x20);
    }
    if (a2 && is_page_mapped(reinterpret_cast<uintptr_t>(a2)) &&
        is_page_mapped(reinterpret_cast<uintptr_t>(a2) + 0x2f)) {
        const auto* b2 = reinterpret_cast<const uint8_t*>(a2);
        gpu_va = *reinterpret_cast<const uint64_t*>(b2 + 0x28);
        uint32_t view_fmt = *reinterpret_cast<const uint32_t*>(b2 + 0x00);
        if (view_fmt != 0 && fmt == 0) fmt = view_fmt;
    }
    uint64_t fbase = 0, fhead = 0; uint32_t s0 = 0;
    bool col = desc_collides_freelist_head(dest_handle, fbase, fhead, s0);
    if (!col && is_page_mapped(dest_handle) && is_page_mapped(dest_handle + 31)) {
        auto* t = reinterpret_cast<uint32_t*>(dest_handle);
        std::memset(t, 0, 32);
        if (gpu_va) {
            if (dim == 1) {
                t[0] = static_cast<uint32_t>(gpu_va & 0xFFFFFFFFULL);
                t[1] = static_cast<uint32_t>((gpu_va >> 32) & 0xFFFFULL);
                t[2] = static_cast<uint32_t>(w & 0xFFFFFFFFULL);
                t[3] = 0x00020000u;
            } else {
                uint64_t addr256 = gpu_va >> 8;
                t[0] = static_cast<uint32_t>(addr256 & 0xFFFFFFFFULL);
                t[1] = static_cast<uint32_t>((addr256 >> 32) & 0xFFULL) | ((fmt & 0xFFu) << 20);
                t[2] = static_cast<uint32_t>((w > 0 ? (w - 1) : 0) & 0x3FFFu) |
                       (static_cast<uint32_t>((h > 0 ? (h - 1) : 0) & 0x3FFFu) << 14);
                t[3] = 0x00000001u;
            }
        }
    }
    if (n <= 15) {
        std::fprintf(stderr, "[SRVX70 #%lu] handle=0x%lx <- dim=%u %lux%u fmt=%u gpu_va=0x%lx col=%d head=0x%lx\n",
                     n, dest_handle, dim, w, h, fmt, gpu_va, col ? 1 : 0, fhead);
    }
}

MS_SHIM void s_D3D12Dev_CreateRenderTargetView(void*, void* pResource, const void* pDesc, uint64_t dest_handle) {
    {
        std::lock_guard<std::mutex> lk(g_d3d_mtx);
        g_rtv_map[dest_handle] = pResource;
    }
    uint64_t n = g_rtv_create_count.fetch_add(1) + 1;
    uint64_t w = 0; uint32_t h = 0, fmt = 0; void* va = nullptr; size_t sz = 0;
    lookup_d3d_resource_info(pResource, w, h, fmt, va, sz);
    if (n <= 12 || (w == 3840 && h == 2160)) {
        std::fprintf(stderr, "[RTV-CREATE #%lu] handle=0x%lx <- res=%p (%lux%u fmt=%u va=%p desc=%p)\n",
                     n, dest_handle, pResource, w, h, fmt, va, pDesc);
    }
}

static void copy_one_descriptor_locked(uint64_t dst, uint64_t src, uint32_t inc) {
    auto it_r = g_rtv_map.find(src);
    if (it_r != g_rtv_map.end()) g_rtv_map[dst] = it_r->second;
    auto it_s = g_srv_map.find(src);
    if (it_s != g_srv_map.end()) g_srv_map[dst] = it_s->second;
    uint64_t fb = 0, fh = 0; uint32_t fs0 = 0;
    if (!desc_collides_freelist_head(dst, fb, fh, fs0) && inc > 0 && inc <= 64 && is_page_mapped(src) && is_page_mapped(dst) &&
        is_page_mapped(src + inc - 1) && is_page_mapped(dst + inc - 1)) {
        std::memcpy(reinterpret_cast<void*>(dst), reinterpret_cast<const void*>(src), inc);
    }
}

MS_SHIM void s_D3D12Dev_CopyDescriptorsSimple(void* self, uint32_t count, uint64_t dst_start,
                                              uint64_t src_start, uint32_t heap_type) {
    uint32_t inc = s_D3D12Dev_GetDescIncSize(self, heap_type);
    if (inc == 0) inc = 32;
    uint64_t n = g_copy_desc_count.fetch_add(1) + 1;
    if (n <= 10) {
        std::fprintf(stderr, "[COPY-DESC-SIMPLE #%lu] count=%u dst=0x%lx src=0x%lx type=%u inc=%u\n",
                     n, count, dst_start, src_start, heap_type, inc);
    }
    std::lock_guard<std::mutex> lk(g_d3d_mtx);
    for (uint32_t i = 0; i < count; ++i) {
        copy_one_descriptor_locked(dst_start + static_cast<uint64_t>(i) * inc,
                                   src_start + static_cast<uint64_t>(i) * inc, inc);
    }
}

MS_SHIM void s_D3D12Dev_CopyDescriptors(void* self, uint32_t num_dst, const uint64_t* dst_starts,
                                        const uint32_t* dst_sizes, uint32_t num_src,
                                        const uint64_t* src_starts, const uint32_t* src_sizes,
                                        uint32_t heap_type) {
    uint32_t inc = s_D3D12Dev_GetDescIncSize(self, heap_type);
    if (inc == 0) inc = 32;
    if (!dst_starts || !src_starts) return;
    uint64_t n = g_copy_desc_count.fetch_add(1) + 1;
    if (n <= 10) {
        std::fprintf(stderr, "[COPY-DESC #%lu] num_dst=%u dst0=0x%lx num_src=%u src0=0x%lx type=%u inc=%u\n",
                     n, num_dst, dst_starts[0], num_src, src_starts[0], heap_type, inc);
    }
    std::lock_guard<std::mutex> lk(g_d3d_mtx);
    uint32_t si = 0, s_off = 0;
    for (uint32_t di = 0; di < num_dst; ++di) {
        uint32_t dcnt = dst_sizes ? dst_sizes[di] : 1;
        for (uint32_t d_off = 0; d_off < dcnt && si < num_src; ++d_off) {
            uint32_t scnt = src_sizes ? src_sizes[si] : 1;
            copy_one_descriptor_locked(dst_starts[di] + static_cast<uint64_t>(d_off) * inc,
                                       src_starts[si] + static_cast<uint64_t>(s_off) * inc, inc);
            if (++s_off >= scnt) { s_off = 0; ++si; }
        }
    }
}

MS_SHIM int32_t s_D3D12XboxCreateDevice(void* adapter, void* params, const Guid* iid, void** out_dev) {
    std::fprintf(stderr, "\n>>> [MILESTONE] D3D12XboxCreateDevice(adapter=%p, params=%p, iid=%s) <<<\n",
                 adapter, params, format_guid(iid).c_str());
    std::fflush(stderr);
    if (!g_d3d_device) {
        g_d3d_device = make_traced_com("ID3D12DeviceX", 256);
        auto** v = g_d3d_device->vtbl;
        v[6]  = reinterpret_cast<void*>(s_D3D12Obj_SetName);
        v[7]  = reinterpret_cast<void*>(s_D3D12Dev_GetNodeCount);
        v[8]  = reinterpret_cast<void*>(s_D3D12Dev_CreateCommandQueue);
        v[9]  = reinterpret_cast<void*>(s_D3D12Dev_CreateCommandAllocator);
        v[10] = reinterpret_cast<void*>(s_D3D12Dev_CreateGraphicsPSO);
        v[11] = reinterpret_cast<void*>(s_D3D12Dev_CreateGraphicsPSO);
        v[12] = reinterpret_cast<void*>(s_D3D12Dev_CreateCommandList);
        v[13] = reinterpret_cast<void*>(s_D3D12Dev_CheckFeatureSupport);
        v[14] = reinterpret_cast<void*>(s_D3D12Dev_CreateDescriptorHeap);
        v[15] = reinterpret_cast<void*>(s_D3D12Dev_GetDescIncSize);
        v[16] = reinterpret_cast<void*>(s_D3D12Dev_CreateRootSignature);
        for (int s = 17; s <= 24; ++s) v[s] = reinterpret_cast<void*>(s_D3D12Dev_NoopVoid);
        v[17] = reinterpret_cast<void*>(s_D3D12Dev_CreateConstantBufferView);
        v[18] = reinterpret_cast<void*>(s_D3D12Dev_CreateShaderResourceView);
        v[20] = reinterpret_cast<void*>(s_D3D12Dev_CreateRenderTargetView);
        v[23] = reinterpret_cast<void*>(s_D3D12Dev_CopyDescriptors);
        v[70] = reinterpret_cast<void*>(s_D3D12Dev_CreateSRVX_70);
        v[24] = reinterpret_cast<void*>(s_D3D12Dev_CopyDescriptorsSimple);
        v[25] = reinterpret_cast<void*>(s_D3D12Dev_GetResourceAllocInfo);
        v[26] = reinterpret_cast<void*>(s_D3D12Dev_GetCustomHeapProperties);
        v[27] = reinterpret_cast<void*>(s_D3D12Dev_CreateCommittedResource);
        v[28] = reinterpret_cast<void*>(s_D3D12Dev_CreateHeap);
        v[29] = reinterpret_cast<void*>(s_D3D12Dev_CreatePlacedResource);
        v[30] = reinterpret_cast<void*>(s_D3D12Dev_CreateReservedResource);
        v[36] = reinterpret_cast<void*>(s_D3D12Dev_CreateFence);
        v[37] = reinterpret_cast<void*>(s_D3D12Dev_GetDeviceRemovedReason);
        v[38] = reinterpret_cast<void*>(s_D3D12Dev_GetCopyableFootprints);
        v[39] = reinterpret_cast<void*>(s_D3D12Dev_CreateQueryHeap);
        v[40] = reinterpret_cast<void*>(s_D3D12Obj_SetName);
        v[41] = reinterpret_cast<void*>(s_D3D12Dev_CreateCommandSignature);
        v[43] = reinterpret_cast<void*>(s_D3D12Dev_GetAdapterLuid);
        v[44]  = reinterpret_cast<void*>(s_D3D12Dev_CreatePlacedResource);
        v[48]  = reinterpret_cast<void*>(s_D3D12Dev_CreateCommandQueue);
        v[55]  = reinterpret_cast<void*>(s_D3D12Dev_CreatePSOX_5);
        v[57]  = reinterpret_cast<void*>(s_D3D12Dev_CreatePSOX_3);
        v[60]  = reinterpret_cast<void*>(s_D3D12Dev_CreatePSOX_3);
        v[62]  = reinterpret_cast<void*>(s_D3D12Dev_CreatePSOX_5);
        v[67]  = reinterpret_cast<void*>(s_D3D12Dev_CreatePSOX_3);
        v[73]  = reinterpret_cast<void*>(s_D3D12Dev_CreateCommandListX_73);
        v[76]  = reinterpret_cast<void*>(s_D3D12Dev_CreateCommittedResource);
        v[78]  = reinterpret_cast<void*>(s_D3D12Dev_CreateAllocatorX_78);
        v[79]  = reinterpret_cast<void*>(s_D3D12Dev_Slot79_Smart);
        v[86]  = reinterpret_cast<void*>(s_D3D12Dev_CreatePSOX_3);
        v[108] = reinterpret_cast<void*>(s_D3D12Dev_GetResourceAllocInfo1);
        v[127] = reinterpret_cast<void*>(s_D3D12Dev_CreateCommittedResourceX_127);
        v[80]  = reinterpret_cast<void*>(s_D3D12Dev_WaitFrameEventX_80);
        v[133] = reinterpret_cast<void*>(s_D3D12Dev_CreatePlacedResourceX_133);
    }
    if (out_dev) *out_dev = g_d3d_device;
    return 0;
}

MS_SHIM int32_t s_D3D12SerializeVersionedRootSignature(const void*, void** blob, void** err) {
    if (err) *err = nullptr;
    if (blob) *blob = make_d3d_blob(64);
    return 0;
}

static inline bool crt_ptr_sane(const void* p) {
    uintptr_t a = reinterpret_cast<uintptr_t>(p);
    return a >= 0x10000ULL && (a >> 47) == 0ULL;
}

MS_SHIM void* s_safe_memcpy(void* dst, const void* src, size_t n) {
    if (!n || !crt_ptr_sane(dst) || !crt_ptr_sane(src) || n > (1ULL << 30)) return dst;
    void* volatile ret = dst;
    tl_crt_name = "memcpy";
    if (_setjmp(tl_crt_jmp) == 0) {
        tl_in_crt_shim = 1;
        asm volatile("" ::: "memory");
        std::memcpy(dst, src, n);
        asm volatile("" ::: "memory");
        tl_in_crt_shim = 0;
    }
    return ret;
}

MS_SHIM void* s_safe_memmove(void* dst, const void* src, size_t n) {
    if (!n || !crt_ptr_sane(dst) || !crt_ptr_sane(src) || n > (1ULL << 30)) return dst;
    void* volatile ret = dst;
    tl_crt_name = "memmove";
    if (_setjmp(tl_crt_jmp) == 0) {
        tl_in_crt_shim = 1;
        asm volatile("" ::: "memory");
        std::memmove(dst, src, n);
        asm volatile("" ::: "memory");
        tl_in_crt_shim = 0;
    }
    return ret;
}

MS_SHIM void* s_safe_memset(void* dst, int c, size_t n) {
    if (!n || !crt_ptr_sane(dst) || n > (1ULL << 30)) return dst;
    void* volatile ret = dst;
    tl_crt_name = "memset";
    if (_setjmp(tl_crt_jmp) == 0) {
        tl_in_crt_shim = 1;
        asm volatile("" ::: "memory");
        std::memset(dst, c, n);
        asm volatile("" ::: "memory");
        tl_in_crt_shim = 0;
    }
    return ret;
}

MS_SHIM int s_safe_memcmp(const void* a, const void* b, size_t n) {
    if (!n || !crt_ptr_sane(a) || !crt_ptr_sane(b) || n > (1ULL << 30)) return 0;
    int volatile ret = 0;
    tl_crt_name = "memcmp";
    if (_setjmp(tl_crt_jmp) == 0) {
        tl_in_crt_shim = 1;
        asm volatile("" ::: "memory");
        ret = std::memcmp(a, b, n);
        asm volatile("" ::: "memory");
        tl_in_crt_shim = 0;
    }
    return ret;
}

MS_SHIM const void* s_safe_memchr(const void* s, int c, size_t n) {
    if (!n || !crt_ptr_sane(s) || n > (1ULL << 30)) return nullptr;
    const void* volatile ret = nullptr;
    tl_crt_name = "memchr";
    if (_setjmp(tl_crt_jmp) == 0) {
        tl_in_crt_shim = 1;
        asm volatile("" ::: "memory");
        ret = std::memchr(s, c, n);
        asm volatile("" ::: "memory");
        tl_in_crt_shim = 0;
    }
    return ret;
}

MS_SHIM size_t s_safe_strlen(const char* s) {
    if (!crt_ptr_sane(s)) return 0;
    size_t volatile ret = 0;
    tl_crt_name = "strlen";
    if (_setjmp(tl_crt_jmp) == 0) {
        tl_in_crt_shim = 1;
        asm volatile("" ::: "memory");
        ret = std::strlen(s);
        asm volatile("" ::: "memory");
        tl_in_crt_shim = 0;
    }
    return ret;
}

MS_SHIM size_t s_safe_strnlen(const char* s, size_t maxn) {
    if (!maxn || !crt_ptr_sane(s)) return 0;
    size_t volatile ret = 0;
    tl_crt_name = "strnlen";
    if (_setjmp(tl_crt_jmp) == 0) {
        tl_in_crt_shim = 1;
        asm volatile("" ::: "memory");
        ret = ::strnlen(s, maxn);
        asm volatile("" ::: "memory");
        tl_in_crt_shim = 0;
    }
    return ret;
}

MS_SHIM int s_safe_strcmp(const char* a, const char* b) {
    if (!crt_ptr_sane(a) || !crt_ptr_sane(b)) return 0;
    int volatile ret = 0;
    tl_crt_name = "strcmp";
    if (_setjmp(tl_crt_jmp) == 0) {
        tl_in_crt_shim = 1;
        asm volatile("" ::: "memory");
        ret = std::strcmp(a, b);
        asm volatile("" ::: "memory");
        tl_in_crt_shim = 0;
    }
    return ret;
}

MS_SHIM int s_safe_strncmp(const char* a, const char* b, size_t n) {
    if (!n || !crt_ptr_sane(a) || !crt_ptr_sane(b)) return 0;
    int volatile ret = 0;
    tl_crt_name = "strncmp";
    if (_setjmp(tl_crt_jmp) == 0) {
        tl_in_crt_shim = 1;
        asm volatile("" ::: "memory");
        ret = std::strncmp(a, b, n);
        asm volatile("" ::: "memory");
        tl_in_crt_shim = 0;
    }
    return ret;
}

MS_SHIM char* s_safe_strcpy(char* dst, const char* src) {
    if (!crt_ptr_sane(dst) || !crt_ptr_sane(src)) return dst;
    char* volatile ret = dst;
    tl_crt_name = "strcpy";
    if (_setjmp(tl_crt_jmp) == 0) {
        tl_in_crt_shim = 1;
        asm volatile("" ::: "memory");
        std::strcpy(dst, src);
        asm volatile("" ::: "memory");
        tl_in_crt_shim = 0;
    }
    return ret;
}

MS_SHIM char* s_safe_strncpy(char* dst, const char* src, size_t n) {
    if (!n || !crt_ptr_sane(dst) || !crt_ptr_sane(src) || n > (1ULL << 30)) return dst;
    char* volatile ret = dst;
    tl_crt_name = "strncpy";
    if (_setjmp(tl_crt_jmp) == 0) {
        tl_in_crt_shim = 1;
        asm volatile("" ::: "memory");
        std::strncpy(dst, src, n);
        asm volatile("" ::: "memory");
        tl_in_crt_shim = 0;
    }
    return ret;
}

MS_SHIM size_t s_safe_wcslen(const uint16_t* s) {
    if (!crt_ptr_sane(s)) return 0;
    size_t volatile ret = 0;
    tl_crt_name = "wcslen";
    if (_setjmp(tl_crt_jmp) == 0) {
        tl_in_crt_shim = 1;
        asm volatile("" ::: "memory");
        size_t len = 0;
        while (s[len] != 0 && len < 65536u) ++len;
        ret = len;
        asm volatile("" ::: "memory");
        tl_in_crt_shim = 0;
    }
    return ret;
}

static void register_all_shims() {
    auto add = [](const char* name, auto fn) { g_shims[name] = reinterpret_cast<void*>(fn); };

    // Process / Thread / Time / SysInfo
    add("GetCurrentProcessId", s_GetCurrentProcessId); add("GetCurrentThreadId", s_GetCurrentThreadId);
    add("XDspConnectWithMaximumStreamLimit", s_XDspConnectWithMaximumStreamLimit);
    add("XDspActivate", s_XDspActivate); add("XDspDeactivate", s_XDspDeactivate);
    add("localeconv", s_localeconv);
    add("XApuConnect", s_XApuConnect);
    add("XDspDisconnect", s_XDspDisconnect); add("XDspSubmitCommand", s_XDspSubmitCommand);
    add("GetCurrentProcess", s_GetCurrentProcess); add("GetCurrentThread", s_GetCurrentThread);
    add("GetLastError", s_GetLastError); add("SetLastError", s_SetLastError);
    add("IsDebuggerPresent", s_IsDebuggerPresent); add("IsProcessorFeaturePresent", s_IsProcessorFeaturePresent);
    add("EncodePointer", s_EncodePointer); add("DecodePointer", s_DecodePointer);
    add("InitializeSListHead", s_InitializeSListHead); add("Sleep", s_Sleep); add("SwitchToThread", s_SwitchToThread);
    add("QueryPerformanceFrequency", s_QueryPerformanceFrequency); add("QueryPerformanceCounter", s_QueryPerformanceCounter);
    add("GetTickCount64", s_GetTickCount64); add("GetTickCount", s_GetTickCount);
    add("GetSystemTimeAsFileTime", s_GetSystemTimeAsFileTime); add("GetSystemTimePreciseAsFileTime", s_GetSystemTimeAsFileTime);
    add("GetSystemTime", s_GetSystemTime); add("GetLocalTime", s_GetLocalTime);
    add("FileTimeToSystemTime", s_FileTimeToSystemTime); add("SystemTimeToFileTime", s_SystemTimeToFileTime);
    add("GetTimeZoneInformation", s_GetTimeZoneInformation);
    add("GetSystemInfo", s_GetSystemInfo); add("GetNativeSystemInfo", s_GetSystemInfo);
    add("GetLogicalProcessorInformation", s_GetLogicalProcessorInformation); add("GlobalMemoryStatusEx", s_GlobalMemoryStatusEx);
    add("GetCurrentProcessorNumber", s_GetCurrentProcessorNumber); add("GetProcessAffinityMask", s_GetProcessAffinityMask);
    add("SetThreadAffinityMask", s_SetThreadAffinityMask); add("SetThreadPriority", s_SetThreadPriority);
    add("GetThreadPriority", s_GetThreadPriority); add("SetThreadIdealProcessor", s_SetThreadIdealProcessor);
    add("ResumeThread", s_ResumeThread); add("SuspendThread", s_SuspendThread); add("GetExitCodeThread", s_GetExitCodeThread);
    add("SetThreadDescription", s_SetThreadDescription); add("GetThreadGroupAffinity", s_GetThreadGroupAffinity);
    add("SetThreadGroupAffinity", s_SetThreadGroupAffinity); add("GetProcessGroupAffinity", s_GetProcessGroupAffinity);
    add("OpenThread", s_OpenThread); add("SetProcessPriorityBoost", s_SetProcessPriorityBoost);
    add("GetCommandLineA", s_GetCommandLineA); add("GetCommandLineW", s_GetCommandLineW);
    add("GetModuleFileNameA", s_GetModuleFileNameA); add("GetModuleFileNameW", s_GetModuleFileNameW);
    add("GetStartupInfoW", s_GetStartupInfoW);
    add("GetEnvironmentVariableA", s_GetEnvironmentVariableA); add("GetEnvironmentVariableW", s_GetEnvironmentVariableW);

    // Memory / Heap / All 12 XMem Exports
    add("GetProcessHeap", s_GetProcessHeap); add("HeapAlloc", s_HeapAlloc); add("HeapReAlloc", s_HeapReAlloc); add("HeapFree", s_HeapFree);
    add("malloc", s_malloc); add("calloc", s_calloc); add("realloc", s_realloc); add("free", s_free);
    add("_aligned_malloc", s_aligned_malloc); add("_aligned_free", s_aligned_free);
    add("CoTaskMemAlloc", s_CoTaskMemAlloc); add("CoTaskMemRealloc", s_CoTaskMemRealloc); add("CoTaskMemFree", s_CoTaskMemFree);
    add("VirtualAlloc", s_VirtualAlloc); add("VirtualFree", s_VirtualFree); add("VirtualProtect", s_VirtualProtect);
    add("XMemVirtualAlloc", s_VirtualAlloc); add("XMemAlloc", s_XMemAlloc); add("XMemAllocDefault", s_XMemAlloc);
    add("XMemFree", s_XMemFree); add("XMemFreeDefault", s_XMemFree);
    add("XMemIsToolsMemAvailable", s_XMemIsToolsMemAvailable); add("XMemTransferMemory", s_XMemTransferMemory);
    add("XMemAllocatePhysicalPages", s_XMemAllocatePhysicalPages); add("XMemFreePhysicalPages", s_XMemFreePhysicalPages);
    add("XMemMapPhysicalPages", s_XMemMapPhysicalPages); add("XMemMapPhysicalPagesScatter", s_XMemMapPhysicalPagesScatter);
    add("XMemGetWorkingSetStatistics", s_XMemGetWorkingSetStatistics);
    add("CoCreateInstance", s_CoCreateInstance);
    add("_gmtime64", s_gmtime64);
    add("_localtime64", s_localtime64);
    // Stage 28: MSVCP140 iostream ctors
    add("??0?$basic_ios@DU?$char_traits@D@std@@@std@@IEAA@XZ", s_msvcp_basic_ios_ctor);
    add("??0?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEAA@XZ", s_msvcp_basic_streambuf_ctor);
    add("??0?$basic_iostream@DU?$char_traits@D@std@@@std@@QEAA@PEAV?$basic_streambuf@DU?$char_traits@D@std@@@1@@Z", s_msvcp_basic_iostream_ctor);
    add("??0?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAA@PEAV?$basic_streambuf@DU?$char_traits@D@std@@@1@_N@Z", s_msvcp_basic_iostream_ctor);
    add("??0?$basic_istream@DU?$char_traits@D@std@@@std@@QEAA@PEAV?$basic_streambuf@DU?$char_traits@D@std@@@1@_N@Z", s_msvcp_basic_iostream_ctor);
    add("??0ios_base@std@@IEAA@XZ", s_msvcp_ios_base_ctor);
    add("?init@?$basic_ios@DU?$char_traits@D@std@@@std@@IEAAXPEAV?$basic_streambuf@DU?$char_traits@D@std@@@2@_N@Z", s_msvcp_basic_ios_init);
    // Stage 57: Return `this` for chained MSVCP140 stream methods & wide ctors
    add("??0?$basic_iostream@_WU?$char_traits@_W@std@@@std@@QEAA@PEAV?$basic_streambuf@_WU?$char_traits@_W@std@@@1@@Z", s_msvcp_basic_iostream_ctor);
    add("??0?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@IEAA@XZ", s_msvcp_basic_streambuf_ctor);
    add("??4?$_Yarn@D@std@@QEAAAEAV01@PEBD@Z", s_msvcp_ret_self);
    add("??5?$basic_istream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@AEAH@Z", s_msvcp_ret_self);
    add("??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@H@Z", s_msvcp_ret_self);
    add("??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@I@Z", s_msvcp_ret_self);
    add("??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@J@Z", s_msvcp_ret_self);
    add("??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@M@Z", s_msvcp_ret_self);
    add("??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@PEBX@Z", s_msvcp_ret_self);
    add("??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@_K@Z", s_msvcp_ret_self);
    add("?flush@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@XZ", s_msvcp_ret_self);
    add("?flush@?$basic_ostream@_WU?$char_traits@_W@std@@@std@@QEAAAEAV12@XZ", s_msvcp_ret_self);
    add("?write@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@PEBD_J@Z", s_msvcp_ret_self);
    add("?read@?$basic_istream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@PEAD_J@Z", s_msvcp_ret_self);
    add("?seekg@?$basic_istream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@V?$fpos@U_Mbstatet@@@2@@Z", s_msvcp_ret_self);
    add("?seekg@?$basic_istream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@_JH@Z", s_msvcp_ret_self);
    add("CoCreateGuid", s_CoCreateGuid);
    add("StringFromGUID2", s_StringFromGUID2);

    // Sync / Threads / Handles
    add("InitializeCriticalSection", s_InitializeCriticalSection); add("InitializeCriticalSectionAndSpinCount", s_InitializeCriticalSectionAndSpinCount);
    add("InitializeCriticalSectionEx", s_InitializeCriticalSectionEx); add("EnterCriticalSection", s_EnterCriticalSection);
    add("TryEnterCriticalSection", s_TryEnterCriticalSection); add("LeaveCriticalSection", s_LeaveCriticalSection);
    add("DeleteCriticalSection", s_DeleteCriticalSection);
    add("InitializeSRWLock", s_InitializeSRWLock); add("AcquireSRWLockExclusive", s_AcquireSRWLockExclusive);
    add("ReleaseSRWLockExclusive", s_ReleaseSRWLockExclusive); add("AcquireSRWLockShared", s_AcquireSRWLockShared);
    add("ReleaseSRWLockShared", s_ReleaseSRWLockShared); add("TryAcquireSRWLockExclusive", s_TryAcquireSRWLockExclusive);
    add("TryAcquireSRWLockShared", s_TryAcquireSRWLockShared);
    add("InitializeConditionVariable", s_InitializeConditionVariable); add("WakeConditionVariable", s_WakeConditionVariable);
    add("WakeAllConditionVariable", s_WakeAllConditionVariable); add("SleepConditionVariableCS", s_SleepConditionVariableCS);
    add("_Mtx_init_in_situ", s_Mtx_init_in_situ); add("_Mtx_destroy_in_situ", s_Mtx_destroy_in_situ);
    add("_Mtx_lock", s_Mtx_lock); add("_Mtx_trylock", s_Mtx_trylock); add("_Mtx_unlock", s_Mtx_unlock);
    add("_Cnd_init_in_situ", s_Cnd_init_in_situ); add("_Cnd_destroy_in_situ", s_Cnd_destroy_in_situ);
    add("_Cnd_wait", s_Cnd_wait); add("_Cnd_signal", s_Cnd_signal); add("_Cnd_broadcast", s_Cnd_broadcast);
    add("_Thrd_id", s_Thrd_id); add("_Thrd_hardware_concurrency", s_Thrd_hardware_concurrency);
    add("WaitOnAddress", s_WaitOnAddress); add("WakeByAddressSingle", s_WakeByAddressSingle); add("WakeByAddressAll", s_WakeByAddressAll);
    add("InitOnceExecuteOnce", s_InitOnceExecuteOnce); add("InitOnceBeginInitialize", s_InitOnceBeginInitialize); add("InitOnceComplete", s_InitOnceComplete);
    add("CreateEventA", s_CreateEventA); add("CreateEventW", s_CreateEventW); add("CreateEventExW", s_CreateEventExW);
    add("SetEvent", s_SetEvent); add("ResetEvent", s_ResetEvent);
    add("CreateSemaphoreW", s_CreateSemaphoreW); add("CreateSemaphoreExW", s_CreateSemaphoreExW); add("ReleaseSemaphore", s_ReleaseSemaphore);
    add("CreateMutexA", s_CreateMutexA); add("CreateMutexW", s_CreateMutexW); add("CreateMutexExA", s_CreateMutexExA);
    add("CreateMutexExW", s_CreateMutexExW); add("ReleaseMutex", s_ReleaseMutex);
    add("WaitForSingleObject", s_WaitForSingleObject); add("WaitForSingleObjectEx", s_WaitForSingleObjectEx);
    add("WaitForMultipleObjects", s_WaitForMultipleObjects); add("WaitForMultipleObjectsEx", s_WaitForMultipleObjectsEx);
    add("CloseHandle", s_CloseHandle); add("CreateThread", s_CreateThread);
    add("TlsAlloc", s_TlsAlloc); add("TlsGetValue", s_TlsGetValue); add("TlsSetValue", s_TlsSetValue); add("TlsFree", s_TlsFree);
    add("FlsAlloc", s_FlsAlloc); add("FlsGetValue", s_FlsGetValue); add("FlsSetValue", s_FlsSetValue); add("FlsFree", s_FlsFree);

    // File I/O
    add("CreateFileA", s_CreateFileA); add("CreateFileW", s_CreateFileW); add("CreateFile2", s_CreateFile2);
    add("_wstat64", s__wstat64);
    add("_itoa", s__itoa);
    add("BinkOpenWithOptions", s_BinkOpenWithOptions);
    add("nextafterf", s_nextafterf);
    add("lroundf", s_lroundf);
    add("GetCurrentThreadStackLimits", s_GetCurrentThreadStackLimits);
    add("BinkGetFrameBuffersInfo", s_BinkGetFrameBuffersInfo);
    add("BinkRegisterFrameBuffers", s_BinkRegisterFrameBuffers);
    add("BinkWait", s_BinkWait);
    add("BinkDoFrame", s_BinkDoFrame);
    add("BinkDoFrameAsyncMulti", s_BinkDoFrameAsyncMulti);
    add("BinkDoFrameAsyncWait", s_BinkDoFrameAsyncWait);
    add("BinkNextFrame", s_BinkNextFrame);
    add("BinkStartAsyncThread", s_BinkStartAsyncThread);
    add("BinkClose", s_BinkClose);
    add("BinkShouldSkip", s_BinkShouldSkip);
    add("BinkPause", s_BinkPause);
    add("BinkSetWillLoop", s_BinkSetWillLoop);
    add("BinkSetVolume", s_BinkSetVolume);
    add("BinkGetKeyFrame", s_BinkGetKeyFrame);
    add("BinkGoto", s_BinkGoto);
    add("ReadFile", s_ReadFile); add("WriteFile", s_WriteFile); add("GetOverlappedResult", s_GetOverlappedResult);
    add("SetFilePointerEx", s_SetFilePointerEx); add("GetFileSizeEx", s_GetFileSizeEx);
    add("GetFileTime", s_GetFileTime); add("GetFileInformationByHandle", s_GetFileInformationByHandle);
    add("FlushFileBuffers", s_FlushFileBuffers); add("SetEndOfFile", s_SetEndOfFile); add("GetFileType", s_GetFileType);
    add("GetFileAttributesA", s_GetFileAttributesA); add("GetFileAttributesW", s_GetFileAttributesW); add("GetFileAttributesExW", s_GetFileAttributesExW);
    add("CreateDirectoryA", s_CreateDirectoryA); add("CreateDirectoryW", s_CreateDirectoryW); add("DeleteFileW", s_DeleteFileW);
    add("GetDiskFreeSpaceExW", s_GetDiskFreeSpaceExW);
    add("GetCurrentDirectoryA", s_GetCurrentDirectoryA); add("GetCurrentDirectoryW", s_GetCurrentDirectoryW);
    add("GetFullPathNameW", s_GetFullPathNameW);
    add("FindFirstFileW", s_FindFirstFileW); add("FindFirstFileExW", s_FindFirstFileExW);
    add("FindNextFileW", s_FindNextFileW); add("FindClose", s_FindClose);

    // CRT Startup / Stdio / String / Convert / Math
    add("__p__commode", s_p__commode); add("__p__fmode", s_p__fmode); add("_set_fmode", s_set_fmode); add("_get_fmode", s_get_fmode);
    add("_errno", s_errno); add("__doserrno", s_doserrno); add("_configthreadlocale", s_configthreadlocale); add("__acrt_iob_func", s_acrt_iob_func);
    add("__stdio_common_vsprintf", s_stdio_common_vsprintf); add("__stdio_common_vsprintf_s", s_stdio_common_vsprintf_s);
    add("__stdio_common_vsnprintf_s", s_stdio_common_vsnprintf_s); add("__stdio_common_vfprintf", s_stdio_common_vfprintf);
    add("__stdio_common_vswprintf_s", s_stdio_common_vswprintf_s);
    add("__stdio_common_vswprintf", s_stdio_common_vswprintf_s);
    add("_set_errno", s_set_errno);
    add("_get_errno", s_get_errno);
    add("_fdtest", s_fdtest);
    add("_dtest", s_dtest);
    add("_fdclass", s_fdclass);
    add("_dclass", s_dclass);
    add("erff", s_erff);
    add("erf", s_erf);
    add("__stdio_common_vsscanf", s_stdio_common_vsscanf);
    add("LocaleNameToLCID", s_LocaleNameToLCID);
    add("srand", s_srand);
    add("rand", s_rand);
    add("_initterm", s_initterm); add("_initterm_e", s_initterm_e); add("__p___argc", s_p___argc); add("__p___argv", s_p___argv);
    add("_configure_narrow_argv", s_configure_narrow_argv); add("_configure_wide_argv", s_configure_wide_argv);
    add("_initialize_narrow_environment", s_initialize_narrow_environment); add("_initialize_wide_environment", s_initialize_wide_environment);
    add("_get_initial_narrow_environment", s_get_initial_narrow_environment);
    add("_get_narrow_winmain_command_line", s_get_narrow_winmain_command_line); add("_get_wide_winmain_command_line", s_get_wide_winmain_command_line);
    add("_set_app_type", s_set_app_type); add("_set_new_mode", s_set_new_mode);
    add("_crt_atexit", s_crt_atexit); add("_crt_at_quick_exit", s_crt_at_quick_exit);
    add("_initialize_onexit_table", s_initialize_onexit_table); add("_register_onexit_function", s_register_onexit_function);
    add("_register_thread_local_exe_atexit_callback", s_register_thread_local_exe_atexit_callback);
    add("_set_invalid_parameter_handler", s_set_invalid_parameter_handler); add("_set_purecall_handler", s_set_purecall_handler);
    add("_cexit", s_cexit); add("_c_exit", s_c_exit); add("exit", s_exit); add("_exit", s_exit); add("ExitProcess", s_exit); add("abort", s_abort);
    add("OutputDebugStringA", s_OutputDebugStringA); add("OutputDebugStringW", s_OutputDebugStringW);
    add("memcpy", s_safe_memcpy); add("memmove", s_safe_memmove); add("memset", s_safe_memset); add("memcmp", s_safe_memcmp); add("memchr", s_safe_memchr);
    add("strlen", s_safe_strlen); add("strnlen", s_safe_strnlen); add("strcmp", s_safe_strcmp); add("strncmp", s_safe_strncmp);
    add("_stricmp", s_stricmp); add("_strnicmp", s_strnicmp); add("strcpy", s_safe_strcpy); add("strncpy", s_safe_strncpy);
    add("strcat", s_strcat); add("strncat", s_strncat); add("strchr", s_strchr); add("strrchr", s_strrchr); add("strstr", s_strstr);
    add("strcspn", s_strcspn); add("strspn", s_strspn); add("strpbrk", s_strpbrk); add("strtok_s", s_strtok_s);
    add("strcpy_s", s_strcpy_s); add("strncpy_s", s_strncpy_s); add("strcat_s", s_strcat_s);
    add("wcslen", s_safe_wcslen); add("wcsnlen", s_wcsnlen); add("wcschr", s_wcschr); add("wcsrchr", s_wcsrchr);
    add("wcscmp", s_wcscmp); add("wcsncmp", s_wcsncmp); add("_wcsicmp", s_wcsicmp); add("wcscpy", s_wcscpy); add("wcsncpy", s_wcsncpy);
    add("wcscpy_s", s_wcscpy_s); add("wcsncpy_s", s_wcsncpy_s); add("wcscat_s", s_wcscat_s); add("wcscspn", s_wcscspn); add("wcsspn", s_wcsspn);
    add("atoi", s_atoi); add("atol", s_atol); add("_atoi64", s_atoi64); add("atof", s_atof);
    add("strtol", s_strtol); add("strtoul", s_strtoul); add("strtoll", s_strtoll); add("strtoull", s_strtoull);
    add("_strtoi64", s_strtoll); add("_strtoui64", s_strtoull); add("strtod", s_strtod); add("strtof", s_strtof);
    add("tolower", s_tolower); add("toupper", s_toupper); add("isspace", s_isspace); add("isdigit", s_isdigit);
    add("isalpha", s_isalpha); add("isalnum", s_isalnum); add("isxdigit", s_isxdigit); add("qsort", s_qsort);
    add("_time64", s_time64); add("_time32", s_time32); add("_localtime64_s", s_localtime64_s); add("_gmtime64_s", s_gmtime64_s);
    add("?_Random_device@std@@YAIXZ", s_std_Random_device);
    add("MultiByteToWideChar", s_MultiByteToWideChar); add("WideCharToMultiByte", s_WideCharToMultiByte);
    add("GetUserDefaultLocaleName", s_GetUserDefaultLocaleName); add("GetSystemDefaultLocaleName", s_GetUserDefaultLocaleName);
    add("GetUserDefaultGeoName", s_GetUserDefaultGeoName);

    add("sin", s_sin); add("cos", s_cos); add("tan", s_tan); add("asin", s_asin); add("acos", s_acos); add("atan", s_atan); add("atan2", s_atan2);
    add("sinh", s_sinh); add("cosh", s_cosh); add("tanh", s_tanh); add("exp", s_exp); add("exp2", s_exp2);
    add("log", s_log); add("log10", s_log10); add("log2", s_log2); add("pow", s_pow); add("sqrt", s_sqrt); add("cbrt", s_cbrt);
    add("floor", s_floor); add("ceil", s_ceil); add("round", s_round); add("trunc", s_trunc); add("fmod", s_fmod); add("hypot", s_hypot);
    add("fma", s_fma); add("log1p", s_log1p); add("expm1", s_expm1); add("copysign", s_copysign); add("fabs", s_fabs);
    add("ldexp", s_ldexp); add("frexp", s_frexp); add("modf", s_modf);
    add("sinf", s_sinf); add("cosf", s_cosf); add("tanf", s_tanf); add("asinf", s_asinf); add("acosf", s_acosf); add("atanf", s_atanf); add("atan2f", s_atan2f);
    add("sinhf", s_sinhf); add("coshf", s_coshf); add("tanhf", s_tanhf); add("expf", s_expf); add("exp2f", s_exp2f);
    add("logf", s_logf); add("log10f", s_log10f); add("log2f", s_log2f); add("powf", s_powf); add("sqrtf", s_sqrtf); add("cbrtf", s_cbrtf);
    add("floorf", s_floorf); add("ceilf", s_ceilf); add("roundf", s_roundf); add("truncf", s_truncf); add("fmodf", s_fmodf); add("hypotf", s_hypotf);
    add("fmaf", s_fmaf); add("log1pf", s_log1pf); add("expm1f", s_expm1f); add("copysignf", s_copysignf); add("fabsf", s_fabsf);
    add("ldexpf", s_ldexpf); add("frexpf", s_frexpf); add("modff", s_modff);

    // Registry / Crypto / Loader / COM / PSM / Scarlett
    add("RegOpenKeyW", s_RegOpenKeyW); add("RegOpenKeyExW", s_RegOpenKeyExW); add("RegOpenKeyA", s_RegOpenKeyA); add("RegOpenKeyExA", s_RegOpenKeyA);
    add("RegQueryValueExW", s_RegQueryValueExW); add("RegQueryValueExA", s_RegQueryValueExA); add("RegCloseKey", s_RegCloseKey);
    add("BCryptGenRandom", s_BCryptGenRandom); add("UuidCreate", s_UuidCreate); add("MiniDumpWriteDump", s_MiniDumpWriteDump);
    add("CoInitializeEx", s_CoInitializeEx); add("CoUninitialize", s_CoUninitialize);
    add("RegisterAppStateChangeNotification", s_RegisterAppStateChangeNotification); add("UnregisterAppStateChangeNotification", s_UnregisterAppStateChangeNotification);
    add("RegisterAppConstrainedChangeNotification", s_RegisterAppStateChangeNotification); add("UnregisterAppConstrainedChangeNotification", s_UnregisterAppStateChangeNotification);
    add("RaiseException", s_RaiseException); add("_CxxThrowException", s_CxxThrowException);
    add("SetUnhandledExceptionFilter", s_SetUnhandledExceptionFilter); add("UnhandledExceptionFilter", s_UnhandledExceptionFilter);
    add("GetModuleHandleA", s_GetModuleHandleA); add("GetModuleHandleW", s_GetModuleHandleW); add("GetModuleHandleExW", s_GetModuleHandleExW);
    add("LoadLibraryA", s_LoadLibraryA); add("LoadLibraryExA", s_LoadLibraryExA); add("LoadLibraryW", s_LoadLibraryW); add("LoadLibraryExW", s_LoadLibraryExW);
    add("FreeLibrary", s_FreeLibrary); add("GetProcAddress", s_GetProcAddress);

    add("InitializeApiImpl", s_InitializeApiImpl); add("InitializeApiImplEx", s_InitializeApiImplEx);
    add("InitializeApiImplEx2", s_InitializeApiImplEx2); add("UninitializeApiImpl", s_UninitializeApiImpl);
    add("XErrorReport", s_XErrorReport); add("QueryApiImpl", s_QueryApiImpl);
    add("GameInput.dll!#1", s_GameInputCreate);
    add("DStorageGetFactory", s_DStorageGetFactory);
    add("AcpHalCreate", s_AcpHalCreate);
    add("AcpHalAllocateShapeContexts", s_AcpHalAllocateShapeContexts);
    add("AcpHalReleaseShapeContexts", s_AcpHalReleaseShapeContexts); add("ApuCreateHeap", s_ApuCreateHeap); add("ApuAlloc", s_ApuAlloc); add("ApuFree", s_ApuFree);
    add("ApuIsVirtualAddressValid", s_ApuIsVirtualAddressValid); add("ApuMapVirtualAddress", s_ApuMapVirtualAddress); add("ApuMapApuAddress", s_ApuMapApuAddress);
    add("??0XboxBvhBuilder@@QEAA@PEAUID3D12Device11@@_N@Z", s_XboxBvh_Ctor);
    add("??1XboxBvhBuilder@@QEAA@XZ", s_XboxBvh_Dtor);
    add("?GetRaytracingAccelerationStructurePrebuildInfo@XboxBvhBuilder@@QEAAXPEBUD3D12_BUILD_RAYTRACING_ACCELERATION_STRUCTURE_INPUTS@@PEBUD3D12XBOX_XDXR_STREAM_DESC@@PEAUD3D12_RAYTRACING_ACCELERATION_STRUCTURE_PREBUILD_INFO@@@Z", s_XboxBvh_Prebuild);
    add("?BuildRaytracingAccelerationStructureBatched2X@XboxBvhBuilder@@QEAAXPEAUID3D12GraphicsCommandList6@@IPEBUD3D12XBOX_BUILD_RAYTRACING_ACCELERATION_STRUCTURE_BATCHED_DESC2@@@Z", s_XboxBvh_NoopVoid);
    add("?CopyRaytracingAccelerationStructure@XboxBvhBuilder@@QEAAXPEAUID3D12GraphicsCommandList4@@_K1W4D3D12_RAYTRACING_ACCELERATION_STRUCTURE_COPY_MODE@@@Z", s_XboxBvh_NoopVoid);
    add("?RehydrateRaytracingAccelerationStructureBatched2X@XboxBvhBuilder@@QEAAJPEAUID3D12GraphicsCommandList8@@IPEBUD3D12_BUILD_RAYTRACING_ACCELERATION_STRUCTURE_DESC@@PEB_K@Z", s_XboxBvh_Rehydrate);
    add("?Set64BitMortonCodes@XboxBvhBuilder@@QEAAX_N@Z", s_XboxBvh_NoopVoid);
    add("XGCreateTextureComputer", s_XGCreateTextureComputer); add("XGSuggestSwizzleMode", s_XGSuggestSwizzleMode);
    add("RegisterClassExA", s_RegisterClassExA);
    add("RegisterClassExW", s_RegisterClassExW);
    add("UnregisterClassA", s_UnregisterClassA);
    add("UnregisterClassW", s_UnregisterClassW);
    add("CreateWindowExA", s_CreateWindowExA);
    add("CreateWindowExW", s_CreateWindowExW);
    add("DefWindowProcA", s_DefWindowProcA);
    add("DefWindowProcW", s_DefWindowProcW);
    add("DestroyWindow", s_DestroyWindow);
    add("ShowWindow", s_ShowWindow);
    add("UpdateWindow", s_UpdateWindow);
    add("IsWindow", s_IsWindow);
    add("SetWindowPos", s_SetWindowPos);
    add("MoveWindow", s_MoveWindow);
    add("AdjustWindowRectEx", s_AdjustWindowRectEx);
    add("GetClientRect", s_GetClientRect);
    add("GetWindowRect", s_GetWindowRect);
    add("GetForegroundWindow", s_GetForegroundWindow);
    add("GetActiveWindow", s_GetActiveWindow);
    add("SetForegroundWindow", s_SetForegroundWindow);
    add("SetFocus", s_SetFocus);
    add("SetWindowLongPtrA", s_SetWindowLongPtrA);
    add("GetWindowLongPtrA", s_GetWindowLongPtrA);
    add("PeekMessageA", s_PeekMessageA);
    add("PeekMessageW", s_PeekMessageW);
    add("GetMessageA", s_GetMessageA);
    add("GetMessageW", s_GetMessageW);
    add("TranslateMessage", s_TranslateMessage);
    add("DispatchMessageA", s_DispatchMessageA);
    add("DispatchMessageW", s_DispatchMessageW);
    add("PostMessageA", s_PostMessageA);
    add("PostMessageW", s_PostMessageW);
    add("SendMessageA", s_SendMessageA);
    add("SendMessageW", s_SendMessageW);
    add("PostQuitMessage", s_PostQuitMessage);
    add("D3D12ConfigureVirtualMemoryX", s_D3D12ConfigureVirtualMemoryX);
    add("D3D12XboxCreateDevice", s_D3D12XboxCreateDevice);
    add("D3D12SerializeVersionedRootSignature", s_D3D12SerializeVersionedRootSignature);
}

static bool is_network_dll(const std::string& dll) {
    return dll == "WS2_32.dll" || dll == "WINHTTP.dll" || dll == "libHttpClient.GDK.dll";
}

static fs::path resolve_exe_path(const std::string& arg) {
    fs::path p(arg);
    if (fs::is_regular_file(p)) return p;
    if (fs::is_directory(p)) {
        if (fs::is_regular_file(p / "game_scarlett_master.exe")) return p / "game_scarlett_master.exe";
        if (fs::is_regular_file(p / "game" / "game_scarlett_master.exe")) return p / "game" / "game_scarlett_master.exe";
    }
    return {};
}

int main(int argc, char** argv) {
    ScarlettVkWindow::instance().start_if_enabled();
    if (argc < 2) {
        std::cerr << "Usage: " << argv[0] << " <game_scarlett_master.exe | scarlett_folder>\n";
        return 1;
    }

    fs::path exe_path = resolve_exe_path(argv[1]);
    if (exe_path.empty()) {
        std::cerr << "Could not locate game_scarlett_master.exe from: " << argv[1] << "\n";
        return 1;
    }

    g_game_dir = exe_path.parent_path();
    g_exe_path_str = "G:\\" + exe_path.filename().string();
    for (char c : g_exe_path_str) g_exe_path_wstr.push_back(static_cast<char16_t>(c));

    const char* skip_env = std::getenv("SCARLETT_SKIP_INT3");
    g_skip_int3 = (skip_env && std::strcmp(skip_env, "1") == 0);
    install_signal_handlers();
    register_all_shims();

    std::ifstream f(exe_path, std::ios::binary | std::ios::ate);
    std::streamsize fsize = f.tellg();
    f.seekg(0, std::ios::beg);
    std::vector<uint8_t> raw(static_cast<size_t>(fsize));
    if (!f.read(reinterpret_cast<char*>(raw.data()), fsize)) return 1;

    const auto* dos = reinterpret_cast<const DosHeader*>(raw.data());
    uint32_t pe_off = dos->e_lfanew;
    const auto* fh = reinterpret_cast<const FileHeader*>(raw.data() + pe_off + 4);
    const auto* oh = reinterpret_cast<const OptHeader64*>(raw.data() + pe_off + 4 + sizeof(FileHeader));

    g_image_size = (oh->size_of_image + 0xFFFULL) & ~0xFFFULL;
    void* mapped = mmap(reinterpret_cast<void*>(oh->image_base), g_image_size, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (mapped == MAP_FAILED) {
        std::cerr << "Failed to map at preferred base 0x" << std::hex << oh->image_base << "\n";
        return 1;
    }
    g_image_base = static_cast<uint8_t*>(mapped);
    std::cout << "[LOAD] PE32+ mapped @ 0x" << std::hex << oh->image_base
              << " (" << std::dec << (g_image_size / (1024 * 1024)) << " MB) | GameDir: " << g_game_dir << "\n";

    std::memcpy(g_image_base, raw.data(), std::min<size_t>(oh->size_of_headers, raw.size()));
    const auto* secs = reinterpret_cast<const SectionHeader*>(raw.data() + pe_off + 4 + sizeof(FileHeader) + fh->opt_hdr_size);

    std::vector<int> page_prots(g_image_size / 4096, PROT_READ);
    for (uint16_t i = 0; i < fh->num_sections; ++i) {
        if (secs[i].raw_size > 0 && secs[i].virtual_addr + secs[i].raw_size <= g_image_size && secs[i].raw_ptr + secs[i].raw_size <= raw.size()) {
            std::memcpy(g_image_base + secs[i].virtual_addr, raw.data() + secs[i].raw_ptr, secs[i].raw_size);
        }
        int prot = 0;
        if (secs[i].characteristics & 0x40000000) prot |= PROT_READ;
        if (secs[i].characteristics & 0x80000000) prot |= PROT_WRITE;
        if (secs[i].characteristics & 0x20000000) prot |= PROT_EXEC;
        size_t span = std::max(secs[i].virtual_size, secs[i].raw_size);
        size_t p0 = secs[i].virtual_addr / 4096;
        size_t p1 = std::min(page_prots.size(), (secs[i].virtual_addr + span + 4095) / 4096);
        for (size_t p = p0; p < p1; ++p) page_prots[p] |= prot;
    }

    g_imports.reserve(1024);
    constexpr size_t STUB_STRIDE = 32;
    uint8_t* stub_pool = static_cast<uint8_t*>(
        mmap(nullptr, 1024 * STUB_STRIDE, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0)
    );

    // Stage 77: Load real Bink2Scarlett.dll natively at 0x180000000 and forward Bink* exports
    {
        struct ExportDir {
            uint32_t characteristics, timestamp;
            uint16_t major_ver, minor_ver;
            uint32_t name_rva, base, num_funcs, num_names;
            uint32_t addr_funcs_rva, addr_names_rva, addr_ords_rva;
        };
        std::string bink_path = (g_game_dir / "Bink2Scarlett.dll").string();
        std::ifstream bf(bink_path, std::ios::binary | std::ios::ate);
        if (bf.is_open()) {
            size_t bsz = static_cast<size_t>(bf.tellg());
            bf.seekg(0);
            std::vector<uint8_t> braw(bsz);
            bf.read(reinterpret_cast<char*>(braw.data()), static_cast<std::streamsize>(bsz));
            uint32_t bpe = *reinterpret_cast<const uint32_t*>(braw.data() + 0x3c);
            const auto* bfh = reinterpret_cast<const FileHeader*>(braw.data() + bpe + 4);
            const auto* boh = reinterpret_cast<const OptHeader64*>(braw.data() + bpe + 4 + sizeof(FileHeader));
            size_t bimg_sz = (boh->size_of_image + 0xFFFULL) & ~0xFFFULL;
            void* bmap = mmap(reinterpret_cast<void*>(boh->image_base), bimg_sz, PROT_READ | PROT_WRITE,
                              MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
            if (bmap != MAP_FAILED) {
                g_bink_base = static_cast<uint8_t*>(bmap);
                g_bink_size = bimg_sz;
                std::memcpy(g_bink_base, braw.data(), std::min<size_t>(boh->size_of_headers, braw.size()));
                const auto* bsecs = reinterpret_cast<const SectionHeader*>(braw.data() + bpe + 4 + sizeof(FileHeader) + bfh->opt_hdr_size);
                std::vector<int> bprots(bimg_sz / 4096, PROT_READ);
                for (uint16_t i = 0; i < bfh->num_sections; ++i) {
                    if (bsecs[i].raw_size > 0 && bsecs[i].virtual_addr + bsecs[i].raw_size <= bimg_sz && bsecs[i].raw_ptr + bsecs[i].raw_size <= braw.size()) {
                        std::memcpy(g_bink_base + bsecs[i].virtual_addr, braw.data() + bsecs[i].raw_ptr, bsecs[i].raw_size);
                    }
                    int prot = 0;
                    if (bsecs[i].characteristics & 0x40000000) prot |= PROT_READ;
                    if (bsecs[i].characteristics & 0x80000000) prot |= PROT_WRITE;
                    if (bsecs[i].characteristics & 0x20000000) prot |= PROT_EXEC;
                    size_t span = std::max(bsecs[i].virtual_size, bsecs[i].raw_size);
                    size_t p0 = bsecs[i].virtual_addr / 4096;
                    size_t p1 = std::min(bprots.size(), (bsecs[i].virtual_addr + span + 4095) / 4096);
                    for (size_t p = p0; p < p1; ++p) bprots[p] |= prot;
                }
                // Patch Bink2Scarlett.dll IAT
                size_t b_shim = 0, b_stub = 0;
                DataDir bimp = boh->dirs[1];
                if (bimp.rva && bimp.rva < bimg_sz) {
                    const auto* bdesc = reinterpret_cast<const ImportDesc*>(g_bink_base + bimp.rva);
                    while (bdesc->name_rva != 0 && bdesc->name_rva < bimg_sz) {
                        std::string bdll = reinterpret_cast<const char*>(g_bink_base + bdesc->name_rva);
                        uint32_t bilt_rva = bdesc->orig_first_thunk ? bdesc->orig_first_thunk : bdesc->first_thunk;
                        const auto* bilt = reinterpret_cast<const uint64_t*>(g_bink_base + bilt_rva);
                        auto*       biat = reinterpret_cast<uint64_t*>(g_bink_base + bdesc->first_thunk);
                        for (size_t idx = 0; bilt[idx] != 0; ++idx) {
                            std::string bsym = ((bilt[idx] & (1ULL << 63)) != 0)
                                ? ("#" + std::to_string(bilt[idx] & 0xFFFF))
                                : std::string(reinterpret_cast<const char*>(g_bink_base + bilt[idx] + 2));
                            auto it = g_shims.find(bdll + "!" + bsym);
                            if (it == g_shims.end()) it = g_shims.find(bsym);
                            if (it != g_shims.end()) {
                                biat[idx] = reinterpret_cast<uint64_t>(it->second);
                                b_shim++;
                            } else {
                                size_t id = g_imports.size();
                                g_imports.push_back({bdll, bsym, false, 0});
                                uint8_t* code = stub_pool + id * STUB_STRIDE;
                                uint64_t entry_ptr = reinterpret_cast<uint64_t>(&g_imports[id]);
                                uint64_t thunk_ptr = reinterpret_cast<uint64_t>(&scarlett_common_thunk);
                                code[0] = 0x49; code[1] = 0xBB; std::memcpy(code + 2, &entry_ptr, 8);
                                code[10] = 0x49; code[11] = 0xBA; std::memcpy(code + 12, &thunk_ptr, 8);
                                code[20] = 0x41; code[21] = 0xFF; code[22] = 0xE2;
                                biat[idx] = reinterpret_cast<uint64_t>(code);
                                b_stub++;
                            }
                        }
                        ++bdesc;
                    }
                }
                for (size_t p = 0; p < bprots.size(); ) {
                    size_t end = p + 1;
                    while (end < bprots.size() && bprots[end] == bprots[p]) ++end;
                    mprotect(g_bink_base + p * 4096, (end - p) * 4096, bprots[p]);
                    p = end;
                }
                // Call DllMain(DLL_PROCESS_ATTACH)
                using DllMainFn = int32_t (__attribute__((ms_abi)) *)(void*, uint32_t, void*);
                int32_t dm_rc = 1;
                if (boh->entry_rva) {
                    init_current_thread_teb();
                    auto dm = reinterpret_cast<DllMainFn>(g_bink_base + boh->entry_rva);
                    dm_rc = dm(g_bink_base, 1, nullptr);
                }
                // Export Bink* functions into g_shims (overriding FakeBink stubs)
                size_t b_exp = 0;
                DataDir bexp = boh->dirs[0];
                static void* s_real_bink_regfb = nullptr;
                static void* s_real_bink_next  = nullptr;
                static void* s_real_bink_close = nullptr;
                if (bexp.rva && bexp.rva < bimg_sz) {
                    const auto* ed = reinterpret_cast<const ExportDir*>(g_bink_base + bexp.rva);
                    const auto* funcs = reinterpret_cast<const uint32_t*>(g_bink_base + ed->addr_funcs_rva);
                    const auto* names = reinterpret_cast<const uint32_t*>(g_bink_base + ed->addr_names_rva);
                    const auto* ords  = reinterpret_cast<const uint16_t*>(g_bink_base + ed->addr_ords_rva);
                    for (uint32_t i = 0; i < ed->num_names; ++i) {
                        const char* nm = reinterpret_cast<const char*>(g_bink_base + names[i]);
                        void* fn = g_bink_base + funcs[ords[i]];
                        if (std::strcmp(nm, "BinkRegisterFrameBuffers") == 0) {
                            s_real_bink_regfb = fn;
                            auto wrap = +[](void* bk, void* raw_fb) __attribute__((ms_abi)) {
                                { std::lock_guard<std::mutex> lk(g_bink_mtx); g_bink_fbs[bk] = reinterpret_cast<BinkFrameBuffers64*>(raw_fb); }
                                static std::atomic<uint32_t> c{0};
                                if (c.fetch_add(1) < 6) {
                                    auto* fb = reinterpret_cast<BinkFrameBuffers64*>(raw_fb);
                                    std::fprintf(stderr, "[REAL-BINK-REGFB] bk=%p %ux%u total=%d Y0=%p(pitch=%u) cR0=%p cB0=%p\n",
                                                 bk, fb ? fb->YABufferWidth : 0u, fb ? fb->YABufferHeight : 0u,
                                                 fb ? fb->TotalFrames : 0,
                                                 fb ? fb->Frames[0].YPlane.Buffer : nullptr,
                                                 fb ? fb->Frames[0].YPlane.BufferPitch : 0u,
                                                 fb ? fb->Frames[0].cRPlane.Buffer : nullptr,
                                                 fb ? fb->Frames[0].cBPlane.Buffer : nullptr);
                                    std::fflush(stderr);
                                }
                                reinterpret_cast<void(__attribute__((ms_abi))*)(void*, void*)>(s_real_bink_regfb)(bk, raw_fb);
                            };
                            g_shims[nm] = reinterpret_cast<void*>(wrap);
                        } else if (std::strcmp(nm, "BinkNextFrame") == 0) {
                            s_real_bink_next = fn;
                            auto wrap = +[](void* bk) __attribute__((ms_abi)) {
                                reinterpret_cast<void(__attribute__((ms_abi))*)(void*)>(s_real_bink_next)(bk);
                                BinkFrameBuffers64* fb = nullptr;
                                { std::lock_guard<std::mutex> lk(g_bink_mtx); auto it = g_bink_fbs.find(bk); if (it != g_bink_fbs.end()) fb = it->second; }
                                auto* hdr = reinterpret_cast<const uint32_t*>(bk);
                                uint32_t bw = hdr ? hdr[0] : 0u;
                                uint32_t bh = hdr ? hdr[1] : 0u;
                                if (fb && fb->YABufferWidth > 0 && fb->YABufferWidth < bw) bw = fb->YABufferWidth;
                                if (fb && fb->YABufferHeight > 0 && fb->YABufferHeight < bh) bh = fb->YABufferHeight;
                                uint32_t fidx = 0;
                                if (fb && fb->TotalFrames > 0) {
                                    fidx = (fb->FrameNum + static_cast<uint32_t>(fb->TotalFrames) - 1u) % static_cast<uint32_t>(fb->TotalFrames);
                                }
                                if (fb && fb->TotalFrames > 0 && bw >= 64 && bh >= 64 && bw <= 3840 && bh <= 2160) {
                                    const auto& fp = fb->Frames[fidx];
                                    uint32_t yp  = fp.YPlane.BufferPitch  ? fp.YPlane.BufferPitch  : bw;
                                    uint32_t crp = fp.cRPlane.BufferPitch ? fp.cRPlane.BufferPitch : (bw / 2u);
                                    uint32_t cbp = fp.cBPlane.BufferPitch ? fp.cBPlane.BufferPitch : (bw / 2u);
                                    if (fp.YPlane.Buffer && fp.cRPlane.Buffer && fp.cBPlane.Buffer) {
                                        ScarlettVkWindow::instance().record_bink_frame(
                                            reinterpret_cast<const uint8_t*>(fp.YPlane.Buffer), yp,
                                            reinterpret_cast<const uint8_t*>(fp.cRPlane.Buffer), crp,
                                            reinterpret_cast<const uint8_t*>(fp.cBPlane.Buffer), cbp,
                                            bw, bh);
                                    }
                                }
                                static std::atomic<uint32_t> c{0};
                                uint32_t n = c.fetch_add(1) + 1;
                                if (n <= 6 || (n % 60) == 0 || (bw != 3840 && n <= 1200 && (n % 30) == 0)) {
                                    uint32_t ymin = 255, ymax = 0, ysum = 0, ycnt = 0;
                                    if (fb && fb->TotalFrames > 0 && fb->Frames[fidx].YPlane.Buffer && bw >= 64 && bh >= 64 && bw <= 3840 && bh <= 2160) {
                                        const auto& fp = fb->Frames[fidx];
                                        uint32_t yp = fp.YPlane.BufferPitch ? fp.YPlane.BufferPitch : bw;
                                        uintptr_t yva = reinterpret_cast<uintptr_t>(fp.YPlane.Buffer) + static_cast<uint64_t>(bh / 2u) * yp;
                                        const auto* yb = reinterpret_cast<const uint8_t*>(yva);
                                        for (size_t q = 0; q < bw; q += 8) {
                                            uint32_t v = yb[q];
                                            if (v < ymin) ymin = v;
                                            if (v > ymax) ymax = v;
                                            ysum += v; ++ycnt;
                                        }
                                    }
                                    std::fprintf(stderr, "[REAL-BINK-FRAME #%u] bk=%p %ux%u frame=%u/%u fidx=%u Y_center=[%u..%u avg=%u]\n",
                                                 n, bk, bw, bh, hdr ? hdr[3] : 0u, hdr ? hdr[2] : 0u, fidx, ymin, ymax, ycnt ? (ysum / ycnt) : 0u);
                                    std::fflush(stderr);
                                }
                            };
                            g_shims[nm] = reinterpret_cast<void*>(wrap);
                        } else if (std::strcmp(nm, "BinkClose") == 0) {
                            s_real_bink_close = fn;
                            auto wrap = +[](void* bk) __attribute__((ms_abi)) {
                                if (bk) {
                                    auto* hdr = reinterpret_cast<const uint32_t*>(bk);
                                    if (hdr[0] >= 64 && hdr[0] <= 3840 && hdr[1] >= 64 && hdr[1] <= 2160) {
                                        ScarlettVkWindow::instance().clear_bink_frame();
                                    }
                                }
                                reinterpret_cast<void(__attribute__((ms_abi))*)(void*)>(s_real_bink_close)(bk);
                            };
                            g_shims[nm] = reinterpret_cast<void*>(wrap);
                        } else {
                            g_shims[nm] = fn;
                        }
                        b_exp++;
                    }
                }
                std::fprintf(stderr, "[BINK2-DLL] Loaded natively @ %p (%zu KB) | IAT: %zu shims, %zu stubs | DllMain=%d | %zu exports wired\n",
                             bmap, bimg_sz / 1024, b_shim, b_stub, dm_rc, b_exp);
                std::fflush(stderr);
            }
        }
    }

    size_t shimmed = 0, stubbed = 0, net_blk = 0;
    DataDir imp = oh->dirs[1];
    const auto* desc = reinterpret_cast<const ImportDesc*>(g_image_base + imp.rva);
    while (desc->name_rva != 0 && desc->name_rva < g_image_size) {
        std::string dll = reinterpret_cast<const char*>(g_image_base + desc->name_rva);
        uint32_t ilt_rva = desc->orig_first_thunk ? desc->orig_first_thunk : desc->first_thunk;
        const auto* ilt = reinterpret_cast<const uint64_t*>(g_image_base + ilt_rva);
        auto*       iat = reinterpret_cast<uint64_t*>(g_image_base + desc->first_thunk);

        for (size_t idx = 0; ilt[idx] != 0; ++idx) {
            std::string sym = ((ilt[idx] & (1ULL << 63)) != 0)
                                  ? ("#" + std::to_string(ilt[idx] & 0xFFFF))
                                  : std::string(reinterpret_cast<const char*>(g_image_base + ilt[idx] + 2));

            auto it = g_shims.find(dll + "!" + sym);
            if (it == g_shims.end()) it = g_shims.find(sym);

            if (!is_network_dll(dll) && it != g_shims.end()) {
                iat[idx] = reinterpret_cast<uint64_t>(it->second);
                shimmed++;
            } else {
                size_t id = g_imports.size();
                bool blocked = is_network_dll(dll);
                g_imports.push_back({dll, sym, blocked, 0});
                uint8_t* code = stub_pool + id * STUB_STRIDE;
                uint64_t entry_ptr = reinterpret_cast<uint64_t>(&g_imports[id]);
                uint64_t thunk_ptr = reinterpret_cast<uint64_t>(&scarlett_common_thunk);
                code[0] = 0x49; code[1] = 0xBB; std::memcpy(code + 2, &entry_ptr, 8);
                code[10] = 0x49; code[11] = 0xBA; std::memcpy(code + 12, &thunk_ptr, 8);
                code[20] = 0x41; code[21] = 0xFF; code[22] = 0xE2;
                iat[idx] = reinterpret_cast<uint64_t>(code);
                if (blocked) net_blk++; else stubbed++;
            }
        }
        ++desc;
    }

    std::cout << "[IAT] Patched " << (shimmed + stubbed + net_blk)
              << " imports (" << shimmed << " native shims, " << net_blk << " net-blocked, " << stubbed << " traced stubs)\n";

    g_peb.image_base_address = g_image_base;
    g_peb.being_debugged = 0;

    DataDir tls_dir_info = oh->dirs[9];
    if (tls_dir_info.rva != 0 && tls_dir_info.rva + sizeof(TlsDir64) <= g_image_size) {
        const auto* tls = reinterpret_cast<const TlsDir64*>(g_image_base + tls_dir_info.rva);
        g_tls_raw_start = tls->start_addr_raw;
        g_tls_raw_len   = (tls->end_addr_raw > tls->start_addr_raw) ? (tls->end_addr_raw - tls->start_addr_raw) : 0;
        g_tls_total_len = g_tls_raw_len + tls->size_of_zero_fill;
        if (tls->addr_of_index >= oh->image_base && tls->addr_of_index < oh->image_base + g_image_size)
            *reinterpret_cast<uint32_t*>(tls->addr_of_index) = 0;
        if (tls->addr_of_callbacks >= oh->image_base && tls->addr_of_callbacks < oh->image_base + g_image_size) {
            const auto* cb = reinterpret_cast<const uint64_t*>(tls->addr_of_callbacks);
            while (*cb != 0) g_tls_callbacks.push_back(*cb++);
        }
    }

    for (size_t p = 0; p < page_prots.size(); ) {
        size_t end = p + 1;
        while (end < page_prots.size() && page_prots[end] == page_prots[p]) ++end;
        mprotect(g_image_base + p * 4096, (end - p) * 4096, page_prots[p]);
        p = end;
    }

    // Patch subpage_free unlink loop (RVA 0x4f8f117) with 0x1fffff sentinel trap
    if (g_image_base && g_image_size > 0x4f8f200ULL) {
        uint8_t* p_nop = g_image_base + 0x4f8f117ULL;
        uint8_t* p_jne = g_image_base + 0x4f8f135ULL;
        static const uint8_t kExpNop[9] = {0x66, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00};
        if (std::memcmp(p_nop, kExpNop, 9) == 0 && p_jne[0] == 0x75 && p_jne[1] == 0xe9) {
            uintptr_t pg = reinterpret_cast<uintptr_t>(p_nop) & ~0xFFFULL;
            if (mprotect(reinterpret_cast<void*>(pg), 4096, PROT_READ | PROT_WRITE | PROT_EXEC) == 0) {
                static const uint8_t kNewChk[9] = {0x81, 0xfa, 0xff, 0xff, 0x1f, 0x00, 0x75, 0x01, 0xcc};
                std::memcpy(p_nop, kNewChk, 9);
                p_jne[1] = 0xe0; // jne 0x144f8f117
                mprotect(reinterpret_cast<void*>(pg), 4096, PROT_READ | PROT_EXEC);
                std::fprintf(stderr, "[PATCH] Installed subpage_free 0x1fffff sentinel trap @ RVA 0x4f8f117\n");
            }
        }
    }

    init_current_thread_teb();
    using TlsCallbackFn = void (__attribute__((ms_abi)) *)(void*, uint32_t, void*);
    for (uint64_t cb : g_tls_callbacks) reinterpret_cast<TlsCallbackFn>(cb)(g_image_base, 1, nullptr);

    using EntryFn = int (__attribute__((ms_abi)) *)();
        // Fix audio mixer mutex leak (RVA 0x5267747): redirect zero-buffer early exit
    // from 0x145267cfb (no unlock) to 0x145267c7f (pops stack + tail-calls unlock 0x144d9dab0).
    {
        uint8_t* p = reinterpret_cast<uint8_t*>(g_image_base + 0x5267747ULL);
        const uint8_t orig[6] = {0x0f, 0x84, 0xae, 0x05, 0x00, 0x00};
        if (std::memcmp(p, orig, 6) == 0) {
            uintptr_t page = reinterpret_cast<uintptr_t>(p) & ~uintptr_t(0xFFF);
            mprotect(reinterpret_cast<void*>(page), 0x1000, PROT_READ | PROT_WRITE | PROT_EXEC);
            p[2] = 0x32; p[3] = 0x05; p[4] = 0x00; p[5] = 0x00;
            mprotect(reinterpret_cast<void*>(page), 0x1000, PROT_READ | PROT_EXEC);
            std::fprintf(stderr, "[PATCH] Fixed audio mixer mutex leak at RVA 0x5267747 (je +0x5ae -> +0x532)\n");
        }
    }

    // NOP resumable partial-block DirectStorage assert at RVA 0x4ffd879 (int3; mov rbx,[rdi]; jmp 0x144ffd672)
    {
        uint8_t* p = reinterpret_cast<uint8_t*>(g_image_base + 0x4ffd879ULL);
        const uint8_t orig[4] = {0xcc, 0x48, 0x8b, 0x1f};
        if (std::memcmp(p, orig, 4) == 0) {
            uintptr_t page = reinterpret_cast<uintptr_t>(p) & ~uintptr_t(0xFFF);
            mprotect(reinterpret_cast<void*>(page), 0x1000, PROT_READ | PROT_WRITE | PROT_EXEC);
            p[0] = 0x90;
            mprotect(reinterpret_cast<void*>(page), 0x1000, PROT_READ | PROT_EXEC);
            std::fprintf(stderr, "[PATCH] NOPed partial-block DStorage assert at RVA 0x4ffd879\n");
        }
    }

    // Optional: prevent buddy-freelist VA reuse (RVA 0xe88da: je 0x1400e88dd -> nop; nop -> ret)
    if (const char* nbf = std::getenv("SCARLETT_NO_BUDDY_FREE"); nbf && nbf[0] == '1') {
        uint8_t* p = reinterpret_cast<uint8_t*>(g_image_base + 0xe88daULL);
        const uint8_t orig[4] = {0x74, 0x01, 0xc3, 0xe9};
        if (std::memcmp(p, orig, 4) == 0) {
            uintptr_t page = reinterpret_cast<uintptr_t>(p) & ~uintptr_t(0xFFF);
            mprotect(reinterpret_cast<void*>(page), 0x1000, PROT_READ | PROT_WRITE | PROT_EXEC);
            p[0] = 0x90; p[1] = 0x90;
            mprotect(reinterpret_cast<void*>(page), 0x1000, PROT_READ | PROT_EXEC);
            std::fprintf(stderr, "[PATCH] Disabled buddy-free VA reuse at RVA 0xe88da (SCARLETT_NO_BUDDY_FREE=1)\n");
        } else {
            std::fprintf(stderr, "[PATCH] WARN: unexpected bytes at RVA 0xe88da: %02x %02x %02x %02x\n",
                         p[0], p[1], p[2], p[3]);
        }
    }

    uint64_t entry_addr = oh->image_base + oh->entry_rva;
    std::cout << "[BOOT] Jumping natively into Scarlett entry 0x" << std::hex << entry_addr << std::dec << "...\n" << std::flush;
    return reinterpret_cast<EntryFn>(entry_addr)();
}
