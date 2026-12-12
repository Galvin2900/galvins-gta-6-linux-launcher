#include <asm/prctl.h>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <vector>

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
#pragma pack(pop)

static_assert(offsetof(OptHeader64, dirs) == 0x70, "PE32+ DataDirectory offset must be 0x70");

struct alignas(64) FakeTEB {
    void* seh;
    void* stack_base;
    void* stack_limit;
    uint8_t pad1[0x18];
    void* self_ptr;
    uint8_t pad2[0x28];
    void* peb_ptr;
};

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cerr << "Usage: " << argv[0] << " <scarlett_game.exe>\n";
        return 1;
    }

    std::ifstream f(argv[1], std::ios::binary | std::ios::ate);
    if (!f) {
        std::cerr << "Failed to open executable.\n";
        return 1;
    }

    std::streamsize fsize = f.tellg();
    f.seekg(0, std::ios::beg);
    std::vector<uint8_t> raw(static_cast<size_t>(fsize));
    if (!f.read(reinterpret_cast<char*>(raw.data()), fsize)) {
        std::cerr << "Failed to read executable.\n";
        return 1;
    }

    if (raw.size() < sizeof(DosHeader)) return 1;
    const auto* dos = reinterpret_cast<const DosHeader*>(raw.data());
    if (dos->e_magic != 0x5A4D) {
        std::cerr << "Not a valid PE binary.\n";
        return 1;
    }

    uint32_t pe_off = dos->e_lfanew;
    if (pe_off + 4 + sizeof(FileHeader) + sizeof(OptHeader64) > raw.size()) return 1;
    if (std::memcmp(raw.data() + pe_off, "PE\0\0", 4) != 0) {
        std::cerr << "Invalid PE signature.\n";
        return 1;
    }

    const auto* fh = reinterpret_cast<const FileHeader*>(raw.data() + pe_off + 4);
    const auto* oh = reinterpret_cast<const OptHeader64*>(raw.data() + pe_off + 4 + sizeof(FileHeader));
    if (oh->magic != 0x020B) {
        std::cerr << "Not a 64-bit PE32+ executable.\n";
        return 1;
    }

    std::cout << "PE32+ OK | File Size: " << fsize << " bytes | Base: 0x" << std::hex << oh->image_base
              << " | Image Size: 0x" << oh->size_of_image
              << " | Entry RVA: 0x" << oh->entry_rva << std::dec << "\n";

    void* mapped = mmap(nullptr, oh->size_of_image, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mapped == MAP_FAILED) {
        std::cerr << "mmap failed.\n";
        return 1;
    }

    uint8_t* img = static_cast<uint8_t*>(mapped);
    std::memcpy(img, raw.data(), std::min<size_t>(oh->size_of_headers, raw.size()));

    const auto* secs = reinterpret_cast<const SectionHeader*>(
        raw.data() + pe_off + 4 + sizeof(FileHeader) + fh->opt_hdr_size
    );
    std::cout << "Sections (" << fh->num_sections << "): ";
    for (uint16_t i = 0; i < fh->num_sections; ++i) {
        char sname[9]{};
        std::memcpy(sname, secs[i].name, 8);
        std::cout << sname << (i + 1 < fh->num_sections ? ", " : "\n");
        if (secs[i].raw_size == 0) continue;
        if (secs[i].virtual_addr + secs[i].raw_size <= oh->size_of_image &&
            secs[i].raw_ptr + secs[i].raw_size <= raw.size()) {
            std::memcpy(img + secs[i].virtual_addr, raw.data() + secs[i].raw_ptr, secs[i].raw_size);
        }
    }

    if (oh->entry_rva + 16 <= oh->size_of_image) {
        std::cout << "Entry bytes: ";
        for (int i = 0; i < 16; ++i) {
            std::cout << std::hex << std::setw(2) << std::setfill('0')
                      << static_cast<int>(img[oh->entry_rva + i]) << " ";
        }
        std::cout << std::dec << "\n";
    }

    FakeTEB teb{};
    teb.self_ptr = &teb;
    long gs_ok = syscall(SYS_arch_prctl, ARCH_SET_GS, reinterpret_cast<uintptr_t>(&teb));
    std::cout << "Linux GS TEB Registration: " << (gs_ok == 0 ? "OK" : "FAILED") << "\n";

    DataDir imp = oh->dirs[1];
    std::cout << "Import Dir RVA: 0x" << std::hex << imp.rva << " (size 0x" << imp.size << ")" << std::dec << "\n";
    if (imp.rva == 0 || imp.rva >= oh->size_of_image) {
        std::cout << "No import table present.\n";
        munmap(mapped, oh->size_of_image);
        return 0;
    }

    std::ofstream dump("imports_dump.txt");
    size_t total_funcs = 0;
    const auto* desc = reinterpret_cast<const ImportDesc*>(img + imp.rva);
    std::cout << "\n--- Imported Host DLLs ---\n";
    while (desc->name_rva != 0 && desc->name_rva < oh->size_of_image) {
        const char* dll = reinterpret_cast<const char*>(img + desc->name_rva);
        uint32_t thunk_rva = desc->orig_first_thunk ? desc->orig_first_thunk : desc->first_thunk;
        size_t count = 0;
        if (thunk_rva && thunk_rva < oh->size_of_image) {
            const auto* thunk = reinterpret_cast<const uint64_t*>(img + thunk_rva);
            while (*thunk != 0) {
                if ((*thunk & (1ULL << 63)) != 0) {
                    dump << dll << "!#" << (*thunk & 0xFFFF) << "\n";
                } else if (*thunk + 2 < oh->size_of_image) {
                    const char* fn = reinterpret_cast<const char*>(img + *thunk + 2);
                    dump << dll << "!" << fn << "\n";
                }
                ++count;
                ++thunk;
            }
        }
        total_funcs += count;
        std::cout << "  " << dll << " (" << count << " imports)\n";
        ++desc;
    }
    std::cout << "Total imported functions to shim: " << total_funcs << "\n";
    std::cout << "Full symbol list saved to: imports_dump.txt\n";

    munmap(mapped, oh->size_of_image);
    return 0;
}
