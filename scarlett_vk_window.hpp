#pragma once
#define SDL_MAIN_HANDLED
#include <SDL2/SDL.h>
#include <SDL2/SDL_vulkan.h>
#include <vulkan/vulkan.h>
#include "rdna2_3d_runtime.hpp"
#include "scarlett_shaders_spv.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

struct ScarlettDrawVertex {
    float px, py, pz;
    float r, g, b, a;
    float u, v;
};

struct ScarlettDrawCmd {
    uint64_t pso_id = 0;
    uint64_t rtv_va = 0;
    uint64_t tex_va = 0;
    uint32_t vtx_count = 0;
    bool     is_composite = false;
    ScarlettDrawVertex verts[6]{};
    float tint[4] = {1.f, 1.f, 1.f, 1.f};
    float m_world[16] = {
        1,0,0,0, 0,1,0,0, 0,0,1,0, 0,0,0,1
    };
    float m_ortho[16] = {
        1,0,0,0, 0,1,0,0, 0,0,1,0, 0,0,0,1
    };
};

// Stage 69: Virtual Xbox Gamepad + Keyboard state shared with IGameInput shims
inline std::atomic<uint32_t> g_virtual_pad_buttons{0};
inline std::atomic<uint64_t> g_virtual_pad_seq{1};
inline std::atomic<uint8_t>  g_virtual_kbd_vk{0};


static int scarlett_env_int(const char* name, int fallback) {
    const char* v = std::getenv(name);
    if (!v || !*v) return fallback;
    int parsed = std::atoi(v);
    return parsed > 0 ? parsed : fallback;
}

static Uint32 scarlett_sdl_window_flags() {
    Uint32 flags = SDL_WINDOW_VULKAN | SDL_WINDOW_SHOWN | SDL_WINDOW_RESIZABLE;
    const char* mode = std::getenv("SCARLETT_WINDOW_MODE");
    std::string m = mode ? mode : "";
    for (char& c : m) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));

    const char* fs_env = std::getenv("SCARLETT_FULLSCREEN");
    const char* bl_env = std::getenv("SCARLETT_BORDERLESS");
    bool want_fs = (m == "fullscreen") || (fs_env && std::atoi(fs_env) != 0 && m != "windowed");
    bool want_bl = (m == "borderless") || (bl_env && std::atoi(bl_env) != 0);

    if (want_bl) {
        flags |= SDL_WINDOW_BORDERLESS | SDL_WINDOW_FULLSCREEN_DESKTOP;
    } else if (want_fs) {
        flags |= SDL_WINDOW_FULLSCREEN;
    }
    return flags;
}

class ScarlettVkWindow {
public:
    static ScarlettVkWindow& instance() {
        static ScarlettVkWindow inst;
        return inst;
    }

    void start_if_enabled() {
        const char* env = std::getenv("SCARLETT_WINDOW");
        if (!env || std::atoi(env) == 0) return;
        bool expected = false;
        if (started_.compare_exchange_strong(expected, true)) {
            ui_thread_ = std::thread([this]() { run_loop(); });
            ui_thread_.detach();
        }
    }

    void record_draw(const ScarlettDrawCmd& cmd) {
        std::lock_guard<std::mutex> lk(draw_mtx_);
        if (pending_draws_.size() < 256) pending_draws_.push_back(cmd);
    }

    void record_ui_verts(const std::vector<ScarlettDrawVertex>& verts) {
        if (verts.empty()) return;
        std::lock_guard<std::mutex> lk(draw_mtx_);
        constexpr size_t kMaxUiVerts = 300000;
        if (pending_ui_verts_.size() + verts.size() <= kMaxUiVerts) {
            pending_ui_verts_.insert(pending_ui_verts_.end(), verts.begin(), verts.end());
        }
    }

    void record_ui_text(const std::vector<ScarlettDrawVertex>& verts, const uint8_t* atlas_ptr, uint32_t w, uint32_t h) {
        if (verts.empty()) return;
        std::lock_guard<std::mutex> lk(draw_mtx_);
        constexpr size_t kMaxTextVerts = 65536;
        if (pending_ui_text_verts_.size() + verts.size() <= kMaxTextVerts) {
            pending_ui_text_verts_.insert(pending_ui_text_verts_.end(), verts.begin(), verts.end());
        }
        if (atlas_ptr && w == 2048 && h == 2048) {
            pending_font_ptr_ = atlas_ptr;
        }
    }

    void record_bink_frame(const uint8_t* y_ptr, uint32_t y_pitch,
                           const uint8_t* cr_ptr, uint32_t cr_pitch,
                           const uint8_t* cb_ptr, uint32_t cb_pitch,
                           uint32_t w, uint32_t h) {
        if (!y_ptr || !cr_ptr || !cb_ptr || w < 64 || h < 64 || w > 3840 || h > 2160) return;
        const uint32_t cw = w / 2u, ch = h / 2u;
        if (cw == 0 || ch == 0) return;
        std::lock_guard<std::mutex> lk(bink_mtx_);
        bink_y_buf_.resize(3840ULL * 2160ULL);
        bink_cr_buf_.resize(1920ULL * 1080ULL);
        bink_cb_buf_.resize(1920ULL * 1080ULL);
        if (w == 3840 && h == 2160) {
            if (y_pitch == 3840) {
                std::memcpy(bink_y_buf_.data(), y_ptr, 3840ULL * 2160ULL);
            } else {
                for (uint32_t r = 0; r < 2160; ++r)
                    std::memcpy(bink_y_buf_.data() + r * 3840ULL, y_ptr + r * static_cast<size_t>(y_pitch), 3840);
            }
            if (cr_pitch == 1920) {
                std::memcpy(bink_cr_buf_.data(), cr_ptr, 1920ULL * 1080ULL);
            } else {
                for (uint32_t r = 0; r < 1080; ++r)
                    std::memcpy(bink_cr_buf_.data() + r * 1920ULL, cr_ptr + r * static_cast<size_t>(cr_pitch), 1920);
            }
            if (cb_pitch == 1920) {
                std::memcpy(bink_cb_buf_.data(), cb_ptr, 1920ULL * 1080ULL);
            } else {
                for (uint32_t r = 0; r < 1080; ++r)
                    std::memcpy(bink_cb_buf_.data() + r * 1920ULL, cb_ptr + r * static_cast<size_t>(cb_pitch), 1920);
            }
        } else {
            uint32_t xmap_y[3840], xmap_c[1920];
            for (uint32_t x = 0; x < 3840; ++x) xmap_y[x] = (x * w) / 3840u;
            for (uint32_t x = 0; x < 1920; ++x) xmap_c[x] = (x * cw) / 1920u;
            uint8_t* dst_y = bink_y_buf_.data();
            for (uint32_t dy = 0; dy < 2160; ++dy) {
                const uint8_t* sr = y_ptr + static_cast<size_t>((dy * h) / 2160u) * y_pitch;
                uint8_t* dr = dst_y + static_cast<size_t>(dy) * 3840ULL;
                for (uint32_t dx = 0; dx < 3840; ++dx) dr[dx] = sr[xmap_y[dx]];
            }
            uint8_t* dst_cr = bink_cr_buf_.data();
            uint8_t* dst_cb = bink_cb_buf_.data();
            for (uint32_t dy = 0; dy < 1080; ++dy) {
                size_t sy = (dy * ch) / 1080u;
                const uint8_t* scr = cr_ptr + sy * cr_pitch;
                const uint8_t* scb = cb_ptr + sy * cb_pitch;
                uint8_t* dcr = dst_cr + static_cast<size_t>(dy) * 1920ULL;
                uint8_t* dcb = dst_cb + static_cast<size_t>(dy) * 1920ULL;
                for (uint32_t dx = 0; dx < 1920; ++dx) {
                    uint32_t sx = xmap_c[dx];
                    dcr[dx] = scr[sx];
                    dcb[dx] = scb[sx];
                }
            }
        }
        bink_dirty_ = true;
        bink_active_ = true;
        bink_last_ms_ = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count();
        has_vk_draws_.store(true, std::memory_order_release);
    }

    void clear_bink_frame() {
        std::lock_guard<std::mutex> lk(bink_mtx_);
        bink_active_ = false;
    }

    void on_present(uint64_t frame, double fps, uint64_t bb_w, uint32_t bb_h, uint32_t bb_fmt,
                    const void* bb_va, size_t bb_size) {
        rdna2::g_3d_pass.on_present_flip();
        {
            std::lock_guard<std::mutex> lk(draw_mtx_);
            if (!pending_draws_.empty()) {
                ready_draws_.swap(pending_draws_);
                pending_draws_.clear();
                last_draw_cnt_.store(static_cast<uint32_t>(ready_draws_.size()), std::memory_order_relaxed);
                has_vk_draws_.store(true, std::memory_order_release);
            }
            if (!pending_ui_verts_.empty()) {
                ready_ui_verts_.swap(pending_ui_verts_);
                pending_ui_verts_.clear();
                has_vk_draws_.store(true, std::memory_order_release);
            }
            if (!pending_ui_text_verts_.empty()) {
                ready_ui_text_verts_.swap(pending_ui_text_verts_);
                pending_ui_text_verts_.clear();
                ready_font_ptr_ = pending_font_ptr_;
                has_vk_draws_.store(true, std::memory_order_release);
            } else {
                ready_ui_text_verts_.clear();
            }
        }

        if (!started_.load(std::memory_order_relaxed)) return;
        cur_frame_.store(frame, std::memory_order_relaxed);
        cur_fps_.store(static_cast<uint32_t>(fps * 10.0), std::memory_order_relaxed);
        bb_w_.store(bb_w, std::memory_order_relaxed);
        bb_h_.store(bb_h, std::memory_order_relaxed);
        bb_fmt_.store(bb_fmt, std::memory_order_relaxed);

        // Sample the backbuffer once per second (or on first 3 frames) to detect non-zero pixels
        if (bb_va && bb_w > 0 && bb_h > 0 && bb_size >= bb_w * bb_h * 4ULL &&
            (frame <= 3 || (frame % 30) == 0)) {
            const auto* src = reinterpret_cast<const uint32_t*>(bb_va);
            uint64_t total_px = bb_w * bb_h;
            uint64_t step = std::max<uint64_t>(1, total_px / 4096);
            uint32_t nz = 0;
            for (uint64_t i = 0; i < total_px; i += step) {
                if ((src[i] & 0x00FFFFFFu) != 0) ++nz;
            }
            nonzero_samples_.store(nz, std::memory_order_relaxed);

            if (nz > 0) {
                std::lock_guard<std::mutex> lk(fb_mtx_);
                fb_copy_.resize(kWinW * kWinH);
                for (uint32_t y = 0; y < kWinH; ++y) {
                    uint64_t sy = (static_cast<uint64_t>(y) * bb_h) / kWinH;
                    const uint32_t* row = src + sy * bb_w;
                    for (uint32_t x = 0; x < kWinW; ++x) {
                        uint64_t sx = (static_cast<uint64_t>(x) * bb_w) / kWinW;
                        fb_copy_[y * kWinW + x] = row[sx];
                    }
                }
                has_live_fb_.store(true, std::memory_order_release);
            }
        }
    }

private:
    static constexpr uint32_t kWinW = 1280;
    static constexpr uint32_t kWinH = 720;

    std::atomic<bool>     started_{false};
    std::atomic<uint64_t> cur_frame_{0};
    std::atomic<uint32_t> cur_fps_{0};
    std::atomic<uint64_t> bb_w_{0};
    std::atomic<uint32_t> bb_h_{0};
    std::atomic<uint32_t> bb_fmt_{0};
    std::atomic<uint32_t> nonzero_samples_{0};
    std::atomic<bool>     has_live_fb_{false};
    std::mutex            fb_mtx_;
    std::vector<uint32_t> fb_copy_;
    std::mutex            draw_mtx_;
    std::vector<ScarlettDrawCmd> pending_draws_;
    std::vector<ScarlettDrawCmd> ready_draws_;
    std::vector<ScarlettDrawVertex> pending_ui_verts_;
    std::vector<ScarlettDrawVertex> ready_ui_verts_;
    std::vector<ScarlettDrawVertex> pending_ui_text_verts_;
    std::vector<ScarlettDrawVertex> ready_ui_text_verts_;
    const uint8_t* pending_font_ptr_ = nullptr;
    const uint8_t* ready_font_ptr_   = nullptr;
    std::mutex bink_mtx_;
    std::vector<uint8_t> bink_y_buf_;
    std::vector<uint8_t> bink_cr_buf_;
    std::vector<uint8_t> bink_cb_buf_;
    bool bink_dirty_ = false;
    bool bink_active_ = false;
    int64_t bink_last_ms_ = 0;
    std::atomic<bool>     has_vk_draws_{false};
    std::atomic<uint32_t> last_draw_cnt_{0};
    std::atomic<uint64_t> vk_exec_frames_{0};
    std::thread           ui_thread_;

    static uint32_t find_mem_type(VkPhysicalDevice pd, uint32_t type_bits, VkMemoryPropertyFlags props) {
        VkPhysicalDeviceMemoryProperties mp{};
        vkGetPhysicalDeviceMemoryProperties(pd, &mp);
        for (uint32_t i = 0; i < mp.memoryTypeCount; ++i) {
            if ((type_bits & (1u << i)) && (mp.memoryTypes[i].propertyFlags & props) == props) return i;
        }
        return UINT32_MAX;
    }

    void run_loop() {
        if (SDL_Init(SDL_INIT_VIDEO) != 0) {
            std::fprintf(stderr, "[VK-WIN] SDL_Init failed: %s\n", SDL_GetError());
            return;
        }
        const int win_w = scarlett_env_int("SCARLETT_WIDTH", static_cast<int>(kWinW));
        const int win_h = scarlett_env_int("SCARLETT_HEIGHT", static_cast<int>(kWinH));
        const Uint32 win_flags = scarlett_sdl_window_flags();
        SDL_Window* win = SDL_CreateWindow(
            "Scarlett Native | Booting...",
            SDL_WINDOWPOS_CENTERED, SDL_WINDOWPOS_CENTERED,
            win_w, win_h,
            win_flags);
        if (!win) {
            std::fprintf(stderr, "[VK-WIN] SDL_CreateWindow failed: %s\n", SDL_GetError());
            return;
        }

        unsigned int ext_cnt = 0;
        SDL_Vulkan_GetInstanceExtensions(win, &ext_cnt, nullptr);
        std::vector<const char*> exts(ext_cnt);
        SDL_Vulkan_GetInstanceExtensions(win, &ext_cnt, exts.data());

        VkApplicationInfo app{};
        app.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO;
        app.pApplicationName = "scarlett-native";
        app.apiVersion = VK_API_VERSION_1_3;

        VkInstanceCreateInfo ici{};
        ici.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO;
        ici.pApplicationInfo = &app;
        ici.enabledExtensionCount = static_cast<uint32_t>(exts.size());
        ici.ppEnabledExtensionNames = exts.data();

        VkInstance vk_inst = VK_NULL_HANDLE;
        if (vkCreateInstance(&ici, nullptr, &vk_inst) != VK_SUCCESS) {
            std::fprintf(stderr, "[VK-WIN] vkCreateInstance failed\n");
            return;
        }

        VkSurfaceKHR surface = VK_NULL_HANDLE;
        if (!SDL_Vulkan_CreateSurface(win, vk_inst, &surface)) {
            std::fprintf(stderr, "[VK-WIN] SDL_Vulkan_CreateSurface failed: %s\n", SDL_GetError());
            return;
        }

        uint32_t pd_cnt = 0;
        vkEnumeratePhysicalDevices(vk_inst, &pd_cnt, nullptr);
        std::vector<VkPhysicalDevice> pds(pd_cnt);
        vkEnumeratePhysicalDevices(vk_inst, &pd_cnt, pds.data());

        VkPhysicalDevice phys = VK_NULL_HANDLE;
        uint32_t qfam = UINT32_MAX;
        std::string gpu_name = "Unknown GPU";

        for (int pass = 0; pass < 2 && phys == VK_NULL_HANDLE; ++pass) {
            for (auto pd : pds) {
                VkPhysicalDeviceProperties props{};
                vkGetPhysicalDeviceProperties(pd, &props);
                if (pass == 0 && props.deviceType != VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU) continue;
                uint32_t qcnt = 0;
                vkGetPhysicalDeviceQueueFamilyProperties(pd, &qcnt, nullptr);
                std::vector<VkQueueFamilyProperties> qps(qcnt);
                vkGetPhysicalDeviceQueueFamilyProperties(pd, &qcnt, qps.data());
                for (uint32_t i = 0; i < qcnt; ++i) {
                    VkBool32 psup = VK_FALSE;
                    vkGetPhysicalDeviceSurfaceSupportKHR(pd, i, surface, &psup);
                    if ((qps[i].queueFlags & VK_QUEUE_GRAPHICS_BIT) && psup) {
                        phys = pd;
                        qfam = i;
                        gpu_name = props.deviceName;
                        break;
                    }
                }
                if (phys != VK_NULL_HANDLE) break;
            }
        }
        if (phys == VK_NULL_HANDLE) {
            std::fprintf(stderr, "[VK-WIN] No Vulkan graphics+present GPU found\n");
            return;
        }
        std::fprintf(stderr, "[VK-WIN] Live Vulkan window opened on: %s (qfam=%u)\n", gpu_name.c_str(), qfam);
        std::fflush(stderr);

        float prio = 1.0f;
        VkDeviceQueueCreateInfo qci{};
        qci.sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO;
        qci.queueFamilyIndex = qfam;
        qci.queueCount = 1;
        qci.pQueuePriorities = &prio;

        std::vector<const char*> dev_exts = { VK_KHR_SWAPCHAIN_EXTENSION_NAME };
        bool has_mesh_shader_ext = false;
        {
            uint32_t ec = 0;
            vkEnumerateDeviceExtensionProperties(phys, nullptr, &ec, nullptr);
            std::vector<VkExtensionProperties> ep(ec);
            vkEnumerateDeviceExtensionProperties(phys, nullptr, &ec, ep.data());
            for (const auto& e : ep) {
                if (std::strcmp(e.extensionName, VK_EXT_EXTERNAL_MEMORY_HOST_EXTENSION_NAME) == 0)
                    dev_exts.push_back(VK_EXT_EXTERNAL_MEMORY_HOST_EXTENSION_NAME);
                else if (std::strcmp(e.extensionName, VK_EXT_MESH_SHADER_EXTENSION_NAME) == 0) {
                    dev_exts.push_back(VK_EXT_MESH_SHADER_EXTENSION_NAME);
                    has_mesh_shader_ext = true;
                }
            }
        }
        VkPhysicalDeviceMeshShaderFeaturesEXT feat_mesh{};
        feat_mesh.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_MESH_SHADER_FEATURES_EXT;
        feat_mesh.meshShader = VK_TRUE;
        feat_mesh.taskShader = VK_TRUE;
        VkPhysicalDeviceVulkan12Features feat12{};
        feat12.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_2_FEATURES;
        feat12.pNext = has_mesh_shader_ext ? static_cast<void*>(&feat_mesh) : nullptr;
        feat12.bufferDeviceAddress = VK_TRUE;
        if (has_mesh_shader_ext) {
            std::fprintf(stderr, "[VK-MESH] VK_EXT_mesh_shader enabled on device\n");
            std::fflush(stderr);
        }
        VkPhysicalDeviceFeatures2 feat2{};
        feat2.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_FEATURES_2;
        feat2.pNext = &feat12;
        feat2.features.shaderInt64 = VK_TRUE;

        VkDeviceCreateInfo dci{};
        VkPhysicalDeviceFeatures s39_feats{}; s39_feats.vertexPipelineStoresAndAtomics = VK_TRUE;
        if (!dci.pEnabledFeatures) dci.pEnabledFeatures = &s39_feats;

        dci.sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO;
        dci.pNext = &feat2;
        dci.queueCreateInfoCount = 1;
        dci.pQueueCreateInfos = &qci;
        dci.enabledExtensionCount = static_cast<uint32_t>(dev_exts.size());
        dci.ppEnabledExtensionNames = dev_exts.data();

        VkDevice dev = VK_NULL_HANDLE;
        if (vkCreateDevice(phys, &dci, nullptr, &dev) != VK_SUCCESS) {
            std::fprintf(stderr, "[VK-WIN] vkCreateDevice failed\n");
            return;
        }
        VkQueue queue = VK_NULL_HANDLE;
        vkGetDeviceQueue(dev, qfam, 0, &queue);

        VkSurfaceCapabilitiesKHR caps{};
        vkGetPhysicalDeviceSurfaceCapabilitiesKHR(phys, surface, &caps);
        uint32_t fmt_cnt = 0;
        vkGetPhysicalDeviceSurfaceFormatsKHR(phys, surface, &fmt_cnt, nullptr);
        std::vector<VkSurfaceFormatKHR> fmts(fmt_cnt);
        vkGetPhysicalDeviceSurfaceFormatsKHR(phys, surface, &fmt_cnt, fmts.data());

        VkSurfaceFormatKHR chosen = fmts[0];
        for (const auto& f : fmts) {
            if (f.format == VK_FORMAT_B8G8R8A8_UNORM || f.format == VK_FORMAT_R8G8B8A8_UNORM) {
                chosen = f;
                break;
            }
        }
        bool is_bgra = (chosen.format == VK_FORMAT_B8G8R8A8_UNORM || chosen.format == VK_FORMAT_B8G8R8A8_SRGB);

        VkExtent2D extent = (caps.currentExtent.width != UINT32_MAX) ? caps.currentExtent : VkExtent2D{kWinW, kWinH};
        uint32_t img_cnt = std::max(2u, caps.minImageCount);
        if (caps.maxImageCount > 0 && img_cnt > caps.maxImageCount) img_cnt = caps.maxImageCount;

        VkSwapchainCreateInfoKHR sci{};
        sci.sType = VK_STRUCTURE_TYPE_SWAPCHAIN_CREATE_INFO_KHR;
        sci.surface = surface;
        sci.minImageCount = img_cnt;
        sci.imageFormat = chosen.format;
        sci.imageColorSpace = chosen.colorSpace;
        sci.imageExtent = extent;
        sci.imageArrayLayers = 1;
        sci.imageUsage = VK_IMAGE_USAGE_TRANSFER_DST_BIT | VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT;
        sci.imageSharingMode = VK_SHARING_MODE_EXCLUSIVE;
        sci.preTransform = caps.currentTransform;
        sci.compositeAlpha = VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR;
        sci.presentMode = VK_PRESENT_MODE_FIFO_KHR;
        sci.clipped = VK_TRUE;

        VkSwapchainKHR swapchain = VK_NULL_HANDLE;
        if (vkCreateSwapchainKHR(dev, &sci, nullptr, &swapchain) != VK_SUCCESS) {
            std::fprintf(stderr, "[VK-WIN] vkCreateSwapchainKHR failed\n");
            return;
        }

        uint32_t sc_cnt = 0;
        vkGetSwapchainImagesKHR(dev, swapchain, &sc_cnt, nullptr);
        std::vector<VkImage> sc_imgs(sc_cnt);
        vkGetSwapchainImagesKHR(dev, swapchain, &sc_cnt, sc_imgs.data());

        // --- Stage 52: Real Vulkan 2-Pass Graphics Pipeline (Offscreen RT -> Swapchain Composite) ---
        auto make_shader = [&](const uint32_t* code, size_t bytes) -> VkShaderModule {
            VkShaderModuleCreateInfo smci{};
            smci.sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO;
            smci.codeSize = bytes;
            smci.pCode = code;
            VkShaderModule sm = VK_NULL_HANDLE;
            vkCreateShaderModule(dev, &smci, nullptr, &sm);
            return sm;
        };

        // 1. Offscreen intermediate RT (mirrors 0x2c5cc40000 scaled to window extent)
        VkImage off_img = VK_NULL_HANDLE;
        VkDeviceMemory off_mem = VK_NULL_HANDLE;
        VkImageView off_view = VK_NULL_HANDLE;
        {
            VkImageCreateInfo ici{};
            ici.sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO;
            ici.imageType = VK_IMAGE_TYPE_2D;
            ici.format = VK_FORMAT_R8G8B8A8_UNORM;
            ici.extent = {extent.width, extent.height, 1};
            ici.mipLevels = 1;
            ici.arrayLayers = 1;
            ici.samples = VK_SAMPLE_COUNT_1_BIT;
            ici.tiling = VK_IMAGE_TILING_OPTIMAL;
            ici.usage = VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT | VK_IMAGE_USAGE_SAMPLED_BIT;
            ici.sharingMode = VK_SHARING_MODE_EXCLUSIVE;
            ici.initialLayout = VK_IMAGE_LAYOUT_UNDEFINED;
            vkCreateImage(dev, &ici, nullptr, &off_img);

            VkMemoryRequirements mr{};
            vkGetImageMemoryRequirements(dev, off_img, &mr);
            VkMemoryAllocateInfo mai{VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, nullptr, mr.size,
                find_mem_type(phys, mr.memoryTypeBits, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT)};
            vkAllocateMemory(dev, &mai, nullptr, &off_mem);
            vkBindImageMemory(dev, off_img, off_mem, 0);

            VkImageViewCreateInfo ivci{};
            ivci.sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO;
            ivci.image = off_img;
            ivci.viewType = VK_IMAGE_VIEW_TYPE_2D;
            ivci.format = VK_FORMAT_R8G8B8A8_UNORM;
            ivci.subresourceRange = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1};
            vkCreateImageView(dev, &ivci, nullptr, &off_view);
        }

        VkSampler off_sampler = VK_NULL_HANDLE;
        {
            VkSamplerCreateInfo smi{};
            smi.sType = VK_STRUCTURE_TYPE_SAMPLER_CREATE_INFO;
            smi.magFilter = VK_FILTER_LINEAR;
            smi.minFilter = VK_FILTER_LINEAR;
            smi.addressModeU = VK_SAMPLER_ADDRESS_MODE_CLAMP_TO_EDGE;
            smi.addressModeV = VK_SAMPLER_ADDRESS_MODE_CLAMP_TO_EDGE;
            smi.addressModeW = VK_SAMPLER_ADDRESS_MODE_CLAMP_TO_EDGE;
            vkCreateSampler(dev, &smi, nullptr, &off_sampler);
        }

        // 2. RenderPass 1 (Offscreen RT -> SHADER_READ_ONLY_OPTIMAL)
        VkRenderPass rp_off = VK_NULL_HANDLE;
        {
            VkAttachmentDescription att{};
            att.format = VK_FORMAT_R8G8B8A8_UNORM;
            att.samples = VK_SAMPLE_COUNT_1_BIT;
            att.loadOp = VK_ATTACHMENT_LOAD_OP_CLEAR;
            att.storeOp = VK_ATTACHMENT_STORE_OP_STORE;
            att.stencilLoadOp = VK_ATTACHMENT_LOAD_OP_DONT_CARE;
            att.stencilStoreOp = VK_ATTACHMENT_STORE_OP_DONT_CARE;
            att.initialLayout = VK_IMAGE_LAYOUT_UNDEFINED;
            att.finalLayout = VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL;

            VkAttachmentReference ref{0, VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL};
            VkSubpassDescription sp{};
            sp.pipelineBindPoint = VK_PIPELINE_BIND_POINT_GRAPHICS;
            sp.colorAttachmentCount = 1;
            sp.pColorAttachments = &ref;

            VkSubpassDependency dep{};
            dep.srcSubpass = 0;
            dep.dstSubpass = VK_SUBPASS_EXTERNAL;
            dep.srcStageMask = VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT;
            dep.dstStageMask = VK_PIPELINE_STAGE_FRAGMENT_SHADER_BIT;
            dep.srcAccessMask = VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT;
            dep.dstAccessMask = VK_ACCESS_SHADER_READ_BIT;

            VkRenderPassCreateInfo rpci{VK_STRUCTURE_TYPE_RENDER_PASS_CREATE_INFO, nullptr, 0, 1, &att, 1, &sp, 1, &dep};
            vkCreateRenderPass(dev, &rpci, nullptr, &rp_off);
        }

        // 3. RenderPass 2 (Swapchain + D32_SFLOAT Reverse-Z Depth -> PRESENT_SRC_KHR)
        VkImage depth_img = VK_NULL_HANDLE;
        VkDeviceMemory depth_mem = VK_NULL_HANDLE;
        VkImageView depth_view = VK_NULL_HANDLE;
        {
            VkImageCreateInfo dici{VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO, nullptr, 0, VK_IMAGE_TYPE_2D,
                VK_FORMAT_D32_SFLOAT, {extent.width, extent.height, 1}, 1, 1, VK_SAMPLE_COUNT_1_BIT,
                VK_IMAGE_TILING_OPTIMAL, VK_IMAGE_USAGE_DEPTH_STENCIL_ATTACHMENT_BIT,
                VK_SHARING_MODE_EXCLUSIVE, 0, nullptr, VK_IMAGE_LAYOUT_UNDEFINED};
            vkCreateImage(dev, &dici, nullptr, &depth_img);
            VkMemoryRequirements dmr{};
            vkGetImageMemoryRequirements(dev, depth_img, &dmr);
            VkPhysicalDeviceMemoryProperties dmp{};
            vkGetPhysicalDeviceMemoryProperties(phys, &dmp);
            uint32_t dmt = 0;
            for (uint32_t k = 0; k < dmp.memoryTypeCount; ++k) {
                if ((dmr.memoryTypeBits & (1u << k)) &&
                    (dmp.memoryTypes[k].propertyFlags & VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT)) { dmt = k; break; }
            }
            VkMemoryAllocateInfo dmai{VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, nullptr, dmr.size, dmt};
            vkAllocateMemory(dev, &dmai, nullptr, &depth_mem);
            vkBindImageMemory(dev, depth_img, depth_mem, 0);
            VkImageViewCreateInfo dvci{VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO, nullptr, 0, depth_img,
                VK_IMAGE_VIEW_TYPE_2D, VK_FORMAT_D32_SFLOAT, {}, {VK_IMAGE_ASPECT_DEPTH_BIT, 0, 1, 0, 1}};
            vkCreateImageView(dev, &dvci, nullptr, &depth_view);
        }
        VkRenderPass rp_sc = VK_NULL_HANDLE;
        {
            VkAttachmentDescription atts[2]{};
            atts[0].format = chosen.format;
            atts[0].samples = VK_SAMPLE_COUNT_1_BIT;
            atts[0].loadOp = VK_ATTACHMENT_LOAD_OP_CLEAR;
            atts[0].storeOp = VK_ATTACHMENT_STORE_OP_STORE;
            atts[0].stencilLoadOp = VK_ATTACHMENT_LOAD_OP_DONT_CARE;
            atts[0].stencilStoreOp = VK_ATTACHMENT_STORE_OP_DONT_CARE;
            atts[0].initialLayout = VK_IMAGE_LAYOUT_UNDEFINED;
            atts[0].finalLayout = VK_IMAGE_LAYOUT_PRESENT_SRC_KHR;

            atts[1].format = VK_FORMAT_D32_SFLOAT;
            atts[1].samples = VK_SAMPLE_COUNT_1_BIT;
            atts[1].loadOp = VK_ATTACHMENT_LOAD_OP_CLEAR;
            atts[1].storeOp = VK_ATTACHMENT_STORE_OP_DONT_CARE;
            atts[1].stencilLoadOp = VK_ATTACHMENT_LOAD_OP_DONT_CARE;
            atts[1].stencilStoreOp = VK_ATTACHMENT_STORE_OP_DONT_CARE;
            atts[1].initialLayout = VK_IMAGE_LAYOUT_UNDEFINED;
            atts[1].finalLayout = VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL;

            VkAttachmentReference ref{0, VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL};
            VkAttachmentReference dref{1, VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL};
            VkSubpassDescription sp{};
            sp.pipelineBindPoint = VK_PIPELINE_BIND_POINT_GRAPHICS;
            sp.colorAttachmentCount = 1;
            sp.pColorAttachments = &ref;
            sp.pDepthStencilAttachment = &dref;

            VkRenderPassCreateInfo rpci{VK_STRUCTURE_TYPE_RENDER_PASS_CREATE_INFO, nullptr, 0, 2, atts, 1, &sp, 0, nullptr};
            vkCreateRenderPass(dev, &rpci, nullptr, &rp_sc);
        }

        // 4. Framebuffers
        VkFramebuffer fb_off = VK_NULL_HANDLE;
        {
            VkFramebufferCreateInfo fbci{VK_STRUCTURE_TYPE_FRAMEBUFFER_CREATE_INFO, nullptr, 0, rp_off, 1, &off_view, extent.width, extent.height, 1};
            vkCreateFramebuffer(dev, &fbci, nullptr, &fb_off);
        }
        std::vector<VkImageView> sc_views(sc_cnt);
        std::vector<VkFramebuffer> sc_fbs(sc_cnt);
        for (uint32_t i = 0; i < sc_cnt; ++i) {
            VkImageViewCreateInfo ivci{};
            ivci.sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO;
            ivci.image = sc_imgs[i];
            ivci.viewType = VK_IMAGE_VIEW_TYPE_2D;
            ivci.format = chosen.format;
            ivci.subresourceRange = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1};
            vkCreateImageView(dev, &ivci, nullptr, &sc_views[i]);
            VkImageView fb_atts[2] = {sc_views[i], depth_view};
            VkFramebufferCreateInfo fbci{VK_STRUCTURE_TYPE_FRAMEBUFFER_CREATE_INFO, nullptr, 0, rp_sc, 2, fb_atts, extent.width, extent.height, 1};
            vkCreateFramebuffer(dev, &fbci, nullptr, &sc_fbs[i]);
        }

        // 5. Descriptor set for Pass 3 (sampling offscreen RT)
        VkDescriptorSetLayout dsl_comp = VK_NULL_HANDLE;
        VkDescriptorPool dpool = VK_NULL_HANDLE;
        VkDescriptorSet dset_comp = VK_NULL_HANDLE;
        {
            VkDescriptorSetLayoutBinding b{0, VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER, 1, VK_SHADER_STAGE_FRAGMENT_BIT, nullptr};
            VkDescriptorSetLayoutCreateInfo dlci{VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO, nullptr, 0, 1, &b};
            vkCreateDescriptorSetLayout(dev, &dlci, nullptr, &dsl_comp);

            VkDescriptorPoolSize ps{VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER, 5};
            VkDescriptorPoolCreateInfo dpci{VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO, nullptr, 0, 3, 1, &ps};
            vkCreateDescriptorPool(dev, &dpci, nullptr, &dpool);

            VkDescriptorSetAllocateInfo dsai{VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO, nullptr, dpool, 1, &dsl_comp};
            vkAllocateDescriptorSets(dev, &dsai, &dset_comp);

            VkDescriptorImageInfo dii{off_sampler, off_view, VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL};
            VkWriteDescriptorSet wds{VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET, nullptr, dset_comp, 0, 0, 1,
                VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER, &dii, nullptr, nullptr};
            vkUpdateDescriptorSets(dev, 1, &wds, 0, nullptr);
        }

        // 5b. Stage 76: 2048x2048 R8_UNORM font atlas image + staging buffer + descriptor set
        VkImage font_img = VK_NULL_HANDLE;
        VkDeviceMemory font_mem = VK_NULL_HANDLE;
        VkImageView font_view = VK_NULL_HANDLE;
        VkDescriptorSet dset_font = VK_NULL_HANDLE;
        VkBuffer font_stg_buf = VK_NULL_HANDLE;
        VkDeviceMemory font_stg_mem = VK_NULL_HANDLE;
        uint8_t* font_stg_ptr = nullptr;
        {
            VkImageCreateInfo ici{VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO, nullptr, 0, VK_IMAGE_TYPE_2D,
                VK_FORMAT_R8_UNORM, {2048, 2048, 1}, 1, 1, VK_SAMPLE_COUNT_1_BIT,
                VK_IMAGE_TILING_OPTIMAL, VK_IMAGE_USAGE_TRANSFER_DST_BIT | VK_IMAGE_USAGE_SAMPLED_BIT,
                VK_SHARING_MODE_EXCLUSIVE, 0, nullptr, VK_IMAGE_LAYOUT_UNDEFINED};
            vkCreateImage(dev, &ici, nullptr, &font_img);
            VkMemoryRequirements mr{};
            vkGetImageMemoryRequirements(dev, font_img, &mr);
            VkMemoryAllocateInfo mai{VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, nullptr, mr.size,
                find_mem_type(phys, mr.memoryTypeBits, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT)};
            vkAllocateMemory(dev, &mai, nullptr, &font_mem);
            vkBindImageMemory(dev, font_img, font_mem, 0);

            VkImageViewCreateInfo vci{VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO, nullptr, 0, font_img,
                VK_IMAGE_VIEW_TYPE_2D, VK_FORMAT_R8_UNORM, {}, {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1}};
            vkCreateImageView(dev, &vci, nullptr, &font_view);

            VkDescriptorSetAllocateInfo dsai{VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO, nullptr, dpool, 1, &dsl_comp};
            vkAllocateDescriptorSets(dev, &dsai, &dset_font);
            VkDescriptorImageInfo dii{off_sampler, font_view, VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL};
            VkWriteDescriptorSet wds{VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET, nullptr, dset_font, 0, 0, 1,
                VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER, &dii, nullptr, nullptr};
            vkUpdateDescriptorSets(dev, 1, &wds, 0, nullptr);

            VkBufferCreateInfo bci{VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO, nullptr, 0, 2048ULL * 2048ULL,
                VK_BUFFER_USAGE_TRANSFER_SRC_BIT, VK_SHARING_MODE_EXCLUSIVE, 0, nullptr};
            vkCreateBuffer(dev, &bci, nullptr, &font_stg_buf);
            VkMemoryRequirements bmr{};
            vkGetBufferMemoryRequirements(dev, font_stg_buf, &bmr);
            VkMemoryAllocateInfo bmai{VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, nullptr, bmr.size,
                find_mem_type(phys, bmr.memoryTypeBits, VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT)};
            vkAllocateMemory(dev, &bmai, nullptr, &font_stg_mem);
            vkBindBufferMemory(dev, font_stg_buf, font_stg_mem, 0);
            vkMapMemory(dev, font_stg_mem, 0, 2048ULL * 2048ULL, 0, reinterpret_cast<void**>(&font_stg_ptr));
        }

        // 5c. Stage 78: 4K Bink Y (3840x2160) + cR/cB (1920x1080) R8_UNORM images + staging buffer
        VkDescriptorSetLayout dsl_bink = VK_NULL_HANDLE;
        VkPipelineLayout pl_bink = VK_NULL_HANDLE;
        VkDescriptorSet dset_bink = VK_NULL_HANDLE;
        VkImage bink_imgs[3] = {};
        VkDeviceMemory bink_mems[3] = {};
        VkImageView bink_views[3] = {};
        VkBuffer bink_stg_buf = VK_NULL_HANDLE;
        VkDeviceMemory bink_stg_mem = VK_NULL_HANDLE;
        uint8_t* bink_stg_ptr = nullptr;
        constexpr VkDeviceSize kBinkYBytes = 3840ULL * 2160ULL;
        constexpr VkDeviceSize kBinkCBytes = 1920ULL * 1080ULL;
        constexpr VkDeviceSize kBinkTotalBytes = kBinkYBytes + kBinkCBytes * 2ULL;
        {
            VkDescriptorSetLayoutBinding bb[3] = {
                {0, VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER, 1, VK_SHADER_STAGE_FRAGMENT_BIT, nullptr},
                {1, VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER, 1, VK_SHADER_STAGE_FRAGMENT_BIT, nullptr},
                {2, VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER, 1, VK_SHADER_STAGE_FRAGMENT_BIT, nullptr},
            };
            VkDescriptorSetLayoutCreateInfo dlci{VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO, nullptr, 0, 3, bb};
            vkCreateDescriptorSetLayout(dev, &dlci, nullptr, &dsl_bink);
            VkPipelineLayoutCreateInfo lci{VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO, nullptr, 0, 1, &dsl_bink, 0, nullptr};
            vkCreatePipelineLayout(dev, &lci, nullptr, &pl_bink);

            uint32_t bw[3] = {3840, 1920, 1920};
            uint32_t bh[3] = {2160, 1080, 1080};
            VkDescriptorImageInfo dii[3]{};
            for (int i = 0; i < 3; ++i) {
                VkImageCreateInfo ici{VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO, nullptr, 0, VK_IMAGE_TYPE_2D,
                    VK_FORMAT_R8_UNORM, {bw[i], bh[i], 1}, 1, 1, VK_SAMPLE_COUNT_1_BIT,
                    VK_IMAGE_TILING_OPTIMAL, VK_IMAGE_USAGE_TRANSFER_DST_BIT | VK_IMAGE_USAGE_SAMPLED_BIT,
                    VK_SHARING_MODE_EXCLUSIVE, 0, nullptr, VK_IMAGE_LAYOUT_UNDEFINED};
                vkCreateImage(dev, &ici, nullptr, &bink_imgs[i]);
                VkMemoryRequirements mr{};
                vkGetImageMemoryRequirements(dev, bink_imgs[i], &mr);
                VkMemoryAllocateInfo mai{VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, nullptr, mr.size,
                    find_mem_type(phys, mr.memoryTypeBits, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT)};
                vkAllocateMemory(dev, &mai, nullptr, &bink_mems[i]);
                vkBindImageMemory(dev, bink_imgs[i], bink_mems[i], 0);
                VkImageViewCreateInfo vci{VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO, nullptr, 0, bink_imgs[i],
                    VK_IMAGE_VIEW_TYPE_2D, VK_FORMAT_R8_UNORM, {}, {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1}};
                vkCreateImageView(dev, &vci, nullptr, &bink_views[i]);
                dii[i] = {off_sampler, bink_views[i], VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL};
            }
            VkDescriptorSetAllocateInfo dsai{VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO, nullptr, dpool, 1, &dsl_bink};
            vkAllocateDescriptorSets(dev, &dsai, &dset_bink);
            VkWriteDescriptorSet wds[3]{};
            for (int i = 0; i < 3; ++i) {
                wds[i] = {VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET, nullptr, dset_bink, static_cast<uint32_t>(i), 0, 1,
                    VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER, &dii[i], nullptr, nullptr};
            }
            vkUpdateDescriptorSets(dev, 3, wds, 0, nullptr);

            VkBufferCreateInfo bci{VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO, nullptr, 0, kBinkTotalBytes,
                VK_BUFFER_USAGE_TRANSFER_SRC_BIT, VK_SHARING_MODE_EXCLUSIVE, 0, nullptr};
            vkCreateBuffer(dev, &bci, nullptr, &bink_stg_buf);
            VkMemoryRequirements bmr{};
            vkGetBufferMemoryRequirements(dev, bink_stg_buf, &bmr);
            VkMemoryAllocateInfo bmai{VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, nullptr, bmr.size,
                find_mem_type(phys, bmr.memoryTypeBits, VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT)};
            vkAllocateMemory(dev, &bmai, nullptr, &bink_stg_mem);
            vkBindBufferMemory(dev, bink_stg_buf, bink_stg_mem, 0);
            vkMapMemory(dev, bink_stg_mem, 0, kBinkTotalBytes, 0, reinterpret_cast<void**>(&bink_stg_ptr));
        }

        // 6. Pipeline layouts & Graphics pipelines
        VkPipelineLayout pl_color = VK_NULL_HANDLE, pl_comp = VK_NULL_HANDLE;
        VkPipeline pipe_color = VK_NULL_HANDLE, pipe_comp = VK_NULL_HANDLE, pipe_ui = VK_NULL_HANDLE, pipe_ui_text = VK_NULL_HANDLE, pipe_bink_yuv = VK_NULL_HANDLE;
        {
            VkPushConstantRange pcr_col{VK_SHADER_STAGE_FRAGMENT_BIT, 0, 16};
            VkPipelineLayoutCreateInfo lci1{VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO, nullptr, 0, 0, nullptr, 1, &pcr_col};
            vkCreatePipelineLayout(dev, &lci1, nullptr, &pl_color);

            VkPushConstantRange pcr_cmp{VK_SHADER_STAGE_VERTEX_BIT, 0, 128};
            VkPipelineLayoutCreateInfo lci2{VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO, nullptr, 0, 1, &dsl_comp, 1, &pcr_cmp};
            vkCreatePipelineLayout(dev, &lci2, nullptr, &pl_comp);

            VkVertexInputBindingDescription vbind{0, sizeof(ScarlettDrawVertex), VK_VERTEX_INPUT_RATE_VERTEX};
            VkVertexInputAttributeDescription vattr[3] = {
                {0, 0, VK_FORMAT_R32G32B32_SFLOAT,    0},
                {1, 0, VK_FORMAT_R32G32B32A32_SFLOAT, 12},
                {2, 0, VK_FORMAT_R32G32_SFLOAT,       28},
            };
            VkPipelineVertexInputStateCreateInfo vi{VK_STRUCTURE_TYPE_PIPELINE_VERTEX_INPUT_STATE_CREATE_INFO, nullptr, 0, 1, &vbind, 3, vattr};
            VkPipelineInputAssemblyStateCreateInfo ia{VK_STRUCTURE_TYPE_PIPELINE_INPUT_ASSEMBLY_STATE_CREATE_INFO, nullptr, 0, VK_PRIMITIVE_TOPOLOGY_TRIANGLE_LIST, VK_FALSE};
            VkViewport vp{0.f, 0.f, static_cast<float>(extent.width), static_cast<float>(extent.height), 0.f, 1.f};
            VkRect2D sc{{0, 0}, extent};
            VkPipelineViewportStateCreateInfo vps{VK_STRUCTURE_TYPE_PIPELINE_VIEWPORT_STATE_CREATE_INFO, nullptr, 0, 1, &vp, 1, &sc};
            VkPipelineRasterizationStateCreateInfo rs{VK_STRUCTURE_TYPE_PIPELINE_RASTERIZATION_STATE_CREATE_INFO, nullptr, 0, VK_FALSE, VK_FALSE, VK_POLYGON_MODE_FILL, VK_CULL_MODE_NONE, VK_FRONT_FACE_CLOCKWISE, VK_FALSE, 0, 0, 0, 1.f};
            VkPipelineMultisampleStateCreateInfo ms{VK_STRUCTURE_TYPE_PIPELINE_MULTISAMPLE_STATE_CREATE_INFO, nullptr, 0, VK_SAMPLE_COUNT_1_BIT, VK_FALSE, 1.f, nullptr, VK_FALSE, VK_FALSE};

            VkPipelineColorBlendAttachmentState ba_blend{};
            ba_blend.blendEnable = VK_TRUE;
            ba_blend.srcColorBlendFactor = VK_BLEND_FACTOR_SRC_ALPHA;
            ba_blend.dstColorBlendFactor = VK_BLEND_FACTOR_ONE_MINUS_SRC_ALPHA;
            ba_blend.colorBlendOp = VK_BLEND_OP_ADD;
            ba_blend.srcAlphaBlendFactor = VK_BLEND_FACTOR_ONE;
            ba_blend.dstAlphaBlendFactor = VK_BLEND_FACTOR_ONE_MINUS_SRC_ALPHA;
            ba_blend.alphaBlendOp = VK_BLEND_OP_ADD;
            ba_blend.colorWriteMask = 0xF;
            VkPipelineColorBlendStateCreateInfo cb_blend{VK_STRUCTURE_TYPE_PIPELINE_COLOR_BLEND_STATE_CREATE_INFO, nullptr, 0, VK_FALSE, VK_LOGIC_OP_COPY, 1, &ba_blend, {0,0,0,0}};

            VkPipelineColorBlendAttachmentState ba_opaque{};
            ba_opaque.blendEnable = VK_FALSE;
            ba_opaque.colorWriteMask = 0xF;
            VkPipelineColorBlendStateCreateInfo cb_opaque{VK_STRUCTURE_TYPE_PIPELINE_COLOR_BLEND_STATE_CREATE_INFO, nullptr, 0, VK_FALSE, VK_LOGIC_OP_COPY, 1, &ba_opaque, {0,0,0,0}};

            VkShaderModule vs1 = make_shader(kSpvPassColorVert, sizeof(kSpvPassColorVert));
            VkShaderModule ps1 = make_shader(kSpvPassColorFrag, sizeof(kSpvPassColorFrag));
            VkPipelineShaderStageCreateInfo st1[2] = {
                {VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO, nullptr, 0, VK_SHADER_STAGE_VERTEX_BIT, vs1, "main", nullptr},
                {VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO, nullptr, 0, VK_SHADER_STAGE_FRAGMENT_BIT, ps1, "main", nullptr},
            };
            VkGraphicsPipelineCreateInfo gp1{};
            gp1.sType = VK_STRUCTURE_TYPE_GRAPHICS_PIPELINE_CREATE_INFO;
            gp1.stageCount = 2; gp1.pStages = st1;
            gp1.pVertexInputState = &vi; gp1.pInputAssemblyState = &ia;
            gp1.pViewportState = &vps; gp1.pRasterizationState = &rs;
            gp1.pMultisampleState = &ms; gp1.pColorBlendState = &cb_blend;
            gp1.layout = pl_color; gp1.renderPass = rp_off; gp1.subpass = 0;
            VkResult r1 = vkCreateGraphicsPipelines(dev, VK_NULL_HANDLE, 1, &gp1, nullptr, &pipe_color);

            VkShaderModule vs2 = make_shader(kSpvPassCompVert, sizeof(kSpvPassCompVert));
            VkShaderModule ps2 = make_shader(kSpvPassCompFrag, sizeof(kSpvPassCompFrag));
            VkPipelineShaderStageCreateInfo st2[2] = {
                {VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO, nullptr, 0, VK_SHADER_STAGE_VERTEX_BIT, vs2, "main", nullptr},
                {VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO, nullptr, 0, VK_SHADER_STAGE_FRAGMENT_BIT, ps2, "main", nullptr},
            };
            VkGraphicsPipelineCreateInfo gp2 = gp1;
            gp2.pStages = st2; gp2.pColorBlendState = &cb_opaque;
            VkPipelineDepthStencilStateCreateInfo dss_off{
                VK_STRUCTURE_TYPE_PIPELINE_DEPTH_STENCIL_STATE_CREATE_INFO, nullptr, 0,
                VK_FALSE, VK_FALSE, VK_COMPARE_OP_ALWAYS, VK_FALSE, VK_FALSE, {}, {}, 0.0f, 1.0f};
            gp2.layout = pl_comp; gp2.renderPass = rp_sc; gp2.pDepthStencilState = &dss_off;
            VkResult r2 = vkCreateGraphicsPipelines(dev, VK_NULL_HANDLE, 1, &gp2, nullptr, &pipe_comp);
            VkGraphicsPipelineCreateInfo gp_ui = gp1;
            gp_ui.pColorBlendState = &cb_blend;
            gp_ui.renderPass = rp_sc; gp_ui.pDepthStencilState = &dss_off;
            VkResult r3 = vkCreateGraphicsPipelines(dev, VK_NULL_HANDLE, 1, &gp_ui, nullptr, &pipe_ui);
            (void)r3;
            VkShaderModule vs_txt = make_shader(kSpvUiTextVert, sizeof(kSpvUiTextVert));
            VkShaderModule ps_txt = make_shader(kSpvUiTextFrag, sizeof(kSpvUiTextFrag));
            VkPipelineShaderStageCreateInfo st_txt[2] = {
                {VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO, nullptr, 0, VK_SHADER_STAGE_VERTEX_BIT, vs_txt, "main", nullptr},
                {VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO, nullptr, 0, VK_SHADER_STAGE_FRAGMENT_BIT, ps_txt, "main", nullptr},
            };
            VkGraphicsPipelineCreateInfo gp_txt = gp1;
            gp_txt.pStages = st_txt;
            gp_txt.pColorBlendState = &cb_blend;
            gp_txt.layout = pl_comp;
            gp_txt.renderPass = rp_sc; gp_txt.pDepthStencilState = &dss_off;
            VkResult r4 = vkCreateGraphicsPipelines(dev, VK_NULL_HANDLE, 1, &gp_txt, nullptr, &pipe_ui_text);
            (void)r4;
            VkShaderModule vs_bk = make_shader(kSpvBinkYuvVert, sizeof(kSpvBinkYuvVert));
            VkShaderModule ps_bk = make_shader(kSpvBinkYuvFrag, sizeof(kSpvBinkYuvFrag));
            VkPipelineShaderStageCreateInfo st_bk[2] = {
                {VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO, nullptr, 0, VK_SHADER_STAGE_VERTEX_BIT, vs_bk, "main", nullptr},
                {VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO, nullptr, 0, VK_SHADER_STAGE_FRAGMENT_BIT, ps_bk, "main", nullptr},
            };
            VkPipelineVertexInputStateCreateInfo vi_empty{VK_STRUCTURE_TYPE_PIPELINE_VERTEX_INPUT_STATE_CREATE_INFO, nullptr, 0, 0, nullptr, 0, nullptr};
            VkGraphicsPipelineCreateInfo gp_bk = gp1;
            gp_bk.pStages = st_bk;
            gp_bk.pVertexInputState = &vi_empty;
            gp_bk.pColorBlendState = &cb_opaque;
            gp_bk.layout = pl_bink;
            gp_bk.renderPass = rp_sc; gp_bk.pDepthStencilState = &dss_off;
            VkResult r5 = vkCreateGraphicsPipelines(dev, VK_NULL_HANDLE, 1, &gp_bk, nullptr, &pipe_bink_yuv);
            std::fprintf(stderr, "[VK-BINK-PIPE] r5=%d pipe=%p dset=%p\n", static_cast<int>(r5), (void*)pipe_bink_yuv, (void*)dset_bink);
            std::fflush(stderr);

            std::fprintf(stderr, "[VK-PIPE] Graphics pipelines created: offscreen=%d composite=%d (%ux%u)\n",
                         static_cast<int>(r1), static_cast<int>(r2), extent.width, extent.height);
            std::fflush(stderr);
        }

        // 7. Dynamic mapped vertex buffer for per-frame draw calls
        VkBuffer vtx_buf = VK_NULL_HANDLE;
        VkDeviceMemory vtx_mem = VK_NULL_HANDLE;
        ScarlettDrawVertex* vtx_ptr = nullptr;
        {
            constexpr VkDeviceSize kVtxBytes = 64 * 1024;
            VkBufferCreateInfo bci{VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO, nullptr, 0, kVtxBytes, VK_BUFFER_USAGE_VERTEX_BUFFER_BIT, VK_SHARING_MODE_EXCLUSIVE, 0, nullptr};
            vkCreateBuffer(dev, &bci, nullptr, &vtx_buf);
            VkMemoryRequirements mr{};
            vkGetBufferMemoryRequirements(dev, vtx_buf, &mr);
            VkMemoryAllocateInfo mai{VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, nullptr, mr.size,
                find_mem_type(phys, mr.memoryTypeBits, VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT)};
            vkAllocateMemory(dev, &mai, nullptr, &vtx_mem);
            vkBindBufferMemory(dev, vtx_buf, vtx_mem, 0);
            vkMapMemory(dev, vtx_mem, 0, kVtxBytes, 0, reinterpret_cast<void**>(&vtx_ptr));
        }

        // 7b. Dynamic 16 MB mapped vertex buffer for DrawIndexedInstanced UI geometry
        VkBuffer ui_vtx_buf = VK_NULL_HANDLE;
        VkDeviceMemory ui_vtx_mem = VK_NULL_HANDLE;
        ScarlettDrawVertex* ui_vtx_ptr = nullptr;
        constexpr uint32_t kMaxUiGpuVerts = 360000;
        {
            constexpr VkDeviceSize kUiBytes = static_cast<VkDeviceSize>(kMaxUiGpuVerts) * sizeof(ScarlettDrawVertex);
            VkBufferCreateInfo bci{VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO, nullptr, 0, kUiBytes, VK_BUFFER_USAGE_VERTEX_BUFFER_BIT, VK_SHARING_MODE_EXCLUSIVE, 0, nullptr};
            vkCreateBuffer(dev, &bci, nullptr, &ui_vtx_buf);
            VkMemoryRequirements mr{};
            vkGetBufferMemoryRequirements(dev, ui_vtx_buf, &mr);
            VkMemoryAllocateInfo mai{VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, nullptr, mr.size,
                find_mem_type(phys, mr.memoryTypeBits, VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT)};
            vkAllocateMemory(dev, &mai, nullptr, &ui_vtx_mem);
            vkBindBufferMemory(dev, ui_vtx_buf, ui_vtx_mem, 0);
            vkMapMemory(dev, ui_vtx_mem, 0, kUiBytes, 0, reinterpret_cast<void**>(&ui_vtx_ptr));
        }
        VkBuffer ui_text_buf = VK_NULL_HANDLE;
        VkDeviceMemory ui_text_mem = VK_NULL_HANDLE;
        ScarlettDrawVertex* ui_text_ptr = nullptr;
        constexpr uint32_t kMaxUiTextGpuVerts = 65536;
        {
            constexpr VkDeviceSize kTxtBytes = static_cast<VkDeviceSize>(kMaxUiTextGpuVerts) * sizeof(ScarlettDrawVertex);
            VkBufferCreateInfo bci{VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO, nullptr, 0, kTxtBytes, VK_BUFFER_USAGE_VERTEX_BUFFER_BIT, VK_SHARING_MODE_EXCLUSIVE, 0, nullptr};
            vkCreateBuffer(dev, &bci, nullptr, &ui_text_buf);
            VkMemoryRequirements mr{};
            vkGetBufferMemoryRequirements(dev, ui_text_buf, &mr);
            VkMemoryAllocateInfo mai{VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, nullptr, mr.size,
                find_mem_type(phys, mr.memoryTypeBits, VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT)};
            vkAllocateMemory(dev, &mai, nullptr, &ui_text_mem);
            vkBindBufferMemory(dev, ui_text_buf, ui_text_mem, 0);
            vkMapMemory(dev, ui_text_mem, 0, kTxtBytes, 0, reinterpret_cast<void**>(&ui_text_ptr));
        }

        // Host-visible staging buffer for boot-screen fallback before first draws arrive
        VkDeviceSize buf_sz = static_cast<VkDeviceSize>(extent.width) * extent.height * 4ULL;
        VkBufferCreateInfo bci{};
        bci.sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO;
        bci.size = buf_sz;
        bci.usage = VK_BUFFER_USAGE_TRANSFER_SRC_BIT;
        bci.sharingMode = VK_SHARING_MODE_EXCLUSIVE;

        VkBuffer stg_buf = VK_NULL_HANDLE;
        vkCreateBuffer(dev, &bci, nullptr, &stg_buf);
        VkMemoryRequirements mreq{};
        vkGetBufferMemoryRequirements(dev, stg_buf, &mreq);
        VkMemoryAllocateInfo mai{};
        mai.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
        mai.allocationSize = mreq.size;
        mai.memoryTypeIndex = find_mem_type(phys, mreq.memoryTypeBits,
            VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT);
        VkDeviceMemory stg_mem = VK_NULL_HANDLE;
        vkAllocateMemory(dev, &mai, nullptr, &stg_mem);
        vkBindBufferMemory(dev, stg_buf, stg_mem, 0);
        uint32_t* stg_px = nullptr;
        vkMapMemory(dev, stg_mem, 0, buf_sz, 0, reinterpret_cast<void**>(&stg_px));

        VkCommandPoolCreateInfo cpci{};
        cpci.sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO;
        cpci.flags = VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT;
        cpci.queueFamilyIndex = qfam;
        VkCommandPool cmd_pool = VK_NULL_HANDLE;
        vkCreateCommandPool(dev, &cpci, nullptr, &cmd_pool);

        VkCommandBufferAllocateInfo cbai{};
        cbai.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO;
        cbai.commandPool = cmd_pool;
        cbai.level = VK_COMMAND_BUFFER_LEVEL_PRIMARY;
        cbai.commandBufferCount = 1;
        VkCommandBuffer cmd = VK_NULL_HANDLE;
        vkAllocateCommandBuffers(dev, &cbai, &cmd);

        VkSemaphoreCreateInfo semci{VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO, nullptr, 0};
        VkSemaphore img_avail = VK_NULL_HANDLE, render_done = VK_NULL_HANDLE;
        vkCreateSemaphore(dev, &semci, nullptr, &img_avail);
        vkCreateSemaphore(dev, &semci, nullptr, &render_done);

        VkFenceCreateInfo fci{VK_STRUCTURE_TYPE_FENCE_CREATE_INFO, nullptr, VK_FENCE_CREATE_SIGNALED_BIT};
        VkFence in_flight = VK_NULL_HANDLE;
        vkCreateFence(dev, &fci, nullptr, &in_flight);

        auto last_title = std::chrono::steady_clock::now();
        uint64_t ticks = 0;

        while (true) {
            SDL_Event ev;
            while (SDL_PollEvent(&ev)) {
                if (ev.type == SDL_QUIT ||
                    (ev.type == SDL_KEYDOWN && ev.key.keysym.sym == SDLK_ESCAPE)) {
                    std::fprintf(stderr, "[VK-WIN] Window closed by user.\n");
                    std::fflush(stderr);
                    _exit(0);
                }
                if ((ev.type == SDL_KEYDOWN || ev.type == SDL_KEYUP) && !ev.key.repeat) {
                    bool down = (ev.type == SDL_KEYDOWN);
                    uint32_t bit = 0;
                    uint8_t vk = 0;
                    switch (ev.key.keysym.sym) {
                        case SDLK_RETURN: case SDLK_SPACE: case SDLK_z: bit = 0x0004; vk = 0x0D; break; // A / Enter
                        case SDLK_BACKSPACE: case SDLK_x:               bit = 0x0008; vk = 0x08; break; // B
                        case SDLK_c:                                    bit = 0x0010; vk = 0x43; break; // X
                        case SDLK_v:                                    bit = 0x0020; vk = 0x56; break; // Y
                        case SDLK_TAB:                                  bit = 0x0001; vk = 0x09; break; // Menu
                        case SDLK_UP: case SDLK_w:                      bit = 0x0040; vk = 0x26; break; // DPadUp
                        case SDLK_DOWN: case SDLK_s:                    bit = 0x0080; vk = 0x28; break; // DPadDown
                        case SDLK_LEFT: case SDLK_a:                    bit = 0x0100; vk = 0x25; break; // DPadLeft
                        case SDLK_RIGHT: case SDLK_d:                   bit = 0x0200; vk = 0x27; break; // DPadRight
                        case SDLK_q:                                    bit = 0x0400; vk = 0x51; break; // LB
                        case SDLK_e:                                    bit = 0x0800; vk = 0x45; break; // RB
                        default: break;
                    }
                    if (bit) {
                        uint32_t cur = g_virtual_pad_buttons.load(std::memory_order_relaxed);
                        uint32_t nxt = down ? (cur | bit) : (cur & ~bit);
                        if (nxt != cur) {
                            g_virtual_pad_buttons.store(nxt, std::memory_order_release);
                            g_virtual_kbd_vk.store(down ? vk : 0, std::memory_order_release);
                            uint64_t seq = g_virtual_pad_seq.fetch_add(1, std::memory_order_acq_rel) + 1;
                            std::fprintf(stderr, "[INPUT-PAD] %s buttons=0x%04x seq=%lu\n",
                                         down ? "DOWN" : "UP  ", nxt, static_cast<unsigned long>(seq));
                            std::fflush(stderr);
                        }
                    }
                }
            }

            uint64_t frame = cur_frame_.load(std::memory_order_relaxed);
            bool use_vk_graph = has_vk_draws_.load(std::memory_order_acquire) && pipe_color && pipe_comp;
            auto now = std::chrono::steady_clock::now();
            if (std::chrono::duration_cast<std::chrono::milliseconds>(now - last_title).count() >= 250) {
                last_title = now;
                char title[256];
                std::snprintf(title, sizeof(title),
                    "Scarlett Native | Frame #%lu | %.1f FPS | %s (%u draws/f) | %s",
                    frame, cur_fps_.load() / 10.0,
                    use_vk_graph ? "VK-3PASS LIVE" : "BOOT",
                    last_draw_cnt_.load(std::memory_order_relaxed), gpu_name.c_str());
                SDL_SetWindowTitle(win, title);
            }

            vkWaitForFences(dev, 1, &in_flight, VK_TRUE, UINT64_MAX);
            uint32_t img_idx = 0;
            VkResult acq = vkAcquireNextImageKHR(dev, swapchain, UINT64_MAX, img_avail, VK_NULL_HANDLE, &img_idx);
            if (acq != VK_SUCCESS && acq != VK_SUBOPTIMAL_KHR) {
                std::this_thread::sleep_for(std::chrono::milliseconds(16));
                continue;
            }
            vkResetFences(dev, 1, &in_flight);
            vkResetCommandBuffer(cmd, 0);

            VkCommandBufferBeginInfo bi{VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO, nullptr, VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT, nullptr};
            vkBeginCommandBuffer(cmd, &bi);
            rdna2::g_3d_pass.flush_compute_dispatches(dev, phys, cmd);

            VkPipelineStageFlags wait_stage = VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT;
            if (use_vk_graph) {
                std::vector<ScarlettDrawCmd> draws;
                std::vector<ScarlettDrawVertex> ui_verts;
                std::vector<ScarlettDrawVertex> ui_text_verts;
                const uint8_t* font_src = nullptr;
                {
                    std::lock_guard<std::mutex> lk(draw_mtx_);
                    draws = ready_draws_;
                    ui_verts = ready_ui_verts_;
                    ui_text_verts = ready_ui_text_verts_;
                    font_src = ready_font_ptr_;
                }
                uint32_t ui_vtx_cnt = static_cast<uint32_t>(std::min<size_t>(ui_verts.size(), kMaxUiGpuVerts));
                if (ui_vtx_cnt > 0 && ui_vtx_ptr) {
                    std::memcpy(ui_vtx_ptr, ui_verts.data(), ui_vtx_cnt * sizeof(ScarlettDrawVertex));
                }
                uint32_t ui_text_cnt = static_cast<uint32_t>(std::min<size_t>(ui_text_verts.size(), kMaxUiTextGpuVerts));
                if (ui_text_cnt > 0 && ui_text_ptr) {
                    std::memcpy(ui_text_ptr, ui_text_verts.data(), ui_text_cnt * sizeof(ScarlettDrawVertex));
                }
                bool draw_bink = false;
                bool upload_bink = false;
                {
                    std::lock_guard<std::mutex> lk(bink_mtx_);
                    auto now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now().time_since_epoch()).count();
                    if (bink_active_ && (now_ms - bink_last_ms_) < 750 &&
                        bink_y_buf_.size() == kBinkYBytes && bink_cr_buf_.size() == kBinkCBytes && bink_cb_buf_.size() == kBinkCBytes) {
                        draw_bink = true;
                        if (bink_dirty_ && bink_stg_ptr) {
                            std::memcpy(bink_stg_ptr, bink_y_buf_.data(), kBinkYBytes);
                            std::memcpy(bink_stg_ptr + kBinkYBytes, bink_cr_buf_.data(), kBinkCBytes);
                            std::memcpy(bink_stg_ptr + kBinkYBytes + kBinkCBytes, bink_cb_buf_.data(), kBinkCBytes);
                            bink_dirty_ = false;
                            upload_bink = true;
                        }
                    }
                }
                if (upload_bink) {
                    VkImageMemoryBarrier b1[3]{};
                    for (int i = 0; i < 3; ++i) {
                        b1[i] = {VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER, nullptr, 0, VK_ACCESS_TRANSFER_WRITE_BIT,
                            VK_IMAGE_LAYOUT_UNDEFINED, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
                            VK_QUEUE_FAMILY_IGNORED, VK_QUEUE_FAMILY_IGNORED, bink_imgs[i], {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1}};
                    }
                    vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT, 0, 0, nullptr, 0, nullptr, 3, b1);
                    VkBufferImageCopy rY{0, 0, 0, {VK_IMAGE_ASPECT_COLOR_BIT, 0, 0, 1}, {0, 0, 0}, {3840, 2160, 1}};
                    VkBufferImageCopy rCr{kBinkYBytes, 0, 0, {VK_IMAGE_ASPECT_COLOR_BIT, 0, 0, 1}, {0, 0, 0}, {1920, 1080, 1}};
                    VkBufferImageCopy rCb{kBinkYBytes + kBinkCBytes, 0, 0, {VK_IMAGE_ASPECT_COLOR_BIT, 0, 0, 1}, {0, 0, 0}, {1920, 1080, 1}};
                    vkCmdCopyBufferToImage(cmd, bink_stg_buf, bink_imgs[0], VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, 1, &rY);
                    vkCmdCopyBufferToImage(cmd, bink_stg_buf, bink_imgs[1], VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, 1, &rCr);
                    vkCmdCopyBufferToImage(cmd, bink_stg_buf, bink_imgs[2], VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, 1, &rCb);
                    VkImageMemoryBarrier b2[3]{};
                    for (int i = 0; i < 3; ++i) {
                        b2[i] = {VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER, nullptr, VK_ACCESS_TRANSFER_WRITE_BIT, VK_ACCESS_SHADER_READ_BIT,
                            VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL,
                            VK_QUEUE_FAMILY_IGNORED, VK_QUEUE_FAMILY_IGNORED, bink_imgs[i], {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1}};
                    }
                    vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_FRAGMENT_SHADER_BIT, 0, 0, nullptr, 0, nullptr, 3, b2);
                }
                if (ui_text_cnt > 0 && font_src && font_stg_ptr) {
                    std::memcpy(font_stg_ptr, font_src, 2048ULL * 2048ULL);
                    VkImageMemoryBarrier b1{VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER, nullptr, 0, VK_ACCESS_TRANSFER_WRITE_BIT,
                        VK_IMAGE_LAYOUT_UNDEFINED, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
                        VK_QUEUE_FAMILY_IGNORED, VK_QUEUE_FAMILY_IGNORED, font_img, {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1}};
                    vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT, 0, 0, nullptr, 0, nullptr, 1, &b1);
                    VkBufferImageCopy reg{0, 0, 0, {VK_IMAGE_ASPECT_COLOR_BIT, 0, 0, 1}, {0, 0, 0}, {2048, 2048, 1}};
                    vkCmdCopyBufferToImage(cmd, font_stg_buf, font_img, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, 1, &reg);
                    VkImageMemoryBarrier b2{VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER, nullptr, VK_ACCESS_TRANSFER_WRITE_BIT, VK_ACCESS_SHADER_READ_BIT,
                        VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL,
                        VK_QUEUE_FAMILY_IGNORED, VK_QUEUE_FAMILY_IGNORED, font_img, {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1}};
                    vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_FRAGMENT_SHADER_BIT, 0, 0, nullptr, 0, nullptr, 1, &b2);
                }

                uint32_t vtx_cursor = 0;
                std::vector<uint32_t> vtx_offsets(draws.size(), 0);
                for (size_t i = 0; i < draws.size(); ++i) {
                    vtx_offsets[i] = vtx_cursor;
                    if (vtx_cursor + draws[i].vtx_count <= 1536) {
                        std::memcpy(vtx_ptr + vtx_cursor, draws[i].verts, draws[i].vtx_count * sizeof(ScarlettDrawVertex));
                        vtx_cursor += draws[i].vtx_count;
                    }
                }

                VkClearValue clr{};
                clr.color = {{0.0f, 0.0f, 0.0f, 1.0f}};
                VkDeviceSize zero_off = 0;

                // RenderPass 1: Offscreen intermediate RT (Pass 1 PSO #4 + Pass 2 PSO #51842)
                VkRenderPassBeginInfo rpbi1{VK_STRUCTURE_TYPE_RENDER_PASS_BEGIN_INFO, nullptr, rp_off, fb_off, {{0, 0}, extent}, 1, &clr};
                vkCmdBeginRenderPass(cmd, &rpbi1, VK_SUBPASS_CONTENTS_INLINE);
                vkCmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_GRAPHICS, pipe_color);
                vkCmdBindVertexBuffers(cmd, 0, 1, &vtx_buf, &zero_off);
                uint32_t off_ran = 0;
                for (size_t i = 0; i < draws.size(); ++i) {
                    if (draws[i].is_composite || draws[i].vtx_count == 0) continue;
                    vkCmdPushConstants(cmd, pl_color, VK_SHADER_STAGE_FRAGMENT_BIT, 0, 16, draws[i].tint);
                    vkCmdDraw(cmd, draws[i].vtx_count, 1, vtx_offsets[i], 0);
                    ++off_ran;
                }
                vkCmdEndRenderPass(cmd);

                // RenderPass 2: Swapchain composite (Pass 3 PSO #74 sampling offscreen RT)
                VkClearValue clrs2[2]{}; clrs2[0] = clr; clrs2[1].depthStencil = {0.0f, 0u};
                VkRenderPassBeginInfo rpbi2{VK_STRUCTURE_TYPE_RENDER_PASS_BEGIN_INFO, nullptr, rp_sc, sc_fbs[img_idx], {{0, 0}, extent}, 2, clrs2};
                vkCmdBeginRenderPass(cmd, &rpbi2, VK_SUBPASS_CONTENTS_INLINE);
                vkCmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_GRAPHICS, pipe_comp);
                vkCmdBindDescriptorSets(cmd, VK_PIPELINE_BIND_POINT_GRAPHICS, pl_comp, 0, 1, &dset_comp, 0, nullptr);
                vkCmdBindVertexBuffers(cmd, 0, 1, &vtx_buf, &zero_off);
                uint32_t cmp_ran = 0;
                for (size_t i = 0; i < draws.size(); ++i) {
                    if (!draws[i].is_composite || draws[i].vtx_count == 0) continue;
                    float mats[32];
                    std::memcpy(mats,      draws[i].m_world, 64);
                    std::memcpy(mats + 16, draws[i].m_ortho, 64);
                    vkCmdPushConstants(cmd, pl_comp, VK_SHADER_STAGE_VERTEX_BIT, 0, 128, mats);
                    vkCmdDraw(cmd, draws[i].vtx_count, 1, vtx_offsets[i], 0);
                    ++cmp_ran;
                }
                if (draw_bink && pipe_bink_yuv != VK_NULL_HANDLE) {
                    vkCmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_GRAPHICS, pipe_bink_yuv);
                    vkCmdBindDescriptorSets(cmd, VK_PIPELINE_BIND_POINT_GRAPHICS, pl_bink, 0, 1, &dset_bink, 0, nullptr);
                    vkCmdDraw(cmd, 3, 1, 0, 0);
                    static std::atomic<uint32_t> s_bk_draw{0};
                    uint32_t bn = s_bk_draw.fetch_add(1) + 1;
                    if (bn <= 3 || (bn % 120) == 0) {
                        std::fprintf(stderr, "[VK-BINK-DRAW #%u] upload=%d ui_vtx=%u\n", bn, upload_bink ? 1 : 0, ui_vtx_cnt);
                        std::fflush(stderr);
                    }
                }
                rdna2::g_3d_pass.ensure_and_draw(dev, phys, rp_sc, cmd, extent);
                if (ui_vtx_cnt > 0 && pipe_ui != VK_NULL_HANDLE && !(draw_bink && ui_vtx_cnt <= 120)) {
                    vkCmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_GRAPHICS, pipe_ui);
                    vkCmdBindVertexBuffers(cmd, 0, 1, &ui_vtx_buf, &zero_off);
                    float ui_tint[4] = {1.0f, 1.0f, 1.0f, 1.0f};
                    vkCmdPushConstants(cmd, pl_color, VK_SHADER_STAGE_FRAGMENT_BIT, 0, 16, ui_tint);
                    vkCmdDraw(cmd, ui_vtx_cnt, 1, 0, 0);
                }
                if (ui_text_cnt > 0 && pipe_ui_text != VK_NULL_HANDLE && font_src) {
                    vkCmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_GRAPHICS, pipe_ui_text);
                    vkCmdBindDescriptorSets(cmd, VK_PIPELINE_BIND_POINT_GRAPHICS, pl_comp, 0, 1, &dset_font, 0, nullptr);
                    vkCmdBindVertexBuffers(cmd, 0, 1, &ui_text_buf, &zero_off);
                    vkCmdDraw(cmd, ui_text_cnt, 1, 0, 0);
                }
                vkCmdEndRenderPass(cmd);

                uint64_t ef = vk_exec_frames_.fetch_add(1) + 1;
                if (ef <= 3 || (ef % 60) == 0) {
                    std::fprintf(stderr, "[VK-RENDER #%lu] GPU executed offscreen=%u composite=%u (total_vtx=%u ui_vtx=%u)\n",
                                 ef, off_ran, cmp_ran, vtx_cursor, ui_vtx_cnt);
                    std::fflush(stderr);
                }
            } else {
                wait_stage = VK_PIPELINE_STAGE_TRANSFER_BIT;
                uint32_t bar_x = static_cast<uint32_t>((frame > 0 ? frame * 6 : ticks * 4) % extent.width);
                uint32_t bg = is_bgra ? 0xFF181410u : 0xFF101418u;
                uint32_t bar = is_bgra ? 0xFF30A0F0u : 0xFFF0A030u;
                for (uint32_t y = 0; y < extent.height; ++y) {
                    uint32_t* row = stg_px + y * extent.width;
                    bool in_band = (y >= extent.height / 2 - 6 && y <= extent.height / 2 + 6);
                    for (uint32_t x = 0; x < extent.width; ++x) {
                        bool in_bar = in_band && (x >= bar_x && x < bar_x + 96);
                        row[x] = in_bar ? bar : bg;
                    }
                }
                VkImageMemoryBarrier to_dst{VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER, nullptr, 0, VK_ACCESS_TRANSFER_WRITE_BIT,
                    VK_IMAGE_LAYOUT_UNDEFINED, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, VK_QUEUE_FAMILY_IGNORED, VK_QUEUE_FAMILY_IGNORED,
                    sc_imgs[img_idx], {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1}};
                vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT, 0, 0, nullptr, 0, nullptr, 1, &to_dst);
                VkBufferImageCopy region{0, 0, 0, {VK_IMAGE_ASPECT_COLOR_BIT, 0, 0, 1}, {0, 0, 0}, {extent.width, extent.height, 1}};
                vkCmdCopyBufferToImage(cmd, stg_buf, sc_imgs[img_idx], VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, 1, &region);
                VkImageMemoryBarrier to_pres = to_dst;
                to_pres.oldLayout = VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL;
                to_pres.newLayout = VK_IMAGE_LAYOUT_PRESENT_SRC_KHR;
                to_pres.srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT;
                to_pres.dstAccessMask = 0;
                vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT, 0, 0, nullptr, 0, nullptr, 1, &to_pres);
            }
            vkEndCommandBuffer(cmd);

            VkSubmitInfo si{VK_STRUCTURE_TYPE_SUBMIT_INFO, nullptr, 1, &img_avail, &wait_stage, 1, &cmd, 1, &render_done};
            vkQueueSubmit(queue, 1, &si, in_flight);

            VkPresentInfoKHR pi{VK_STRUCTURE_TYPE_PRESENT_INFO_KHR, nullptr, 1, &render_done, 1, &swapchain, &img_idx, nullptr};
            vkQueuePresentKHR(queue, &pi);

            ++ticks;
        }
    }
};
