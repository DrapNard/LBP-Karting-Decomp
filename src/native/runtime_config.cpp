#include "runtime_config.hpp"
#include <cstdlib>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <map>
#include <string>
#include <stdexcept>
namespace lbpk::native {
namespace {
using Map = std::map<std::string,std::string>;
Map defaults() {
    return {
        {"PS3_VFS_ROOT", "vfs"}, {"PS3_TITLE", "LittleBigPlanet Karting"},
        {"PS3_STDIO_UNBUFFERED", "1"}, {"PS3_VERBOSE", "0"},
        {"SPU_DUMP_MISS", "dumps/spu"}, {"SPURS_LIFECYCLE_V1", "1"},
        {"PS3RECOMP_SPU_TASK_POOL", "1"}, {"GCM_HANDLER_THREAD", "1"},
        {"GCM_FIFO_OFFSET", "0xAC00000"}, {"SPU_MISS_FATAL", "1"},
        {"PS3RECOMP_VK_WINDOW", "1"}, {"PS3RECOMP_VK_GUEST_PROGRAMS", "1"},
        {"PS3RECOMP_VK_FPS", "1"}, {"LBPK_RSX_VOLUME", "1"},
        {"VK_DRAW_BATCH", "1"}, {"VK_DRAW_BATCH_MAX", "512"},
        {"LBPK_VULKAN_VIDEO", "1"}, {"PS3RECOMP_VK_DIRECT_PRESENT", "1"},
        {"LBPK_MEDIA_NATIVE", "1"}, {"LBPK_MEDIA_DECODER", "vulkan"},
        /* The guest event-port send is nonblocking and already reports EBUSY
         * when its bounded queue is full.  Do not add a host-side 1 ms stall to
         * every such failure by default; keep the delay available for diagnosis. */
        {"LBPK_AUDIO_QUEUE_BACKOFF", "0"},
        {"LBPK_NATIVE_PROFILE", "0"}, {"LBPK_SPU_FALLBACK", "0"},
        {"LBPK_NATIVE_DISPATCH", "0"}
    };
}
std::string trim(std::string s) {
    auto a=s.find_first_not_of(" \t\r\n");
    if(a==std::string::npos) return {};
    return s.substr(a,s.find_last_not_of(" \t\r\n")-a+1);
}
void set_default(const std::string& k,const std::string& v) {
    if(std::getenv(k.c_str())) return;
#ifdef _WIN32
    if(_putenv_s(k.c_str(),v.c_str())) throw std::runtime_error("environment: "+k);
#else
    if(setenv(k.c_str(),v.c_str(),0)) throw std::runtime_error("environment: "+k);
#endif
}
}
int configure_runtime(bool print_only) {
    try {
        auto values=defaults();
        const char* explicit_path=std::getenv("LBPK_CONFIG");
        const std::string path=explicit_path?explicit_path:"config/runtime.conf";
        std::ifstream in(path);
        if(!in && (explicit_path || std::filesystem::exists(path)))
            throw std::runtime_error("cannot read "+path);
        std::string line; unsigned n=0;
        while(std::getline(in,line)) {
            ++n; line=trim(line);
            if(line.empty() || line[0]=='#') continue;
            auto eq=line.find('=');
            if(eq==std::string::npos) throw std::runtime_error(path+":"+std::to_string(n)+": expected key=value");
            auto k=trim(line.substr(0,eq)), v=trim(line.substr(eq+1));
            if(!values.count(k)) throw std::runtime_error(path+":"+std::to_string(n)+": unknown key "+k);
            values[k]=v;
        }
        // Preserve the original absolute project-relative VFS and dump roots.
        for(const auto* k:{"PS3_VFS_ROOT","SPU_DUMP_MISS"})
            if(!values[k].empty()) values[k]=std::filesystem::absolute(values[k]).string();
        // Explicit inherited environment overrides configuration overrides defaults.
        for(auto& [k,v]:values) set_default(k,v);
        if(!print_only) {
            const char* dir=std::getenv("SPU_DUMP_MISS");
            if(dir && *dir) std::filesystem::create_directories(dir);
            std::filesystem::create_directories("logs");
            std::fprintf(stderr,"[LBPK CONFIG] media=%s decoder=%s volume=%s batch=%s verbose=%s\n",
                getenv("LBPK_MEDIA_NATIVE"),getenv("LBPK_MEDIA_DECODER"),getenv("LBPK_RSX_VOLUME"),getenv("VK_DRAW_BATCH"),getenv("PS3_VERBOSE"));
        } else for(auto& [k,v]:values) std::printf("%s=%s\n",k.c_str(),getenv(k.c_str()));
        return 0;
    } catch(const std::exception& e) { std::fprintf(stderr,"[LBPK CONFIG] %s\n",e.what());return 2; }
}
}
