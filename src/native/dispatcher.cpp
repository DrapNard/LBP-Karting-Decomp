#include "dispatcher.hpp"
#include <cstdlib>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <vector>
#include <map>
#include <tuple>
namespace lbpk::native {
namespace {
using Key=std::tuple<uint64_t,uint32_t,int,unsigned>;
struct Counts { unsigned long long aot=0,native=0,interp=0,miss=0; };
struct State {
    bool sealed=false, enabled=false, profile=false;
    std::vector<Replacement> replacements;
    std::mutex lock;
    std::map<Key,Counts> counts;
};
// Intentionally process-lifetime: guest worker threads can still exit at shutdown.
State& state() { static auto* s=new State; return *s; }
Key key(const Replacement& r) { return {r.fingerprint,r.size,r.image_id,static_cast<unsigned>(r.kind)}; }
bool on(const char* k) { auto* v=std::getenv(k);return v && !std::strcmp(v,"1"); }
}
bool register_replacement(Replacement r) {
    auto& s=state();
    if(s.sealed || !r.entry || !r.fingerprint || !r.size || r.image_id<=0 ||
       (r.kind!=Kind::RawJob && r.kind!=Kind::AsyncTask) || r.backend==Backend::Aot || r.backend==Backend::Interpreter) return false;
    for(auto& existing:s.replacements) if(key(existing)==key(r)) return false;
    s.replacements.push_back(r);return true;
}
void seal_dispatcher(bool allow_native,bool profile) { auto& s=state(); if(s.sealed)return; s.enabled=allow_native;s.profile=profile;s.sealed=true; }
lbpk_spu_entry select_entry(uint64_t fp,uint32_t size,int id,unsigned kind,lbpk_spu_entry original) {
    auto& s=state();if(!s.sealed) return nullptr;
    lbpk_spu_entry chosen=nullptr;
    const Key k{fp,size,id,kind};
    if(s.enabled && original && id>0) for(const auto& r:s.replacements) if(key(r)==k) { chosen=r.entry;break; }
    if(s.profile) { std::lock_guard guard(s.lock);auto& c=s.counts[k];if(chosen)++c.native;else if(!original)++c.miss;else if(id<0)++c.interp;else ++c.aot; }
    return chosen;
}
void dump_profile() {
    auto& s=state();if(!s.profile)return;
    std::lock_guard guard(s.lock);
    FILE* f=std::fopen("logs/native-dispatch.tsv","w");if(!f)return;
    std::fprintf(f,"fingerprint\tsize\timage_id\tkind\taot\tnative\tinterp\tmiss\n");
    for(const auto& [k,c]:s.counts) { auto [fp,size,id,kind]=k;std::fprintf(f,"%016llX\t%u\t%d\t%u\t%llu\t%llu\t%llu\t%llu\n",(unsigned long long)fp,size,id,kind,c.aot,c.native,c.interp,c.miss); }
    std::fclose(f);
}
void start_dispatcher() {
    const bool native=on("LBPK_NATIVE_DISPATCH"), profile=on("LBPK_NATIVE_PROFILE");
    seal_dispatcher(native,profile);
    if(native||profile) spu_workload_set_entry_selector(select_entry);
    if(profile) std::atexit(dump_profile);
    std::fprintf(stderr,"[LBPK NATIVE] dispatch=%s profile=%s registered=%zu\n",native?"on":"off",profile?"on":"off",state().replacements.size());
}
}
