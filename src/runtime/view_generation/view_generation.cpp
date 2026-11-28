#include "runtime/view_generation/view_generation.h"

#include <windows.h>
#include <bcrypt.h>

#include <cstring>
#include <cerrno>

namespace fastfs::view_generation {

struct ViewGenerationProvider::Lease::State {
    SnapshotDescriptor descriptor{};
    std::wstring artifact_path;
    std::atomic<uint32_t> pins{0};
    std::atomic<bool> retired{false};
};

ViewGenerationProvider::Lease::Lease(std::shared_ptr<State> state) : state_(std::move(state)) { if(state_) ++state_->pins; }
ViewGenerationProvider::Lease::~Lease() { (void)release(); }
ViewGenerationProvider::Lease::Lease(Lease &&other) noexcept : state_(std::move(other.state_)) {}
ViewGenerationProvider::Lease &ViewGenerationProvider::Lease::operator=(Lease &&other) noexcept { if(this!=&other){(void)release();state_=std::move(other.state_);}return *this; }
bool ViewGenerationProvider::Lease::valid() const { return state_ != nullptr; }
const SnapshotDescriptor &ViewGenerationProvider::Lease::descriptor() const { static SnapshotDescriptor empty{}; return state_ ? state_->descriptor : empty; }
bool ViewGenerationProvider::Lease::open_verified(Artifact *artifact,std::string *error) const { return state_ && open_verified_artifact(state_->artifact_path,artifact,error); }
bool ViewGenerationProvider::Lease::collectable() const { return state_ && state_->retired.load() && state_->pins.load()==0; }
bool ViewGenerationProvider::Lease::release() { if(!state_) return false; const auto state=std::move(state_); const uint32_t remaining=--state->pins; return state->retired.load() && remaining==0; }

ViewGenerationProvider::ViewGenerationProvider(std::shared_ptr<VfsViewSource> source,std::wstring store_root,RandomBytes random_bytes) : source_(std::move(source)),store_root_(std::move(store_root)),random_bytes_(std::move(random_bytes)) { fastfs_runtime_id_init(&view_id_); }
ViewGenerationProvider::~ViewGenerationProvider() { { std::lock_guard<std::mutex> lock(mutex_); retire_current_locked(); } if(subscription_) subscription_->stop(); }

bool ViewGenerationProvider::make_id(fastfs_runtime_id *id,std::string *error) const { if(!id){if(error)*error="ID output is null";return false;} for(unsigned tries=0;tries<8;++tries){fastfs_runtime_id_init(id);bool ok=random_bytes_ ? random_bytes_(id->bytes,sizeof(id->bytes)) : BCryptGenRandom(nullptr,id->bytes,sizeof(id->bytes),BCRYPT_USE_SYSTEM_PREFERRED_RNG)==0;if(ok&&!fastfs_runtime_id_is_zero(id))return true;}if(error)*error="random ID collision or RNG failure";return false; }
bool ViewGenerationProvider::initialize(std::string *error) { std::lock_guard<std::mutex> lock(mutex_);if(initialized_)return !watch_failed_;if(!source_){if(error)*error="view source is missing";return false;}subscription_=source_->subscribe(*this);if(!subscription_){if(error)*error="view source has no invalidation subscription";return false;}if(!make_id(&view_id_,error)){subscription_->stop();subscription_.reset();return false;}initialized_=true;return true; }
void ViewGenerationProvider::retire_current_locked() { if(current_){const SnapshotDescriptor expected=current_->descriptor;current_->retired=true;current_.reset();std::string ignored;(void)revoke_current_locator_if_matches(store_root_,expected,nullptr,&ignored);} }
void ViewGenerationProvider::invalidate(const ViewChange &) { epoch_.fetch_add(1);std::lock_guard<std::mutex> lock(mutex_);retire_current_locked(); }
void ViewGenerationProvider::source_unavailable() { source_watch_failed(); }
void ViewGenerationProvider::source_watch_failed() { std::lock_guard<std::mutex> lock(mutex_);if(watch_failed_)return;watch_failed_=true;epoch_.fetch_add(1);retire_current_locked(); }
fastfs_view_id ViewGenerationProvider::view_id() const { std::lock_guard<std::mutex> lock(mutex_);return view_id_; }

Status ViewGenerationProvider::build(std::string *error) {
    std::lock_guard<std::mutex> build_lock(build_mutex_);
    if(error)error->clear();
    if(!initialize(error)){
        /* source 已失效（watch 失败）必须 fail closed；只有"该 source 不具备
         * verified snapshot 能力"才是可回退的 Unsupported。 */
        {std::lock_guard<std::mutex> lock(mutex_);if(watch_failed_)return Status::AccessDenied;}
        return Status::Unsupported;
    }
    const uint64_t start=epoch_.load();
    {std::lock_guard<std::mutex> lock(mutex_);if(watch_failed_)return Status::AccessDenied;}
    // 从这里开始本次 rebuild 已经取代旧 generation 的资格；任一步失败都
    // 退役 current，绝不能让旧身份继续被新的 pin 请求使用。
    const auto fail_closed = [&](Status status) { std::lock_guard<std::mutex> lock(mutex_); retire_current_locked(); return status; };
    VectorViewSnapshotSink sink;ViewSnapshotProvenance provenance{}; const int source_status = source_->build_verified_snapshot(sink,&provenance); if(source_status!=0){if(error)*error="view source verified snapshot build failed"; if(source_status==EAGAIN) return fail_closed(Status::AccessDenied); if(source_status==EIO) return fail_closed(Status::IoError); return fail_closed(Status::Unsupported);}if(!provenance.valid()){if(error)*error="view source provenance is missing or invalid";return fail_closed(Status::AccessDenied);}if(epoch_.load()!=start){if(error)*error="view invalidated while building";return fail_closed(Status::AccessDenied);}
    SnapshotDescriptor descriptor{};descriptor.schema_version=1;descriptor.provenance=provenance;descriptor.view_id=view_id();
    auto distinct = [&](fastfs_runtime_id *target, const fastfs_runtime_id &first, const fastfs_runtime_id *second) { for(unsigned i=0;i<8;++i) { if(!make_id(target,error)) return false; if(!fastfs_runtime_id_equal(target,&first) && (!second || !fastfs_runtime_id_equal(target,second))) return true; } if(error)*error="random IDs collided"; return false; };
    if(!distinct(&descriptor.generation_id,descriptor.view_id,nullptr)||!distinct(&descriptor.snapshot_id,descriptor.view_id,&descriptor.generation_id))return fail_closed(Status::IoError);std::vector<uint8_t> artifact;if(!encode_artifact(descriptor,sink.entries(),&artifact,&descriptor,error))return fail_closed(Status::InvalidArgument);
    std::wstring path;if(!publish_generation_artifact(store_root_,descriptor,artifact,&path,error))return fail_closed(Status::IoError);if(epoch_.load()!=start){if(error)*error="view invalidated before current switch";return fail_closed(Status::AccessDenied);}
    auto next=std::make_shared<Lease::State>();next->descriptor=descriptor;next->artifact_path=std::move(path);std::lock_guard<std::mutex> lock(mutex_);if(watch_failed_||epoch_.load()!=start){next->retired=true;retire_current_locked();if(error)*error="view invalidated during current switch";return Status::AccessDenied;}retire_current_locked();current_=std::move(next);if(!publish_current_locator(store_root_,descriptor,error)){retire_current_locked();return Status::IoError;}return Status::Ok;
}
Status ViewGenerationProvider::pin_current(Lease *lease,std::string *error) { if(!lease){if(error)*error="lease output is null";return Status::InvalidArgument;}(void)lease->release();std::lock_guard<std::mutex> lock(mutex_);if(!initialized_||watch_failed_||!current_){if(error)*error="no current verified generation";return Status::AccessDenied;}*lease=Lease(current_);return Status::Ok; }
Status ViewGenerationProvider::open_verified(const fastfs_view_id &view_id,const fastfs_generation_id &generation_id,Artifact *artifact,std::string *error) const { fastfs_view_id provider_view{}; { std::lock_guard<std::mutex> lock(mutex_); provider_view=view_id_; } if(!fastfs_runtime_id_equal(&view_id,&provider_view)){if(error)*error="view ID does not belong to provider";return Status::AccessDenied;}const std::wstring path=store_root_+L"\\views\\"+runtime_id_hex(view_id)+L"\\generations\\"+runtime_id_hex(generation_id)+L".vgs";if(!open_verified_artifact(path,artifact,error))return Status::Corrupt;if(!fastfs_runtime_id_equal(&artifact->descriptor.view_id,&view_id)||!fastfs_runtime_id_equal(&artifact->descriptor.generation_id,&generation_id)){if(error)*error="artifact IDs do not match path";return Status::Corrupt;}return Status::Ok; }

} // namespace fastfs::view_generation
