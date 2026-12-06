#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <list>
#include <type_traits>
#include <unordered_map>
#include <utility>

namespace plyfs {

/**
 * Generic capacity-bounded LRU container with monotonic idle-TTL trimming.
 *
 * Callers requiring thread safety provide external synchronization (for instance
 * when coordinating multiple caches under a single mutex).
 */
template <typename Key, typename Value,
          typename Hash = std::hash<Key>,
          typename Equal = std::equal_to<Key>>
class BoundedLruCache {
public:
    explicit BoundedLruCache(size_t capacity = 65536) : capacity_(capacity) {}

    static uint64_t monotonic_ms() noexcept {
        return static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now().time_since_epoch())
                .count());
    }

    size_t capacity() const noexcept { return capacity_; }
    size_t size() const noexcept { return map_.size(); }
    bool empty() const noexcept { return map_.empty(); }

    void set_capacity(size_t cap) {
        capacity_ = cap;
        while (map_.size() > capacity_ && !lru_.empty()) {
            const Key victim = lru_.back();
            lru_.pop_back();
            map_.erase(victim);
        }
    }

    bool contains(const Key &key) const noexcept {
        return map_.find(key) != map_.end();
    }

    bool peek(const Key &key, Value *out = nullptr) const {
        if (capacity_ == 0) return false;
        auto it = map_.find(key);
        if (it == map_.end()) return false;
        if (out) *out = it->second.value;
        return true;
    }

    bool get(const Key &key, Value *out = nullptr, uint64_t now_ms = 0) {
        if (capacity_ == 0) return false;
        auto it = map_.find(key);
        if (it == map_.end()) return false;
        it->second.last_access_ms = now_ms ? now_ms : monotonic_ms();
        lru_.splice(lru_.begin(), lru_, it->second.lru_it);
        if (out) *out = it->second.value;
        return true;
    }

    template <typename OnEvict,
              typename = std::enable_if_t<
                  std::is_invocable_v<OnEvict &, const Key &, Value &>>>
    void put(const Key &key, Value value, OnEvict &&on_evict, uint64_t now_ms = 0) {
        if (capacity_ == 0) return;
        const uint64_t now = now_ms ? now_ms : monotonic_ms();
        auto it = map_.find(key);
        if (it != map_.end()) {
            it->second.value = std::move(value);
            it->second.last_access_ms = now;
            lru_.splice(lru_.begin(), lru_, it->second.lru_it);
            return;
        }
        lru_.push_front(key);
        map_.emplace(key, Entry{std::move(value), lru_.begin(), now});
        while (map_.size() > capacity_ && !lru_.empty()) {
            const Key victim = lru_.back();
            auto vit = map_.find(victim);
            if (vit != map_.end()) {
                on_evict(victim, vit->second.value);
                map_.erase(vit);
            }
            lru_.pop_back();
        }
    }

    void put(const Key &key, Value value, uint64_t now_ms = 0) {
        put(key, std::move(value), [](const Key &, Value &) {}, now_ms);
    }

    bool erase(const Key &key) {
        auto it = map_.find(key);
        if (it == map_.end()) return false;
        lru_.erase(it->second.lru_it);
        map_.erase(it);
        return true;
    }

    template <typename Pred>
    size_t erase_if(Pred &&pred) {
        size_t removed = 0;
        for (auto it = map_.begin(); it != map_.end();) {
            if (pred(it->first, it->second.value)) {
                lru_.erase(it->second.lru_it);
                it = map_.erase(it);
                ++removed;
            } else {
                ++it;
            }
        }
        return removed;
    }

    template <typename OnEvict>
    bool pop_lru(OnEvict &&on_evict) {
        while (!lru_.empty()) {
            const Key victim = lru_.back();
            lru_.pop_back();
            auto it = map_.find(victim);
            if (it != map_.end()) {
                on_evict(victim, it->second.value);
                map_.erase(it);
                return true;
            }
        }
        return false;
    }

    template <typename OnEvict,
              typename = std::enable_if_t<
                  std::is_invocable_v<OnEvict &, const Key &, Value &>>>
    size_t trim_idle_ms(uint64_t idle_ms, OnEvict &&on_evict, uint64_t now_ms = 0) {
        if (idle_ms == 0) {
            const size_t n = map_.size();
            for (auto &kv : map_) {
                on_evict(kv.first, kv.second.value);
            }
            map_.clear();
            lru_.clear();
            return n;
        }
        const uint64_t now = now_ms ? now_ms : monotonic_ms();
        size_t evicted = 0;
        while (!lru_.empty()) {
            const Key &victim = lru_.back();
            auto it = map_.find(victim);
            if (it == map_.end()) {
                lru_.pop_back();
                continue;
            }
            if (now >= it->second.last_access_ms &&
                (now - it->second.last_access_ms) >= idle_ms) {
                on_evict(victim, it->second.value);
                map_.erase(it);
                lru_.pop_back();
                ++evicted;
            } else {
                break;
            }
        }
        return evicted;
    }

    size_t trim_idle_ms(uint64_t idle_ms, uint64_t now_ms = 0) {
        return trim_idle_ms(idle_ms, [](const Key &, Value &) {}, now_ms);
    }

    void clear() {
        map_.clear();
        lru_.clear();
    }

    template <typename Fn>
    void for_each(Fn &&fn) {
        for (auto &kv : map_) {
            fn(kv.first, kv.second.value);
        }
    }

private:
    struct Entry {
        Value value;
        typename std::list<Key>::iterator lru_it;
        uint64_t last_access_ms = 0;
    };

    size_t capacity_ = 65536;
    std::list<Key> lru_;
    std::unordered_map<Key, Entry, Hash, Equal> map_;
};

} // namespace plyfs
