#pragma once

#include <cmath>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

namespace plyfs_env {

namespace fs = std::filesystem;

// ---- Error type ----
class EnvError : public std::runtime_error {
public:
    explicit EnvError(const std::string &msg, int code = 1)
        : std::runtime_error(msg), exit_code_(code) {}
    int exit_code() const noexcept { return exit_code_; }

private:
    int exit_code_;
};

// ---- Pure C++17 IEEE CRC32 ----
uint32_t crc32_update(uint32_t crc, const void *data, size_t len) noexcept;
uint32_t crc32_bytes(const void *data, size_t len) noexcept;

// ---- Pure C++17 RFC 7693 BLAKE2b (1..64 bytes) ----
class Blake2b {
public:
    explicit Blake2b(size_t outlen = 32);
    void init(size_t outlen);
    void update(const void *data, size_t len);
    void finalize(uint8_t *out);

private:
    void compress(bool is_last);
    uint64_t h_[8]{};
    uint64_t t_[2]{};
    uint8_t buf_[128]{};
    size_t buflen_ = 0;
    size_t outlen_ = 32;
};

std::vector<uint8_t> blake2b_raw(const void *data, size_t len, size_t outlen);
uint64_t blake2b64_le(const void *data, size_t len);
std::string blake2b_hex_bytes(const void *data, size_t len, size_t outlen);
std::string blake2b_hex_file(const fs::path &p, size_t outlen);

// ---- Pure C++17 FIPS 180-4 SHA-256 ----
class Sha256 {
public:
    Sha256();
    void init();
    void update(const void *data, size_t len);
    void finalize(uint8_t out[32]);

private:
    void transform(const uint8_t block[64]);
    uint32_t state_[8]{};
    uint64_t bitlen_ = 0;
    uint8_t data_[64]{};
    size_t datalen_ = 0;
};

std::vector<uint8_t> sha256_raw(const void *data, size_t len);
std::string sha256_hex_bytes(const void *data, size_t len);
std::string sha256_hex_file(const fs::path &p);

// ---- Hex & Random ----
std::string to_hex(const uint8_t *data, size_t len);
std::string random_hex(size_t num_bytes);
std::string utc_now_iso8601();

// ---- Lightweight Order-Preserving JSON Value ----
class Json {
public:
    enum class Type { Null, Bool, Int, Double, String, Array, Object };
    using Array = std::vector<Json>;
    using Object = std::vector<std::pair<std::string, Json>>;

    Json() : type_(Type::Null) {}
    Json(std::nullptr_t) : type_(Type::Null) {}
    Json(bool b) : type_(Type::Bool), b_(b) {}
    template <typename T, std::enable_if_t<std::is_integral_v<T> && !std::is_same_v<T, bool>, int> = 0>
    Json(T v) : type_(Type::Int), i_(static_cast<int64_t>(v)) {}
    Json(double v) : type_(Type::Double), d_(v) {}
    Json(const char *s) : type_(Type::String), s_(s ? s : "") {}
    Json(std::string s) : type_(Type::String), s_(std::move(s)) {}
    Json(Array a) : type_(Type::Array), a_(std::move(a)) {}
    Json(Object o) : type_(Type::Object), o_(std::move(o)) {}

    static Json array() { return Json(Array{}); }
    static Json object() { return Json(Object{}); }

    Type type() const noexcept { return type_; }
    bool is_null() const noexcept { return type_ == Type::Null; }
    bool is_bool() const noexcept { return type_ == Type::Bool; }
    bool is_int() const noexcept { return type_ == Type::Int; }
    bool is_number() const noexcept { return type_ == Type::Int || type_ == Type::Double; }
    bool is_string() const noexcept { return type_ == Type::String; }
    bool is_array() const noexcept { return type_ == Type::Array; }
    bool is_object() const noexcept { return type_ == Type::Object; }

    bool as_bool(bool def = false) const noexcept { return is_bool() ? b_ : def; }
    int64_t as_int(int64_t def = 0) const noexcept {
        if (type_ == Type::Int) return i_;
        if (type_ == Type::Double) return static_cast<int64_t>(d_);
        return def;
    }
    double as_double(double def = 0.0) const noexcept {
        if (type_ == Type::Double) return d_;
        if (type_ == Type::Int) return static_cast<double>(i_);
        return def;
    }
    const std::string &as_string() const {
        static const std::string kEmpty;
        return is_string() ? s_ : kEmpty;
    }
    const Array &as_array() const {
        static const Array kEmpty;
        return is_array() ? a_ : kEmpty;
    }
    Array &as_array_mut() { return a_; }
    const Object &as_object() const {
        static const Object kEmpty;
        return is_object() ? o_ : kEmpty;
    }
    Object &as_object_mut() { return o_; }

    void push_back(Json v) {
        if (type_ != Type::Array) {
            type_ = Type::Array;
            a_.clear();
        }
        a_.push_back(std::move(v));
    }

    void set(const std::string &key, Json v) {
        if (type_ != Type::Object) {
            type_ = Type::Object;
            o_.clear();
        }
        for (auto &kv : o_) {
            if (kv.first == key) {
                kv.second = std::move(v);
                return;
            }
        }
        o_.emplace_back(key, std::move(v));
    }

    const Json *get(const std::string &key) const {
        if (type_ != Type::Object) return nullptr;
        for (const auto &kv : o_) {
            if (kv.first == key) return &kv.second;
        }
        return nullptr;
    }

    bool has(const std::string &key) const { return get(key) != nullptr; }

    std::string dump(int indent = 2) const;
    static Json parse(const std::string &text);

private:
    void dump_impl(std::string &out, int indent, int depth) const;
    Type type_ = Type::Null;
    bool b_ = false;
    int64_t i_ = 0;
    double d_ = 0.0;
    std::string s_;
    Array a_;
    Object o_;
};

std::string json_quote(const std::string &s);

// ---- Filesystem, Store & Platform Helpers ----
fs::path default_store_root();
fs::path user_home_dir();
std::string to_generic_utf8(const fs::path &p);
std::string path_utf8(const fs::path &p);
fs::path path_from_utf8(const std::string &s);
std::string human_bytes(uint64_t n);
uint64_t physical_dir_bytes(const fs::path &root);
bool is_symlink_or_reparse(const fs::path &p);
void fsync_file_fd(int fd);
void fsync_dir_path(const fs::path &dir);
void atomic_write_bytes(const fs::path &target, const void *data, size_t len);
void atomic_write_string(const fs::path &target, const std::string &text);
std::string read_file_bytes(const fs::path &p);
void write_file_bytes(const fs::path &p, const void *data, size_t len);
void check_component(const std::string &comp);
std::string check_mount_path(const std::string &mount_rel);
std::string check_env_name(const std::string &name);
std::string os_name_lower();
std::string arch_name_lower();
std::string platform_system_name();

// ---- Subprocess Helpers ----
struct ProcessResult {
    int exit_code = -1;
    std::string stdout_data;
    std::string stderr_data;
};

std::optional<fs::path> find_executable(const std::string &name);
ProcessResult run_process(
    const std::vector<std::string> &args,
    const std::optional<fs::path> &cwd = std::nullopt,
    const std::map<std::string, std::string> &env_overrides = {},
    const std::optional<std::string> &stdin_data = std::nullopt,
    bool capture_output = true,
    int timeout_sec = 0);

// ---- String Utilities ----
std::string trim(const std::string &s);
std::string to_lower(std::string s);
bool starts_with(const std::string &s, const std::string &prefix);
bool ends_with(const std::string &s, const std::string &suffix);
std::vector<std::string> split_lines(const std::string &s);

}  // namespace plyfs_env
