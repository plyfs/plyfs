/**
 * FA02A C++ legacy Backend adapter success/failure/release 测试。
 */

#include "contracts/legacy_backend_adapter.h"

#include <cerrno>
#include <cstdint>
#include <cstring>
#include <map>
#include <memory>
#include <string>
#include <vector>

namespace {

struct FakeFile {
    std::wstring path;
};

class FakeBackend final : public Backend {
public:
    FakeBackend()
    {
        files_[L"hello.txt"] = "hello";
    }

    int stat(const std::wstring &path, FileStat *out) override
    {
        if (out == nullptr) return EINVAL;
        *out = FileStat{};
        if (path == L"dir") {
            out->is_directory = true;
            out->attributes = 0x10u;
            return 0;
        }
        const auto it = files_.find(path);
        if (it == files_.end()) return ENOENT;
        out->file_size = static_cast<uint64_t>(it->second.size());
        out->alloc_size = out->file_size;
        out->creation_time = UINT64_C(116444736000000000) + UINT64_C(10000000);
        out->last_write_time = out->creation_time;
        out->index_number = 42;
        return 0;
    }

    int open(const std::wstring &path, FileHandle *out, bool) override
    {
        if (out == nullptr) return EINVAL;
        *out = nullptr;
        if (files_.find(path) == files_.end()) return ENOENT;
        *out = new FakeFile{path};
        return 0;
    }

    int create(const std::wstring &path, uint32_t, FileHandle *out) override
    {
        if (out == nullptr) return EINVAL;
        *out = nullptr;
        if (files_.find(path) != files_.end()) return EEXIST;
        files_[path] = std::string();
        *out = new FakeFile{path};
        return 0;
    }

    int read(FileHandle handle, void *buffer, size_t size,
             uint64_t offset, size_t *bytes_read) override
    {
        if (handle == nullptr || bytes_read == nullptr ||
            (size != 0 && buffer == nullptr)) return EINVAL;
        *bytes_read = 0;
        const auto *file = static_cast<const FakeFile *>(handle);
        const auto it = files_.find(file->path);
        if (it == files_.end()) return ENOENT;
        if (offset >= it->second.size()) return 0;
        const size_t available = it->second.size() - static_cast<size_t>(offset);
        const size_t count = available < size ? available : size;
        if (count != 0) std::memcpy(buffer, it->second.data() + offset, count);
        *bytes_read = count;
        return 0;
    }

    int write(FileHandle handle, const void *buffer, size_t size,
              uint64_t offset, size_t *bytes_written) override
    {
        if (handle == nullptr || bytes_written == nullptr ||
            (size != 0 && buffer == nullptr)) return EINVAL;
        *bytes_written = 0;
        auto *file = static_cast<FakeFile *>(handle);
        std::string &contents = files_[file->path];
        if (offset > static_cast<uint64_t>(SIZE_MAX)) return EINVAL;
        const size_t begin = static_cast<size_t>(offset);
        if (contents.size() < begin + size) contents.resize(begin + size, '\0');
        if (size != 0) std::memcpy(&contents[begin], buffer, size);
        *bytes_written = size;
        return 0;
    }

    int close(FileHandle handle) override
    {
        if (handle == nullptr) return EINVAL;
        delete static_cast<FakeFile *>(handle);
        return 0;
    }

    int readdir(const std::wstring &path, std::vector<DirEntry> *out) override
    {
        if (out == nullptr) return EINVAL;
        if (path != L"" && path != L"dir") return ENOENT;
        out->clear();
        out->push_back(DirEntry{L"hello.txt", 0, 5, 0, 0, 0});
        out->push_back(DirEntry{L"dir", 0x10u, 0, 0, 0, 0});
        return 0;
    }

    int mkdir(const std::wstring &) override { return ENOTSUP; }
    int unlink(const std::wstring &) override { return ENOTSUP; }
    int rmdir(const std::wstring &) override { return ENOTSUP; }
    int rename(const std::wstring &, const std::wstring &) override { return ENOTSUP; }
    bool is_readonly() const override { return false; }
    std::wstring base_path() const override { return L"fake"; }
    int create_sparse(const std::wstring &, uint64_t, uint32_t, FileHandle *) override { return ENOTSUP; }
    int query_block(const std::wstring &, uint64_t, bool *) override { return ENOTSUP; }
    int mark_block(const std::wstring &, uint64_t) override { return ENOTSUP; }
    int snapshot(const std::wstring &, const std::wstring &) override { return ENOTSUP; }
    int rollback(const std::wstring &, const std::wstring &) override { return ENOTSUP; }

private:
    std::map<std::wstring, std::string> files_;
};

fastfs_utf8_span path_span(const char *value)
{
    fastfs_utf8_span result;
    fastfs_utf8_span_init(
        &result,
        reinterpret_cast<const uint8_t *>(value),
        static_cast<uint64_t>(std::strlen(value)));
    return result;
}

struct DirectoryCapture {
    uint32_t count = 0;
    std::string first_name;
};

fastfs_status_t FASTFS_CONTRACT_CALL capture_entry(
    fastfs_user_data_t user_data,
    const fastfs_dir_entry *entry,
    fastfs_error *)
{
    if (entry == nullptr ||
        !fastfs_utf8_span_is_valid(&entry->name)) {
        return FASTFS_STATUS_INVALID_ARGUMENT;
    }
    auto *capture = reinterpret_cast<DirectoryCapture *>(
        static_cast<uintptr_t>(user_data));
    if (capture == nullptr) return FASTFS_STATUS_INVALID_ARGUMENT;
    if (capture->count == 0) {
        capture->first_name.assign(
            reinterpret_cast<const char *>(entry->name.data),
            static_cast<size_t>(entry->name.size));
    }
    ++capture->count;
    return FASTFS_STATUS_OK;
}

struct TestState {
    int tests = 0;
    int failures = 0;

    void check(const char *name, bool condition)
    {
        ++tests;
        if (!condition) ++failures;
    }
};

} // namespace

int main()
{
    TestState state;
    uint8_t message[256] = {};
    fastfs_error error;
    fastfs_error_init(&error, message, sizeof(message));

    auto adapter = std::make_unique<fastfs::LegacyBackendAdapter>(
        std::make_unique<FakeBackend>());
    const fastfs_backend_api_v1 api = adapter->api();
    state.check("操作表完整且版本有效", fastfs_backend_api_v1_is_valid(&api));

    fastfs_file_info info;
    fastfs_file_info_init(&info);
    state.check("stat 成功并返回固定宽度元数据",
                api.stat(api.instance, path_span("hello.txt"), &info, &error) ==
                    FASTFS_STATUS_OK &&
                info.file_size == 5 &&
                info.file_type == FASTFS_FILE_TYPE_REGULAR &&
                info.file_id == 42 &&
                info.creation_time.unix_seconds == 1);

    fastfs_handle_t file = FASTFS_INVALID_HANDLE;
    state.check("open 成功返回 opaque file id",
                api.open(api.instance, path_span("hello.txt"),
                         FASTFS_OPEN_FLAG_READ, &file, &error) ==
                    FASTFS_STATUS_OK && file != FASTFS_INVALID_HANDLE);

    uint8_t read_bytes[8] = {};
    fastfs_buffer read_buffer;
    fastfs_buffer_init(&read_buffer, read_bytes, sizeof(read_bytes));
    state.check("read 成功且不越过调用方 buffer",
                api.read(api.instance, file, 0, &read_buffer, &error) ==
                    FASTFS_STATUS_OK && read_buffer.size == 5 &&
                std::memcmp(read_bytes, "hello", 5) == 0);
    state.check("close 成功释放 legacy handle",
                api.close(api.instance, file, &error) == FASTFS_STATUS_OK);

    fastfs_handle_t created = FASTFS_INVALID_HANDLE;
    state.check("create 成功",
                api.create(api.instance, path_span("new.txt"),
                           FASTFS_CREATE_FLAG_EXCLUSIVE, &created, &error) ==
                    FASTFS_STATUS_OK && created != FASTFS_INVALID_HANDLE);
    const uint8_t payload[] = {'o', 'k'};
    uint64_t written = 0;
    state.check("write 成功返回写入字节数",
                api.write(api.instance, created, 0, payload, sizeof(payload),
                          &written, &error) == FASTFS_STATUS_OK && written == 2);
    state.check("create 后 close 成功",
                api.close(api.instance, created, &error) == FASTFS_STATUS_OK);

    DirectoryCapture capture;
    state.check("readdir callback 收到 UTF-8 条目",
                api.readdir(
                    api.instance,
                    path_span(""),
                    &capture_entry,
                    static_cast<fastfs_user_data_t>(
                        reinterpret_cast<uintptr_t>(&capture)),
                    &error) == FASTFS_STATUS_OK &&
                capture.count == 2 && capture.first_name == "hello.txt");

    const uint8_t malformed[] = {0xc0, 0x80};
    fastfs_utf8_span bad_path;
    fastfs_utf8_span_init(&bad_path, malformed, sizeof(malformed));
    fastfs_file_info_init(&info);
    state.check("非法 UTF-8 被拒绝",
                api.stat(api.instance, bad_path, &info, &error) ==
                    FASTFS_STATUS_INVALID_DATA);

    fastfs_file_info truncated = {};
    truncated.struct_size = (uint32_t)offsetof(fastfs_file_info, file_id);
    truncated.abi_version = FASTFS_CONTRACT_ABI_VERSION;
    state.check("过小输出结构被拒绝",
                api.stat(api.instance, path_span("hello.txt"), &truncated, &error) ==
                    FASTFS_STATUS_INVALID_ARGUMENT);

    state.check("release 成功释放适配的 Backend",
                api.release(api.instance, &error) == FASTFS_STATUS_OK);
    state.check("release 后操作不会访问已释放 Backend",
                api.stat(api.instance, path_span("hello.txt"), &info, &error) ==
                    FASTFS_STATUS_INVALID_ARGUMENT);

    return state.failures == 0 ? 0 : 1;
}
