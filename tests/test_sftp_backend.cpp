/**
 * @file test_sftp_backend.cpp
 * @brief Unit tests (offline) + optional real loopback SFTP E2E verification for v0.2.1 sftp://.
 *
 * Offline mode (default, CTest):
 *   test_sftp_backend.exe
 *
 * Loopback E2E mode (against an isolated local sshd):
 *   test_sftp_backend.exe --loopback-e2e <sftp_uri> <key_path> <known_hosts_path>
 */

#include "backends/sftp/sftp_uri.h"
#ifdef UNIONFS_HAS_SFTP
#include "backends/sftp/sftp_fs.h"
#endif
#include "cli/sshfs_args.h"
#include "runtime/manifest/plugin_manifest.h"
#include "runtime/mount_plan/container_inspect.h"
#include "runtime/mount_plan/format_probe.h"
#include "runtime/plugin/plugin_loader.h"
#include "vfsbridge/vfsbridge.h"

#include <windows.h>

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

namespace {

int g_pass = 0;
int g_fail = 0;

void check_impl(bool cond, const char *name, int line) {
    if (cond) {
        ++g_pass;
    } else {
        ++g_fail;
        std::fprintf(stderr, "[FAIL] line %d: %s\n", line, name);
    }
}

#define CHECK(name, cond) check_impl((cond), (name), __LINE__)

std::wstring utf8_to_w(const std::string &s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return std::wstring(s.begin(), s.end());
    std::wstring w(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), &w[0], n);
    return w;
}

void test_uri_parsing() {
    using namespace sftp_backend;
    SftpUriSpec spec;
    std::string err;

    CHECK("is_sftp_uri case-insensitive",
          is_sftp_uri("sftp://host/a") && is_sftp_uri("SFTP://host/a") &&
          !is_sftp_uri("http://host/a") && is_sftp_uri_w(L"sFtP://host/a"));

    CHECK("parse basic user@host:port/path",
          parse_sftp_uri("sftp://alice@10.0.0.5:2222/srv/data/", &spec, &err, false) &&
          spec.user == "alice" && spec.host == "10.0.0.5" && spec.port == 2222 &&
          spec.port_explicit && spec.remote_path == "/srv/data");

    CHECK("parse IPv6 literal with port",
          parse_sftp_uri("sftp://bob@[::1]:2200/var/log", &spec, &err, false) &&
          spec.user == "bob" && spec.host == "::1" && spec.port == 2200 &&
          spec.remote_path == "/var/log");

    CHECK("parse home tilde & percent decoding",
          parse_sftp_uri("sftp://u:p%40ss@host/~/my%20dir#opt=pool_size=6#opt=strict_host_key=yes",
                         &spec, &err, false) &&
          spec.user == "u" && spec.password == "p@ss" && spec.remote_path == "~/my dir" &&
          spec.pool_size == 6 && spec.strict_host_key == "yes");

    CHECK("query and #opt precedence (#opt wins)",
          parse_sftp_uri("sftp://u@host/a?pool_size=2&meta_ttl_sec=20#opt=pool_size=5",
                         &spec, &err, false) &&
          spec.pool_size == 5 && spec.meta_ttl_sec == 20);

    // Reject malformed inputs
    CHECK("reject empty host", !parse_sftp_uri("sftp:///only/path", &spec, &err, false));
    CHECK("reject port 0", !parse_sftp_uri("sftp://u@host:0/a", &spec, &err, false));
    CHECK("reject port 70000", !parse_sftp_uri("sftp://u@host:70000/a", &spec, &err, false));
    CHECK("reject control char", !parse_sftp_uri("sftp://u@host/a\r\nb", &spec, &err, false));
    CHECK("reject NUL percent encoding", !parse_sftp_uri("sftp://u@host/a%00b", &spec, &err, false));
    CHECK("reject unknown option", !parse_sftp_uri("sftp://u@host/a#opt=nosuch=1", &spec, &err, false));
    CHECK("reject wrong #backend=", !parse_sftp_uri("sftp://u@host/a#backend=iso", &spec, &err, false));
}

void test_ssh_config_matching() {
    using namespace sftp_backend;
    const std::string cfg =
        "# Global comment\n"
        "Host devbox dev-*\n"
        "  HostName 192.168.50.10\n"
        "  User devops\n"
        "  Port 2222\n"
        "  IdentityFile ~/.ssh/id_devbox\n"
        "  StrictHostKeyChecking yes\n"
        "  UserKnownHostsFile ~/.ssh/known_dev\n"
        "  ServerAliveInterval 20\n"
        "  ConnectTimeout 8\n"
        "\n"
        "Host *.prod !bastion.prod\n"
        "  User prodro\n"
        "  Port 2201\n"
        "\n"
        "Host *\n"
        "  User fallback\n"
        "  Port 2299\n"
        "  StrictHostKeyChecking accept-new\n";

    SftpUriSpec spec;
    std::string err;
    CHECK("parse alias URI before ssh_config",
          parse_sftp_uri("sftp://devbox/srv/app", &spec, &err, false));
    apply_ssh_config_text(cfg, "C:\\Users\\tester", &spec);
    CHECK("ssh_config resolves HostName/User/Port/Key/StrictHostKey",
          spec.host == "192.168.50.10" && spec.user == "devops" && spec.port == 2222 &&
          spec.key_path == "C:\\Users\\tester\\.ssh\\id_devbox" &&
          spec.known_hosts_path == "C:\\Users\\tester\\.ssh\\known_dev" &&
          spec.strict_host_key == "yes" && spec.keepalive_sec == 20 && spec.timeout_sec == 8);

    // Explicit URI user & port must NOT be clobbered by ~/.ssh/config
    CHECK("parse explicit user/port URI",
          parse_sftp_uri("sftp://override@devbox:2244/srv#opt=strict_host_key=no", &spec, &err, false));
    apply_ssh_config_text(cfg, "C:\\Users\\tester", &spec);
    CHECK("explicit URI/CLI options win over ssh_config",
          spec.host == "192.168.50.10" && spec.user == "override" && spec.port == 2244 &&
          spec.strict_host_key == "no");

    // Negation pattern check
    CHECK("parse negated host bastion.prod",
          parse_sftp_uri("sftp://bastion.prod/tmp", &spec, &err, false));
    apply_ssh_config_text(cfg, "C:\\Users\\tester", &spec);
    CHECK("negated Host !bastion.prod falls through to Host *",
          spec.user == "fallback" && spec.port == 2299);

    CHECK("parse app.prod matches *.prod",
          parse_sftp_uri("sftp://app.prod/tmp", &spec, &err, false));
    apply_ssh_config_text(cfg, "C:\\Users\\tester", &spec);
    CHECK("app.prod matched *.prod block",
          spec.user == "prodro" && spec.port == 2201);
}

void test_redaction_and_sshfs_args() {
    using namespace sftp_backend;
    const std::string raw =
        "sftp://alice:SuperSecret123@10.0.0.1:22/data?password=QSecret#opt=passphrase=KeySecret#opt=pool_size=4";
    const std::string red = redact_sftp_spec(raw);
    CHECK("redact strips all secrets",
          red.find("SuperSecret123") == std::string::npos &&
          red.find("QSecret") == std::string::npos &&
          red.find("KeySecret") == std::string::npos &&
          red.find("alice:***@10.0.0.1:22/data") != std::string::npos &&
          red.find("#opt=pool_size=4") != std::string::npos);

    std::string out_uri, err;
    CHECK("normalize user@host:/path",
          normalize_sshfs_target_to_sftp_uri("alice@devbox:/srv/app", &out_uri, &err) &&
          out_uri == "sftp://alice@devbox/srv/app");
    CHECK("normalize relative subdir host:work",
          normalize_sshfs_target_to_sftp_uri("devbox:work", &out_uri, &err) &&
          out_uri == "sftp://devbox/~/work");
    CHECK("normalize IPv6 [::1]:/data",
          normalize_sshfs_target_to_sftp_uri("[::1]:/data", &out_uri, &err) &&
          out_uri == "sftp://[::1]/data");
    CHECK("reject local Windows path C:\\foo",
          !normalize_sshfs_target_to_sftp_uri("C:\\foo\\bar", &out_uri, &err));

    plyfs_cli::SshfsParsedArgs parsed;
    CHECK("parse_sshfs_args OpenSSH flags and -o aliases (default ro)",
          plyfs_cli::parse_sshfs_args(
              {"-p", "2222", "-i", "C:\\keys\\id_ed25519", "-F", "none",
               "-f", "projfs",
               "-o", "StrictHostKeyChecking=yes,ServerAliveInterval=25,reconnect,ro,pool_size=6",
               "alice@127.0.0.1:/srv", "D:\\uft\\mnt"},
              &parsed, &err) &&
          !parsed.writable &&
          parsed.normalized_sftp_uri == "sftp://alice@127.0.0.1:2222/srv" &&
          parsed.mount_point == "D:\\uft\\mnt" &&
          parsed.frontend == "projfs" &&
          parsed.backend_opts.size() == 5);

    plyfs_cli::SshfsParsedArgs rw_parsed;
    CHECK("parse_sshfs_args --rw enables writable and routes auto-rw(dokan>winfsp)",
          plyfs_cli::parse_sshfs_args(
              {"--rw", "alice@127.0.0.1:/srv", "X:"}, &rw_parsed, &err) &&
          rw_parsed.writable &&
          plyfs_cli::effective_sshfs_frontend_label(rw_parsed) == "auto-rw(dokan>winfsp)");

    plyfs_cli::SshfsParsedArgs opt_rw_parsed;
    CHECK("parse_sshfs_args -o rw enables writable and -o ro disables it",
          plyfs_cli::parse_sshfs_args(
              {"-o", "rw,reconnect", "alice@127.0.0.1:/srv", "D:\\uft\\mnt"}, &opt_rw_parsed, &err) &&
          opt_rw_parsed.writable &&
          plyfs_cli::parse_sshfs_args(
              {"--rw", "-o", "ro", "alice@127.0.0.1:/srv", "D:\\uft\\mnt"}, &opt_rw_parsed, &err) &&
          !opt_rw_parsed.writable);

    SftpUriSpec ro_default_spec;
    SftpUriSpec rw_opt_spec;
    CHECK("SftpUriSpec defaults read_only=true and #opt=rw=1 sets read_only=false",
          parse_sftp_uri("sftp://alice@127.0.0.1:2222/srv", &ro_default_spec, &err, false) &&
          ro_default_spec.read_only &&
          parse_sftp_uri("sftp://alice@127.0.0.1:2222/srv#opt=rw=1", &rw_opt_spec, &err, false) &&
          !rw_opt_spec.read_only);

    CHECK("drive letter mount point detection",
          plyfs_cli::is_windows_drive_mount_point("X:") &&
          plyfs_cli::is_windows_drive_mount_point("z:\\") &&
          !plyfs_cli::is_windows_drive_mount_point("D:\\mnt\\remote"));
}

void test_probe_inspect_and_plugin_load() {
    const std::wstring plugins_dir = fastfs::manifest::executable_plugins_directory();
    CHECK("plugins directory located", !plugins_dir.empty());

    FormatProbeOptions opts;
    opts.plugins_dir = plugins_dir;
    opts.options.emplace_back("strict_host_key", "accept-new");
    opts.options.emplace_back("pool_size", "4");

    BackendPlan plan;
    std::string err;
    CHECK("format_probe resolves sftp:// URI",
          fastfs_resolve_backend_ex(L"sftp://alice@127.0.0.1:2222/srv/data", opts, &plan, &err) &&
          plan.transport == "sftp" &&
          plan.backend_name == "sftp" &&
          plan.plugin_dll == L"sftp-backend.dll" &&
          (plan.capabilities & BACKEND_CAP_REMOTE_SFTP) != 0 &&
          plan.effective_source_path.find(L"#opt=pool_size=4") != std::wstring::npos);

    // Security redlines
    FormatProbeOptions svc_opts = opts;
    svc_opts.service_or_shell_context = true;
    CHECK("format_probe rejects sftp:// in Service/Shell context",
          !fastfs_resolve_backend_ex(L"sftp://alice@127.0.0.1:2222/srv", svc_opts, &plan, &err));

    FormatProbeOptions rw_projfs_opts = opts;
    rw_projfs_opts.want_writable = true;
    rw_projfs_opts.is_projfs = true;
    CHECK("format_probe rejects writable sftp:// on ProjFS frontend",
          !fastfs_resolve_backend_ex(L"sftp://alice@127.0.0.1:2222/srv", rw_projfs_opts, &plan, &err));

    FormatProbeOptions rw_dokan_opts = opts;
    rw_dokan_opts.want_writable = true;
    rw_dokan_opts.is_projfs = false;
    BackendPlan rw_plan;
    CHECK("format_probe allows writable sftp:// on Dokan/WinFsp and appends #opt=rw=1",
          fastfs_resolve_backend_ex(L"sftp://alice@127.0.0.1:2222/srv", rw_dokan_opts, &rw_plan, &err) &&
          rw_plan.backend_name == "sftp" &&
          (rw_plan.capabilities & BACKEND_CAP_WRITABLE) != 0 &&
          rw_plan.effective_source_path.find(L"#opt=rw=1") != std::wstring::npos);

    FormatProbeOptions bad_opt = opts;
    bad_opt.options.emplace_back("pool_size", "99");
    CHECK("format_probe rejects out-of-range pool_size via manifest Schema",
          !fastfs_resolve_backend_ex(L"sftp://alice@127.0.0.1:2222/srv", bad_opt, &plan, &err));

    // container_inspect
    InspectOptions iopts;
    iopts.plugins_dir = plugins_dir;
    InspectResult irep;
    CHECK("container_inspect recognizes sftp:// and redacts secret",
          fastfs_inspect_source(L"sftp://alice:TopSecret@127.0.0.1:2222/srv", iopts, &irep, &err) &&
          irep.transport == "sftp" &&
          irep.root_filesystem.backend_name == "sftp" &&
          irep.recommended_mount_command.find("TopSecret") == std::string::npos);

    InspectOptions isvc = iopts;
    isvc.service_or_shell_context = true;
    CHECK("container_inspect rejects sftp:// in Service/Shell context",
          !fastfs_inspect_source(L"sftp://alice@127.0.0.1:2222/srv", isvc, &irep, &err));

#ifdef UNIONFS_HAS_SFTP
    // PluginLoader verifies SHA-256 + ABI v3 and loads sftp-backend.dll
    fastfs::runtime::PluginLoader loader(plugins_dir);
    fastfs::runtime::PluginLoadResult load_res{};
    std::string load_err;
    CHECK("PluginLoader loads sftp-backend.dll with manifest SHA-256 & ABI v3",
          loader.load_fixed(L"sftp-backend.dll", false, &load_res, &load_err));
    BackendDescriptor desc;
    CHECK("sftp descriptor registered in vfsbridge with RO+RW+REMOTE_SFTP caps",
          vfsbridge_find_backend_desc("sftp", &desc) &&
          desc.name == "sftp" &&
          desc.creator != nullptr &&
          (desc.capabilities & BACKEND_CAP_REMOTE_SFTP) != 0 &&
          (desc.capabilities & BACKEND_CAP_WRITABLE) != 0);
#endif
}

#ifdef UNIONFS_HAS_SFTP
void test_loopback_e2e(const std::string &uri,
                       const std::string &key_path,
                       const std::string &known_hosts_path) {
    using namespace sftp_backend;

    // 1. Strict mode with empty/missing known_hosts must REJECT unknown host
    const std::string empty_kh = known_hosts_path + ".empty";
    DeleteFileA(empty_kh.c_str());
    {
        SftpUriSpec s;
        std::string err;
        CHECK("e2e parse strict=yes",
              parse_sftp_uri(uri + "#opt=key=" + key_path +
                             "#opt=known_hosts=" + empty_kh +
                             "#opt=strict_host_key=yes#opt=ssh_config=none#opt=agent=false",
                             &s, &err, true));
        SftpFs fs(s);
        CHECK("e2e strict_host_key=yes rejects unknown host", !fs.is_open());
    }

    // 2. accept-new accepts first-time host and writes known_hosts
    DeleteFileA(known_hosts_path.c_str());
    SftpUriSpec spec;
    std::string err;
    CHECK("e2e parse accept-new",
          parse_sftp_uri(uri + "#opt=key=" + key_path +
                         "#opt=known_hosts=" + known_hosts_path +
                         "#opt=strict_host_key=accept-new#opt=ssh_config=none#opt=agent=false#opt=block_kb=16",
                         &spec, &err, true));
    {
        SftpFs fs(spec);
        CHECK("e2e SftpFs connects with accept-new", fs.is_open());
        if (!fs.is_open()) {
            std::fprintf(stderr, "SftpFs connect error: %s\n", fs.last_error().c_str());
            return;
        }

        // Root stat + readdir
        plyfs::PosixStat st{};
        CHECK("e2e stat root dir", fs.stat("", &st) == 0 && st.is_dir);

        std::vector<plyfs::PosixDirEntry> entries;
        CHECK("e2e readdir root", fs.readdir("", &entries) == 0 && entries.size() >= 3);

        // Repeat readdir hits dir cache
        std::vector<plyfs::PosixDirEntry> entries2;
        CHECK("e2e readdir cache hit", fs.readdir("", &entries2) == 0 && fs.stats().dir_hits >= 1);

        // Stat hello.txt should already be warm from readdir backfill!
        plyfs::PosixStat hst{};
        CHECK("e2e stat hello.txt cached from readdir",
              fs.stat("hello.txt", &hst) == 0 && !hst.is_dir && hst.size > 0 &&
              fs.stats().stat_hits >= 1);

        // Negative stat returns ENOENT
        CHECK("e2e missing file returns ENOENT", fs.stat("does_not_exist.bin", &hst) == ENOENT);

        // Read-only enforcement
        void *rw_fh = nullptr;
        CHECK("e2e open writable returns EROFS", fs.open("hello.txt", true, &rw_fh) == EROFS);
        CHECK("e2e mkdir returns EROFS", fs.mkdir("newdir", 0755) == EROFS);
        CHECK("e2e unlink returns EROFS", fs.unlink("hello.txt") == EROFS);

        // Open and ranged random read on big.bin (cross-block boundary, 16 KiB block size)
        void *fh = nullptr;
        CHECK("e2e open big.bin", fs.open("big.bin", false, &fh) == 0 && fh != nullptr);
        if (fh) {
            std::vector<uint8_t> buf(4096);
            size_t got = 0;
            // Read spanning block 0->1 boundary (offset 14336..18432)
            CHECK("e2e ranged read across block boundary",
                  fs.read(fh, buf.data(), buf.size(), 14336, &got) == 0 && got == 4096);
            bool pattern_ok = true;
            for (size_t i = 0; i < got; ++i) {
                const uint8_t expected = static_cast<uint8_t>(((14336 + i) * 31u + 7u) & 0xFFu);
                if (buf[i] != expected) { pattern_ok = false; break; }
            }
            CHECK("e2e ranged read payload matches deterministic pattern", pattern_ok);

            // Second read of same range must hit block cache
            const uint64_t hits_before = fs.stats().block_hits;
            CHECK("e2e repeat ranged read hits block cache",
                  fs.read(fh, buf.data(), buf.size(), 14336, &got) == 0 && got == 4096 &&
                  fs.stats().block_hits > hits_before);

            // Drop all idle sessions & clear caches -> verify transparent reconnect!
            fs.clear_caches();
            fs.drop_idle_sessions();
            const uint64_t conns_before = fs.stats().connections_opened;
            std::vector<uint8_t> tail(256);
            CHECK("e2e read after drop_idle_sessions reconnects seamlessly",
                  fs.read(fh, tail.data(), tail.size(), 65536, &got) == 0 && got == 256 &&
                  fs.stats().connections_opened > conns_before);
            bool tail_ok = true;
            for (size_t i = 0; i < got; ++i) {
                const uint8_t expected = static_cast<uint8_t>(((65536 + i) * 31u + 7u) & 0xFFu);
                if (tail[i] != expected) { tail_ok = false; break; }
            }
            CHECK("e2e post-reconnect payload exact match", tail_ok);
            fs.close(fh);
        }

        // Subdir traversal
        std::vector<plyfs::PosixDirEntry> sub_entries;
        CHECK("e2e readdir sub/nested", fs.readdir("sub", &sub_entries) == 0 && !sub_entries.empty());
        CHECK("e2e path traversal '..' blocked", fs.stat("../etc/passwd", &hst) == ENOENT);

        fs.trim_idle_caches(1);
    }

    // 3. Subsequent strict_host_key=yes must SUCCEED using the known_hosts persisted by accept-new!
    {
        SftpUriSpec strict_spec;
        CHECK("e2e parse strict=yes with populated known_hosts",
              parse_sftp_uri(uri + "#opt=key=" + key_path +
                             "#opt=known_hosts=" + known_hosts_path +
                             "#opt=strict_host_key=yes#opt=ssh_config=none#opt=agent=false",
                             &strict_spec, &err, true));
        SftpFs fs_strict(strict_spec);
        CHECK("e2e strict_host_key=yes succeeds against persisted known_hosts", fs_strict.is_open());
    }

    // 4. Tampered known_hosts entry must be REJECTED even under accept-new (MITM defense!)
    {
        std::ifstream ifs(known_hosts_path);
        std::string line;
        std::getline(ifs, line);
        ifs.close();
        // Corrupt a base64 character near the end of the key
        if (line.size() > 12) {
            const size_t idx = line.size() - 6;
            line[idx] = (line[idx] == 'A') ? 'B' : 'A';
        }
        const std::string bad_kh = known_hosts_path + ".tampered";
        {
            std::ofstream ofs(bad_kh, std::ios::trunc);
            ofs << line << "\n";
        }
        SftpUriSpec mitm_spec;
        CHECK("e2e parse accept-new with tampered known_hosts",
              parse_sftp_uri(uri + "#opt=key=" + key_path +
                             "#opt=known_hosts=" + bad_kh +
                             "#opt=strict_host_key=accept-new#opt=ssh_config=none#opt=agent=false",
                             &mitm_spec, &err, true));
        SftpFs fs_mitm(mitm_spec);
        CHECK("e2e accept-new STRICTLY REJECTS mismatched host key (MITM defense)",
              !fs_mitm.is_open());
        DeleteFileA(bad_kh.c_str());
    }

    // 5. End-to-end through PluginLoader -> vfsbridge_create_backend_by_name("sftp", ...)
    {
        const std::wstring plugins_dir = fastfs::manifest::executable_plugins_directory();
        fastfs::runtime::PluginLoader loader(plugins_dir);
        fastfs::runtime::PluginLoadResult lr{};
        std::string lerr;
        CHECK("e2e PluginLoader load sftp-backend.dll",
              loader.load_fixed(L"sftp-backend.dll", false, &lr, &lerr));
        const std::wstring full_spec = utf8_to_w(
            uri + "#opt=key=" + key_path +
            "#opt=known_hosts=" + known_hosts_path +
            "#opt=strict_host_key=yes#opt=ssh_config=none#opt=agent=false");
        auto bk = vfsbridge_create_backend_by_name("sftp", full_spec);
        CHECK("e2e vfsbridge_create_backend_by_name('sftp') opens", bk != nullptr);
        if (bk) {
            CHECK("e2e default sftp Backend is read-only", bk->is_readonly());
            FileStat fst{};
            CHECK("e2e Backend::stat(L\"hello.txt\")", bk->stat(L"hello.txt", &fst) == 0 && !fst.is_directory);
            FileHandle bfh = nullptr;
            CHECK("e2e Backend::open + read hello.txt",
                  bk->open(L"hello.txt", &bfh, false) == 0 && bfh != nullptr);
            if (bfh) {
                char txt[64]{};
                size_t br = 0;
                CHECK("e2e Backend::read matches content",
                      bk->read(bfh, txt, sizeof(txt) - 1, 0, &br) == 0 &&
                      std::string(txt, br).find("PlyFS SFTP") != std::string::npos);
                bk->close(bfh);
            }
        }
    }

    // 6. SFTP-02 Writable (--rw / #opt=rw=1) full write lifecycle + cache invalidation E2E
    {
        SftpUriSpec rw_spec;
        CHECK("e2e parse writable #opt=rw=1",
              parse_sftp_uri(uri + "#opt=rw=1#opt=key=" + key_path +
                             "#opt=known_hosts=" + known_hosts_path +
                             "#opt=strict_host_key=yes#opt=ssh_config=none#opt=agent=false#opt=block_kb=16",
                             &rw_spec, &err, true) &&
              !rw_spec.read_only);
        SftpFs rwfs(rw_spec);
        CHECK("e2e writable SftpFs connects and is_readonly()==false",
              rwfs.is_open() && !rwfs.is_readonly());
        if (rwfs.is_open()) {
            // Prime root readdir cache before mutation to verify cache invalidation
            std::vector<plyfs::PosixDirEntry> before_root;
            CHECK("e2e rw prime root readdir cache", rwfs.readdir("", &before_root) == 0);

            // Cleanup any stale dir from an aborted prior run
            (void)rwfs.unlink("rw_e2e_dir/alpha.txt");
            (void)rwfs.unlink("rw_e2e_dir/beta.txt");
            (void)rwfs.rmdir("rw_e2e_dir");

            CHECK("e2e rw mkdir", rwfs.mkdir("rw_e2e_dir", 0755) == 0);
            plyfs::PosixStat dst{};
            CHECK("e2e rw stat newly created dir immediately visible",
                  rwfs.stat("rw_e2e_dir", &dst) == 0 && dst.is_dir);

            void *wfh = nullptr;
            CHECK("e2e rw create alpha.txt",
                  rwfs.create("rw_e2e_dir/alpha.txt", 0644, &wfh) == 0 && wfh != nullptr);
            if (wfh) {
                const char *msg = "Hello SFTP-02 RW!\n";
                size_t nw = 0;
                CHECK("e2e rw write initial payload",
                      rwfs.write(wfh, msg, std::strlen(msg), 0, &nw) == 0 && nw == std::strlen(msg));
                CHECK("e2e rw flush & fsync succeed",
                      rwfs.flush(wfh) == 0 && rwfs.fsync(wfh, true) == 0);

                // Read back immediately on same handle (verifies live size refresh & block invalidation)
                char rbuf[64]{};
                size_t nr = 0;
                CHECK("e2e rw read back written payload immediately",
                      rwfs.read(wfh, rbuf, sizeof(rbuf) - 1, 0, &nr) == 0 &&
                      nr == std::strlen(msg) && std::string(rbuf, nr) == msg);

                // ftruncate to 5 bytes ("Hello")
                CHECK("e2e rw ftruncate to 5 bytes", rwfs.ftruncate(wfh, 5) == 0);
                CHECK("e2e rw write append at offset 5",
                      rwfs.write(wfh, " World", 6, 5, &nw) == 0 && nw == 6);
                rwfs.close(wfh);
            }

            plyfs::PosixStat ast{};
            CHECK("e2e rw stat alpha.txt sees size 11",
                  rwfs.stat("rw_e2e_dir/alpha.txt", &ast) == 0 && ast.size == 11);

            // chmod + utimens
            CHECK("e2e rw chmod succeeds", rwfs.chmod("rw_e2e_dir/alpha.txt", 0600) == 0);
            CHECK("e2e rw utimens succeeds",
                  rwfs.utimens("rw_e2e_dir/alpha.txt", 1710000000000000000LL, 1710000100000000000LL) == 0);

            // Create beta.txt and rename alpha.txt -> beta.txt (tests overwrite fallback on SFTP v3!)
            void *bfh2 = nullptr;
            CHECK("e2e rw create target beta.txt",
                  rwfs.create("rw_e2e_dir/beta.txt", 0644, &bfh2) == 0 && bfh2 != nullptr);
            if (bfh2) {
                size_t nw = 0;
                (void)rwfs.write(bfh2, "OLD", 3, 0, &nw);
                rwfs.close(bfh2);
            }
            CHECK("e2e rw rename alpha.txt -> beta.txt (overwrite existing)",
                  rwfs.rename("rw_e2e_dir/alpha.txt", "rw_e2e_dir/beta.txt") == 0);
            CHECK("e2e rw old alpha.txt is ENOENT",
                  rwfs.stat("rw_e2e_dir/alpha.txt", &ast) == ENOENT);
            CHECK("e2e rw overwritten beta.txt has size 11",
                  rwfs.stat("rw_e2e_dir/beta.txt", &ast) == 0 && ast.size == 11);

            // Verify Backend::truncate & Backend::flush via vfsbridge plugin path
            const std::wstring plugins_dir = fastfs::manifest::executable_plugins_directory();
            fastfs::runtime::PluginLoader rw_loader(plugins_dir);
            fastfs::runtime::PluginLoadResult rw_lr{};
            std::string rw_lerr;
            CHECK("e2e writable PluginLoader load sftp-backend.dll",
                  rw_loader.load_fixed(L"sftp-backend.dll", false, &rw_lr, &rw_lerr));
            const std::wstring rw_plugin_spec = utf8_to_w(
                uri + "#opt=rw=1#opt=key=" + key_path +
                "#opt=known_hosts=" + known_hosts_path +
                "#opt=strict_host_key=yes#opt=ssh_config=none#opt=agent=false");
            auto rwbk = vfsbridge_create_backend_by_name("sftp", rw_plugin_spec);
            CHECK("e2e writable sftp plugin Backend opens with is_readonly()==false",
                  rwbk != nullptr && !rwbk->is_readonly());
            if (rwbk) {
                CHECK("e2e writable Backend::truncate(beta.txt, 5)",
                      rwbk->truncate(L"rw_e2e_dir\\beta.txt", 5) == 0);
                FileStat bfst{};
                CHECK("e2e writable Backend::stat sees size 5",
                      rwbk->stat(L"rw_e2e_dir\\beta.txt", &bfst) == 0 && bfst.file_size == 5);
                FileHandle h = nullptr;
                char vbuf[16]{};
                size_t vr = 0;
                CHECK("e2e writable Backend::open + read 'Hello' + flush",
                      rwbk->open(L"rw_e2e_dir\\beta.txt", &h, true) == 0 && h != nullptr &&
                      rwbk->read(h, vbuf, 16, 0, &vr) == 0 && vr == 5 &&
                      std::memcmp(vbuf, "Hello", 5) == 0 &&
                      rwbk->flush(h) == 0 &&
                      rwbk->close(h) == 0);
            }

            // Clean up remote test artifacts
            CHECK("e2e rw unlink beta.txt", rwfs.unlink("rw_e2e_dir/beta.txt") == 0);
            CHECK("e2e rw rmdir rw_e2e_dir", rwfs.rmdir("rw_e2e_dir") == 0);
            CHECK("e2e rw dir removed (ENOENT)", rwfs.stat("rw_e2e_dir", &ast) == ENOENT);
        }
    }

    DeleteFileA(empty_kh.c_str());
}
#endif

} // namespace

int main(int argc, char **argv) {
    test_uri_parsing();
    test_ssh_config_matching();
    test_redaction_and_sshfs_args();
    test_probe_inspect_and_plugin_load();

#ifdef UNIONFS_HAS_SFTP
    if (argc == 5 && std::strcmp(argv[1], "--loopback-e2e") == 0) {
        test_loopback_e2e(argv[2], argv[3], argv[4]);
    }
#endif

    std::printf("test_sftp_backend: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
