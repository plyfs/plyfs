#include "cowgit_plaza.h"
#include "cowgit_json.h"

#include <cassert>
#include <cstdio>
#include <filesystem>
#include <string>
#include <vector>

namespace fs = std::filesystem;

int main() {
    using namespace cowgit;

    // 1. Scope overlap checks
    assert(plaza_scopes_overlap("src/cowgit", "src/cowgit/cowgit_mcp.cpp"));
    assert(plaza_scopes_overlap("src/cowgit/", "src/cowgit/cowgit_plaza.cpp"));
    assert(plaza_scopes_overlap("./src/cowgit/*", "src/cowgit/a.cpp"));
    assert(!plaza_scopes_overlap("src/cowgit", "src/env"));
    assert(!plaza_scopes_overlap("src/cowgit_a", "src/cowgit_b"));
    assert(plaza_scopes_overlap("*", "src/env/env_main.cpp"));

    // Setup temporary repo + .cowgit root
    const fs::path tmp = fs::temp_directory_path() / "plyfs_test_cowgit_plaza";
    std::error_code ec;
    fs::remove_all(tmp, ec);
    fs::create_directories(tmp / ".git" / "info", ec);
    const fs::path cg_root = tmp / ".cowgit";
    fs::create_directories(cg_root, ec);

    std::string out_json, err;

    // 2. Claim T1 non-blocking lease
    bool ok = plaza_claim_lease(cg_root, "agent-alpha", "wt-1", {"src/cowgit"}, "Add plaza", 3600, false, &out_json, &err);
    assert(ok);
    assert(out_json.find("\"tier\":\"T1\"") != std::string::npos);

    // Check .git/info/exclude auto-isolation
    std::string exclude_txt;
    assert(read_text_file(tmp / ".git" / "info" / "exclude", &exclude_txt));
    assert(exclude_txt.find(".cowgit/") != std::string::npos);

    // 3. Non-overlapping claim by agent-beta -> T1 success
    ok = plaza_claim_lease(cg_root, "agent-beta", "wt-2", {"src/env"}, "Add cas", 3600, false, &out_json, &err);
    assert(ok);
    assert(out_json.find("\"tier\":\"T1\"") != std::string::npos);

    // 4. Overlapping claim by agent-gamma -> T2 conflict blocked
    ok = plaza_claim_lease(cg_root, "agent-gamma", "wt-3", {"src/cowgit/cowgit_mcp.cpp"}, "Edit mcp", 3600, false, &out_json, &err);
    assert(!ok);
    assert(out_json.find("\"tier\":\"T2\"") != std::string::npos);
    assert(out_json.find("\"conflict\":true") != std::string::npos);

    // 5. Force claim succeeds with forced=true
    ok = plaza_claim_lease(cg_root, "agent-gamma", "wt-3", {"src/cowgit/cowgit_mcp.cpp"}, "Force edit", 3600, true, &out_json, &err);
    assert(ok);
    assert(out_json.find("\"forced\":true") != std::string::npos);

    // 6. Post 25 messages -> rolling feed capped at 20
    for (int i = 0; i < 25; ++i) {
        const char *mtype = (i % 3 == 0) ? "CROSS_NOTICE" : ((i % 3 == 1) ? "NEED_ACTION" : "MERGED");
        ok = plaza_post_message(cg_root, mtype, "agent-alpha", "wt-1", "msg-" + std::to_string(i), {"src/cowgit"}, &out_json, &err);
        assert(ok);
    }

    // Invalid message type fails
    ok = plaza_post_message(cg_root, "INVALID_TYPE", "agent-alpha", "wt-1", "bad", {}, &out_json, &err);
    assert(!ok);

    // 7. Status check
    ok = plaza_get_status(cg_root, 20, &out_json, &err);
    assert(ok);
    assert(out_json.find("msg-24") != std::string::npos);
    assert(out_json.find("msg-0") == std::string::npos);

    // 8. Release & GC
    ok = plaza_release_lease(cg_root, "agent-gamma", &out_json, &err);
    assert(ok);
    assert(out_json.find("\"released\":1") != std::string::npos);

    ok = plaza_run_gc(cg_root, &out_json, &err);
    assert(ok);
    assert(out_json.find("\"active_leases\":2") != std::string::npos);

    fs::remove_all(tmp, ec);
    std::printf("test_cowgit_plaza: ALL 12 ASSERTIONS PASSED\n");
    return 0;
}
