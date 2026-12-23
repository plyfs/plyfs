/**
 * @file cowgit_plaza.cpp
 *
 * Lightweight local multi-agent coordination plaza & file-scope lease registry.
 * Stores active leases in `<cowgit_root>/plaza/leases.json` and a rolling
 * 20-entry activity feed in `<cowgit_root>/plaza/feed.jsonl`.
 */

#include "cowgit_plaza.h"
#include "cowgit_json.h"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <fstream>
#include <sstream>

namespace cowgit {

namespace {

constexpr std::size_t kMaxFeedEntries = 20;
constexpr std::int64_t kDefaultTtlSec = 3600;

std::int64_t now_epoch_sec() {
    using namespace std::chrono;
    return duration_cast<seconds>(system_clock::now().time_since_epoch()).count();
}

std::string normalize_scope_path(std::string s) {
    for (char &c : s) {
        if (c == '\\') c = '/';
    }
    while (s.size() >= 2 && s[0] == '.' && s[1] == '/') {
        s.erase(0, 2);
    }
    while (!s.empty() && s.front() == '/') {
        s.erase(s.begin());
    }
    while (s.size() >= 2 && s.substr(s.size() - 2) == "/*") {
        s.erase(s.size() - 2);
    }
    while (s.size() >= 3 && s.substr(s.size() - 3) == "/**") {
        s.erase(s.size() - 3);
    }
    while (!s.empty() && s.back() == '/') {
        s.pop_back();
    }
    return s;
}

bool is_valid_message_type(const std::string &t) {
    return t == "LEASE" || t == "CROSS_NOTICE" || t == "NEED_ACTION" || t == "MERGED";
}

fs::path plaza_dir_path(const fs::path &cg_root) {
    return cg_root / "plaza";
}

fs::path leases_file_path(const fs::path &cg_root) {
    return plaza_dir_path(cg_root) / "leases.json";
}

fs::path feed_file_path(const fs::path &cg_root) {
    return plaza_dir_path(cg_root) / "feed.jsonl";
}

void ensure_git_info_exclude_for_cowgit(const fs::path &cg_root) {
    std::error_code ec;
    const fs::path parent = cg_root.parent_path();
    const fs::path git_dir = parent / ".git";
    if (!fs::is_directory(git_dir, ec)) return;
    const fs::path info_dir = git_dir / "info";
    fs::create_directories(info_dir, ec);
    const fs::path exclude_file = info_dir / "exclude";
    std::string content;
    read_text_file(exclude_file, &content);
    if (content.find(".cowgit/") != std::string::npos || content.find(".cowgit\n") != std::string::npos) {
        return;
    }
    if (!content.empty() && content.back() != '\n') content.push_back('\n');
    content += ".cowgit/\n";
    write_text_file_atomic(exclude_file, content, nullptr);
}

std::string serialize_string_array(const std::vector<std::string> &items) {
    std::ostringstream os;
    os << "[";
    for (std::size_t i = 0; i < items.size(); ++i) {
        if (i > 0) os << ",";
        os << json::quote(items[i]);
    }
    os << "]";
    return os.str();
}

std::string serialize_lease_json(const PlazaLease &l) {
    std::ostringstream os;
    os << "{\"lease_id\":" << json::quote(l.lease_id)
       << ",\"agent\":" << json::quote(l.agent)
       << ",\"worktree_id\":" << json::quote(l.worktree_id)
       << ",\"scope\":" << serialize_string_array(l.scope)
       << ",\"summary\":" << json::quote(l.summary)
       << ",\"created_epoch\":" << l.created_epoch
       << ",\"expires_epoch\":" << l.expires_epoch << "}";
    return os.str();
}

std::string serialize_message_json(const PlazaMessage &m) {
    std::ostringstream os;
    os << "{\"ts_epoch\":" << m.ts_epoch
       << ",\"type\":" << json::quote(m.type)
       << ",\"agent\":" << json::quote(m.agent)
       << ",\"worktree_id\":" << json::quote(m.worktree_id)
       << ",\"summary\":" << json::quote(m.summary)
       << ",\"scope\":" << serialize_string_array(m.scope) << "}";
    return os.str();
}

bool load_leases(const fs::path &cg_root, std::vector<PlazaLease> *out) {
    out->clear();
    std::string text;
    if (!read_text_file(leases_file_path(cg_root), &text) || text.empty()) {
        return true;
    }
    const std::vector<std::string> objs = json::split_object_array(text, "leases");
    for (const auto &obj : objs) {
        PlazaLease l;
        json::get_string(obj, "lease_id", &l.lease_id);
        json::get_string(obj, "agent", &l.agent);
        json::get_string(obj, "worktree_id", &l.worktree_id);
        json::get_string_array(obj, "scope", &l.scope);
        json::get_string(obj, "summary", &l.summary);
        long long ce = 0, ee = 0;
        if (json::get_int64(obj, "created_epoch", &ce)) l.created_epoch = ce;
        if (json::get_int64(obj, "expires_epoch", &ee)) l.expires_epoch = ee;
        if (!l.lease_id.empty()) {
            out->push_back(std::move(l));
        }
    }
    return true;
}

bool save_leases(const fs::path &cg_root, const std::vector<PlazaLease> &leases, std::string *err_out) {
    std::error_code ec;
    fs::create_directories(plaza_dir_path(cg_root), ec);
    ensure_git_info_exclude_for_cowgit(cg_root);
    std::ostringstream os;
    os << "{\"version\":1,\"leases\":[";
    for (std::size_t i = 0; i < leases.size(); ++i) {
        if (i > 0) os << ",";
        os << serialize_lease_json(leases[i]);
    }
    os << "]}\n";
    return write_text_file_atomic(leases_file_path(cg_root), os.str(), err_out);
}

std::vector<PlazaMessage> load_feed(const fs::path &cg_root) {
    std::vector<PlazaMessage> msgs;
    std::string text;
    if (!read_text_file(feed_file_path(cg_root), &text) || text.empty()) {
        return msgs;
    }
    std::istringstream is(text);
    std::string line;
    while (std::getline(is, line)) {
        if (line.empty()) continue;
        PlazaMessage m;
        long long ts = 0;
        if (json::get_int64(line, "ts_epoch", &ts)) m.ts_epoch = ts;
        json::get_string(line, "type", &m.type);
        json::get_string(line, "agent", &m.agent);
        json::get_string(line, "worktree_id", &m.worktree_id);
        json::get_string(line, "summary", &m.summary);
        json::get_string_array(line, "scope", &m.scope);
        if (!m.type.empty()) {
            msgs.push_back(std::move(m));
        }
    }
    return msgs;
}

bool save_feed(const fs::path &cg_root, std::vector<PlazaMessage> msgs, std::string *err_out) {
    std::error_code ec;
    fs::create_directories(plaza_dir_path(cg_root), ec);
    ensure_git_info_exclude_for_cowgit(cg_root);
    if (msgs.size() > kMaxFeedEntries) {
        msgs.erase(msgs.begin(), msgs.begin() + static_cast<std::ptrdiff_t>(msgs.size() - kMaxFeedEntries));
    }
    std::ostringstream os;
    for (const auto &m : msgs) {
        os << serialize_message_json(m) << "\n";
    }
    return write_text_file_atomic(feed_file_path(cg_root), os.str(), err_out);
}

std::size_t prune_expired(std::vector<PlazaLease> *leases, std::int64_t now) {
    const std::size_t before = leases->size();
    leases->erase(
        std::remove_if(leases->begin(), leases->end(), [now](const PlazaLease &l) {
            return l.expires_epoch > 0 && l.expires_epoch <= now;
        }),
        leases->end());
    return before - leases->size();
}

} // namespace

bool plaza_scopes_overlap(const std::string &a_raw, const std::string &b_raw) {
    const std::string a = normalize_scope_path(a_raw);
    const std::string b = normalize_scope_path(b_raw);
    if (a.empty() || b.empty() || a == "." || b == "." || a == "*" || b == "*") {
        return true;
    }
    if (a == b) return true;
    if (a.size() < b.size() && b.compare(0, a.size(), a) == 0 && b[a.size()] == '/') {
        return true;
    }
    if (b.size() < a.size() && a.compare(0, b.size(), b) == 0 && a[b.size()] == '/') {
        return true;
    }
    return false;
}

bool plaza_claim_lease(const fs::path &cg_root,
                       const std::string &agent,
                       const std::string &worktree_id,
                       const std::vector<std::string> &scope,
                       const std::string &summary,
                       std::int64_t ttl_sec,
                       bool force,
                       std::string *out_json,
                       std::string *err_out) {
    if (agent.empty()) {
        if (err_out) *err_out = "agent name is required";
        return false;
    }
    if (scope.empty()) {
        if (err_out) *err_out = "at least one file/directory scope is required";
        return false;
    }
    const std::int64_t now = now_epoch_sec();
    const std::int64_t effective_ttl = (ttl_sec > 0) ? ttl_sec : kDefaultTtlSec;

    std::vector<PlazaLease> leases;
    load_leases(cg_root, &leases);
    prune_expired(&leases, now);

    std::vector<PlazaLease> conflicts;
    for (const auto &existing : leases) {
        const bool same_owner =
            (existing.agent == agent) &&
            (worktree_id.empty() || existing.worktree_id.empty() || existing.worktree_id == worktree_id);
        if (same_owner) continue;
        bool overlaps = false;
        for (const auto &s1 : scope) {
            for (const auto &s2 : existing.scope) {
                if (plaza_scopes_overlap(s1, s2)) {
                    overlaps = true;
                    break;
                }
            }
            if (overlaps) break;
        }
        if (overlaps) {
            conflicts.push_back(existing);
        }
    }

    const bool has_conflict = !conflicts.empty();
    const char *tier = has_conflict ? "T2" : "T1";
    if (has_conflict && !force) {
        if (out_json) {
            std::ostringstream os;
            os << "{\"ok\":false,\"tier\":\"T2\",\"conflict\":true,\"conflicts\":[";
            for (std::size_t i = 0; i < conflicts.size(); ++i) {
                if (i > 0) os << ",";
                os << serialize_lease_json(conflicts[i]);
            }
            os << "],\"hint\":\"Scope overlaps an active lease. Coordinate via plaza_post(NEED_ACTION) or pass force=true.\"}";
            *out_json = os.str();
        }
        if (err_out) *err_out = "T2 scope conflict with active lease";
        return false;
    }

    PlazaLease nl;
    nl.lease_id = "lease-" + generate_short_id(agent + ":" + std::to_string(now));
    nl.agent = agent;
    nl.worktree_id = worktree_id;
    nl.scope = scope;
    nl.summary = summary;
    nl.created_epoch = now;
    nl.expires_epoch = now + effective_ttl;
    leases.push_back(nl);

    if (!save_leases(cg_root, leases, err_out)) {
        return false;
    }

    auto feed = load_feed(cg_root);
    PlazaMessage msg;
    msg.ts_epoch = now;
    msg.type = "LEASE";
    msg.agent = agent;
    msg.worktree_id = worktree_id;
    msg.summary = summary.empty() ? ("Claimed " + nl.lease_id) : summary;
    msg.scope = scope;
    feed.push_back(std::move(msg));
    save_feed(cg_root, std::move(feed), nullptr);

    if (out_json) {
        std::ostringstream os;
        os << "{\"ok\":true,\"tier\":" << json::quote(tier)
           << ",\"forced\":" << (has_conflict && force ? "true" : "false")
           << ",\"lease\":" << serialize_lease_json(nl)
           << ",\"active_leases\":" << leases.size() << "}";
        *out_json = os.str();
    }
    return true;
}

bool plaza_release_lease(const fs::path &cg_root,
                         const std::string &target,
                         std::string *out_json,
                         std::string *err_out) {
    if (target.empty()) {
        if (err_out) *err_out = "lease_id, agent, or worktree_id is required";
        return false;
    }
    const std::int64_t now = now_epoch_sec();
    std::vector<PlazaLease> leases;
    load_leases(cg_root, &leases);
    prune_expired(&leases, now);

    std::size_t removed = 0;
    leases.erase(
        std::remove_if(leases.begin(), leases.end(), [&](const PlazaLease &l) {
            if (l.lease_id == target || l.agent == target || (!l.worktree_id.empty() && l.worktree_id == target)) {
                ++removed;
                return true;
            }
            return false;
        }),
        leases.end());

    if (!save_leases(cg_root, leases, err_out)) {
        return false;
    }
    if (out_json) {
        std::ostringstream os;
        os << "{\"ok\":true,\"target\":" << json::quote(target)
           << ",\"released\":" << removed
           << ",\"active_leases\":" << leases.size() << "}";
        *out_json = os.str();
    }
    return true;
}

bool plaza_get_status(const fs::path &cg_root,
                      std::size_t feed_limit,
                      std::string *out_json,
                      std::string *err_out) {
    const std::int64_t now = now_epoch_sec();
    std::vector<PlazaLease> leases;
    load_leases(cg_root, &leases);
    const std::size_t pruned = prune_expired(&leases, now);
    if (pruned > 0) {
        save_leases(cg_root, leases, nullptr);
    }

    auto feed = load_feed(cg_root);
    const std::size_t cap = (feed_limit == 0 || feed_limit > kMaxFeedEntries) ? kMaxFeedEntries : feed_limit;
    if (feed.size() > cap) {
        feed.erase(feed.begin(), feed.begin() + static_cast<std::ptrdiff_t>(feed.size() - cap));
    }

    if (out_json) {
        std::ostringstream os;
        os << "{\"ok\":true,\"active_leases\":[";
        for (std::size_t i = 0; i < leases.size(); ++i) {
            if (i > 0) os << ",";
            os << serialize_lease_json(leases[i]);
        }
        os << "],\"feed\":[";
        for (std::size_t i = 0; i < feed.size(); ++i) {
            if (i > 0) os << ",";
            os << serialize_message_json(feed[i]);
        }
        os << "],\"pruned_expired\":" << pruned << "}";
        *out_json = os.str();
    }
    (void)err_out;
    return true;
}

bool plaza_post_message(const fs::path &cg_root,
                        const std::string &type,
                        const std::string &agent,
                        const std::string &worktree_id,
                        const std::string &summary,
                        const std::vector<std::string> &scope,
                        std::string *out_json,
                        std::string *err_out) {
    if (!is_valid_message_type(type)) {
        if (err_out) *err_out = "type must be one of LEASE, CROSS_NOTICE, NEED_ACTION, MERGED";
        return false;
    }
    if (agent.empty() || summary.empty()) {
        if (err_out) *err_out = "agent and summary are required";
        return false;
    }
    auto feed = load_feed(cg_root);
    PlazaMessage msg;
    msg.ts_epoch = now_epoch_sec();
    msg.type = type;
    msg.agent = agent;
    msg.worktree_id = worktree_id;
    msg.summary = summary;
    msg.scope = scope;
    feed.push_back(msg);
    if (!save_feed(cg_root, std::move(feed), err_out)) {
        return false;
    }
    if (out_json) {
        std::ostringstream os;
        os << "{\"ok\":true,\"posted\":" << serialize_message_json(msg) << "}";
        *out_json = os.str();
    }
    return true;
}

bool plaza_run_gc(const fs::path &cg_root,
                  std::string *out_json,
                  std::string *err_out) {
    const std::int64_t now = now_epoch_sec();
    std::vector<PlazaLease> leases;
    load_leases(cg_root, &leases);
    const std::size_t pruned = prune_expired(&leases, now);
    if (!save_leases(cg_root, leases, err_out)) {
        return false;
    }
    auto feed = load_feed(cg_root);
    const std::size_t feed_before = feed.size();
    const std::size_t trimmed = (feed_before > kMaxFeedEntries) ? (feed_before - kMaxFeedEntries) : 0;
    if (!save_feed(cg_root, std::move(feed), err_out)) {
        return false;
    }
    if (out_json) {
        std::ostringstream os;
        os << "{\"ok\":true,\"pruned_leases\":" << pruned
           << ",\"trimmed_feed\":" << trimmed
           << ",\"active_leases\":" << leases.size() << "}";
        *out_json = os.str();
    }
    return true;
}

int cmd_plaza(const std::vector<std::string> &args,
              const std::string &explicit_store_dir,
              bool as_json) {
    if (args.empty() || args[0] == "-h" || args[0] == "--help") {
        std::printf(
            "Usage:\n"
            "  cowgit plaza status [--limit N] [--json]\n"
            "  cowgit plaza claim --agent <name> --scope <path> [--scope <path>...] [--worktree <id>] [--summary <text>] [--ttl <sec>] [--force] [--json]\n"
            "  cowgit plaza release <lease_id|agent|worktree_id> [--json]\n"
            "  cowgit plaza post --type <LEASE|CROSS_NOTICE|NEED_ACTION|MERGED> --agent <name> --summary <text> [--worktree <id>] [--scope <path>...] [--json]\n"
            "  cowgit plaza gc [--json]\n");
        return 0;
    }

    const std::string sub = args[0];
    std::string base_repo;
    for (std::size_t i = 1; i < args.size(); ++i) {
        if (args[i] == "--base" && i + 1 < args.size()) base_repo = args[++i];
        else if (args[i] == "--json") as_json = true;
    }
    std::error_code ec;
    const fs::path probe = base_repo.empty() ? fs::current_path(ec) : path_from_utf8(base_repo);
    const fs::path cg_root = resolve_cowgit_root(probe, explicit_store_dir, nullptr, true);

    std::string out_json;
    std::string err;

    if (sub == "status") {
        std::size_t limit = kMaxFeedEntries;
        for (std::size_t i = 1; i < args.size(); ++i) {
            if (args[i] == "--limit" && i + 1 < args.size()) {
                limit = static_cast<std::size_t>(std::strtoull(args[++i].c_str(), nullptr, 10));
            }
        }
        plaza_get_status(cg_root, limit, &out_json, &err);
        std::printf("%s\n", out_json.c_str());
        return 0;
    }

    if (sub == "claim") {
        std::string agent, worktree_id, summary;
        std::vector<std::string> scope;
        std::int64_t ttl = kDefaultTtlSec;
        bool force = false;
        for (std::size_t i = 1; i < args.size(); ++i) {
            if (args[i] == "--agent" && i + 1 < args.size()) agent = args[++i];
            else if (args[i] == "--worktree" && i + 1 < args.size()) worktree_id = args[++i];
            else if (args[i] == "--summary" && i + 1 < args.size()) summary = args[++i];
            else if (args[i] == "--scope" && i + 1 < args.size()) scope.push_back(args[++i]);
            else if (args[i] == "--ttl" && i + 1 < args.size()) ttl = std::strtoll(args[++i].c_str(), nullptr, 10);
            else if (args[i] == "--force") force = true;
        }
        const bool ok = plaza_claim_lease(cg_root, agent, worktree_id, scope, summary, ttl, force, &out_json, &err);
        if (!out_json.empty()) {
            std::printf("%s\n", out_json.c_str());
        } else if (!ok) {
            std::fprintf(stderr, "error: %s\n", err.c_str());
        }
        return ok ? 0 : 1;
    }

    if (sub == "release") {
        std::string target;
        for (std::size_t i = 1; i < args.size(); ++i) {
            if (args[i] == "--base" && i + 1 < args.size()) { ++i; continue; }
            if (args[i] == "--json") continue;
            if (target.empty()) target = args[i];
        }
        const bool ok = plaza_release_lease(cg_root, target, &out_json, &err);
        if (!out_json.empty()) std::printf("%s\n", out_json.c_str());
        else if (!ok) std::fprintf(stderr, "error: %s\n", err.c_str());
        return ok ? 0 : 1;
    }

    if (sub == "post") {
        std::string type = "CROSS_NOTICE", agent, worktree_id, summary;
        std::vector<std::string> scope;
        for (std::size_t i = 1; i < args.size(); ++i) {
            if (args[i] == "--type" && i + 1 < args.size()) type = args[++i];
            else if (args[i] == "--agent" && i + 1 < args.size()) agent = args[++i];
            else if (args[i] == "--worktree" && i + 1 < args.size()) worktree_id = args[++i];
            else if (args[i] == "--summary" && i + 1 < args.size()) summary = args[++i];
            else if (args[i] == "--scope" && i + 1 < args.size()) scope.push_back(args[++i]);
        }
        const bool ok = plaza_post_message(cg_root, type, agent, worktree_id, summary, scope, &out_json, &err);
        if (!out_json.empty()) std::printf("%s\n", out_json.c_str());
        else if (!ok) std::fprintf(stderr, "error: %s\n", err.c_str());
        return ok ? 0 : 1;
    }

    if (sub == "gc") {
        const bool ok = plaza_run_gc(cg_root, &out_json, &err);
        if (!out_json.empty()) std::printf("%s\n", out_json.c_str());
        else if (!ok) std::fprintf(stderr, "error: %s\n", err.c_str());
        return ok ? 0 : 1;
    }

    std::fprintf(stderr, "error: unknown plaza subcommand: %s\n", sub.c_str());
    return 1;
}

} // namespace cowgit
