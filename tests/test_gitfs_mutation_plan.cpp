// SL-4.9：仅内存输入；不启动Git、不访问index / view、不创建线程或挂载。
#include "gitfs/view_mutation_plan.h"
#include <algorithm>
#include <cstdio>

using namespace gitfs;
namespace {
unsigned total = 0, failed = 0;
void check(bool ok, const char *label) {
    ++total;
    if (!ok) ++failed;
    std::printf("%s: %s\n", ok ? "PASS" : "FAIL", label);
}
std::string record(const std::string &path, const std::string &mode = "100644",
                   const std::string &stage = "0", const std::string &oid = std::string(40, 'a')) {
    return mode + " " + oid + " " + stage + "\t" + path + '\0';
}
std::string snapshot(std::initializer_list<std::string> paths) {
    std::string data;
    for (const auto &path : paths) data += record(path);
    return data;
}
ViewMutation changed(std::wstring path, ViewMutationScope scope = ViewMutationScope::Path) {
    ViewMutation event;
    event.relative_path = std::move(path);
    event.scope = scope;
    return event;
}
ViewMutation deleted(std::wstring path, ViewMutationScope scope = ViewMutationScope::Path) {
    auto event = changed(std::move(path), scope);
    event.kind = ViewMutationKind::Deleted;
    return event;
}
ViewMutation renamed(std::wstring from, std::wstring to,
                     ViewMutationScope from_scope = ViewMutationScope::Path,
                     ViewMutationScope to_scope = ViewMutationScope::Path) {
    auto event = changed(std::move(from), from_scope);
    event.kind = ViewMutationKind::Renamed;
    event.destination_path = std::move(to);
    event.destination_scope = to_scope;
    return event;
}
void plan_is(const char *label, std::string_view data, const std::vector<ViewMutation> &events,
             const std::vector<std::string> &expected, const MutationPlanBinding &binding = {}) {
    const auto result = plan_view_mutations(binding, data, events);
    check(result && result.paths == expected && result.detail.empty(), label);
}
void plan_fails(const char *label, std::string_view data, const std::vector<ViewMutation> &events,
                MutationPlanError error, const MutationPlanBinding &binding = {}) {
    const auto result = plan_view_mutations(binding, data, events);
    check(!result && result.error == error && result.paths.empty() && !result.detail.empty(), label);
}

void parsing() {
    const auto empty = parse_stage_z({});
    check(empty && empty.entries.empty(), "合法空快照是成功");
    const std::vector<std::string> paths = {"中文/文件 name.txt", "quote\"name", "tab\tname",
        "line\nname", "back\\slash", " leading ", std::string("invalid-\xff", 9)};
    std::string data;
    for (const auto &path : paths) data += record(path);
    const auto parsed = parse_stage_z(data);
    bool exact = parsed && parsed.entries.size() == paths.size();
    for (size_t i = 0; exact && i < paths.size(); ++i)
        exact = parsed.entries[i].path == paths[i] && parsed.entries[i].mode == "100644" &&
                parsed.entries[i].stage == 0 && parsed.entries[i].object_id == std::string(40, 'a');
    check(exact, "解析保留中文、空白、引号、TAB、换行、反斜杠和坏UTF原始路径字节");
    const auto sha256 = parse_stage_z(record("sha256", "100755", "0", std::string(64, 'F')));
    check(sha256 && sha256.entries.size() == 1 && sha256.entries[0].object_id == std::string(64, 'F'),
          "64位OID及可执行文件mode保留");
    for (const auto *mode : {"100644", "100755", "120000", "160000", "040000"}) {
        const auto result = parse_stage_z(record("entry", mode));
        check(result && result.entries[0].mode == mode, "解析已知Git mode，包括随后不能规划的形态");
    }
    const auto stages = parse_stage_z(record("conflict", "100644", "1") +
        record("conflict", "100644", "2") + record("conflict", "100644", "3"));
    check(stages && stages.entries.size() == 3 && stages.entries[0].stage == 1 &&
          stages.entries[1].stage == 2 && stages.entries[2].stage == 3, "不同冲突stage忠实保留，不静默过滤");

    auto truncated = record("file");
    truncated.pop_back();
    const std::vector<std::string> bad = {truncated, std::string(1, '\0'), record(""),
        record("file", "10064"), record("file", "100648"), record("file", "000000"),
        record("file", "100644", "-1"), record("file", "100644", "4"), record("file", "100644", "00"),
        record("file", "100644", ""), record("file", "100644", "0 extra"),
        record("file", "100644", "0", std::string(39, 'a')),
        record("file", "100644", "0", std::string(41, 'a')),
        record("file", "100644", "0", std::string(63, 'a')),
        record("file", "100644", "0", std::string(40, 'g')),
        std::string("100644 ") + std::string(40, 'a') + " 0 file" + '\0',
        record("file") + record("file"), record("file") + '\0',
        record("a") + record("b", "100644", "0", std::string(64, 'a'))};
    for (const auto &raw : bad) {
        const auto result = parse_stage_z(raw);
        check(!result && result.error == MutationPlanError::MalformedSnapshot &&
              result.entries.empty() && !result.detail.empty(), "坏字段、截断、空记录、重复或混合OID宽度整批解析失败");
    }
    const auto invalid_record = record("bad", "100644", "4");
    for (const auto &raw : {record("ok") + invalid_record, invalid_record + record("ok")}) {
        const auto result = parse_stage_z(raw);
        check(!result && result.entries.empty(), "解析首尾混合有效 / 无效记录不遗留部分条目");
    }
}

void mapping() {
    const auto data = snapshot({"dir/a", "dir/sub/b", "dir2/c", "old/file", "new/file", "plain", "中文/文件 name.txt"});
    plan_is("Changed Path精确选取", data, {changed(L"plain")}, {"plain"});
    plan_is("Deleted按快照保留已消失源", data, {deleted(L"old/file")}, {"old/file"});
    plan_is("Changed Subtree只选目录后代", data, {changed(L"dir", ViewMutationScope::Subtree)}, {"dir/a", "dir/sub/b"});
    plan_is("Deleted Subtree不查view存在性", data, {deleted(L"dir", ViewMutationScope::Subtree)}, {"dir/a", "dir/sub/b"});
    plan_fails("Path与旧tracked目录前缀形态冲突不静默空成功", data, {changed(L"dir")}, MutationPlanError::UnplannableMutation);
    plan_fails("Subtree与旧tracked同名文件形态冲突不静默空成功", data, {changed(L"plain", ViewMutationScope::Subtree)}, MutationPlanError::UnplannableMutation);
    plan_fails("新子项经过旧tracked文件前缀不猜测替换历史", data, {changed(L"plain/child")}, MutationPlanError::UnplannableMutation);
    plan_fails("rename目标形态冲突同样整批拒绝", data,
        {renamed(L"old/file", L"plain", ViewMutationScope::Path, ViewMutationScope::Subtree)}, MutationPlanError::UnplannableMutation);
    plan_is("Windows事件分隔符映射但保留tracked字节", data, {changed(L"中文\\文件 name.txt")}, {"中文/文件 name.txt"});
    plan_is("未跟踪路径明确成功且无候选", data, {changed(L"untracked")}, {});
    plan_is("空快照仍可规划合法事件", {}, {changed(L"new")}, {});
    plan_is("空事件批次成功无候选", data, {}, {});
    plan_is("Renamed Path并集保留源与目标", data, {renamed(L"old/file", L"new/file")}, {"new/file", "old/file"});
    plan_is("Renamed目标未跟踪仍选源", data, {renamed(L"old/file", L"absent")}, {"old/file"});
    plan_is("Renamed源未跟踪仍选目标", data, {renamed(L"absent", L"new/file")}, {"new/file"});
    plan_is("目录rename双Subtree", data,
        {renamed(L"dir", L"old", ViewMutationScope::Subtree, ViewMutationScope::Subtree)}, {"dir/a", "dir/sub/b", "old/file"});
    plan_is("rename源目录与目标Path分别展开", data,
        {renamed(L"dir", L"plain", ViewMutationScope::Subtree)}, {"dir/a", "dir/sub/b", "plain"});
    plan_is("rename源Path与目标目录分别展开", data,
        {renamed(L"plain", L"dir", ViewMutationScope::Path, ViewMutationScope::Subtree)}, {"dir/a", "dir/sub/b", "plain"});
    std::vector<ViewMutation> events = {changed(L"dir", ViewMutationScope::Subtree), deleted(L"dir/a"),
        renamed(L"dir/a", L"plain"), changed(L"dir/a"), changed(L"中文/文件 name.txt")};
    const std::vector<std::string> expected = {"dir/a", "dir/sub/b", "plain", "中文/文件 name.txt"};
    plan_is("重叠与重复事件候选按原字节排序去重", data, events, expected);
    std::reverse(events.begin(), events.end());
    plan_is("事件乱序产生同一候选集合", data, events, expected);
    plan_is("不做Unicode规范化或trim", snapshot({"café", "cafe\xcc\x81", " leading"}),
        {changed(L"café"), changed(L" leading")}, {" leading", "café"});
    plan_is("stage0符号链接可规划", record("link", "120000"), {deleted(L"link")}, {"link"});
}

void controls_and_errors() {
    const auto data = snapshot({"file", "meta/file", "cow/file", "base/file", ".gitignore", ".git/config",
        "nested/.git/config", ".fastgit", "nested/.fastgit", "owned/file", "owned2/file"});
    plan_is("普通meta / cow / base不是全局控制路径", data,
        {changed(L"meta", ViewMutationScope::Subtree), changed(L"cow/file"), changed(L"base/file")},
        {"base/file", "cow/file", "meta/file"});
    plan_is(".git组件忽略且.gitignore保留", data,
        {changed(L".GIT/config"), deleted(L"nested/.git/config"), changed(L".gitignore")}, {".gitignore"});
    plan_is("父Subtree不会选内部.git条目", data, {changed(L"nested", ViewMutationScope::Subtree)}, {"nested/.fastgit"});
    plan_is("默认不猜测.fastgit的布局归属", data, {changed(L".fastgit")}, {".fastgit"});
    const MutationPlanBinding binding{{L".fastgit", L"owned"}};
    plan_is("显式控制路径按组件边界排除", data,
        {changed(L".fastgit"), changed(L"owned", ViewMutationScope::Subtree), changed(L"owned2", ViewMutationScope::Subtree), changed(L"nested/.fastgit")},
        {"nested/.fastgit", "owned2/file"}, binding);
    plan_is("rename两端控制区明确忽略", data, {renamed(L".git/a", L"owned/b")}, {}, binding);
    for (const auto &event : {renamed(L"file", L".git/file"), renamed(L"owned/file", L"file")})
        plan_fails("rename跨控制边界不能丢掉一端", data, {event}, MutationPlanError::ControlBoundary, binding);
    const MutationPlanBinding nested{{L"meta\\cache"}};
    plan_is("绑定可规范化分隔符且不屏蔽同名前缀", snapshot({"meta/cache/a", "meta/cache2/a"}),
        {changed(L"meta", ViewMutationScope::Subtree)}, {"meta/cache2/a"}, nested);
    for (const auto &path : {L"", L"/absolute", L"C:relative", L"C:\\absolute", L"\\\\server\\share",
         L"a//b", L"a/", L".", L"a/..", L"a/./b", L"a/../b", L"a.", L"a ", L"a:stream",
         L"a?", L"a*", L"a\"", L"a<", L"a>", L"a|", L"tab\tname", L"line\nname", L"NUL.txt", L"COM1", L"LPT\u00b2.log"})
        plan_fails("拒绝无法无歧义表示的事件路径", data, {changed(path)}, MutationPlanError::InvalidMutation);
    plan_fails("事件内嵌NUL拒绝", data, {changed(std::wstring(L"a\0b", 3))}, MutationPlanError::InvalidMutation);
    plan_fails("事件孤立UTF16 surrogate拒绝", data, {changed(std::wstring(1, static_cast<wchar_t>(0xd800)))}, MutationPlanError::InvalidMutation);
    plan_fails("无效控制绑定拒绝", data, {}, MutationPlanError::InvalidBinding, {{L".git/../file"}});
    plan_fails("忽略控制区前仍校验全部路径", data, {changed(L".git/../file")}, MutationPlanError::InvalidMutation);
    plan_fails("控制rename目标也先验证", data, {renamed(L".git/a", L".git/../file")}, MutationPlanError::InvalidMutation);
    plan_fails("空rename目标拒绝", data, {renamed(L"file", L"")}, MutationPlanError::InvalidMutation);
    auto unknown = changed(L"file");
    unknown.kind = static_cast<ViewMutationKind>(99);
    plan_fails("未知kind拒绝", data, {unknown}, MutationPlanError::InvalidMutation);
    unknown = changed(L"file", static_cast<ViewMutationScope>(99));
    plan_fails("未知source scope拒绝", data, {unknown}, MutationPlanError::InvalidMutation);
    unknown = renamed(L"file", L"new", ViewMutationScope::Path, static_cast<ViewMutationScope>(99));
    plan_fails("未知destination scope拒绝", data, {unknown}, MutationPlanError::InvalidMutation);
    unknown = changed(L"file");
    unknown.destination_path = L"ignored";
    plan_fails("非rename不能静默携带目标", data, {unknown}, MutationPlanError::InvalidMutation);
}

void unplannable_and_atomicity() {
    for (const auto *mode : {"160000", "040000"})
        plan_fails("gitlink / sparse-directory整份快照无法规划", record("file") + record("other", mode),
            {changed(L"file")}, MutationPlanError::UnplannableSnapshot);
    plan_fails("冲突stage不静默过滤成stage0", record("file") + record("conflict", "100644", "1"),
        {changed(L"file")}, MutationPlanError::UnplannableSnapshot);
    for (const auto &path : {"bad\\name", "bad\tname", "bad\nname", "bad\"name", "bad:stream", "NUL", "a.", "a ", "a//b", "/a", "a/../b", "a/"})
        plan_fails("parser能保留而Windows规划器明确拒绝的tracked路径", record("file") + record(path),
            {changed(L"file")}, MutationPlanError::UnplannableSnapshot);
    plan_fails("坏UTF8快照不改写成有效路径", record(std::string("bad\xff", 4)), {}, MutationPlanError::UnplannableSnapshot);
    plan_fails("文件与目录同路径冲突", snapshot({"a", "a/b"}), {}, MutationPlanError::PathAlias);
    plan_fails("反序文件与目录同路径冲突", snapshot({"a/b", "a"}), {}, MutationPlanError::PathAlias);
    plan_fails("即使精确命中仍拒绝大小写等价冲突", snapshot({"Name", "name"}), {changed(L"Name")}, MutationPlanError::PathAlias);
    plan_fails("单条tracked与事件完整路径别名拒绝", record("Name"), {changed(L"name")}, MutationPlanError::PathAlias);
    plan_fails("Subtree目录前缀别名不能当空成功", record("Dir/a"), {changed(L"dir", ViewMutationScope::Subtree)}, MutationPlanError::PathAlias);
    plan_fails("新叶子也检查已有目录前缀别名", record("Dir/a"), {changed(L"dir/new")}, MutationPlanError::PathAlias);
    plan_fails("快照不同叶子目录前缀别名拒绝", snapshot({"Dir/a", "dir/b"}), {changed(L"Dir/a")}, MutationPlanError::PathAlias);
    plan_fails("非ASCII别名按CompareStringOrdinal诊断", record("Ä/a"), {changed(L"ä", ViewMutationScope::Subtree)}, MutationPlanError::PathAlias);
    plan_fails("rename目标别名同样拒绝", snapshot({"file", "Name"}), {renamed(L"file", L"name")}, MutationPlanError::PathAlias);
    const auto good = changed(L"file");
    const auto bad = changed(L"../file");
    for (const auto &events : {std::vector<ViewMutation>{good, bad}, std::vector<ViewMutation>{bad, good}})
        plan_fails("有效无效混合批次两种顺序均无部分候选", record("file"), events, MutationPlanError::InvalidMutation);
    plan_is("连续调用前一次成功", record("file"), {good}, {"file"});
    plan_fails("连续调用随后失败不残留候选", record("file"), {bad}, MutationPlanError::InvalidMutation);
    plan_is("连续调用失败后仍确定性成功", record("file"), {good}, {"file"});
    auto malformed = record("file");
    malformed.pop_back();
    plan_fails("规划入口保留解析错误类别", malformed, {good}, MutationPlanError::MalformedSnapshot);
}
} // namespace

int main() {
    parsing();
    mapping();
    controls_and_errors();
    unplannable_and_atomicity();
    std::printf("SL-4.9: %u/%u PASS\n", total - failed, total);
    return failed ? 1 : 0;
}
