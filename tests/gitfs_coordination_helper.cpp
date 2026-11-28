// 真实独立CLI进程；父测试持有事件和run_process Job，不经过shell。
#include "gitfs_coordination_test_util.h"
using namespace coordination_test;
int wmain(int argc, wchar_t **argv) {
    try {
        if (argc == 3 && std::wstring(argv[1]) == L"leaf") {
            Event ready(std::wstring(argv[2]) + L"-leaf-ready", false), release(std::wstring(argv[2]) + L"-leaf-release", false);
            ready.set(); release.wait(); return 0;
        }
        require(argc == 13, "helper arguments");
        CoordinationEndpoint endpoint;
        endpoint.pipe = argv[3]; endpoint.owner = {static_cast<uint32_t>(std::stoul(argv[4])), std::stoull(argv[5])};
        endpoint.repository = utf8(argv[6]); endpoint.generation = utf8(argv[7]); endpoint.content_generation = utf8(argv[8]);
        const auto operation = utf8(argv[9]), mode = utf8(argv[10]); const std::wstring gates = argv[11];
        const auto expected = static_cast<CoordinationCode>(std::stoul(argv[12]));
        auto message = coordination_begin_message(endpoint, operation);
        std::printf("CLIENT identity=%u/%llu repository=%s generation=%s content=%s mode=%s\n", message.client.pid,
            static_cast<unsigned long long>(message.client.creation_time), message.repository.c_str(), message.generation.c_str(), message.content_generation.c_str(), mode.c_str());
        if (mode == "wrong-repo") message.repository += "x";
        if (mode == "wrong-generation") message.generation += "x";
        if (mode == "wrong-client") ++message.client.creation_time;
        if (mode == "wrong-version") message.version = 2;
        if (mode == "wrong-owner") ++endpoint.owner.creation_time;
        const auto begin = coordination_exchange(endpoint, message); log_reply("begin", begin);
        if (!begin.success()) { require(begin.code == expected, "expected begin rejection"); return 0; }
        Event acquired(gates + L"-acquired", false), go(gates + L"-go", false), managed(gates + L"-managed", false), end(gates + L"-end", false);
        acquired.set(); go.wait();
        if (mode == "abandon") { std::printf("CLIENT abandon after confirmed lease\n"); std::fflush(stdout); return 0; }
        if (mode == "orphan") {
            std::wstring line = L"\"" + std::wstring(argv[0]) + L"\" leaf \"" + gates + L"\"";
            STARTUPINFOW startup{}; startup.cb = sizeof(startup); PROCESS_INFORMATION process{};
            require(CreateProcessW(argv[0], line.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &startup, &process) != FALSE, "controlled orphan descendant");
            CloseHandle(process.hThread);
            write(fs::path(argv[2]) / L".fixture-control" / (std::wstring(argv[9]) + L".pid"), std::to_string(process.dwProcessId));
            Event ready(gates + L"-leaf-ready", false); ready.wait();
            auto lie = message; lie.action = CoordinationAction::End; lie.epoch = begin.epoch; lie.lease = begin.lease; lie.writers_closed = true;
            const auto rejected = coordination_exchange(endpoint, lie); log_reply("live-descendant", rejected);
            require(rejected.code == CoordinationCode::Protocol, "live descendant rejects writer-closed claim");
            CloseHandle(process.hProcess); managed.set(); end.wait();
            std::printf("CLIENT exits with controlled descendant retained in owner Job\n"); std::fflush(stdout); return 0;
        }
        bool closed = true, management_ok = true;
        if (mode == "setall" || mode == "replay") {
            const auto result = coordination_set_all(git_request(argv[1], argv[2]));
            log_transaction("client/preparation", result.preparation);
            for (const auto &command : result.commands) log_command(command.phase, command.request, command.result);
            closed = result.writers_closed; management_ok = result.success;
            std::printf("MANAGED success=%d writers_closed=%d detail=%s\n", result.success, result.writers_closed, result.detail.c_str());
        }
        managed.set(); end.wait();
        message.action = management_ok ? CoordinationAction::End : CoordinationAction::Fail;
        if (mode == "fail") message.action = CoordinationAction::Fail;
        message.writers_closed = closed; message.epoch = begin.epoch; message.lease = begin.lease;
        if (mode == "replay") {
            auto stale = message; ++stale.epoch; const auto rejected = coordination_exchange(endpoint, stale); log_reply("stale-epoch", rejected);
            require(rejected.code == CoordinationCode::Stale, "stale epoch rejected before valid End");
        }
        const auto result = coordination_exchange(endpoint, message); log_reply("end", result);
        require(result.code == expected && management_ok, "expected final reply and management result");
        if (mode == "replay") {
            const auto duplicate = coordination_exchange(endpoint, message); log_reply("duplicate-end", duplicate); require(duplicate.code == CoordinationCode::Stale, "End replay rejected");
            const auto duplicate_begin = coordination_exchange(endpoint, coordination_begin_message(endpoint, operation)); log_reply("duplicate-begin", duplicate_begin);
            require(duplicate_begin.code == CoordinationCode::Stale, "operation replay rejected");
        }
        return 0;
    } catch (const std::exception &e) { std::printf("HELPER STOP: %s\n", e.what()); std::fflush(stdout); return 1; }
}
