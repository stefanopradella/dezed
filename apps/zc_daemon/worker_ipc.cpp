#include "worker_ipc.hpp"

#include <array>
#include <atomic>
#include <cerrno>
#include <charconv>
#include <cstring>
#include <mutex>
#include <thread>
#include <vector>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <csignal>
#include <fcntl.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>
extern char** environ;
#endif

namespace dezed::daemon {
namespace {

void appendJsonString(std::string& out, std::string_view value) {
    out.push_back('"');
    for (const unsigned char ch : value) {
        switch (ch) {
        case '"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\b': out += "\\b"; break;
        case '\f': out += "\\f"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (ch < 0x20) {
                static constexpr char hex[] = "0123456789abcdef";
                out += "\\u00";
                out.push_back(hex[(ch >> 4) & 0x0f]);
                out.push_back(hex[ch & 0x0f]);
            } else {
                out.push_back(static_cast<char>(ch));
            }
            break;
        }
    }
    out.push_back('"');
}

class FlatJsonParser {
public:
    explicit FlatJsonParser(std::string_view text) : text_(text) {}

    bool parseObject(const std::function<bool(std::string_view key, FlatJsonParser&)>& onField) {
        if (!consume('{')) {
            return false;
        }
        skipWs();
        if (pos_ < text_.size() && text_[pos_] == '}') {
            ++pos_;
            skipWs();
            return pos_ == text_.size();
        }
        for (;;) {
            std::string key;
            if (!parseString(key) || !consume(':')) {
                return false;
            }
            if (!onField(key, *this)) {
                return false;
            }
            if (consume(',')) {
                continue;
            }
            if (consume('}')) {
                skipWs();
                return pos_ == text_.size();
            }
            return false;
        }
    }

    bool parseString(std::string& out) {
        skipWs();
        if (pos_ >= text_.size() || text_[pos_] != '"') {
            return false;
        }
        ++pos_;
        out.clear();
        while (pos_ < text_.size()) {
            const char ch = text_[pos_++];
            if (ch == '"') {
                return true;
            }
            if (ch == '\\') {
                if (pos_ >= text_.size()) {
                    return false;
                }
                const char esc = text_[pos_++];
                switch (esc) {
                case '"': out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case '/': out.push_back('/'); break;
                case 'b': out.push_back('\b'); break;
                case 'f': out.push_back('\f'); break;
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                case 't': out.push_back('\t'); break;
                case 'u': {
                    if (pos_ + 4 > text_.size()) {
                        return false;
                    }
                    unsigned code = 0;
                    auto [ptr, ec] = std::from_chars(text_.data() + pos_, text_.data() + pos_ + 4, code, 16);
                    if (ec != std::errc{} || ptr != text_.data() + pos_ + 4 || code > 0x7f) {
                        return false;
                    }
                    out.push_back(static_cast<char>(code));
                    pos_ += 4;
                    break;
                }
                default:
                    return false;
                }
            } else {
                out.push_back(ch);
            }
        }
        return false;
    }

    bool parseUint64(std::uint64_t& out) {
        skipWs();
        const std::size_t start = pos_;
        while (pos_ < text_.size() && text_[pos_] >= '0' && text_[pos_] <= '9') {
            ++pos_;
        }
        if (pos_ == start) {
            return false;
        }
        auto [ptr, ec] = std::from_chars(text_.data() + start, text_.data() + pos_, out);
        return ec == std::errc{} && ptr == text_.data() + pos_;
    }

    bool parseBool(bool& out) {
        skipWs();
        if (text_.substr(pos_).starts_with("true")) {
            pos_ += 4;
            out = true;
            return true;
        }
        if (text_.substr(pos_).starts_with("false")) {
            pos_ += 5;
            out = false;
            return true;
        }
        return false;
    }

private:
    void skipWs() {
        while (pos_ < text_.size() &&
               (text_[pos_] == ' ' || text_[pos_] == '\t' || text_[pos_] == '\r' || text_[pos_] == '\n')) {
            ++pos_;
        }
    }

    bool consume(char ch) {
        skipWs();
        if (pos_ < text_.size() && text_[pos_] == ch) {
            ++pos_;
            return true;
        }
        return false;
    }

    std::string_view text_;
    std::size_t pos_ = 0;
};

std::string_view modeToString(MountMode mode) {
    return mode == MountMode::readWrite ? "rw" : "ro";
}

bool modeFromString(std::string_view value, MountMode& mode) {
    if (value == "rw") {
        mode = MountMode::readWrite;
        return true;
    }
    if (value == "ro") {
        mode = MountMode::readOnly;
        return true;
    }
    return false;
}

std::string_view stateToString(WorkerState state) {
    switch (state) {
    case WorkerState::starting: return "starting";
    case WorkerState::ready: return "ready";
    case WorkerState::cancelled: return "cancelled";
    case WorkerState::failed: return "failed";
    case WorkerState::stopped: return "stopped";
    }
    return "failed";
}

bool stateFromString(std::string_view value, WorkerState& state) {
    if (value == "starting") { state = WorkerState::starting; return true; }
    if (value == "ready") { state = WorkerState::ready; return true; }
    if (value == "cancelled") { state = WorkerState::cancelled; return true; }
    if (value == "failed") { state = WorkerState::failed; return true; }
    if (value == "stopped") { state = WorkerState::stopped; return true; }
    return false;
}

std::string_view failureToString(WorkerFailure failure) {
    switch (failure) {
    case WorkerFailure::none: return "none";
    case WorkerFailure::notAZone: return "not_a_zone";
    case WorkerFailure::unsupportedZone: return "unsupported_zone";
    case WorkerFailure::invalidControl: return "invalid_control";
    case WorkerFailure::noMatchingIdentity: return "no_matching_identity";
    case WorkerFailure::authenticationFailed: return "authentication_failed";
    case WorkerFailure::configError: return "config_error";
    case WorkerFailure::mountFailed: return "mount_failed";
    case WorkerFailure::ioError: return "io_error";
    case WorkerFailure::crashed: return "crashed";
    }
    return "io_error";
}

bool failureFromString(std::string_view value, WorkerFailure& failure) {
    if (value == "none") { failure = WorkerFailure::none; return true; }
    if (value == "not_a_zone") { failure = WorkerFailure::notAZone; return true; }
    if (value == "unsupported_zone") { failure = WorkerFailure::unsupportedZone; return true; }
    if (value == "invalid_control") { failure = WorkerFailure::invalidControl; return true; }
    if (value == "no_matching_identity") { failure = WorkerFailure::noMatchingIdentity; return true; }
    if (value == "authentication_failed") { failure = WorkerFailure::authenticationFailed; return true; }
    if (value == "config_error") { failure = WorkerFailure::configError; return true; }
    if (value == "mount_failed") { failure = WorkerFailure::mountFailed; return true; }
    if (value == "io_error") { failure = WorkerFailure::ioError; return true; }
    if (value == "crashed") { failure = WorkerFailure::crashed; return true; }
    return false;
}

#ifndef _WIN32
std::string selfExecutablePath() {
    std::array<char, 4096> buf{};
    const auto len = readlink("/proc/self/exe", buf.data(), buf.size() - 1);
    if (len <= 0) {
        return {};
    }
    return std::string(buf.data(), static_cast<std::size_t>(len));
}

bool writeAllFd(int fd, std::string_view data) {
    while (!data.empty()) {
        const ssize_t n = write(fd, data.data(), data.size());
        if (n > 0) {
            data.remove_prefix(static_cast<std::size_t>(n));
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            return false;
        }
    }
    return true;
}

class PosixWorkerHandle final : public WorkerHandle {
public:
    PosixWorkerHandle(pid_t pid, int stdinFd, int stdoutFd,
                      WorkerStartRequest request, WorkerLauncher::EventCallback onEvent)
        : pid_(pid), stdinFd_(stdinFd), stdoutFd_(stdoutFd),
          request_(std::move(request)), onEvent_(std::move(onEvent)) {
        reader_ = std::thread([this] { readLoop(); });
    }

    ~PosixWorkerHandle() override {
        requestStop();
        join();
    }

    void requestStop() override {
        if (stopRequested_.exchange(true)) {
            return;
        }
        {
            std::lock_guard lock(fdMutex_);
            if (stdinFd_ >= 0) {
                (void)writeAllFd(stdinFd_, "stop\n");
                close(stdinFd_);
                stdinFd_ = -1;
            }
        }
        if (pid_ > 0 && !exited_.load()) {
            kill(pid_, SIGTERM);
        }
    }

    void join() override {
        if (joined_.exchange(true)) {
            return;
        }
        if (reader_.joinable()) {
            if (reader_.get_id() == std::this_thread::get_id()) {
                reader_.detach();
                return;
            }
            reader_.join();
        }
        std::lock_guard lock(fdMutex_);
        if (stdinFd_ >= 0) {
            close(stdinFd_);
            stdinFd_ = -1;
        }
        if (stdoutFd_ >= 0) {
            close(stdoutFd_);
            stdoutFd_ = -1;
        }
        if (pid_ > 0 && !exited_.load()) {
            int status = 0;
            while (waitpid(pid_, &status, 0) < 0 && errno == EINTR) {
            }
            exited_.store(true);
        }
    }

private:
    void readLoop() {
        std::string buffer;
        std::array<char, 4096> chunk{};
        bool sawTerminal = false;
        for (;;) {
            const ssize_t n = read(stdoutFd_, chunk.data(), chunk.size());
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                break;
            }
            if (n == 0) {
                break;
            }
            buffer.append(chunk.data(), static_cast<std::size_t>(n));
            std::size_t nl = 0;
            while ((nl = buffer.find('\n')) != std::string::npos) {
                std::string_view line(buffer.data(), nl);
                WorkerEvent event;
                if (decodeWorkerEvent(line, event)) {
                    if (event.state == WorkerState::cancelled ||
                        event.state == WorkerState::failed ||
                        event.state == WorkerState::stopped) {
                        sawTerminal = true;
                    }
                    if (onEvent_) {
                        onEvent_(event);
                    }
                }
                buffer.erase(0, nl + 1);
            }
        }
        int status = 0;
        while (waitpid(pid_, &status, 0) < 0 && errno == EINTR) {
        }
        exited_.store(true);
        if (!sawTerminal && !stopRequested_.load() && onEvent_) {
            WorkerEvent crashed;
            crashed.volumeId = request_.volumeId;
            crashed.generation = request_.generation;
            crashed.state = WorkerState::failed;
            crashed.failure = WorkerFailure::crashed;
            crashed.message = "mount worker exited unexpectedly";
            onEvent_(crashed);
        }
    }

    pid_t pid_ = -1;
    std::mutex fdMutex_;
    int stdinFd_ = -1;
    int stdoutFd_ = -1;
    std::atomic<bool> stopRequested_{false};
    std::atomic<bool> exited_{false};
    std::atomic<bool> joined_{false};
    WorkerStartRequest request_;
    WorkerLauncher::EventCallback onEvent_;
    std::thread reader_;
};
#else
std::wstring selfExecutablePathWin() {
    std::wstring buf(32768, L'\0');
    const DWORD len = GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
    if (len == 0 || len >= buf.size()) {
        return {};
    }
    buf.resize(len);
    return buf;
}

class WinWorkerHandle final : public WorkerHandle {
public:
    WinWorkerHandle(HANDLE process, HANDLE stdinWrite, HANDLE stdoutRead,
                    WorkerStartRequest request, WorkerLauncher::EventCallback onEvent)
        : process_(process), stdinWrite_(stdinWrite), stdoutRead_(stdoutRead),
          request_(std::move(request)), onEvent_(std::move(onEvent)) {
        reader_ = std::thread([this] { readLoop(); });
    }

    ~WinWorkerHandle() override {
        requestStop();
        join();
    }

    void requestStop() override {
        if (stopRequested_.exchange(true)) {
            return;
        }
        std::lock_guard lock(handleMutex_);
        if (stdinWrite_ != INVALID_HANDLE_VALUE) {
            const char msg[] = "stop\n";
            DWORD written = 0;
            WriteFile(stdinWrite_, msg, sizeof(msg) - 1, &written, nullptr);
            CloseHandle(stdinWrite_);
            stdinWrite_ = INVALID_HANDLE_VALUE;
        }
    }

    void join() override {
        if (joined_.exchange(true)) {
            return;
        }
        if (reader_.joinable()) {
            if (reader_.get_id() == std::this_thread::get_id()) {
                reader_.detach();
                return;
            }
            reader_.join();
        }
        std::lock_guard lock(handleMutex_);
        if (stdinWrite_ != INVALID_HANDLE_VALUE) {
            CloseHandle(stdinWrite_);
            stdinWrite_ = INVALID_HANDLE_VALUE;
        }
        if (stdoutRead_ != INVALID_HANDLE_VALUE) {
            CloseHandle(stdoutRead_);
            stdoutRead_ = INVALID_HANDLE_VALUE;
        }
        if (process_ != nullptr) {
            WaitForSingleObject(process_, INFINITE);
            CloseHandle(process_);
            process_ = nullptr;
        }
    }

private:
    void readLoop() {
        std::string buffer;
        std::array<char, 4096> chunk{};
        bool sawTerminal = false;
        for (;;) {
            DWORD n = 0;
            if (!ReadFile(stdoutRead_, chunk.data(), static_cast<DWORD>(chunk.size()), &n, nullptr) || n == 0) {
                break;
            }
            buffer.append(chunk.data(), n);
            std::size_t nl = 0;
            while ((nl = buffer.find('\n')) != std::string::npos) {
                WorkerEvent event;
                if (decodeWorkerEvent(std::string_view(buffer.data(), nl), event)) {
                    if (event.state == WorkerState::cancelled ||
                        event.state == WorkerState::failed ||
                        event.state == WorkerState::stopped) {
                        sawTerminal = true;
                    }
                    if (onEvent_) {
                        onEvent_(event);
                    }
                }
                buffer.erase(0, nl + 1);
            }
        }
        if (!sawTerminal && !stopRequested_.load() && onEvent_) {
            WorkerEvent crashed;
            crashed.volumeId = request_.volumeId;
            crashed.generation = request_.generation;
            crashed.state = WorkerState::failed;
            crashed.failure = WorkerFailure::crashed;
            crashed.message = "mount worker exited unexpectedly";
            onEvent_(crashed);
        }
    }

    std::mutex handleMutex_;
    HANDLE process_ = nullptr;
    HANDLE stdinWrite_ = INVALID_HANDLE_VALUE;
    HANDLE stdoutRead_ = INVALID_HANDLE_VALUE;
    std::atomic<bool> stopRequested_{false};
    std::atomic<bool> joined_{false};
    WorkerStartRequest request_;
    WorkerLauncher::EventCallback onEvent_;
    std::thread reader_;
};
#endif

} // namespace

std::string encodeWorkerStartRequest(const WorkerStartRequest& request) {
    std::string out = "{\"volumeId\":";
    appendJsonString(out, request.volumeId);
    out += ",\"generation\":" + std::to_string(request.generation);
    out += ",\"mountRoot\":";
    appendJsonString(out, request.mountRoot);
    out += ",\"label\":";
    appendJsonString(out, request.label);
    out += ",\"sourceWritable\":";
    out += request.sourceWritable ? "true" : "false";
    out += ",\"forcePrompt\":";
    out += request.forcePrompt ? "true" : "false";
    out += ",\"requestedMode\":";
    appendJsonString(out, modeToString(request.requestedMode));
    out += "}\n";
    return out;
}

bool decodeWorkerStartRequest(std::string_view line, WorkerStartRequest& request) {
    WorkerStartRequest parsed;
    FlatJsonParser parser(line);
    const bool ok = parser.parseObject([&](std::string_view key, FlatJsonParser& p) {
        if (key == "volumeId") return p.parseString(parsed.volumeId);
        if (key == "generation") return p.parseUint64(parsed.generation);
        if (key == "mountRoot") return p.parseString(parsed.mountRoot);
        if (key == "label") return p.parseString(parsed.label);
        if (key == "sourceWritable") return p.parseBool(parsed.sourceWritable);
        if (key == "forcePrompt") return p.parseBool(parsed.forcePrompt);
        if (key == "requestedMode") {
            std::string mode;
            return p.parseString(mode) && modeFromString(mode, parsed.requestedMode);
        }
        return false;
    });
    if (!ok || parsed.volumeId.empty() || parsed.mountRoot.empty()) {
        return false;
    }
    request = std::move(parsed);
    return true;
}

std::string encodeWorkerEvent(const WorkerEvent& event) {
    std::string out = "{\"volumeId\":";
    appendJsonString(out, event.volumeId);
    out += ",\"generation\":" + std::to_string(event.generation);
    out += ",\"state\":";
    appendJsonString(out, stateToString(event.state));
    out += ",\"actualMode\":";
    appendJsonString(out, modeToString(event.actualMode));
    out += ",\"mountTarget\":";
    appendJsonString(out, event.mountTarget);
    out += ",\"failure\":";
    appendJsonString(out, failureToString(event.failure));
    out += ",\"message\":";
    appendJsonString(out, event.message);
    out += "}\n";
    return out;
}

bool decodeWorkerEvent(std::string_view line, WorkerEvent& event) {
    WorkerEvent parsed;
    FlatJsonParser parser(line);
    const bool ok = parser.parseObject([&](std::string_view key, FlatJsonParser& p) {
        if (key == "volumeId") return p.parseString(parsed.volumeId);
        if (key == "generation") return p.parseUint64(parsed.generation);
        if (key == "state") {
            std::string s;
            return p.parseString(s) && stateFromString(s, parsed.state);
        }
        if (key == "actualMode") {
            std::string m;
            return p.parseString(m) && modeFromString(m, parsed.actualMode);
        }
        if (key == "mountTarget") return p.parseString(parsed.mountTarget);
        if (key == "failure") {
            std::string f;
            return p.parseString(f) && failureFromString(f, parsed.failure);
        }
        if (key == "message") return p.parseString(parsed.message);
        return false;
    });
    if (!ok || parsed.volumeId.empty()) {
        return false;
    }
    event = std::move(parsed);
    return true;
}

ProcessWorkerLauncher::ProcessWorkerLauncher(std::string executablePath)
    : executablePath_(std::move(executablePath)) {}

std::unique_ptr<WorkerHandle> ProcessWorkerLauncher::launch(const WorkerStartRequest& request,
                                                            EventCallback onEvent) {
#ifndef _WIN32
    const std::string exe = executablePath_.empty() ? selfExecutablePath() : executablePath_;
    if (exe.empty()) {
        return nullptr;
    }
    int inPipe[2]{-1, -1};
    int outPipe[2]{-1, -1};
    if (pipe(inPipe) != 0) {
        return nullptr;
    }
    if (pipe(outPipe) != 0) {
        close(inPipe[0]);
        close(inPipe[1]);
        return nullptr;
    }
    fcntl(inPipe[1], F_SETFD, FD_CLOEXEC);
    fcntl(outPipe[0], F_SETFD, FD_CLOEXEC);

    posix_spawn_file_actions_t actions;
    if (posix_spawn_file_actions_init(&actions) != 0) {
        close(inPipe[0]); close(inPipe[1]); close(outPipe[0]); close(outPipe[1]);
        return nullptr;
    }
    const bool ok =
        posix_spawn_file_actions_adddup2(&actions, inPipe[0], STDIN_FILENO) == 0 &&
        posix_spawn_file_actions_adddup2(&actions, outPipe[1], STDOUT_FILENO) == 0 &&
        posix_spawn_file_actions_addclose(&actions, inPipe[0]) == 0 &&
        posix_spawn_file_actions_addclose(&actions, inPipe[1]) == 0 &&
        posix_spawn_file_actions_addclose(&actions, outPipe[0]) == 0 &&
        posix_spawn_file_actions_addclose(&actions, outPipe[1]) == 0;

    std::string exeCopy = exe;
    char flag[] = "--run-mount-worker";
    char* argv[] = {exeCopy.data(), flag, nullptr};
    pid_t pid = -1;
    const int rc = ok ? posix_spawn(&pid, exeCopy.c_str(), &actions, nullptr, argv, environ) : EINVAL;
    posix_spawn_file_actions_destroy(&actions);
    close(inPipe[0]);
    close(outPipe[1]);
    if (rc != 0 || pid <= 0) {
        close(inPipe[1]);
        close(outPipe[0]);
        return nullptr;
    }

    const std::string payload = encodeWorkerStartRequest(request);
    (void)writeAllFd(inPipe[1], payload);
    return std::make_unique<PosixWorkerHandle>(pid, inPipe[1], outPipe[0], request, std::move(onEvent));
#else
    const std::wstring exe = selfExecutablePathWin();
    if (exe.empty()) {
        return nullptr;
    }
    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
    HANDLE inRead = INVALID_HANDLE_VALUE, inWrite = INVALID_HANDLE_VALUE;
    HANDLE outRead = INVALID_HANDLE_VALUE, outWrite = INVALID_HANDLE_VALUE;
    if (!CreatePipe(&inRead, &inWrite, &sa, 0)) {
        return nullptr;
    }
    if (!CreatePipe(&outRead, &outWrite, &sa, 0)) {
        CloseHandle(inRead); CloseHandle(inWrite);
        return nullptr;
    }
    SetHandleInformation(inWrite, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(outRead, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = inRead;
    si.hStdOutput = outWrite;
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    std::wstring cmd = L"\"" + exe + L"\" --run-mount-worker";
    PROCESS_INFORMATION pi{};
    const BOOL created = CreateProcessW(exe.c_str(), cmd.data(), nullptr, nullptr, TRUE,
                                        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    CloseHandle(inRead);
    CloseHandle(outWrite);
    if (!created) {
        CloseHandle(inWrite);
        CloseHandle(outRead);
        return nullptr;
    }
    CloseHandle(pi.hThread);
    const std::string payload = encodeWorkerStartRequest(request);
    DWORD written = 0;
    WriteFile(inWrite, payload.data(), static_cast<DWORD>(payload.size()), &written, nullptr);
    return std::make_unique<WinWorkerHandle>(pi.hProcess, inWrite, outRead, request, std::move(onEvent));
#endif
}

} // namespace dezed::daemon
