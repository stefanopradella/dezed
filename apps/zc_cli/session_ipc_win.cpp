#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <sddl.h>
#include <werapi.h>

#include "session_agent.hpp"
#include "session_ipc.hpp"

#include <bit>
#include <cstdlib>
#include <memory>
#include <string>
#include <thread>
#include <vector>

namespace session {
namespace {

constexpr auto STARTUP_TIMEOUT = std::chrono::seconds(3);
constexpr wchar_t WINDOW_CLASS[] = L"dezed-session-agent";
Agent* logoffAgent = nullptr;
bool endingSession = false;

class Handle {
public:
    explicit Handle(HANDLE value = nullptr) : value_(value) {}
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    ~Handle() { reset(); }

    HANDLE get() const { return value_; }
    bool valid() const { return value_ != nullptr && value_ != INVALID_HANDLE_VALUE; }
    void reset(HANDLE value = nullptr) {
        if (valid()) {
            CloseHandle(value_);
        }
        value_ = value;
    }

private:
    HANDLE value_;
};

using Sid = std::vector<BYTE>;

Sid tokenSid(HANDLE token) {
    DWORD size = 0;
    if (GetTokenInformation(token, TokenUser, nullptr, 0, &size) || GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
        return {};
    }
    std::vector<BYTE> info(size);
    if (!GetTokenInformation(token, TokenUser, info.data(), size, &size)) {
        return {};
    }
    PSID sid = reinterpret_cast<TOKEN_USER*>(info.data())->User.Sid;
    Sid result(GetLengthSid(sid));
    if (!CopySid(static_cast<DWORD>(result.size()), result.data(), sid)) {
        return {};
    }
    return result;
}

Sid processSid(HANDLE process) {
    HANDLE token = nullptr;
    if (!OpenProcessToken(process, TOKEN_QUERY, &token)) {
        return {};
    }
    const Handle opened(token);
    return tokenSid(opened.get());
}

struct Endpoint {
    Sid user = processSid(GetCurrentProcess());
    std::wstring sid;
    std::wstring path;

    bool identify() {
        LPWSTR text = nullptr;
        if (user.empty() || !ConvertSidToStringSidW(user.data(), &text)) {
            return false;
        }
        sid = text;
        LocalFree(text);
        path = L"\\\\.\\pipe\\dezed-agent-" + sid;
        return true;
    }
};

auto userSecurity(const Endpoint& endpoint) {
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    const std::wstring sddl = L"D:P(A;;GA;;;" + endpoint.sid + L")";
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &descriptor, nullptr)) {
        descriptor = nullptr;
    }
    return std::unique_ptr<void, decltype(&LocalFree)>(descriptor, &LocalFree);
}

DWORD timeout(Clock::time_point deadline) {
    const auto left = std::chrono::ceil<std::chrono::milliseconds>(deadline - Clock::now()).count();
    return left <= 0 ? 0 : static_cast<DWORD>(left);
}

bool sameServer(HANDLE pipe, Endpoint& endpoint) {
    ULONG pid = 0;
    if (!GetNamedPipeServerProcessId(pipe, &pid)) {
        return false;
    }
    const Handle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
    auto sid = process.valid() ? processSid(process.get()) : Sid{};
    return !sid.empty() && EqualSid(sid.data(), endpoint.user.data());
}

Result sameClient(HANDLE pipe, Endpoint& endpoint) {
    if (!ImpersonateNamedPipeClient(pipe)) {
        return Result::missing;
    }
    HANDLE token = nullptr;
    const bool opened = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token);
    const Handle identity(token);
    if (!RevertToSelf()) {
        return Result::error;
    }
    auto sid = opened ? tokenSid(identity.get()) : Sid{};
    return !sid.empty() && EqualSid(sid.data(), endpoint.user.data()) ? Result::ok : Result::missing;
}

Result connectAgent(Endpoint& endpoint, Handle& pipe) {
    const auto deadline = Clock::now() + IO_TIMEOUT;
    for (;;) {
        pipe.reset(CreateFileW(endpoint.path.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                               FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr));
        if (pipe.valid()) {
            return sameServer(pipe.get(), endpoint) ? Result::ok : Result::error;
        }
        const DWORD error = GetLastError();
        if (error == ERROR_FILE_NOT_FOUND) {
            return Result::missing;
        }
        const DWORD left = timeout(deadline);
        if (error != ERROR_PIPE_BUSY || left == 0 || !WaitNamedPipeW(endpoint.path.c_str(), left)) {
            return GetLastError() == ERROR_FILE_NOT_FOUND ? Result::missing : Result::error;
        }
    }
}

bool spawnAgent(Endpoint& endpoint, Handle& pipe) {
    std::wstring executable(32768, L'\0');
    const auto length = GetModuleFileNameW(nullptr, executable.data(), static_cast<DWORD>(executable.size()));
    if (length == 0 || length >= executable.size()) {
        return false;
    }
    executable.resize(length);
    std::wstring command = L"\"" + executable + L"\" --run-agent";
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION info{};
    if (!CreateProcessW(executable.c_str(), command.data(), nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW | DETACHED_PROCESS, nullptr, nullptr, &startup, &info)) {
        return false;
    }
    const Handle process(info.hProcess);
    const Handle thread(info.hThread);
    const auto deadline = Clock::now() + STARTUP_TIMEOUT;
    while (Clock::now() < deadline && WaitForSingleObject(process.get(), 0) == WAIT_TIMEOUT) {
        const auto result = connectAgent(endpoint, pipe);
        if (result != Result::missing) {
            return result == Result::ok;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(15));
    }
    return false;
}

void cancelIo(HANDLE pipe, OVERLAPPED& overlapped) {
    CancelIoEx(pipe, &overlapped);
    DWORD done = 0;
    GetOverlappedResult(pipe, &overlapped, &done, TRUE);
}

template <typename Bytes, typename Transfer>
bool transfer(Connection connection, Bytes bytes, Clock::time_point deadline, Transfer call) {
    if (bytes.empty()) {
        return true;
    }
    const HANDLE pipe = reinterpret_cast<HANDLE>(connection);
    const Handle event(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    if (!event.valid()) {
        return false;
    }
    while (!bytes.empty()) {
        if (timeout(deadline) == 0) {
            return false;
        }
        ResetEvent(event.get());
        OVERLAPPED overlap{};
        overlap.hEvent = event.get();
        DWORD size = 0;
        if (!call(pipe, bytes.data(), static_cast<DWORD>(bytes.size()), &size, &overlap)) {
            if (GetLastError() != ERROR_IO_PENDING) {
                return false;
            }
            if (WaitForSingleObject(event.get(), timeout(deadline)) != WAIT_OBJECT_0) {
                cancelIo(pipe, overlap);
                return false;
            }
            if (!GetOverlappedResult(pipe, &overlap, &size, FALSE)) {
                return false;
            }
        }
        if (size == 0) {
            return false;
        }
        bytes = bytes.subspan(size);
    }
    return true;
}

LRESULT CALLBACK logoffWindow(HWND window, UINT message, WPARAM wParam, LPARAM lParam) {
    if (message == WM_QUERYENDSESSION) {
        return TRUE;
    }
    if (message == WM_CLOSE || (message == WM_ENDSESSION && wParam)) {
        logoffAgent->clear();
        endingSession = true;
        return 0;
    }
    return DefWindowProcW(window, message, wParam, lParam);
}

void dispatchMessages() {
    MSG message;
    while (PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE)) {
        DispatchMessageW(&message);
    }
}

bool awaitClient(HANDLE pipe, Agent& agent, HANDLE event) {
    OVERLAPPED overlap{};
    overlap.hEvent = event;
    for (;;) {
        ResetEvent(event);
        if (ConnectNamedPipe(pipe, &overlap)) {
            return true;
        }
        const auto error = GetLastError();
        if (error == ERROR_PIPE_CONNECTED) {
            return true;
        }
        if (error == ERROR_IO_PENDING) {
            break;
        }
        if (error != ERROR_NO_DATA || !DisconnectNamedPipe(pipe)) {
            return false;
        }
    }
    while (!endingSession) {
        const auto delay = agent.nextWait();
        if (delay.count() <= 0) {
            break;
        }
        const auto result = MsgWaitForMultipleObjects(1, &event, FALSE, static_cast<DWORD>(delay.count()), QS_ALLINPUT);
        if (result == WAIT_OBJECT_0) {
            DWORD done = 0;
            return GetOverlappedResult(pipe, &overlap, &done, FALSE);
        }
        if (result == WAIT_OBJECT_0 + 1) {
            dispatchMessages();
        } else if (result != WAIT_TIMEOUT) {
            break;
        }
    }
    cancelIo(pipe, overlap);
    return false;
}

bool listenAgent(Agent& agent, Endpoint& endpoint) {
    const auto security = userSecurity(endpoint);
    if (!security) {
        return false;
    }
    SECURITY_ATTRIBUTES attributes{sizeof(attributes), security.get(), FALSE};
    const Handle pipe(CreateNamedPipeW(endpoint.path.c_str(),
        PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
        1, MAX_PAYLOAD_BYTES + HEADER_BYTES, MAX_PAYLOAD_BYTES + HEADER_BYTES, 2000, &attributes));
    const Handle event(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    if (!pipe.valid() || !event.valid()) {
        return false;
    }

    while (!endingSession && agent.nextWait().count() > 0) {
        dispatchMessages();
        if (endingSession || !awaitClient(pipe.get(), agent, event.get())) {
            break;
        }
        const auto connection = reinterpret_cast<Connection>(pipe.get());
        const auto deadline = Clock::now() + IO_TIMEOUT;
        bool locked = false;
        if (receiveFrame(connection, agent.frame, deadline)) {
            const auto peer = sameClient(pipe.get(), endpoint);
            if (peer == Result::error) {
                return false;
            }
            if (peer == Result::ok) {
                locked = agent.reply(GetCurrentProcessId());
                if (sendFrame(connection, agent.frame, deadline)) {
                    // A disconnect discards unread output. The client closes after reading the response.
                    agent.frame.clear();
                    readBytes(connection, std::span(agent.frame.bytes).first(1), deadline);
                }
            }
        }
        agent.frame.clear();
        if (locked) {
            break;
        }
        DisconnectNamedPipe(pipe.get());
    }
    return true;
}

} // namespace

bool readBytes(Connection connection, std::span<std::uint8_t> bytes, Clock::time_point deadline) {
    return transfer(connection, bytes, deadline, ReadFile);
}

bool writeBytes(Connection connection, std::span<const std::uint8_t> bytes, Clock::time_point deadline) {
    return transfer(connection, bytes, deadline, WriteFile);
}

Result exchange(Frame& frame, bool startAgent) {
    Endpoint endpoint;
    if (!endpoint.identify()) {
        return Result::error;
    }
    Handle pipe;
    auto result = connectAgent(endpoint, pipe);
    if (result == Result::missing && startAgent) {
        const std::wstring mutexName = L"Local\\dezed-agent-lock-" + endpoint.sid;
        const auto security = userSecurity(endpoint);
        if (!security) {
            return Result::error;
        }
        SECURITY_ATTRIBUTES attributes{sizeof(attributes), security.get(), FALSE};
        const Handle mutex(CreateMutexW(&attributes, FALSE, mutexName.c_str()));
        if (!mutex.valid()) {
            return Result::error;
        }
        const auto wait = WaitForSingleObject(mutex.get(), static_cast<DWORD>(
            std::chrono::duration_cast<std::chrono::milliseconds>(STARTUP_TIMEOUT).count()));
        if (wait != WAIT_OBJECT_0 && wait != WAIT_ABANDONED) {
            return Result::error;
        }
        result = connectAgent(endpoint, pipe);
        if (result == Result::missing) {
            result = spawnAgent(endpoint, pipe) ? Result::ok : Result::error;
        }
        ReleaseMutex(mutex.get());
    }
    if (result != Result::ok) {
        return result;
    }
    const auto deadline = Clock::now() + IO_TIMEOUT;
    const auto connection = reinterpret_cast<Connection>(pipe.get());
    return sendFrame(connection, frame, deadline) && receiveFrame(connection, frame, deadline) ? Result::ok : Result::error;
}

int runAgent() {
    SetErrorMode(SEM_NOGPFAULTERRORBOX | SEM_FAILCRITICALERRORS);
    Endpoint endpoint;
    const auto kernel = GetModuleHandleW(L"kernel32.dll");
    const auto excludeMemory = std::bit_cast<decltype(&WerRegisterExcludedMemoryBlock)>(
        GetProcAddress(kernel, "WerRegisterExcludedMemoryBlock"));
    const auto unregisterMemory = std::bit_cast<decltype(&WerUnregisterExcludedMemoryBlock)>(
        GetProcAddress(kernel, "WerUnregisterExcludedMemoryBlock"));
    const auto agent = std::make_unique<Agent>();
    if (!excludeMemory || !unregisterMemory || !endpoint.identify() || !VirtualLock(agent.get(), sizeof(*agent))) {
        return EXIT_FAILURE;
    }
    if (FAILED(excludeMemory(agent.get(), sizeof(*agent)))) {
        VirtualUnlock(agent.get(), sizeof(*agent));
        return EXIT_FAILURE;
    }

    logoffAgent = agent.get();
    WNDCLASSW klass{};
    klass.lpfnWndProc = logoffWindow;
    klass.hInstance = GetModuleHandleW(nullptr);
    klass.lpszClassName = WINDOW_CLASS;
    // A hidden top-level window can receive the system's broadcast logoff message.
    const HWND window = RegisterClassW(&klass) ?
        CreateWindowExW(0, WINDOW_CLASS, L"", 0, 0, 0, 0, 0, nullptr, nullptr, klass.hInstance, nullptr) : nullptr;
    const bool served = window != nullptr && listenAgent(*agent, endpoint);
    if (window != nullptr) {
        DestroyWindow(window);
    }
    agent->clear();
    unregisterMemory(agent.get());
    VirtualUnlock(agent.get(), sizeof(*agent));
    return served ? EXIT_SUCCESS : EXIT_FAILURE;
}

} // namespace session
