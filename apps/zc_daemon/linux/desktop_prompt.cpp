#include "desktop_prompt.hpp"

#include <array>
#include <cerrno>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <spawn.h>
#include <string>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

extern char** environ;

namespace dezed::daemon {
namespace {

std::string findExecutable(const char* name) {
    const char* pathEnv = std::getenv("PATH");
    if (pathEnv == nullptr || *pathEnv == '\0') {
        return {};
    }
    std::string_view rest(pathEnv);
    while (!rest.empty()) {
        const auto sep = rest.find(':');
        const std::string_view dir = sep == std::string_view::npos ? rest : rest.substr(0, sep);
        if (!dir.empty()) {
            std::string candidate(dir);
            candidate.push_back('/');
            candidate += name;
            if (::access(candidate.c_str(), X_OK) == 0) {
                return candidate;
            }
        }
        if (sep == std::string_view::npos) {
            break;
        }
        rest.remove_prefix(sep + 1);
    }
    return {};
}

std::string buildPromptMessage(const PromptRequest& req) {
    std::string msg = req.message;
    if (!req.volumeLabel.empty()) {
        msg += "\nVolume: " + req.volumeLabel;
    }
    if (req.readOnly) {
        msg += " (Read-Only)";
    }
    return msg;
}

} // namespace

LinuxDesktopPrompter::LinuxDesktopPrompter(int stopFd) : stopFd_(stopFd) {}

PromptStatus LinuxDesktopPrompter::prompt(const PromptRequest& request, PasswordBuffer<char>& password) {
    password.clear();

    std::string exe;
    std::vector<std::string> args;
    const std::string message = buildPromptMessage(request);

    if (const char* helper = std::getenv("DEZED_PROMPT_HELPER"); helper != nullptr && *helper != '\0') {
        exe = helper;
        args = {exe, request.title, message};
    } else if (auto zenity = findExecutable("zenity"); !zenity.empty()) {
        exe = std::move(zenity);
        // Use --entry --hide-text so --text works on both Zenity 3 and Zenity 4.
        args = {exe, "--entry", "--hide-text", "--title=" + request.title, "--text=" + message};
    } else if (auto kdialog = findExecutable("kdialog"); !kdialog.empty()) {
        exe = std::move(kdialog);
        args = {exe, "--title", request.title, "--password", message};
    } else {
        return PromptStatus::unavailable;
    }

    int outPipe[2]{-1, -1};
    if (pipe2(outPipe, O_CLOEXEC | O_NONBLOCK) != 0) {
        return PromptStatus::error;
    }

    posix_spawn_file_actions_t actions;
    if (posix_spawn_file_actions_init(&actions) != 0) {
        ::close(outPipe[0]);
        ::close(outPipe[1]);
        return PromptStatus::error;
    }
    const bool configured =
        posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0) == 0 &&
        posix_spawn_file_actions_adddup2(&actions, outPipe[1], STDOUT_FILENO) == 0 &&
        posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0) == 0 &&
        posix_spawn_file_actions_addclose(&actions, outPipe[0]) == 0 &&
        posix_spawn_file_actions_addclose(&actions, outPipe[1]) == 0;

    std::vector<char*> argv;
    argv.reserve(args.size() + 1);
    for (auto& s : args) {
        argv.push_back(s.data());
    }
    argv.push_back(nullptr);

    pid_t pid = -1;
    const int rc = configured ? posix_spawn(&pid, exe.c_str(), &actions, nullptr, argv.data(), environ) : EINVAL;
    posix_spawn_file_actions_destroy(&actions);
    ::close(outPipe[1]);
    if (rc != 0 || pid <= 0) {
        ::close(outPipe[0]);
        return PromptStatus::error;
    }

    bool cancelledByStop = false;
    bool overflowed = false;
    std::array<pollfd, 2> fds{};
    fds[0] = {outPipe[0], POLLIN, 0};
    fds[1] = {stopFd_, POLLIN, 0};
    const nfds_t nfds = stopFd_ >= 0 ? 2 : 1;

    for (;;) {
        const int pr = ::poll(fds.data(), nfds, -1);
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (nfds == 2 && (fds[1].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
            cancelledByStop = true;
            ::kill(pid, SIGTERM);
            break;
        }
        if ((fds[0].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
            std::array<char, 256> chunk{};
            const ssize_t n = ::read(outPipe[0], chunk.data(), chunk.size());
            if (n > 0) {
                const auto count = static_cast<std::size_t>(n);
                if (password.size + count > password.data.size()) {
                    overflowed = true;
                    clearPassword(chunk.data(), chunk.size());
                    ::kill(pid, SIGTERM);
                    break;
                }
                std::memcpy(password.data.data() + password.size, chunk.data(), count);
                password.size += count;
                clearPassword(chunk.data(), chunk.size());
            } else if (n == 0) {
                break;
            } else if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK) {
                break;
            }
        }
    }
    ::close(outPipe[0]);

    int status = 0;
    while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {
    }

    if (cancelledByStop || overflowed || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        password.clear();
        if (cancelledByStop || (WIFEXITED(status) && WEXITSTATUS(status) == 1)) {
            return PromptStatus::cancelled;
        }
        return PromptStatus::error;
    }

    while (password.size > 0 &&
           (password.data[password.size - 1] == '\n' || password.data[password.size - 1] == '\r')) {
        password.data[--password.size] = '\0';
    }
    return PromptStatus::ok;
}

void notifyDesktop(const std::string& summary, const std::string& body) {
    if (std::getenv("DISPLAY") == nullptr && std::getenv("WAYLAND_DISPLAY") == nullptr) {
        return;
    }
    const std::string gdbus = findExecutable("gdbus");
    if (gdbus.empty()) {
        return;
    }
    std::vector<std::string> args = {
        gdbus, "call", "--session",
        "--dest", "org.freedesktop.Notifications",
        "--object-path", "/org/freedesktop/Notifications",
        "--method", "org.freedesktop.Notifications.Notify",
        "dezed", "0", "drive-removable-media-usb",
        summary, body, "[]", "{}", "5000",
    };
    posix_spawn_file_actions_t actions;
    if (posix_spawn_file_actions_init(&actions) != 0) {
        return;
    }
    posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0);
    posix_spawn_file_actions_addopen(&actions, STDOUT_FILENO, "/dev/null", O_WRONLY, 0);
    posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0);
    std::vector<char*> argv;
    argv.reserve(args.size() + 1);
    for (auto& s : args) {
        argv.push_back(s.data());
    }
    argv.push_back(nullptr);
    pid_t pid = -1;
    if (posix_spawn(&pid, gdbus.c_str(), &actions, nullptr, argv.data(), environ) == 0 && pid > 0) {
        int st = 0;
        while (::waitpid(pid, &st, 0) < 0 && errno == EINTR) {
        }
    }
    posix_spawn_file_actions_destroy(&actions);
}

} // namespace dezed::daemon
