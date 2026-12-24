#pragma once

#include "contracts.hpp"

#include <string>

namespace dezed::daemon {

class LinuxDesktopPrompter final : public PasswordPrompter {
public:
    explicit LinuxDesktopPrompter(int stopFd = -1);
    PromptStatus prompt(const PromptRequest& request, PasswordBuffer<char>& password) override;

private:
    int stopFd_ = -1;
};

void notifyDesktop(const std::string& summary, const std::string& body);

} // namespace dezed::daemon
