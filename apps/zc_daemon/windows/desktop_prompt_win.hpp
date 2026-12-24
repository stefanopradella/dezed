#pragma once

#include "contracts.hpp"

#include <atomic>
#include <mutex>

namespace dezed::daemon {

class WindowsDesktopPrompter final : public PasswordPrompter {
public:
    bool supportsInlineValidation() const override { return true; }
    PromptStatus prompt(const PromptRequest& request, PasswordBuffer<char>& password) override;
    void cancel();

private:
    std::mutex mutex_;
    void* activeDialog_ = nullptr; // HWND
    std::atomic<bool> cancelled_{false};
};

} // namespace dezed::daemon
