#pragma once

#include "contracts.hpp"

#include <string>
#include <string_view>

namespace dezed::daemon {

// Secret-free JSON-lines codec for Supervisor <-> Worker IPC.
std::string encodeWorkerStartRequest(const WorkerStartRequest& request);
bool decodeWorkerStartRequest(std::string_view line, WorkerStartRequest& request);

std::string encodeWorkerEvent(const WorkerEvent& event);
bool decodeWorkerEvent(std::string_view line, WorkerEvent& event);

class ProcessWorkerLauncher final : public WorkerLauncher {
public:
    explicit ProcessWorkerLauncher(std::string executablePath = {});
    std::unique_ptr<WorkerHandle> launch(const WorkerStartRequest& request,
                                         EventCallback onEvent) override;

private:
    std::string executablePath_;
};

} // namespace dezed::daemon
