#pragma once

namespace dezed::daemon {

bool lockWindowsDaemonMounts();
bool remountWindowsDaemonMounts();
int runWindowsDaemon();
int runWindowsMountWorker();

} // namespace dezed::daemon
