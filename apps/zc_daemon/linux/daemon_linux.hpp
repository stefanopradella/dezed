#pragma once

namespace dezed::daemon {

class Supervisor;

int runLinuxDaemon();
int runLinuxMountWorker();
int serveLinuxDaemon(Supervisor& supervisor);
bool lockLinuxDaemonMounts();
bool remountLinuxDaemonMounts();

} // namespace dezed::daemon
