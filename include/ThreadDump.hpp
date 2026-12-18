#pragma once

#include <string>

namespace ThreadDump {
// Read the GNU build ID from a loaded module, using the same encoding as stack frames.
std::string moduleBuildId(char const* path);
// Reserve an unused real-time signal and initialize the unwinder at startup.
bool initialize();
// Fatal-crash use only, once per process. The crashing thread is already in
// Unity's tombstone. Include every other TID, with an explicit failure if needed.
std::string captureOtherThreads();
}
