# CrashReporter

`FullCrash` uploads Unity's native tombstone plus a stacktrace for every other
thread enumerated under `/proc/self/task`. With it off, only Unity's short crash
backtrace is uploaded. `Log` independently attaches the most recent 128 KiB of
Android log messages, including Paper and Unity output. On Android 11+ capture
runs at the common logd logger entry point, including calls that bypass
`__android_log_write_log_message`. It does not upload Paper's accumulated log file.

The settings menu has separate crash-test buttons for a new worker thread and
the current Unity main thread. Both use `CRASH_UNLESS(false)` and share a one-shot
guard, so another click cannot start a second crash report. Use Paper 4.8.0 or later because
older versions can deadlock while `CRASH_UNLESS` waits for logging to flush.

On Android 11+, a fatal signal interrupting our Android logging callback switches
subsequent messages directly to logd before chaining to the existing signal
handler. This avoids re-entering ART's interrupted logger mutex when Unity logs
its crash. Normal logging keeps its configured logger. The original signal
context, mask and alternate-stack flags are retained. A busy log buffer can
still produce an empty log attachment while the crash report uploads.

Other threads capture their interrupted stacks using a reserved, otherwise
unused real-time signal. Their callbacks collect addresses only. The reporting
thread adds library paths, relative PCs and Build IDs for the analyzer. Capture
waits up to two seconds in total. Exited threads, blocked signals and incomplete
unwinds are explicitly recorded. Limits are 256 frames per thread and 1024 other
threads. Exceeding either limit is recorded in the report. Thread capture is
fatal-crash-only and runs once per process. Native unwinding remains best effort
when process memory or runtime locks are corrupted.

## Building for Quest

This branch targets Beat Saber `1.47.0_38915` and Scotland2. Install QPM2,
PowerShell 7, CMake 3.25 or newer, and Ninja. From the project directory, run

```powershell
qpm2 restore
qpm2 ndk resolve -d
qpm2 qmod zip
```

The manifest selects Android NDK 30. If you already have the matching NDK,
you can set `ANDROID_NDK_HOME` instead of running `qpm2 ndk resolve -d`.
The build produces `CrashReporter.qmod`, `build/libcrashreporter.so` and
`build/debug/libcrashreporter.so`. Keep the matching debug binary for
symbolicating crashes.

CrashReporter loads as an early mod. The `Enabled` setting controls uploads.
The default endpoint is `https://analyze.aeternal.dev/api/upload`. Existing
custom URLs are preserved. The old questmodding.com default migrates automatically.

## Credits

* [Sc2ad](https://github.com/Sc2ad) and [jakibaki](https://github.com/jakibaki) - [beatsaber-hook](https://github.com/sc2ad/beatsaber-hook)
* [raftario](https://github.com/raftario) - [vscode-bsqm](https://github.com/raftario/vscode-bsqm) and [this template](https://github.com/raftario/bmbf-mod-template)
