// Shared setup for the xray-16 libFuzzer harnesses.
//
// The engine validates data files with R_ASSERT/THROW/FATAL; on a failed check xrDebug::Fail()
// first calls IWindowHandler::OnErrorDialog(true) and later DEBUG_BREAK (int3). In the game that
// is a clean "bad data" shutdown, not memory corruption, so the harness installs the engine's own
// window-handler hook and turns it into a C++ exception the harness catches: the input is rejected
// and fuzzing continues. The hook is taken at OnErrorDialog (the first callback) rather than
// OnFatalError because Fail() calls xrDebug::DebuggerIsPresent(), whose PTRACE_TRACEME probe
// leaves the process traced by its parent, so the second failed check would stop the process.
// xrDebug::Initialize() also installs its own SIGSEGV/SIGABRT/... handlers and terminate handler;
// they would hide crashes from ASan/libFuzzer, so the harness restores the previous ones.
// Real memory errors / UB are still caught by ASan+UBSan, which halt.
#pragma once
#include "stdafx.h"
#include <stdint.h>
#include <stddef.h>
#include <string>
#include <csignal>
#include <exception>
#include <signal.h>

struct XrayFuzzReject
{
};

class XrayFuzzWindowHandler final : public IWindowHandler
{
public:
    void* GetApplicationWindowHandle() const override { return nullptr; }
    SDL_Window* GetApplicationWindow() override { return nullptr; }
    void OnErrorDialog(bool beforeDialog) override
    {
        if (beforeDialog)
            throw XrayFuzzReject();
    }
    void OnFatalError() override { throw XrayFuzzReject(); }
};

static inline void xray_fuzz_init()
{
    static bool inited = false;
    if (inited)
        return;
    inited = true;
    static XrayFuzzWindowHandler handler;
    static const int sigs[] = {SIGINT, SIGILL, SIGFPE, SIGSEGV, SIGABRT, SIGTERM, SIGBUS, SIGTRAP};
    struct sigaction saved[sizeof(sigs) / sizeof(sigs[0])];
    for (size_t i = 0; i < sizeof(sigs) / sizeof(sigs[0]); ++i)
        sigaction(sigs[i], nullptr, &saved[i]);
    const std::terminate_handler saved_terminate = std::get_terminate();
    xrDebug::Initialize("");
    Core.Initialize("fuzz", "", false);
    xrDebug::SetWindowHandler(&handler);
    for (size_t i = 0; i < sizeof(sigs) / sizeof(sigs[0]); ++i)
        sigaction(sigs[i], &saved[i], nullptr);
    std::set_terminate(saved_terminate);
}

// Runs f(); a failed engine data check (R_ASSERT/FATAL) becomes a rejection.
template <typename F>
static inline int xray_fuzz_run(F&& f)
{
    try
    {
        f();
    }
    catch (const XrayFuzzReject&)
    {
        return 0;
    }
    catch (...)
    {
        return 0;
    }
    return 0;
}
