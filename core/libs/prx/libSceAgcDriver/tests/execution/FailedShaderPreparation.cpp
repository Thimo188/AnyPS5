#include "VulkanTestDevice.hpp"
#include "Optimization/ResourceProgram.hpp"
#include "prx/libSceAgcDriver/Execution/include/Driver/Diagnostics.hpp"
#include "prx/libSceAgcDriver/Execution/include/Driver/Shaders/ShaderRegistry.hpp"
#include <chrono>
#include <condition_variable>
#include <filesystem>
#include <iostream>
#include <mutex>
#include <stdexcept>
#include <string>
#include <string_view>

namespace {

void Require(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}

struct CaptureDirectory {
    std::filesystem::path previous = std::filesystem::current_path();
    std::filesystem::path path = std::filesystem::temp_directory_path() / ("anyps5-failed-preparation-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    CaptureDirectory() {
        Require(std::filesystem::create_directory(path), "cannot create preparation capture directory");
        std::filesystem::current_path(path);
    }
    ~CaptureDirectory() {
        std::filesystem::current_path(previous);
        std::filesystem::remove_all(path);
    }
    std::size_t Count() const {
        std::size_t count = 0;
        for (const auto& entry : std::filesystem::directory_iterator(path)) {
            if (entry.path().filename().string().find(".input-") != std::string::npos) ++count;
        }
        return count;
    }
};

ShaderRecompiler::RecompileRequest Request(AgcDriver::VulkanDevice& device, AgcDriver::DriverDetail::ShaderSnapshot& snapshot) {
    using namespace ShaderRecompiler;
    return {{ShaderStage::Compute, snapshot.codeAddress, snapshot.code, 0, {}},
        {32, 0, {}, ShaderComputeStageInfo{{1, 1, 1}, 0, {}, false, 1, {}}, {}, {}, {}}, device.ComputeTarget(32), {0, 0, 0, 128}};
}

std::string Failure(AgcDriver::DriverDetail::ShaderSnapshot& snapshot, const ShaderRecompiler::RecompileRequest& request, bool background) {
    using namespace AgcDriver::DriverDetail;
    for (unsigned attempt = 0; attempt < 3; ++attempt) {
        try {
            static_cast<void>(InvocationFor(snapshot, 0, request, background));
        } catch (const DrawCompilePending&) {
            AwaitLibraryPrebuilds();
            continue;
        } catch (const std::exception& error) {
            return error.what();
        }
        throw std::runtime_error("invalid shader preparation succeeded");
    }
    throw std::runtime_error("background shader preparation never completed");
}

void CheckFailure(AgcDriver::VulkanDevice& device, bool background) {
    const CaptureDirectory captures;
    AgcDriver::DriverDetail::ShaderSnapshot snapshot{0xf17e7700u, 0, 0, {0xffffffffu}, {}};
    auto request = Request(device, snapshot);
    const auto first = Failure(snapshot, request, background);
    Require(first.starts_with("shader 0xf17e7700 stage "), "failure did not reach shader preparation");
    Require(captures.Count() == 1, "first failure did not capture exactly one preparation");
    Require(Failure(snapshot, request, background) == first, "cached failure changed its diagnostic");
    Require(captures.Count() == 1, "failed shader was prepared again during backoff");
    snapshot.code.Mutable().front() = 0xfffffffeu;
    request = Request(device, snapshot);
    static_cast<void>(Failure(snapshot, request, background));
    Require(captures.Count() == 2, "changed shader code reused the previous failure");
    snapshot.code.Mutable().front() = 0xbf810000u;
    request = Request(device, snapshot);
    if (background) {
        try { static_cast<void>(AgcDriver::DriverDetail::InvocationFor(snapshot, 0, request, true)); }
        catch (const AgcDriver::DriverDetail::DrawCompilePending&) { AgcDriver::DriverDetail::AwaitLibraryPrebuilds(); }
    }
    static_cast<void>(AgcDriver::DriverDetail::InvocationFor(snapshot, 0, request, background));
    Require(snapshot.prepared->entries.size() == 1, "corrected shader was not prepared");
    Require(captures.Count() == 3, "corrected shader did not prepare exactly once");
}

struct PrebuildGate {
    std::mutex mutex;
    std::condition_variable changed;
    bool blocked = false;
    bool released = false;
    PrebuildGate() {
        AgcDriver::DriverDetail::SubmitLibraryPrebuild([this] {
            std::unique_lock lock(mutex);
            blocked = true;
            changed.notify_all();
            changed.wait(lock, [&] { return released; });
        });
    }
    ~PrebuildGate() { Release(); }
    void Release() {
        {
            std::lock_guard lock(mutex);
            released = true;
        }
        changed.notify_all();
        AgcDriver::DriverDetail::AwaitLibraryPrebuilds();
    }
};

void CheckPending(AgcDriver::VulkanDevice& device) {
    const CaptureDirectory captures;
    PrebuildGate gate;
    {
        std::unique_lock lock(gate.mutex);
        Require(gate.changed.wait_for(lock, std::chrono::seconds(5), [&] { return gate.blocked; }), "prebuild worker did not block");
    }
    AgcDriver::DriverDetail::ShaderSnapshot snapshot{0xf17e7700u, 0, 0, {0xbf810000u}, {}};
    const auto request = Request(device, snapshot);
    bool pending = false;
    try { static_cast<void>(AgcDriver::DriverDetail::InvocationFor(snapshot, 0, request, true)); }
    catch (const AgcDriver::DriverDetail::DrawCompilePending&) { pending = true; }
    Require(pending, "blocked preparation did not report DrawCompilePending");
    gate.Release();
    static_cast<void>(AgcDriver::DriverDetail::InvocationFor(snapshot, 0, request, true));
    Require(snapshot.prepared->entries.size() == 1, "temporary pending status was cached as a failure");
    Require(captures.Count() == 1, "background preparation did not run exactly once");
}

}

int main(int argc, char** argv) {
    try {
        Require(argc == 2, "expected sync, async or pending mode");
        auto device = OpenVulkanTestDevice();
        if (device == nullptr) return VulkanTestSkipped;
        const std::string_view mode = argv[1];
        if (mode == "pending") CheckPending(*device);
        else {
            Require(mode == "sync" || mode == "async", "unknown preparation mode");
            CheckFailure(*device, mode == "async");
        }
        AgcDriver::DriverDetail::CloseRegistrationPreparation();
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
