// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

// The engine part: receives WFP net events and keeps the newest ones, next to the service list.
// The callback copies an event into a bounded queue; one thread moves it into the history. Nothing
// runs while no event arrives. The engine only reads: it adds no filter and changes no option.

#include "common.h"

#include <initguid.h>

#include <fwpmu.h>
#include <winsvc.h>

#include <algorithm>
#include <array>
#include <condition_variable>
#include <deque>
#include <memory>
#include <mutex>
#include <optional>
#include <thread>
#include <unordered_map>
#include <vector>

namespace {

constexpr size_t kQueueLimit = 4096;
constexpr size_t kHistoryLimit = 10'000;
constexpr size_t kServiceBufferUnits = 8 * 1024;

struct Record {
    uint64_t time = 0;
    uint64_t filter_id = 0;
    std::array<uint8_t, 16> local{};
    std::array<uint8_t, 16> remote{};
    uint16_t local_port = 0;
    uint16_t remote_port = 0;
    uint16_t layer = 0;
    uint8_t protocol = 0;
    uint8_t kind = 0;
    uint32_t app = 0;
};

struct Event {
    Record record;
    std::string app_id;  // raw bytes
};

class BoundedQueue {
public:
    void Push(Event event) {
        {
            std::lock_guard lock(mutex_);
            if (items_.size() >= kQueueLimit) {
                ++dropped_;
                return;
            }
            items_.push_back(std::move(event));
        }
        changed_.notify_one();
    }

    std::optional<Event> Pop() {
        std::unique_lock lock(mutex_);
        changed_.wait(lock, [this] { return closed_ || !items_.empty(); });
        if (items_.empty()) return std::nullopt;
        std::optional<Event> event(std::move(items_.front()));
        items_.pop_front();
        return event;
    }

    void Close() {
        {
            std::lock_guard lock(mutex_);
            closed_ = true;
        }
        changed_.notify_all();
    }

    uint64_t Dropped() {
        std::lock_guard lock(mutex_);
        return dropped_;
    }

private:
    std::mutex mutex_;
    std::condition_variable changed_;
    std::deque<Event> items_;
    uint64_t dropped_ = 0;
    bool closed_ = false;
};

class History {
public:
    void Add(Event event) {
        event.record.app = App(std::move(event.app_id));
        ++total_;
        if (records_.size() < kHistoryLimit) {
            records_.push_back(event.record);
        } else {
            records_[next_] = event.record;
            next_ = (next_ + 1) % kHistoryLimit;
        }
    }

    uint64_t Total() const { return total_; }
    size_t Kept() const { return records_.size(); }
    size_t Apps() const { return app_paths_.size(); }

    uint64_t Digest() const {
        uint64_t digest = 0;
        for (const Record& record : records_) {
            uint64_t addresses = 0;
            for (uint8_t byte : record.local) addresses += byte;
            for (uint8_t byte : record.remote) addresses += byte;
            const uint64_t ports = static_cast<uint64_t>(record.local_port) ^ record.remote_port;
            const uint64_t tags = static_cast<uint64_t>(record.layer) ^ record.protocol ^ record.kind;
            digest += record.time ^ record.filter_id;
            digest += ports ^ tags ^ addresses ^ record.app;
        }
        return digest;
    }

private:
    uint32_t App(std::string app_id) {
        if (const auto found = app_index_.find(app_id); found != app_index_.end()) return found->second;
        const auto index = static_cast<uint32_t>(app_paths_.size());
        std::wstring path(app_id.size() / sizeof(wchar_t), L'\0');
        memcpy(path.data(), app_id.data(), path.size() * sizeof(wchar_t));
        path.resize(wcsnlen(path.c_str(), path.size()));
        app_paths_.push_back(std::move(path));
        app_index_.emplace(std::move(app_id), index);
        return index;
    }

    std::vector<Record> records_;
    size_t next_ = 0;
    uint64_t total_ = 0;
    std::unordered_map<std::string, uint32_t> app_index_;
    std::vector<std::wstring> app_paths_;
};

struct Service {
    std::wstring name;
    std::wstring display_name;
    DWORD state = 0;
    DWORD process_id = 0;
};

DWORD ListServices(std::vector<Service>& services) {
    const SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE);
    if (!manager) return GetLastError();
    std::vector<uint64_t> buffer(kServiceBufferUnits);
    DWORD resume = 0;
    DWORD error = ERROR_MORE_DATA;
    while (error == ERROR_MORE_DATA) {
        DWORD needed = 0;
        DWORD returned = 0;
        const BOOL ok = EnumServicesStatusExW(manager, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
                                              reinterpret_cast<BYTE*>(buffer.data()),
                                              static_cast<DWORD>(buffer.size() * sizeof(uint64_t)), &needed, &returned,
                                              &resume, nullptr);
        error = ok ? 0 : GetLastError();
        if (error != 0 && error != ERROR_MORE_DATA) break;
        const auto* entries = reinterpret_cast<const ENUM_SERVICE_STATUS_PROCESSW*>(buffer.data());
        for (DWORD index = 0; index < returned; ++index) {
            const auto& entry = entries[index];
            services.push_back({entry.lpServiceName, entry.lpDisplayName, entry.ServiceStatusProcess.dwCurrentState,
                                entry.ServiceStatusProcess.dwProcessId});
        }
    }
    CloseServiceHandle(manager);
    return error;
}

void CopyV4(uint32_t address, std::array<uint8_t, 16>& target) {
    for (int index = 0; index < 4; ++index) target[index] = static_cast<uint8_t>(address >> (24 - 8 * index));
}

Event CopyEvent(const FWPM_NET_EVENT5& source) {
    const FWPM_NET_EVENT_HEADER3& header = source.header;
    Event event;
    Record& record = event.record;
    record.time = (static_cast<uint64_t>(header.timeStamp.dwHighDateTime) << 32) | header.timeStamp.dwLowDateTime;
    if (header.ipVersion == FWP_IP_VERSION_V4) {
        CopyV4(header.localAddrV4, record.local);
        CopyV4(header.remoteAddrV4, record.remote);
    } else {
        memcpy(record.local.data(), header.localAddrV6.byteArray16, record.local.size());
        memcpy(record.remote.data(), header.remoteAddrV6.byteArray16, record.remote.size());
    }
    record.local_port = header.localPort;
    record.remote_port = header.remotePort;
    record.protocol = header.ipProtocol;
    record.kind = static_cast<uint8_t>(source.type);
    if (source.type == FWPM_NET_EVENT_TYPE_CLASSIFY_DROP) {
        record.filter_id = source.classifyDrop->filterId;
        record.layer = source.classifyDrop->layerId;
    }
    if (header.appId.data) {
        event.app_id.assign(reinterpret_cast<const char*>(header.appId.data), header.appId.size);
    }
    return event;
}

void CALLBACK OnNetEvent(void* context, const FWPM_NET_EVENT5* event) {
    static_cast<BoundedQueue*>(context)->Push(CopyEvent(*event));
}

// An open filtering engine session that receives net events.
class Subscription {
public:
    Subscription() = default;
    Subscription(const Subscription&) = delete;
    Subscription& operator=(const Subscription&) = delete;
    ~Subscription() {
        if (events_) FwpmNetEventUnsubscribe0(engine_, events_);
        if (engine_) FwpmEngineClose0(engine_);
    }

    DWORD Open(BoundedQueue* queue) {
        const FWPM_SESSION0 session{};
        DWORD error = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_DEFAULT, nullptr, &session, &engine_);
        if (error != 0) return error;
        const FWPM_NET_EVENT_SUBSCRIPTION0 all_events{};
        return FwpmNetEventSubscribe4(engine_, &all_events, OnNetEvent, queue, &events_);
    }

private:
    HANDLE engine_ = nullptr;
    HANDLE events_ = nullptr;
};

}  // namespace

DWORD RunEngine(uint64_t seconds, Report& report) {
    std::vector<Service> services;
    if (const DWORD error = ListServices(services); error != 0) return error;

    // Leaked on purpose: a callback may still run while the subscription is being closed.
    auto* queue = new BoundedQueue();
    History history;
    std::thread writer([queue, &history] {
        while (std::optional<Event> event = queue->Pop()) history.Add(std::move(*event));
    });

    DWORD error = 0;
    {
        Subscription subscription;
        error = subscription.Open(queue);
        if (error == 0) {
            report.Ready();
            Sleep(static_cast<DWORD>(seconds * 1000));
        }
    }
    queue->Close();
    writer.join();
    if (error != 0) return error;

    const auto running = std::count_if(services.begin(), services.end(), [](const Service& service) {
        return service.process_id != 0 && service.state != 0;
    });
    size_t service_text = 0;
    for (const Service& service : services) service_text += service.name.size() + service.display_name.size();
    report.Line("end", {{"received", history.Total()},
                        {"kept", history.Kept()},
                        {"dropped", queue->Dropped()},
                        {"apps", history.Apps()},
                        {"services", services.size()},
                        {"services_running", static_cast<uint64_t>(running)},
                        {"service_text", service_text},
                        {"digest", history.Digest()}});
    return 0;
}
