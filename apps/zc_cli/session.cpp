#include "session_agent.hpp"
#include "session_ipc.hpp"

#include <algorithm>
#include <cstring>

namespace session {
namespace {

constexpr std::array<std::uint8_t, 4> MAGIC{'D', 'Z', 'A', 'G'};
constexpr std::uint32_t DEFAULT_ABSOLUTE_SECONDS = 8 * 60 * 60;
constexpr auto EMPTY_TIMEOUT = std::chrono::seconds(60);
constexpr auto SWEEP_INTERVAL = std::chrono::seconds(10);
constexpr std::size_t SCOPE_FIELDS = 4;
constexpr std::size_t PUT_FIELDS = 14;
constexpr std::size_t SECRET_FIELDS = 6;

void writeScope(std::uint8_t* payload, std::span<const std::uint8_t> zafScope, std::size_t offset) {
    payload[0] = zafScope.empty() ? ARCHIVE_PASSWORD : ZAF_PASSWORD;
    write16(payload + 2, static_cast<std::uint16_t>(zafScope.size()));
    std::ranges::copy(zafScope, payload + offset);
}

std::uint32_t remaining(Clock::time_point deadline, Clock::time_point now) {
    return static_cast<std::uint32_t>(std::chrono::ceil<std::chrono::seconds>(deadline - now).count());
}

bool isResponse(const Frame& frame, Opcode opcode, std::size_t size) {
    return frame.opcode() == opcode && frame.size() == size;
}

} // namespace

void Frame::set(Opcode opcode, std::uint32_t size) {
    clear();
    std::copy(MAGIC.begin(), MAGIC.end(), bytes.begin());
    bytes[4] = VERSION;
    bytes[5] = static_cast<std::uint8_t>(opcode);
    write32(bytes.data() + 8, size);
}

bool Frame::valid() const {
    return std::equal(MAGIC.begin(), MAGIC.end(), bytes.begin()) && bytes[4] == VERSION &&
           read16(bytes.data() + 6) == 0 && size() <= MAX_PAYLOAD_BYTES;
}

bool receiveFrame(Connection connection, Frame& frame, Clock::time_point deadline) {
    frame.clear();
    if (!readBytes(connection, std::span(frame.bytes).first(HEADER_BYTES), deadline) || !frame.valid()) {
        return false;
    }
    return readBytes(connection, std::span(frame.payload(), frame.size()), deadline);
}

bool sendFrame(Connection connection, const Frame& frame, Clock::time_point deadline) {
    return writeBytes(connection, std::span(frame.bytes).first(HEADER_BYTES + frame.size()), deadline);
}

Result get(PasswordBuffer<char>& password, std::span<const std::uint8_t> zafScope) {
    password.clear();
    if (!zafScope.empty() && zafScope.size() != ZAF_SCOPE_BYTES) {
        return Result::error;
    }
    Frame frame;
    frame.set(Opcode::get, static_cast<std::uint32_t>(SCOPE_FIELDS + zafScope.size()));
    writeScope(frame.payload(), zafScope, SCOPE_FIELDS);
    const auto result = exchange(frame, false);
    if (result != Result::ok) {
        return result;
    }
    if (isResponse(frame, Opcode::notFound, 0)) {
        return Result::missing;
    }
    if (frame.opcode() != Opcode::secret || frame.size() < SECRET_FIELDS) {
        return Result::error;
    }
    const auto size = read16(frame.payload() + 4);
    if (size > MAX_PASSWORD_BYTES || frame.size() != SECRET_FIELDS + size || read32(frame.payload()) == 0) {
        return Result::error;
    }
    std::memcpy(password.data.data(), frame.payload() + SECRET_FIELDS, size);
    password.size = size;
    return Result::ok;
}

Result put(const PasswordBuffer<char>& password, std::uint32_t idleSeconds, std::span<const std::uint8_t> zafScope) {
    if (password.size > MAX_PASSWORD_BYTES || idleSeconds < MIN_IDLE_SECONDS || idleSeconds > MAX_TTL_SECONDS ||
        (!zafScope.empty() && zafScope.size() != ZAF_SCOPE_BYTES)) {
        return Result::error;
    }
    Frame frame;
    frame.set(Opcode::put, static_cast<std::uint32_t>(PUT_FIELDS + zafScope.size() + password.size));
    writeScope(frame.payload(), zafScope, PUT_FIELDS);
    write32(frame.payload() + 4, idleSeconds);
    write32(frame.payload() + 8, DEFAULT_ABSOLUTE_SECONDS);
    write16(frame.payload() + 12, static_cast<std::uint16_t>(password.size));
    std::memcpy(frame.payload() + PUT_FIELDS + zafScope.size(), password.data.data(), password.size);
    return exchange(frame, true) == Result::ok && isResponse(frame, Opcode::ok, 0) ? Result::ok : Result::error;
}

Result lock() {
    Frame frame;
    frame.set(Opcode::lock);
    const auto result = exchange(frame, false);
    return result == Result::ok && !isResponse(frame, Opcode::ok, 0) ? Result::error : result;
}

Result status(Status& info) {
    Frame frame;
    frame.set(Opcode::status);
    const auto result = exchange(frame, false);
    if (result != Result::ok) {
        return result;
    }
    if (!isResponse(frame, Opcode::statusInfo, 10)) {
        return Result::error;
    }
    info = {read16(frame.payload()), read32(frame.payload() + 2), read32(frame.payload() + 6)};
    return Result::ok;
}

Clock::time_point Agent::Entry::deadline() const {
    return std::min(used + idle, absolute);
}

void Agent::Entry::clear() {
    clearPassword(scope.data(), scope.size());
    scopeSize = 0;
    kind = 0;
    password.clear();
    present = false;
}

Agent::Entry* Agent::find(std::uint8_t kind, std::span<const std::uint8_t> scope) {
    for (auto& entry : entries_) {
        if (entry.present && entry.kind == kind && entry.scopeSize == scope.size() &&
            std::equal(scope.begin(), scope.end(), entry.scope.begin())) {
            return &entry;
        }
    }
    return nullptr;
}

void Agent::remove(Entry& entry, Clock::time_point now) {
    entry.clear();
    if (--count_ == 0) {
        emptySince_ = now;
    }
}

void Agent::expire(Clock::time_point now) {
    for (auto& entry : entries_) {
        if (entry.present && now >= entry.deadline()) {
            remove(entry, now);
        }
    }
}

void Agent::clear() {
    for (auto& entry : entries_) {
        entry.clear();
    }
    count_ = 0;
    frame.clear();
}

std::chrono::milliseconds Agent::nextWait() {
    const auto now = Clock::now();
    expire(now);
    auto next = now + SWEEP_INTERVAL;
    if (count_ == 0) {
        next = std::min(next, emptySince_ + EMPTY_TIMEOUT);
    } else {
        for (const auto& entry : entries_) {
            if (entry.present) {
                next = std::min(next, entry.deadline());
            }
        }
    }
    return std::chrono::ceil<std::chrono::milliseconds>(next - now);
}

bool Agent::reply(std::uint32_t pid) {
    const auto now = Clock::now();
    expire(now);
    const auto opcode = frame.opcode();
    const auto size = frame.size();
    const auto* payload = frame.payload();
    if (size == 0) {
        switch (opcode) {
        case Opcode::lock:
            clear();
            frame.set(Opcode::ok);
            return true;
        case Opcode::ping:
            frame.set(Opcode::ok, 8);
            frame.payload()[0] = VERSION;
            write16(frame.payload() + 2, static_cast<std::uint16_t>(count_));
            write32(frame.payload() + 4, pid);
            return false;
        case Opcode::status: {
            std::uint32_t minimum = count_ == 0 ? 0 : MAX_TTL_SECONDS;
            std::uint32_t maximum = 0;
            for (const auto& entry : entries_) {
                if (entry.present) {
                    const auto seconds = remaining(entry.deadline(), now);
                    minimum = std::min(minimum, seconds);
                    maximum = std::max(maximum, seconds);
                }
            }
            frame.set(Opcode::statusInfo, 10);
            write16(frame.payload(), static_cast<std::uint16_t>(count_));
            write32(frame.payload() + 2, minimum);
            write32(frame.payload() + 6, maximum);
            return false;
        }
        default:
            break;
        }
    }

    if (size >= SCOPE_FIELDS && payload[1] == 0) {
        const auto kind = payload[0];
        const auto scopeSize = read16(payload + 2);
        if ((kind == ARCHIVE_PASSWORD && scopeSize <= MAX_SCOPE_BYTES) ||
            (kind == ZAF_PASSWORD && scopeSize == ZAF_SCOPE_BYTES)) {
            if ((opcode == Opcode::get || opcode == Opcode::evict) && size == SCOPE_FIELDS + scopeSize) {
                auto* entry = find(kind, {payload + SCOPE_FIELDS, scopeSize});
                if (opcode == Opcode::evict) {
                    if (entry != nullptr) {
                        remove(*entry, now);
                    }
                    frame.set(Opcode::ok);
                } else if (entry == nullptr) {
                    frame.set(Opcode::notFound);
                } else {
                    entry->used = now;
                    frame.set(Opcode::secret, static_cast<std::uint32_t>(SECRET_FIELDS + entry->password.size));
                    write32(frame.payload(), remaining(entry->deadline(), now));
                    write16(frame.payload() + 4, static_cast<std::uint16_t>(entry->password.size));
                    std::memcpy(frame.payload() + SECRET_FIELDS, entry->password.data.data(), entry->password.size);
                }
                return false;
            }
            if (opcode == Opcode::put && size >= PUT_FIELDS) {
                const auto idle = read32(payload + 4);
                const auto absolute = read32(payload + 8);
                const auto secretSize = read16(payload + 12);
                if (idle >= MIN_IDLE_SECONDS && idle <= MAX_TTL_SECONDS && absolute > 0 && absolute <= MAX_TTL_SECONDS &&
                    secretSize <= MAX_PASSWORD_BYTES && size == PUT_FIELDS + scopeSize + secretSize) {
                    auto* entry = find(kind, {payload + PUT_FIELDS, scopeSize});
                    if (entry == nullptr) {
                        entry = &*std::ranges::min_element(entries_, [](const Entry& left, const Entry& right) {
                            return left.present != right.present ? !left.present : left.used < right.used;
                        });
                        if (!entry->present) {
                            ++count_;
                        }
                    }
                    entry->clear();
                    entry->kind = kind;
                    std::memcpy(entry->scope.data(), payload + PUT_FIELDS, scopeSize);
                    entry->scopeSize = scopeSize;
                    std::memcpy(entry->password.data.data(), payload + PUT_FIELDS + scopeSize, secretSize);
                    entry->password.size = secretSize;
                    entry->idle = std::chrono::seconds(idle);
                    entry->used = now;
                    entry->absolute = now + std::chrono::seconds(absolute);
                    entry->present = true;
                    frame.set(Opcode::ok);
                    return false;
                }
            }
        }
    }

    frame.set(Opcode::error, 4);
    write32(frame.payload(), 1);
    return false;
}

} // namespace session
