#include "daemon_config.hpp"
#include "session_agent.hpp"
#include "ttl.hpp"
#include "zone_unlock.hpp"

#include <cassert>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <cstdlib>
#include <map>
#include <string>
#include <vector>

#undef assert
#define assert(cond) do { if (!(cond)) { std::cerr << "CHECK failed at line " << __LINE__ << ": " #cond "\n"; std::abort(); } } while (0)

namespace fs = std::filesystem;

namespace {

struct TempDir {
    fs::path path;
    TempDir() {
        path = fs::temp_directory_path() / ("dezed-unit-unlock-" + std::to_string(reinterpret_cast<std::uintptr_t>(this)));
        std::error_code ec;
        fs::remove_all(path, ec);
        fs::create_directories(path);
    }
    ~TempDir() {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
};

void writeFile(const fs::path& p, const std::string& content) {
    std::ofstream out(p, std::ios::binary | std::ios::trunc);
    out.write(content.data(), static_cast<std::streamsize>(content.size()));
    assert(out.good());
}

class FakeCache final : public dezed::SessionCache {
public:
    std::map<std::array<std::uint8_t, ZC_ZAF_SCOPE_SIZE>, std::string> entries;
    bool failGet = false;
    bool failPut = false;
    int getCalls = 0;
    int putCalls = 0;
    std::uint32_t lastTtl = 0;

    session::Result get(PasswordBuffer<char>& password, std::span<const std::uint8_t> zafScope) override {
        ++getCalls;
        if (failGet) {
            return session::Result::error;
        }
        std::array<std::uint8_t, ZC_ZAF_SCOPE_SIZE> key{};
        std::copy(zafScope.begin(), zafScope.end(), key.begin());
        const auto it = entries.find(key);
        if (it == entries.end()) {
            return session::Result::missing;
        }
        std::memcpy(password.data.data(), it->second.data(), it->second.size());
        password.size = it->second.size();
        return session::Result::ok;
    }

    session::Result put(const PasswordBuffer<char>& password, std::uint32_t idleSeconds,
                        std::span<const std::uint8_t> zafScope) override {
        ++putCalls;
        lastTtl = idleSeconds;
        if (failPut) {
            return session::Result::error;
        }
        std::array<std::uint8_t, ZC_ZAF_SCOPE_SIZE> key{};
        std::copy(zafScope.begin(), zafScope.end(), key.begin());
        entries[key] = std::string(password.data.data(), password.size);
        return session::Result::ok;
    }
};

void setPassword(PasswordBuffer<char>& buf, std::string_view text) {
    buf.clear();
    std::memcpy(buf.data.data(), text.data(), text.size());
    buf.size = text.size();
}

void testTtlParsing() {
    assert(dezed::parseTtlSeconds("") == 0);
    assert(dezed::parseTtlSeconds("s") == 0);
    assert(dezed::parseTtlSeconds("9") == 0);
    assert(dezed::parseTtlSeconds("9s") == 0);
    assert(dezed::parseTtlSeconds("10") == 10);
    assert(dezed::parseTtlSeconds("10s") == 10);
    assert(dezed::parseTtlSeconds("60") == 60);
    assert(dezed::parseTtlSeconds("15m") == 900);
    assert(dezed::parseTtlSeconds("1h") == 3600);
    assert(dezed::parseTtlSeconds("24h") == 86400);
    assert(dezed::parseTtlSeconds("86400") == 86400);
    assert(dezed::parseTtlSeconds("86401") == 0);
    assert(dezed::parseTtlSeconds("25h") == 0);
    assert(dezed::parseTtlSeconds("99999999999h") == 0);
    assert(dezed::parseTtlSeconds("-10s") == 0);
    assert(dezed::parseTtlSeconds("10d") == 0);
    assert(dezed::parseTtlSecondsWide(L"15m") == 900);
    assert(dezed::parseTtlSecondsWide(L"45") == 45);
}

void testDaemonConfig() {
    TempDir temp;
    const auto missing = dezed::loadDaemonConfig(temp.path / "missing.json");
    assert(missing.valid && !missing.filePresent && !missing.bypassCache);
    assert(missing.ttlSeconds == session::DEFAULT_IDLE_SECONDS);

    const auto cfgPath = temp.path / "config.json";
    writeFile(cfgPath, R"({"ttl":"15m"})");
    auto cfg = dezed::loadDaemonConfig(cfgPath);
    assert(cfg.valid && cfg.filePresent && !cfg.bypassCache && cfg.ttlSeconds == 900);

    writeFile(cfgPath, R"({ "ttl" : 120 })");
    cfg = dezed::loadDaemonConfig(cfgPath);
    assert(cfg.valid && !cfg.bypassCache && cfg.ttlSeconds == 120);

    writeFile(cfgPath, R"({"ttl":"10s"})");
    assert(dezed::loadDaemonConfig(cfgPath).ttlSeconds == 10);

    writeFile(cfgPath, R"({"ttl":"24h"})");
    assert(dezed::loadDaemonConfig(cfgPath).ttlSeconds == 86400);

    writeFile(cfgPath, R"({})");
    cfg = dezed::loadDaemonConfig(cfgPath);
    assert(cfg.valid && cfg.ttlSeconds == session::DEFAULT_IDLE_SECONDS);

    // Invalid configs must bypass caching and never echo raw secret text.
    const std::string sentinel = "SECRET_SENTINEL_VALUE";
    for (const std::string& bad : {
             std::string("not json " + sentinel),
             std::string("[]"),
             std::string(R"({"ttl":"5s"})"),
             std::string(R"({"ttl":"25h"})"),
             std::string(R"({"ttl":9})"),
             std::string(R"({"ttl":12.5})"),
             std::string(R"({"ttl":"15m","extra":")" + sentinel + R"("})"),
             std::string(R"({"ttl":"15m","ttl":"20m"})"),
             std::string(R"({"ttl":"15m"})" + sentinel),
         }) {
        writeFile(cfgPath, bad);
        cfg = dezed::loadDaemonConfig(cfgPath);
        assert(!cfg.valid && cfg.bypassCache && !cfg.redactedError.empty());
        assert(cfg.redactedError.find(sentinel) == std::string::npos);
    }

    // Default config path ends with .config/dezed/config.json.
    const auto defPath = dezed::defaultDaemonConfigPath();
    if (!defPath.empty()) {
        assert(defPath.filename() == "config.json");
        assert(defPath.parent_path().filename() == "dezed");
        assert(defPath.parent_path().parent_path().filename() == ".config");
    }

    // ensureDefaultDaemonConfig creates missing nested directories/file with 15m default.
    const auto autoCfgPath = temp.path / "nested" / "dezed" / "config.json";
    assert(dezed::ensureDefaultDaemonConfig(autoCfgPath));
    const auto autoLoaded = dezed::loadDaemonConfig(autoCfgPath);
    assert(autoLoaded.valid && autoLoaded.filePresent && !autoLoaded.bypassCache);
    assert(autoLoaded.ttlSeconds == session::DEFAULT_IDLE_SECONDS);

    // Calling ensureDefaultDaemonConfig again must not overwrite existing config.
    writeFile(autoCfgPath, R"({"ttl":"30m"})");
    assert(dezed::ensureDefaultDaemonConfig(autoCfgPath));
    const auto keptLoaded = dezed::loadDaemonConfig(autoCfgPath);
    assert(keptLoaded.valid && keptLoaded.filePresent && keptLoaded.ttlSeconds == 1800);
}

void testDiscoveryAndUnlock() {
    TempDir temp;
    assert(dezed::probeZoneRoot(temp.path) == dezed::ZoneProbeStatus::notAZone);

    writeFile(temp.path / ".zcctl", "stub");
    writeFile(temp.path / "b.zaf", "b");
    writeFile(temp.path / "a.ZAF", "a");
    writeFile(temp.path / "notes.txt", "n");
    fs::create_directories(temp.path / "sub");
    writeFile(temp.path / "sub" / "nested.zaf", "nested");

    auto discovery = dezed::discoverZoneCandidates(
        temp.path, temp.path.string(),
        [](const zc_zaf_request& req, std::uint8_t* scope) {
            std::string path(req.zaf_path);
            assert(path.find("nested.zaf") == std::string::npos);
            scope[0] = static_cast<std::uint8_t>(fs::path(path).filename().string()[0]);
            return ZC_OK;
        });
    assert(discovery.status == dezed::ZoneProbeStatus::ok);
    assert(discovery.candidates.size() == 2);
    assert(fs::path(discovery.candidates[0].path).filename() == "a.ZAF");
    assert(fs::path(discovery.candidates[1].path).filename() == "b.zaf");

    // Corrupt control seal surfaces invalidControl.
    auto badSeal = dezed::discoverZoneCandidates(
        temp.path, temp.path.string(),
        [](const zc_zaf_request&, std::uint8_t*) { return ZC_INVALID_ARCHIVE; });
    assert(badSeal.status == dezed::ZoneProbeStatus::invalidControl);

    // Cache hit on second candidate without prompting.
    FakeCache cache;
    cache.entries[discovery.candidates[1].scope] = "right-b";
    int promptCount = 0;
    auto res = dezed::unlockZoneWithCandidates(
        temp.path.string(), discovery.candidates, cache,
        dezed::ZoneUnlockOptions{.ttlSeconds = 300},
        [&](bool, PasswordBuffer<char>&) {
            ++promptCount;
            return dezed::UnlockPromptStatus::cancelled;
        },
        [&](const zc_zaf_request& req) {
            std::string pw(req.password, req.password_length);
            return (req.scope[0] == 'b' && pw == "right-b") ? ZC_OK : ZC_WRONG_PASSWORD;
        });
    assert(res.ok && res.usedCache && promptCount == 0);
    assert(fs::path(res.matchedKeyPath).filename() == "b.zaf");

    // Stale cache prompts ONCE and caches new password under matched candidate.
    cache.entries.clear();
    cache.entries[discovery.candidates[0].scope] = "stale";
    bool sawStaleFlag = false;
    res = dezed::unlockZoneWithCandidates(
        temp.path.string(), discovery.candidates, cache,
        dezed::ZoneUnlockOptions{.ttlSeconds = 600},
        [&](bool retry, PasswordBuffer<char>& pw) {
            ++promptCount;
            sawStaleFlag = retry;
            setPassword(pw, "right-b");
            return dezed::UnlockPromptStatus::ok;
        },
        [&](const zc_zaf_request& req) {
            std::string pw(req.password, req.password_length);
            return (req.scope[0] == 'b' && pw == "right-b") ? ZC_OK : ZC_WRONG_PASSWORD;
        });
    assert(res.ok && !res.usedCache && promptCount == 1 && sawStaleFlag);
    assert(cache.lastTtl == 600 && cache.entries[discovery.candidates[1].scope] == "right-b");

    // Wrong password must NOT cache.
    cache.entries.clear();
    cache.putCalls = 0;
    res = dezed::unlockZoneWithCandidates(
        temp.path.string(), discovery.candidates, cache,
        dezed::ZoneUnlockOptions{.ttlSeconds = 600},
        [&](bool, PasswordBuffer<char>& pw) {
            setPassword(pw, "nope");
            return dezed::UnlockPromptStatus::ok;
        },
        [&](const zc_zaf_request&) { return ZC_WRONG_PASSWORD; });
    assert(!res.ok && !res.cancelled && res.coreStatus == ZC_WRONG_PASSWORD && cache.putCalls == 0);

    // Unavailable cache agent still prompts and succeeds.
    cache.failGet = true;
    cache.failPut = true;
    res = dezed::unlockZoneWithCandidates(
        temp.path.string(), discovery.candidates, cache,
        dezed::ZoneUnlockOptions{.ttlSeconds = 600},
        [&](bool, PasswordBuffer<char>& pw) {
            setPassword(pw, "right-a");
            return dezed::UnlockPromptStatus::ok;
        },
        [&](const zc_zaf_request& req) {
            return (req.scope[0] == 'a' && std::string(req.password, req.password_length) == "right-a")
                       ? ZC_OK
                       : ZC_WRONG_PASSWORD;
        });
    assert(res.ok && res.cacheReadError && res.cacheWriteError);

    // Cancellation surfaces cleanly.
    res = dezed::unlockZoneWithCandidates(
        temp.path.string(), discovery.candidates, cache,
        dezed::ZoneUnlockOptions{.allowCacheRead = false},
        [&](bool, PasswordBuffer<char>&) { return dezed::UnlockPromptStatus::cancelled; },
        [&](const zc_zaf_request&) { return ZC_OK; });
    assert(!res.ok && res.cancelled);
}

void testAgentTtlBounds() {
    session::Agent agent;
    // PUT with 15m idle, 8h absolute (28800s) -> status reports remaining <= 900s.
    std::array<std::uint8_t, ZC_ZAF_SCOPE_SIZE> scope{};
    scope[0] = 0x42;
    agent.frame.set(session::Opcode::put, 14 + ZC_ZAF_SCOPE_SIZE + 3);
    auto* p = agent.frame.payload();
    p[0] = session::ZAF_PASSWORD;
    p[1] = 0;
    session::write16(p + 2, ZC_ZAF_SCOPE_SIZE);
    session::write32(p + 4, 900);
    session::write32(p + 8, 8 * 60 * 60);
    session::write16(p + 12, 3);
    std::memcpy(p + 14, scope.data(), scope.size());
    std::memcpy(p + 14 + scope.size(), "abc", 3);
    assert(!agent.reply(1234));
    assert(agent.frame.opcode() == session::Opcode::ok);

    agent.frame.set(session::Opcode::status, 0);
    assert(!agent.reply(1234));
    assert(agent.frame.opcode() == session::Opcode::statusInfo);
    assert(session::read16(agent.frame.payload()) == 1);
    const auto rem = session::read32(agent.frame.payload() + 2);
    assert(rem >= 898 && rem <= 900);

    // PUT with idle=24h, absolute=8h -> capped by absolute limit (<= 28800s).
    agent.frame.set(session::Opcode::put, 14 + ZC_ZAF_SCOPE_SIZE + 3);
    p = agent.frame.payload();
    p[0] = session::ZAF_PASSWORD;
    p[1] = 0;
    session::write16(p + 2, ZC_ZAF_SCOPE_SIZE);
    session::write32(p + 4, session::MAX_TTL_SECONDS);
    session::write32(p + 8, 8 * 60 * 60);
    session::write16(p + 12, 3);
    std::memcpy(p + 14, scope.data(), scope.size());
    std::memcpy(p + 14 + scope.size(), "xyz", 3);
    assert(!agent.reply(1234));
    assert(agent.frame.opcode() == session::Opcode::ok);

    agent.frame.set(session::Opcode::get, 4 + ZC_ZAF_SCOPE_SIZE);
    p = agent.frame.payload();
    p[0] = session::ZAF_PASSWORD;
    p[1] = 0;
    session::write16(p + 2, ZC_ZAF_SCOPE_SIZE);
    std::memcpy(p + 4, scope.data(), scope.size());
    assert(!agent.reply(1234));
    assert(agent.frame.opcode() == session::Opcode::secret);
    const auto secretRem = session::read32(agent.frame.payload());
    assert(secretRem >= 28798 && secretRem <= 28800);
    agent.clear();
}

} // namespace

int main() {
    testTtlParsing();
    testDaemonConfig();
    testDiscoveryAndUnlock();
    testAgentTtlBounds();
    std::cout << "unit_unlock_config: PASS\n";
    return 0;
}
