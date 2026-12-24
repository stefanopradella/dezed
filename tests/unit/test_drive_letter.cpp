#include "drive_letter.hpp"

#include <cstdlib>
#include <iostream>
#include <set>

#define CHECK(cond) do { if (!(cond)) { std::cerr << "CHECK failed at line " << __LINE__ << ": " #cond "\n"; std::abort(); } } while (0)

int main() {
    using namespace dezed::fs;

    // 1. X free -> picks X.
    auto r = allocateDriveLetter([](char) { return false; },
                                 [](char) { return DriveBindResult::ok; });
    CHECK(r.status == DriveAllocationStatus::ok && r.letter == 'X' && r.mountPoint == "X:");

    // 2. X occupied -> picks Y.
    r = allocateDriveLetter([](char c) { return c == 'X'; },
                            [](char) { return DriveBindResult::ok; });
    CHECK(r.status == DriveAllocationStatus::ok && r.letter == 'Y');

    // 3. X, Y occupied -> picks Z.
    r = allocateDriveLetter([](char c) { return c == 'X' || c == 'Y'; },
                            [](char) { return DriveBindResult::ok; });
    CHECK(r.status == DriveAllocationStatus::ok && r.letter == 'Z');

    // 4. All occupied -> exhausted without attempting any bind.
    int bindCalls = 0;
    r = allocateDriveLetter([](char c) { return c == 'X' || c == 'Y' || c == 'Z'; },
                            [&](char) { ++bindCalls; return DriveBindResult::ok; });
    CHECK(r.status == DriveAllocationStatus::exhausted && bindCalls == 0);

    // 5. Race on X retries Y.
    r = allocateDriveLetter([](char) { return false; },
                            [](char c) { return c == 'X' ? DriveBindResult::busy : DriveBindResult::ok; });
    CHECK(r.status == DriveAllocationStatus::ok && r.letter == 'Y');

    // 6. Race on X and Y retries Z.
    r = allocateDriveLetter([](char) { return false; },
                            [](char c) { return c != 'Z' ? DriveBindResult::busy : DriveBindResult::ok; });
    CHECK(r.status == DriveAllocationStatus::ok && r.letter == 'Z');

    // 7. Race on all -> exhausted.
    r = allocateDriveLetter([](char) { return false; },
                            [](char) { return DriveBindResult::busy; });
    CHECK(r.status == DriveAllocationStatus::exhausted);

    // 8. Fatal error stops immediately without trying later letters.
    std::set<char> tried;
    r = allocateDriveLetter([](char) { return false; },
                            [&](char c) { tried.insert(c); return DriveBindResult::error; });
    CHECK(r.status == DriveAllocationStatus::error && tried.size() == 1 && tried.count('X') == 1);

    std::cout << "unit_drive_letter: PASS\n";
    return 0;
}
