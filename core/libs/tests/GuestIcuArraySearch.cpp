#include "prx/libSceIcu/include/LegacyExports.hpp"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <stdexcept>
#ifndef _WIN32
#include <sys/mman.h>
#endif

namespace {

void Require(bool condition, const char* message) {
    if (condition) return;
    std::fprintf(stderr, "ICU array search: %s\n", message);
    std::abort();
}

std::int32_t APS5_VABI CompareInts(const void* context, const void* left, const void* right) {
    (void)context;
    const std::int32_t a = *static_cast<const std::int32_t*>(left);
    const std::int32_t b = *static_cast<const std::int32_t*>(right);
    return a < b ? -1 : (a > b ? 1 : 0);
}

std::int32_t Search(std::int32_t* values, std::int32_t count, std::int32_t key) {
    return uprv_stableBinarySearch_nid_postfix(reinterpret_cast<char*>(values), count, &key, sizeof(std::int32_t), CompareInts, nullptr);
}

void TestFoundAndInsertionPoints() {
    std::int32_t values[] = {1, 3, 5, 7, 9, 11, 13, 15, 17, 19, 21, 23};
    Require(Search(values, 12, 7) == 3, "search: a unique present value returns its index");
    Require(Search(values, 12, 4) == -3, "search: an absent value returns the complement of its insertion point");
    Require(Search(values, 12, 1) == 0, "search: the first value is found at index 0");
    Require(Search(values, 12, 23) == 11, "search: the last value is found at its index");
}

void TestLastOccurrenceAmongDuplicates() {
    std::int32_t values[] = {0, 1, 2, 3, 4, 5, 5, 5, 5, 5, 5, 5, 5, 5, 6, 7, 8, 9, 10, 11};
    Require(Search(values, 20, 5) == 13, "search: a duplicated value returns its last occurrence, for stable insertion");
    Require(Search(values, 20, 6) == 14, "search: the value after a run of duplicates is found at its own index");
}

void TestLinearPathAndEmptyArrays() {
    std::int32_t small[] = {5, 6, 7};
    Require(Search(small, 3, 6) == 1, "search: the linear path finds a value in a short array");
    Require(Search(small, 3, 8) == -4, "search: the linear path returns the complement past the end");
    Require(Search(small, 3, 4) == -1, "search: the linear path returns the complement before the start");
    Require(Search(small, 0, 1) == -1, "search: an empty array has insertion point zero");
}

void TestOutOfRangeKeysOnBothSidesOfTheThreshold() {
    std::int32_t nine[] = {1, 2, 3, 4, 5, 6, 7, 8, 9};
    Require(Search(nine, 9, 0) == -1, "search: a key below a nine-element array is inserted first");
    Require(Search(nine, 9, 10) == -10, "search: a key above a nine-element array is inserted last");
    Require(Search(nine, 9, 9) == 8, "search: the last of nine elements is found at index eight");
    std::int32_t twelve[] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
    Require(Search(twelve, 12, 0) == -1, "search: a key below a twelve-element array is inserted first");
    Require(Search(twelve, 12, 13) == -13, "search: a key above a twelve-element array is inserted last");
}

void TestLargeSparseArrays() {
#ifndef _WIN32
    constexpr std::int32_t count = 600000000;
    const auto bytes = static_cast<std::size_t>(count) * sizeof(std::int32_t);
    void* memory = mmap(nullptr, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    Require(memory != MAP_FAILED, "search: reserve a sparse zero-filled array");
    Require(Search(static_cast<std::int32_t*>(memory), count, 1) == ~count, "search: large byte offsets retain their high bits");
    Require(munmap(memory, bytes) == 0, "search: release the sparse array");
    constexpr std::int32_t byteCount = 1500000000;
    memory = mmap(nullptr, byteCount, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    Require(memory != MAP_FAILED, "search: reserve a large byte array");
    std::uint8_t key = 1;
    auto compare = [](const void*, const void* left, const void* right) -> std::int32_t {
        return (*static_cast<const std::uint8_t*>(left) > *static_cast<const std::uint8_t*>(right)) ? 1 : 0;
    };
    Require(uprv_stableBinarySearch_nid_postfix(static_cast<char*>(memory), byteCount, &key, 1, compare, nullptr) == ~byteCount,
            "search: large midpoint sums do not overflow");
    Require(munmap(memory, byteCount) == 0, "search: release the large byte array");
#endif
}

void TestMissingComparator() {
    std::int32_t value = 0;
    bool rejected = false;
    try { uprv_stableBinarySearch_nid_postfix(reinterpret_cast<char*>(&value), 1, &value, sizeof(value), nullptr, nullptr); }
    catch (const std::invalid_argument&) { rejected = true; }
    Require(rejected, "search: reject a null comparator for a nonempty array");
    Require(uprv_stableBinarySearch_nid_postfix(nullptr, 0, nullptr, 0, nullptr, nullptr) == -1,
            "search: an empty array needs no comparator or storage");
}

}

int main() {
    TestLargeSparseArrays();
    TestMissingComparator();
    TestFoundAndInsertionPoints();
    TestLastOccurrenceAmongDuplicates();
    TestLinearPathAndEmptyArrays();
    TestOutOfRangeKeysOnBothSidesOfTheThreshold();
    return 0;
}
