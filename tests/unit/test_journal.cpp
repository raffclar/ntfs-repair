// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#include "support.hpp"

#include "ntfs/journal.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <cstring>
#include <filesystem>
#include <fstream>

using namespace ntfs;

namespace {
std::filesystem::path temp_undo(std::string_view name) {
    return test::temp_path(std::format("{}.undo", name));
}
} // namespace

TEST_CASE("commit writes an undo file that restores every byte", "[journal]") {
    MemoryDevice dev(256 * 1024);
    for (std::size_t i = 0; i < dev.data().size(); ++i) {
        dev.data()[i] = static_cast<std::byte>((i * 31) & 0xFF);
    }
    const Bytes original = dev.data();
    OverlayDevice ov(dev);
    REQUIRE(ov.write(1000, Bytes(3000, std::byte{1})).has_value());
    REQUIRE(ov.write(200'000, Bytes(10, std::byte{2})).has_value());
    auto changes = ov.changes();
    REQUIRE(changes.has_value());
    const auto undo = temp_undo("commit");

    REQUIRE(commit_changes(dev, *changes, undo, 42).has_value());
    CHECK(dev.data() != original);
    auto info = read_undo_info(undo);
    REQUIRE(info.has_value());
    CHECK(info->state == UndoState::applied);
    CHECK(info->serial == 42);

    // The journal never writes over an undo file that exists.
    CHECK_FALSE(commit_changes(dev, *changes, undo, 42).has_value());

    auto restored = apply_undo(dev, undo, false);
    REQUIRE(restored.has_value());
    CHECK(dev.data() == original);
    CHECK(read_undo_info(undo)->state == UndoState::undone);
    // A second undo does no damage, because each range holds the old bytes.
    CHECK(apply_undo(dev, undo, false).has_value());
    std::filesystem::remove(undo);
}

TEST_CASE("undo refuses ranges that changed after the repair", "[journal]") {
    MemoryDevice dev(64 * 1024);
    OverlayDevice ov(dev);
    REQUIRE(ov.write(512, Bytes(100, std::byte{7})).has_value());
    auto changes = ov.changes();
    const auto undo = temp_undo("conflict");
    REQUIRE(commit_changes(dev, *changes, undo, 1).has_value());
    dev.data()[520] = std::byte{9};
    CHECK_FALSE(apply_undo(dev, undo, false).has_value());
    CHECK(dev.data()[520] == std::byte{9}); // nothing written
    CHECK(apply_undo(dev, undo, true).has_value());
    CHECK(dev.data()[520] == std::byte{0});
    std::filesystem::remove(undo);
}

TEST_CASE("a damaged undo file is rejected", "[journal]") {
    MemoryDevice dev(64 * 1024);
    OverlayDevice ov(dev);
    REQUIRE(ov.write(0, Bytes(10, std::byte{7})).has_value());
    const auto undo = temp_undo("damaged");
    REQUIRE(commit_changes(dev, *ov.changes(), undo, 1).has_value());
    auto data = test::read_file(undo);
    REQUIRE(data.has_value());
    (*data)[70] ^= std::byte{0xFF};
    REQUIRE(test::write_file(undo, *data).has_value());
    CHECK_FALSE(read_undo_info(undo).has_value());
    data->resize(data->size() - 4);
    REQUIRE(test::write_file(undo, *data).has_value());
    CHECK_FALSE(read_undo_info(undo).has_value());
    std::filesystem::remove(undo);
}

TEST_CASE("undo restores a range that a crash left half written", "[journal]") {
    MemoryDevice dev(64 * 1024);
    for (std::size_t i = 0; i < dev.data().size(); ++i) {
        dev.data()[i] = static_cast<std::byte>((i * 7) & 0xFF);
    }
    const Bytes original = dev.data();
    OverlayDevice ov(dev);
    REQUIRE(ov.write(1000, Bytes(3000, std::byte{1})).has_value());
    auto changes = ov.changes();
    REQUIRE(changes.has_value());
    const auto undo = temp_undo("torn");
    REQUIRE(commit_changes(dev, *changes, undo, 1).has_value());
    // A crash tears the write at a sector boundary of the device: the sectors before the tear
    // hold the new bytes, the sectors after it hold the old bytes.
    const std::size_t tear = GENERATE(1024U, 1536U, 2048U, 3584U);
    CAPTURE(tear);
    std::copy(original.begin() + static_cast<std::ptrdiff_t>(tear), original.begin() + 4000,
              dev.data().begin() + static_cast<std::ptrdiff_t>(tear));
    auto mixed = dev.data();
    // One byte inside a block that is neither old nor new is still a change after the repair.
    dev.data()[1000 + (tear - 1000) / 2] = std::byte{0x77};
    CHECK_FALSE(apply_undo(dev, undo, false).has_value());
    dev.data() = mixed;
    REQUIRE(apply_undo(dev, undo, false).has_value());
    CHECK(dev.data() == original);
    std::filesystem::remove(undo);
}
