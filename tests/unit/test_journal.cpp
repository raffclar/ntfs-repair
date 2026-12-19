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

TEST_CASE("undo aligns the torn-write blocks to the device, not to the volume", "[journal]") {
    MemoryDevice disk(64 * 1024);
    for (std::size_t i = 0; i < disk.data().size(); ++i) {
        disk.data()[i] = static_cast<std::byte>((i * 7) & 0xFF);
    }
    const Bytes original = disk.data();
    // A volume that starts 100 bytes into the device (an --offset that is not a multiple of 512).
    const u64 start = 100;
    SubDevice vol(disk, start, disk.size() - start);
    OverlayDevice ov(vol);
    REQUIRE(ov.write(1000, Bytes(3000, std::byte{1})).has_value());
    auto changes = ov.changes();
    REQUIRE(changes.has_value());
    const auto undo = temp_undo("torn-offset");
    REQUIRE(commit_changes(vol, *changes, undo, 1).has_value());
    // The device tears the write at its sector 4 (byte 2048 of the device).
    const std::size_t tear = 2048;
    std::copy(original.begin() + static_cast<std::ptrdiff_t>(tear), original.begin() + 4100,
              disk.data().begin() + static_cast<std::ptrdiff_t>(tear));
    REQUIRE(apply_undo(vol, undo, false).has_value());
    CHECK(disk.data() == original);
    std::filesystem::remove(undo);
}

TEST_CASE("undo reads a version 1 undo file from 0.1.0", "[journal]") {
    MemoryDevice dev(16 * 1024);
    const Bytes original(dev.data().size(), std::byte{0x11});
    dev.data() = original;
    const u64 offset = 4096;
    const Bytes old(600, std::byte{0x11});
    const Bytes now(600, std::byte{0x22});
    std::copy(now.begin(), now.end(), dev.data().begin() + static_cast<std::ptrdiff_t>(offset));

    // Version 1 layout: a 64-byte header, then each extent (24-byte header, old bytes), then "END!".
    Bytes file(64);
    const std::string_view magic("NTFSCHKUNDO", 12);
    std::memcpy(file.data(), magic.data(), magic.size());
    put<u32>(file, 12, 1);
    put<u32>(file, 16, 1); // applied
    put<u64>(file, 24, dev.size());
    put<u64>(file, 32, 7);
    put<u64>(file, 48, 1);
    Bytes ext(24);
    put<u64>(ext, 0, offset);
    put<u32>(ext, 8, static_cast<u32>(old.size()));
    put<u32>(ext, 12, crc32(old));
    put<u32>(ext, 16, crc32(now));
    file.insert(file.end(), ext.begin(), ext.end());
    file.insert(file.end(), old.begin(), old.end());
    for (char ch : {'E', 'N', 'D', '!'}) {
        file.push_back(static_cast<std::byte>(ch));
    }
    put<u32>(file, 20, crc32(ByteSpan(file).subspan(64)));
    Bytes h(file.begin(), file.begin() + 56);
    put<u32>(h, 16, 0);
    put<u32>(file, 56, crc32(h));
    const auto undo = temp_undo("version-1");
    {
        std::ofstream out(undo, std::ios::binary);
        out.write(reinterpret_cast<const char*>(file.data()), static_cast<std::streamsize>(file.size()));
    }
    auto r = apply_undo(dev, undo, false);
    INFO((r ? std::string("ok") : r.error().message));
    REQUIRE(r.has_value());
    CHECK(dev.data() == original);
    std::filesystem::remove(undo);
}

TEST_CASE("undo reads a version 2 undo file and accepts a half-written range", "[journal]") {
    MemoryDevice dev(16 * 1024);
    const Bytes original(dev.data().size(), std::byte{0x11});
    dev.data() = original;
    const u64 offset = 4096;
    const Bytes old(1024, std::byte{0x11});
    const Bytes now(1024, std::byte{0x22});
    // A crash wrote only the first 512-byte block of the range.
    std::copy_n(now.begin(), 512, dev.data().begin() + static_cast<std::ptrdiff_t>(offset));

    // Version 2 layout: version 1, and after the old bytes of each extent, a CRC of the new bytes
    // of each 512-byte block. Version 2 has no block phase (the volume starts at a block boundary).
    Bytes file(64);
    const std::string_view magic("NTFSCHKUNDO", 12);
    std::memcpy(file.data(), magic.data(), magic.size());
    put<u32>(file, 12, 2);
    put<u32>(file, 16, 1); // applied
    put<u64>(file, 24, dev.size());
    put<u64>(file, 32, 7);
    put<u64>(file, 48, 1);
    Bytes ext(24);
    put<u64>(ext, 0, offset);
    put<u32>(ext, 8, static_cast<u32>(old.size()));
    put<u32>(ext, 12, crc32(old));
    put<u32>(ext, 16, crc32(now));
    file.insert(file.end(), ext.begin(), ext.end());
    file.insert(file.end(), old.begin(), old.end());
    for (std::size_t b = 0; b < 2; ++b) {
        Bytes c(4);
        put<u32>(c, 0, crc32(ByteSpan(now).subspan(b * 512, 512)));
        file.insert(file.end(), c.begin(), c.end());
    }
    for (char ch : {'E', 'N', 'D', '!'}) {
        file.push_back(static_cast<std::byte>(ch));
    }
    put<u32>(file, 20, crc32(ByteSpan(file).subspan(64)));
    Bytes h(file.begin(), file.begin() + 56);
    put<u32>(h, 16, 0);
    put<u32>(file, 56, crc32(h));
    const auto undo = temp_undo("version-2");
    {
        std::ofstream out(undo, std::ios::binary);
        out.write(reinterpret_cast<const char*>(file.data()), static_cast<std::streamsize>(file.size()));
    }
    auto r = apply_undo(dev, undo, false);
    INFO((r ? std::string("ok") : r.error().message));
    REQUIRE(r.has_value());
    CHECK(dev.data() == original);
    std::filesystem::remove(undo);
}
