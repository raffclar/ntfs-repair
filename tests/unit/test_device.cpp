// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#include "ntfs/device.hpp"

#include <catch2/catch_test_macros.hpp>

#include <filesystem>
#include <fstream>

using namespace ntfs;

TEST_CASE("the overlay never writes to its base", "[device]") {
    MemoryDevice base(64 * 1024);
    for (std::size_t i = 0; i < base.data().size(); ++i) {
        base.data()[i] = static_cast<std::byte>(i & 0xFF);
    }
    const Bytes original = base.data();
    OverlayDevice ov(base);
    const Bytes patch(5000, std::byte{0xAA});
    REQUIRE(ov.write(4000, patch).has_value());
    REQUIRE(ov.write(10, Bytes{std::byte{10}}).has_value()); // same value as before
    CHECK(base.data() == original);

    auto all = ov.read_bytes(0, 64 * 1024);
    REQUIRE(all.has_value());
    CHECK((*all)[3999] == original[3999]);
    CHECK((*all)[4000] == std::byte{0xAA});
    CHECK((*all)[8999] == std::byte{0xAA});
    CHECK((*all)[9000] == original[9000]);

    auto changes = ov.changes();
    REQUIRE(changes.has_value());
    std::size_t bytes = 0;
    for (const auto& c : *changes) {
        bytes += c.data.size();
        CHECK(c.offset >= 4000);
    }
    // A byte that is equal to the original is not a change. A short gap of equal bytes joins two extents.
    CHECK(bytes <= 5000);
    CHECK(bytes >= 4900);
    CHECK_FALSE(ov.read_bytes(64 * 1024 - 10, 20).has_value());
}

TEST_CASE("sub-devices stay inside their window", "[device]") {
    MemoryDevice base(4096);
    SubDevice sub(base, 1024, 1024);
    CHECK(sub.size() == 1024);
    REQUIRE(sub.write(0, Bytes(1024, std::byte{1})).has_value());
    CHECK(base.data()[1023] == std::byte{0});
    CHECK(base.data()[1024] == std::byte{1});
    CHECK_FALSE(sub.write(1000, Bytes(100)).has_value());
    CHECK_FALSE(sub.read_bytes(1, 1024).has_value());
}

TEST_CASE("file devices read and write image files", "[device]") {
    const auto path = std::filesystem::temp_directory_path() / "ntfschk-device-test.img";
    {
        std::ofstream f(path, std::ios::binary | std::ios::trunc);
        const std::string data(8192, 'x');
        f.write(data.data(), static_cast<std::streamsize>(data.size()));
    }
    {
        auto ro = FileDevice::open(path, OpenMode::read_only);
        REQUIRE(ro.has_value());
        CHECK((*ro)->size() == 8192);
        CHECK_FALSE((*ro)->writable());
        CHECK_FALSE((*ro)->write(0, Bytes(1)).has_value());
        CHECK_FALSE((*ro)->read_bytes(8000, 500).has_value());
    }
    {
        auto rw = FileDevice::open(path, OpenMode::read_write);
        REQUIRE(rw.has_value());
        REQUIRE((*rw)->write(100, Bytes{std::byte{'y'}}).has_value());
        REQUIRE((*rw)->flush().has_value());
        auto b = (*rw)->read_bytes(99, 3);
        REQUIRE(b.has_value());
        CHECK((*b)[1] == std::byte{'y'});
    }
    CHECK_FALSE(FileDevice::open(path.string() + ".missing", OpenMode::read_only).has_value());
    std::filesystem::remove(path);
}
