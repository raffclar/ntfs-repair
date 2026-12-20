// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
// Runs the checker and the repair on the image fixtures in tests/fixtures/manifest.json.
#include "support.hpp"

#include "ntfs/repair.hpp"
#include "ntfs/report.hpp"

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <chrono>
#include <format>
#include <fstream>

using namespace ntfs;
namespace fs = std::filesystem;

namespace {

const fs::path fixtures = NTFSCHK_FIXTURES_DIR;

nlohmann::json manifest() {
    std::ifstream in(fixtures / "manifest.json");
    REQUIRE(in);
    return nlohmann::json::parse(in);
}

Bytes unpack(const std::string& file) {
    auto raw = test::read_file(fixtures / file);
    REQUIRE(raw.has_value());
    auto img = file.ends_with(".zst") ? test::zstd_decompress(*raw) : std::move(raw);
    REQUIRE(img.has_value());
    return std::move(*img);
}

std::string describe(const CheckResult& r) {
    std::string s;
    for (const auto& f : r.findings) {
        s += std::format("  {} rec={} {}\n", code_name(f.code), f.record ? std::to_string(*f.record) : "-", f.message);
    }
    return s;
}

} // namespace

TEST_CASE("fixture bases have the recorded checksum and check as recorded", "[fixtures]") {
    const auto m = manifest();
    REQUIRE_FALSE(m.at("bases").empty());
    for (const auto& b : m.at("bases")) {
        const auto name = b.at("name").get<std::string>();
        CAPTURE(name);
        const Bytes img = unpack(b.at("file").get<std::string>());
        CHECK(test::sha256_hex(img) == b.at("sha256").get<std::string>());
        MemoryDevice dev(img);
        auto r = check_volume(dev);
        REQUIRE(r.has_value());
        INFO(describe(*r));
        if (b.value("expect_clean", true)) {
            CHECK(r->count_at_least(Severity::minor) == 0);
        }
        for (const auto& code : b.value("expect_codes", nlohmann::json::array())) {
            const auto known = code_from_name(code.get<std::string>());
            CAPTURE(code.get<std::string>());
            REQUIRE(known.has_value());
            CHECK(r->count(*known) > 0);
        }
    }
}

TEST_CASE("damaged fixtures are found and repaired as recorded", "[fixtures][slow]") {
    const auto m = manifest();
    std::map<std::string, Bytes> bases;
    for (const auto& b : m.at("bases")) {
        bases[b.at("name").get<std::string>()] = unpack(b.at("file").get<std::string>());
    }
    for (const auto& c : m.at("cases")) {
        const auto name = c.at("name").get<std::string>();
        CAPTURE(name);
        Bytes img = bases.at(c.at("base").get<std::string>());
        const Bytes delta = unpack(c.at("delta").get<std::string>());
        REQUIRE(delta.size() == img.size());
        for (std::size_t i = 0; i < img.size(); ++i) {
            img[i] ^= delta[i];
        }
        REQUIRE(test::sha256_hex(img) == c.at("sha256").get<std::string>());
        const auto& e = c.at("expect");

        MemoryDevice dev(std::move(img));
        auto r = check_volume(dev);
        REQUIRE(r.has_value());
        INFO(describe(*r));
        for (const auto& code : e.at("codes")) {
            const auto known = code_from_name(code.get<std::string>());
            CAPTURE(code.get<std::string>());
            REQUIRE(known.has_value());
            CHECK(r->count(*known) > 0);
        }
        CHECK(exit_code_for_check(*r) == e.at("check_exit").get<int>());

        OverlayDevice ov(dev);
        RepairOptions opts;
        opts.discard_log = e.value("needs_discard_log", false);
        auto rep = repair_volume(ov, opts);
        REQUIRE(rep.has_value());
        CHECK(rep->clean == e.at("clean_after_repair").get<bool>());
        CHECK(exit_code_for_repair(*rep) == e.at("repair_exit").get<int>());
    }
}

TEST_CASE("a fixture file can be written into a folder that does not exist yet", "[fixtures]") {
    const auto dir = std::filesystem::temp_directory_path() /
                     std::format("ntfschk-write-{}", std::chrono::steady_clock::now().time_since_epoch().count());
    const auto p = dir / "bases" / "x.img.zst";
    const Bytes data(4, std::byte{1});
    CHECK(test::write_file(p, data).has_value());
    CHECK(std::filesystem::file_size(p) == 4);
    std::filesystem::remove_all(dir);
}
