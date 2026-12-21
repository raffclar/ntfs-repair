// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#include "expectations.hpp"
#include "support.hpp"

#include "ntfs/journal.hpp"
#include "ntfs/repair.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators_range.hpp>

#include <algorithm>
#include <filesystem>

using namespace ntfs;

namespace {

std::string describe(const CheckResult& r) {
    std::string s;
    for (const auto& f : r.findings) {
        s += std::format("  {} rec={} {}\n", code_name(f.code), f.record ? std::to_string(*f.record) : "-", f.message);
    }
    return s;
}

const Bytes& clean_image() {
    static const Bytes image = [] {
        auto dev = test::make_volume({}, 8ULL << 20, true, 300);
        REQUIRE(dev.has_value());
        return (*dev)->data();
    }();
    return image;
}

} // namespace

TEST_CASE("every kind of damage is found, repaired and undone", "[corruption][slow]") {
    const auto& kind = GENERATE(from_range(test::corruption_kinds()));
    CAPTURE(kind.name);
    const auto* exp = test::find_expectation(kind.name);
    REQUIRE(exp != nullptr);

    MemoryDevice dev(clean_image());
    REQUIRE(test::corrupt(dev, kind.name).has_value());
    const Bytes damaged = dev.data();
    REQUIRE(damaged != clean_image());

    auto before = check_volume(dev);
    REQUIRE(before.has_value());
    INFO("before:\n" << describe(*before));
    for (auto name : exp->codes) {
        if (!name.empty()) {
            CAPTURE(name);
            const auto code = code_from_name(name);
            REQUIRE(code.has_value());
            CHECK(before->count(*code) > 0);
        }
    }
    CHECK(exit_code_for_check(*before) == exp->check_exit);

    // The repair uses an overlay. The device must not change before the commit.
    OverlayDevice overlay(dev);
    RepairOptions opts;
    opts.discard_log = exp->needs_discard_log;
    auto rep = repair_volume(overlay, opts);
    REQUIRE(rep.has_value());
    INFO("after:\n" << describe(rep->after));
    for (const auto& a : rep->actions) {
        UNSCOPED_INFO("action: " << a);
    }
    CHECK(dev.data() == damaged);
    // A repair that deletes a file record must say so, whatever the repair puts in that record later.
    const auto deleted = std::ranges::count_if(
        rep->actions, [](const std::string& a) { return a.starts_with("Deleted corrupt file record segment"); });
    CHECK(rep->data_loss.records_lost >= static_cast<u64>(deleted));
    CHECK(rep->clean == exp->clean_after_repair);
    CHECK(exit_code_for_repair(*rep) == exp->repair_exit);

    // A new check of the repaired bytes must agree with the repair.
    auto again = check_volume(overlay);
    REQUIRE(again.has_value());
    CHECK(again->count_at_least(Severity::minor) == rep->after.count_at_least(Severity::minor));
    if (exp->clean_after_repair) {
        CHECK(again->count_at_least(Severity::minor) == 0);
        // The files that the damage did not touch must stay.
        CHECK(test::find_path(overlay, "/docs/big.bin").has_value());
        const bool leaf = test::find_path(overlay, "/deep/a/b/c/d/e/f/g/leaf.txt").has_value();
        const bool recovered = test::find_path(overlay, "/found.000").has_value();
        CHECK((leaf || recovered));
    }

    // Commit with an undo file, then undo. The bytes must be the same as the damaged image.
    auto changes = overlay.changes();
    REQUIRE(changes.has_value());
    if (changes->empty()) {
        // Nothing to write (for example the dirty flag, which the repair keeps).
        CHECK(exp->repair_exit == exit_code::clean);
        return;
    }
    const auto undo = test::temp_path(std::format("{}.undo", kind.name));
    std::filesystem::remove(undo);
    REQUIRE(commit_changes(dev, *changes, undo, 1).has_value());
    if (exp->clean_after_repair) {
        auto committed = check_volume(dev);
        REQUIRE(committed.has_value());
        CHECK(committed->count_at_least(Severity::minor) == 0);
    }
    REQUIRE(apply_undo(dev, undo, false).has_value());
    CHECK(dev.data() == damaged);
    std::filesystem::remove(undo);
}

TEST_CASE("a second repair of a repaired volume changes nothing", "[corruption]") {
    MemoryDevice dev(clean_image());
    REQUIRE(test::corrupt(dev, "ntfs3-damage").has_value());
    OverlayDevice first(dev);
    REQUIRE(repair_volume(first, {}).has_value());
    auto changed = first.changes();
    REQUIRE(changed.has_value());
    const auto undo = test::temp_path("second-repair.undo");
    std::filesystem::remove(undo);
    REQUIRE(commit_changes(dev, *changed, undo, 0).has_value());
    std::filesystem::remove(undo);
    OverlayDevice second(dev);
    auto rep = repair_volume(second, {});
    REQUIRE(rep.has_value());
    CHECK(rep->actions.empty());
    CHECK(second.changes()->empty());
}

TEST_CASE("an unclean log blocks the repair unless the user discards it", "[corruption]") {
    MemoryDevice dev(clean_image());
    REQUIRE(test::corrupt(dev, "logfile-unclean").has_value());
    OverlayDevice ov(dev);
    CHECK_FALSE(repair_volume(ov, {}).has_value());
    CHECK(ov.changes()->empty());
}
