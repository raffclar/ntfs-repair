// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#include "support.hpp"

#include "ntfs/attrs.hpp"
#include "ntfs/index.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <algorithm>
#include <random>

using namespace ntfs;

namespace {
IndexEntry name_entry(u64 rec, std::u16string name) {
    FileNameAttr fn;
    fn.parent = FileRef(5, 5);
    fn.name = std::move(name);
    return make_file_name_entry(FileRef(rec, 1), fn.serialize());
}
} // namespace

TEST_CASE("built indexes are balanced and in order", "[index]") {
    const auto count = GENERATE(0U, 1U, 7U, 60U, 600U, 6000U);
    auto dev = test::make_volume({}, 32ULL << 20, false);
    REQUIRE(dev.has_value());
    auto w = VolumeWriter::open(**dev);
    REQUIRE(w.has_value());
    const Collator coll(Collation::file_name, &(*w)->upcase());
    std::vector<IndexEntry> entries;
    std::mt19937 rng(count);
    for (unsigned i = 0; i < count; ++i) {
        entries.push_back(name_entry(1000 + i, from_utf8(std::format("{:08x}-{}", rng(), i))));
    }
    std::ranges::sort(entries, [&](const auto& a, const auto& b) { return coll.compare(a.key, b.key) < 0; });
    IndexRootHeader h;
    h.block_size = 4096;
    h.clusters_per_block = 1;
    REQUIRE((*w)->rebuild_index(sysfile::extend, u"$I30", h, entries).has_value());
    REQUIRE((*w)->flush().has_value());
    auto rec = (*w)->load(sysfile::extend);
    REQUIRE(rec.has_value());
    auto walk = walk_index((*w)->volume(), *rec, u"$I30");
    CHECK(walk.structure_ok);
    CHECK(walk.findings.empty());
    REQUIRE(walk.entries.size() == entries.size());
    for (std::size_t i = 0; i < entries.size(); ++i) {
        CHECK(walk.entries[i].key == entries[i].key);
    }
    if (count >= 600) {
        CHECK(walk.blocks > 1);
    }
}

TEST_CASE("the index parser rejects damaged nodes", "[index]") {
    IndexBuildParams p;
    p.max_root_value_size = 4096;
    const std::vector<IndexEntry> entries{name_entry(30, u"a"), name_entry(31, u"b")};
    auto built = build_index(p, entries);
    REQUIRE(built.has_value());
    std::vector<std::string> problems;
    auto root = parse_index_root(built->root_value, problems);
    REQUIRE(root.has_value());
    CHECK(root->node.entries.size() == 3);

    Bytes bad = built->root_value;
    put<u16>(bad, 0x20 + 8, 0x3000); // the first entry goes past the end of the node
    CHECK_FALSE(parse_index_root(bad, problems).has_value());
    bad = built->root_value;
    put<u16>(bad, 0x20 + 0x0C, index_entry_flags::has_subnode); // a down pointer in a leaf
    CHECK_FALSE(parse_index_root(bad, problems).has_value());
    bad = built->root_value;
    put<u32>(bad, 8, 1000); // the block size is not a power of two
    CHECK_FALSE(parse_index_root(bad, problems).has_value());
}

TEST_CASE("view index collations", "[index]") {
    const Collator ul(Collation::ntofs_ulong, nullptr);
    Bytes a(4);
    Bytes b(4);
    put<u32>(a, 0, 0x100);
    put<u32>(b, 0, 0x2);
    CHECK(ul.compare(a, b) > 0);
    const Collator sh(Collation::ntofs_security_hash, nullptr);
    Bytes x(8);
    Bytes y(8);
    put<u32>(x, 0, 5);
    put<u32>(x, 4, 9);
    put<u32>(y, 0, 5);
    put<u32>(y, 4, 10);
    CHECK(sh.compare(x, y) < 0);
}
