// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
// Makes, damages, packs and unpacks the NTFS image fixtures in tests/fixtures.
#include "expectations.hpp"
#include "support.hpp"

#include "ntfs/attrs.hpp"
#include "ntfs/fixup.hpp"

#include <CLI/CLI.hpp>
#include <nlohmann/json.hpp>

#include <fstream>
#include <map>
#include <print>

namespace {

using namespace ntfs;
using namespace ntfs::test;
namespace fs = std::filesystem;

int die(const Error& e) {
    std::println(stderr, "error: {}", e.message);
    return 1;
}

struct BaseSpec {
    std::string_view name;
    std::string_view description;
    FormatOptions opts;
    u64 size;
    bool fill;
    unsigned many;
};

std::vector<BaseSpec> base_specs() {
    FormatOptions k4;
    FormatOptions k512;
    k512.cluster_size = 512;
    FormatOptions k64;
    k64.cluster_size = 65536;
    FormatOptions n4;
    n4.sector_size = 4096;
    n4.record_size = 4096;
    return {
        {"fmt-4k-tree", "ntfs-repair formatter, 4 KiB clusters, the test tree", k4, 8ULL << 20, true, 300},
        {"fmt-512-tree", "ntfs-repair formatter, 512-byte clusters, the test tree", k512, 6ULL << 20, true, 120},
        {"fmt-64k-tree", "ntfs-repair formatter, 64 KiB clusters, the test tree", k64, 32ULL << 20, true, 120},
        {"fmt-4kn-tree", "ntfs-repair formatter, 4 KiB sectors and 4 KiB records, the test tree", n4, 8ULL << 20, true,
         120},
    };
}

Result<Bytes> unpack(const fs::path& p) {
    auto data = read_file(p);
    if (!data) {
        return data;
    }
    return p.extension() == ".zst" ? zstd_decompress(*data) : data;
}

Bytes xor_bytes(ByteSpan a, ByteSpan b) {
    Bytes out(a.size());
    for (std::size_t i = 0; i < a.size(); ++i) {
        out[i] = a[i] ^ (i < b.size() ? b[i] : std::byte{0});
    }
    return out;
}

nlohmann::json expectation_json(const Expectation& e) {
    nlohmann::json codes = nlohmann::json::array();
    for (auto c : e.codes) {
        if (!c.empty()) {
            codes.push_back(c);
        }
    }
    return {{"codes", codes},
            {"check_exit", e.check_exit},
            {"repair_exit", e.repair_exit},
            {"clean_after_repair", e.clean_after_repair},
            {"needs_discard_log", e.needs_discard_log}};
}

// Makes and packs all formatter bases. Damages each base that the manifest selects with each kind
// of damage, and writes the manifest. Bases from other tools (mkntfs, Windows) do not change.
int regenerate(const fs::path& dir) {
    fs::create_directories(dir / "bases");
    fs::create_directories(dir / "cases");
    nlohmann::json manifest;
    if (std::ifstream in(dir / "manifest.json"); in) {
        manifest = nlohmann::json::parse(in);
    }
    nlohmann::json bases = nlohmann::json::array();
    const auto old_bases =
        manifest.is_object() ? manifest.value("bases", nlohmann::json::array()) : nlohmann::json::array();
    for (const auto& b : old_bases) {
        if (b.value("origin", "") != "ntfs-repair formatter") {
            bases.push_back(b);
        }
    }
    for (const auto& spec : base_specs()) {
        auto dev = make_volume(spec.opts, spec.size, spec.fill, spec.many);
        if (!dev) {
            return die(dev.error());
        }
        const auto& img = (*dev)->data();
        const auto file = std::format("bases/{}.img.zst", spec.name);
        if (auto s = write_file(dir / file, zstd_compress(img)); !s) {
            return die(s.error());
        }
        bases.push_back({{"name", spec.name},
                         {"file", file},
                         {"origin", "ntfs-repair formatter"},
                         {"description", spec.description},
                         {"size", img.size()},
                         {"sha256", sha256_hex(img)},
                         {"damage_cases", spec.name == std::string_view("fmt-4k-tree")}});
    }
    std::sort(bases.begin(), bases.end(), [](const nlohmann::json& a, const nlohmann::json& b) {
        return a.at("name").get<std::string>() < b.at("name").get<std::string>();
    });
    nlohmann::json cases = nlohmann::json::array();
    for (const auto& b : bases) {
        if (!b.value("damage_cases", false)) {
            continue;
        }
        auto img = unpack(dir / b.at("file").get<std::string>());
        if (!img) {
            return die(img.error());
        }
        for (const auto& kind : corruption_kinds()) {
            const auto* exp = find_expectation(kind.name);
            if (exp == nullptr) {
                std::println(stderr, "error: no expectation for {}", kind.name);
                return 1;
            }
            MemoryDevice dev(*img);
            if (auto s = corrupt(dev, kind.name); !s) {
                std::println(stderr, "error: {} on {}: {}", kind.name, b.at("name").get<std::string>(),
                             s.error().message);
                return 1;
            }
            const std::string name = std::format("{}--{}", b.at("name").get<std::string>(), kind.name);
            const auto file = std::format("cases/{}.xor.zst", name);
            if (auto s = write_file(dir / file, zstd_compress(xor_bytes(*img, dev.data()))); !s) {
                return die(s.error());
            }
            cases.push_back({{"name", name},
                             {"base", b.at("name")},
                             {"kind", kind.name},
                             {"description", kind.description},
                             {"delta", file},
                             {"sha256", sha256_hex(dev.data())},
                             {"expect", expectation_json(*exp)}});
        }
    }
    manifest["format"] = 1;
    manifest["note"] = "Generated by 'ntfs-fixture regenerate'. Bases from mkntfs or Windows are kept; see README.md.";
    manifest["bases"] = bases;
    manifest["cases"] = cases;
    std::ofstream(dir / "manifest.json") << manifest.dump(2) << '\n';
    std::println("{} bases, {} cases", bases.size(), cases.size());
    return 0;
}

Result<Bytes> materialize(const fs::path& dir, std::string_view name) {
    std::ifstream in(dir / "manifest.json");
    if (!in) {
        return fail(Errc::io, "cannot open manifest.json");
    }
    const auto m = nlohmann::json::parse(in);
    // Unpacks a base and checks it against its SHA-256 in the manifest.
    auto base_image = [&](std::string_view base) -> std::optional<Result<Bytes>> {
        for (const auto& b : m.at("bases")) {
            if (b.at("name").get<std::string>() != base) {
                continue;
            }
            auto img = unpack(dir / b.at("file").get<std::string>());
            if (img && sha256_hex(*img) != b.at("sha256").get<std::string>()) {
                return failf(Errc::verification_failed, "the base {} does not match its SHA-256", base);
            }
            return img;
        }
        return std::nullopt;
    };
    if (auto img = base_image(name); img) {
        return std::move(*img);
    }
    for (const auto& c : m.at("cases")) {
        if (c.at("name").get<std::string>() != name) {
            continue;
        }
        auto found = base_image(c.at("base").get<std::string>());
        if (!found) {
            return failf(Errc::invalid_argument, "the case {} names a base that is not in the manifest", name);
        }
        auto img = std::move(*found);
        auto delta = unpack(dir / c.at("delta").get<std::string>());
        if (!img || !delta) {
            return fail(Errc::io, "cannot read the base or the delta");
        }
        Bytes out = xor_bytes(*img, *delta);
        if (sha256_hex(out) != c.at("sha256").get<std::string>()) {
            return fail(Errc::verification_failed, "the materialized image does not match its SHA-256");
        }
        return out;
    }
    return failf(Errc::invalid_argument, "no base or case called {}", name);
}

// Real records, index blocks and runlists are much better fuzzer seeds than random bytes.
// Random bytes almost never pass the update sequence check.
int write_seeds(const fs::path& out) {
    auto dev = make_volume({}, 4ULL << 20, true, 40);
    if (!dev) {
        return die(dev.error());
    }
    auto vol = Volume::open(**dev);
    if (!vol) {
        return die(vol.error());
    }
    for (const char* d : {"fuzz_record", "fuzz_index", "fuzz_runlist", "fuzz_volume"}) {
        fs::create_directories(out / d);
    }
    unsigned blocks = 0;
    for (u64 n = 0; n < (*vol)->mft_record_count(); ++n) {
        auto raw = (*vol)->read_record_raw(n);
        auto rec = (*vol)->read_record(n);
        if (!raw || !rec || !rec->record.in_use()) {
            continue;
        }
        (void)write_file(out / "fuzz_record" / std::format("record-{}", n), *raw);
        for (const auto& a : rec->record.attrs) {
            if (!a.resident && !a.runs.empty()) {
                (void)write_file(out / "fuzz_runlist" / std::format("runs-{}-{:x}", n, static_cast<u32>(a.type)),
                                 encode_runlist(a.runs));
            }
            if (a.type == AttrType::index_root) {
                (void)write_file(out / "fuzz_index" / std::format("root-{}", n), a.value);
            }
            if (a.type == AttrType::index_allocation && blocks < 16) {
                auto block = (*vol)->read_runs(a.runs, 0, (*vol)->boot().index_block_size);
                if (block && apply_fixups(*block)) {
                    (void)write_file(out / "fuzz_index" / std::format("block-{}", n), *block);
                    ++blocks;
                }
            }
        }
    }
    // For the volume fuzzer, an empty input has no patches: it is the clean volume.
    (void)write_file(out / "fuzz_volume" / "empty", {});
    std::println("seeds written to {}", out.string());
    return 0;
}

// Prints one line for each file that has an $ATTRIBUTE_LIST: the record number, the number of
// runs of its unnamed $DATA, and its names. The names come from the base record and from its
// extension records. The chkdsk oracle uses this to prove that a volume has such files.
int print_attribute_lists(const std::string& in) {
    auto img = unpack(in);
    if (!img) {
        return die(img.error());
    }
    MemoryDevice dev(std::move(*img));
    auto vol = Volume::open(dev);
    if (!vol) {
        return die(vol.error());
    }
    struct Seen {
        bool list = false;
        std::size_t runs = 0;
        std::vector<std::string> names;
    };
    std::map<u64, Seen> files;
    for (u64 n = 0; n < (*vol)->mft_record_count(); ++n) {
        auto rec = (*vol)->read_record(n);
        if (!rec || !rec->record.in_use()) {
            continue;
        }
        auto& f = files[rec->record.base.raw == 0 ? n : rec->record.base.record()];
        for (const auto& a : rec->record.attrs) {
            if (a.type == AttrType::attribute_list) {
                f.list = true;
            } else if (a.type == AttrType::data && a.name.empty() && !a.resident) {
                f.runs += a.runs.size();
            } else if (a.type == AttrType::file_name) {
                if (auto fn = FileNameAttr::parse(a.value); fn && !fn->is_dos_only()) {
                    f.names.push_back(to_utf8(fn->name));
                }
            }
        }
    }
    for (const auto& [n, f] : files) {
        if (f.list) {
            std::string names;
            for (const auto& nm : f.names) {
                names += names.empty() ? nm : "|" + nm;
            }
            std::println("{} runs={} names={} {}", n, f.runs, f.names.size(), names);
        }
    }
    return 0;
}

} // namespace

int main(int argc, char** argv) {
    CLI::App app{"ntfs-fixture: make and use the NTFS image fixtures of ntfs-repair"};
    app.require_subcommand(1);
    std::string in;
    std::string out;
    std::string kind;
    std::string dir;
    std::string name;
    std::string base;

    auto* kinds = app.add_subcommand("kinds", "List the kinds of damage");
    auto* mb = app.add_subcommand("make-base", "Write one formatter base image");
    mb->add_option("name", base)->required();
    mb->add_option("out", out)->required();
    unsigned many = 300;
    auto* pop = app.add_subcommand("populate", "Add the test tree to an image (for example one made by mkntfs)");
    pop->add_option("in", in)->required();
    pop->add_option("out", out)->required();
    pop->add_option("--many", many, "Number of files in /many")->capture_default_str();
    std::string origin;
    std::string description;
    bool expect_clean = true;
    bool damage_cases = false;
    auto* add = app.add_subcommand("add-base", "Pack an image made by another tool and add it to the manifest");
    add->add_option("dir", dir)->required();
    add->add_option("name", name)->required();
    add->add_option("in", in)->required();
    add->add_option("--origin", origin, "The tool that made the image, for example \"mkntfs 2022.10.3\"")->required();
    add->add_option("--description", description)->required();
    add->add_flag("!--not-clean", expect_clean, "The checker must report problems on this base");
    add->add_flag("--damage-cases", damage_cases, "Also make one damaged case for each kind of damage");
    auto* cor = app.add_subcommand("corrupt", "Apply one kind of damage to an image");
    cor->add_option("in", in)->required();
    cor->add_option("out", out)->required();
    cor->add_option("kind", kind)->required();
    auto* pack = app.add_subcommand("pack", "Compress an image with zstd");
    pack->add_option("in", in)->required();
    pack->add_option("out", out)->required();
    auto* unp = app.add_subcommand("unpack", "Decompress a zstd image");
    unp->add_option("in", in)->required();
    unp->add_option("out", out)->required();
    auto* mat = app.add_subcommand("materialize", "Write a base or damaged case from the manifest as a raw image");
    mat->add_option("dir", dir)->required();
    mat->add_option("name", name)->required();
    mat->add_option("out", out)->required();
    auto* regen = app.add_subcommand("regenerate", "Rebuild the formatter bases, the damaged cases and the manifest");
    regen->add_option("dir", dir)->required();
    auto* vhd = app.add_subcommand("to-vhd", "Wrap a volume image in a fixed VHD for Windows");
    vhd->add_option("in", in)->required();
    vhd->add_option("out", out)->required();
    auto* unvhd = app.add_subcommand("from-vhd", "Take the NTFS volume out of a fixed VHD");
    unvhd->add_option("in", in)->required();
    unvhd->add_option("out", out)->required();
    auto* mbr = app.add_subcommand("wrap-mbr", "Put a raw volume image in an MBR disk image, at 1 MiB");
    mbr->add_option("in", in)->required();
    mbr->add_option("out", out)->required();
    auto* seeds = app.add_subcommand("fuzz-seeds", "Write seed inputs for the fuzzers from a filled volume");
    seeds->add_option("out", out)->required();
    auto* alists = app.add_subcommand("attr-lists", "List the files that have an $ATTRIBUTE_LIST in a volume image");
    alists->add_option("in", in)->required();
    auto* list = app.add_subcommand("list", "List the bases and cases in the manifest");
    list->add_option("dir", dir)->required();

    CLI11_PARSE(app, argc, argv);

    auto save = [&](const Result<Bytes>& b) {
        if (!b) {
            return die(b.error());
        }
        if (auto s = write_file(out, *b); !s) {
            return die(s.error());
        }
        return 0;
    };
    if (kinds->parsed()) {
        for (const auto& k : corruption_kinds()) {
            std::println("{:<24} {}", k.name, k.description);
        }
        return 0;
    }
    if (alists->parsed()) {
        return print_attribute_lists(in);
    }
    if (mb->parsed()) {
        for (const auto& s : base_specs()) {
            if (s.name == base) {
                auto dev = make_volume(s.opts, s.size, s.fill, s.many);
                return dev ? save((*dev)->data()) : die(dev.error());
            }
        }
        std::println(stderr, "error: unknown base {}", base);
        return 1;
    }
    if (pop->parsed() || cor->parsed()) {
        auto img = unpack(in);
        if (!img) {
            return die(img.error());
        }
        MemoryDevice dev(std::move(*img));
        auto s = pop->parsed() ? populate(dev, many) : corrupt(dev, kind);
        return s ? save(dev.data()) : die(s.error());
    }
    if (add->parsed()) {
        auto img = unpack(in);
        if (!img) {
            return die(img.error());
        }
        const fs::path root(dir);
        nlohmann::json m;
        if (std::ifstream f(root / "manifest.json"); f) {
            m = nlohmann::json::parse(f);
        }
        const auto file = std::format("bases/{}.img.zst", name);
        if (auto s = write_file(root / file, zstd_compress(*img)); !s) {
            return die(s.error());
        }
        auto& bases = m["bases"];
        for (auto it = bases.begin(); it != bases.end(); ++it) {
            if ((*it).at("name") == name) {
                bases.erase(it);
                break;
            }
        }
        bases.push_back({{"name", name},
                         {"file", file},
                         {"origin", origin},
                         {"description", description},
                         {"size", img->size()},
                         {"sha256", sha256_hex(*img)},
                         {"expect_clean", expect_clean},
                         {"damage_cases", damage_cases}});
        std::ofstream(root / "manifest.json") << m.dump(2) << '\n';
        std::println("added {} ({} bytes packed); run 'regenerate' to make its damaged cases", name,
                     fs::file_size(root / file));
        return 0;
    }
    if (pack->parsed()) {
        auto img = read_file(in);
        return img ? save(zstd_compress(*img)) : die(img.error());
    }
    if (unp->parsed()) {
        return save(unpack(in));
    }
    if (mat->parsed()) {
        return save(materialize(dir, name));
    }
    if (regen->parsed()) {
        return regenerate(dir);
    }
    if (vhd->parsed()) {
        auto img = unpack(in);
        return img ? save(to_vhd(*img)) : die(img.error());
    }
    if (unvhd->parsed()) {
        auto img = read_file(in);
        return img ? save(from_vhd(*img)) : die(img.error());
    }
    if (mbr->parsed()) {
        auto img = read_file(in);
        if (!img) {
            return die(img.error());
        }
        // One partition of type 0x07 (NTFS) that starts at sector 2048 and holds the whole volume.
        constexpr std::size_t start = 2048 * 512;
        Bytes disk(start + img->size() + start);
        put<u8>(disk, 0x1BE + 4, 0x07);
        put<u32>(disk, 0x1BE + 8, 2048);
        put<u32>(disk, 0x1BE + 12, static_cast<u32>(img->size() / 512));
        put<u16>(disk, 510, 0xAA55);
        std::ranges::copy(*img, disk.begin() + start);
        return save(disk);
    }
    if (seeds->parsed()) {
        return write_seeds(out);
    }
    if (list->parsed()) {
        std::ifstream f(fs::path(dir) / "manifest.json");
        const auto m = nlohmann::json::parse(f);
        for (const auto& b : m.at("bases")) {
            std::println("base  {}", b.at("name").get<std::string>());
        }
        for (const auto& c : m.at("cases")) {
            std::println("case  {}", c.at("name").get<std::string>());
        }
        return 0;
    }
    return 1;
}
