// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#include "ntfs/checker.hpp"
#include "ntfs/journal.hpp"
#include "ntfs/partition.hpp"
#include "ntfs/repair.hpp"
#include "ntfs/report.hpp"
#include "ntfs/version.hpp"

#include <CLI/CLI.hpp>

#include <chrono>
#include <cstdio>
#include <fstream>
#include <mutex>
#include <print>

#include <iostream>

#ifdef _WIN32
#include <io.h>
#define NTFSCHK_ISATTY _isatty
#define NTFSCHK_FILENO _fileno
#else
#include <unistd.h>
#ifdef __linux__
#include <linux/magic.h>
#include <sys/vfs.h>
#endif
#define NTFSCHK_ISATTY isatty
#define NTFSCHK_FILENO fileno
#endif

namespace {

using namespace ntfs;

struct TargetOptions {
    std::string path;
    std::optional<unsigned> partition;
    std::optional<u64> offset;
    bool no_lock = false;
};

struct OutputOptions {
    bool json = false;
    std::string report_file;
    bool verbose = false;
    bool quiet = false;
    bool progress = true;
};

struct Opened {
    std::unique_ptr<FileDevice> file;
    std::unique_ptr<SubDevice> sub;
    Device* dev = nullptr;
};

bool is_tty(std::FILE* f) {
    return NTFSCHK_ISATTY(NTFSCHK_FILENO(f)) != 0;
}

Result<Opened> open_target(const TargetOptions& t, OpenMode mode, bool quiet) {
    Opened o;
    auto f = FileDevice::open(t.path, mode, t.no_lock ? ImageLock::optional : ImageLock::required);
    if (!f) {
        return std::unexpected(f.error());
    }
    o.file = std::move(*f);
    o.dev = o.file.get();
    if (t.offset) {
        if (*t.offset >= o.file->size()) {
            return fail(Errc::invalid_argument, "--offset is beyond the end of the device");
        }
        o.sub = std::make_unique<SubDevice>(*o.file, *t.offset, o.file->size() - *t.offset);
        o.dev = o.sub.get();
        return o;
    }
    auto parts = list_partitions(*o.file);
    if (!parts) {
        return std::unexpected(parts.error());
    }
    if (parts->empty()) {
        return o;
    }
    const PartitionInfo* pick = nullptr;
    if (t.partition) {
        for (const auto& p : *parts) {
            if (p.index == *t.partition) {
                pick = &p;
            }
        }
        if (pick == nullptr) {
            return failf(Errc::invalid_argument, "partition {} does not exist (see 'ntfs-chkdsk partitions')",
                         *t.partition);
        }
    } else {
        std::vector<const PartitionInfo*> ntfs_parts;
        for (const auto& p : *parts) {
            if (p.has_ntfs_signature) {
                ntfs_parts.push_back(&p);
            }
        }
        if (ntfs_parts.size() != 1) {
            return fail(Errc::invalid_argument,
                        "the target holds a partition table; choose a partition with --partition N (see "
                        "'ntfs-chkdsk partitions')");
        }
        pick = ntfs_parts.front();
        if (!quiet) {
            std::println(stderr, "Using {} partition {} at offset {}.", pick->scheme, pick->index, pick->offset);
        }
    }
    o.sub = std::make_unique<SubDevice>(*o.file, pick->offset, pick->size);
    o.dev = o.sub.get();
    return o;
}

class Progress {
public:
    explicit Progress(bool on) : on_(on && is_tty(stderr)) {}
    ~Progress() { done(); }
    Progress(const Progress&) = delete;
    Progress& operator=(const Progress&) = delete;
    Progress(Progress&&) = delete;
    Progress& operator=(Progress&&) = delete;

    std::function<void(Stage, u64, u64)> callback() {
        if (!on_) {
            return {};
        }
        return [this](Stage s, u64 d, u64 t) {
            std::scoped_lock lock(mutex_);
            const auto now = std::chrono::steady_clock::now();
            if (now - last_ < std::chrono::milliseconds(100) && d != t) {
                return;
            }
            last_ = now;
            const auto pct = t == 0 ? 100U : static_cast<unsigned>(d * 100 / t);
            std::print(stderr, "\r{}: {:3}% ", stage_name(s), pct);
            shown_ = true;
        };
    }
    void done() {
        if (shown_) {
            std::print(stderr, "\r{:80}\r", "");
            shown_ = false;
        }
    }

private:
    bool on_;
    bool shown_ = false;
    std::mutex mutex_;
    std::chrono::steady_clock::time_point last_{};
};

int emit(ReportInput in, const OutputOptions& out) {
    if (!out.report_file.empty()) {
        std::ofstream f(out.report_file);
        f << render_json(in).dump(2) << '\n';
        f.close();
        if (!f) {
            // A script that asked for the report must not see success without it.
            std::println(stderr, "error: cannot write the report file {}", out.report_file);
            in.exit_code = std::max(in.exit_code, exit_code::errors);
        }
    }
    if (out.json) {
        std::println("{}", render_json(in).dump(2));
    } else if (!out.quiet) {
        std::print("{}", render_text(in));
    }
    return in.exit_code;
}

int fail_with(const Error& e, int code = exit_code::errors) {
    std::println(stderr, "error: {}", e.message);
    return code;
}

int cmd_check(const TargetOptions& t, const OutputOptions& out, const CheckOptions& base) {
    auto o = open_target(t, OpenMode::read_only, out.quiet || out.json);
    if (!o) {
        return fail_with(o.error());
    }
    std::string where;
    if (is_mounted(t.path, &where) && !out.quiet) {
        std::println(stderr, "warning: {} is mounted at {}; the results can be inconsistent while it changes.", t.path,
                     where);
    }
    Progress progress(out.progress && !out.quiet && !out.json);
    CheckOptions opts = base;
    opts.progress = progress.callback();
    auto r = check_volume(*o->dev, opts);
    progress.done();
    if (!r) {
        return fail_with(r.error());
    }
    ReportInput in;
    in.target = t.path;
    in.mode = Mode::check;
    in.check = &*r;
    in.verbose = out.verbose;
    in.exit_code = exit_code_for_check(*r);
    return emit(in, out);
}

std::string default_undo_path() {
    const auto now = std::chrono::system_clock::now();
    return std::format("ntfs-chkdsk-undo-{:%Y%m%d-%H%M%S}.bin", std::chrono::floor<std::chrono::seconds>(now));
}

bool confirm(const std::string& question) {
    if (!is_tty(stdin)) {
        return false;
    }
    std::print(stderr, "{} [y/N] ", question);
    std::string answer;
    std::getline(std::cin, answer);
    return answer == "y" || answer == "Y" || answer == "yes";
}

struct RepairCliOptions {
    bool dry_run = false;
    bool yes = false;
    bool discard_log = false;
    bool force = false;
    bool allow_data_loss = false;
    bool not_hibernated = false;
    std::string undo_file;
};

int cmd_repair(const TargetOptions& t, const OutputOptions& out, const CheckOptions& base, RepairCliOptions ro) {
    std::string where;
    if (!ro.dry_run && is_mounted(t.path, &where)) {
        std::println(stderr, "error: {} is mounted at {}. Unmount it before a repair.", t.path, where);
        return exit_code::errors;
    }
    if (!ro.dry_run && !ro.yes && !is_tty(stdin)) {
        std::println(stderr, "error: repair needs --yes when no terminal can confirm the changes");
        return exit_code::usage;
    }
    auto o = open_target(t, ro.dry_run ? OpenMode::read_only : OpenMode::read_write, out.quiet || out.json);
    if (!o) {
        return fail_with(o.error());
    }
    OverlayDevice overlay(*o->dev);
    Progress progress(out.progress && !out.quiet && !out.json);
    RepairOptions opts;
    opts.check = base;
    opts.check.progress = progress.callback();
    opts.discard_log = ro.discard_log;
    opts.assume_not_hibernated = ro.not_hibernated;
    auto r = repair_volume(overlay, opts);
    progress.done();
    if (!r) {
        return fail_with(r.error());
    }
    auto changes = overlay.changes();
    if (!changes) {
        return fail_with(changes.error());
    }
    std::size_t bytes = 0;
    for (const auto& c : *changes) {
        bytes += c.data.size();
    }
    ReportInput in;
    in.target = t.path;
    in.check = &r->before;
    in.repair = &*r;
    in.changed_bytes = bytes;
    in.verbose = out.verbose;
    if (ro.dry_run || changes->empty()) {
        in.mode = ro.dry_run ? Mode::dry_run : Mode::repair;
        in.exit_code = changes->empty() ? exit_code_for_repair(*r) : exit_code_for_check(r->before);
        return emit(in, out);
    }
    in.mode = Mode::repair;
    if (auto worse = repair_regressions(*r); !worse.empty() && !ro.force) {
        std::println(stderr, "error: the volume would be worse after the repair, so nothing was written:");
        for (const auto& w : worse) {
            std::println(stderr, "  {}", w);
        }
        std::println(stderr, "Use --force to write it anyway.");
        in.exit_code = exit_code::errors;
        return emit(in, out);
    }
    if (r->data_loss.any() && !ro.allow_data_loss) {
        std::println(stderr,
                     "error: this repair {}. Nothing was written. Copy the volume first, then use --allow-data-loss "
                     "to write it.",
                     describe(r->data_loss));
        in.exit_code = exit_code::errors;
        return emit(in, out);
    }
    const u64 after_bad = r->after.count_at_least(Severity::minor);
    if (ro.undo_file.empty()) {
        ro.undo_file = default_undo_path();
    }
#ifdef __linux__
    // An undo file in memory (tmpfs or ramfs) is lost at a power failure or a restart. Warn before
    // the confirmation, so that the user can stop and choose another place.
    if (struct statfs sf{}; ::statfs(std::filesystem::absolute(ro.undo_file).parent_path().c_str(), &sf) == 0 &&
                            (sf.f_type == TMPFS_MAGIC || sf.f_type == RAMFS_MAGIC)) {
        std::println(stderr,
                     "warning: the undo file {} is in memory (tmpfs or ramfs). A restart loses it. Use --undo-file "
                     "to put it on a disk.",
                     ro.undo_file);
    }
#endif
    if (!ro.yes &&
        !confirm(std::format("Write {} changed bytes to {}? The undo file will be {}.", bytes, t.path, ro.undo_file))) {
        std::println(stderr, "Nothing was written (use --yes to skip this question).");
        in.exit_code = exit_code_for_check(r->before);
        return emit(in, out);
    }
    // The confirmation can wait for a long time. Look for a mount again just before the write.
    if (is_mounted(t.path, &where)) {
        std::println(stderr, "error: {} was mounted at {} during the repair. Nothing was written.", t.path, where);
        in.exit_code = exit_code::errors;
        return emit(in, out);
    }
    if (auto s = commit_changes(*o->dev, *changes, ro.undo_file, r->before.volume.serial); !s) {
        return fail_with(s.error());
    }
    in.committed = true;
    in.undo_file = ro.undo_file;
    in.exit_code = exit_code_for_repair(*r);
    auto verify = check_volume(*o->dev, base);
    if (!verify || !verify->completed) {
        std::println(stderr, "error: the check after the write did not complete{}. Consider 'undo'.",
                     verify ? "" : std::format(" ({})", verify.error().message));
        in.exit_code = exit_code::errors;
    } else if (auto extra = new_problems(r->after, *verify);
               verify->count_at_least(Severity::minor) > after_bad || !extra.empty()) {
        std::println(stderr,
                     "error: the check after the write found {} problems, but the repair expected {}. Consider "
                     "'undo'.",
                     verify->count_at_least(Severity::minor), after_bad);
        for (const auto& e : extra) {
            std::println(stderr, "  {}", e);
        }
        in.exit_code = exit_code::errors;
    }
    return emit(in, out);
}

int cmd_undo(const TargetOptions& t, const std::string& undo_file, bool force, bool reapply, bool yes) {
    if (!yes && !is_tty(stdin)) {
        std::println(stderr, "error: undo needs --yes when no terminal can confirm the changes");
        return exit_code::usage;
    }
    auto info = read_undo_info(undo_file);
    if (!info) {
        return fail_with(info.error());
    }
    std::string where;
    if (is_mounted(t.path, &where)) {
        std::println(stderr, "error: {} is mounted at {}. Unmount it first.", t.path, where);
        return exit_code::errors;
    }
    if (info->state == UndoState::undone && !reapply) {
        std::println(stderr, "error: this undo file was applied already (use --reapply to apply it again).");
        return exit_code::errors;
    }
    if (!yes && !confirm(std::format("Restore {} bytes in {} ranges on {}?", info->bytes, info->extents, t.path))) {
        std::println(stderr, "Nothing was written (use --yes to skip this question).");
        return exit_code::errors;
    }
    auto o = open_target(t, OpenMode::read_write, false);
    if (!o) {
        return fail_with(o.error());
    }
    // The confirmation can wait for a long time. Look for a mount again just before the write.
    if (is_mounted(t.path, &where)) {
        std::println(stderr, "error: {} is mounted at {}. Unmount it first.", t.path, where);
        return exit_code::errors;
    }
    // The undo file is for one volume. Both boot sectors can change in a repair, so either one
    // can hold the serial number.
    if (auto s = read_boot_sectors(*o->dev); s && !force) {
        auto serial_of = [](const Bytes& b) {
            auto bs = parse_boot_sector(b);
            return bs ? std::optional<u64>(bs->serial) : std::nullopt;
        };
        if (serial_of(s->primary) != info->serial && serial_of(s->backup) != info->serial) {
            std::println(stderr,
                         "error: the undo file is for the volume with serial number {:016X}, which this is not (use "
                         "--force to restore it anyway).",
                         info->serial);
            return exit_code::errors;
        }
    }
    auto r = apply_undo(*o->dev, undo_file, force);
    if (!r) {
        return fail_with(r.error());
    }
    std::println("Restored {} bytes in {} ranges.", r->bytes, r->extents);
    return exit_code::clean;
}

int cmd_info(const TargetOptions& t, bool json) {
    auto o = open_target(t, OpenMode::read_only, json);
    if (!o) {
        return fail_with(o.error());
    }
    auto vol = Volume::open(*o->dev);
    if (!vol) {
        return fail_with(vol.error());
    }
    const auto& b = (*vol)->boot();
    nlohmann::json j{{"bytes_per_sector", b.bytes_per_sector},
                     {"cluster_size", b.cluster_size},
                     {"total_sectors", b.total_sectors},
                     {"total_clusters", b.total_clusters()},
                     {"mft_lcn", b.mft_lcn},
                     {"mftmirr_lcn", b.mftmirr_lcn},
                     {"mft_record_size", b.mft_record_size},
                     {"index_block_size", b.index_block_size},
                     {"serial", std::format("{:016X}", b.serial)},
                     {"mft_records", (*vol)->mft_record_count()},
                     {"mft_fragments", (*vol)->mft_runs().size()}};
    if (json) {
        std::println("{}", j.dump(2));
    } else {
        for (const auto& [k, v] : j.items()) {
            std::println("{:<18} {}", k, v.dump());
        }
    }
    return exit_code::clean;
}

int cmd_partitions(const std::string& path) {
    auto f = FileDevice::open(path, OpenMode::read_only);
    if (!f) {
        return fail_with(f.error());
    }
    auto parts = list_partitions(**f);
    if (!parts) {
        return fail_with(parts.error());
    }
    if (parts->empty()) {
        std::println("No partition table: the target starts with {}.",
                     Volume::open(**f) ? "an NTFS volume" : "something that is not NTFS");
        return exit_code::clean;
    }
    std::println("{:>3}  {:<4}  {:>16}  {:>16}  {}", "#", "type", "offset", "size", "NTFS");
    for (const auto& p : *parts) {
        std::println("{:>3}  {:<4}  {:>16}  {:>16}  {}", p.index, p.scheme, p.offset, p.size,
                     p.has_ntfs_signature ? "yes" : "no");
    }
    return exit_code::clean;
}

} // namespace

int main(int argc, char** argv) {
    CLI::App app{"ntfs-chkdsk: check and repair NTFS file systems on Linux and Windows.\n"
                 "Repairs are written only after a full check of the result, and always with an undo file.",
                 "ntfs-chkdsk"};
    app.require_subcommand(1);
    app.set_version_flag(
        "-V,--version",
        std::format("ntfs-chkdsk {}{}", version::string,
                    version::git_describe.empty() ? std::string{} : std::format(" ({})", version::git_describe)));
    app.footer("Exit codes: 0 no problems, 1 problems fixed, 2 cleanup only, 3 problems remain or the check failed, "
               "64 usage error.");

    TargetOptions target;
    OutputOptions out;
    CheckOptions check;
    unsigned threads = 0;
    std::size_t max_findings = 2000;
    RepairCliOptions ro;
    std::string undo_file;
    bool undo_force = false;
    bool undo_reapply = false;
    bool undo_yes = false;
    bool info_json = false;
    std::string parts_path;

    auto add_target = [&](CLI::App* sub) {
        sub->add_option("target", target.path, "Image file, block device (/dev/sdX1) or volume (\\\\.\\X:)")
            ->required();
        sub->add_option("--partition", target.partition, "Partition number when the target has a partition table");
        sub->add_option("--offset", target.offset, "Byte offset of the volume inside the target");
    };
    auto add_check = [&](CLI::App* sub) {
        sub->add_flag("--json", out.json, "Write the report as JSON to standard output");
        sub->add_option("--report", out.report_file, "Also write the JSON report to this file");
        sub->add_flag("-v,--verbose", out.verbose, "Show informational findings and finding codes");
        sub->add_flag("-q,--quiet", out.quiet, "Print nothing; use the exit code");
        sub->add_flag_callback("--no-progress", [&out] { out.progress = false; }, "Do not show progress");
        sub->add_option("-j,--threads", threads, "Worker threads (default: all cores)");
        sub->add_flag("--scan-clusters", check.surface_scan, "Read every cluster to find bad sectors (slow, like /r)");
        sub->add_option("--max-findings", max_findings, "List at most this many findings of each kind")
            ->check(CLI::PositiveNumber);
    };

    auto* c = app.add_subcommand("check", "Check a volume; never writes (like chkdsk without /f)");
    add_target(c);
    add_check(c);

    auto* r = app.add_subcommand("repair", "Repair a volume (like chkdsk /f), with an undo file");
    add_target(r);
    add_check(r);
    r->add_flag("-n,--dry-run", ro.dry_run, "Show the repair but write nothing");
    r->add_option("--undo-file", ro.undo_file, "Where to save the undo file (default: in the current directory)");
    r->add_flag("-y,--yes", ro.yes, "Do not ask for confirmation");
    r->add_flag("--no-lock", target.no_lock,
                "Write to an image file on a file system that cannot lock files (for example NFS without lockd)");
    r->add_flag("--discard-log", ro.discard_log, "Repair even when $LogFile holds transactions that were not applied");
    r->add_flag("--force", ro.force, "Write the repair even when the volume would be worse after it");
    r->add_flag("--allow-data-loss", ro.allow_data_loss,
                "Write a repair that deletes file records or attributes, or replaces data with zeros");
    r->add_flag("--not-hibernated", ro.not_hibernated,
                "Repair when the check cannot tell if Windows is hibernated, because hiberfil.sys cannot be read");

    auto* u = app.add_subcommand("undo", "Restore a volume from an undo file");
    add_target(u);
    u->add_option("--undo-file", undo_file, "The undo file that a repair wrote")->required()->check(CLI::ExistingFile);
    u->add_flag("--force", undo_force,
                "Restore even when the volume changed after the repair, the serial number or the device size "
                "differs");
    u->add_flag("--reapply", undo_reapply, "Apply an undo file that was applied already");
    u->add_flag("-y,--yes", undo_yes, "Do not ask for confirmation");
    u->add_flag("--no-lock", target.no_lock,
                "Write to an image file on a file system that cannot lock files (for example NFS without lockd)");

    auto* i = app.add_subcommand("info", "Show the volume geometry from the boot sector and $MFT");
    add_target(i);
    i->add_flag("--json", info_json, "Write JSON");

    auto* p = app.add_subcommand("partitions", "List the partitions of a disk or disk image");
    p->add_option("target", parts_path, "Disk or disk image")->required();

    try {
        app.parse(argc, argv);
    } catch (const CLI::ParseError& e) {
        const int rc = app.exit(e);
        return rc == 0 ? 0 : exit_code::usage;
    }
    check.threads = threads;
    check.max_findings_per_code = max_findings;
    try {
        if (c->parsed()) {
            return cmd_check(target, out, check);
        }
        if (r->parsed()) {
            return cmd_repair(target, out, check, ro);
        }
        if (u->parsed()) {
            return cmd_undo(target, undo_file, undo_force, undo_reapply, undo_yes);
        }
        if (i->parsed()) {
            return cmd_info(target, info_json);
        }
        if (p->parsed()) {
            return cmd_partitions(parts_path);
        }
    } catch (const std::exception& e) {
        std::println(stderr, "internal error: {}", e.what());
        return exit_code::errors;
    }
    return exit_code::usage;
}
