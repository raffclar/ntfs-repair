// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#include "ntfs/report.hpp"

#include "ntfs/version.hpp"

#include <algorithm>

namespace ntfs {

int exit_code_for_check(const CheckResult& r) noexcept {
    if (!r.completed) {
        return exit_code::errors;
    }
    const Severity w = r.worst();
    if (w >= Severity::minor) {
        return exit_code::errors;
    }
    return w == Severity::cleanup ? exit_code::cleanup : exit_code::clean;
}

int exit_code_for_repair(const RepairResult& r) noexcept {
    if (!r.clean) {
        return exit_code::errors;
    }
    const Severity w = r.before.worst();
    if (w <= Severity::info) {
        // Only info findings, but the repair can still have written (for example a discarded
        // $LogFile, and then a set dirty flag). Then the exit code says that the volume changed.
        return r.actions.empty() ? exit_code::clean : exit_code::fixed;
    }
    return w == Severity::cleanup ? exit_code::cleanup : exit_code::fixed;
}

std::vector<std::string> diagnose(const CheckResult& r) {
    std::vector<std::string> out;
    const bool stale = r.count(Code::index_entry_target_free) + r.count(Code::index_entry_sequence_mismatch) > 0;
    const bool orphans = r.count(Code::file_name_not_indexed) + r.count(Code::file_name_parent_invalid) > 0;
    if (stale || orphans) {
        out.emplace_back(
            "Directory indexes and file records disagree. Index entries point to deleted or reused records, or "
            "files are missing from their directory. A driver that stopped in the middle of a rename, delete or "
            "create leaves this damage (for example the Linux ntfs3 driver after the errors \"ni_find_attr\" or "
            "\"Inode is not in use\").");
    }
    if (r.count(Code::volume_hibernated) > 0) {
        out.emplace_back(
            "Windows is hibernated or used Fast Startup, so the volume is still in use by Windows. A repair is "
            "refused. Start Windows and shut it down fully, or turn off Fast Startup. If hiberfil.sys cannot be read, "
            "delete it in Windows with 'powercfg /h off'.");
    }
    if (r.count(Code::logfile_unclean) > 0) {
        out.emplace_back(
            "The volume was not shut down cleanly. Windows applies $LogFile when it mounts the volume. Do that "
            "first if you can; a repair with --discard-log loses the changes in the log.");
    }
    if (r.count(Code::record_fixup_failed) + r.count(Code::index_block_invalid) > 0) {
        out.emplace_back(
            "Some structures were written only in part (torn writes). Power loss or a device that ignores flush "
            "requests can cause this.");
    }
    if (r.count(Code::bitmap_free_space_unchecked) > 0) {
        out.emplace_back(
            "Some clusters are marked in use, but no readable file record owns them. A file record or a runlist "
            "that cannot be read can own them, so they stay in use. Free space can be lost until those records "
            "are repaired.");
    }
    const bool record0 = std::ranges::any_of(r.findings, [](const Finding& f) {
        return f.code == Code::mft_system_record_bad && f.record && *f.record == sysfile::mft;
    });
    if (record0) {
        out.emplace_back(
            "$MFT record 0, which tells where the file records are, is damaged. A repair writes record 0 only when "
            "one of its two copies (in $MFT and in $MFTMirr) is clearly good. If a repair does not correct it, copy "
            "the volume, then run 'chkdsk /f' in Windows on the volume.");
    }
    if (r.count(Code::cluster_unreadable) + r.count(Code::record_unreadable) > 0) {
        out.emplace_back(
            "The device has sectors that cannot be read. Copy the data to a new device (for example with ddrescue) "
            "before you repair anything.");
    }
    return out;
}

nlohmann::json finding_json(const Finding& f) {
    nlohmann::json j{{"code", code_name(f.code)},
                     {"severity", severity_name(f.severity)},
                     {"stage", static_cast<int>(f.stage)},
                     {"message", f.message},
                     {"repairable", f.repairable},
                     {"arg0", f.arg0},
                     {"arg1", f.arg1}};
    j["record"] = f.record ? nlohmann::json(*f.record) : nlohmann::json(nullptr);
    return j;
}

namespace {
std::string_view mode_name(Mode m) {
    switch (m) {
    case Mode::check: return "check";
    case Mode::repair: return "repair";
    case Mode::dry_run: return "dry-run";
    }
    return "?";
}

nlohmann::json stats_json(const CheckStats& s) {
    return {{"total_clusters", s.total_clusters},
            {"cluster_size", s.cluster_size},
            {"free_clusters_bitmap", s.free_clusters_bitmap},
            {"free_clusters_computed", s.free_clusters_computed},
            {"records_total", s.records_total},
            {"records_in_use", s.records_in_use},
            {"files", s.files},
            {"directories", s.directories},
            {"index_entries", s.index_entries},
            {"file_clusters", s.file_clusters},
            {"index_clusters", s.index_clusters},
            {"system_clusters", s.system_clusters},
            {"logfile_clusters", s.logfile_clusters},
            {"bad_clusters", s.bad_clusters},
            {"security_descriptors", s.security_descriptors},
            {"seconds", s.seconds}};
}

nlohmann::json check_json(const CheckResult& r) {
    nlohmann::json findings = nlohmann::json::array();
    for (const auto& f : r.findings) {
        findings.push_back(finding_json(f));
    }
    nlohmann::json suppressed = nlohmann::json::object();
    for (const auto& [c, n] : r.suppressed) {
        suppressed[std::string(code_name(c))] = n;
    }
    std::string log = "invalid";
    switch (r.volume.log.state) {
    case LogFileState::empty: log = "empty"; break;
    case LogFileState::clean: log = "clean"; break;
    case LogFileState::unclean: log = "unclean"; break;
    case LogFileState::invalid: break;
    }
    return {{"completed", r.completed},
            {"worst_severity", severity_name(r.worst())},
            {"volume",
             {{"label", r.volume.label},
              {"serial", std::format("{:016X}", r.volume.serial)},
              {"ntfs_version", std::format("{}.{}", r.volume.major, r.volume.minor)},
              {"dirty", (r.volume.flags & volume_flags::dirty) != 0},
              {"logfile", log},
              {"bytes_per_sector", r.volume.boot.bytes_per_sector},
              {"cluster_size", r.volume.boot.cluster_size},
              {"mft_record_size", r.volume.boot.mft_record_size},
              {"index_block_size", r.volume.boot.index_block_size}}},
            {"stats", stats_json(r.stats)},
            {"findings", findings},
            {"suppressed", suppressed},
            {"diagnosis", diagnose(r)}};
}

std::string kb(u64 clusters, u64 cs) {
    return std::format("{:>12}", clusters * cs / 1024);
}

void summary(std::string& o, const CheckResult& r) {
    const auto& s = r.stats;
    const u64 cs = s.cluster_size;
    if (cs == 0) {
        return;
    }
    const u64 total_mb = s.total_clusters * cs / (1024 * 1024);
    const u64 free_clusters = s.free_clusters_bitmap;
    o += std::format("\n{:>12} MB total disk space.\n", total_mb);
    o += std::format("{} KB in {} files.\n", kb(s.file_clusters, cs), s.files);
    o += std::format("{} KB in {} indexes.\n", kb(s.index_clusters, cs), s.directories);
    o += std::format("{} KB in bad sectors.\n", kb(s.bad_clusters, cs));
    o += std::format("{} KB in use by the system.\n", kb(s.system_clusters, cs));
    o += std::format("{} KB occupied by the log file.\n", kb(s.logfile_clusters, cs));
    o += std::format("{:>12} MB available on disk.\n\n", free_clusters * cs / (1024 * 1024));
    o += std::format("{:>12} bytes in each allocation unit.\n", cs);
    o += std::format("{:>12} total allocation units on disk.\n", s.total_clusters);
    o += std::format("{:>12} allocation units available on disk.\n", free_clusters);
    o += std::format("Total duration: {:.2f} seconds.\n", s.seconds);
}

void findings_text(std::string& o, const CheckResult& r, bool verbose) {
    int stage = -1;
    for (const auto& f : r.findings) {
        if (f.severity == Severity::info && !verbose && f.code != Code::volume_dirty) {
            continue;
        }
        if (static_cast<int>(f.stage) != stage) {
            stage = static_cast<int>(f.stage);
            o += std::format("\n{} ...\n", stage_name(f.stage));
        }
        o += std::format("  [{}] {}{}\n", severity_name(f.severity), f.message,
                         verbose ? std::format(" ({})", code_name(f.code)) : std::string{});
    }
    for (const auto& [c, n] : r.suppressed) {
        o += std::format("  ... and {} more \"{}\" problems (not listed).\n", n, code_name(c));
    }
}
} // namespace

std::string render_text(const ReportInput& in) {
    std::string o;
    o += std::format("ntfs-repair {} - {} of {}\n", version::string, mode_name(in.mode), in.target);
    const CheckResult* r = in.check;
    if (r == nullptr) {
        return o;
    }
    o += std::format("The type of the file system is NTFS {}.{}. Volume label: \"{}\". Serial number: {:04X}-{:04X}.\n",
                     r->volume.major, r->volume.minor, r->volume.label, (r->volume.serial >> 16) & 0xFFFF,
                     r->volume.serial & 0xFFFF);
    findings_text(o, *r, in.verbose);
    if (in.repair != nullptr) {
        for (const auto& n : in.repair->notes) {
            o += std::format("\nNote: {}\n", n);
        }
        o += "\nRepair actions:\n";
        for (const auto& a : in.repair->actions) {
            o += std::format("  {}\n", a);
        }
        if (in.repair->data_loss.any()) {
            o += std::format("\nData loss: this repair {}.\n", describe(in.repair->data_loss));
        }
        if (!in.repair->after.findings.empty()) {
            o += "\nAfter the repair:\n";
            findings_text(o, in.repair->after, in.verbose);
        }
    }
    const auto notes = diagnose(*r);
    if (!notes.empty()) {
        o += "\nDiagnosis:\n";
        for (const auto& n : notes) {
            o += std::format("  {}\n", n);
        }
    }
    o += "\n";
    switch (in.mode) {
    case Mode::check:
        if (!r->completed) {
            o += "The check could not complete.\n";
        } else if (r->worst() >= Severity::minor) {
            o += "ntfs-repair found problems with the file system.\n"
                 "Run 'ntfs-repair repair --dry-run' to see what a repair would change.\n";
        } else if (r->worst() == Severity::cleanup) {
            o += "ntfs-repair found no problems. Some cleanup is possible (run 'ntfs-repair repair').\n";
        } else {
            o += "ntfs-repair checked the file system and found no problems.\nNo further action is required.\n";
        }
        break;
    case Mode::dry_run:
        o += std::format("Dry run: the repair would change {} bytes. Nothing was written.\n", in.changed_bytes);
        if (in.repair != nullptr && !in.repair->clean) {
            o += "Some problems would remain after the repair (see above).\n";
        }
        break;
    case Mode::repair:
        if (in.committed) {
            o += std::format("ntfs-repair made corrections to the file system ({} bytes changed).\n", in.changed_bytes);
            o += std::format("To undo them: ntfs-repair undo {} --undo-file {}\n", in.target, in.undo_file);
        } else {
            o += "No changes were written.\n";
        }
        if (in.repair != nullptr && !in.repair->clean) {
            o += "Some problems remain. Run Windows chkdsk /f on this volume.\n";
        } else {
            o += "No further action is required.\n";
        }
        break;
    }
    summary(o, in.repair != nullptr ? in.repair->after : *r);
    return o;
}

nlohmann::json render_json(const ReportInput& in) {
    nlohmann::json j{{"tool", "ntfs-repair"},
                     {"version", std::string(version::string)},
                     {"target", in.target},
                     {"mode", mode_name(in.mode)},
                     {"exit_code", in.exit_code}};
    if (in.check != nullptr) {
        j["check"] = check_json(*in.check);
    }
    if (in.repair != nullptr) {
        j["repair"] = {{"actions", in.repair->actions},
                       {"notes", in.repair->notes},
                       {"passes", in.repair->passes},
                       {"clean", in.repair->clean},
                       {"committed", in.committed},
                       {"changed_bytes", in.changed_bytes},
                       {"undo_file", in.undo_file},
                       {"data_loss",
                        {{"records_freed", in.repair->data_loss.records_freed},
                         {"attributes_deleted", in.repair->data_loss.attributes_deleted},
                         {"attribute_tails_cut", in.repair->data_loss.attribute_tails_cut},
                         {"ranges_zeroed", in.repair->data_loss.ranges_zeroed},
                         {"sizes_cut", in.repair->data_loss.sizes_cut},
                         {"entries_dropped", in.repair->data_loss.entries_dropped},
                         {"security_reset", in.repair->data_loss.security_reset},
                         {"entries_of_zero_records", in.repair->data_loss.entries_of_zero_records}}},
                       {"after", check_json(in.repair->after)}};
    }
    return j;
}

} // namespace ntfs
