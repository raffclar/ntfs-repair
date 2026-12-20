// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#include "ntfs/journal.hpp"

#include "ntfs/attrs.hpp"

#include <fstream>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <cerrno>

#include <fcntl.h>
#include <unistd.h>
#endif

namespace ntfs {

namespace {

constexpr std::array<char, 12> magic = {'N', 'T', 'F', 'S', 'C', 'H', 'K', 'U', 'N', 'D', 'O', '\0'};
constexpr u32 version = 3;
// Version 1 (0.1.0) has no block CRCs. Version 2 aligns the blocks to the start of the volume, not
// the device. Undo still reads both.
constexpr u32 version_without_blocks = 1;
constexpr u32 version_volume_blocks = 2;
// Each extent also holds a CRC of the new bytes of each block of this size. A crash can tear a
// write, so that some blocks of a range hold new bytes and some hold old bytes. The block CRCs let
// undo accept such a range without --force.
constexpr std::size_t crc_block = 512;

// Calls fn(start, size) for each part of the range [offset, offset + len) that is in one block of
// crc_block bytes of the device. The blocks start at multiples of crc_block from the start of the
// physical device, because a device tears a write at a sector boundary, not at a boundary of the
// range. phase is the start of the volume on the device, modulo crc_block.
template <typename F>
void for_each_block(u64 phase, u64 offset, std::size_t len, F&& fn) {
    std::size_t start = 0;
    while (start < len) {
        const u64 in_block = (phase + offset + start) % crc_block;
        const std::size_t n = std::min<std::size_t>(len - start, crc_block - in_block);
        fn(start, n);
        start += n;
    }
}

std::size_t block_count(u64 phase, u64 offset, std::size_t len) {
    std::size_t n = 0;
    for_each_block(phase, offset, len, [&](std::size_t, std::size_t) { ++n; });
    return n;
}
constexpr std::size_t header_size = 64;
constexpr std::size_t extent_header_size = 24;
constexpr std::size_t state_offset = 16;
// Version 3: the block phase, which the header CRC also covers.
constexpr std::size_t phase_offset = 60;

Status durable_create(const std::filesystem::path& path, ByteSpan data) {
#ifdef _WIN32
    HANDLE h =
        CreateFileW(path.wstring().c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return failf(Errc::io,
                     "cannot create undo file {} (Windows error {}). The file must not exist. If an earlier repair "
                     "stopped before it wrote to the device, delete the file, or give --undo-file another path.",
                     path.string(), GetLastError());
    }
    std::size_t done = 0;
    while (done < data.size()) {
        DWORD n = 0;
        const auto want = static_cast<DWORD>(std::min<std::size_t>(data.size() - done, 1U << 30));
        if (!WriteFile(h, data.data() + done, want, &n, nullptr) || n == 0) {
            CloseHandle(h);
            return failf(Errc::io, "cannot write undo file {}", path.string());
        }
        done += n;
    }
    const bool ok = FlushFileBuffers(h) != 0;
    CloseHandle(h);
    if (!ok) {
        return failf(Errc::io, "cannot flush undo file {}", path.string());
    }
#else
    const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) {
        return failf(Errc::io,
                     "cannot create undo file {} ({}). The file must not exist. If an earlier repair stopped before it "
                     "wrote to the device, delete the file, or give --undo-file another path.",
                     path.string(), std::system_category().message(errno));
    }
    std::size_t done = 0;
    while (done < data.size()) {
        const ssize_t n = ::write(fd, data.data() + done, data.size() - done);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            ::close(fd);
            return failf(Errc::io, "cannot write undo file {}", path.string());
        }
        done += static_cast<std::size_t>(n);
    }
    if (::fsync(fd) != 0) {
        ::close(fd);
        return failf(Errc::io, "cannot flush undo file {}", path.string());
    }
    ::close(fd);
    // Flush the directory too, so the new directory entry is on the disk.
    const auto dir = path.has_parent_path() ? path.parent_path() : std::filesystem::path(".");
    const int dfd = ::open(dir.c_str(), O_RDONLY | O_CLOEXEC);
    if (dfd < 0) {
        return failf(Errc::io, "cannot open the folder of undo file {} to flush it", path.string());
    }
    // Some file systems cannot flush a folder (EINVAL). Any other error means that the new file
    // can be lost in a power failure.
    const int rc = ::fsync(dfd);
    const int e = errno;
    ::close(dfd);
    if (rc != 0 && e != EINVAL) {
        return failf(Errc::io, "cannot flush the folder of undo file {}", path.string());
    }
#endif
    return {};
}

Status durable_patch(const std::filesystem::path& path, u64 offset, ByteSpan data) {
    // The undo file belongs to this tool, and the lock of the target protects it. Do not refuse
    // when its file system cannot lock files.
    auto dev = FileDevice::open(path, OpenMode::read_write, ImageLock::optional);
    if (!dev) {
        return std::unexpected(dev.error());
    }
    if (auto s = (*dev)->write(offset, data); !s) {
        return s;
    }
    return (*dev)->flush();
}

Result<Bytes> read_file(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return failf(Errc::io, "cannot open undo file {}", path.string());
    }
    Bytes data;
    in.seekg(0, std::ios::end);
    const auto size = in.tellg();
    if (size < 0) {
        return failf(Errc::io, "cannot read undo file {}", path.string());
    }
    in.seekg(0);
    data.resize(static_cast<std::size_t>(size));
    in.read(reinterpret_cast<char*>(data.data()), static_cast<std::streamsize>(data.size()));
    if (!in) {
        return failf(Errc::io, "cannot read undo file {}", path.string());
    }
    return data;
}

// This CRC covers all bytes after the header, and the header CRC covers this CRC. Thus damage to
// an extent offset or length cannot send old bytes to the wrong place.
constexpr std::size_t body_crc_offset = 20;

u32 header_crc(ByteSpan header) {
    Bytes h(header.begin(), header.begin() + 56);
    put<u32>(h, state_offset, 0);
    if (get<u32>(header, 12) >= version) {
        h.insert(h.end(), header.begin() + phase_offset, header.begin() + phase_offset + 4);
    }
    return crc32(h);
}

struct ParsedUndo {
    UndoInfo info;
    struct Item {
        u64 offset;
        u32 crc_old;
        u32 crc_new;
        ByteSpan old;
        ByteSpan block_crcs; // a u32 CRC of the new bytes of each crc_block bytes
    };
    u64 phase = 0;
    std::vector<Item> items;
};

Result<ParsedUndo> parse_undo(ByteSpan d) {
    if (d.size() < header_size + 8 || std::memcmp(d.data(), magic.data(), magic.size()) != 0) {
        return fail(Errc::corrupt, "this is not an ntfs-repair undo file");
    }
    const u32 file_version = get<u32>(d, 12);
    if (file_version != version && file_version != version_volume_blocks && file_version != version_without_blocks) {
        return failf(Errc::unsupported, "undo file version {} is not supported", get<u32>(d, 12));
    }
    if (header_crc(d) != get<u32>(d, 56)) {
        return fail(Errc::corrupt, "the undo file header is damaged (CRC mismatch)");
    }
    if (crc32(d.subspan(header_size)) != get<u32>(d, body_crc_offset)) {
        return fail(Errc::corrupt, "the undo file is damaged or truncated (CRC mismatch)");
    }
    ParsedUndo p;
    p.info.state = static_cast<UndoState>(get<u32>(d, state_offset));
    p.info.device_size = get<u64>(d, 24);
    p.info.serial = get<u64>(d, 32);
    p.info.created = get<u64>(d, 40);
    p.info.extents = get<u64>(d, 48);
    p.phase = file_version >= version ? get<u32>(d, phase_offset) : 0;
    if (p.phase >= crc_block) {
        return fail(Errc::corrupt, "the undo file header is damaged (block phase)");
    }
    std::size_t pos = header_size;
    for (u64 i = 0; i < p.info.extents; ++i) {
        if (!in_bounds(d.size(), pos, extent_header_size)) {
            return fail(Errc::corrupt, "the undo file is truncated");
        }
        ParsedUndo::Item it{get<u64>(d, pos), get<u32>(d, pos + 12), get<u32>(d, pos + 16), {}, {}};
        const u32 len = get<u32>(d, pos + 8);
        if (!in_bounds(d.size(), pos + extent_header_size, len)) {
            return fail(Errc::corrupt, "the undo file is truncated");
        }
        it.old = d.subspan(pos + extent_header_size, len);
        if (crc32(it.old) != it.crc_old) {
            return failf(Errc::corrupt, "the undo data for offset {} is damaged (CRC mismatch)", it.offset);
        }
        const std::size_t crcs = file_version >= version_volume_blocks ? block_count(p.phase, it.offset, len) * 4 : 0;
        if (!in_bounds(d.size(), pos + extent_header_size + len, crcs)) {
            return fail(Errc::corrupt, "the undo file is truncated");
        }
        it.block_crcs = d.subspan(pos + extent_header_size + len, crcs);
        p.info.bytes += len;
        p.items.push_back(it);
        pos += extent_header_size + len + crcs;
    }
    if (!in_bounds(d.size(), pos, 4) || std::memcmp(d.data() + pos, "END!", 4) != 0) {
        return fail(Errc::corrupt, "the undo file has no end marker (it was not written completely)");
    }
    return p;
}

// True when each block of cur holds either the old bytes or the new bytes: the state that a
// crash during the write leaves.
bool torn_write(const ParsedUndo::Item& it, u64 phase, ByteSpan cur) {
    if (it.block_crcs.empty()) {
        return false; // a version 1 file
    }
    bool ok = true;
    std::size_t i = 0;
    for_each_block(phase, it.offset, cur.size(), [&](std::size_t start, std::size_t n) {
        const u32 c = crc32(cur.subspan(start, n));
        ok = ok && (c == get<u32>(it.block_crcs, i * 4) || c == crc32(it.old.subspan(start, n)));
        ++i;
    });
    return ok;
}

} // namespace

Status commit_changes(Device& target, std::span<const OverlayDevice::Extent> changes,
                      const std::filesystem::path& undo_path, u64 serial) {
    Bytes file(header_size);
    std::memcpy(file.data(), magic.data(), magic.size());
    put<u32>(file, 12, version);
    put<u32>(file, state_offset, static_cast<u32>(UndoState::prepared));
    put<u64>(file, 24, target.size());
    put<u64>(file, 32, serial);
    put<u64>(file, 40, filetime_now());
    put<u64>(file, 48, changes.size());
    const u64 phase = target.start() % crc_block;
    put<u32>(file, phase_offset, static_cast<u32>(phase));
    for (const auto& c : changes) {
        if (c.data.size() > std::numeric_limits<u32>::max()) {
            return fail(Errc::unsupported, "a changed range is larger than 4 GiB, which the undo file cannot hold");
        }
        auto old = target.read_bytes(c.offset, c.data.size());
        if (!old) {
            return std::unexpected(old.error());
        }
        const std::size_t at = file.size();
        file.resize(at + extent_header_size);
        put<u64>(file, at, c.offset);
        put<u32>(file, at + 8, static_cast<u32>(c.data.size()));
        put<u32>(file, at + 12, crc32(*old));
        put<u32>(file, at + 16, crc32(c.data));
        file.insert(file.end(), old->begin(), old->end());
        for_each_block(phase, c.offset, c.data.size(), [&](std::size_t start, std::size_t n) {
            Bytes crc(4);
            put<u32>(crc, 0, crc32(ByteSpan(c.data).subspan(start, n)));
            file.insert(file.end(), crc.begin(), crc.end());
        });
    }
    for (char ch : {'E', 'N', 'D', '!'}) {
        file.push_back(static_cast<std::byte>(ch));
    }
    put<u32>(file, body_crc_offset, crc32(ByteSpan(file).subspan(header_size)));
    put<u32>(file, 56, header_crc(file));
    if (auto s = durable_create(undo_path, file); !s) {
        return s;
    }
    for (const auto& c : changes) {
        if (auto s = target.write(c.offset, c.data); !s) {
            return failf(Errc::io, "write failed after {} was saved; run 'undo' with it to restore the volume: {}",
                         undo_path.string(), s.error().message);
        }
    }
    if (auto s = target.flush(); !s) {
        return failf(Errc::io, "flush failed after {} was saved; run 'undo' with it to restore the volume: {}",
                     undo_path.string(), s.error().message);
    }
    Bytes state(4);
    put<u32>(state, 0, static_cast<u32>(UndoState::applied));
    if (auto s = durable_patch(undo_path, state_offset, state); !s) {
        return failf(Errc::io,
                     "the repair was written to the volume, but {} could not be marked as applied ({}). The undo "
                     "file is still correct, and 'undo' can use it",
                     undo_path.string(), s.error().message);
    }
    return {};
}

Result<UndoInfo> read_undo_info(const std::filesystem::path& undo_path) {
    auto data = read_file(undo_path);
    if (!data) {
        return std::unexpected(data.error());
    }
    auto p = parse_undo(*data);
    if (!p) {
        return std::unexpected(p.error());
    }
    return p->info;
}

Result<UndoInfo> apply_undo(Device& target, const std::filesystem::path& undo_path, bool force) {
    auto data = read_file(undo_path);
    if (!data) {
        return std::unexpected(data.error());
    }
    auto p = parse_undo(*data);
    if (!p) {
        return std::unexpected(p.error());
    }
    if (p->info.device_size != target.size() && !force) {
        return failf(Errc::verification_failed, "the undo file is for a device of {} bytes, this one has {}",
                     p->info.device_size, target.size());
    }
    // Check all ranges first, so that a range that does not agree stops all writes.
    std::vector<bool> needed(p->items.size());
    for (std::size_t i = 0; i < p->items.size(); ++i) {
        const auto& it = p->items[i];
        auto cur = target.read_bytes(it.offset, it.old.size());
        if (!cur) {
            return std::unexpected(cur.error());
        }
        const u32 c = crc32(*cur);
        if (c == it.crc_old) {
            needed[i] = false;
        } else if (c == it.crc_new || force || torn_write(it, p->phase, *cur)) {
            needed[i] = true;
        } else {
            return failf(Errc::verification_failed,
                         "the bytes at offset {} changed after the repair; use --force to restore them anyway",
                         it.offset);
        }
    }
    for (std::size_t i = 0; i < p->items.size(); ++i) {
        if (needed[i]) {
            if (auto s = target.write(p->items[i].offset, p->items[i].old); !s) {
                return std::unexpected(s.error());
            }
        }
    }
    if (auto s = target.flush(); !s) {
        return std::unexpected(s.error());
    }
    Bytes state(4);
    put<u32>(state, 0, static_cast<u32>(UndoState::undone));
    if (auto s = durable_patch(undo_path, state_offset, state); !s) {
        return std::unexpected(s.error());
    }
    p->info.state = UndoState::undone;
    return p->info;
}

} // namespace ntfs
