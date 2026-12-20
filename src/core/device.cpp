// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#include "ntfs/device.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <sstream>
#include <system_error>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <winioctl.h>
#else
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#ifdef __linux__
#include <linux/fs.h>
#include <linux/loop.h>
#include <sys/ioctl.h>
#include <sys/sysmacros.h>
#endif
#endif

namespace ntfs {

namespace {
#ifdef _WIN32
std::string last_error_text() {
    const DWORD e = GetLastError();
    return std::format("Windows error {}", e);
}
#else
std::string errno_text(int e) {
    return std::system_category().message(e);
}
#endif
} // namespace

Result<std::unique_ptr<FileDevice>> FileDevice::open(const std::filesystem::path& path, OpenMode mode,
                                                     [[maybe_unused]] ImageLock lock) {
    std::unique_ptr<FileDevice> dev(new FileDevice());
    dev->path_ = path;
    dev->mode_ = mode;
#ifdef _WIN32
    const std::wstring wpath = path.wstring();
    const bool is_raw = wpath.starts_with(L"\\\\.\\") || wpath.starts_with(L"\\\\?\\");
    const DWORD access = GENERIC_READ | (mode == OpenMode::read_write ? GENERIC_WRITE : 0);
    // A volume is locked with FSCTL_LOCK_VOLUME below, and that needs FILE_SHARE_WRITE. An image
    // file for a write is opened without FILE_SHARE_WRITE: then Windows refuses the open while
    // another program (for example a virtual machine) has the file open for a write, and refuses
    // such an open by another program during the repair.
    const bool exclusive = !is_raw && mode == OpenMode::read_write;
    const DWORD share = FILE_SHARE_READ | (exclusive ? 0 : FILE_SHARE_WRITE);
    HANDLE h = CreateFileW(wpath.c_str(), access, share, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL | (is_raw ? FILE_FLAG_NO_BUFFERING : 0), nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        const DWORD e = GetLastError();
        if (e == ERROR_SHARING_VIOLATION) {
            return failf(Errc::busy, "cannot open {}: another program (for example a virtual machine) uses it",
                         path.string());
        }
        return failf(e == ERROR_ACCESS_DENIED ? Errc::permission : Errc::io, "cannot open {}: Windows error {}",
                     path.string(), e);
    }
    dev->handle_ = h;
    if (is_raw) {
        dev->block_ = true;
        dev->needs_alignment_ = true;
        DWORD ret = 0;
        GET_LENGTH_INFORMATION len{};
        if (!DeviceIoControl(h, IOCTL_DISK_GET_LENGTH_INFO, nullptr, 0, &len, sizeof(len), &ret, nullptr)) {
            return failf(Errc::io, "cannot get size of {}: {}", path.string(), last_error_text());
        }
        dev->size_ = static_cast<u64>(len.Length.QuadPart);
        // A volume handle cannot read past the end of the file system without this call, and the
        // backup boot sector is in the last sector. It fails on a disk handle, which needs nothing.
        // See https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-fsctl_allow_extended_dasd_io
        (void)DeviceIoControl(h, FSCTL_ALLOW_EXTENDED_DASD_IO, nullptr, 0, nullptr, 0, &ret, nullptr);
        DISK_GEOMETRY geo{};
        if (DeviceIoControl(h, IOCTL_DISK_GET_DRIVE_GEOMETRY, nullptr, 0, &geo, sizeof(geo), &ret, nullptr) &&
            geo.BytesPerSector >= 512) {
            dev->sector_ = geo.BytesPerSector;
        }
        if (mode == OpenMode::read_write) {
            if (!DeviceIoControl(h, FSCTL_LOCK_VOLUME, nullptr, 0, nullptr, 0, &ret, nullptr)) {
                return failf(Errc::busy, "cannot lock {} for exclusive access (it is in use): {}", path.string(),
                             last_error_text());
            }
            dev->locked_ = true;
            if (!DeviceIoControl(h, FSCTL_DISMOUNT_VOLUME, nullptr, 0, nullptr, 0, &ret, nullptr)) {
                return failf(Errc::busy, "cannot dismount {}: {}", path.string(), last_error_text());
            }
        }
    } else {
        LARGE_INTEGER sz{};
        if (!GetFileSizeEx(h, &sz)) {
            return failf(Errc::io, "cannot get size of {}: {}", path.string(), last_error_text());
        }
        dev->size_ = static_cast<u64>(sz.QuadPart);
    }
#else
    int flags = (mode == OpenMode::read_write ? O_RDWR : O_RDONLY) | O_CLOEXEC;
    struct stat st{};
    if (::stat(path.c_str(), &st) != 0) {
        return failf(Errc::io, "cannot stat {}: {}", path.string(), errno_text(errno));
    }
    const bool is_block = S_ISBLK(st.st_mode);
    if (is_block && mode == OpenMode::read_write) {
        flags |= O_EXCL; // Linux gives EBUSY when the block device is in use, for example by a mount.
    }
    const int fd = ::open(path.c_str(), flags);
    if (fd < 0) {
        const int e = errno;
        return failf(e == EBUSY    ? Errc::busy
                     : e == EACCES ? Errc::permission
                                   : Errc::io,
                     "cannot open {}: {}", path.string(), errno_text(e));
    }
    dev->fd_ = fd;
    dev->block_ = is_block;
    if (!is_block && mode == OpenMode::read_write) {
        // Lock the whole image for this session. A virtual machine (qemu) or ntfs-3g that has the
        // image open holds an fcntl lock. Other programs use flock(), and on Linux the two kinds of
        // lock are independent, so take both. When one is held, the repair must not write.
        struct flock lk{};
        lk.l_type = F_WRLCK;
        lk.l_whence = SEEK_SET;
#ifdef F_OFD_SETLK
        const int cmd = F_OFD_SETLK;
#else
        const int cmd = F_SETLK;
#endif
        auto lock_error = [&](int e) -> Status {
            if (e == EAGAIN || e == EACCES || e == EWOULDBLOCK) {
                return failf(Errc::busy, "cannot lock {}: {}. Another program (for example a virtual machine) uses it",
                             path.string(), errno_text(e));
            }
            if (lock == ImageLock::optional) {
                return {}; // the file system cannot lock; the user accepted that
            }
            return failf(Errc::io,
                         "cannot lock {}: {}. The file system of the image cannot lock files. Make sure that no "
                         "other program uses the image, then use --no-lock",
                         path.string(), errno_text(e));
        };
        if (::fcntl(fd, cmd, &lk) != 0) {
            if (auto s = lock_error(errno); !s) {
                return std::unexpected(s.error());
            }
        }
        if (::flock(fd, LOCK_EX | LOCK_NB) != 0) {
            if (auto s = lock_error(errno); !s) {
                return std::unexpected(s.error());
            }
        }
    }
    if (is_block) {
#ifdef __linux__
        u64 bytes = 0;
        if (::ioctl(fd, BLKGETSIZE64, &bytes) != 0) {
            return failf(Errc::io, "cannot get size of {}: {}", path.string(), errno_text(errno));
        }
        dev->size_ = bytes;
        int ss = 0;
        if (::ioctl(fd, BLKSSZGET, &ss) == 0 && ss >= 512) {
            dev->sector_ = static_cast<u32>(ss);
        }
#else
        const off_t end = ::lseek(fd, 0, SEEK_END);
        dev->size_ = end > 0 ? static_cast<u64>(end) : 0;
#endif
    } else if (S_ISREG(st.st_mode)) {
        dev->size_ = static_cast<u64>(st.st_size);
    } else {
        return failf(Errc::unsupported, "{} is neither a regular file nor a block device", path.string());
    }
#endif
    return dev;
}

FileDevice::~FileDevice() {
#ifdef _WIN32
    if (handle_ != nullptr) {
        if (locked_) {
            DWORD ret = 0;
            DeviceIoControl(static_cast<HANDLE>(handle_), FSCTL_UNLOCK_VOLUME, nullptr, 0, nullptr, 0, &ret, nullptr);
        }
        CloseHandle(static_cast<HANDLE>(handle_));
    }
#else
    if (fd_ >= 0) {
        ::close(fd_);
    }
#endif
}

Status FileDevice::raw_read(u64 offset, MutableByteSpan out) {
    std::size_t done = 0;
    while (done < out.size()) {
#ifdef _WIN32
        OVERLAPPED ov{};
        const u64 pos = offset + done;
        ov.Offset = static_cast<DWORD>(pos & 0xFFFFFFFFULL);
        ov.OffsetHigh = static_cast<DWORD>(pos >> 32);
        DWORD got = 0;
        const auto want = static_cast<DWORD>(std::min<std::size_t>(out.size() - done, 1U << 30));
        if (!ReadFile(static_cast<HANDLE>(handle_), out.data() + done, want, &got, &ov)) {
            return failf(Errc::io, "read of {} bytes at offset {} failed: {}", want, pos, last_error_text());
        }
#else
        const ssize_t got = ::pread(fd_, out.data() + done, out.size() - done, static_cast<off_t>(offset + done));
        if (got < 0) {
            if (errno == EINTR) {
                continue;
            }
            return failf(Errc::io, "read of {} bytes at offset {} failed: {}", out.size() - done, offset + done,
                         errno_text(errno));
        }
#endif
        if (got == 0) {
            return failf(Errc::io, "unexpected end of device at offset {}", offset + done);
        }
        done += static_cast<std::size_t>(got);
    }
    return {};
}

Status FileDevice::raw_write(u64 offset, ByteSpan data) {
    std::size_t done = 0;
    while (done < data.size()) {
#ifdef _WIN32
        OVERLAPPED ov{};
        const u64 pos = offset + done;
        ov.Offset = static_cast<DWORD>(pos & 0xFFFFFFFFULL);
        ov.OffsetHigh = static_cast<DWORD>(pos >> 32);
        DWORD put_n = 0;
        const auto want = static_cast<DWORD>(std::min<std::size_t>(data.size() - done, 1U << 30));
        if (!WriteFile(static_cast<HANDLE>(handle_), data.data() + done, want, &put_n, &ov)) {
            return failf(Errc::io, "write at offset {} failed: {}", pos, last_error_text());
        }
        const auto wrote = static_cast<std::size_t>(put_n);
#else
        const ssize_t w = ::pwrite(fd_, data.data() + done, data.size() - done, static_cast<off_t>(offset + done));
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            return failf(Errc::io, "write at offset {} failed: {}", offset + done, errno_text(errno));
        }
        const auto wrote = static_cast<std::size_t>(w);
#endif
        if (wrote == 0) {
            return failf(Errc::io, "short write at offset {}", offset + done);
        }
        done += wrote;
    }
    return {};
}

namespace {
// A buffer aligned to the sector size. FILE_FLAG_NO_BUFFERING needs aligned buffers.
struct AlignedBuffer {
    explicit AlignedBuffer(std::size_t n, std::size_t align) : storage(n + align) {
        auto p = reinterpret_cast<std::uintptr_t>(storage.data());
        const auto a = (p + align - 1) / align * align;
        data = storage.data() + (a - p);
        size = n;
    }
    Bytes storage;
    std::byte* data = nullptr;
    std::size_t size = 0;
};
} // namespace

Status FileDevice::read(u64 offset, MutableByteSpan out) {
    if (!in_bounds(size_, offset, out.size())) {
        return failf(Errc::out_of_range, "read beyond end of {} (offset {}, length {})", path_.string(), offset,
                     out.size());
    }
    if (!needs_alignment_ || (offset % sector_ == 0 && out.size() % sector_ == 0 &&
                              reinterpret_cast<std::uintptr_t>(out.data()) % sector_ == 0)) {
        return raw_read(offset, out);
    }
    const u64 start = offset / sector_ * sector_;
    const u64 end = align_up(offset + out.size(), sector_);
    AlignedBuffer buf(static_cast<std::size_t>(end - start), sector_);
    if (auto s = raw_read(start, {buf.data, buf.size}); !s) {
        return s;
    }
    std::memcpy(out.data(), buf.data + (offset - start), out.size());
    return {};
}

Status FileDevice::write(u64 offset, ByteSpan data) {
    if (mode_ != OpenMode::read_write) {
        return fail(Errc::permission, "device is open read-only");
    }
    if (!in_bounds(size_, offset, data.size())) {
        return failf(Errc::out_of_range, "write beyond end of device (offset {})", offset);
    }
    if (!needs_alignment_ || (offset % sector_ == 0 && data.size() % sector_ == 0 &&
                              reinterpret_cast<std::uintptr_t>(data.data()) % sector_ == 0)) {
        return raw_write(offset, data);
    }
    const u64 start = offset / sector_ * sector_;
    const u64 end = align_up(offset + data.size(), sector_);
    AlignedBuffer buf(static_cast<std::size_t>(end - start), sector_);
    if (auto s = raw_read(start, {buf.data, buf.size}); !s) {
        return s;
    }
    std::memcpy(buf.data + (offset - start), data.data(), data.size());
    return raw_write(start, {buf.data, buf.size});
}

Status FileDevice::flush() {
    if (mode_ != OpenMode::read_write) {
        return {};
    }
#ifdef _WIN32
    if (!FlushFileBuffers(static_cast<HANDLE>(handle_))) {
        return failf(Errc::io, "flush failed: {}", last_error_text());
    }
#else
    if (::fsync(fd_) != 0) {
        return failf(Errc::io, "fsync failed: {}", errno_text(errno));
    }
#endif
    return {};
}

Status MemoryDevice::read(u64 offset, MutableByteSpan out) {
    if (!in_bounds(data_.size(), offset, out.size())) {
        return failf(Errc::out_of_range, "read beyond end of memory device (offset {}, length {})", offset, out.size());
    }
    std::memcpy(out.data(), data_.data() + offset, out.size());
    return {};
}

Status MemoryDevice::write(u64 offset, ByteSpan in) {
    if (!in_bounds(data_.size(), offset, in.size())) {
        return failf(Errc::out_of_range, "write beyond end of memory device (offset {})", offset);
    }
    std::memcpy(data_.data() + offset, in.data(), in.size());
    return {};
}

Status SubDevice::read(u64 offset, MutableByteSpan out) {
    if (!in_bounds(length_, offset, out.size())) {
        return failf(Errc::out_of_range, "read beyond end of partition (offset {})", offset);
    }
    return base_.read(offset_ + offset, out);
}

Status SubDevice::write(u64 offset, ByteSpan data) {
    if (!in_bounds(length_, offset, data.size())) {
        return failf(Errc::out_of_range, "write beyond end of partition (offset {})", offset);
    }
    return base_.write(offset_ + offset, data);
}

Status OverlayDevice::read(u64 offset, MutableByteSpan out) {
    if (!in_bounds(size(), offset, out.size())) {
        return failf(Errc::out_of_range, "read beyond end of device (offset {})", offset);
    }
    std::shared_lock lock(mutex_);
    if (blocks_.empty()) {
        lock.unlock();
        return base_.read(offset, out);
    }
    std::size_t done = 0;
    while (done < out.size()) {
        const u64 pos = offset + done;
        const u64 blk = pos / block_size;
        const auto in_blk = static_cast<std::size_t>(pos % block_size);
        const std::size_t n = std::min<std::size_t>(out.size() - done, block_size - in_blk);
        if (auto it = blocks_.find(blk); it != blocks_.end()) {
            std::memcpy(out.data() + done, it->second.data() + in_blk, n);
            done += n;
            continue;
        }
        std::size_t run = n;
        u64 next = blk + 1;
        while (done + run < out.size() && !blocks_.contains(next)) {
            run += std::min<std::size_t>(out.size() - done - run, block_size);
            ++next;
        }
        if (auto s = base_.read(pos, out.subspan(done, run)); !s) {
            return s;
        }
        done += run;
    }
    return {};
}

Status OverlayDevice::write(u64 offset, ByteSpan data) {
    if (!in_bounds(size(), offset, data.size())) {
        return failf(Errc::out_of_range, "write beyond end of device (offset {})", offset);
    }
    std::unique_lock lock(mutex_);
    std::size_t done = 0;
    while (done < data.size()) {
        const u64 pos = offset + done;
        const u64 blk = pos / block_size;
        const auto in_blk = static_cast<std::size_t>(pos % block_size);
        const std::size_t n = std::min<std::size_t>(data.size() - done, block_size - in_blk);
        auto it = blocks_.find(blk);
        if (it == blocks_.end()) {
            const u64 start = blk * block_size;
            const auto len = static_cast<std::size_t>(std::min<u64>(block_size, size() - start));
            Bytes b(block_size);
            if (auto s = base_.read(start, std::span(b).first(len)); !s) {
                return s;
            }
            it = blocks_.emplace(blk, std::move(b)).first;
        }
        std::memcpy(it->second.data() + in_blk, data.data() + done, n);
        done += n;
    }
    return {};
}

std::size_t OverlayDevice::dirty_blocks() const {
    std::shared_lock lock(mutex_);
    return blocks_.size();
}

Result<std::vector<OverlayDevice::Extent>> OverlayDevice::changes() const {
    std::shared_lock lock(mutex_);
    std::vector<Extent> out;
    for (const auto& [blk, data] : blocks_) {
        const u64 start = blk * block_size;
        const auto len = static_cast<std::size_t>(std::min<u64>(block_size, size() - start));
        Bytes orig(len);
        if (auto s = base_.read(start, orig); !s) {
            return std::unexpected(s.error());
        }
        std::size_t i = 0;
        while (i < len) {
            if (orig[i] == data[i]) {
                ++i;
                continue;
            }
            std::size_t j = i;
            // Keep a short gap of equal bytes in the extent. This keeps the journal small.
            while (j < len) {
                if (orig[j] != data[j]) {
                    ++j;
                    continue;
                }
                std::size_t k = j;
                while (k < len && orig[k] == data[k] && k - j < 16) {
                    ++k;
                }
                if (k == len || k - j >= 16) {
                    break;
                }
                j = k;
            }
            Extent e{start + i, Bytes(data.begin() + static_cast<std::ptrdiff_t>(i),
                                      data.begin() + static_cast<std::ptrdiff_t>(j))};
            if (!out.empty() && out.back().offset + out.back().data.size() == e.offset) {
                out.back().data.insert(out.back().data.end(), e.data.begin(), e.data.end());
            } else {
                out.push_back(std::move(e));
            }
            i = j;
        }
    }
    return out;
}

#ifdef __linux__
namespace {
// Adds the device of a /sys/block entry and the devices of its partitions (for example
// /sys/block/loop0/loop0p1), because a mount can use a partition of the target.
void add_with_partitions(const std::filesystem::path& sys, std::vector<dev_t>& out) {
    auto read_dev = [&](const std::filesystem::path& p) {
        std::ifstream df(p / "dev");
        unsigned maj = 0;
        unsigned min = 0;
        char colon = 0;
        if (df >> maj >> colon >> min) {
            out.push_back(makedev(maj, min));
        }
    };
    read_dev(sys);
    std::error_code ec;
    for (const auto& e : std::filesystem::directory_iterator(sys, ec)) {
        if (std::filesystem::exists(e.path() / "partition", ec)) {
            read_dev(e.path());
        }
    }
}
// Mountinfo writes a space, a tab, a newline and a backslash in a path as an octal escape
// (for example \040). See proc_pid_mountinfo(5).
std::string unescape_mount_field(std::string_view s) {
    std::string out;
    for (std::size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '\\' && s.size() - i >= 4) {
            const auto oct = [](char c) { return c >= '0' && c <= '7'; };
            if (oct(s[i + 1]) && oct(s[i + 2]) && oct(s[i + 3])) {
                out += static_cast<char>(((s[i + 1] - '0') << 6) | ((s[i + 2] - '0') << 3) | (s[i + 3] - '0'));
                i += 3;
                continue;
            }
        }
        out += s[i];
    }
    return out;
}

// True when the loop device uses the file with this device and inode. LOOP_GET_STATUS64 gives
// them also when the backing file is in another mount namespace or is deleted. When the loop
// device cannot be opened, compare the backing_file path instead.
bool loop_uses(const std::filesystem::path& sys, const struct stat& target) {
    const std::string dev_path = "/dev/" + sys.filename().string();
    const int fd = ::open(dev_path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        loop_info64 info{};
        const int rc = ::ioctl(fd, LOOP_GET_STATUS64, &info);
        ::close(fd);
        if (rc == 0) {
            return info.lo_device == target.st_dev && info.lo_inode == target.st_ino;
        }
    }
    std::ifstream bf(sys / "loop" / "backing_file");
    std::string backing;
    if (!std::getline(bf, backing)) {
        return false;
    }
    struct stat bst{};
    return ::stat(backing.c_str(), &bst) == 0 && bst.st_dev == target.st_dev && bst.st_ino == target.st_ino;
}
} // namespace
#endif

bool is_mounted(const std::filesystem::path& path, std::string* where) {
#ifdef __linux__
    struct stat target{};
    if (::stat(path.c_str(), &target) != 0) {
        return false;
    }
    std::vector<dev_t> devices;
    std::vector<std::string> loop_users; // the loop devices on the image file
    if (S_ISBLK(target.st_mode)) {
        devices.push_back(target.st_rdev);
        std::error_code ec;
        const std::filesystem::path sys =
            std::format("/sys/dev/block/{}:{}", major(target.st_rdev), minor(target.st_rdev));
        if (!std::filesystem::exists(sys / "partition", ec)) {
            add_with_partitions(std::filesystem::canonical(sys, ec), devices);
        }
    } else if (S_ISREG(target.st_mode)) {
        std::error_code ec;
        for (const auto& e : std::filesystem::directory_iterator("/sys/block", ec)) {
            const auto name = e.path().filename().string();
            if (!name.starts_with("loop")) {
                continue;
            }
            if (!std::filesystem::exists(e.path() / "loop", ec)) {
                continue; // no file is attached
            }
            if (loop_uses(e.path(), target)) {
                add_with_partitions(e.path(), devices);
                loop_users.push_back(name);
            }
        }
    }
    // A device-mapper device (kpartx, LVM, dm-crypt) on top of one of these devices is listed in
    // its holders folder. A mount of the holder uses the target too.
    for (std::size_t i = 0; i < devices.size() && i < 4096; ++i) {
        std::error_code ec;
        const std::filesystem::path holders =
            std::format("/sys/dev/block/{}:{}/holders", major(devices[i]), minor(devices[i]));
        for (const auto& h : std::filesystem::directory_iterator(holders, ec)) {
            std::vector<dev_t> found;
            add_with_partitions(h.path(), found);
            for (dev_t d : found) {
                if (std::ranges::find(devices, d) == devices.end()) {
                    devices.push_back(d);
                }
            }
        }
    }
    if (devices.empty() && !S_ISREG(target.st_mode)) {
        return false;
    }
    std::ifstream mi("/proc/self/mountinfo");
    std::string line;
    while (std::getline(mi, line)) {
        // In /proc/self/mountinfo, field 3 is major:minor and field 5 is the mount point.
        std::istringstream ss(line);
        std::string id;
        std::string parent;
        std::string majmin;
        std::string root;
        std::string mnt;
        ss >> id >> parent >> majmin >> root >> mnt;
        mnt = unescape_mount_field(mnt);
        // After the optional fields and " - " come the file system type and the source. A FUSE
        // mount of the image itself (ntfs-3g) has the image as its source.
        if (const auto dash = line.find(" - "); dash != std::string::npos) {
            std::istringstream tail(line.substr(dash + 3));
            std::string fstype;
            std::string source;
            tail >> fstype >> source;
            source = unescape_mount_field(source);
            struct stat sst{};
            if (source.starts_with('/') && ::stat(source.c_str(), &sst) == 0 && sst.st_dev == target.st_dev &&
                sst.st_ino == target.st_ino && S_ISREG(sst.st_mode)) {
                if (where != nullptr) {
                    *where = mnt;
                }
                return true;
            }
        }
        unsigned maj = 0;
        unsigned min = 0;
        if (std::sscanf(majmin.c_str(), "%u:%u", &maj, &min) != 2) {
            continue;
        }
        for (auto d : devices) {
            if (major(d) == maj && minor(d) == min) {
                if (where != nullptr) {
                    *where = mnt;
                }
                return true;
            }
        }
    }
    // A loop device on the image can be mounted in another mount namespace (for example in a
    // container), where this process cannot see the mount. So a loop device on the image is
    // enough to refuse.
    if (!loop_users.empty()) {
        if (where != nullptr) {
            *where = std::format("/dev/{} (a loop device uses the image)", loop_users.front());
        }
        return true;
    }
    return false;
#else
    (void)path;
    (void)where;
    return false;
#endif
}

} // namespace ntfs
