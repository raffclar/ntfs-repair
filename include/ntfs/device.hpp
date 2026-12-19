// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#pragma once

#include "ntfs/core.hpp"

#include <filesystem>
#include <map>
#include <memory>
#include <mutex>
#include <shared_mutex>

namespace ntfs {

// A device that gives random access to bytes: a disk, a partition, an image file or memory.
// Several threads can call read() at the same time.
class Device {
public:
    Device() = default;
    Device(const Device&) = delete;
    Device& operator=(const Device&) = delete;
    Device(Device&&) = delete;
    Device& operator=(Device&&) = delete;
    virtual ~Device() = default;

    [[nodiscard]] virtual u64 size() const noexcept = 0;
    [[nodiscard]] virtual u32 sector_size() const noexcept { return 512; }
    // The byte offset of this device on the physical device (not 0 for a partition or --offset).
    [[nodiscard]] virtual u64 start() const noexcept { return 0; }
    [[nodiscard]] virtual bool writable() const noexcept = 0;
    [[nodiscard]] virtual std::string describe() const = 0;

    virtual Status read(u64 offset, MutableByteSpan out) = 0;
    virtual Status write(u64 offset, ByteSpan data) = 0;
    virtual Status flush() = 0;

    [[nodiscard]] Result<Bytes> read_bytes(u64 offset, std::size_t len) {
        Bytes b(len);
        if (auto s = read(offset, b); !s) {
            return std::unexpected(s.error());
        }
        return b;
    }
};

enum class OpenMode : u8 { read_only, read_write };

// For a write to an image file, open() locks the file. required: refuse when the lock fails for any
// reason. optional: refuse only when another program holds a lock; when the file system cannot
// lock (for example NFS without lockd), continue without a lock.
enum class ImageLock : u8 { required, optional };

// An image file or a raw device. For writes, open() uses O_EXCL on a Linux block device. The
// kernel then refuses the device while a mounted file system uses it. On Windows, open() locks
// and dismounts a volume for writes, and fails when Windows cannot lock it. See
// https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-fsctl_lock_volume
class FileDevice final : public Device {
public:
    static Result<std::unique_ptr<FileDevice>> open(const std::filesystem::path& path, OpenMode mode,
                                                    ImageLock lock = ImageLock::required);
    ~FileDevice() override;

    [[nodiscard]] u64 size() const noexcept override { return size_; }
    [[nodiscard]] u32 sector_size() const noexcept override { return sector_; }
    [[nodiscard]] bool writable() const noexcept override { return mode_ == OpenMode::read_write; }
    [[nodiscard]] std::string describe() const override { return path_.string(); }
    [[nodiscard]] bool is_block_device() const noexcept { return block_; }

    Status read(u64 offset, MutableByteSpan out) override;
    Status write(u64 offset, ByteSpan data) override;
    Status flush() override;

private:
    FileDevice() = default;
    Status raw_read(u64 offset, MutableByteSpan out);
    Status raw_write(u64 offset, ByteSpan data);

    std::filesystem::path path_;
    OpenMode mode_ = OpenMode::read_only;
    u64 size_ = 0;
    u32 sector_ = 512;
    bool block_ = false;
    bool needs_alignment_ = false;
#ifdef _WIN32
    void* handle_ = nullptr;
    bool locked_ = false;
#else
    int fd_ = -1;
#endif
};

class MemoryDevice final : public Device {
public:
    explicit MemoryDevice(u64 size, u32 sector = 512) : data_(size), sector_(sector) {}
    explicit MemoryDevice(Bytes data, u32 sector = 512) : data_(std::move(data)), sector_(sector) {}

    [[nodiscard]] u64 size() const noexcept override { return data_.size(); }
    [[nodiscard]] u32 sector_size() const noexcept override { return sector_; }
    [[nodiscard]] bool writable() const noexcept override { return true; }
    [[nodiscard]] std::string describe() const override { return "<memory>"; }
    Status read(u64 offset, MutableByteSpan out) override;
    Status write(u64 offset, ByteSpan data) override;
    Status flush() override { return {}; }

    [[nodiscard]] Bytes& data() noexcept { return data_; }
    [[nodiscard]] const Bytes& data() const noexcept { return data_; }

private:
    Bytes data_;
    u32 sector_;
};

// A part of another device, for example a partition in a disk image.
class SubDevice final : public Device {
public:
    SubDevice(Device& base, u64 offset, u64 length) : base_(base), offset_(offset), length_(length) {}
    [[nodiscard]] u64 size() const noexcept override { return length_; }
    [[nodiscard]] u32 sector_size() const noexcept override { return base_.sector_size(); }
    [[nodiscard]] u64 start() const noexcept override { return base_.start() + offset_; }
    [[nodiscard]] bool writable() const noexcept override { return base_.writable(); }
    [[nodiscard]] std::string describe() const override {
        return std::format("{} @ offset {}", base_.describe(), offset_);
    }
    Status read(u64 offset, MutableByteSpan out) override;
    Status write(u64 offset, ByteSpan data) override;
    Status flush() override { return base_.flush(); }

private:
    Device& base_;
    u64 offset_;
    u64 length_;
};

// A copy-on-write layer. Writes stay in memory and never go to the base device.
// Dry runs use it. A repair uses it to check its result before the tool writes to the disk.
class OverlayDevice final : public Device {
public:
    static constexpr u32 block_size = 4096;

    explicit OverlayDevice(Device& base) : base_(base) {}
    [[nodiscard]] u64 start() const noexcept override { return base_.start(); }
    [[nodiscard]] u64 size() const noexcept override { return base_.size(); }
    [[nodiscard]] u32 sector_size() const noexcept override { return base_.sector_size(); }
    [[nodiscard]] bool writable() const noexcept override { return true; }
    [[nodiscard]] std::string describe() const override { return std::format("overlay({})", base_.describe()); }
    Status read(u64 offset, MutableByteSpan out) override;
    Status write(u64 offset, ByteSpan data) override;
    Status flush() override { return {}; }

    struct Extent {
        u64 offset;
        Bytes data;
    };
    // Gives the byte ranges that are different from the base device, in order.
    [[nodiscard]] Result<std::vector<Extent>> changes() const;
    [[nodiscard]] std::size_t dirty_blocks() const;
    [[nodiscard]] Device& base() noexcept { return base_; }

private:
    Device& base_;
    mutable std::shared_mutex mutex_;
    std::map<u64, Bytes> blocks_;
};

// Returns true when a mounted file system uses the path, directly or through a loop device.
// Only Linux has this check. On other systems, the function returns false.
[[nodiscard]] bool is_mounted(const std::filesystem::path& path, std::string* where = nullptr);

} // namespace ntfs
