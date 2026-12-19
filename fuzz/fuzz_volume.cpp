// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
// Applies the fuzzer input as patches to a filled volume, then checks and repairs the volume.
// When a repair says that the volume is clean, the volume must be clean.
#include "support.hpp"

#include "ntfs/repair.hpp"

#include <cstddef>
#include <cstdint>
#include <cstdlib>

namespace {
const ntfs::Bytes& base() {
    static const ntfs::Bytes image = [] {
        auto dev = ntfs::test::make_volume({}, 4ULL << 20, true, 40);
        return dev ? (*dev)->data() : ntfs::Bytes{};
    }();
    return image;
}
} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    ntfs::MemoryDevice dev(base());
    auto& img = dev.data();
    // Each patch has 3 bytes of offset (in units of 8 bytes, to reach all 4 MiB), 1 byte of
    // length, then the bytes.
    std::size_t i = 0;
    while (i + 4 <= size) {
        const std::size_t off =
            ((std::size_t{data[i]} << 16) | (std::size_t{data[i + 1]} << 8) | data[i + 2]) * 8 % img.size();
        const std::size_t len = std::min<std::size_t>({data[i + 3] % 32U, size - i - 4, img.size() - off});
        std::memcpy(img.data() + off, data + i + 4, len);
        i += 4 + len;
    }
    ntfs::CheckOptions co;
    co.threads = 1;
    if (!ntfs::check_volume(dev, co)) {
        return 0;
    }
    ntfs::OverlayDevice ov(dev);
    ntfs::RepairOptions ro;
    ro.check = co;
    if (auto rep = ntfs::repair_volume(ov, ro); rep && rep->clean) {
        auto again = ntfs::check_volume(ov, co);
        if (!again || again->count_at_least(ntfs::Severity::minor) != 0) {
            std::abort();
        }
    }
    return 0;
}
