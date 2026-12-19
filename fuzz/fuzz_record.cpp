// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#include "ntfs/fixup.hpp"
#include "ntfs/record.hpp"

#include <cstddef>
#include <cstdint>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    for (const std::size_t rs : {std::size_t{1024}, std::size_t{4096}}) {
        ntfs::Bytes rec(rs);
        std::memcpy(rec.data(), data, std::min(size, rs));
        if (auto s = ntfs::apply_fixups(rec); !s) {
            continue;
        }
        if (auto p = ntfs::parse_record(rec, 30, 1ULL << 20); p) {
            (void)ntfs::serialize_record(p->record, static_cast<ntfs::u32>(rs));
        }
    }
    return 0;
}
