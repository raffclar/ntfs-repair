// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#include "ntfs/runlist.hpp"

#include <cstddef>
#include <cstdint>
#include <cstdlib>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const ntfs::ByteSpan in(reinterpret_cast<const std::byte*>(data), size);
    auto runs = ntfs::decode_runlist(in, 0);
    if (runs) {
        // Every decoded runlist must encode and decode to the same runs.
        auto again = ntfs::decode_runlist(ntfs::encode_runlist(*runs), 0);
        if (!again || *again != *runs) {
            std::abort();
        }
        // A lookup at each run start, inside it and past its end must not overflow (UBSan).
        for (const auto& r : *runs) {
            (void)ntfs::runlist_lookup(*runs, r.vcn);
            (void)ntfs::runlist_lookup(*runs, r.vcn + r.length / 2);
            (void)ntfs::runlist_lookup(*runs, r.vcn + r.length);
        }
    }
    return 0;
}
