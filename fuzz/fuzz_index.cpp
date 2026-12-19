// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#include "ntfs/index.hpp"

#include <cstddef>
#include <cstdint>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const ntfs::ByteSpan in(reinterpret_cast<const std::byte*>(data), size);
    std::vector<std::string> problems;
    (void)ntfs::parse_index_root(in, problems);
    ntfs::Bytes block(4096);
    std::memcpy(block.data(), data, std::min<std::size_t>(size, block.size()));
    for (const bool view : {false, true}) {
        (void)ntfs::parse_index_block(block, 0, view, problems);
    }
    static const auto upcase = ntfs::Upcase::build_default();
    const ntfs::Collator c(ntfs::Collation::file_name, &upcase);
    const auto half = size / 2;
    (void)c.compare(in.first(half), in.subspan(half));
    return 0;
}
