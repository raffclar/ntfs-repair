// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
// One target for the small parsers. The first byte selects the parser, the rest is its input.
#include "ntfs/attrs.hpp"
#include "ntfs/boot.hpp"
#include "ntfs/device.hpp"
#include "ntfs/logfile.hpp"
#include "ntfs/partition.hpp"
#include "ntfs/security.hpp"
#include "ntfs/upcase.hpp"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size == 0) {
        return 0;
    }
    const ntfs::ByteSpan in(reinterpret_cast<const std::byte*>(data + 1), size - 1);
    switch (data[0] % 6) {
    case 0: {
        std::vector<ntfs::BootProblem> problems;
        (void)ntfs::parse_boot_sector(in, &problems);
        break;
    }
    case 1: {
        // The partition table: the input is the start of a disk. Both sector sizes are tried.
        ntfs::MemoryDevice d512(ntfs::Bytes(in.begin(), in.end()), 512);
        (void)ntfs::list_partitions(d512);
        ntfs::MemoryDevice d4k(ntfs::Bytes(in.begin(), in.end()), 4096);
        (void)ntfs::list_partitions(d4k);
        break;
    }
    case 2: (void)ntfs::inspect_logfile(in); break;
    case 3:
        (void)ntfs::validate_security_descriptor(in);
        (void)ntfs::scan_sds(in);
        break;
    case 4: (void)ntfs::parse_attribute_list(in); break;
    default: {
        if (auto up = ntfs::Upcase::from_bytes(in); up) {
            // Compare the two halves of the input as names.
            // Copy the bytes: the input is not aligned for char16_t.
            std::u16string all(in.size() / 2, u'\0');
            std::memcpy(all.data(), in.data(), all.size() * 2);
            const auto half = all.size() / 2;
            (void)up->compare_names(std::u16string_view(all).substr(0, half), std::u16string_view(all).substr(half));
        }
        break;
    }
    }
    return 0;
}
