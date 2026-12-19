// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#include "ntfs/runlist.hpp"

#include <algorithm>
#include <iterator>
#include <limits>
#include <optional>

namespace ntfs {

Result<RunList> decode_runlist(ByteSpan mp, u64 lowest_vcn) {
    RunList runs;
    std::size_t pos = 0;
    u64 vcn = lowest_vcn;
    i64 lcn = 0;
    while (true) {
        if (pos >= mp.size()) {
            return fail(Errc::corrupt, "mapping pairs are not terminated");
        }
        const auto h = static_cast<u8>(mp[pos]);
        if (h == 0) {
            break;
        }
        const unsigned len_bytes = h & 0x0FU;
        const unsigned off_bytes = h >> 4U;
        if (len_bytes == 0 || len_bytes > 8 || off_bytes > 8) {
            return failf(Errc::corrupt, "invalid mapping pair header 0x{:02x} at offset {}", h, pos);
        }
        if (!in_bounds(mp.size(), pos + 1, len_bytes + off_bytes)) {
            return fail(Errc::corrupt, "mapping pair runs past the end of the attribute");
        }
        auto read_signed = [&](std::size_t at, unsigned n) {
            u64 v = 0;
            for (unsigned i = 0; i < n; ++i) {
                v |= u64{static_cast<u8>(mp[at + i])} << (8 * i);
            }
            if (n < 8 && (v & (1ULL << (8 * n - 1))) != 0) {
                v |= ~0ULL << (8 * n); // extend the sign bit
            }
            return static_cast<i64>(v);
        };
        const i64 length = read_signed(pos + 1, len_bytes);
        if (length <= 0) {
            return failf(Errc::corrupt, "mapping pair at offset {} has non-positive length {}", pos, length);
        }
        Run r;
        r.vcn = vcn;
        r.length = static_cast<u64>(length);
        if (off_bytes == 0) {
            r.lcn = -1;
        } else {
            const i64 delta = read_signed(pos + 1 + len_bytes, off_bytes);
            const bool overflow = delta > 0 && lcn > std::numeric_limits<i64>::max() - delta;
            const i64 next = overflow ? -1 : lcn + delta;
            if (next < 0) {
                return failf(Errc::corrupt, "mapping pair at offset {} gives a negative or overflowing LCN", pos);
            }
            lcn = next;
            r.lcn = lcn;
        }
        if (vcn + r.length < vcn) {
            return fail(Errc::corrupt, "mapping pairs overflow the VCN range");
        }
        vcn += r.length;
        runs.push_back(r);
        pos += 1 + len_bytes + off_bytes;
    }
    return runs;
}

namespace {
unsigned signed_bytes(i64 v) {
    unsigned n = 1;
    while (n < 8) {
        const i64 lo = -(i64{1} << (8 * n - 1));
        const i64 hi = (i64{1} << (8 * n - 1)) - 1;
        if (v >= lo && v <= hi) {
            break;
        }
        ++n;
    }
    return n;
}
} // namespace

Bytes encode_runlist(std::span<const Run> runs) {
    Bytes out;
    i64 prev = 0;
    for (const auto& r : runs) {
        const auto len = static_cast<i64>(r.length);
        const unsigned lb = signed_bytes(len);
        unsigned ob = 0;
        i64 delta = 0;
        if (!r.sparse()) {
            delta = r.lcn - prev;
            ob = signed_bytes(delta);
            prev = r.lcn;
        }
        out.push_back(static_cast<std::byte>((ob << 4U) | lb));
        for (unsigned i = 0; i < lb; ++i) {
            out.push_back(static_cast<std::byte>((static_cast<u64>(len) >> (8 * i)) & 0xFF));
        }
        for (unsigned i = 0; i < ob; ++i) {
            out.push_back(static_cast<std::byte>((static_cast<u64>(delta) >> (8 * i)) & 0xFF));
        }
    }
    out.push_back(std::byte{0});
    return out;
}

u64 runlist_clusters(std::span<const Run> runs) noexcept {
    u64 n = 0;
    for (const auto& r : runs) {
        n += r.length;
    }
    return n;
}

const Run* runlist_find(std::span<const Run> runs, u64 vcn) noexcept {
    // The first run that starts after vcn. The run before it is the only one that can hold vcn.
    auto it = std::ranges::upper_bound(runs, vcn, {}, &Run::vcn);
    if (it == runs.begin()) {
        return nullptr;
    }
    const Run& r = *std::prev(it);
    return vcn - r.vcn < r.length ? &r : nullptr;
}

std::optional<i64> runlist_lookup(std::span<const Run> runs, u64 vcn) noexcept {
    const Run* r = runlist_find(runs, vcn);
    if (r == nullptr) {
        return std::nullopt;
    }
    if (r->sparse()) {
        return -1;
    }
    const u64 delta = vcn - r->vcn;
    if (r->lcn < 0 || delta > static_cast<u64>(std::numeric_limits<i64>::max() - r->lcn)) {
        return std::nullopt;
    }
    return r->lcn + static_cast<i64>(delta);
}

void runlist_normalize(RunList& runs) {
    RunList out;
    for (const auto& r : runs) {
        if (!out.empty()) {
            auto& b = out.back();
            const bool both_sparse = b.sparse() && r.sparse();
            // Unsigned arithmetic: a crafted length cannot overflow a signed value.
            const bool contiguous = !b.sparse() && !r.sparse() && b.lcn >= 0 && r.lcn >= 0 &&
                                    static_cast<u64>(b.lcn) + b.length == static_cast<u64>(r.lcn);
            if (b.vcn + b.length == r.vcn && (both_sparse || contiguous)) {
                b.length += r.length;
                continue;
            }
        }
        out.push_back(r);
    }
    runs = std::move(out);
}

} // namespace ntfs
