// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#pragma once

#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <expected>
#include <format>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace ntfs {

using u8 = std::uint8_t;
using u16 = std::uint16_t;
using u32 = std::uint32_t;
using u64 = std::uint64_t;
using i8 = std::int8_t;
using i16 = std::int16_t;
using i32 = std::int32_t;
using i64 = std::int64_t;

using Bytes = std::vector<std::byte>;
using ByteSpan = std::span<const std::byte>;
using MutableByteSpan = std::span<std::byte>;

enum class Errc : u8 {
    io,
    out_of_range,
    corrupt,
    unsupported,
    no_space,
    invalid_argument,
    busy,
    permission,
    verification_failed,
};

struct Error {
    Errc code = Errc::corrupt;
    std::string message;

    [[nodiscard]] static Error make(Errc c, std::string msg) { return Error{c, std::move(msg)}; }
};

template <typename T>
using Result = std::expected<T, Error>;
using Status = std::expected<void, Error>;

[[nodiscard]] inline std::unexpected<Error> fail(Errc c, std::string msg) {
    return std::unexpected(Error{c, std::move(msg)});
}

template <typename... Args>
[[nodiscard]] std::unexpected<Error> failf(Errc c, std::format_string<Args...> fmt, Args&&... args) {
    return std::unexpected(Error{c, std::format(fmt, std::forward<Args>(args)...)});
}

[[nodiscard]] constexpr std::string_view to_string(Errc c) noexcept {
    switch (c) {
    case Errc::io: return "I/O error";
    case Errc::out_of_range: return "out of range";
    case Errc::corrupt: return "corrupt structure";
    case Errc::unsupported: return "unsupported";
    case Errc::no_space: return "no space";
    case Errc::invalid_argument: return "invalid argument";
    case Errc::busy: return "device busy";
    case Errc::permission: return "permission denied";
    case Errc::verification_failed: return "verification failed";
    }
    return "unknown";
}

// NTFS keeps all integers in little-endian byte order, on all platforms.

template <typename T>
    requires std::is_integral_v<T>
[[nodiscard]] constexpr T from_le(T v) noexcept {
    if constexpr (std::endian::native == std::endian::big && sizeof(T) > 1) {
        return std::byteswap(v);
    } else {
        return v;
    }
}

template <typename T>
    requires std::is_integral_v<T>
[[nodiscard]] inline T load_le(const std::byte* p) noexcept {
    T v{};
    std::memcpy(&v, p, sizeof(T));
    return from_le(v);
}

template <typename T>
    requires std::is_integral_v<T>
inline void store_le(std::byte* p, T v) noexcept {
    v = from_le(v);
    std::memcpy(p, &v, sizeof(T));
}

// Reads a value at off. Gives an error when the value is not fully in the buffer.
template <typename T>
    requires std::is_integral_v<T>
[[nodiscard]] inline Result<T> read_le(ByteSpan buf, std::size_t off) {
    if (off > buf.size() || buf.size() - off < sizeof(T)) {
        return failf(Errc::out_of_range, "read of {} bytes at offset {} exceeds buffer of {} bytes", sizeof(T), off,
                     buf.size());
    }
    return load_le<T>(buf.data() + off);
}

// Reads a value at off without a bounds check. Use it only after you checked the range.
template <typename T>
    requires std::is_integral_v<T>
[[nodiscard]] inline T get(ByteSpan buf, std::size_t off) noexcept {
    return load_le<T>(buf.data() + off);
}

template <typename T>
    requires std::is_integral_v<T>
inline void put(MutableByteSpan buf, std::size_t off, T v) noexcept {
    // A write past the end is a program error. Stop, and do not damage memory (or a volume).
    if (off > buf.size() || buf.size() - off < sizeof(T)) [[unlikely]] {
        std::abort();
    }
    store_le<T>(buf.data() + off, v);
}

[[nodiscard]] constexpr bool in_bounds(std::size_t size, std::size_t off, std::size_t len) noexcept {
    return off <= size && len <= size - off;
}

[[nodiscard]] constexpr u64 align_up(u64 v, u64 a) noexcept {
    return (v + a - 1) / a * a;
}
[[nodiscard]] constexpr u64 div_ceil(u64 v, u64 a) noexcept {
    return (v + a - 1) / a;
}

// A file reference: the record number in the low 48 bits, the sequence number in the high 16 bits.
// See https://learn.microsoft.com/en-us/windows/win32/devnotes/mft-segment-reference
struct FileRef {
    u64 raw = 0;

    constexpr FileRef() = default;
    constexpr explicit FileRef(u64 r) : raw(r) {}
    constexpr FileRef(u64 record, u16 seq) : raw((record & 0x0000'FFFF'FFFF'FFFFULL) | (u64{seq} << 48)) {}

    [[nodiscard]] constexpr u64 record() const noexcept { return raw & 0x0000'FFFF'FFFF'FFFFULL; }
    [[nodiscard]] constexpr u16 sequence() const noexcept { return static_cast<u16>(raw >> 48); }
    constexpr auto operator<=>(const FileRef&) const = default;
};

// NTFS keeps names as UTF-16LE. A name can contain a surrogate that has no pair.

[[nodiscard]] std::u16string read_utf16(ByteSpan buf, std::size_t off, std::size_t chars);
void write_utf16(MutableByteSpan buf, std::size_t off, std::u16string_view s);
[[nodiscard]] std::string to_utf8(std::u16string_view s);
[[nodiscard]] std::u16string from_utf8(std::string_view s);

[[nodiscard]] std::string hex(ByteSpan data, std::size_t max = 64);

// CRC-32 (IEEE 802.3). The undo journal uses it.
[[nodiscard]] u32 crc32(ByteSpan data, u32 seed = 0) noexcept;

} // namespace ntfs
