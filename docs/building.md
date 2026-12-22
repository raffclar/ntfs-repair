# Build from source

You need CMake 3.28 or later, Ninja, [vcpkg](https://github.com/microsoft/vcpkg), and a C++26 compiler: GCC 14 or Clang 23 (both tested),
or a current MSVC (Visual Studio 2022 or later; CI builds with the compiler of the `windows-2025` runner).

```sh
export VCPKG_ROOT=~/vcpkg              # a clone of microsoft/vcpkg
cmake --preset gcc-release             # Linux; on Windows use msvc-release
cmake --build --preset gcc-release
ctest --preset gcc-release
```

```sh
git ls-files -z -- '*.cpp' '*.hpp' | xargs -0 clang-format -i
```
