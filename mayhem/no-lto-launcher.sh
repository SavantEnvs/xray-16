#!/usr/bin/env bash
# CMake compiler launcher: upstream force-enables ThinLTO for Release (cmake/XRay.Build.cmake sets
# CMAKE_INTERPROCEDURAL_OPTIMIZATION_RELEASE as a normal variable, so no -D can turn it off). The
# fuzz harnesses link the static engine libraries with the system linker, which cannot read LTO
# bitcode, so append -fno-lto (last flag wins) to every compile.
exec "$@" -fno-lto
