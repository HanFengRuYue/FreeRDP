include(ExternalProject)
include(DepVersions)

# Map Android ABI to FFmpeg cross-compile names
set(FFMPEG_EXTRA_ARGS "")
if(ANDROID_ABI STREQUAL "arm64-v8a")
  set(FFMPEG_ARCH "aarch64")
  list(APPEND FFMPEG_EXTRA_ARGS "--cpu=armv8-a;--enable-neon;--enable-asm;--enable-inline-asm")
  set(FFMPEG_LDFLAGS "-march=armv8-a")
  set(FFMPEG_BIGENDIAN "no")
  set(FFMPEG_CLANG_TARGET "aarch64-linux-android${NDK_API_LEVEL}")
elseif(ANDROID_ABI STREQUAL "armeabi-v7a")
  set(FFMPEG_ARCH "arm")
  list(APPEND FFMPEG_EXTRA_ARGS "--cpu=armv7-a;--enable-neon;--enable-asm;--enable-inline-asm")
  set(FFMPEG_LDFLAGS "-march=armv7-a -mfpu=neon -mfloat-abi=softfp -Wl,--fix-cortex-a8")
  set(FFMPEG_BIGENDIAN "")
  set(FFMPEG_CLANG_TARGET "armv7a-linux-androideabi${NDK_API_LEVEL}")
elseif(ANDROID_ABI STREQUAL "x86_64")
  set(FFMPEG_ARCH "x86_64")
  # FFmpeg x86 asm contains non-PIC relocations that cannot be linked into libfreerdp3.so.
  list(APPEND FFMPEG_EXTRA_ARGS "--cpu=x86-64;--disable-neon;--disable-asm;--disable-inline-asm")
  # ASM OFF for x86_64: FFmpeg's hand-written x86 asm (libavutil/x86/x86inc.asm) references
  # global constants (ff_pw_1, ff_pw_4, …) with R_X86_64_PC32 relocations. Our static FFmpeg
  # links INTO the PIC shared lib libfreerdp3.so, and ld.lld rejects PC32 against preemptible
  # globals there ("relocation R_X86_64_PC32 cannot be used against symbol 'ff_pw_1'; recompile
  # with -fPIC"), even with --enable-pic. Same fix as x86 (FFmpeg #4928): software decode only.
  # x86_64 is overwhelmingly emulators, so losing SIMD on the H.264 software path is acceptable.
  set(FFMPEG_LDFLAGS "-march=x86-64")
  set(FFMPEG_BIGENDIAN "")
  set(FFMPEG_CLANG_TARGET "x86_64-linux-android${NDK_API_LEVEL}")
elseif(ANDROID_ABI STREQUAL "x86")
  set(FFMPEG_ARCH "x86")
  list(APPEND FFMPEG_EXTRA_ARGS "--cpu=i686;--disable-neon;--disable-asm;--disable-inline-asm") # FFmpeg issue #4928
  set(FFMPEG_LDFLAGS "-march=i686")
  set(FFMPEG_BIGENDIAN "")
  set(FFMPEG_CLANG_TARGET "i686-linux-android${NDK_API_LEVEL}")
elseif(ANDROID_ABI STREQUAL "riscv64")
  set(FFMPEG_ARCH "riscv64")
  list(APPEND FFMPEG_EXTRA_ARGS "--disable-neon;--disable-asm;--disable-inline-asm") # FFmpeg issue #4928
  set(FFMPEG_BIGENDIAN "")
  set(FFMPEG_CLANG_TARGET "riscv64-linux-android${NDK_API_LEVEL}")
else()
  message(FATAL_ERROR "ExternalFFmpeg: unsupported ABI '${ANDROID_ABI}'")
endif()
string(APPEND FFMPEG_LDFLAGS " -Wl,-z,max-page-size=16384")

set(NDK_TOOLCHAIN_BIN "${NDK_ROOT}/toolchains/llvm/prebuilt/${NDK_HOST_PLATFORM}/bin")
set(NDK_SYSROOT "${NDK_ROOT}/toolchains/llvm/prebuilt/${NDK_HOST_PLATFORM}/sysroot")

set(FFMPEG_CC "${NDK_TOOLCHAIN_BIN}/${FFMPEG_CLANG_TARGET}-clang")
set(FFMPEG_CXX "${NDK_TOOLCHAIN_BIN}/${FFMPEG_CLANG_TARGET}-clang++")

find_package(PkgConfig REQUIRED)

# Conditionally add ac_cv_c_bigendian env var (arm64 only)
if(FFMPEG_BIGENDIAN STREQUAL "no")
  set(FFMPEG_BIGENDIAN_ENV "ac_cv_c_bigendian=no")
else()
  set(FFMPEG_BIGENDIAN_ENV "")
endif()

# PocketRDP AVC444 experiment (2026-05): minimal STATIC FFmpeg = H.264 software decoder + swscale
# only. Rationale:
#  - STATIC (--disable-shared --enable-static): a shared FFmpeg bakes versioned SONAMEs
#    (libavcodec.so.61) into libfreerdp3 as DT_NEEDED, which Android can't package; static links it
#    straight into libfreerdp3.so (PIC), no extra .so, no soname problem. The 16 KB page alignment
#    then comes for free from libfreerdp3's own link flags.
#  - No libopus / libopenh264 / mediacodec / audio: this build runs with WITH_OPENH264=OFF, so the
#    openh264 + opus ExternalProjects don't exist (DEPENDS removed). We only need FFmpeg's native
#    software h264 decoder + swscale to test whether FFmpeg's decode/stride avoids the AVC444
#    chroma-combine corruption seen with the OpenH264 backend.
ExternalProject_Add(
  ffmpeg
  INSTALL_DIR ${DEPS_INSTALL_DIR}
  DOWNLOAD_EXTRACT_TIMESTAMP OFF
  SOURCE_DIR ${CMAKE_SOURCE_DIR}/external/ffmpeg
  BINARY_DIR ${CMAKE_BINARY_DIR}/external/ffmpeg
  URL https://github.com/FFmpeg/FFmpeg/archive/refs/tags/${FFMPEG_VERSION}.tar.gz
  URL_HASH ${FFMPEG_HASH}
  TIMEOUT 60
  INACTIVITY_TIMEOUT 30
  LIST_SEPARATOR |
  CONFIGURE_COMMAND
    ${CMAKE_COMMAND} -E env "PATH=${NDK_TOOLCHAIN_BIN}:$ENV{PATH}"
    "PKG_CONFIG_LIBDIR=${DEPS_INSTALL_DIR}/${CMAKE_INSTALL_LIBDIR}/pkgconfig" ${FFMPEG_BIGENDIAN_ENV}
    <SOURCE_DIR>/configure --cross-prefix=${NDK_TOOLCHAIN_BIN}/llvm- --cc=${FFMPEG_CC} --cxx=${FFMPEG_CXX}
    --pkg-config=${PKG_CONFIG_EXECUTABLE} --sysroot=${NDK_SYSROOT} --arch=${FFMPEG_ARCH}
    --extra-cflags="-DNDEBUG" --extra-ldflags="${FFMPEG_LDFLAGS}" ${FFMPEG_EXTRA_ARGS} --target-os=android
    --enable-cross-compile --enable-pic --disable-shared --enable-static
    --disable-vulkan --disable-stripping --disable-debug --disable-programs --disable-doc --disable-avdevice --disable-avfilter
    --disable-avformat --disable-everything
    --enable-decoder=h264 --enable-parser=h264
    --prefix=${DEPS_INSTALL_DIR} --libdir=${DEPS_INSTALL_DIR}/${CMAKE_INSTALL_LIBDIR}
  BUILD_COMMAND ${CMAKE_COMMAND} -E env "PATH=${NDK_TOOLCHAIN_BIN}:$ENV{PATH}" make -j
  INSTALL_COMMAND ${CMAKE_COMMAND} -E env "PATH=${NDK_TOOLCHAIN_BIN}:$ENV{PATH}" make -j install
)
