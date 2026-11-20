include(ExternalProject)

find_package(PkgConfig REQUIRED)

set(FREERDP_PREFIX_PATH
    "${DEPS_INSTALL_DIR};${DEPS_INSTALL_DIR}/${CMAKE_INSTALL_LIBDIR}/cmake;${DEPS_INSTALL_DIR}/${CMAKE_INSTALL_LIBDIR};${DEPS_INSTALL_DIR}/${CMAKE_INSTALL_LIBDIR}/pkgconfig;${DEPS_INSTALL_DIR};${DEPS_INSTALL_DIR}/${CMAKE_INSTALL_DATAROOTDIR}"
)

string(REPLACE ";" "|" FREERDP_PREFIX_PATH "${FREERDP_PREFIX_PATH}")
# -Wl,-z,max-page-size=16384 is required for Android 15+ (SDK 35+) 16 KB page-size devices.
# This explicit list overrides CMAKE_SHARED_LINKER_FLAGS_INIT from the NDK toolchain,
# so the 16 KB flag has to be re-appended here.
set(FREERDP_LINKER_FLAGS "-L${DEPS_INSTALL_DIR}/${CMAKE_INSTALL_LIBDIR} -Wl,-z,max-page-size=16384")

set(FREERDP_EXTRA_CMAKE_ARGS
    -DWITHOUT_WINPR_3x_DEPRECATED:BOOL=ON
    -DWITHOUT_FREERDP_3x_DEPRECATED:BOOL=ON
    -DWITH_CLIENT_SDL:BOOL=OFF
    -DWITH_SAMPLE:BOOL=OFF
    -DWITH_SERVER:BOOL=OFF
    -DWITH_MANPAGES:BOOL=OFF
    -DWITH_SYSTEMD:BOOL=OFF
    # Toolchain
    -DPKG_CONFIG_EXECUTABLE:FILEPATH=${PKG_CONFIG_EXECUTABLE}
    -DANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES:BOOL=ON
    -DCMAKE_SHARED_LINKER_FLAGS:STRING=${FREERDP_LINKER_FLAGS}
    -DCMAKE_MODULE_LINKER_FLAGS:STRING=${FREERDP_LINKER_FLAGS}
    -DCMAKE_EXE_LINKER_FLAGS:STRING=${FREERDP_LINKER_FLAGS}
    # Internal crypto
    -DWITH_INTERNAL_RC4:BOOL=ON
    -DWITH_INTERNAL_MD4:BOOL=ON
    -DWITH_INTERNAL_MD5:BOOL=ON
    # SSL backend
    -DWITH_OPENSSL:BOOL=${WITH_OPENSSL}
    # Codecs
    # MediaCodec forced ON here (not via the gradle cmake-args) ON PURPOSE: passing -DWITH_MEDIACODEC
    # through core-rdp/build.gradle.kts would change AGP's CMake config hash and trigger a full
    # superbuild re-download/rebuild of every dep (openssl/ffmpeg/cjson) for all four ABIs — fatal on a
    # China network. Setting it in this .cmake (a build INPUT, not part of the config hash) keeps the
    # hash stable so cached deps are reused; only FreeRDP rebuilds (it gains h264_mediacodec.c + links
    # the system libmediandk). h264.c orders subsystems MediaCodec → OpenH264 → FFmpeg and takes the
    # first whose Init() succeeds, so this makes hardware decode PRIMARY with FFmpeg as the auto-fallback.
    -DWITH_MEDIACODEC:BOOL=ON
    -DWITH_FFMPEG:BOOL=${WITH_FFMPEG}
    -DWITH_SWSCALE:BOOL=${WITH_FFMPEG}
    # Register FFmpeg as the H.264 VIDEO decoder subsystem (g_Subsystem_libavcodec). DSP/audio via
    # FFmpeg stays OFF — our minimal static FFmpeg only carries the h264 decoder + swscale.
    -DWITH_VIDEO_FFMPEG:BOOL=${WITH_FFMPEG}
    -DWITH_DSP_FFMPEG:BOOL=OFF
    -DWITH_OPENH264:BOOL=${WITH_OPENH264}
    # MUST dlopen openh264 at runtime (default is OFF = direct link). A direct link bakes the
    # versioned SONAME libopenh264.so.7 into libfreerdp3.so as a DT_NEEDED, which Android's APK
    # packaging can't satisfy (only lib<name>.so is installed) → libfreerdp3.so fails to dlopen.
    # Loading mode instead probes a name list ending in the unversioned libopenh264.so, which we
    # ship in jniLibs. (issue #1 H.264 / AVC444)
    -DWITH_OPENH264_LOADING:BOOL=${WITH_OPENH264}
    -DWITH_VAAPI_H264_ENCODING:BOOL=OFF
    # Image formats
    -DWINPR_UTILS_IMAGE_PNG:BOOL=${WITH_PNG}
    -DWINPR_UTILS_IMAGE_WEBP:BOOL=${WITH_WEBP}
    -DWINPR_UTILS_IMAGE_JPEG:BOOL=${WITH_JPEG}
    # Audio
    -DWITH_OPUS:BOOL=${WITH_OPUS}
    # JSON
    -DWITH_CJSON_REQUIRED:BOOL=${WITH_CJSON}
    -DWITH_VERBOSE_WINPR_ASSERT:BOOL=OFF
    # PocketRDP exposes only playback, clipboard, phone-storage drive, display-control and touch
    # redirection. Remove sensitive device redirection clients that a future argument/configuration
    # mistake could otherwise activate. rdpsnd/cliprdr/rdpdr/drive/disp/rdpei stay enabled.
    -DCHANNEL_AUDIN_CLIENT:BOOL=OFF
    -DCHANNEL_PRINTER_CLIENT:BOOL=OFF
    -DCHANNEL_RDPECAM_CLIENT:BOOL=OFF
    -DCHANNEL_SMARTCARD_CLIENT:BOOL=OFF
    -DCHANNEL_SERIAL_CLIENT:BOOL=OFF
    -DCHANNEL_PARALLEL_CLIENT:BOOL=OFF
    -DCHANNEL_URBDRC_CLIENT:BOOL=OFF
    -DCHANNEL_SSHAGENT_CLIENT:BOOL=OFF
    -DCHANNEL_LOCATION_CLIENT:BOOL=OFF
)

ExternalProject_Add(
  freerdp
  DOWNLOAD_EXTRACT_TIMESTAMP OFF
  SOURCE_DIR ${FREERDP_SOURCE_DIR}
  LIST_SEPARATOR |
  CMAKE_ARGS ${ANDROID_CMAKE_ARGS} -DCMAKE_PREFIX_PATH:PATH=${FREERDP_PREFIX_PATH} ${FREERDP_EXTRA_CMAKE_ARGS}
  DEPENDS ${ANDROID_NATIVE_DEPS}
  # Tell Ninja these files are produced by this ExternalProject so it
  # doesn't complain about missing inputs when linking freerdp-android.so
  BUILD_BYPRODUCTS
    ${DEPS_INSTALL_DIR}/${CMAKE_INSTALL_LIBDIR}/libfreerdp3.so
    ${DEPS_INSTALL_DIR}/${CMAKE_INSTALL_LIBDIR}/libfreerdp-client3.so
    ${DEPS_INSTALL_DIR}/${CMAKE_INSTALL_LIBDIR}/libwinpr3.so
)

file(MAKE_DIRECTORY ${DEPS_INSTALL_DIR}/${CMAKE_INSTALL_INCLUDEDIR}
     ${DEPS_INSTALL_DIR}/${CMAKE_INSTALL_INCLUDEDIR}/freerdp3 ${DEPS_INSTALL_DIR}/${CMAKE_INSTALL_INCLUDEDIR}/winpr3
)

add_library(freerdp3-lib SHARED IMPORTED GLOBAL)
set_target_properties(
  freerdp3-lib PROPERTIES IMPORTED_LOCATION "${DEPS_INSTALL_DIR}/${CMAKE_INSTALL_LIBDIR}/libfreerdp3.so"
                          INTERFACE_INCLUDE_DIRECTORIES "${DEPS_INSTALL_DIR}/${CMAKE_INSTALL_INCLUDEDIR}/freerdp3"
)
add_dependencies(freerdp3-lib freerdp)

add_library(freerdp-client3-lib SHARED IMPORTED GLOBAL)
set_target_properties(
  freerdp-client3-lib
  PROPERTIES IMPORTED_LOCATION "${DEPS_INSTALL_DIR}/${CMAKE_INSTALL_LIBDIR}/libfreerdp-client3.so"
             INTERFACE_INCLUDE_DIRECTORIES "${DEPS_INSTALL_DIR}/${CMAKE_INSTALL_INCLUDEDIR}/freerdp3"
)
add_dependencies(freerdp-client3-lib freerdp)

add_library(winpr3-lib SHARED IMPORTED GLOBAL)
set_target_properties(
  winpr3-lib PROPERTIES IMPORTED_LOCATION "${DEPS_INSTALL_DIR}/${CMAKE_INSTALL_LIBDIR}/libwinpr3.so"
                        INTERFACE_INCLUDE_DIRECTORIES "${DEPS_INSTALL_DIR}/${CMAKE_INSTALL_INCLUDEDIR}/winpr3"
)
add_dependencies(winpr3-lib freerdp)
