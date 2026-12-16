
cmake_minimum_required(VERSION 3.16)
project(tpm-pin VERSION 1.0.13 LANGUAGES C)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

option(BUILD_GUI_ONLY "Build only the GUI application and desktop integration assets (e.g. for Flatpak)" OFF)
option(INSTALL_PAM_CONFIGS "Install pam-auth-update profile (Debian/Ubuntu)" ON)
option(BUILD_COSMIC_APPLET "Build native Rust/libcosmic COSMIC Panel applet when cargo is available" ON)

if(NOT BUILD_GUI_ONLY AND CMAKE_INSTALL_PREFIX_INITIALIZED_TO_DEFAULT)
    set(CMAKE_INSTALL_PREFIX "/usr" CACHE PATH "System installation prefix" FORCE)
endif()

if(NOT DEFINED CMAKE_INSTALL_LIBEXECDIR AND (EXISTS "/etc/arch-release" OR EXISTS "/etc/os-release"))
    set(_IS_ARCH_LIKE FALSE)
    if(EXISTS "/etc/arch-release")
        set(_IS_ARCH_LIKE TRUE)
    elseif(EXISTS "/etc/os-release")
        file(READ "/etc/os-release" _OS_RELEASE_CONTENT)
        if(_OS_RELEASE_CONTENT MATCHES "ID=\"?arch\"?" OR _OS_RELEASE_CONTENT MATCHES "ID_LIKE=.*arch")
            set(_IS_ARCH_LIKE TRUE)
        endif()
    endif()
    if(_IS_ARCH_LIKE)
        set(CMAKE_INSTALL_LIBEXECDIR "lib/tpm-pin" CACHE PATH "Helper binary directory")
    endif()
endif()

include(GNUInstallDirs)

if(NOT BUILD_GUI_ONLY)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        add_compile_options(-Wall -Wextra -Wformat=2 -Wformat-security -Werror=format-security -fstack-protector-strong)
        add_link_options(-Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack)
    endif()

    include_directories(
        ${CMAKE_CURRENT_SOURCE_DIR}/include
    )

    find_path(SYS_TSS2_INCLUDE_DIR NAMES tss2/tss2_esys.h)
    find_path(SYS_PAM_INCLUDE_DIR NAMES security/pam_modules.h)
    if(NOT SYS_TSS2_INCLUDE_DIR OR NOT SYS_PAM_INCLUDE_DIR)
        message(STATUS "System TSS2 or PAM development headers not found; using bundled compat headers")
        include_directories(AFTER SYSTEM ${CMAKE_CURRENT_SOURCE_DIR}/include/compat)
    endif()

    find_package(OpenSSL REQUIRED)

    find_library(PAM_LIB NAMES pam libpam.so.0 pam.so.0
        PATHS /usr/lib/${CMAKE_LIBRARY_ARCHITECTURE} /usr/lib64 /usr/lib /usr/local/lib
    )
    if(NOT PAM_LIB)
        message(FATAL_ERROR "Could not find PAM library (libpam.so or libpam.so.0)")
    endif()

    find_library(TSS2_ESYS_LIB NAMES tss2-esys libtss2-esys.so.0 tss2-esys.so.0
        PATHS /usr/lib/${CMAKE_LIBRARY_ARCHITECTURE} /usr/lib64 /usr/lib /usr/local/lib
    )
    if(NOT TSS2_ESYS_LIB)
        message(FATAL_ERROR "Could not find TSS2 ESYS library (libtss2-esys.so or libtss2-esys.so.0)")
    endif()

    find_library(TSS2_MU_LIB NAMES tss2-mu libtss2-mu.so.0 tss2-mu.so.0
        PATHS /usr/lib/${CMAKE_LIBRARY_ARCHITECTURE} /usr/lib64 /usr/lib /usr/local/lib
    )
    if(NOT TSS2_MU_LIB)
        message(FATAL_ERROR "Could not find TSS2 MU library (libtss2-mu.so or libtss2-mu.so.0)")
    endif()

    find_library(TSS2_TCTI_DEV_LIB NAMES tss2-tcti-device libtss2-tcti-device.so.0
        PATHS /usr/lib/${CMAKE_LIBRARY_ARCHITECTURE} /usr/lib64 /usr/lib /usr/local/lib
    )

    find_library(TSS2_TCTI_SWTPM_LIB NAMES tss2-tcti-swtpm libtss2-tcti-swtpm.so.0
        PATHS /usr/lib/${CMAKE_LIBRARY_ARCHITECTURE} /usr/lib64 /usr/lib /usr/local/lib
    )

    find_library(TSS2_TCTI_MSSIM_LIB NAMES tss2-tcti-mssim libtss2-tcti-mssim.so.0
        PATHS /usr/lib/${CMAKE_LIBRARY_ARCHITECTURE} /usr/lib64 /usr/lib /usr/local/lib
    )

    find_path(CRYPT_INCLUDE_DIR NAMES crypt.h)
    find_library(CRYPT_LIB NAMES crypt libcrypt.so.2 libcrypt.so.1
        PATHS /usr/lib/${CMAKE_LIBRARY_ARCHITECTURE} /usr/lib64 /usr/lib /usr/local/lib
    )

    set(TSS2_LIBS ${TSS2_ESYS_LIB} ${TSS2_MU_LIB})
    if(TSS2_TCTI_DEV_LIB)
        list(APPEND TSS2_LIBS ${TSS2_TCTI_DEV_LIB})
    endif()
    if(TSS2_TCTI_SWTPM_LIB)
        list(APPEND TSS2_LIBS ${TSS2_TCTI_SWTPM_LIB})
        add_compile_definitions(HAVE_TCTI_SWTPM=1)
    endif()
    if(TSS2_TCTI_MSSIM_LIB)
        list(APPEND TSS2_LIBS ${TSS2_TCTI_MSSIM_LIB})
        add_compile_definitions(HAVE_TCTI_MSSIM=1)
    endif()

    set(COMMON_SOURCES
        src/common/crypto.c
        src/common/policy.c
        src/common/config.c
        src/common/pam_config_manager.c
        src/common/user_manager.c
        src/tpm/tpm_engine.c
    )

    add_library(tpmpin_common STATIC ${COMMON_SOURCES})
    target_link_libraries(tpmpin_common PUBLIC
        OpenSSL::Crypto
        ${TSS2_LIBS}
    )

    add_library(pam_tpm_pin MODULE src/pam/pam_tpm_pin.c)
    set_target_properties(pam_tpm_pin PROPERTIES
        PREFIX ""
        OUTPUT_NAME "pam_tpm_pin"
    )
    target_compile_definitions(pam_tpm_pin PRIVATE
        TPM_PIN_VERIFY_PATH="${CMAKE_INSTALL_FULL_LIBEXECDIR}/tpm-pin-verify"
    )
    target_link_libraries(pam_tpm_pin PRIVATE
        tpmpin_common
        ${PAM_LIB}
    )
    target_link_options(pam_tpm_pin PRIVATE "-Wl,--no-undefined")

    add_executable(tpm-pin-ctl
        src/cli/tpm_pin_ctl.c
        src/common/password_verify.c
    )
    target_compile_definitions(tpm-pin-ctl PRIVATE
        TPM_PIN_VERIFY_PATH="${CMAKE_INSTALL_FULL_LIBEXECDIR}/tpm-pin-verify"
    )
    target_link_libraries(tpm-pin-ctl PRIVATE
        tpmpin_common
        ${PAM_LIB}
        ${CMAKE_DL_LIBS}
    )
    if(CRYPT_INCLUDE_DIR AND CRYPT_LIB)
        target_compile_definitions(tpm-pin-ctl PRIVATE HAVE_LIBCRYPT=1)
        target_link_libraries(tpm-pin-ctl PRIVATE ${CRYPT_LIB})
    endif()

    add_executable(tpm-pin-verify src/cli/tpm_pin_verify.c)
    target_link_libraries(tpm-pin-verify PRIVATE
        tpmpin_common
    )

    add_executable(test_pam_harness
        tests/test_pam_harness.c
        src/common/password_verify.c
    )
    target_link_libraries(test_pam_harness PRIVATE
        tpmpin_common
        ${PAM_LIB}
    )
    if(CRYPT_INCLUDE_DIR AND CRYPT_LIB)
        target_compile_definitions(test_pam_harness PRIVATE HAVE_LIBCRYPT=1)
        target_link_libraries(test_pam_harness PRIVATE ${CRYPT_LIB})
    endif()

    install(TARGETS pam_tpm_pin
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/security
    )

    install(TARGETS tpm-pin-ctl
        DESTINATION ${CMAKE_INSTALL_BINDIR}
    )

    install(TARGETS tpm-pin-verify
        DESTINATION ${CMAKE_INSTALL_LIBEXECDIR}
        PERMISSIONS
            OWNER_READ OWNER_WRITE OWNER_EXECUTE
            GROUP_READ GROUP_EXECUTE
            WORLD_READ WORLD_EXECUTE
            SETUID
    )

    install(FILES gui/io.github.securepin.policy
        DESTINATION ${CMAKE_INSTALL_DATADIR}/polkit-1/actions
    )

    if(INSTALL_PAM_CONFIGS)
        install(FILES packaging/pam-configs/tpm-pin
            DESTINATION ${CMAKE_INSTALL_DATADIR}/pam-configs
        )
    endif()

    set(SYSTEMD_UNIT_DIR "lib/systemd/system" CACHE PATH "Directory for systemd units")
    install(FILES packaging/systemd/polkit-agent-helper-tpm-pin.conf
        DESTINATION ${SYSTEMD_UNIT_DIR}/polkit-agent-helper@.service.d
        RENAME 50-tpm-pin.conf
    )

    set(TMPFILES_DIR "lib/tmpfiles.d" CACHE PATH "Directory for systemd-tmpfiles rules")
    install(FILES packaging/systemd/tpm-pin-tmpfiles.conf
        DESTINATION ${TMPFILES_DIR}
        RENAME tpm-pin.conf
    )

    install(FILES docs/man/tpm-pin-ctl.1
        DESTINATION ${CMAKE_INSTALL_MANDIR}/man1
    )

    install(FILES docs/man/pam_tpm_pin.8
        DESTINATION ${CMAKE_INSTALL_MANDIR}/man8
    )

    install(FILES packaging/completions/tpm-pin-ctl.bash
        DESTINATION ${CMAKE_INSTALL_DATADIR}/bash-completion/completions
        RENAME tpm-pin-ctl
    )

    install(FILES packaging/completions/_tpm-pin-ctl
        DESTINATION ${CMAKE_INSTALL_DATADIR}/zsh/site-functions
    )

    install(FILES packaging/completions/tpm-pin-ctl.fish
        DESTINATION ${CMAKE_INSTALL_DATADIR}/fish/vendor_completions.d
    )
endif()

install(PROGRAMS gui/tpm-pin-settings
    DESTINATION ${CMAKE_INSTALL_BINDIR}
)

install(FILES gui/io.github.securepin.Settings.desktop
    DESTINATION ${CMAKE_INSTALL_DATADIR}/applications
)

install(FILES gui/icons/hicolor/scalable/apps/io.github.securepin.Settings.svg
    DESTINATION ${CMAKE_INSTALL_DATADIR}/icons/hicolor/scalable/apps
)

install(FILES gui/icons/hicolor/symbolic/apps/io.github.securepin.Settings-symbolic.svg
    DESTINATION ${CMAKE_INSTALL_DATADIR}/icons/hicolor/symbolic/apps
)

install(FILES gui/io.github.securepin.Settings.metainfo.xml
    DESTINATION ${CMAKE_INSTALL_DATADIR}/metainfo
)

install(FILES docs/man/tpm-pin-settings.1
    DESTINATION ${CMAKE_INSTALL_MANDIR}/man1
)

if(BUILD_COSMIC_APPLET AND NOT BUILD_GUI_ONLY)
    find_program(CARGO_CMD cargo PATHS "$ENV{HOME}/.cargo/bin")
    if(CARGO_CMD)
        message(STATUS "Building native COSMIC Panel applet with cargo: ${CARGO_CMD}")
        set(COSMIC_APPLET_DIR "${CMAKE_CURRENT_SOURCE_DIR}/cosmic-applet")
        set(COSMIC_APPLET_TARGET_DIR "${CMAKE_BINARY_DIR}/cosmic-applet-target")
        set(COSMIC_APPLET_BIN "${COSMIC_APPLET_TARGET_DIR}/release/tpm-pin-cosmic-applet")
        add_custom_target(tpm-pin-cosmic-applet ALL
            COMMAND "${CARGO_CMD}" build --release
                --manifest-path "${COSMIC_APPLET_DIR}/Cargo.toml"
                --target-dir "${COSMIC_APPLET_TARGET_DIR}"
            WORKING_DIRECTORY "${COSMIC_APPLET_DIR}"
            COMMENT "Building COSMIC Panel applet (tpm-pin-cosmic-applet)"
        )
        install(PROGRAMS "${COSMIC_APPLET_BIN}"
            DESTINATION ${CMAKE_INSTALL_BINDIR}
        )
        install(FILES "${COSMIC_APPLET_DIR}/data/io.github.securepin.CosmicApplet.desktop"
            DESTINATION ${CMAKE_INSTALL_DATADIR}/applications
        )
    else()
        message(STATUS "cargo not found; skipping optional COSMIC Panel applet build")
    endif()
endif()

if(NOT BUILD_GUI_ONLY)
    set(CPACK_PACKAGE_NAME "tpm-pin")
    set(CPACK_PACKAGE_VENDOR "Secure PIN Team")
    set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "TPM 2.0 Windows Hello-style PIN authentication for Linux")
    set(CPACK_PACKAGE_HOMEPAGE_URL "https://github.com/steacep/secure-pin-for-linux")
    set(CPACK_RESOURCE_FILE_LICENSE "${CMAKE_CURRENT_SOURCE_DIR}/LICENSE")
    set(CPACK_PACKAGE_VERSION_MAJOR ${PROJECT_VERSION_MAJOR})
    set(CPACK_PACKAGE_VERSION_MINOR ${PROJECT_VERSION_MINOR})
    set(CPACK_PACKAGE_VERSION_PATCH ${PROJECT_VERSION_PATCH})
    set(CPACK_GENERATOR "TGZ;DEB;RPM")

    set(CPACK_PACKAGE_DESCRIPTION "Hardware-backed PIN authentication using TPM 2.0. Integrates with PAM for login screen (GDM/SDDM/greetd), lock screen, sudo, and desktop keyring auto-unlock. Includes a native GTK4/Libadwaita settings application.")
    set(CPACK_DEBIAN_PACKAGE_DESCRIPTION "${CPACK_PACKAGE_DESCRIPTION}")
    set(CPACK_DEBIAN_PACKAGE_MAINTAINER "Secure PIN Team <steace@coderage.pro>")
    set(CPACK_DEBIAN_PACKAGE_SECTION "admin")

    find_program(DPKG_CMD dpkg)
    find_program(DPKG_SHLIBDEPS_CMD dpkg-shlibdeps)
    if(NOT DPKG_CMD)
        if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64)$")
            set(CPACK_DEBIAN_PACKAGE_ARCHITECTURE "amd64")
        elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64)$")
            set(CPACK_DEBIAN_PACKAGE_ARCHITECTURE "arm64")
        endif()
    endif()
    if(DPKG_SHLIBDEPS_CMD)
        set(CPACK_DEBIAN_PACKAGE_SHLIBDEPS ON)
        set(CPACK_DEBIAN_PACKAGE_DEPENDS "libpam0g, python3, python3-gi, gir1.2-adw-1, gir1.2-gtk-4.0")
    else()
        set(CPACK_DEBIAN_PACKAGE_SHLIBDEPS OFF)
        set(CPACK_DEBIAN_PACKAGE_DEPENDS "libc6, libpam0g, libssl3t64 | libssl3, libtss2-esys-3.0.2-0t64 | libtss2-esys-3.0.2-0, libtss2-mu0t64 | libtss2-mu0, python3, python3-gi, gir1.2-adw-1, gir1.2-gtk-4.0")
    endif()
    set(CPACK_DEBIAN_PACKAGE_CONTROL_EXTRA
        "${CMAKE_CURRENT_SOURCE_DIR}/packaging/debian/postinst;${CMAKE_CURRENT_SOURCE_DIR}/packaging/debian/prerm;${CMAKE_CURRENT_SOURCE_DIR}/packaging/debian/postrm"
    )
    set(CPACK_DEBIAN_FILE_NAME "DEB-DEFAULT")

    set(CPACK_RPM_PACKAGE_LICENSE "GPLv3+")
    set(CPACK_RPM_PACKAGE_GROUP "System Environment/Base")
    set(CPACK_RPM_PACKAGE_DESCRIPTION "${CPACK_PACKAGE_DESCRIPTION}")
    set(CPACK_RPM_CHANGELOG_FILE "${CMAKE_CURRENT_SOURCE_DIR}/packaging/rpm/changelog")
    set(CPACK_RPM_POST_INSTALL_SCRIPT_FILE "${CMAKE_CURRENT_SOURCE_DIR}/packaging/rpm/postinst")
    set(CPACK_RPM_PRE_UNINSTALL_SCRIPT_FILE "${CMAKE_CURRENT_SOURCE_DIR}/packaging/rpm/preun")
    set(CPACK_RPM_PACKAGE_REQUIRES "pam, tpm2-tss, python3, python3-gobject, libadwaita")
    set(CPACK_RPM_EXCLUDE_FROM_AUTO_FILELIST_ADDITION
        /usr/lib
        /usr/lib/security
        /usr/lib64
        /usr/lib64/security
        /usr/libexec
        /usr/lib/tmpfiles.d
        /usr/lib/systemd
        /usr/lib/systemd/system
        /usr/lib/systemd/system/polkit-agent-helper@.service.d
        /usr/lib/x86_64-linux-gnu
        /usr/lib/x86_64-linux-gnu/security
        /usr/share/applications
        /usr/share/icons
        /usr/share/icons/hicolor
        /usr/share/icons/hicolor/scalable
        /usr/share/icons/hicolor/scalable/apps
        /usr/share/icons/hicolor/symbolic
        /usr/share/icons/hicolor/symbolic/apps
        /usr/share/metainfo
        /usr/share/pam-configs
        /usr/share/polkit-1
        /usr/share/polkit-1/actions
        /usr/share/man
        /usr/share/man/man1
        /usr/share/man/man8
        /usr/share/bash-completion
        /usr/share/bash-completion/completions
        /usr/share/zsh
        /usr/share/zsh/site-functions
        /usr/share/fish
        /usr/share/fish/vendor_completions.d
    )
    set(CPACK_RPM_FILE_NAME "RPM-DEFAULT")

    include(CPack)
endif()
