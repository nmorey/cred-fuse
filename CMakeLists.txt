cmake_minimum_required(VERSION 3.15)
project(cred-fuse VERSION 4.0 LANGUAGES C)

# Verify project version matches cred-fuse.spec
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/cred-fuse.spec")
    file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/cred-fuse.spec" _SPEC_VERSION_LINE REGEX "^Version:[ \t]*[0-9]")
    if(_SPEC_VERSION_LINE)
        string(REGEX REPLACE "^Version:[ \t]*([0-9]+(\\.[0-9]+)*).*" "\\1" _SPEC_VERSION "${_SPEC_VERSION_LINE}")
        if(NOT (_SPEC_VERSION STREQUAL PROJECT_VERSION OR _SPEC_VERSION STREQUAL "${PROJECT_VERSION_MAJOR}.${PROJECT_VERSION_MINOR}"))
            message(FATAL_ERROR "Version mismatch: CMake project version (${PROJECT_VERSION}) does not match cred-fuse.spec (${_SPEC_VERSION})")
        endif()
    endif()
endif()

add_compile_definitions(CRED_FUSE_VERSION="${PROJECT_VERSION}")

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wall -Wextra -O2 -g -fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wformat -Wformat-security -Werror=format-security -fPIE")
set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -pie -Wl,-z,relro,-z,now,-z,noexecstack")

# Require FUSE 3
find_package(PkgConfig REQUIRED)
pkg_check_modules(FUSE3 REQUIRED fuse3)

# OpenSSL
find_package(OpenSSL REQUIRED)

# TSS2 Requirements (libtss2-esys, libtss2-rc, libtss2-tctildr, libtss2-mu)
pkg_check_modules(TSS2 REQUIRED tss2-esys tss2-rc tss2-tctildr tss2-mu)
pkg_check_modules(TSS2_MU REQUIRED tss2-mu)

# libaudit for security audit logging and rules
pkg_check_modules(LIBAUDIT REQUIRED audit)

# libseccomp for worker syscall sandboxing
pkg_check_modules(LIBSECCOMP REQUIRED libseccomp)

file(GLOB ENVELOPE_SOURCES CONFIGURE_DEPENDS "src/envelope*.c")

add_executable(mount.cred-fuse
    src/main.c
    src/tpm_esys.c
    src/secure_mem.c
    src/cred_session.c
    src/pubkey.c
    src/inode.c
    src/backing_store.c
    src/audit.c
    src/audit_rules.c
    src/sandbox.c
    src/path_safety.c
    src/mount_identity.c
    ${ENVELOPE_SOURCES}
)

target_include_directories(mount.cred-fuse PRIVATE
    ${FUSE3_INCLUDE_DIRS}
    ${OPENSSL_INCLUDE_DIR}
    ${TSS2_INCLUDE_DIRS}
    ${LIBAUDIT_INCLUDE_DIRS}
    ${LIBSECCOMP_INCLUDE_DIRS}
)

target_link_libraries(mount.cred-fuse PRIVATE
    ${FUSE3_LIBRARIES}
    OpenSSL::Crypto
    ${TSS2_LIBRARIES}
    ${LIBAUDIT_LIBRARIES}
    ${LIBSECCOMP_LIBRARIES}
)

add_executable(cred-encrypt
    src/cred_encrypt.c
    src/secure_mem.c
    src/pubkey.c
    src/path_safety.c
    ${ENVELOPE_SOURCES}
)

target_include_directories(cred-encrypt PRIVATE
    ${OPENSSL_INCLUDE_DIR}
    ${TSS2_MU_INCLUDE_DIRS}
)

target_link_libraries(cred-encrypt PRIVATE
    OpenSSL::Crypto
    ${TSS2_MU_LIBRARIES}
)

add_executable(cred-decrypt
    src/cred_decrypt.c
    src/tpm_esys.c
    src/secure_mem.c
    src/pubkey.c
    src/path_safety.c
    ${ENVELOPE_SOURCES}
)

target_include_directories(cred-decrypt PRIVATE
    ${OPENSSL_INCLUDE_DIR}
    ${TSS2_INCLUDE_DIRS}
)

target_link_libraries(cred-decrypt PRIVATE
    OpenSSL::Crypto
    ${TSS2_LIBRARIES}
)

option(CRED_FUSE_INSECURE_TEST_BUILD "Enable swtpm and insecure test bypasses (DO NOT USE IN PRODUCTION)" OFF)

if(CRED_FUSE_INSECURE_TEST_BUILD)
    message(WARNING "CRED_FUSE_INSECURE_TEST_BUILD is enabled: Building with privilege drops and TPM checks bypassed. Installation rules are disabled.")
    target_compile_definitions(mount.cred-fuse PRIVATE CRED_FUSE_ENABLE_SWTPM=1 CRED_FUSE_INSECURE_TEST_BUILD=1)
    target_compile_definitions(cred-encrypt PRIVATE CRED_FUSE_ENABLE_SWTPM=1 CRED_FUSE_INSECURE_TEST_BUILD=1)
    target_compile_definitions(cred-decrypt PRIVATE CRED_FUSE_ENABLE_SWTPM=1 CRED_FUSE_INSECURE_TEST_BUILD=1)

    enable_testing()
    add_executable(test_envelope_inspect tests/mock/test_envelope_inspect.c src/secure_mem.c src/pubkey.c src/path_safety.c ${ENVELOPE_SOURCES})
    target_include_directories(test_envelope_inspect PRIVATE src ${OPENSSL_INCLUDE_DIR} ${TSS2_MU_INCLUDE_DIRS})
    target_link_libraries(test_envelope_inspect PRIVATE OpenSSL::Crypto ${TSS2_MU_LIBRARIES})
    add_test(NAME test_envelope_inspect COMMAND test_envelope_inspect)

    add_executable(test_backing_store tests/mock/test_backing_store.c src/backing_store.c src/inode.c src/secure_mem.c src/pubkey.c src/path_safety.c ${ENVELOPE_SOURCES})
    target_include_directories(test_backing_store PRIVATE src ${FUSE3_INCLUDE_DIRS} ${OPENSSL_INCLUDE_DIR} ${TSS2_MU_INCLUDE_DIRS})
    target_link_libraries(test_backing_store PRIVATE ${FUSE3_LIBRARIES} OpenSSL::Crypto ${TSS2_MU_LIBRARIES})
    target_compile_definitions(test_backing_store PRIVATE CRED_FUSE_ENABLE_SWTPM=1 CRED_FUSE_INSECURE_TEST_BUILD=1)
    add_test(NAME test_backing_store COMMAND test_backing_store)

    add_executable(test_cred_session tests/mock/test_cred_session.c src/cred_session.c src/secure_mem.c)
    target_include_directories(test_cred_session PRIVATE src ${OPENSSL_INCLUDE_DIR})
    target_link_libraries(test_cred_session PRIVATE OpenSSL::Crypto)
    target_compile_definitions(test_cred_session PRIVATE CRED_FUSE_ENABLE_SWTPM=1 CRED_FUSE_INSECURE_TEST_BUILD=1)
    add_test(NAME test_cred_session COMMAND test_cred_session)

    add_executable(test_audit tests/mock/test_audit.c src/audit.c)
    target_include_directories(test_audit PRIVATE src ${LIBAUDIT_INCLUDE_DIRS})
    target_link_libraries(test_audit PRIVATE ${LIBAUDIT_LIBRARIES} pthread)
    add_test(NAME test_audit COMMAND test_audit)

    add_executable(test_sandbox tests/mock/test_sandbox.c src/sandbox.c)
    target_include_directories(test_sandbox PRIVATE src ${LIBSECCOMP_INCLUDE_DIRS})
    target_link_libraries(test_sandbox PRIVATE ${LIBSECCOMP_LIBRARIES})
    add_test(NAME test_sandbox COMMAND test_sandbox)

    add_executable(test_path_safety tests/mock/test_path_safety.c src/path_safety.c)
    target_include_directories(test_path_safety PRIVATE src)
    add_test(NAME test_path_safety COMMAND test_path_safety)

    add_executable(test_mount_identity tests/mock/test_mount_identity.c src/mount_identity.c)
    target_include_directories(test_mount_identity PRIVATE src)
    add_test(NAME test_mount_identity COMMAND test_mount_identity)

    add_test(NAME test_setup COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/tests/mock/test_setup.sh ${CMAKE_CURRENT_BINARY_DIR})
    set_tests_properties(test_setup PROPERTIES FIXTURES_SETUP tpm_fuse_fixture)

    add_test(NAME test_cleanup COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/tests/mock/test_cleanup.sh ${CMAKE_CURRENT_BINARY_DIR})
    set_tests_properties(test_cleanup PROPERTIES FIXTURES_CLEANUP tpm_fuse_fixture)

    set(subtests
        test_ro_option
        test_valid
        test_aes_gcm
        test_permissions
        test_missing_size
        test_size_boundaries
        test_readdir_many
        test_dynamic_file
        test_max_file_size
        test_max_open_files
        test_inode_eviction
        test_tcti_validation
        test_lockout
        test_multi_recipient
        test_cli_setup
        test_cli_inspect
        test_cli_pipeline
    )

    foreach(subtest ${subtests})
        add_test(NAME ${subtest} COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/tests/mock/${subtest}.sh $<TARGET_FILE:mount.cred-fuse> ${CMAKE_CURRENT_BINARY_DIR})
        set_tests_properties(${subtest} PROPERTIES
            FIXTURES_REQUIRED tpm_fuse_fixture
            RUN_SERIAL TRUE
        )
    endforeach()
else()
    include(GNUInstallDirs)
    install(TARGETS mount.cred-fuse DESTINATION ${CMAKE_INSTALL_SBINDIR})
    install(TARGETS cred-encrypt cred-decrypt DESTINATION ${CMAKE_INSTALL_BINDIR})
    install(FILES man/mount.cred-fuse.8 DESTINATION ${CMAKE_INSTALL_MANDIR}/man8)
    install(FILES man/cred-encrypt.1 man/cred-decrypt.1 DESTINATION ${CMAKE_INSTALL_MANDIR}/man1)
endif()

