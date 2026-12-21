# ---- Test registration ----
enable_testing()

add_test(NAME test_env_parser COMMAND test_env_backend --parser-tests "${CMAKE_BINARY_DIR}/env-tests/parser")
add_test(NAME test_env_readers COMMAND test_env_backend --reader-tests "${CMAKE_BINARY_DIR}/env-tests/readers")
add_test(NAME test_slab_backend COMMAND test_slab_backend)
add_test(NAME test_cow_cli_safety COMMAND test_cow_cli_safety)
set_tests_properties(test_cow_cli_safety PROPERTIES TIMEOUT 60)
add_test(NAME test_unmount_dump COMMAND test_unmount_dump)
set_tests_properties(test_unmount_dump PROPERTIES TIMEOUT 30)
add_test(NAME test_edition_guidance COMMAND test_edition_guidance)
set_tests_properties(test_edition_guidance PROPERTIES TIMEOUT 30)

add_test(NAME test_doctor_smoke COMMAND test_doctor_smoke)
set_tests_properties(test_doctor_smoke PROPERTIES TIMEOUT 30)
add_test(NAME test_unmount_history_model COMMAND test_unmount_history_model)
set_tests_properties(test_unmount_history_model PROPERTIES TIMEOUT 30)
add_test(NAME test_plyfs_rescue_cli COMMAND test_plyfs_rescue_cli $<TARGET_FILE:plyfs-rescue>)
set_tests_properties(test_plyfs_rescue_cli PROPERTIES TIMEOUT 60)
add_test(NAME test_slab_fuzz COMMAND test_slab_fuzz)
add_test(NAME test_cowgit_submount_isolation COMMAND test_cowgit_submount_isolation)

# FA11 C0：依赖方向门禁（可移植层与内容库不得反向依赖产品侧）。
# 纯 CMake 脚本，无需构建产物；已知债务冻结在 cmake/layer_boundary_baseline.txt。
add_test(NAME fastfs_layer_boundary
    COMMAND ${CMAKE_COMMAND}
        "-DSRC_ROOT=${CMAKE_CURRENT_SOURCE_DIR}"
        "-DBACKENDS_ROOT=${PLYFS_BACKENDS_DIR}"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/check_layer_boundaries.cmake")
set_tests_properties(fastfs_layer_boundary PROPERTIES TIMEOUT 60)

if(UNIONFS_ENABLE_ARCFMT)
    add_test(NAME test_overlay COMMAND test_overlay)
    add_test(NAME test_gitfs_contract COMMAND test_overlay --gitfs-only)
    add_test(NAME test_fa01_format_probe COMMAND test_overlay --fa01-format-probe-only)
endif()
add_test(NAME test_capi COMMAND test_capi)
add_test(NAME test_fastfs_contract COMMAND test_fastfs_contract)
add_test(NAME test_legacy_backend_adapter COMMAND test_legacy_backend_adapter)
if(UNIONFS_ENABLE_ARCFMT)
    add_test(NAME test_arcfmt COMMAND test_arcfmt)
endif()
add_test(NAME test_archive_basic COMMAND test_archive_basic)
set_tests_properties(test_archive_basic PROPERTIES TIMEOUT 60)
add_test(NAME test_plyfs COMMAND test_plyfs)
if(TARGET test_pl01_memory_governance)
    add_test(NAME test_pl01_memory_governance COMMAND test_pl01_memory_governance)
    set_tests_properties(test_pl01_memory_governance PROPERTIES TIMEOUT 60)
endif()
add_test(NAME test_fat_backend COMMAND test_fat_backend)
add_test(NAME test_fat_mount_matrix COMMAND test_fat_mount_matrix)
set_tests_properties(test_fat_mount_matrix PROPERTIES SKIP_RETURN_CODE 77)
add_test(NAME test_ext2_backend COMMAND test_ext2_backend)
add_test(NAME test_exfat_backend COMMAND test_exfat_backend)
add_test(NAME test_fa14_05 COMMAND test_fa14_05)
add_test(NAME test_fa14_06 COMMAND test_fa14_06)
add_test(NAME test_fa14_07 COMMAND test_fa14_07)
if(TARGET test_fa14_08)
    add_test(NAME test_fa14_08 COMMAND test_fa14_08)
endif()
add_test(NAME test_fa14_10 COMMAND test_fa14_10)
add_test(NAME test_fa14_11 COMMAND test_fa14_11)
if(UNIONFS_ENABLE_ARCFMT)
    add_test(NAME test_fa14_12 COMMAND test_fa14_12)
    set_tests_properties(test_fa14_12 PROPERTIES TIMEOUT 60)
endif()
add_test(NAME test_fa14_13 COMMAND test_fa14_13)
add_test(NAME test_fa14_14 COMMAND test_fa14_14)
set_tests_properties(test_fa14_14 PROPERTIES TIMEOUT 60)
add_test(NAME test_fa15_03a_wim COMMAND test_fa15_03a_wim)
set_tests_properties(test_fa15_03a_wim PROPERTIES TIMEOUT 120)
add_test(NAME test_fa15_03b_android COMMAND test_fa15_03b_android)
set_tests_properties(test_fa15_03b_android PROPERTIES TIMEOUT 120)
add_test(NAME test_fa15_03c_linux COMMAND test_fa15_03c_linux)
set_tests_properties(test_fa15_03c_linux PROPERTIES TIMEOUT 120)
add_test(NAME test_fa15_04_fuzz COMMAND test_fa15_04_fuzz)
set_tests_properties(test_fa15_04_fuzz PROPERTIES TIMEOUT 120)
add_test(NAME test_fa15_13_manifest_discovery COMMAND test_fa15_13_manifest_discovery)
add_test(NAME test_update_manifest COMMAND test_update_manifest)
set_tests_properties(test_update_manifest PROPERTIES TIMEOUT 30)
set_tests_properties(test_fa15_13_manifest_discovery PROPERTIES TIMEOUT 60)
add_test(NAME test_sftp_backend COMMAND test_sftp_backend)
set_tests_properties(test_sftp_backend PROPERTIES TIMEOUT 30)
add_test(NAME test_fuse_ops_adapter COMMAND test_fuse_ops_adapter)
set_tests_properties(test_fuse_ops_adapter PROPERTIES TIMEOUT 30)
add_test(NAME test_fa15_05_inspect COMMAND test_fa15_05_inspect)
set_tests_properties(test_fa15_05_inspect PROPERTIES TIMEOUT 60)
add_test(NAME test_fa15_14_control_sdk COMMAND test_fa15_14_control_sdk)
set_tests_properties(test_fa15_14_control_sdk PROPERTIES TIMEOUT 60)
add_test(NAME test_plyfs_sdk_c11
    COMMAND test_plyfs_sdk_c11 "${CMAKE_CURRENT_SOURCE_DIR}/assets/demo-qcow2-iso.qcow2")
set_tests_properties(test_plyfs_sdk_c11 PROPERTIES TIMEOUT 60)
add_test(NAME test_fa15_06_http_range COMMAND test_fa15_06_http_range)
set_tests_properties(test_fa15_06_http_range PROPERTIES TIMEOUT 90)
add_test(NAME test_zip_deflate_checkpoint COMMAND test_zip_deflate_checkpoint)
set_tests_properties(test_zip_deflate_checkpoint PROPERTIES TIMEOUT 60)

add_test(NAME test_nfs3_loopback COMMAND test_nfs3_loopback)
set_tests_properties(test_nfs3_loopback PROPERTIES TIMEOUT 60)
add_test(NAME test_fuse_wire_engine COMMAND test_fuse_wire_engine)
set_tests_properties(test_fuse_wire_engine PROPERTIES TIMEOUT 60)
add_test(NAME test_fuse3_dropin_abi COMMAND test_fuse3_dropin_abi)
set_tests_properties(test_fuse3_dropin_abi PROPERTIES TIMEOUT 60)
add_test(NAME test_writable_backends_and_vhdx COMMAND test_writable_backends_and_vhdx)
set_tests_properties(test_writable_backends_and_vhdx PROPERTIES TIMEOUT 90)
add_test(NAME test_fa15_07_io_diagnostics COMMAND test_fa15_07_io_diagnostics)
set_tests_properties(test_fa15_07_io_diagnostics PROPERTIES TIMEOUT 90)
add_test(NAME test_fa15_08_overlay_diff COMMAND test_fa15_08_overlay_diff)
set_tests_properties(test_fa15_08_overlay_diff PROPERTIES TIMEOUT 90)
add_test(NAME test_fa15_09_agent_workspace COMMAND test_fa15_09_agent_workspace)
set_tests_properties(test_fa15_09_agent_workspace PROPERTIES TIMEOUT 90)
add_test(NAME test_fa15_10_crypto_and_macos COMMAND test_fa15_10_crypto_and_macos)
set_tests_properties(test_fa15_10_crypto_and_macos PROPERTIES TIMEOUT 90)
if(TARGET test_ntfs_backend)
    add_test(NAME test_ntfs_backend COMMAND test_ntfs_backend)
endif()
if(TARGET test_fuse2fs_backend)
    add_test(NAME test_fuse2fs_backend COMMAND test_fuse2fs_backend)
endif()
if(UNIONFS_BUILD_BTRFS)
    add_test(NAME test_btrfs_backend COMMAND test_btrfs_backend)
endif()
if(UNIONFS_BUILD_XFS)
    add_test(NAME test_xfs_backend COMMAND test_xfs_backend)
endif()
add_test(NAME test_fastfs_runtime_contract COMMAND test_fastfs_runtime_contract)
add_test(NAME test_fastfs_service COMMAND test_fastfs_service)
add_test(NAME test_fastfs_service_worker_test_admission
    COMMAND test_fastfs_service_worker_test_admission)
set_tests_properties(test_fastfs_service_worker_test_admission
    PROPERTIES TIMEOUT 20)
add_test(NAME test_fastfs_service_worker_launch_queue
    COMMAND test_fastfs_service_worker_launch_queue)
set_tests_properties(test_fastfs_service_worker_launch_queue PROPERTIES TIMEOUT 20)
add_test(NAME test_fastfs_service_mount_operation
    COMMAND test_fastfs_service_mount_operation)
set_tests_properties(test_fastfs_service_mount_operation PROPERTIES TIMEOUT 20)
add_test(NAME test_fastfs_service_worker_supervisor
    COMMAND test_fastfs_service_worker_supervisor)
set_tests_properties(test_fastfs_service_worker_supervisor PROPERTIES TIMEOUT 30)

add_test(NAME test_fastfs_service_worker_launch_job
    COMMAND test_fastfs_service_worker_launch_job)
set_tests_properties(test_fastfs_service_worker_launch_job PROPERTIES TIMEOUT 30)
add_test(NAME test_fastfs_service_worker_gated_recovery_probe
    COMMAND test_fastfs_service_worker_gated_recovery_probe)
set_tests_properties(test_fastfs_service_worker_gated_recovery_probe
    PROPERTIES TIMEOUT 60)
add_test(NAME test_fastfs_service_host_worker_recovery
    COMMAND test_fastfs_service_host_worker_recovery --synthetic-suite)
set_tests_properties(test_fastfs_service_host_worker_recovery PROPERTIES TIMEOUT 120)
add_test(NAME test_fastfs_service_temporary_service_disconnect
    COMMAND test_fastfs_service_host_worker_recovery --share148-temporary-real-service-disconnect)
set_tests_properties(test_fastfs_service_temporary_service_disconnect
    PROPERTIES TIMEOUT 60 SKIP_RETURN_CODE 77)
add_test(NAME test_fastfs_service_temporary_precommit
    COMMAND test_fastfs_service_host_worker_recovery --share149-temporary-real-precommit)
set_tests_properties(test_fastfs_service_temporary_precommit PROPERTIES TIMEOUT 60)
add_test(NAME test_fastfs_service_failed_temporary_launch
    COMMAND test_fastfs_service_host_worker_recovery --failed-temporary-launch)
set_tests_properties(test_fastfs_service_failed_temporary_launch PROPERTIES TIMEOUT 60)
add_test(NAME test_fastfs_service_temporary_launch_crash
    COMMAND test_fastfs_service_host_worker_recovery --share150-temporary-launch-crash)
set_tests_properties(test_fastfs_service_temporary_launch_crash PROPERTIES TIMEOUT 90)
add_test(NAME test_fastfs_service_host_shared_remove
    COMMAND test_fastfs_service_host_shared_remove)
set_tests_properties(test_fastfs_service_host_shared_remove PROPERTIES TIMEOUT 90)

# FA10 SHARE-130：隔离 Manager public persistent MOUNT 复用 Service operation
# SUBMIT；同一 request key 重放到 READY，不连接固定 pipe/SCM。
add_executable(test_fastfs_manager_persistent_submit
    tests/test_fastfs_manager_persistent_submit.cpp
)
target_include_directories(test_fastfs_manager_persistent_submit PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_manager_persistent_submit PRIVATE
    fastfs-service-worker-recovery-test-core
    fastfs-manager-core
    fastfs-manager-client
    advapi32
)
target_link_options(test_fastfs_manager_persistent_submit PRIVATE -municode)
add_dependencies(test_fastfs_manager_persistent_submit
    test_fastfs_service_host_worker_recovery)
add_test(NAME test_fastfs_manager_persistent_submit
    COMMAND test_fastfs_manager_persistent_submit)
set_tests_properties(test_fastfs_manager_persistent_submit PROPERTIES TIMEOUT 120)
add_test(NAME test_fastfs_manager_temporary_submit
    COMMAND test_fastfs_manager_persistent_submit --temporary-suite)
set_tests_properties(test_fastfs_manager_temporary_submit PROPERTIES
    TIMEOUT 120)
add_test(NAME test_fastfs_service_temporary_death
    COMMAND test_fastfs_service_host_worker_recovery --share146-temporary-death)
set_tests_properties(test_fastfs_service_temporary_death PROPERTIES TIMEOUT 60)

# SHARE-144：能力关闭/启用与 Manager 有界协商，始终使用唯一 test pipe。
add_executable(test_fastfs_manager_service_capabilities
    tests/test_fastfs_manager_service_capabilities.cpp)
target_link_libraries(test_fastfs_manager_service_capabilities PRIVATE
    fastfs-manager-core fastfs-service-core)
add_test(NAME test_fastfs_manager_service_capabilities
    COMMAND test_fastfs_manager_service_capabilities)
set_tests_properties(test_fastfs_manager_service_capabilities PROPERTIES TIMEOUT 15)

add_executable(test_projfs_readonly_policy tests/test_projfs_readonly_policy.cpp)
target_include_directories(test_projfs_readonly_policy PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
add_test(NAME test_projfs_readonly_policy COMMAND test_projfs_readonly_policy)
add_executable(test_fastfs_readonly_mount_root tests/test_fastfs_readonly_mount_root.cpp)
target_link_libraries(test_fastfs_readonly_mount_root PRIVATE fastfs-readonly-mount-root-test)
add_test(NAME test_fastfs_readonly_mount_root COMMAND test_fastfs_readonly_mount_root)
set_tests_properties(test_fastfs_readonly_mount_root PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 30)

add_executable(test_fastfs_carrier_namespace tests/test_fastfs_carrier_namespace.cpp)
target_link_libraries(test_fastfs_carrier_namespace PRIVATE fastfs-carrier-namespace)
add_test(NAME test_fastfs_carrier_namespace COMMAND test_fastfs_carrier_namespace)
set_tests_properties(test_fastfs_carrier_namespace PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 30)
set(_plyfs_has_carrier_bootstrap_fixture OFF)
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/support/carrier_bootstrap_fixture.h")
    set(_plyfs_has_carrier_bootstrap_fixture ON)
endif()
if(_plyfs_has_carrier_bootstrap_fixture)
add_executable(test_fastfs_carrier_bootstrap tests/test_fastfs_carrier_bootstrap.cpp)
target_link_libraries(test_fastfs_carrier_bootstrap PRIVATE fastfs-carrier-bootstrap)
add_test(NAME test_fastfs_carrier_bootstrap COMMAND test_fastfs_carrier_bootstrap)
set_tests_properties(test_fastfs_carrier_bootstrap PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 30)
add_executable(test_fastfs_carrier_bootstrap_native tests/test_fastfs_carrier_bootstrap_native.cpp)
target_link_libraries(test_fastfs_carrier_bootstrap_native PRIVATE fastfs-carrier-bootstrap-native-fixture)
add_test(NAME test_fastfs_carrier_bootstrap_native COMMAND test_fastfs_carrier_bootstrap_native)
set_tests_properties(test_fastfs_carrier_bootstrap_native PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 30)
add_executable(test_fastfs_carrier_broker tests/test_fastfs_carrier_broker.cpp)
target_compile_definitions(test_fastfs_carrier_broker PRIVATE FASTFS_TEST_STORE_PATH_HOOK=1 FASTFS_CARRIER_BOOTSTRAP_FIXTURE=1)
target_link_libraries(test_fastfs_carrier_broker PRIVATE fastfs-service-test-core)
target_link_options(test_fastfs_carrier_broker PRIVATE -municode)
add_test(NAME test_fastfs_carrier_broker COMMAND test_fastfs_carrier_broker)
set_tests_properties(test_fastfs_carrier_broker PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 30)
add_executable(test_fastfs_manager_carrier_broker tests/test_fastfs_manager_carrier_broker.cpp)
target_compile_definitions(test_fastfs_manager_carrier_broker PRIVATE FASTFS_TEST_STORE_PATH_HOOK=1 FASTFS_CARRIER_BOOTSTRAP_FIXTURE=1)
target_link_libraries(test_fastfs_manager_carrier_broker PRIVATE fastfs-service-test-core fastfs-manager-carrier-broker-fixture)
target_link_options(test_fastfs_manager_carrier_broker PRIVATE -municode)
add_test(NAME test_fastfs_manager_carrier_broker COMMAND test_fastfs_manager_carrier_broker)
set_tests_properties(test_fastfs_manager_carrier_broker PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 30)
endif()
add_executable(test_fastfs_manager_carrier_broker_closed tests/test_fastfs_manager_carrier_broker_closed.cpp)
target_link_libraries(test_fastfs_manager_carrier_broker_closed PRIVATE fastfs-manager-carrier-broker)
add_test(NAME test_fastfs_manager_carrier_broker_closed COMMAND test_fastfs_manager_carrier_broker_closed)
set_tests_properties(test_fastfs_manager_carrier_broker_closed PROPERTIES TIMEOUT 10)
if(_plyfs_has_carrier_bootstrap_fixture)
add_executable(test_fastfs_manager_carrier_leaf_lease tests/test_fastfs_manager_carrier_leaf_lease.cpp)
target_compile_definitions(test_fastfs_manager_carrier_leaf_lease PRIVATE FASTFS_TEST_STORE_PATH_HOOK=1 FASTFS_CARRIER_BOOTSTRAP_FIXTURE=1)
target_link_libraries(test_fastfs_manager_carrier_leaf_lease PRIVATE fastfs-service-test-core fastfs-manager-carrier-leaf-lease-fixture)
add_test(NAME test_fastfs_manager_carrier_leaf_lease COMMAND test_fastfs_manager_carrier_leaf_lease)
set_tests_properties(test_fastfs_manager_carrier_leaf_lease PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 30)
endif()
add_executable(test_fastfs_manager_carrier_leaf_lease_closed tests/test_fastfs_manager_carrier_leaf_lease_closed.cpp)
target_link_libraries(test_fastfs_manager_carrier_leaf_lease_closed PRIVATE fastfs-manager-carrier-leaf-lease)
add_test(NAME test_fastfs_manager_carrier_leaf_lease_closed COMMAND test_fastfs_manager_carrier_leaf_lease_closed)
set_tests_properties(test_fastfs_manager_carrier_leaf_lease_closed PROPERTIES TIMEOUT 10)
if(_plyfs_has_carrier_bootstrap_fixture)
add_executable(test_fastfs_carrier_binding_audit tests/test_fastfs_carrier_binding_audit.cpp)
target_compile_definitions(test_fastfs_carrier_binding_audit PRIVATE FASTFS_CARRIER_BOOTSTRAP_FIXTURE=1 FASTFS_TEST_POLICY_PATH_HOOK=1)
target_link_libraries(test_fastfs_carrier_binding_audit PRIVATE fastfs-carrier-binding-audit-fixture)
add_test(NAME test_fastfs_carrier_binding_audit COMMAND test_fastfs_carrier_binding_audit)
set_tests_properties(test_fastfs_carrier_binding_audit PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 30)
endif()
add_executable(test_fastfs_carrier_binding_audit_closed tests/test_fastfs_carrier_binding_audit_closed.cpp)
target_link_libraries(test_fastfs_carrier_binding_audit_closed PRIVATE fastfs-carrier-binding-audit)
add_test(NAME test_fastfs_carrier_binding_audit_closed COMMAND test_fastfs_carrier_binding_audit_closed)
set_tests_properties(test_fastfs_carrier_binding_audit_closed PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 10)

add_executable(test_fastfs_mount_policy tests/test_fastfs_mount_policy.cpp)
target_link_libraries(test_fastfs_mount_policy PRIVATE fastfs-readonly-mount-root-test)
target_compile_definitions(test_fastfs_mount_policy PRIVATE FASTFS_TEST_POLICY_PATH_HOOK=1)
add_test(NAME test_fastfs_mount_policy COMMAND test_fastfs_mount_policy)

# FA07.22：纯内存 v4 codec/legacy 字节兼容；无 catalog/Service/Worker 测试依赖。
add_executable(test_fastfs_bound_mount_definition tests/test_fastfs_bound_mount_definition.cpp)
target_link_libraries(test_fastfs_bound_mount_definition PRIVATE fastfs-bound-mount-definition)
add_test(NAME test_fastfs_bound_mount_definition COMMAND test_fastfs_bound_mount_definition)
set_tests_properties(test_fastfs_bound_mount_definition PROPERTIES TIMEOUT 10)

add_executable(test_fastfs_bound_mount_operation tests/test_fastfs_bound_mount_operation.cpp)
target_link_libraries(test_fastfs_bound_mount_operation PRIVATE fastfs-bound-mount-operation)
add_test(NAME test_fastfs_bound_mount_operation COMMAND test_fastfs_bound_mount_operation)
set_tests_properties(test_fastfs_bound_mount_operation PROPERTIES TIMEOUT 10)

add_executable(test_fastfs_compatible_mount_operation_table tests/test_fastfs_compatible_mount_operation_table.cpp)
target_link_libraries(test_fastfs_compatible_mount_operation_table PRIVATE fastfs-compatible-mount-operation-table)
add_test(NAME test_fastfs_compatible_mount_operation_table COMMAND test_fastfs_compatible_mount_operation_table)
set_tests_properties(test_fastfs_compatible_mount_operation_table PROPERTIES TIMEOUT 10)

add_executable(test_fastfs_fixture_mount_operation_file_reader tests/test_fastfs_fixture_mount_operation_file_reader.cpp)
target_link_libraries(test_fastfs_fixture_mount_operation_file_reader PRIVATE fastfs-fixture-mount-operation-file-reader)
add_test(NAME test_fastfs_fixture_mount_operation_file_reader COMMAND test_fastfs_fixture_mount_operation_file_reader)
set_tests_properties(test_fastfs_fixture_mount_operation_file_reader PROPERTIES TIMEOUT 20)

add_executable(test_fastfs_service_peer_capture tests/test_fastfs_service_peer_capture.cpp)
target_link_libraries(test_fastfs_service_peer_capture PRIVATE fastfs-service-peer-capture)
add_test(NAME test_fastfs_service_peer_capture COMMAND test_fastfs_service_peer_capture)
set_tests_properties(test_fastfs_service_peer_capture PROPERTIES TIMEOUT 30)

add_executable(test_fastfs_source_read_capture tests/test_fastfs_source_read_capture.cpp)
target_link_libraries(test_fastfs_source_read_capture PRIVATE fastfs-source-read-capture)
if(MINGW)
    # 仅此 EXE 包装导入引用；真实 API 转发、降权失败和窗口异常均不改变 DLL/全局环境。
    target_compile_definitions(test_fastfs_source_read_capture PRIVATE FASTFS_TEST_WRAP_SOURCE_IO=1)
    target_link_options(test_fastfs_source_read_capture PRIVATE
        "LINKER:--wrap=__imp_CreateFileW" "LINKER:--wrap=__imp_DuplicateHandle")
endif()
add_test(NAME test_fastfs_source_read_capture COMMAND test_fastfs_source_read_capture)
set_tests_properties(test_fastfs_source_read_capture PROPERTIES TIMEOUT 45)

add_executable(test_fastfs_registered_source_read tests/test_fastfs_registered_source_read.cpp)
target_link_libraries(test_fastfs_registered_source_read PRIVATE fastfs-registered-source-read)
if(MINGW)
    # 仅此 EXE 转发真实 API 并在确定位置撤销自有内存注册，用于验证 source IO 时序。
    target_compile_definitions(test_fastfs_registered_source_read PRIVATE FASTFS_TEST_WRAP_REGISTERED_SOURCE=1)
    target_link_options(test_fastfs_registered_source_read PRIVATE
        "LINKER:--wrap=__imp_CreateFileW" "LINKER:--wrap=__imp_DuplicateHandle"
        "LINKER:--wrap=__imp_RevertToSelf" "LINKER:--wrap=BCryptGenRandom"
        "LINKER:--wrap=__imp_OpenProcessToken" "LINKER:--wrap=__imp_GetTokenInformation")
endif()
add_test(NAME test_fastfs_registered_source_read COMMAND test_fastfs_registered_source_read)
set_tests_properties(test_fastfs_registered_source_read PROPERTIES TIMEOUT 45)

add_executable(test_fastfs_manager_registration_binding tests/test_fastfs_manager_registration_binding.cpp)
target_link_libraries(test_fastfs_manager_registration_binding PRIVATE fastfs-manager-registration-binding)
add_test(NAME test_fastfs_manager_registration_binding COMMAND test_fastfs_manager_registration_binding)
set_tests_properties(test_fastfs_manager_registration_binding PROPERTIES TIMEOUT 30)

add_executable(test_fastfs_temporary_owner_binding tests/test_fastfs_temporary_owner_binding.cpp)
target_link_libraries(test_fastfs_temporary_owner_binding PRIVATE fastfs-temporary-owner-binding)
if(MINGW)
    # 仅此测试 EXE 转发/拒绝 BCrypt RNG；不修改产品源码、DLL 或全局随机数环境。
    target_compile_definitions(test_fastfs_temporary_owner_binding PRIVATE FASTFS_TEST_WRAP_BCRYPT=1)
    target_link_options(test_fastfs_temporary_owner_binding PRIVATE "LINKER:--wrap=BCryptGenRandom")
endif()
add_test(NAME test_fastfs_temporary_owner_binding COMMAND test_fastfs_temporary_owner_binding)
set_tests_properties(test_fastfs_temporary_owner_binding PROPERTIES TIMEOUT 30)

add_executable(test_fastfs_temporary_owner_receipt tests/test_fastfs_temporary_owner_receipt.cpp)
target_link_libraries(test_fastfs_temporary_owner_receipt PRIVATE fastfs-temporary-owner-binding)
if(MINGW)
    # 仅本 EXE 的分配引用；验证回执/entry 发布前异常，不改变候选或系统分配器。
    target_compile_definitions(test_fastfs_temporary_owner_receipt PRIVATE FASTFS_TEST_WRAP_OWNER_ALLOCATION=1)
    target_link_options(test_fastfs_temporary_owner_receipt PRIVATE "LINKER:--wrap=_Znwy")
endif()
add_test(NAME test_fastfs_temporary_owner_receipt COMMAND test_fastfs_temporary_owner_receipt)
set_tests_properties(test_fastfs_temporary_owner_receipt PROPERTIES TIMEOUT 30)

add_executable(test_fastfs_source_owner_composition tests/test_fastfs_source_owner_composition.cpp)
target_link_libraries(test_fastfs_source_owner_composition PRIVATE fastfs-source-owner-composition)
if(MINGW)
    # 仅此测试 EXE 的 API/分配引用；验证同次 source-only/owner 组合、IO=0 门禁、Created-only 补偿与异常闭环。
    target_compile_definitions(test_fastfs_source_owner_composition PRIVATE FASTFS_TEST_WRAP_SOURCE_OWNER=1)
    target_link_options(test_fastfs_source_owner_composition PRIVATE
        "LINKER:--wrap=__imp_CreateFileW"
        "LINKER:--wrap=BCryptGenRandom"
        "LINKER:--wrap=_Znwy")
endif()
add_test(NAME test_fastfs_source_owner_composition COMMAND test_fastfs_source_owner_composition)
set_tests_properties(test_fastfs_source_owner_composition PROPERTIES TIMEOUT 60)

add_executable(test_fastfs_bound_admission_context_closed tests/test_fastfs_bound_admission_context_closed.cpp)
target_link_libraries(test_fastfs_bound_admission_context_closed PRIVATE fastfs-bound-admission-context)
add_test(NAME test_fastfs_bound_admission_context_closed COMMAND test_fastfs_bound_admission_context_closed)
set_tests_properties(test_fastfs_bound_admission_context_closed PROPERTIES TIMEOUT 30)

if(_plyfs_has_carrier_bootstrap_fixture)
add_executable(test_fastfs_bound_admission_context tests/test_fastfs_bound_admission_context.cpp)
target_link_libraries(test_fastfs_bound_admission_context PRIVATE fastfs-bound-admission-context-fixture)
target_compile_definitions(test_fastfs_bound_admission_context PRIVATE
    FASTFS_CARRIER_BOOTSTRAP_FIXTURE=1 FASTFS_TEST_POLICY_PATH_HOOK=1)
if(MINGW)
    target_compile_definitions(test_fastfs_bound_admission_context PRIVATE FASTFS_TEST_WRAP_BOUND_ADMISSION=1)
    target_link_options(test_fastfs_bound_admission_context PRIVATE
        "LINKER:--wrap=__imp_CreateFileW"
        "LINKER:--wrap=__imp_CloseHandle"
        "LINKER:--wrap=__imp_LookupAccountNameW"
        "LINKER:--wrap=BCryptGenRandom")
endif()
add_test(NAME test_fastfs_bound_admission_context COMMAND test_fastfs_bound_admission_context)
set_tests_properties(test_fastfs_bound_admission_context PROPERTIES TIMEOUT 60)
endif()

add_executable(test_fastfs_bound_mount_operation_coordinator_closed
    tests/test_fastfs_bound_mount_operation_coordinator_closed.cpp)
target_link_libraries(test_fastfs_bound_mount_operation_coordinator_closed PRIVATE
    fastfs-bound-mount-operation-coordinator)
add_test(NAME test_fastfs_bound_mount_operation_coordinator_closed
    COMMAND test_fastfs_bound_mount_operation_coordinator_closed)
set_tests_properties(test_fastfs_bound_mount_operation_coordinator_closed PROPERTIES TIMEOUT 30)

if(_plyfs_has_carrier_bootstrap_fixture)
add_executable(test_fastfs_bound_mount_operation_coordinator
    tests/test_fastfs_bound_mount_operation_coordinator.cpp)
target_link_libraries(test_fastfs_bound_mount_operation_coordinator PRIVATE
    fastfs-bound-mount-operation-coordinator-fixture)
target_compile_definitions(test_fastfs_bound_mount_operation_coordinator PRIVATE
    FASTFS_CARRIER_BOOTSTRAP_FIXTURE=1 FASTFS_TEST_POLICY_PATH_HOOK=1)
if(MINGW)
    target_compile_definitions(test_fastfs_bound_mount_operation_coordinator PRIVATE
        FASTFS_TEST_WRAP_BOUND_ADMISSION=1)
    target_link_options(test_fastfs_bound_mount_operation_coordinator PRIVATE
        "LINKER:--wrap=__imp_CreateFileW"
        "LINKER:--wrap=__imp_CloseHandle"
        "LINKER:--wrap=__imp_LookupAccountNameW"
        "LINKER:--wrap=BCryptGenRandom")
endif()
add_test(NAME test_fastfs_bound_mount_operation_coordinator
    COMMAND test_fastfs_bound_mount_operation_coordinator)
set_tests_properties(test_fastfs_bound_mount_operation_coordinator PROPERTIES TIMEOUT 60)
endif()

add_executable(test_fastfs_bound_mount_plan tests/test_fastfs_bound_mount_plan.cpp)
target_link_libraries(test_fastfs_bound_mount_plan PRIVATE fastfs-bound-mount-plan)
add_test(NAME test_fastfs_bound_mount_plan COMMAND test_fastfs_bound_mount_plan)
set_tests_properties(test_fastfs_bound_mount_plan PROPERTIES TIMEOUT 20)

add_executable(test_fastfs_carrier_user_facts_exchange_closed
    tests/test_fastfs_carrier_user_facts_exchange_closed.cpp)
target_link_libraries(test_fastfs_carrier_user_facts_exchange_closed PRIVATE
    fastfs-carrier-user-facts-exchange)
add_test(NAME test_fastfs_carrier_user_facts_exchange_closed
    COMMAND test_fastfs_carrier_user_facts_exchange_closed)
set_tests_properties(test_fastfs_carrier_user_facts_exchange_closed PROPERTIES TIMEOUT 30)

if(_plyfs_has_carrier_bootstrap_fixture)
add_executable(test_fastfs_carrier_user_facts_exchange
    tests/test_fastfs_carrier_user_facts_exchange.cpp)
target_link_libraries(test_fastfs_carrier_user_facts_exchange PRIVATE
    fastfs-carrier-user-facts-exchange-fixture)
target_compile_definitions(test_fastfs_carrier_user_facts_exchange PRIVATE
    FASTFS_CARRIER_BOOTSTRAP_FIXTURE=1 FASTFS_TEST_POLICY_PATH_HOOK=1)
if(MINGW)
    target_compile_definitions(test_fastfs_carrier_user_facts_exchange PRIVATE
        FASTFS_TEST_WRAP_BOUND_ADMISSION=1)
    target_link_options(test_fastfs_carrier_user_facts_exchange PRIVATE
        "LINKER:--wrap=__imp_CreateFileW"
        "LINKER:--wrap=__imp_CloseHandle"
        "LINKER:--wrap=__imp_LookupAccountNameW"
        "LINKER:--wrap=BCryptGenRandom")
endif()
add_test(NAME test_fastfs_carrier_user_facts_exchange
    COMMAND test_fastfs_carrier_user_facts_exchange)
set_tests_properties(test_fastfs_carrier_user_facts_exchange PROPERTIES TIMEOUT 60)
endif()

add_executable(test_fastfs_worker_carrier_binding_audit_closed
    tests/test_fastfs_worker_carrier_binding_audit_closed.cpp)
target_link_libraries(test_fastfs_worker_carrier_binding_audit_closed PRIVATE
    fastfs-worker-carrier-binding-audit)
add_test(NAME test_fastfs_worker_carrier_binding_audit_closed
    COMMAND test_fastfs_worker_carrier_binding_audit_closed)
set_tests_properties(test_fastfs_worker_carrier_binding_audit_closed PROPERTIES TIMEOUT 30)

if(_plyfs_has_carrier_bootstrap_fixture)
add_executable(test_fastfs_worker_carrier_binding_audit
    tests/test_fastfs_worker_carrier_binding_audit.cpp)
target_link_libraries(test_fastfs_worker_carrier_binding_audit PRIVATE
    fastfs-worker-carrier-binding-audit-fixture)
target_compile_definitions(test_fastfs_worker_carrier_binding_audit PRIVATE
    FASTFS_CARRIER_BOOTSTRAP_FIXTURE=1 FASTFS_TEST_POLICY_PATH_HOOK=1)
if(MINGW)
    target_compile_definitions(test_fastfs_worker_carrier_binding_audit PRIVATE
        FASTFS_TEST_WRAP_BOUND_ADMISSION=1)
    target_link_options(test_fastfs_worker_carrier_binding_audit PRIVATE
        "LINKER:--wrap=__imp_CreateFileW"
        "LINKER:--wrap=__imp_CloseHandle"
        "LINKER:--wrap=__imp_LookupAccountNameW"
        "LINKER:--wrap=BCryptGenRandom")
endif()
add_test(NAME test_fastfs_worker_carrier_binding_audit
    COMMAND test_fastfs_worker_carrier_binding_audit)
set_tests_properties(test_fastfs_worker_carrier_binding_audit PROPERTIES TIMEOUT 60)
endif()

add_executable(test_fastfs_bound_mount_candidate_pipeline_closed
    tests/test_fastfs_bound_mount_candidate_pipeline_closed.cpp)
target_link_libraries(test_fastfs_bound_mount_candidate_pipeline_closed PRIVATE
    fastfs-bound-mount-candidate-pipeline)
add_test(NAME test_fastfs_bound_mount_candidate_pipeline_closed
    COMMAND test_fastfs_bound_mount_candidate_pipeline_closed)
set_tests_properties(test_fastfs_bound_mount_candidate_pipeline_closed PROPERTIES TIMEOUT 30)

if(_plyfs_has_carrier_bootstrap_fixture)
add_executable(test_fastfs_bound_mount_candidate_pipeline
    tests/test_fastfs_bound_mount_candidate_pipeline.cpp)
target_link_libraries(test_fastfs_bound_mount_candidate_pipeline PRIVATE
    fastfs-bound-mount-candidate-pipeline-fixture)
target_compile_definitions(test_fastfs_bound_mount_candidate_pipeline PRIVATE
    FASTFS_CARRIER_BOOTSTRAP_FIXTURE=1 FASTFS_TEST_POLICY_PATH_HOOK=1)
if(MINGW)
    target_compile_definitions(test_fastfs_bound_mount_candidate_pipeline PRIVATE
        FASTFS_TEST_WRAP_BOUND_ADMISSION=1)
    target_link_options(test_fastfs_bound_mount_candidate_pipeline PRIVATE
        "LINKER:--wrap=__imp_CreateFileW"
        "LINKER:--wrap=__imp_CloseHandle"
        "LINKER:--wrap=__imp_LookupAccountNameW"
        "LINKER:--wrap=BCryptGenRandom")
endif()
add_test(NAME test_fastfs_bound_mount_candidate_pipeline
    COMMAND test_fastfs_bound_mount_candidate_pipeline)
set_tests_properties(test_fastfs_bound_mount_candidate_pipeline PROPERTIES TIMEOUT 60)
endif()

add_executable(test_fastfs_bound_mount_operation_lifecycle_closed
    tests/test_fastfs_bound_mount_operation_lifecycle_closed.cpp)
target_link_libraries(test_fastfs_bound_mount_operation_lifecycle_closed PRIVATE
    fastfs-bound-mount-operation-lifecycle)
add_test(NAME test_fastfs_bound_mount_operation_lifecycle_closed
    COMMAND test_fastfs_bound_mount_operation_lifecycle_closed)
set_tests_properties(test_fastfs_bound_mount_operation_lifecycle_closed PROPERTIES TIMEOUT 30)

if(_plyfs_has_carrier_bootstrap_fixture)
add_executable(test_fastfs_bound_mount_operation_lifecycle
    tests/test_fastfs_bound_mount_operation_lifecycle.cpp)
target_link_libraries(test_fastfs_bound_mount_operation_lifecycle PRIVATE
    fastfs-bound-mount-operation-lifecycle-fixture)
target_compile_definitions(test_fastfs_bound_mount_operation_lifecycle PRIVATE
    FASTFS_CARRIER_BOOTSTRAP_FIXTURE=1 FASTFS_TEST_POLICY_PATH_HOOK=1)
if(MINGW)
    target_compile_definitions(test_fastfs_bound_mount_operation_lifecycle PRIVATE
        FASTFS_TEST_WRAP_BOUND_ADMISSION=1)
    target_link_options(test_fastfs_bound_mount_operation_lifecycle PRIVATE
        "LINKER:--wrap=__imp_CreateFileW"
        "LINKER:--wrap=__imp_CloseHandle"
        "LINKER:--wrap=__imp_LookupAccountNameW"
        "LINKER:--wrap=BCryptGenRandom")
endif()
add_test(NAME test_fastfs_bound_mount_operation_lifecycle
    COMMAND test_fastfs_bound_mount_operation_lifecycle)
set_tests_properties(test_fastfs_bound_mount_operation_lifecycle PROPERTIES TIMEOUT 60)
endif()

# FA07.42：ServicePipeServer 隔离测试 pipe 受绑路由默认关闭接入与生产 core 零污染专项。
add_executable(test_fastfs_service_pipe_bound_routes_closed
    tests/test_fastfs_service_pipe_bound_routes_closed.cpp)
target_link_libraries(test_fastfs_service_pipe_bound_routes_closed PRIVATE
    fastfs-service-core)
target_link_options(test_fastfs_service_pipe_bound_routes_closed PRIVATE -municode)
add_test(NAME test_fastfs_service_pipe_bound_routes_closed
    COMMAND test_fastfs_service_pipe_bound_routes_closed)
set_tests_properties(test_fastfs_service_pipe_bound_routes_closed PROPERTIES TIMEOUT 30)

if(_plyfs_has_carrier_bootstrap_fixture)
add_executable(test_fastfs_service_pipe_bound_routes
    tests/test_fastfs_service_pipe_bound_routes.cpp)
target_link_libraries(test_fastfs_service_pipe_bound_routes PRIVATE
    fastfs-service-test-core)
target_compile_definitions(test_fastfs_service_pipe_bound_routes PRIVATE
    FASTFS_TEST_STORE_PATH_HOOK=1 FASTFS_CARRIER_BOOTSTRAP_FIXTURE=1)
target_link_options(test_fastfs_service_pipe_bound_routes PRIVATE -municode)
if(MINGW)
    target_compile_definitions(test_fastfs_service_pipe_bound_routes PRIVATE
        FASTFS_TEST_WRAP_BOUND_LOOKUP=1)
    target_link_options(test_fastfs_service_pipe_bound_routes PRIVATE
        "LINKER:--wrap=__imp_LookupAccountNameW")
endif()
add_test(NAME test_fastfs_service_pipe_bound_routes
    COMMAND test_fastfs_service_pipe_bound_routes)
set_tests_properties(test_fastfs_service_pipe_bound_routes PROPERTIES TIMEOUT 60)
endif()

# FA07.43：隔离 ServiceHost + 受绑 MountWorkerHost 全链路验收与生产闭锁专项。
add_executable(test_fastfs_bound_host_worker_closed
    tests/test_fastfs_bound_host_worker_closed.cpp)
target_include_directories(test_fastfs_bound_host_worker_closed PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(test_fastfs_bound_host_worker_closed PRIVATE
    fastfs-service-core
    fastfs-bound-mount-plan)
target_link_options(test_fastfs_bound_host_worker_closed PRIVATE -municode)
add_dependencies(test_fastfs_bound_host_worker_closed fastfs-mount)
add_test(NAME test_fastfs_bound_host_worker_closed
    COMMAND test_fastfs_bound_host_worker_closed)
set_tests_properties(test_fastfs_bound_host_worker_closed PROPERTIES TIMEOUT 45)

if(_plyfs_has_carrier_bootstrap_fixture)
add_executable(test_fastfs_bound_host_worker_e2e
    tests/test_fastfs_bound_host_worker_e2e.cpp)
target_include_directories(test_fastfs_bound_host_worker_e2e PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(test_fastfs_bound_host_worker_e2e PRIVATE
    fastfs-service-bound-e2e-test-core)
target_link_options(test_fastfs_bound_host_worker_e2e PRIVATE -municode)
if(MINGW)
    target_compile_definitions(test_fastfs_bound_host_worker_e2e PRIVATE
        FASTFS_TEST_WRAP_BOUND_LOOKUP=1)
    target_link_options(test_fastfs_bound_host_worker_e2e PRIVATE
        "LINKER:--wrap=__imp_LookupAccountNameW")
endif()
add_dependencies(test_fastfs_bound_host_worker_e2e
    fastfs-mount-bound-test fastfs-mount)
add_test(NAME test_fastfs_bound_host_worker_e2e
    COMMAND test_fastfs_bound_host_worker_e2e)
set_tests_properties(test_fastfs_bound_host_worker_e2e PROPERTIES TIMEOUT 90)

# FA07.44：隔离 3 进程 (ManagerHost -> ServiceHost -> MountWorkerHost) 生产 Temporary v12 E2E 专项。
add_executable(test_fastfs_bound_temporary_3proc_e2e
    tests/test_fastfs_bound_temporary_3proc_e2e.cpp)
target_include_directories(test_fastfs_bound_temporary_3proc_e2e PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(test_fastfs_bound_temporary_3proc_e2e PRIVATE
    fastfs-service-bound-e2e-test-core
    fastfs-manager-core-bound-test
    fastfs-manager-client)
target_link_options(test_fastfs_bound_temporary_3proc_e2e PRIVATE -municode)
if(MINGW)
    target_compile_definitions(test_fastfs_bound_temporary_3proc_e2e PRIVATE
        FASTFS_TEST_WRAP_BOUND_LOOKUP=1)
    target_link_options(test_fastfs_bound_temporary_3proc_e2e PRIVATE
        "LINKER:--wrap=__imp_LookupAccountNameW")
endif()
add_dependencies(test_fastfs_bound_temporary_3proc_e2e
    fastfs-mount-bound-test fastfs-mount fastfs-service fastfs-manager)
add_test(NAME test_fastfs_bound_temporary_3proc_e2e
    COMMAND test_fastfs_bound_temporary_3proc_e2e)
set_tests_properties(test_fastfs_bound_temporary_3proc_e2e PROPERTIES TIMEOUT 120)
endif()

# FA06.11 §6.1：挂载点目录 identity 合同专项（捕获/比对/plan 往返/旧 schema 拒绝）。
add_executable(test_fastfs_mount_directory_identity
    tests/test_fastfs_mount_directory_identity.cpp)
target_include_directories(test_fastfs_mount_directory_identity PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_mount_directory_identity PRIVATE
    fastfs-mount-directory-identity
    fastfs-persistent-mount-definition
    fastfs-mount-plan
    advapi32
)
add_test(NAME test_fastfs_mount_directory_identity
    COMMAND test_fastfs_mount_directory_identity)
set_tests_properties(test_fastfs_mount_directory_identity PROPERTIES TIMEOUT 60)

# FA06.11 §6.1：identity 选择规则门禁（租约优先 / 现采 / 显式 absent）。
add_executable(test_fastfs_manager_mount_identity_selection
    tests/test_fastfs_manager_mount_identity_selection.cpp
)
target_include_directories(test_fastfs_manager_mount_identity_selection PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_manager_mount_identity_selection PRIVATE
    fastfs-manager-core
)
add_test(NAME test_fastfs_manager_mount_identity_selection
    COMMAND test_fastfs_manager_mount_identity_selection)
set_tests_properties(test_fastfs_manager_mount_identity_selection
    PROPERTIES TIMEOUT 60)

# FA06.11 §6.2：逐 operation 终态投影专项（纯投影规则 + wire 编码）。
add_executable(test_fastfs_persistent_mount_operation_terminal
    tests/test_fastfs_persistent_mount_operation_terminal.cpp
)
target_include_directories(test_fastfs_persistent_mount_operation_terminal PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_persistent_mount_operation_terminal PRIVATE
    fastfs-service-core
)
add_test(NAME test_fastfs_persistent_mount_operation_terminal
    COMMAND test_fastfs_persistent_mount_operation_terminal)
set_tests_properties(test_fastfs_persistent_mount_operation_terminal
    PROPERTIES TIMEOUT 60)
set_tests_properties(test_fastfs_mount_policy PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 30)

add_test(NAME test_fastfs_service_host_worker_recovery_share120
    COMMAND test_fastfs_service_host_worker_recovery --share120-gated-real-mature)
set_tests_properties(test_fastfs_service_host_worker_recovery_share120
    PROPERTIES TIMEOUT 60)
add_test(NAME test_fastfs_service_host_worker_recovery_share121
    COMMAND test_fastfs_service_host_worker_recovery --share121-gated-real-catalog-committed)
set_tests_properties(test_fastfs_service_host_worker_recovery_share121
    PROPERTIES TIMEOUT 60)
add_test(NAME test_fastfs_service_host_worker_recovery_share122
    COMMAND test_fastfs_service_host_worker_recovery --share122-gated-real-initial-ready-disconnect)
set_tests_properties(test_fastfs_service_host_worker_recovery_share122
    PROPERTIES TIMEOUT 60)
add_test(NAME test_fastfs_service_host_worker_recovery_share123
    COMMAND test_fastfs_service_host_worker_recovery --share123-synthetic-new-pid-retry)
set_tests_properties(test_fastfs_service_host_worker_recovery_share123
    PROPERTIES TIMEOUT 60)
add_test(NAME test_fastfs_service_host_worker_recovery_share132
    COMMAND test_fastfs_service_host_worker_recovery --share132-real-new-pid-retry)
set_tests_properties(test_fastfs_service_host_worker_recovery_share132
    PROPERTIES TIMEOUT 90)
add_test(NAME test_fastfs_service_host_worker_recovery_share133
    COMMAND test_fastfs_service_host_worker_recovery --share133-synthetic-catalog-committed-retry)
set_tests_properties(test_fastfs_service_host_worker_recovery_share133
    PROPERTIES TIMEOUT 60)
add_test(NAME test_fastfs_service_host_worker_recovery_share156
    COMMAND test_fastfs_service_host_worker_recovery --share156-shared-owner-recovery)
set_tests_properties(test_fastfs_service_host_worker_recovery_share156
    PROPERTIES TIMEOUT 90)
add_test(NAME test_fastfs_service_host_worker_recovery_share158
    COMMAND test_fastfs_service_host_worker_recovery --share158-shared-owner-pin-remove)
set_tests_properties(test_fastfs_service_host_worker_recovery_share158
    PROPERTIES TIMEOUT 90)
add_test(NAME test_fastfs_service_host_worker_recovery_share159
    COMMAND test_fastfs_service_host_worker_recovery --share159-shared-owner-pin-retry)
set_tests_properties(test_fastfs_service_host_worker_recovery_share159
    PROPERTIES TIMEOUT 90)
add_test(NAME test_fastfs_service_host_worker_recovery_share160
    COMMAND test_fastfs_service_host_worker_recovery --share160-shared-owner-pin-cross-epoch-remove)
set_tests_properties(test_fastfs_service_host_worker_recovery_share160
    PROPERTIES TIMEOUT 90)
add_test(NAME test_fastfs_service_host_worker_recovery_share125
    COMMAND test_fastfs_service_host_worker_recovery --share125-worker-identified-committed)
set_tests_properties(test_fastfs_service_host_worker_recovery_share125
    PROPERTIES TIMEOUT 60)
add_test(NAME test_fastfs_service_host_worker_recovery_share125_launch_armed
    COMMAND test_fastfs_service_host_worker_recovery --share125-launch-armed-committed)
set_tests_properties(test_fastfs_service_host_worker_recovery_share125_launch_armed
    PROPERTIES TIMEOUT 60)
add_test(NAME test_fastfs_service_worker_bundle_trust
    COMMAND test_fastfs_service_worker_bundle_trust)
set_tests_properties(test_fastfs_service_worker_bundle_trust PROPERTIES TIMEOUT 30)
add_test(NAME test_fastfs_service_installation COMMAND test_fastfs_service_installation)
add_test(NAME test_fastfs_persistent_mount_catalog
    COMMAND test_fastfs_persistent_mount_catalog)
add_test(NAME test_fastfs_persistent_mount_removal_coordinator
    COMMAND test_fastfs_persistent_mount_removal_coordinator)
set_tests_properties(test_fastfs_persistent_mount_removal_coordinator
    PROPERTIES TIMEOUT 30)
add_test(NAME test_fastfs_persistent_mount_service
    COMMAND test_fastfs_persistent_mount_service)
add_test(NAME test_fastfs_service_shared_pin_dispatch
    COMMAND test_fastfs_service_shared_pin_dispatch)
set_tests_properties(test_fastfs_service_shared_pin_dispatch PROPERTIES
    TIMEOUT 60)
add_test(NAME test_fastfs_service_machine_shared_prepare
    COMMAND test_fastfs_service_machine_shared_prepare)
set_tests_properties(test_fastfs_service_machine_shared_prepare PROPERTIES
    TIMEOUT 60)
add_test(NAME test_fastfs_service_machine_shared_admission
    COMMAND test_fastfs_service_machine_shared_prepare --share168-real-worker)
set_tests_properties(test_fastfs_service_machine_shared_admission PROPERTIES
    TIMEOUT 120 SKIP_RETURN_CODE 77)
add_test(NAME test_fastfs_service_machine_shared_removal
    COMMAND test_fastfs_service_machine_shared_prepare --share169-real-worker)
set_tests_properties(test_fastfs_service_machine_shared_removal PROPERTIES
    TIMEOUT 120 SKIP_RETURN_CODE 77)
add_test(NAME test_fastfs_persistent_mount_worker_plan
    COMMAND test_fastfs_persistent_mount_worker_plan)
set_tests_properties(test_fastfs_persistent_mount_worker_plan
    PROPERTIES TIMEOUT 20)
add_test(NAME test_fastfs_service_persistent_mount_wire
    COMMAND test_fastfs_service_persistent_mount_wire)
add_test(NAME test_fastfs_service_protocol COMMAND test_fastfs_service_protocol)
add_test(NAME test_fastfs_service_security COMMAND test_fastfs_service_security)
add_test(NAME test_fastfs_service_generation_authority COMMAND test_fastfs_service_generation_authority)
add_test(NAME test_fastfs_service_pipe_security COMMAND test_fastfs_service_pipe_security)
add_test(NAME test_fastfs_service_registration COMMAND test_fastfs_service_registration)

add_test(NAME test_fastfs_resource_coordinator COMMAND test_fastfs_resource_coordinator)
add_test(NAME test_fastfs_service_budget_wire COMMAND test_fastfs_service_budget_wire)
add_test(NAME test_fastfs_service_removing_bridge
    COMMAND test_fastfs_service_removing_bridge)
set_tests_properties(test_fastfs_service_removing_bridge PROPERTIES TIMEOUT 20)
add_test(NAME test_fastfs_resource_persistence COMMAND test_fastfs_resource_persistence)
add_test(NAME test_fastfs_service_budget_restart COMMAND test_fastfs_service_budget_restart)
add_test(NAME test_fastfs_service_store_reconcile COMMAND test_fastfs_service_store_reconcile)
add_test(NAME test_fastfs_mount_worker COMMAND test_fastfs_mount_worker)
add_test(NAME test_fastfs_worker_budget_lifecycle COMMAND test_fastfs_worker_budget_lifecycle)
add_test(NAME test_fastfs_worker_budget_ack COMMAND test_fastfs_worker_budget_ack)
add_test(NAME test_fastfs_worker_session COMMAND test_fastfs_worker_session)
add_test(NAME test_fastfs_worker_recovery_policy
    COMMAND test_fastfs_worker_recovery_policy)
add_test(NAME test_fastfs_worker_process_policy COMMAND test_fastfs_worker_process_policy)
add_test(NAME test_fastfs_worker_process_command COMMAND test_fastfs_worker_process_command)
add_test(NAME test_fastfs_worker_process_runner COMMAND test_fastfs_worker_process_runner)
add_test(NAME test_fastfs_worker_process_owner COMMAND test_fastfs_worker_process_owner)
add_test(NAME test_fastfs_worker_process_admission COMMAND test_fastfs_worker_process_admission)
add_test(NAME test_fastfs_worker_process_control_owner COMMAND test_fastfs_worker_process_control_owner)
add_test(NAME test_fastfs_view_generation COMMAND test_fastfs_view_generation)
add_test(NAME test_fastfs_shared_content_store COMMAND test_fastfs_shared_content_store)
add_test(NAME test_fastfs_machine_raw_import COMMAND test_fastfs_machine_raw_import
    --run-dir "${CMAKE_CURRENT_BINARY_DIR}/test-work")
add_test(NAME test_fastfs_shared_content_store_adapter COMMAND test_fastfs_shared_content_store_adapter)
add_test(NAME test_fastfs_shared_content_store_lease COMMAND test_fastfs_shared_content_store_lease)
add_test(NAME test_fastfs_shared_content_store_maintenance COMMAND test_fastfs_shared_content_store_maintenance)
add_test(NAME test_fastfs_shared_content_store_faults COMMAND test_fastfs_shared_content_store_faults)
add_test(NAME test_fastfs_shared_content_store_ledger COMMAND test_fastfs_shared_content_store_ledger)
add_test(NAME test_fastfs_shared_content_store_client COMMAND test_fastfs_shared_content_store_client)
add_test(NAME test_fastfs_owner_pin_journal COMMAND test_fastfs_owner_pin_journal
    --run-root "${CMAKE_CURRENT_BINARY_DIR}/test-work/test_fastfs_owner_pin_journal")
add_test(NAME test_fastfs_projfs_strict_source COMMAND test_fastfs_projfs_strict_source)
add_test(NAME test_fastfs_projfs_root_proof COMMAND test_fastfs_projfs_root_proof)
add_test(NAME test_fastfs_manager COMMAND test_fastfs_manager)
add_test(NAME test_fastfs_product_entry COMMAND test_fastfs_product_entry)
add_test(NAME test_fastfsctl_cli COMMAND test_fastfsctl_cli)
set_tests_properties(test_fastfsctl_cli PROPERTIES TIMEOUT 30)
add_test(NAME test_projfs_preflight COMMAND test_projfs_preflight)
set_tests_properties(test_projfs_preflight PROPERTIES TIMEOUT 30)
add_test(NAME test_fastfs_manager_protocol COMMAND test_fastfs_manager_protocol)
add_test(NAME test_fastfs_manager_open_mount_codec COMMAND test_fastfs_manager_open_mount_codec)
set_tests_properties(test_fastfs_manager_open_mount_codec PROPERTIES TIMEOUT 10)
add_test(NAME test_fastfs_worker_control_owner COMMAND test_fastfs_worker_control_owner)
add_test(NAME test_fastfs_manager_run_forwarding COMMAND test_fastfs_manager_run_forwarding)
add_test(NAME test_fastfs_manager_registration COMMAND test_fastfs_manager_registration)
add_test(NAME test_fastfs_manager_mount_state COMMAND test_fastfs_manager_mount_state)
# FA10 收口：Manager runtime 根的 owner/DACL 门禁回归（新建根写受保护 DACL，
# 已存在的根不修复、仍被门禁拒绝）。只用构建树唯一临时目录，不接 SCM/pipe/Worker。
add_executable(test_fastfs_manager_runtime_acl
    tests/test_fastfs_manager_runtime_acl.cpp
)
target_include_directories(test_fastfs_manager_runtime_acl PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(test_fastfs_manager_runtime_acl PRIVATE
    fastfs-manager-core
)
add_test(NAME test_fastfs_manager_runtime_acl COMMAND test_fastfs_manager_runtime_acl)
add_test(NAME test_fastfs_caller_mount_outbox COMMAND test_fastfs_caller_mount_outbox)
add_test(NAME test_fastfs_manager_control_index COMMAND test_fastfs_manager_control_index)
add_test(NAME test_fastfs_manager_mount_point_lease COMMAND test_fastfs_manager_mount_point_lease)
set_tests_properties(test_fastfs_manager_mount_point_lease PROPERTIES TIMEOUT 30)
add_test(NAME test_fastfs_manager_mount_request_journal COMMAND test_fastfs_manager_mount_request_journal)
set_tests_properties(test_fastfs_manager_mount_request_journal PROPERTIES TIMEOUT 30)
add_test(NAME test_fastfs_manager_open_mount_journal COMMAND test_fastfs_manager_open_mount_journal)
set_tests_properties(test_fastfs_manager_open_mount_journal PROPERTIES TIMEOUT 30)
add_test(NAME test_fastfs_manager_carrier_binding COMMAND test_fastfs_manager_carrier_binding)
set_tests_properties(test_fastfs_manager_carrier_binding PROPERTIES TIMEOUT 30)
add_test(NAME test_fastfs_manager_recovery_gate COMMAND test_fastfs_manager_recovery_gate)
set_tests_properties(test_fastfs_manager_recovery_gate PROPERTIES TIMEOUT 60)
add_test(NAME test_fastfs_manager_authority_guard COMMAND test_fastfs_manager_authority_guard)
set_tests_properties(test_fastfs_manager_authority_guard PROPERTIES TIMEOUT 60)
add_test(NAME test_fastfs_manager_dispatch_shape COMMAND test_fastfs_manager_dispatch_shape)
set_tests_properties(test_fastfs_manager_dispatch_shape PROPERTIES TIMEOUT 60)
add_test(NAME test_fastfs_manager_retirement COMMAND test_fastfs_manager_retirement)
set_tests_properties(test_fastfs_manager_retirement PROPERTIES TIMEOUT 60)
add_test(NAME test_fastfs_manager_identity_conflict COMMAND test_fastfs_manager_identity_conflict)
set_tests_properties(test_fastfs_manager_identity_conflict PROPERTIES TIMEOUT 60)
add_test(NAME test_fastfs_manager_terminal_decision COMMAND test_fastfs_manager_terminal_decision)
set_tests_properties(test_fastfs_manager_terminal_decision PROPERTIES TIMEOUT 60)
add_test(NAME test_fastfs_manager_terminal_retirement COMMAND test_fastfs_manager_terminal_retirement)
set_tests_properties(test_fastfs_manager_terminal_retirement PROPERTIES TIMEOUT 60)
add_test(NAME test_fastfs_manager_acceptance COMMAND test_fastfs_manager_acceptance)
set_tests_properties(test_fastfs_manager_acceptance PROPERTIES TIMEOUT 60)
set_tests_properties(test_fastfs_caller_mount_outbox test_fastfs_manager_control_index PROPERTIES TIMEOUT 30)
add_test(NAME test_fastfs_manager_capacity COMMAND test_fastfs_manager_capacity)
add_test(NAME test_fastfs_worker_reconnect COMMAND test_fastfs_worker_reconnect)
add_test(NAME test_fastfs_manager_watcher COMMAND test_fastfs_manager_watcher)
add_test(NAME test_fastfs_manager_claim COMMAND test_fastfs_manager_claim)
add_test(NAME test_fastfs_manager_mount COMMAND test_fastfs_manager_mount)
add_test(NAME test_fastfsctl_service_owned COMMAND test_fastfs_manager_mount --cli-lifecycle)
add_test(NAME test_fastfs_shell_service_owned COMMAND test_fastfs_manager_mount --shell-lifecycle)

# SHARE-143：registration/capacity/watcher 仍是旧固定 pipe 专项，继续禁用并保留
# 未验收状态；test_fastfs_manager_mount 已切换为唯一 test pipe 的 Service-owned 专项。
set_tests_properties(
    test_fastfs_manager_registration
    test_fastfs_manager_capacity
    test_fastfs_manager_watcher
    PROPERTIES DISABLED TRUE
)
set_tests_properties(test_fastfs_manager_mount test_fastfsctl_service_owned test_fastfs_shell_service_owned PROPERTIES
    TIMEOUT 120 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE RESOURCE_LOCK "unionfs_mount")
if(UNIONFS_BUILD_INJECT)
add_test(NAME test_inject_snapshot COMMAND test_inject_snapshot)
add_test(NAME test_inject_runtime COMMAND test_inject_runtime)
add_test(NAME test_inject_cooperative_view COMMAND test_inject_cooperative_view)
set_tests_properties(test_inject_cooperative_view PROPERTIES
    TIMEOUT 30 RESOURCE_LOCK "unionfs_inject")
add_test(NAME test_inject_cooperative_sample COMMAND p38-cooperative-sample)
set_tests_properties(test_inject_cooperative_sample PROPERTIES
    TIMEOUT 30 RESOURCE_LOCK "unionfs_inject")
add_test(NAME test_inject_persistent_content_store COMMAND test_inject_persistent_content_store)
add_test(NAME test_inject_content_broker_persistent COMMAND test_inject_content_broker_persistent)
add_test(NAME test_inject_content_broker_volatile COMMAND test_inject_content_broker_volatile)
add_test(NAME test_inject_handle_matrix COMMAND test_inject_handle_matrix)
endif()
add_test(NAME test_projfs_view_source COMMAND test_projfs_view_source)
add_test(NAME test_projfs_mutation_bridge COMMAND test_projfs_mutation_bridge)
set_tests_properties(test_projfs_mutation_bridge PROPERTIES TIMEOUT 15)
add_test(NAME test_gitfs_mutation_plan COMMAND test_gitfs_mutation_plan)
set_tests_properties(test_gitfs_mutation_plan PROPERTIES TIMEOUT 15)
add_test(NAME test_gitfs_process COMMAND test_gitfs_process "$<TARGET_FILE:gitfs-process-helper>")
set_tests_properties(test_gitfs_process PROPERTIES TIMEOUT 45)
add_test(NAME test_gitfs_host_exit COMMAND test_gitfs_host_exit "$<TARGET_FILE:gitfs-host-exit-helper>"
    "${CMAKE_CURRENT_BINARY_DIR}/test-work/test_gitfs_host_exit/fixture")
set_tests_properties(test_gitfs_host_exit PROPERTIES TIMEOUT 90)
add_test(NAME test_gitfs_mount_cleanup COMMAND test_gitfs_mount_cleanup
    "${CMAKE_CURRENT_BINARY_DIR}/test-work/test_gitfs_mount_cleanup/fixture")
set_tests_properties(test_gitfs_mount_cleanup PROPERTIES TIMEOUT 45)
option(FASTGIT_COW_TEST_REMAINING_ONLY "SL-4.18仅在新夹具补验混合场景及未执行六项" OFF)
if(FASTGIT_COW_TEST_REMAINING_ONLY)
    set(FASTGIT_COW_TEST_FIXTURE fixture-recheck)
    set(FASTGIT_COW_TEST_MODE remaining-only)
else()
    set(FASTGIT_COW_TEST_FIXTURE fixture)
    set(FASTGIT_COW_TEST_MODE)
endif()
add_test(NAME test_gitfs_cow_apply COMMAND test_gitfs_cow_apply
    "${CMAKE_CURRENT_BINARY_DIR}/test-work/test_gitfs_cow_apply/${FASTGIT_COW_TEST_FIXTURE}" ${FASTGIT_COW_TEST_MODE})
set_tests_properties(test_gitfs_cow_apply PROPERTIES TIMEOUT 45)
if(FASTGIT_MUTATION_TEST_GIT)
    option(FASTGIT_CLI_TEST_FILTER_ONLY "GitCli专项只在新夹具补验真实filter链" OFF)
    if(FASTGIT_CLI_TEST_FILTER_ONLY)
        set(FASTGIT_CLI_TEST_FIXTURE fixture-filter)
        set(FASTGIT_CLI_TEST_MODE filter-only)
    else()
        set(FASTGIT_CLI_TEST_FIXTURE fixture)
        set(FASTGIT_CLI_TEST_MODE)
    endif()
    add_test(NAME test_gitfs_cli_process COMMAND test_gitfs_cli_process
        "${FASTGIT_MUTATION_TEST_GIT}" "$<TARGET_FILE:gitfs-process-helper>" "$<TARGET_FILE:gitfs-cli-helper>"
        "${CMAKE_CURRENT_BINARY_DIR}/test-work/test_gitfs_cli_process/${FASTGIT_CLI_TEST_FIXTURE}" ${FASTGIT_CLI_TEST_MODE})
    set_tests_properties(test_gitfs_cli_process PROPERTIES TIMEOUT 120)
endif()
if(FASTGIT_MUTATION_TEST_GIT)
    add_test(NAME test_gitfs_mutation_consumer COMMAND test_gitfs_mutation_consumer
        "${FASTGIT_MUTATION_TEST_GIT}" "$<TARGET_FILE:gitfs-coordination-helper>"
        "${CMAKE_CURRENT_BINARY_DIR}/test-work/test_gitfs_mutation_consumer/fixture")
    set_tests_properties(test_gitfs_mutation_consumer PROPERTIES TIMEOUT 180)
    add_test(NAME test_gitfs_mutation_git COMMAND test_gitfs_mutation_git
        "${FASTGIT_MUTATION_TEST_GIT}" "$<TARGET_FILE:gitfs-process-helper>"
        "${CMAKE_CURRENT_BINARY_DIR}/test-work/test_gitfs_mutation_git/fixture")
    set_tests_properties(test_gitfs_mutation_git PROPERTIES TIMEOUT 90)
    add_test(NAME test_gitfs_mutation_coordination COMMAND test_gitfs_mutation_coordination
        "${FASTGIT_MUTATION_TEST_GIT}" "$<TARGET_FILE:gitfs-coordination-helper>"
        "${CMAKE_CURRENT_BINARY_DIR}/test-work/test_gitfs_mutation_coordination/fixture")
    set_tests_properties(test_gitfs_mutation_coordination PROPERTIES TIMEOUT 180)
    add_test(NAME test_gitfs_native_index COMMAND test_gitfs_native_index
        "${FASTGIT_MUTATION_TEST_GIT}"
        "${CMAKE_CURRENT_BINARY_DIR}/test-work/test_gitfs_native_index/fixture")
    set_tests_properties(test_gitfs_native_index PROPERTIES TIMEOUT 120)
    add_test(NAME test_gitfs_as1 COMMAND test_gitfs_as1
        "${FASTGIT_MUTATION_TEST_GIT}"
        "${CMAKE_CURRENT_BINARY_DIR}/test-work/test_gitfs_as1/fixture")
    set_tests_properties(test_gitfs_as1 PROPERTIES TIMEOUT 120)
endif()
add_test(NAME test_view_mutation COMMAND test_view_mutation
    "$<TARGET_FILE:sl4-mutation-plugin-abi2>" "$<TARGET_FILE:sl4-mutation-plugin-abi3>")
set_tests_properties(test_view_mutation PROPERTIES TIMEOUT 30)
if(TARGET test_fastgit_sl4_plugin_adoption)
    add_test(NAME test_fastgit_sl4_plugin_adoption COMMAND test_fastgit_sl4_plugin_adoption
        "${UNIONFS_PLUGIN_DIR}")
    set_tests_properties(test_fastgit_sl4_plugin_adoption PROPERTIES TIMEOUT 30)
endif()
if(UNIONFS_BUILD_INJECT)
add_test(NAME test_inject_real_sources COMMAND test_inject_real_sources)
add_test(NAME test_inject_e2e COMMAND test_inject_e2e)
add_test(NAME test_inject_handle_p37 COMMAND test_inject_handle_p37)
add_test(NAME test_inject_read_contract COMMAND test_inject_read_contract)
add_test(NAME test_inject_read_contract_p37 COMMAND test_inject_read_contract_p37)
add_test(NAME test_inject_read_classifier COMMAND test_inject_read_classifier)
add_test(NAME test_inject_read_fallback_p37 COMMAND test_inject_read_fallback_p37)
add_test(NAME test_inject_read_capability COMMAND test_inject_read_capability)
add_test(NAME test_inject_section_probe COMMAND test_inject_section_probe)
add_test(NAME test_inject_section_probe_p37 COMMAND test_inject_section_probe_p37)
endif()
add_test(NAME test_pe_imports COMMAND test_pe_imports)
if(TARGET test_winfsp_parameter_errors)
    add_test(NAME test_winfsp_parameter_errors COMMAND test_winfsp_parameter_errors
        "${WINFSP_ROOT}/bin/winfsp-x64.dll" "$<TARGET_FILE:winfsp-frontend>")
    set_tests_properties(test_winfsp_parameter_errors PROPERTIES TIMEOUT 20)
endif()
if(TARGET test_mount)
    add_test(NAME test_mount COMMAND test_mount)
    set_tests_properties(test_mount PROPERTIES SKIP_RETURN_CODE 77)
endif()
if(TARGET test_projfs_recursion AND EXISTS "${PLYFS_PLUGINS_GPL_DIR}/tests/fixtures/nested.dwarfs")
    add_test(NAME test_projfs_recursion COMMAND test_projfs_recursion)
    set_tests_properties(test_projfs_recursion PROPERTIES SKIP_RETURN_CODE 77)
endif()
if(UNIONFS_BUILD_INJECT)
set_tests_properties(test_inject_e2e PROPERTIES SKIP_RETURN_CODE 77)
set_tests_properties(test_inject_handle_p37 PROPERTIES SKIP_RETURN_CODE 77)
set_tests_properties(test_inject_read_contract PROPERTIES SKIP_RETURN_CODE 77)
set_tests_properties(test_inject_read_contract_p37 PROPERTIES SKIP_RETURN_CODE 77)
set_tests_properties(test_inject_read_classifier PROPERTIES SKIP_RETURN_CODE 77)
set_tests_properties(test_inject_read_fallback_p37 PROPERTIES SKIP_RETURN_CODE 77)
set_tests_properties(test_inject_read_capability PROPERTIES SKIP_RETURN_CODE 77)
set_tests_properties(test_inject_section_probe PROPERTIES SKIP_RETURN_CODE 77)
set_tests_properties(test_inject_section_probe_p37 PROPERTIES SKIP_RETURN_CODE 77)
set_tests_properties(test_inject_real_sources PROPERTIES SKIP_RETURN_CODE 77)
endif()
set_tests_properties(test_fastfs_projfs_root_proof PROPERTIES SKIP_RETURN_CODE 77)

# 每个 CTest 测试使用构建树下独立的工作目录，避免相对路径污染仓库根或
# 不同测试之间互相覆盖临时文件。目录只在配置阶段创建，不递归清理任何用户路径。
set(UNIONFS_TEST_WORK_ROOT "${CMAKE_CURRENT_BINARY_DIR}/test-work")
set_tests_properties(
    test_fastfs_service_host_worker_recovery_share120
    test_fastfs_service_host_worker_recovery_share121
    test_fastfs_service_host_worker_recovery_share122
    test_fastfs_service_host_worker_recovery_share132
    PROPERTIES SKIP_RETURN_CODE 77)
file(MAKE_DIRECTORY "${UNIONFS_TEST_WORK_ROOT}")
# 夹具纪律（FA15.12）：测试自建 junction/reparse point 须在退出前 self-clean；禁止持久化污染全局注册表。
function(unionfs_configure_test test_name)
    set(test_work_dir "${UNIONFS_TEST_WORK_ROOT}/${test_name}")
    if(test_name STREQUAL "test_fa01_format_probe" OR
       test_name STREQUAL "test_gitfs_contract")
        # AR00A 要求 bootstrap 工作目录的 basename 固定为 test_overlay；
        # 专项测试与完整 test_overlay 共用同一受控父目录，但各自生成
        # 进程唯一 token 子目录，不会共享 CacheStore 数据。
        set(test_work_dir "${UNIONFS_TEST_WORK_ROOT}/test_overlay")
    endif()
    file(MAKE_DIRECTORY "${test_work_dir}")
    set(test_environment "GIT_TERMINAL_PROMPT=0;GCM_INTERACTIVE=Never")
    if(test_name STREQUAL "test_overlay" OR
       test_name STREQUAL "test_fa01_format_probe" OR
       test_name STREQUAL "test_gitfs_contract")
        # AR00A：test_overlay 在首次构造 CacheStore 前必须收到进程级安全基目录。
        # 该目录只是 bootstrap 的受控父目录，测试程序仍会在其中生成 PID+随机 token 子目录。
        set(test_environment
            "${test_environment};UNIONFS_TEST_WORK_ROOT=${UNIONFS_TEST_WORK_ROOT};UNIONFS_TEST_WORK_DIR=${test_work_dir}")
    endif()
    set_tests_properties(${test_name} PROPERTIES
        WORKING_DIRECTORY "${test_work_dir}"
        ENVIRONMENT "${test_environment}"
    )
endfunction()

unionfs_configure_test(test_fastfs_source_read_capture)
unionfs_configure_test(test_fastfs_registered_source_read)
unionfs_configure_test(test_fastfs_source_owner_composition)
unionfs_configure_test(test_fastfs_bound_admission_context_closed)
unionfs_configure_test(test_fastfs_bound_mount_operation_coordinator_closed)
unionfs_configure_test(test_fastfs_carrier_user_facts_exchange_closed)
unionfs_configure_test(test_fastfs_worker_carrier_binding_audit_closed)
unionfs_configure_test(test_fastfs_bound_mount_candidate_pipeline_closed)
unionfs_configure_test(test_fastfs_bound_mount_operation_lifecycle_closed)
unionfs_configure_test(test_fastfs_service_pipe_bound_routes_closed)
unionfs_configure_test(test_fastfs_bound_host_worker_closed)
if(_plyfs_has_carrier_bootstrap_fixture)
    unionfs_configure_test(test_fastfs_bound_admission_context)
    unionfs_configure_test(test_fastfs_bound_mount_operation_coordinator)
    unionfs_configure_test(test_fastfs_carrier_user_facts_exchange)
    unionfs_configure_test(test_fastfs_worker_carrier_binding_audit)
    unionfs_configure_test(test_fastfs_bound_mount_candidate_pipeline)
    unionfs_configure_test(test_fastfs_bound_mount_operation_lifecycle)
    unionfs_configure_test(test_fastfs_service_pipe_bound_routes)
    unionfs_configure_test(test_fastfs_bound_host_worker_e2e)
endif()
if(TARGET test_winfsp_parameter_errors)
    unionfs_configure_test(test_winfsp_parameter_errors)
endif()

foreach(test_name IN ITEMS
    test_fastfs_readonly_mount_root
    test_fastfs_carrier_namespace
    test_fastfs_mount_policy
    test_projfs_readonly_policy
    test_fastfs_manager_persistent_submit
    test_fastfs_manager_temporary_submit
    test_fastfs_service_temporary_death
    test_fastfs_service_temporary_service_disconnect
    test_fastfs_service_temporary_precommit
    test_archive_basic
    test_fa15_03a_wim
    test_capi
    test_fastfs_contract
    test_legacy_backend_adapter
    test_fastfs_runtime_contract
    test_fastfs_service
    test_fastfs_service_worker_test_admission
    test_fastfs_service_worker_launch_queue
    test_fastfs_service_mount_operation
    test_fastfs_service_host_shared_remove
    test_fastfs_service_installation
    test_fastfs_persistent_mount_catalog
    test_fastfs_persistent_mount_removal_coordinator
    test_fastfs_persistent_mount_service
    test_fastfs_persistent_mount_worker_plan
    test_fastfs_service_persistent_mount_wire
    test_fastfs_service_protocol
    test_fastfs_service_security
    test_fastfs_service_generation_authority
    test_fastfs_service_pipe_security
    test_fastfs_service_registration
    test_fastfs_resource_coordinator
    test_fastfs_service_budget_wire
    test_fastfs_service_removing_bridge
    test_fastfs_resource_persistence
    test_fastfs_service_budget_restart
    test_fastfs_service_store_reconcile
    test_fastfs_mount_worker
    test_fastfs_worker_budget_lifecycle
    test_fastfs_worker_budget_ack
    test_fastfs_worker_session
    test_fastfs_worker_recovery_policy
    test_fastfs_worker_process_policy
    test_fastfs_worker_process_command
    test_fastfs_worker_process_runner
    test_fastfs_worker_process_owner
    test_fastfs_worker_process_admission
    test_fastfs_worker_process_control_owner
    test_fastfs_view_generation
    test_fastfs_shared_content_store
    test_fastfs_machine_raw_import
    test_fastfs_shared_content_store_adapter
    test_fastfs_shared_content_store_lease
    test_fastfs_shared_content_store_maintenance
    test_fastfs_shared_content_store_faults
    test_fastfs_shared_content_store_ledger
    test_fastfs_owner_pin_journal
    test_fastfs_projfs_strict_source
    test_fastfs_projfs_root_proof
    test_fastfs_manager
    test_fastfs_manager_protocol
    test_fastfsctl_cli
    test_projfs_preflight
    test_fastfs_worker_control_owner
    test_fastfs_manager_run_forwarding
    test_fastfs_manager_registration
    test_fastfs_manager_mount_state
    test_fastfs_manager_capacity
    test_fastfs_worker_reconnect
    test_fastfs_manager_watcher
    test_fastfs_manager_claim
    test_projfs_view_source
    test_pe_imports
    test_view_mutation
    test_projfs_mutation_bridge
    test_gitfs_mutation_plan
    test_gitfs_process
    test_gitfs_host_exit
    test_gitfs_mount_cleanup
    test_gitfs_cow_apply
)
    unionfs_configure_test(${test_name})
endforeach()
if(UNIONFS_BUILD_INJECT)
    foreach(test_name IN ITEMS
        test_inject_snapshot
        test_inject_runtime
        test_inject_cooperative_view
        test_inject_cooperative_sample
        test_inject_persistent_content_store
        test_inject_content_broker_persistent
        test_inject_content_broker_volatile
        test_inject_handle_matrix
        test_inject_real_sources
        test_inject_e2e
        test_inject_handle_p37
        test_inject_read_contract
        test_inject_read_contract_p37
        test_inject_read_classifier
        test_inject_read_fallback_p37
        test_inject_read_capability
        test_inject_section_probe
        test_inject_section_probe_p37
    )
        unionfs_configure_test(${test_name})
    endforeach()
endif()
if(TEST test_projfs_recursion)
    unionfs_configure_test(test_projfs_recursion)
endif()
if(FASTGIT_MUTATION_TEST_GIT)
    foreach(test_name IN ITEMS
        test_gitfs_mutation_consumer
        test_gitfs_cli_process
        test_gitfs_mutation_git
        test_gitfs_mutation_coordination
        test_gitfs_native_index
        test_gitfs_as1
    )
        unionfs_configure_test(${test_name})
    endforeach()
endif()
if(TARGET test_mount)
    unionfs_configure_test(test_mount)
endif()
if(TARGET test_fastgit_sl4_plugin_adoption)
    unionfs_configure_test(test_fastgit_sl4_plugin_adoption)
endif()
if(UNIONFS_ENABLE_ARCFMT)
    unionfs_configure_test(test_overlay)
    unionfs_configure_test(test_gitfs_contract)
    unionfs_configure_test(test_fa01_format_probe)
    unionfs_configure_test(test_arcfmt)
    unionfs_configure_test(test_fa14_12)
endif()

# test_overlay 包含本地 GitFS/Archive 集成回归，正常约 150 秒；保留足够余量，
# 防止外部工具异常时无限等待。注入测试会启动子进程，统一限制为 120 秒。
if(UNIONFS_ENABLE_ARCFMT)
    set_tests_properties(test_overlay PROPERTIES TIMEOUT 600 RESOURCE_LOCK "archive_cache")
    set_tests_properties(test_gitfs_contract PROPERTIES TIMEOUT 180 RESOURCE_LOCK "archive_cache")
    set_tests_properties(test_fa01_format_probe PROPERTIES TIMEOUT 60 RESOURCE_LOCK "archive_cache")
endif()
if(UNIONFS_BUILD_INJECT)
set_tests_properties(
    test_inject_snapshot
    test_inject_real_sources
    test_inject_e2e
    test_inject_handle_matrix
    test_inject_handle_p37
    test_inject_read_contract
    test_inject_read_contract_p37
    test_inject_read_classifier
    test_inject_read_fallback_p37
    test_inject_read_capability
    test_inject_section_probe
    test_inject_section_probe_p37
    test_inject_persistent_content_store
    test_inject_content_broker_persistent
    test_inject_content_broker_volatile
    PROPERTIES TIMEOUT 120 RESOURCE_LOCK "unionfs_inject"
)
# T33/T34 为每个 native mutation information class 和 child bootstrap 故障场景
# 启动隔离探针；仍是有界测试，但在低性能 Windows runner 上需要更长预算。
set_tests_properties(
    test_inject_runtime
    PROPERTIES TIMEOUT 420 RESOURCE_LOCK "unionfs_inject"
)
endif()
set_tests_properties(
    test_capi
    test_fastfs_contract
    test_legacy_backend_adapter
    test_fastfs_runtime_contract
    test_fastfs_service
    test_fastfs_service_host_shared_remove
    test_fastfs_service_installation
    test_fastfs_persistent_mount_catalog
    test_fastfs_persistent_mount_removal_coordinator
    test_fastfs_persistent_mount_service
    test_fastfs_persistent_mount_worker_plan
    test_fastfs_service_persistent_mount_wire
    test_fastfs_service_protocol
    test_fastfs_service_security
    test_fastfs_service_generation_authority
    test_fastfs_service_pipe_security
    test_fastfs_service_registration
    test_fastfs_resource_coordinator
    test_fastfs_service_budget_wire
    test_fastfs_service_removing_bridge
    test_fastfs_resource_persistence
    test_fastfs_service_budget_restart
    test_fastfs_worker_budget_lifecycle
    test_fastfs_worker_session
    test_fastfs_worker_recovery_policy
    test_fastfs_view_generation
    test_fastfs_projfs_strict_source
    test_fastfs_manager
    test_fastfs_manager_protocol
    test_fastfs_worker_control_owner
    test_fastfs_manager_run_forwarding
    test_fastfs_manager_registration
    test_fastfs_manager_mount_state
    test_fastfs_manager_capacity
    test_fastfs_manager_watcher
    test_fastfs_manager_claim
    test_projfs_view_source
    test_pe_imports
    PROPERTIES TIMEOUT 30
)

# 真实挂载/ProjFS 测试共享 provider、盘符和系统全局状态，禁止并行执行。
if(TARGET test_mount)
    set_tests_properties(
        test_mount
        test_fastfs_projfs_root_proof
        PROPERTIES TIMEOUT 600 RUN_SERIAL TRUE RESOURCE_LOCK "unionfs_mount"
    )
else()
    set_tests_properties(test_fastfs_projfs_root_proof PROPERTIES
        TIMEOUT 600 RUN_SERIAL TRUE RESOURCE_LOCK "unionfs_mount"
    )
endif()
if(TEST test_projfs_recursion)
    set_tests_properties(test_projfs_recursion PROPERTIES
        TIMEOUT 600 RUN_SERIAL TRUE RESOURCE_LOCK "unionfs_mount"
    )
endif()
if(UNIONFS_BUILD_INJECT)
set_tests_properties(test_inject_e2e PROPERTIES
    RUN_SERIAL TRUE
    RESOURCE_LOCK "unionfs_mount;unionfs_inject"
)
set_tests_properties(test_inject_handle_p37 PROPERTIES
    RUN_SERIAL TRUE
    RESOURCE_LOCK "unionfs_mount;unionfs_inject"
)
set_tests_properties(test_inject_read_contract PROPERTIES
    RUN_SERIAL TRUE
    RESOURCE_LOCK "unionfs_inject"
)
set_tests_properties(test_inject_read_contract_p37 PROPERTIES
    RUN_SERIAL TRUE
    RESOURCE_LOCK "unionfs_mount;unionfs_inject"
)
set_tests_properties(test_inject_read_classifier PROPERTIES
    RUN_SERIAL TRUE
    RESOURCE_LOCK "unionfs_inject"
)
set_tests_properties(test_inject_read_fallback_p37 PROPERTIES
    RUN_SERIAL TRUE RESOURCE_LOCK "unionfs_mount;unionfs_inject"
)
set_tests_properties(test_inject_read_capability PROPERTIES
    RUN_SERIAL TRUE RESOURCE_LOCK "unionfs_inject"
)
set_tests_properties(test_inject_section_probe PROPERTIES
    RUN_SERIAL TRUE RESOURCE_LOCK "unionfs_inject"
)
set_tests_properties(test_inject_section_probe_p37 PROPERTIES
    RUN_SERIAL TRUE RESOURCE_LOCK "unionfs_mount;unionfs_inject"
)
endif()

# Shell 组件与注册测试只运行隔离宿主，不注册真实 Explorer。
add_executable(test_fastfs_shell_command tests/test_fastfs_shell_command.cpp)
target_include_directories(test_fastfs_shell_command PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
target_link_libraries(test_fastfs_shell_command PRIVATE ole32 shell32 uuid)
add_dependencies(test_fastfs_shell_command fastfs-shell-command-test)
add_executable(test_fastfs_shell_client tests/test_fastfs_shell_client.cpp)
target_link_libraries(test_fastfs_shell_client PRIVATE fastfs-shell-runtime-test)
add_dependencies(test_fastfs_shell_client fastfs-shell-open-test)
unionfs_copy_runtime_dlls(test_fastfs_shell_command)
unionfs_copy_runtime_dlls(test_fastfs_shell_client)
add_test(NAME test_fastfs_shell_command COMMAND test_fastfs_shell_command)
add_test(NAME test_fastfs_shell_client COMMAND test_fastfs_shell_client)
unionfs_configure_test(test_fastfs_shell_command)
unionfs_configure_test(test_fastfs_shell_client)
set_tests_properties(test_fastfs_shell_command test_fastfs_shell_client PROPERTIES TIMEOUT 30)
unionfs_add_version_resource(fastfs-shell-command VFT_DLL "plyfs-shell-command.dll" "plyfs-shell-command" "PlyFS Shell command")
unionfs_add_version_resource(fastfs-shell-open VFT_APP "plyfs-shell-open.exe" "plyfs-shell-open" "PlyFS Shell Ready helper")
unionfs_add_version_resource(fastfs-shell-register VFT_APP "plyfs-shell-register.exe" "plyfs-shell-register" "PlyFS explicit Shell registration")
foreach(_shell_product IN ITEMS fastfs-shell-command fastfs-shell-open fastfs-shell-register)
    unionfs_copy_runtime_dlls(${_shell_product})
endforeach()

add_executable(test_fastfs_shell_registration tests/test_fastfs_shell_registration.cpp)
target_link_options(test_fastfs_shell_registration PRIVATE -municode)
target_link_libraries(test_fastfs_shell_registration PRIVATE fastfs-shell-registration-test ole32 shell32 uuid)
add_dependencies(test_fastfs_shell_registration fastfs-shell-command fastfs-shell-register)
unionfs_copy_runtime_dlls(test_fastfs_shell_registration)
add_test(NAME test_fastfs_shell_registration COMMAND test_fastfs_shell_registration)
unionfs_configure_test(test_fastfs_shell_registration)
set_tests_properties(test_fastfs_shell_registration PROPERTIES TIMEOUT 45)

# 用户授权后显式运行的只读真实注册 probe；绝不加入自动 CTest。
add_executable(verify_fastfs_shell_registered tests/verify_fastfs_shell_registered.cpp)
target_include_directories(verify_fastfs_shell_registered PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
target_link_options(verify_fastfs_shell_registered PRIVATE -municode)
target_link_libraries(verify_fastfs_shell_registered PRIVATE ole32 shell32 uuid advapi32)
unionfs_copy_runtime_dlls(verify_fastfs_shell_registered)

# FA07.07 手工观察/显式退役工具；无自动启动、无安装、无生产 CTest。
add_executable(verify_fastfs_shell_operation tests/verify_fastfs_shell_operation.cpp)
target_link_options(verify_fastfs_shell_operation PRIVATE -municode)
target_link_libraries(verify_fastfs_shell_operation PRIVATE
    fastfs-manager-mount-request-journal bcrypt advapi32)
unionfs_copy_runtime_dlls(verify_fastfs_shell_operation)
add_dependencies(test_fastfs_manager_mount verify_fastfs_shell_operation)

# FA07.08 显式只读观察原 Worker HANDLE；不安装、不自动运行、不启动运行时。
add_executable(verify_fastfs_worker_observation tests/verify_fastfs_worker_observation.cpp)
target_link_options(verify_fastfs_worker_observation PRIVATE -municode)
target_link_libraries(verify_fastfs_worker_observation PRIVATE fastfs-worker-session)
unionfs_copy_runtime_dlls(verify_fastfs_worker_observation)
add_dependencies(test_fastfs_manager_mount verify_fastfs_worker_observation)

# 同时检查静态源码/target 图与最终 PE，避免仅看动态 import 漏掉静态解码器。
set(_shell_pending fastfs-shell-command fastfs-shell-open fastfs-shell-register)
set(_shell_seen "")
while(_shell_pending)
    list(POP_FRONT _shell_pending _shell_target)
    if(_shell_target IN_LIST _shell_seen OR NOT TARGET "${_shell_target}")
        continue()
    endif()
    list(APPEND _shell_seen "${_shell_target}")
    get_target_property(_shell_sources "${_shell_target}" SOURCES)
    foreach(_shell_source IN LISTS _shell_sources)
        if(_shell_source MATCHES "src/(backends|frontends|unionfs|gitfs|cli)/|runtime/(worker|mount_plan|plugin|resources)/|manager_client\\.cpp|manager_runtime\\.cpp|caller_mount_outbox\\.cpp")
            message(FATAL_ERROR "Shell 静态闭包混入禁止源码: ${_shell_target}: ${_shell_source}")
        endif()
    endforeach()
    get_target_property(_shell_links "${_shell_target}" LINK_LIBRARIES)
    if(_shell_links)
        list(APPEND _shell_pending ${_shell_links})
    endif()
endwhile()
message(STATUS "Shell 静态闭包: ${_shell_seen}")
add_test(NAME test_fastfs_shell_boundary COMMAND "${CMAKE_COMMAND}"
    "-DBUILD_DIR=${CMAKE_CURRENT_BINARY_DIR}" "-DOBJDUMP=${CMAKE_OBJDUMP}"
    -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/check_shell_pe.cmake")
add_dependencies(test_fastfs_shell_client fastfs-shell-command fastfs-shell-open)
set_tests_properties(test_fastfs_shell_boundary PROPERTIES TIMEOUT 10)

# ================================================================
# CTest 分域 LABELS（FA15.12：便于 `ctest -L <label>` 精准回归筛选）
# ================================================================
get_property(_fa15_all_ctests DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}" PROPERTY TESTS)
foreach(_t IN LISTS _fa15_all_ctests)
    set(_t_labels "")
    if(_t MATCHES "^(fastfs_layer_boundary|test_fastfs_shell_boundary|test_pe_imports)$")
        list(APPEND _t_labels "layer-boundary")
    elseif(_t MATCHES "^(test_fat_|test_ext2_|test_exfat_|test_fa14_|test_fa15_|test_ntfs_|test_fuse2fs_|test_btrfs_|test_xfs_|test_sftp_|test_fuse_ops_adapter$|test_arcfmt$|test_archive_basic$|test_plyfs$|test_legacy_backend_adapter$|test_fa01_format_probe$)")
        list(APPEND _t_labels "backends")
    elseif(_t MATCHES "^test_fastfs_shell_")
        list(APPEND _t_labels "shell")
    elseif(_t MATCHES "^(test_gitfs_|test_fastgit_)")
        list(APPEND _t_labels "fastgit")
    elseif(_t MATCHES "^(test_inject_|test_projfs_view_source$|test_projfs_mutation_bridge$|test_view_mutation$)")
        list(APPEND _t_labels "inject")
    elseif(_t MATCHES "^(test_mount$|test_projfs_recursion$|test_winfsp_parameter_errors$)")
        list(APPEND _t_labels "mount-e2e")
    elseif(_t MATCHES "^(test_fastfs_service|test_fastfs_manager|test_fastfs_worker|test_fastfs_carrier|test_fastfs_bound|test_fastfs_source|test_fastfs_readonly|test_fastfs_mount_policy|test_fastfs_compatible_mount|test_fastfsctl_|test_projfs_readonly_policy$|test_fastfs_registered_source|test_fastfs_persistent_)")
        list(APPEND _t_labels "runtime-isolated")
    else()
        list(APPEND _t_labels "unit")
    endif()
    set_tests_properties(${_t} PROPERTIES LABELS "${_t_labels}")
endforeach()

set(_ci_gate_targets
    vfsbridge
    unionfs_shared
    fastfs-block-container
    fastfs-service
    fastfs-manager
    fastfs-mount
    fastfsctl
    plyfs
    plyfs-sshfs
    fastfs-shell-command
    fastfs-shell-open
    fastfs-shell-register
    dwarfs-union
    unionfs-plugin-manifest
    ${UNIONFS_PLUGIN_MANIFEST_TARGETS}
    test_legacy_backend_adapter
    test_archive_basic
    test_plyfs
    test_fat_backend
    test_fat_mount_matrix
    test_ext2_backend
    test_exfat_backend
    test_fa14_05
    test_fa14_06
    test_fa14_07
    test_fa14_10
    test_fa14_11
    test_fa14_13
    test_fa14_14
    test_fa15_03a_wim
    test_fa15_03b_android
    test_fa15_03c_linux
    test_fa15_04_fuzz
    test_fa15_05_inspect
    test_fa15_06_http_range
    test_zip_deflate_checkpoint
    test_nfs3_loopback
    test_fuse_wire_engine
    test_fa15_07_io_diagnostics
    test_fa15_08_overlay_diff
    test_fa15_09_agent_workspace
    test_fa15_10_crypto_and_macos
    test_fa15_13_manifest_discovery
    test_fa15_14_control_sdk
    test_btrfs_backend
    test_xfs_backend
    test_fuse_ops_adapter
    test_pe_imports
    test_capi
    test_fastfs_runtime_contract
    test_fastfs_shell_command
    test_fastfs_shell_client
    test_fastfs_shell_registration
    test_projfs_preflight
)
if(TARGET test_sftp_backend)
    list(APPEND _ci_gate_targets test_sftp_backend)
endif()
if(TARGET test_pl01_memory_governance)
    list(APPEND _ci_gate_targets test_pl01_memory_governance)
endif()
if(TARGET test_fa14_08)
    list(APPEND _ci_gate_targets test_fa14_08)
endif()
if(UNIONFS_ENABLE_ARCFMT)
    list(APPEND _ci_gate_targets test_overlay test_arcfmt test_fa14_12)
endif()
if(TARGET test_ntfs_backend)
    list(APPEND _ci_gate_targets test_ntfs_backend)
endif()
if(TARGET test_fuse2fs_backend)
    list(APPEND _ci_gate_targets test_fuse2fs_backend)
endif()
add_custom_target(ci-gate DEPENDS ${_ci_gate_targets})

# check 委托 CTest：复用 unionfs_configure_test 配置的隔离工作目录
# （UNIONFS_TEST_WORK_ROOT 等）与 SKIP_RETURN_CODE 语义；裸命令行方式会因
# 缺少门禁环境变量必失败，且会把 test_mount 的跳过当失败。正则避免 ^|$，
# cmd.exe 会吞掉它们；test_overlay/test_mount 无同名子串测试。
if(UNIONFS_ENABLE_ARCFMT)
    if(TARGET test_mount)
        add_custom_target(check
            COMMAND ${CMAKE_CTEST_COMMAND} -R test_overlay --output-on-failure
            COMMAND ${CMAKE_CTEST_COMMAND} -R test_mount --output-on-failure
            DEPENDS test_overlay test_mount
        )
    else()
        add_custom_target(check
            COMMAND ${CMAKE_CTEST_COMMAND} -R test_overlay --output-on-failure
            DEPENDS test_overlay
        )
    endif()
else()
    if(TARGET test_mount)
        add_custom_target(check
            COMMAND ${CMAKE_CTEST_COMMAND} -R test_archive_basic --output-on-failure
            COMMAND ${CMAKE_CTEST_COMMAND} -R test_mount --output-on-failure
            DEPENDS test_archive_basic test_mount
        )
    else()
        add_custom_target(check
            COMMAND ${CMAKE_CTEST_COMMAND} -R test_archive_basic --output-on-failure
            DEPENDS test_archive_basic
        )
    endif()
endif()
