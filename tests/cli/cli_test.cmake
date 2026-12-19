# End-to-end test of the ntfs-chkdsk command line, run by CTest with "cmake -P".
# Inputs: CHKDSK, FIXTURE, FIXTURES_DIR, WORK_DIR.

file(REMOVE_RECURSE "${WORK_DIR}")
file(MAKE_DIRECTORY "${WORK_DIR}")

function(run expected_exit)
    execute_process(COMMAND ${ARGN} RESULT_VARIABLE rc OUTPUT_VARIABLE out ERROR_VARIABLE err)
    if(NOT rc STREQUAL "${expected_exit}")
        message(FATAL_ERROR "Expected exit ${expected_exit}, got ${rc}: ${ARGN}\n${out}\n${err}")
    endif()
    set(last_out "${out}" PARENT_SCOPE)
endfunction()

function(expect_contains text)
    string(FIND "${last_out}" "${text}" pos)
    if(pos EQUAL -1)
        message(FATAL_ERROR "Output does not contain '${text}':\n${last_out}")
    endif()
endfunction()

set(clean "${WORK_DIR}/clean.img")
set(bad "${WORK_DIR}/bad.img")
set(undo "${WORK_DIR}/bad.undo")

run(0 "${CHKDSK}" --version)
expect_contains("ntfs-chkdsk")
run(64 "${CHKDSK}" check)
run(64 "${CHKDSK}" no-such-command)
run(3 "${CHKDSK}" check --no-progress "${WORK_DIR}/missing.img")

run(0 "${FIXTURE}" materialize "${FIXTURES_DIR}" fmt-4k-tree "${clean}")
run(0 "${CHKDSK}" check --no-progress "${clean}")
expect_contains("checked the file system and found no problems.")
run(0 "${CHKDSK}" info --json "${clean}")
expect_contains("\"cluster_size\": 4096")

run(0 "${FIXTURE}" materialize "${FIXTURES_DIR}" fmt-4k-tree--ntfs3-damage "${bad}")
file(SHA256 "${bad}" bad_hash)
run(3 "${CHKDSK}" check --no-progress "${bad}")
run(3 "${CHKDSK}" check --json --no-progress "${bad}")
expect_contains("\"index_entry_target_free\"")

# A dry run must not change one byte. It reports exit 3: the errors stay on the volume.
run(3 "${CHKDSK}" repair --dry-run --no-progress "${bad}")
file(SHA256 "${bad}" after_dry_run)
if(NOT after_dry_run STREQUAL bad_hash)
    message(FATAL_ERROR "repair --dry-run changed the image")
endif()

# Without --yes and without a terminal the repair must refuse.
run(64 "${CHKDSK}" repair --no-progress "${bad}")

run(1 "${CHKDSK}" repair --yes --no-progress --undo-file "${undo}" "${bad}")
run(0 "${CHKDSK}" check --no-progress "${bad}")

run(0 "${CHKDSK}" undo --yes --undo-file "${undo}" "${bad}")
file(SHA256 "${bad}" after_undo)
if(NOT after_undo STREQUAL bad_hash)
    message(FATAL_ERROR "undo did not restore the original bytes")
endif()

# A repair that deletes a file record needs --allow-data-loss. Without it, nothing is written.
set(torn "${WORK_DIR}/torn.img")
run(0 "${FIXTURE}" materialize "${FIXTURES_DIR}" fmt-4k-tree--torn-record "${torn}")
file(SHA256 "${torn}" torn_hash)
run(3 "${CHKDSK}" repair --dry-run --no-progress "${torn}")
expect_contains("Data loss: this repair deletes 1 file record segments.")
run(3 "${CHKDSK}" repair --yes --no-progress --undo-file "${WORK_DIR}/torn.undo" "${torn}")
file(SHA256 "${torn}" torn_after)
if(NOT torn_after STREQUAL torn_hash)
    message(FATAL_ERROR "a repair with data loss was written without --allow-data-loss")
endif()
run(1 "${CHKDSK}" repair --yes --allow-data-loss --no-progress --undo-file "${WORK_DIR}/torn.undo" "${torn}")
run(0 "${CHKDSK}" check --no-progress "${torn}")

# A report file that cannot be written gives exit 3, also on a clean volume.
run(3 "${CHKDSK}" check --no-progress --report "${WORK_DIR}/no-such-dir/report.json" "${clean}")

message(STATUS "CLI end-to-end test passed")
