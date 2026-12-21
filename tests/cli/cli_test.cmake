# End-to-end test of the ntfs-repair command line, run by CTest with "cmake -P".
# Inputs: CHKDSK, FIXTURE, FIXTURES_DIR, WORK_DIR. The environment variable
# NTFSCHK_CLI_UNDER_TEST replaces CHKDSK.

if(DEFINED ENV{NTFSCHK_CLI_UNDER_TEST} AND NOT "$ENV{NTFSCHK_CLI_UNDER_TEST}" STREQUAL "")
    set(CHKDSK "$ENV{NTFSCHK_CLI_UNDER_TEST}")
    if(NOT EXISTS "${CHKDSK}")
        message(FATAL_ERROR "NTFSCHK_CLI_UNDER_TEST names ${CHKDSK}, which does not exist")
    endif()
endif()
message(STATUS "The binary under test: ${CHKDSK}")

file(REMOVE_RECURSE "${WORK_DIR}")
file(MAKE_DIRECTORY "${WORK_DIR}")

function(run expected_exit)
    execute_process(COMMAND ${ARGN} RESULT_VARIABLE rc OUTPUT_VARIABLE out ERROR_VARIABLE err)
    if(NOT rc STREQUAL "${expected_exit}")
        message(FATAL_ERROR "Expected exit ${expected_exit}, got ${rc}: ${ARGN}\n${out}\n${err}")
    endif()
    set(last_out "${out}${err}" PARENT_SCOPE)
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
expect_contains("ntfs-repair")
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
# An applied undo file needs --reapply. --force does not apply it again.
run(3 "${CHKDSK}" undo --yes --undo-file "${undo}" "${bad}")
expect_contains("--reapply")
run(3 "${CHKDSK}" undo --yes --force --undo-file "${undo}" "${bad}")
run(0 "${CHKDSK}" undo --yes --reapply --undo-file "${undo}" "${bad}")
file(SHA256 "${bad}" after_reapply)
if(NOT after_reapply STREQUAL bad_hash)
    message(FATAL_ERROR "undo --reapply changed a volume that was restored already")
endif()

# A repair that deletes a file record needs --allow-data-loss. Without it, nothing is written.
set(torn "${WORK_DIR}/torn.img")
run(0 "${FIXTURE}" materialize "${FIXTURES_DIR}" fmt-4k-tree--torn-record "${torn}")
file(SHA256 "${torn}" torn_hash)
run(3 "${CHKDSK}" repair --dry-run --no-progress "${torn}")
expect_contains("Data loss: this repair removes 3 names of files from their directories and deletes 1 file record (corrupt, zeros or without a base record).")
run(3 "${CHKDSK}" repair --yes --no-progress --undo-file "${WORK_DIR}/torn.undo" "${torn}")
file(SHA256 "${torn}" torn_after)
if(NOT torn_after STREQUAL torn_hash)
    message(FATAL_ERROR "a repair with data loss was written without --allow-data-loss")
endif()
run(1 "${CHKDSK}" repair --yes --allow-data-loss --no-progress --undo-file "${WORK_DIR}/torn.undo" "${torn}")
run(0 "${CHKDSK}" check --no-progress "${torn}")

# The same for a directory whose record the repair uses again for found.000, and for an extension
# record that no base record lists.
foreach(kind torn-directory extension-orphan)
    run(0 "${FIXTURE}" materialize "${FIXTURES_DIR}" "fmt-4k-tree--${kind}" "${torn}")
    file(SHA256 "${torn}" torn_hash)
    run(3 "${CHKDSK}" repair --yes --no-progress --undo-file "${WORK_DIR}/${kind}.undo" "${torn}")
    file(SHA256 "${torn}" torn_after)
    if(NOT torn_after STREQUAL torn_hash)
        message(FATAL_ERROR "${kind}: a repair with data loss was written without --allow-data-loss")
    endif()
endforeach()

# A report file that cannot be written gives exit 3, also on a clean volume.
run(3 "${CHKDSK}" check --no-progress --report "${WORK_DIR}/no-such-dir/report.json" "${clean}")

# A volume in a partition: the target must name the partition with --partition or --offset.
set(disk "${WORK_DIR}/disk.img")
run(0 "${FIXTURE}" wrap-mbr "${clean}" "${disk}")
run(0 "${CHKDSK}" partitions "${disk}")
expect_contains("mbr")
expect_contains("1048576")
execute_process(COMMAND "${CHKDSK}" check --no-progress "${disk}" RESULT_VARIABLE rc ERROR_VARIABLE err OUTPUT_QUIET)
string(FIND "${err}" "Using mbr partition 1 at offset 1048576" pos)
if(NOT rc EQUAL 0 OR pos EQUAL -1)
    message(FATAL_ERROR "the only NTFS partition was not used: exit ${rc}\n${err}")
endif()
run(0 "${CHKDSK}" check --no-progress --partition 1 "${disk}")
run(3 "${CHKDSK}" check --no-progress --partition 2 "${disk}")
run(0 "${CHKDSK}" check --no-progress --offset 1048576 "${disk}")
run(0 "${CHKDSK}" info --json --partition 1 "${disk}")
expect_contains("\"cluster_size\": 4096")
run(0 "${CHKDSK}" check --no-progress --scan-clusters --partition 1 "${disk}")

# The limit per code and the threads: the output says how many findings it leaves out.
run(0 "${FIXTURE}" materialize "${FIXTURES_DIR}" fmt-4k-tree--ntfs3-damage "${bad}.again")
run(3 "${CHKDSK}" check --no-progress -j 4 --max-findings 1 "${bad}.again")
expect_contains("more")

# An undo file is for one volume. Another volume (another serial number) is refused.
set(other "${WORK_DIR}/other.img")
run(0 "${FIXTURE}" materialize "${FIXTURES_DIR}" mkntfs-4k-tree "${other}")
file(SHA256 "${other}" other_hash)
run(3 "${CHKDSK}" undo --yes --undo-file "${undo}" "${other}")
file(SHA256 "${other}" other_after)
if(NOT other_after STREQUAL other_hash)
    message(FATAL_ERROR "undo wrote to a volume with another serial number")
endif()
# --force restores also to a volume with another serial number.
run(0 "${CHKDSK}" undo --yes --force --reapply --undo-file "${undo}" "${other}")

message(STATUS "CLI end-to-end test passed")
