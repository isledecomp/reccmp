"""Tests for the events reported by the daemon's file watcher."""

from pathlib import Path
import pytest
from reccmp.project.common import (
    RECCMP_BUILD_CONFIG,
    RECCMP_PROJECT_CONFIG,
    RECCMP_USER_CONFIG,
)
from reccmp.project.config import (
    BuildFile,
    BuildFileTarget,
    Hash,
    ProjectFile,
    ProjectFileTarget,
    UserFile,
    UserFileTarget,
)
from reccmp.project.detect import RecCmpProject
from reccmp.remote.watch import (
    ARTIFACT_DELAY_S,
    TargetWatcher,
    WatchEvent,
)
from .constants import LEGO1_SHA256
from .remote_watch_helpers import DiskTarget, Events, run_scenario


@pytest.fixture(name="disk")
def fixture_disk(tmp_path: Path) -> DiskTarget:
    return DiskTarget(tmp_path.resolve())


INVALID_YML = "targets: ["


def build_yml_path(disk: DiskTarget) -> Path:
    return disk.exe.parent / RECCMP_BUILD_CONFIG


def write_build_yml(disk: DiskTarget, exe: str = "ISLE.EXE"):
    build = BuildFile(
        project=disk.csv.parent,
        targets={"ISLE": BuildFileTarget(path=Path(exe), pdb=Path("ISLE.PDB"))},
    )
    build.write_file(build_yml_path(disk))


def write_project_yml(
    disk: DiskTarget, source_root: str = "src", encoding: str | None = None
):
    """`encoding` is here as an example of a parameter that modifies the target
    but without changing any of its dependent paths."""
    ProjectFile(
        targets={
            "ISLE": ProjectFileTarget(
                filename="ISLE.EXE",
                source_root=(Path(source_root),),
                data_sources=[Path("isle.csv")],
                hash=Hash(sha256=LEGO1_SHA256),
                encoding=encoding,
            )
        }
    ).write_file(disk.csv.parent / RECCMP_PROJECT_CONFIG)


def make_watcher(disk: DiskTarget, source_root: str = "src") -> TargetWatcher:
    write_project_yml(disk, source_root)
    UserFile(targets={"ISLE": UserFileTarget(path=Path("../ISLE.EXE"))}).write_file(
        disk.csv.parent / RECCMP_USER_CONFIG
    )
    write_build_yml(disk)
    project = RecCmpProject.from_directory(disk.exe.parent, alert=False)
    return TargetWatcher(project, project.get("ISLE"))


def rebuild(disk: DiskTarget):
    disk.write(disk.exe, "built")
    disk.write(disk.pdb, "built")


def test_artifacts_settle_to_recompile(disk: DiskTarget):
    """Should report a recompile after artifact files are stable."""

    async def scenario(events: Events):
        assert await events.next() is WatchEvent.BUILD_CURRENT
        rebuild(disk)
        assert await events.next() is WatchEvent.ARTIFACT_CHANGED
        assert await events.after(4 * ARTIFACT_DELAY_S) is WatchEvent.BUILD_CURRENT

    run_scenario(make_watcher(disk).events(), scenario)


def test_exe_only_is_not_a_recompile(disk: DiskTarget):
    """Should not report a recompile unless both EXE and PDB artifacts are updated."""

    async def scenario(events: Events):
        assert await events.next() is WatchEvent.BUILD_CURRENT
        disk.write(disk.exe, "built")
        assert await events.next() is WatchEvent.ARTIFACT_CHANGED
        assert await events.after(4 * ARTIFACT_DELAY_S) is None

    run_scenario(make_watcher(disk).events(), scenario)


def test_recompile_split_across_timeouts(disk: DiskTarget):
    """Should report a recompile even when the compiler is slow. i.e. if the EXE and PDB are
    both written over a prolonged time window with no code changes in between."""

    async def scenario(events: Events):
        assert await events.next() is WatchEvent.BUILD_CURRENT
        disk.write(disk.exe, "built")
        assert await events.next() is WatchEvent.ARTIFACT_CHANGED
        assert await events.after(4 * ARTIFACT_DELAY_S) is None
        disk.write(disk.pdb, "built")
        assert await events.next() is WatchEvent.ARTIFACT_CHANGED
        assert await events.after(4 * ARTIFACT_DELAY_S) is WatchEvent.BUILD_CURRENT

    run_scenario(make_watcher(disk).events(), scenario)


def test_write_restarts_cooldown(disk: DiskTarget):
    """Should not report a recompile while the artifact is being actively updated."""

    async def scenario(events: Events):
        assert await events.next() is WatchEvent.BUILD_CURRENT
        rebuild(disk)
        assert await events.next() is WatchEvent.ARTIFACT_CHANGED
        assert await events.after(0.6 * ARTIFACT_DELAY_S) is None
        disk.write(disk.exe, "changed")
        assert await events.next() is WatchEvent.ARTIFACT_CHANGED
        assert await events.after(0.6 * ARTIFACT_DELAY_S) is None

    run_scenario(make_watcher(disk).events(), scenario)


def test_delete_aborts_cooldown(disk: DiskTarget):
    """Should not report a recompile if one of the artifacts is deleted during the wait period."""

    async def scenario(events: Events):
        assert await events.next() is WatchEvent.BUILD_CURRENT
        rebuild(disk)
        assert await events.next() is WatchEvent.ARTIFACT_CHANGED
        assert await events.after(0.6 * ARTIFACT_DELAY_S) is None
        disk.unlink(disk.exe)
        assert await events.next() is WatchEvent.ARTIFACT_CHANGED
        assert await events.after(4 * ARTIFACT_DELAY_S) is None

    run_scenario(make_watcher(disk).events(), scenario)


def test_rewrite_after_delete_is_a_recompile(disk: DiskTarget):
    """Should report a recompile if the compiler deletes the artifact file first,
    then recreates it in a later polling interval."""

    async def scenario(events: Events):
        assert await events.next() is WatchEvent.BUILD_CURRENT
        rebuild(disk)
        assert await events.next() is WatchEvent.ARTIFACT_CHANGED
        disk.unlink(disk.exe)
        assert await events.next() is WatchEvent.ARTIFACT_CHANGED
        disk.write(disk.exe, "changed")
        assert await events.next() is WatchEvent.ARTIFACT_CHANGED
        assert await events.after(4 * ARTIFACT_DELAY_S) is WatchEvent.BUILD_CURRENT

    run_scenario(make_watcher(disk).events(), scenario)


def test_relink_in_one_batch_is_a_recompile(disk: DiskTarget):
    """Should report a recompile if the compiler deletes the artifact file and
    recreates it in the same polling interval."""

    async def scenario(events: Events):
        assert await events.next() is WatchEvent.BUILD_CURRENT
        disk.unlink(disk.exe)
        rebuild(disk)
        assert await events.next() is WatchEvent.ARTIFACT_CHANGED
        assert await events.after(4 * ARTIFACT_DELAY_S) is WatchEvent.BUILD_CURRENT

    run_scenario(make_watcher(disk).events(), scenario)


def test_artifact_written_before_code_change_is_not_a_recompile(disk: DiskTarget):
    """Should not report a recompile if a code change appeared between artifact updates."""

    async def scenario(events: Events):
        assert await events.next() is WatchEvent.BUILD_CURRENT
        disk.write(disk.exe, "built")
        assert await events.next() is WatchEvent.ARTIFACT_CHANGED
        disk.write(disk.code, "changed")
        assert await events.next() is WatchEvent.BUILD_STALE
        disk.write(disk.pdb, "built")
        assert await events.next() is WatchEvent.ARTIFACT_CHANGED
        assert await events.after(4 * ARTIFACT_DELAY_S) is None

    run_scenario(make_watcher(disk).events(), scenario)


def test_rebuild_in_code_change_batch_is_not_a_recompile(disk: DiskTarget):
    """Should not report a recompile if a code change appeared in the same
    polling interval as artifact updates."""

    async def scenario(events: Events):
        assert await events.next() is WatchEvent.BUILD_CURRENT
        disk.write(disk.code, "changed")
        rebuild(disk)
        assert await events.next() is WatchEvent.ARTIFACT_CHANGED
        assert await events.next() is WatchEvent.BUILD_STALE
        assert await events.after(4 * ARTIFACT_DELAY_S) is None

    run_scenario(make_watcher(disk).events(), scenario)


def test_stale_at_startup_is_a_code_change(disk: DiskTarget):
    """Should report staleness based on the mtime collected at startup."""
    disk.set_mtime(disk.exe, 1000)
    disk.set_mtime(disk.pdb, 1000)
    disk.set_mtime(disk.code, 2000)

    async def scenario(events: Events):
        assert await events.next() is WatchEvent.BUILD_STALE

    run_scenario(make_watcher(disk).events(), scenario)


def test_build_running_at_startup_is_a_code_change(disk: DiskTarget):
    """Should report staleness unless every artifact is newer than every code file."""
    disk.set_mtime(disk.pdb, 1000)
    disk.set_mtime(disk.code, 2000)
    disk.set_mtime(disk.exe, 3000)

    async def scenario(events: Events):
        assert await events.next() is WatchEvent.BUILD_STALE

    run_scenario(make_watcher(disk).events(), scenario)


def test_code_change_then_rebuild(disk: DiskTarget):
    """Should report a code change followed by a recompile when
    the events are in different polling snapshots."""

    async def scenario(events: Events):
        assert await events.next() is WatchEvent.BUILD_CURRENT
        disk.write(disk.code, "changed")
        assert await events.next() is WatchEvent.BUILD_STALE
        rebuild(disk)
        assert await events.next() is WatchEvent.ARTIFACT_CHANGED
        assert await events.after(4 * ARTIFACT_DELAY_S) is WatchEvent.BUILD_CURRENT

    run_scenario(make_watcher(disk).events(), scenario)


def test_data_change(disk: DiskTarget):
    """Should report that metadata changed if the build is up to date."""

    async def scenario(events: Events):
        assert await events.next() is WatchEvent.BUILD_CURRENT
        disk.write(disk.csv, "changed")
        assert await events.next() is WatchEvent.DATA_CHANGED

    run_scenario(make_watcher(disk).events(), scenario)


def test_replaced_source_file_is_a_code_change(disk: DiskTarget):
    """Should report a code change even if the file is replaced instead of updated."""
    saved = disk.code.with_suffix(".tmp")

    async def scenario(events: Events):
        assert await events.next() is WatchEvent.BUILD_CURRENT
        disk.write(saved, "changed")
        disk.replace(saved, disk.code)
        assert await events.next() is WatchEvent.BUILD_STALE

    run_scenario(make_watcher(disk, "src/isle.cpp").events(), scenario)


def test_yml_rewrite_with_same_config(disk: DiskTarget):
    """Should not report a config change for a .yml update if the effective target does not change."""

    async def scenario(events: Events):
        assert await events.next() is WatchEvent.BUILD_CURRENT
        write_build_yml(disk)
        disk.write(disk.csv, "changed")
        assert await events.next() is WatchEvent.DATA_CHANGED

    run_scenario(make_watcher(disk).events(), scenario)


def test_changed_target_is_a_config_change(disk: DiskTarget):
    """Should report a config change if we change the path for a build artifact."""

    async def scenario(events: Events):
        assert await events.next() is WatchEvent.BUILD_CURRENT
        write_build_yml(disk, "ISLE2.EXE")
        assert await events.next() is WatchEvent.CONFIG_CHANGED
        assert await events.next() is WatchEvent.BUILD_STALE

    run_scenario(make_watcher(disk).events(), scenario)


def test_invalid_config_is_a_failure(disk: DiskTarget):
    """Should report config failure if we cannot parse the reccmp-build.yml file."""

    async def scenario(events: Events):
        assert await events.next() is WatchEvent.BUILD_CURRENT
        disk.write(build_yml_path(disk), INVALID_YML)
        assert await events.next() is WatchEvent.CONFIG_FAILED

    run_scenario(make_watcher(disk).events(), scenario)


def test_ymls_broken_together_are_one_failure(disk: DiskTarget):
    """Should report only one config event if multiple YML files are altered in the same poll."""

    async def scenario(events: Events):
        assert await events.next() is WatchEvent.BUILD_CURRENT
        disk.write(build_yml_path(disk), INVALID_YML)
        disk.write(disk.csv.parent / RECCMP_USER_CONFIG, INVALID_YML)
        assert await events.next() is WatchEvent.CONFIG_FAILED
        assert await events.after(4 * ARTIFACT_DELAY_S) is None

    run_scenario(make_watcher(disk).events(), scenario)


def test_fixed_config_is_a_config_change(disk: DiskTarget):
    """Should report a config change when we correct an invalid YML file."""

    async def scenario(events: Events):
        assert await events.next() is WatchEvent.BUILD_CURRENT
        disk.write(build_yml_path(disk), INVALID_YML)
        assert await events.next() is WatchEvent.CONFIG_FAILED
        write_build_yml(disk)
        assert await events.next() is WatchEvent.CONFIG_CHANGED

    run_scenario(make_watcher(disk).events(), scenario)


def test_code_change_during_config_failure_is_reported_after_fix(disk: DiskTarget):
    """Should reassess staleness each time the target configuration changes.
    In this case, we are recovering from a failed config change."""

    async def scenario(events: Events):
        assert await events.next() is WatchEvent.BUILD_CURRENT
        disk.write(build_yml_path(disk), INVALID_YML)
        assert await events.next() is WatchEvent.CONFIG_FAILED
        disk.write(disk.code, "changed")
        # Report the code change during the outage. The caller may drop it.
        # We need to watch the same set of files to detect the .yml correction.
        assert await events.next() is WatchEvent.BUILD_STALE
        write_build_yml(disk)
        assert await events.next() is WatchEvent.CONFIG_CHANGED
        # Report whether the build is stale or not after we reset.
        assert await events.next() is WatchEvent.BUILD_STALE

    run_scenario(make_watcher(disk).events(), scenario)


def test_code_change_is_reported_again_after_config_only_change(disk: DiskTarget):
    """Should reassess staleness each time the target configuration changes.
    In this case, the file was updated but the dependent file list did not change."""

    async def scenario(events: Events):
        assert await events.next() is WatchEvent.BUILD_CURRENT
        disk.write(disk.code, "changed")
        assert await events.next() is WatchEvent.BUILD_STALE
        write_project_yml(disk, encoding="cp1252")
        assert await events.next() is WatchEvent.CONFIG_CHANGED
        assert await events.next() is WatchEvent.BUILD_STALE

    run_scenario(make_watcher(disk).events(), scenario)


def test_rebuild_during_config_failure_is_not_stale_after_fix(disk: DiskTarget):
    """Should reassess staleness each time the target configuration changes.
    In this case, we recompiled the artifacts while the config was invalid."""

    async def scenario(events: Events):
        assert await events.next() is WatchEvent.BUILD_CURRENT
        disk.write(build_yml_path(disk), INVALID_YML)
        assert await events.next() is WatchEvent.CONFIG_FAILED
        disk.write(disk.code, "changed")
        assert await events.next() is WatchEvent.BUILD_STALE
        rebuild(disk)
        assert await events.next() is WatchEvent.ARTIFACT_CHANGED
        assert await events.after(4 * ARTIFACT_DELAY_S) is WatchEvent.BUILD_CURRENT
        write_build_yml(disk)
        assert await events.next() is WatchEvent.CONFIG_CHANGED
        assert await events.next() is WatchEvent.BUILD_CURRENT

    run_scenario(make_watcher(disk).events(), scenario)


def test_restored_source_directory_is_a_code_change(disk: DiskTarget):
    """Should react to code changes even if a directory is deleted and restored."""
    src = disk.code.parent

    async def scenario(events: Events):
        assert await events.next() is WatchEvent.BUILD_CURRENT
        disk.rmtree(src)
        assert await events.next() is WatchEvent.BUILD_STALE
        disk.mkdir(src)
        disk.write(disk.code, "restored")
        assert await events.next() is WatchEvent.BUILD_STALE

    run_scenario(make_watcher(disk).events(), scenario)


def test_config_change_watches_new_binaries(disk: DiskTarget):
    """Should handle changing the build artifact path and recompiling."""
    new_exe = disk.exe.with_name("ISLE2.EXE")

    async def scenario(events: Events):
        assert await events.next() is WatchEvent.BUILD_CURRENT
        write_build_yml(disk, new_exe.name)
        assert await events.next() is WatchEvent.CONFIG_CHANGED
        # The new exe is not built yet, so the restart finds the build stale.
        assert await events.next() is WatchEvent.BUILD_STALE
        disk.write(new_exe, "built")
        disk.write(disk.pdb, "built")
        assert await events.next() is WatchEvent.ARTIFACT_CHANGED
        assert await events.after(4 * ARTIFACT_DELAY_S) is WatchEvent.BUILD_CURRENT

    run_scenario(make_watcher(disk).events(), scenario)


def test_config_change_stops_watching_old_sources(disk: DiskTarget):
    """Should not react to changes to dependent files outside the target's watchlist."""
    lib_code = disk.code.parent.parent / "lib" / "lego.cpp"
    disk.mkdir(lib_code.parent)
    disk.write(lib_code, "")
    disk.set_mtime(lib_code, 1000)

    async def scenario(events: Events):
        assert await events.next() is WatchEvent.BUILD_CURRENT
        disk.write(disk.code, "changed")
        assert await events.next() is WatchEvent.BUILD_STALE
        # Watch only the `lib` directory for code changes.
        write_project_yml(disk, "lib")
        assert await events.next() is WatchEvent.CONFIG_CHANGED
        assert await events.next() is WatchEvent.BUILD_CURRENT
        # No change reported for `src` dir.
        disk.write(disk.code, "changed again")
        assert await events.after(4 * ARTIFACT_DELAY_S) is None
        disk.write(lib_code, "changed")
        assert await events.next() is WatchEvent.BUILD_STALE

    run_scenario(make_watcher(disk).events(), scenario)


def test_rebuild_right_after_config_change_is_a_recompile(disk: DiskTarget):
    """Should handle changing the build artifact path to a build that is already up to date.
    We should then detect a subsequent recompile because we are watching the new path.
    """
    new_exe = disk.exe.with_name("ISLE2.EXE")
    new_exe.write_text("built")

    async def scenario(events: Events):
        assert await events.next() is WatchEvent.BUILD_CURRENT
        write_build_yml(disk, new_exe.name)
        assert await events.next() is WatchEvent.CONFIG_CHANGED
        assert await events.next() is WatchEvent.BUILD_CURRENT
        disk.write(new_exe, "rebuilt")
        disk.write(disk.pdb, "rebuilt")
        assert await events.next() is WatchEvent.ARTIFACT_CHANGED
        assert await events.after(4 * ARTIFACT_DELAY_S) is WatchEvent.BUILD_CURRENT

    run_scenario(make_watcher(disk).events(), scenario)


def test_other_build_files_are_not_reported(disk: DiskTarget):
    """Should not report file changes in the build directory if they are not artifacts."""
    ilk = disk.exe.with_suffix(".ILK")

    async def scenario(events: Events):
        assert await events.next() is WatchEvent.BUILD_CURRENT
        disk.write(ilk, "changed")
        disk.unlink(disk.pdb)
        assert await events.next() is WatchEvent.ARTIFACT_CHANGED
        assert await events.after(4 * ARTIFACT_DELAY_S) is None

    run_scenario(make_watcher(disk).events(), scenario)
