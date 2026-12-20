import sys
from pathlib import Path


from bench.backends import DEFAULT_POLL_SECONDS, guarded_run

ROOT = Path(__file__).resolve().parent.parent.parent


def python_script(body: str) -> list[str]:
    return [sys.executable, "-c", body]


def test_a_quick_command_completes_and_is_not_killed():
    result = guarded_run(python_script("pass"), ROOT, 16 * 1024**3, 60)
    assert result.returncode == 0
    assert result.killed is None
    assert result.samples >= 1, "a run shorter than one poll must still be sampled once"


def test_output_is_captured_from_both_streams():
    result = guarded_run(
        python_script("import sys; print('out'); print('err', file=sys.stderr)"), ROOT, 16 * 1024**3, 60
    )
    assert "out" in result.stdout
    assert "err" in result.stderr


def test_a_large_output_does_not_deadlock():
    result = guarded_run(
        python_script("print('x' * 100)\n" * 2000), ROOT, 16 * 1024**3, 120
    )
    assert result.returncode == 0
    assert result.killed is None
    assert len(result.stdout) > 200_000


def test_a_run_over_its_wall_clock_is_killed():
    result = guarded_run(python_script("import time; time.sleep(30)"), ROOT, 16 * 1024**3, 1.0)
    assert result.killed == "timeout"
    assert result.elapsed_seconds < 10, "the kill must not wait for the process to finish"


def test_a_run_over_its_memory_budget_is_killed():
    result = guarded_run(
        python_script(
            "held = []\n"
            "for _ in range(200):\n"
            "    held.append(bytearray(16 * 1024 * 1024))\n"
            "    import time; time.sleep(0.01)\n"
        ),
        ROOT,
        256 * 1024**2,
        120,
    )
    assert result.killed == "memory"
    assert result.peak_rss_bytes > 128 * 1024**2


def test_the_peak_is_the_maximum_not_the_final_reading():
    result = guarded_run(
        python_script(
            "import time\n"
            "held = bytearray(300 * 1024 * 1024)\n"
            "time.sleep(0.6)\n"
            "del held\n"
            "time.sleep(0.6)\n"
        ),
        ROOT,
        16 * 1024**3,
        60,
    )
    assert result.killed is None
    assert result.peak_rss_bytes > 200 * 1024**2, (
        f"peak {result.peak_rss_bytes / 1024**2:.0f} MB should reflect the held allocation"
    )


def test_descendants_count_towards_the_peak():
    child = (
        "import subprocess, sys, time; "
        "subprocess.run([sys.executable, '-c', "
        "'import time; held = bytearray(300*1024*1024); time.sleep(0.8)'])"
    )
    result = guarded_run(python_script(child), ROOT, 16 * 1024**3, 60)
    assert result.killed is None
    assert result.peak_rss_bytes > 200 * 1024**2


def test_the_poll_interval_is_fine_enough_to_sample_a_short_run():
    result = guarded_run(python_script("import time; time.sleep(1.0)"), ROOT, 16 * 1024**3, 60)
    expected = 1.0 / DEFAULT_POLL_SECONDS
    assert result.samples > expected * 0.5, (
        f"{result.samples} samples in a second is too few to catch a transient peak"
    )


def test_a_killed_run_is_confirmed_dead_not_merely_signalled():
    result = guarded_run(
        ["/bin/sleep", "30"], cwd=ROOT, memory_limit_bytes=10**12, timeout_seconds=2
    )
    assert result.killed == "timeout"
    assert result.elapsed_seconds < 5, "the guard returned only after the process was really gone"


def test_a_run_inside_its_limits_is_not_killed():
    result = guarded_run(
        ["/bin/sleep", "1"], cwd=ROOT, memory_limit_bytes=10**12, timeout_seconds=30
    )
    assert result.killed is None
    assert result.returncode == 0
