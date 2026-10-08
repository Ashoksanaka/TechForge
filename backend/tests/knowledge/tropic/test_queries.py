from __future__ import annotations

from app.knowledge.tropic import load_tropic_overlay


def test_query_functions_are_deterministic() -> None:
    overlay = load_tropic_overlay()
    first = [record.id for record in overlay.get_all_records()]
    second = [record.id for record in overlay.get_all_records()]
    assert first == second
    assert first == sorted(first)
    assert overlay.get_record("missing") is None

    pid_ids = [record.id for record in overlay.find_by_pid("PID-11")]
    assert pid_ids == sorted(pid_ids)
    assert pid_ids == [record.id for record in overlay.find_by_pid("11")]
    assert pid_ids == [record.id for record in overlay.find_by_pid("pid-11")]

    tid_ids = [record.id for record in overlay.find_by_tid("TID-411")]
    assert tid_ids == sorted(tid_ids)
    assert "bt:knob" in tid_ids

    surfaces = [record.id for record in overlay.find_by_surface("BC")]
    assert surfaces == sorted(surfaces)
    assert "bt:knob" in surfaces
    assert overlay.find_by_surface("bc") == overlay.find_by_surface("BC")

    vectors = [record.id for record in overlay.find_by_vector("Entropy downgrade")]
    assert vectors == sorted(vectors)
    assert "bt:knob" in vectors
    assert overlay.find_by_vector("entropy downgrade") == overlay.find_by_vector("Entropy downgrade")


def test_repeated_loads_return_same_records() -> None:
    a = load_tropic_overlay()
    b = load_tropic_overlay()
    assert [record.id for record in a.get_all_records()] == [record.id for record in b.get_all_records()]
    assert a.stats().model_dump() == b.stats().model_dump()
