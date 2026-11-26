import csv
import json

import pytest

import coldlight_report as rr


def _conn():
    return rr.connect(":memory:")


def _hit(run_id="r1", host="h", day="01"):
    return {"run_id": run_id, "engagement_id": "E",
            "timestamp_utc": f"2026-01-{day}T00:00:00+00:00",
            "hostname": host, "username": "u", "os": "w", "ran_from": "E:"}


def test_insert_dedup():
    c = _conn()
    assert rr.insert_hit(c, _hit()) is True
    assert rr.insert_hit(c, _hit()) is False
    assert rr.compute_stats(c)["total_runs"] == 1


def test_insert_requires_run_id():
    c = _conn()
    assert rr.insert_hit(c, {"engagement_id": "E"}) is False


def test_ingest_jsonl(tmp_path):
    c = _conn()
    recs = [_hit(f"r{i}", f"h{i}", f"0{i + 1}") for i in range(3)]
    recs.append(recs[0])  # duplicate
    p = tmp_path / "log.jsonl"
    p.write_text("\n".join(json.dumps(r) for r in recs) + "\nGARBAGE\n", encoding="utf-8")
    new, seen = rr.ingest_jsonl(c, p)
    assert new == 3
    assert seen == 4  # 4 valid json lines (incl. dup); GARBAGE ignored
    stats = rr.compute_stats(c)
    assert stats["total_runs"] == 3
    assert stats["unique_hosts"] == 3


def test_compute_stats_per_engagement():
    c = _conn()
    rr.insert_hit(c, {"run_id": "a", "engagement_id": "E1", "timestamp_utc": "2026-01-01T00:00:00+00:00",
                      "hostname": "h1", "username": "u", "os": "w", "ran_from": "E:"})
    rr.insert_hit(c, {"run_id": "b", "engagement_id": "E2", "timestamp_utc": "2026-01-02T00:00:00+00:00",
                      "hostname": "h2", "username": "u", "os": "w", "ran_from": "F:"})
    stats = rr.compute_stats(c)
    assert set(stats["per_engagement"]) == {"E1", "E2"}
    assert stats["by_day"] == {"2026-01-01": 1, "2026-01-02": 1}


def test_export_csv(tmp_path):
    c = _conn()
    rr.insert_hit(c, _hit())
    out = tmp_path / "o.csv"
    assert rr.export_csv(c, out) == 1
    assert "run_id" in out.read_text(encoding="utf-8")


def test_text_summary_runs():
    assert "Total runs" in rr.text_summary(rr.compute_stats(_conn()))


def test_by_vector_breakdown():
    c = _conn()
    rr.insert_hit(c, _hit("u1", "h1"), vector="usb")
    rr.insert_hit(c, {"run_id": "L1", "engagement_id": "E", "hostname": "", "username": "",
                      "timestamp_utc": "2026-01-01T00:00:00+00:00", "os": "", "ran_from": "flyer"},
                  vector="link")
    stats = rr.compute_stats(c)
    assert stats["by_vector"] == {"usb": 1, "link": 1}


def test_excluded_rows_not_counted():
    c = _conn()
    rr.insert_hit(c, _hit("keep", "h1"), excluded=False)
    rr.insert_hit(c, _hit("drop", "h2"), excluded=True)
    stats = rr.compute_stats(c)
    assert stats["total_runs"] == 1
    assert stats["unique_hosts"] == 1
    assert stats["excluded_runs"] == 1


def test_purge_by_engagement():
    c = _conn()
    rr.insert_hit(c, {"run_id": "a", "engagement_id": "OLD", "timestamp_utc": "2026-01-01T00:00:00+00:00",
                      "received_utc": "2026-01-01T00:00:00+00:00", "hostname": "h", "username": "u",
                      "os": "w", "ran_from": "E:"})
    rr.insert_hit(c, {"run_id": "b", "engagement_id": "NEW", "timestamp_utc": "2026-01-02T00:00:00+00:00",
                      "received_utc": "2026-01-02T00:00:00+00:00", "hostname": "h2", "username": "u",
                      "os": "w", "ran_from": "E:"})
    assert rr.purge(c, engagement="OLD", dry_run=True) == 1
    assert rr.compute_stats(c)["total_runs"] == 2   # dry-run deleted nothing
    assert rr.purge(c, engagement="OLD") == 1
    assert rr.compute_stats(c)["total_runs"] == 1


def test_purge_older_than_days():
    c = _conn()
    rr.insert_hit(c, {"run_id": "old", "engagement_id": "E", "received_utc": "2000-01-01T00:00:00+00:00",
                      "timestamp_utc": "2000-01-01T00:00:00+00:00", "hostname": "h", "username": "u",
                      "os": "w", "ran_from": "E:"})
    rr.insert_hit(c, {"run_id": "recent", "engagement_id": "E", "received_utc": "2099-01-01T00:00:00+00:00",
                      "timestamp_utc": "2099-01-01T00:00:00+00:00", "hostname": "h2", "username": "u",
                      "os": "w", "ran_from": "E:"})
    deleted = rr.purge(c, older_than_days=30)
    assert deleted == 1   # only the year-2000 row is older than 30 days


def test_purge_requires_criterion():
    import pytest
    with pytest.raises(ValueError):
        rr.purge(_conn())
# ---------------------------------------------------------------------------
# Which vector a log came from
#
# ingest_jsonl recorded every hit as usb with no way to say otherwise, so a
# link or QR campaign ingested offline was reported as a USB one -- and with
# it every per-vector detection figure. The vector is the CALLER's to state:
# a payload has no idea whether it was reached from a stick, a link or a
# printed code, and a field it filled in itself would be a guess.
# ---------------------------------------------------------------------------

def test_ingest_records_the_vector_it_was_told(tmp_path):
    log = tmp_path / "hits.jsonl"
    log.write_text(json.dumps(_hit("v1")), encoding="utf-8")
    conn = _conn()
    rr.ingest_jsonl(conn, log, vector="link")
    assert [h["vector"] for h in rr.all_hits(conn)] == ["link"]


def test_ingest_still_defaults_to_usb(tmp_path):
    """This path exists for logs collected off the sticks, so the default
    is unchanged -- it was the absence of any alternative that was wrong."""
    log = tmp_path / "hits.jsonl"
    log.write_text(json.dumps(_hit("v2")), encoding="utf-8")
    conn = _conn()
    rr.ingest_jsonl(conn, log)
    assert [h["vector"] for h in rr.all_hits(conn)] == ["usb"]


def test_a_vector_in_the_record_is_not_trusted(tmp_path):
    """A payload claiming its own vector would be guessing, and a QR scan
    and a link click reach the identical landing page."""
    log = tmp_path / "hits.jsonl"
    record = _hit("v3")
    record["vector"] = "qr"
    log.write_text(json.dumps(record), encoding="utf-8")
    conn = _conn()
    rr.ingest_jsonl(conn, log, vector="link")
    assert [h["vector"] for h in rr.all_hits(conn)] == ["link"]


# ---------------------------------------------------------------------------
# A cell the operator opens must not be a program
# ---------------------------------------------------------------------------

FORMULA = "=cmd|' /C calc'!A1"


def test_a_formula_in_a_cell_is_neutralised(tmp_path):
    """The hostname comes from whatever the payload reported, and for link
    campaigns the engagement label comes from an unauthenticated URL."""
    conn = rr.connect(tmp_path / "f.db")
    rr.insert_hit(conn, {"run_id": "f1", "hostname": FORMULA,
                         "engagement_id": "=1+1", "username": "u",
                         "os": "w", "ran_from": "E:"})
    out = tmp_path / "f.csv"
    rr.export_csv(conn, out)
    rows = list(csv.DictReader(out.open(encoding="utf-8")))
    assert rows[0]["hostname"].startswith("'=")
    assert rows[0]["engagement_id"].startswith("'=")


def test_a_neutralised_cell_still_says_what_was_recorded(tmp_path):
    """Prefixed, never truncated: an export that quietly altered the record
    would be a worse failure than the one this fixes."""
    conn = rr.connect(tmp_path / "f.db")
    rr.insert_hit(conn, {"run_id": "f2", "hostname": FORMULA, "username": "u",
                         "engagement_id": "E", "os": "w", "ran_from": "E:"})
    out = tmp_path / "f.csv"
    rr.export_csv(conn, out)
    rows = list(csv.DictReader(out.open(encoding="utf-8")))
    assert rows[0]["hostname"] == "'" + FORMULA


@pytest.mark.parametrize("lead", ["=", "+", "-", "@"])
def test_every_formula_lead_character_is_covered(lead):
    assert rr._csv_safe(lead + "SUM(A1)") == "'" + lead + "SUM(A1)"


def test_an_ordinary_value_is_not_prefixed():
    assert rr._csv_safe("WS-01") == "WS-01"
    assert rr._csv_safe("") == ""


def test_a_number_is_left_alone(tmp_path):
    """The excluded flag is an integer. Prefixing it would turn a column of
    numbers into a column of text, and a negative number into a formula
    escape it never needed."""
    assert rr._csv_safe(0) == 0
    assert rr._csv_safe(-1) == -1
