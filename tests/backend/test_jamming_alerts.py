"""
Jamming alerts from SNT's xApp: POST /v1/ingest/alerts, GET /v1/alerts and
GET /v1/alerts/state (server/jamming_alerts.py, server/blueprints/alerts.py).
The fixture xtrust_alerts_received.jsonl is the sample SNT sent.
"""
import json
import os
from datetime import datetime

import pytest

import jamming_alerts
import wp5_notices
from models import JammingAlert, utc_now

URL = "/v1/ingest/alerts"
SAMPLE = os.path.join(os.path.dirname(__file__), "fixtures", "xtrust_alerts_received.jsonl")


def alert(**overrides):
    record = {"session_id": "xtrust-gnb-01", "timestamp": "2026-12-14T10:42:19.511Z",
              "event": "jamming_detected", "jamming_class": "constant",
              "confidence": 0.95, "jammed_slot_ratio": 1.0}
    record.update(overrides)
    return record


def sample_lines():
    with open(SAMPLE, encoding="utf-8") as f:
        return [line for line in f if line.strip()]


@pytest.fixture(autouse=True)
def _isolated(monkeypatch):
    """The sample is from 2026-12-14; keep it past pruning, and start each
    test with no token, a fresh prune clock and no remembered WP5 notices."""
    monkeypatch.setattr(wp5_notices, "_recent", {})
    monkeypatch.delenv("ALERTS_TOKEN", raising=False)
    monkeypatch.setenv("ALERTS_RETENTION_HOURS", str(24 * 365 * 50))
    jamming_alerts.reset_prune_clock()


@pytest.fixture()
def wp5_log(monkeypatch, tmp_path):
    path = tmp_path / "wp5.log"
    monkeypatch.setenv("WP5_NOTICE_LOG", str(path))
    return path


def notices(path):
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


class TestBodies:
    def test_single_object(self, client, app):
        res = client.post(URL, json=alert())
        assert res.status_code == 200
        assert res.get_json() == {"status": "ok", "received": 1, "stored": 1, "duplicates": 0}
        with app.app_context():
            row = JammingAlert.query.one()
            assert row.ts == datetime(2026, 12, 14, 10, 42, 19, 511000)
            assert (row.session_id, row.event, row.jamming_class) == (
                "xtrust-gnb-01", "jamming_detected", "constant")

    def test_array(self, client, app):
        body = [alert(), alert(timestamp="2026-12-14T10:42:20.511Z", event="status")]
        res = client.post(URL, json=body)
        assert res.get_json()["stored"] == 2

    def test_json_lines_sample_file(self, client, app):
        raw = "".join(sample_lines())
        res = client.post(URL, data=raw, content_type="application/x-ndjson")
        assert res.status_code == 200
        assert res.get_json() == {"status": "ok", "received": 94, "stored": 94, "duplicates": 0}
        with app.app_context():
            events = {e for (e,) in JammingAlert.query.with_entities(JammingAlert.event)}
            assert events == {"status", "jamming_detected", "type_changed", "cleared"}

    def test_content_type_does_not_matter(self, client):
        res = client.post(URL, data=json.dumps(alert()), content_type="text/plain")
        assert res.get_json()["stored"] == 1

    @pytest.mark.parametrize("raw, message", [
        (b"", "empty"),
        (b"not json", "not valid JSON"),
        (b"[]", "no records"),
        (b"42", "Expected a JSON object"),
        (b"\xff\xfe", "UTF-8"),
    ])
    def test_unusable_bodies_are_400(self, client, raw, message):
        res = client.post(URL, data=raw, content_type="application/json")
        assert res.status_code == 400
        assert message in res.get_json()["error"]

    def test_too_many_records_is_400(self, client, monkeypatch, app):
        monkeypatch.setenv("ALERTS_MAX_RECORDS", "2")
        res = client.post(URL, json=[alert(), alert(), alert()])
        assert res.status_code == 400
        assert "limit is 2" in res.get_json()["error"]
        with app.app_context():
            assert JammingAlert.query.count() == 0

    def test_too_large_body_is_413(self, client, monkeypatch):
        monkeypatch.setenv("ALERTS_MAX_BYTES", "50")
        res = client.post(URL, json=alert())
        assert res.status_code == 413


class TestValidation:
    @pytest.mark.parametrize("overrides, message", [
        ({"session_id": ""}, "session_id must be 1 to 128"),
        ({"session_id": "x" * 129}, "session_id must be 1 to 128"),
        ({"session_id": "gnb\n01"}, "control characters"),
        ({"session_id": 7}, "session_id must be a string"),
        ({"event": None}, "event is required"),
        ({"jamming_class": ""}, "jamming_class must be 1 to 64"),
        ({"confidence": 1.5}, "confidence must be between 0 and 1"),
        ({"confidence": "0.9"}, "confidence must be a number"),
        ({"confidence": True}, "confidence must be a number"),
        ({"jammed_slot_ratio": -0.1}, "jammed_slot_ratio must be between 0 and 1"),
        ({"timestamp": "2026-12-14T10:42:19.511"}, "with a time zone"),
        ({"timestamp": 1797158539.5}, "ISO-8601 string"),
        ({"timestamp": "2026-02-30T10:00:00Z"}, "not a valid date"),
    ])
    def test_invalid_record_is_rejected(self, client, overrides, message):
        res = client.post(URL, json=alert(**overrides))
        assert res.status_code == 400
        body = res.get_json()
        assert body["rejected"][0]["index"] == 0
        assert message in body["rejected"][0]["error"]

    def test_missing_field(self, client):
        record = alert()
        del record["jammed_slot_ratio"]
        res = client.post(URL, json=record)
        assert res.get_json()["rejected"] == [{"index": 0, "error": "jammed_slot_ratio is required"}]

    def test_valid_records_are_kept_and_bad_ones_listed(self, client, app):
        body = [alert(), alert(confidence=2), "oops",
                alert(timestamp="2026-12-14T10:42:20.511Z")]
        res = client.post(URL, json=body)
        assert res.status_code == 200
        out = res.get_json()
        assert (out["received"], out["stored"]) == (4, 2)
        assert [r["index"] for r in out["rejected"]] == [1, 2]
        assert out["rejected"][1]["error"] == "each record must be a JSON object"

    def test_bad_json_line_is_rejected_alone(self, client):
        raw = json.dumps(alert()) + "\n{broken\n"
        out = client.post(URL, data=raw).get_json()
        assert out["stored"] == 1
        assert out["rejected"] == [{"index": 1, "error": "line 2 is not valid JSON"}]

    def test_unknown_values_and_extra_fields_are_accepted(self, client, app):
        res = client.post(URL, json=alert(event="new_kind", jamming_class="reactive", extra=1))
        assert res.get_json()["stored"] == 1

    @pytest.mark.parametrize("text, expected", [
        ("2026-12-14T10:42:19.511Z", datetime(2026, 12, 14, 10, 42, 19, 511000)),
        ("2026-12-14T12:42:19+02:00", datetime(2026, 12, 14, 10, 42, 19)),
        ("2026-12-14T05:42:19.5-0500", datetime(2026, 12, 14, 10, 42, 19, 500000)),
        ("2026-12-14T10:42:19.123456789Z", datetime(2026, 12, 14, 10, 42, 19, 123456)),
    ])
    def test_timestamps_become_naive_utc(self, text, expected):
        assert jamming_alerts.parse_timestamp(text) == expected


class TestDuplicates:
    def test_resend_is_counted_not_stored(self, client, app):
        client.post(URL, json=alert())
        out = client.post(URL, json=[alert(), alert(event="status")]).get_json()
        assert (out["stored"], out["duplicates"]) == (1, 1)
        with app.app_context():
            assert JammingAlert.query.count() == 2

    def test_repeat_within_one_request(self, client):
        out = client.post(URL, json=[alert(), alert()]).get_json()
        assert (out["stored"], out["duplicates"]) == (1, 1)


class TestAuth:
    def test_open_while_token_unset(self, client):
        assert client.post(URL, json=alert()).status_code == 200

    def test_token_required_once_set(self, client, monkeypatch):
        monkeypatch.setenv("ALERTS_TOKEN", "s3cret")
        assert client.post(URL, json=alert()).status_code == 401
        assert client.post(URL, json=alert(), headers={"Authorization": "Bearer nope"}).status_code == 401
        assert client.post(URL, json=alert(), headers={"Authorization": "s3cret"}).status_code == 401
        res = client.post(URL, json=alert(), headers={"Authorization": "Bearer s3cret"})
        assert res.status_code == 200


class TestSideEffects:
    def test_events_become_wp5_notices_status_lines_do_not(self, client, wp5_log):
        client.post(URL, data="".join(sample_lines()))
        lines = notices(wp5_log)
        assert [n["note"] for n in lines] == [
            "PENM::Jamming_Detected", "PENM::Jamming_Type_Changed",
            "PENM::Jamming_Type_Changed", "PENM::Jamming_Cleared",
        ]
        assert lines[0]["sub"] == "xtrust-gnb-01"
        assert "class constant" in lines[0]["msg"]

    def test_resend_makes_no_second_notice(self, client, wp5_log):
        client.post(URL, json=alert())
        client.post(URL, json=alert())
        assert len(notices(wp5_log)) == 1

    def test_live_feed_gets_only_new_records(self, client, monkeypatch):
        sent = []
        monkeypatch.setattr("blueprints.alerts.socketio.emit", lambda *a: sent.append(a))
        client.post(URL, json=alert())
        client.post(URL, json=alert())
        assert len(sent) == 1
        name, rows = sent[0]
        assert name == "jamming_alert"
        assert rows[0]["timestamp_iso"] == "2026-12-14T10:42:19.511Z"

    def test_live_feed_failure_still_returns_200(self, client, monkeypatch):
        def boom(*a):
            raise RuntimeError("socket down")
        monkeypatch.setattr("blueprints.alerts.socketio.emit", boom)
        assert client.post(URL, json=alert()).status_code == 200

    def test_old_rows_are_pruned_by_receive_time(self, client, app, monkeypatch):
        client.post(URL, json=alert())
        with app.app_context():
            row = JammingAlert.query.one()
            row.received_at = datetime(2000, 1, 1)
            from models import db
            db.session.commit()
        monkeypatch.setenv("ALERTS_RETENTION_HOURS", "1")
        jamming_alerts.reset_prune_clock()
        client.post(URL, json=alert(event="status"))
        with app.app_context():
            assert [r.event for r in JammingAlert.query.all()] == ["status"]

    def test_database_error_is_500(self, client, monkeypatch):
        def broken(rows):
            raise RuntimeError("db down")
        monkeypatch.setattr(jamming_alerts, "_insert_ignoring_duplicates", broken)
        assert client.post(URL, json=alert()).status_code == 500


class TestRead:
    @pytest.fixture()
    def loaded(self, client):
        client.post(URL, data="".join(sample_lines()))

    def test_requires_login(self, client):
        assert client.get("/v1/alerts").status_code == 401
        assert client.get("/v1/alerts/state").status_code == 401

    def test_list_newest_first(self, client, loaded, user_headers):
        rows = client.get("/v1/alerts?limit=2", headers=user_headers).get_json()
        assert [r["timestamp_iso"] for r in rows] == [
            "2026-12-14T10:42:39.511Z", "2026-12-14T10:42:38.512Z"]

    def test_event_and_session_filters(self, client, loaded, user_headers):
        rows = client.get("/v1/alerts?events=jamming_detected,type_changed,cleared"
                          "&session_id=xtrust-gnb-01", headers=user_headers).get_json()
        assert [r["event"] for r in rows] == [
            "cleared", "type_changed", "type_changed", "jamming_detected"]
        none = client.get("/v1/alerts?session_id=other", headers=user_headers).get_json()
        assert none == []

    def test_time_range(self, client, loaded, user_headers):
        start = (datetime(2026, 12, 14, 10, 42, 19) - datetime(1970, 1, 1)).total_seconds()
        rows = client.get(f"/v1/alerts?start_time={start}&end_time={start + 5}",
                          headers=user_headers).get_json()
        assert len(rows) == 5

    def test_csv(self, client, loaded, user_headers):
        res = client.get("/v1/alerts?format=csv&limit=3", headers=user_headers)
        assert res.headers["Content-Type"].startswith("text/csv")
        lines = res.get_data(as_text=True).splitlines()
        assert lines[0].startswith("session_id,timestamp,timestamp_iso,event")
        assert len(lines) == 4

    @pytest.mark.parametrize("query", ["start_time=x", "limit=0", "limit=10001", "format=xml"])
    def test_bad_params_are_400(self, client, user_headers, query):
        assert client.get(f"/v1/alerts?{query}", headers=user_headers).status_code == 400

    def test_state(self, client, loaded, user_headers):
        state = client.get("/v1/alerts/state", headers=user_headers).get_json()
        assert len(state) == 1
        s = state[0]
        assert (s["session_id"], s["event"], s["jamming_class"]) == ("xtrust-gnb-01", "status", "without")
        # "without" again since the sweep ended at the cleared line.
        cleared = datetime(2026, 12, 14, 10, 42, 31, 511000) - datetime(1970, 1, 1)
        assert s["class_since"] == pytest.approx(cleared.total_seconds())
        assert s["last_event"]["event"] == "cleared"

    def test_state_empty(self, client, user_headers):
        assert client.get("/v1/alerts/state", headers=user_headers).get_json() == []

    def test_received_at_is_recent(self, client, app, loaded):
        with app.app_context():
            row = JammingAlert.query.first()
            assert abs((utc_now() - row.received_at).total_seconds()) < 60
