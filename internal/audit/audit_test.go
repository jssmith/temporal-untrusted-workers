package audit

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func get(t *testing.T, h http.Handler, url string) (int, map[string]json.RawMessage) {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, url, nil))
	var body map[string]json.RawMessage
	if rec.Code == http.StatusOK {
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("decoding %s: %v", rec.Body, err)
		}
	}
	return rec.Code, body
}

func TestHandler_SinceAndNext(t *testing.T) {
	l := New(0)
	l.Now = func() time.Time { return time.Date(2026, 11, 11, 12, 0, 0, 0, time.FixedZone("PST", -8*3600)) }
	h := l.Handler()

	code, body := get(t, h, "/audit")
	if code != http.StatusOK || string(body["records"]) != "[]" || string(body["next"]) != "0" {
		t.Fatalf("empty log: %d %s", code, body)
	}

	l.Add(Record{Kind: KindActivity, Name: "run_query", Verdict: VerdictAllowed, DecidedBy: DecidedByVerifier})
	l.Add(Record{Kind: KindRPC, Name: "StartWorkflowExecution", Verdict: VerdictDenied, DecidedBy: DecidedByAllowlist})

	_, body = get(t, h, "/audit?since=0")
	var records []map[string]any
	if err := json.Unmarshal(body["records"], &records); err != nil {
		t.Fatal(err)
	}
	if len(records) != 2 || string(body["next"]) != "2" {
		t.Fatalf("want 2 records and next 2, got %s", body)
	}
	first := records[0]
	if first["seq"] != 1.0 || first["time"] != "2026-11-11T20:00:00Z" || first["kind"] != "activity" || first["policy_hash"] != "" {
		t.Fatalf("unexpected record %v", first)
	}
	for _, field := range []string{"seq", "time", "namespace", "workflow_id", "run_id", "kind", "name", "target", "args_summary", "verdict", "decided_by", "rule", "message", "policy_hash", "decision_id"} {
		if _, ok := first[field]; !ok {
			t.Fatalf("record lacks %q: %v", field, first)
		}
	}

	_, body = get(t, h, "/audit?since=1")
	if err := json.Unmarshal(body["records"], &records); err != nil || len(records) != 1 || records[0]["seq"] != 2.0 {
		t.Fatalf("since=1: %s", body)
	}
	_, body = get(t, h, "/audit?since=2")
	if string(body["records"]) != "[]" || string(body["next"]) != "2" {
		t.Fatalf("since=2: %s", body)
	}
	if code, _ := get(t, h, "/audit?since=x"); code != http.StatusBadRequest {
		t.Fatalf("bad since: %d", code)
	}
}

func TestLog_KeepsTheLatestRecords(t *testing.T) {
	l := New(3)
	for range 5 {
		l.Add(Record{})
	}
	records, next := l.Since(0, 10)
	if len(records) != 3 || records[0].Seq != 3 || next != 5 {
		t.Fatalf("got %+v next %d", records, next)
	}
	records, next = l.Since(0, 2)
	if len(records) != 2 || next != 4 {
		t.Fatalf("paged: %+v next %d", records, next)
	}
}

func TestNilLogDiscards(t *testing.T) {
	var l *Log
	l.Add(Record{})
	if records, next := l.Since(7, 10); len(records) != 0 || next != 7 {
		t.Fatalf("nil log: %v %d", records, next)
	}
}

func TestTruncate(t *testing.T) {
	if got := Truncate("abcdef", 4); got != "abc…" {
		t.Fatalf("got %q", got)
	}
	if got := Truncate("abc", 4); got != "abc" {
		t.Fatalf("got %q", got)
	}
}
