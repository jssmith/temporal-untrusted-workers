// Package audit keeps a bounded, in-memory log of the proxy's decisions about
// what workers sent: tool-call verdicts, human reviews of escalations, and
// RPCs the proxy refused. It is served as JSON (GET /audit) for a console.
//
// Polls and other routine allowed RPCs are not recorded, so the log stays
// readable.
package audit

import (
	"encoding/json"
	"net/http"
	"strconv"
	"sync"
	"time"
)

// Kinds of the thing a record is about.
const (
	KindActivity = "activity"
	KindNexus    = "nexus"
	KindRPC      = "rpc"
)

// Verdicts.
const (
	VerdictAllowed   = "allowed"
	VerdictDenied    = "denied"
	VerdictEscalated = "escalated"
	VerdictApproved  = "approved"
	VerdictRejected  = "rejected"
)

// Who decided.
const (
	DecidedByVerifier       = "verifier"
	DecidedByAllowlist      = "proxy-allowlist"
	DecidedByReviewer       = "reviewer"
	DecidedByStoredDecision = "stored-decision"
)

// Record is one audit entry.
type Record struct {
	Seq        int64     `json:"seq"`
	Time       time.Time `json:"time"`
	Namespace  string    `json:"namespace"`
	WorkflowID string    `json:"workflow_id"`
	RunID      string    `json:"run_id"`
	// Kind is KindActivity, KindNexus or KindRPC.
	Kind string `json:"kind"`
	// Name is the activity type, the Nexus "<service>/<operation>", or the
	// RPC method.
	Name string `json:"name"`
	// Target is the task queue or Nexus endpoint; may be empty.
	Target string `json:"target"`
	// Subject is what the call is about, for a person: the tables a SQL
	// query names, an email's recipients, the workflow type an RPC names, or
	// else the first plain argument. Empty when nothing stands out.
	Subject     string `json:"subject"`
	ArgsSummary string `json:"args_summary"`
	Verdict     string `json:"verdict"`
	DecidedBy   string `json:"decided_by"`
	Rule        string `json:"rule"`
	Message     string `json:"message"`
	// PolicyHash is set only for a verifier's decision that reported one.
	PolicyHash string `json:"policy_hash"`
	// DecisionID is the escalation's ID, if the record concerns one.
	DecisionID string `json:"decision_id"`
}

// DefaultCapacity is the number of records New keeps when given 0.
const DefaultCapacity = 2000

// maxPage bounds the records one GET /audit returns.
const maxPage = 500

// Log is a ring buffer of Records. The zero value is not usable; use New. A
// nil *Log discards everything, so callers need not check.
type Log struct {
	// Now is the clock; time.Now when nil.
	Now func() time.Time

	mu       sync.Mutex
	capacity int
	records  []Record
	lastSeq  int64
}

// New returns a Log that keeps the latest capacity records (DefaultCapacity
// when 0).
func New(capacity int) *Log {
	if capacity <= 0 {
		capacity = DefaultCapacity
	}
	return &Log{capacity: capacity}
}

// Add appends r, assigning its Seq and, when unset, its Time.
func (l *Log) Add(r Record) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lastSeq++
	r.Seq = l.lastSeq
	if r.Time.IsZero() {
		if l.Now != nil {
			r.Time = l.Now()
		} else {
			r.Time = time.Now()
		}
	}
	r.Time = r.Time.UTC()
	l.records = append(l.records, r)
	if over := len(l.records) - l.capacity; over > 0 {
		l.records = append(l.records[:0:0], l.records[over:]...)
	}
}

// Since returns up to limit records with Seq > since, oldest first, and the
// cursor to pass as since next time: the Seq of the last record returned, or
// the newest Seq when nothing newer exists.
func (l *Log) Since(since int64, limit int) ([]Record, int64) {
	if l == nil {
		return []Record{}, since
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	out := []Record{}
	next := since
	if l.lastSeq > next {
		next = l.lastSeq
	}
	for _, r := range l.records {
		if r.Seq <= since {
			continue
		}
		if len(out) == limit {
			next = out[len(out)-1].Seq
			break
		}
		out = append(out, r)
	}
	return out, next
}

// Handler serves GET /audit?since=<seq>, answering
// {"records": [...], "next": <seq>}. since defaults to 0 (from the oldest
// record kept); records come oldest first, at most 500 per call.
func (l *Log) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /audit", func(w http.ResponseWriter, r *http.Request) {
		var since int64
		if s := r.URL.Query().Get("since"); s != "" {
			v, err := strconv.ParseInt(s, 10, 64)
			if err != nil || v < 0 {
				http.Error(w, "since must be a non-negative integer", http.StatusBadRequest)
				return
			}
			since = v
		}
		records, next := l.Since(since, maxPage)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(struct {
			Records []Record `json:"records"`
			Next    int64    `json:"next"`
		}{records, next})
	})
	return mux
}

// Truncate shortens s to at most n runes, marking a cut with "…".
func Truncate(s string, n int) string {
	runes := []rune(s)
	if len(runes) <= n {
		return s
	}
	return string(runes[:n-1]) + "…"
}
