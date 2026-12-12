package proxy

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func newTestUsageStore(t *testing.T, now time.Time) *usageStore {
	t.Helper()
	s := newUsageStore(t.TempDir(), 30*24*time.Hour)
	s.now = func() time.Time { return now }
	return s
}

func plainLabel(_, v string, _ *usageRecord) string { return v }

func TestUsageStoreAggregatesHourlyBuckets(t *testing.T) {
	now := time.Date(2026, 3, 10, 12, 30, 0, 0, time.UTC)
	s := newTestUsageStore(t, now)

	s.Record(usageEvent{Time: now, AccountID: "a1", Region: "us-east-1", Model: "m1", Endpoint: "claude", Success: true, InputTokens: 10, OutputTokens: 5, Credits: 0.5})
	s.Record(usageEvent{Time: now.Add(10 * time.Minute), AccountID: "a1", Region: "us-east-1", Model: "m1", Endpoint: "claude", Success: true, InputTokens: 20, OutputTokens: 5, Credits: 1})
	s.Record(usageEvent{Time: now, AccountID: "a1", Region: "us-east-1", Model: "m1", Endpoint: "claude", Success: false})

	if len(s.records) != 1 {
		t.Fatalf("expected 1 aggregated record, got %d", len(s.records))
	}
	res := s.Query(usageQuery{From: now.Add(-time.Hour).Unix(), To: now.Add(time.Hour).Unix()}, plainLabel)
	tot := res.Totals
	if tot.Requests != 3 || tot.Success != 2 || tot.Errors != 1 || tot.Tokens != 40 || tot.Credits != 1.5 {
		t.Fatalf("unexpected totals: %+v", tot)
	}
	// Range 11:30–13:30 spans the 11:00, 12:00 and 13:00 buckets; only 12:00 has data.
	if len(res.Series) != 3 {
		t.Fatalf("expected 3 hourly buckets, got %d", len(res.Series))
	}
	for _, b := range res.Series {
		want := int64(0)
		if b.T == truncateHour(now.Unix()) {
			want = 3
		}
		if b.Requests != want {
			t.Fatalf("bucket %d: expected %d requests, got %d", b.T, want, b.Requests)
		}
	}
}

func TestUsageQueryFiltersAndFacetedOptions(t *testing.T) {
	now := time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)
	s := newTestUsageStore(t, now)
	s.Record(usageEvent{Time: now, AccountID: "a1", Region: "us-east-1", Model: "m1", Success: true, Credits: 1})
	s.Record(usageEvent{Time: now, AccountID: "a2", Region: "eu-central-1", Model: "m2", Success: true, Credits: 2})
	s.Record(usageEvent{Time: now, AccountID: "a2", Region: "eu-central-1", Model: "m1", Success: true, Credits: 4})

	q := usageQuery{
		From: now.Unix(), To: now.Add(time.Hour).Unix(), GroupBy: usageDimModel,
		Filters: map[string]map[string]bool{usageDimRegion: {"eu-central-1": true}},
	}
	res := s.Query(q, plainLabel)
	if res.Totals.Credits != 6 {
		t.Fatalf("expected 6 credits in eu-central-1, got %v", res.Totals.Credits)
	}
	if len(res.Breakdown) != 2 || res.Breakdown[0].Key != "m1" || res.Breakdown[0].Credits != 4 {
		t.Fatalf("unexpected breakdown: %+v", res.Breakdown)
	}
	// Region options ignore the region filter itself; account options honor it.
	if len(res.Options[usageDimRegion]) != 2 {
		t.Fatalf("expected both regions as options, got %+v", res.Options[usageDimRegion])
	}
	if len(res.Options[usageDimAccount]) != 1 || res.Options[usageDimAccount][0].Value != "a2" {
		t.Fatalf("expected only a2 as account option, got %+v", res.Options[usageDimAccount])
	}
}

func TestUsageQueryFoldsSmallGroupsIntoOther(t *testing.T) {
	now := time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)
	s := newTestUsageStore(t, now)
	for i := 0; i < usageTopGroups+3; i++ {
		s.Record(usageEvent{Time: now, Model: fmt.Sprintf("m%02d", i), Success: true, Credits: float64(i + 1)})
	}
	res := s.Query(usageQuery{From: now.Unix(), To: now.Add(time.Hour).Unix(), GroupBy: usageDimModel}, plainLabel)
	if len(res.TopGroups) != usageTopGroups+1 || res.TopGroups[usageTopGroups] != usageOtherGroupKey {
		t.Fatalf("unexpected top groups: %v", res.TopGroups)
	}
	// m00..m02 (1+2+3 credits) fall outside the top 8.
	if got := res.Series[0].Groups[usageOtherGroupKey]; got != 6 {
		t.Fatalf("expected other=6, got %v", got)
	}
}

func TestUsageQueryDayBucketsUseClientOffset(t *testing.T) {
	// 2026-03-10 23:30 UTC is 2026-03-11 07:30 at UTC+8.
	now := time.Date(2026, 3, 11, 12, 0, 0, 0, time.UTC)
	s := newTestUsageStore(t, now)
	s.Record(usageEvent{Time: time.Date(2026, 3, 10, 15, 30, 0, 0, time.UTC), Success: true, Credits: 1})
	s.Record(usageEvent{Time: time.Date(2026, 3, 10, 23, 30, 0, 0, time.UTC), Success: true, Credits: 2})

	from := time.Date(2026, 3, 10, 0, 0, 0, 0, time.UTC).Add(-8 * time.Hour).Unix()
	res := s.Query(usageQuery{From: from, To: now.Unix(), Granularity: "day", TZOffset: 8 * 3600}, plainLabel)
	if len(res.Series) != 2 {
		t.Fatalf("expected 2 day buckets, got %d: %+v", len(res.Series), res.Series)
	}
	if res.Series[0].Credits != 1 || res.Series[1].Credits != 2 {
		t.Fatalf("records landed in wrong local days: %+v", res.Series)
	}
}

func TestUsageStorePersistsAndPrunes(t *testing.T) {
	now := time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)
	s := newTestUsageStore(t, now)
	s.Record(usageEvent{Time: now, AccountID: "a1", AccountEmail: "a@example.com", Model: "m1", Success: true, Credits: 1})
	s.Record(usageEvent{Time: now.Add(-40 * 24 * time.Hour), Model: "old", Success: true, Credits: 9})
	if err := s.Flush(); err != nil {
		t.Fatalf("flush: %v", err)
	}
	stale := filepath.Join(s.dir, "2026-01-01.json")
	if err := os.WriteFile(stale, []byte(`{"version":1,"records":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	s.dirtyDays["2026-03-10"] = true
	if err := s.Flush(); err != nil {
		t.Fatalf("flush: %v", err)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatalf("expected expired day file to be removed")
	}

	reloaded := newUsageStore(s.dir, 30*24*time.Hour)
	reloaded.now = s.now
	if err := reloaded.Load(); err != nil {
		t.Fatalf("load: %v", err)
	}
	res := reloaded.Query(usageQuery{From: now.Add(-31 * 24 * time.Hour).Unix(), To: now.Add(time.Hour).Unix(), Granularity: "day"}, plainLabel)
	if res.Totals.Credits != 1 || res.Totals.Requests != 1 {
		t.Fatalf("unexpected totals after reload: %+v", res.Totals)
	}
	if opts := res.Options[usageDimAccount]; len(opts) != 1 || opts[0].Value != "a1" {
		t.Fatalf("unexpected account options: %+v", opts)
	}
}

func TestNilUsageStoreIsSafe(t *testing.T) {
	var s *usageStore
	s.Record(usageEvent{Success: true})
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	res := s.Query(usageQuery{From: 0, To: 3600}, nil)
	if res.Totals.Requests != 0 {
		t.Fatalf("expected empty result")
	}
}
