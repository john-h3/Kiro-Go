package proxy

import (
	"encoding/json"
	"fmt"
	"kiro-go/logger"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Usage statistics are aggregated into hourly buckets keyed by every
// filterable dimension, then persisted as one JSON file per UTC day under
// <configDir>/usage/YYYY-MM-DD.json. Hourly aggregation keeps the data set
// small (one row per hour × account × region × model × endpoint × API key)
// while still supporting arbitrary filter/group-by combinations at query time.

const (
	usageDirName          = "usage"
	usageDefaultRetention = 30 * 24 * time.Hour
	usageFileVersion      = 1
	usageTopGroups        = 8
	usageOtherGroupKey    = "__other__"
)

// Usage dimensions. They double as query parameter names.
const (
	usageDimAccount  = "account"
	usageDimRegion   = "region"
	usageDimModel    = "model"
	usageDimEndpoint = "endpoint"
	usageDimApiKey   = "apiKey"
)

var usageDimensions = []string{usageDimAccount, usageDimRegion, usageDimModel, usageDimEndpoint, usageDimApiKey}

func isUsageDimension(dim string) bool {
	for _, d := range usageDimensions {
		if d == dim {
			return true
		}
	}
	return false
}

type usageKey struct {
	Hour      int64
	AccountID string
	Region    string
	Model     string
	Endpoint  string
	ApiKeyID  string
}

// usageRecord is one hourly aggregate row; it is also the on-disk format.
type usageRecord struct {
	Hour         int64   `json:"hour"` // Unix seconds, truncated to the hour (UTC)
	AccountID    string  `json:"accountId,omitempty"`
	AccountEmail string  `json:"accountEmail,omitempty"` // Last seen email, kept for deleted accounts
	Region       string  `json:"region,omitempty"`
	Model        string  `json:"model,omitempty"`
	Endpoint     string  `json:"endpoint,omitempty"`
	ApiKeyID     string  `json:"apiKeyId,omitempty"`
	Requests     int64   `json:"requests"`
	Success      int64   `json:"success"`
	Errors       int64   `json:"errors"`
	InputTokens  int64   `json:"inputTokens"`
	OutputTokens int64   `json:"outputTokens"`
	Credits      float64 `json:"credits"`
}

func (r *usageRecord) key() usageKey {
	return usageKey{r.Hour, r.AccountID, r.Region, r.Model, r.Endpoint, r.ApiKeyID}
}

func (r *usageRecord) dim(dim string) string {
	switch dim {
	case usageDimAccount:
		return r.AccountID
	case usageDimRegion:
		return r.Region
	case usageDimModel:
		return r.Model
	case usageDimEndpoint:
		return r.Endpoint
	case usageDimApiKey:
		return r.ApiKeyID
	}
	return ""
}

type usageFile struct {
	Version int            `json:"version"`
	Records []*usageRecord `json:"records"`
}

// usageEvent describes one finished client request.
type usageEvent struct {
	Time         time.Time
	AccountID    string
	AccountEmail string
	Region       string
	Model        string
	Endpoint     string
	ApiKeyID     string
	Success      bool
	InputTokens  int
	OutputTokens int
	Credits      float64
}

type usageStore struct {
	mu        sync.Mutex
	flushMu   sync.Mutex
	dir       string
	retention time.Duration
	records   map[usageKey]*usageRecord
	dirtyDays map[string]bool
	now       func() time.Time
}

func newUsageStore(dir string, retention time.Duration) *usageStore {
	if retention <= 0 {
		retention = usageDefaultRetention
	}
	return &usageStore{
		dir:       dir,
		retention: retention,
		records:   make(map[usageKey]*usageRecord),
		dirtyDays: make(map[string]bool),
		now:       time.Now,
	}
}

func usageDay(hour int64) string {
	return time.Unix(hour, 0).UTC().Format("2006-01-02")
}

func (s *usageStore) cutoffHour() int64 {
	return truncateHour(s.now().Add(-s.retention).Unix())
}

func truncateHour(ts int64) int64 {
	return ts - ts%3600
}

// Load reads all persisted day files within the retention window.
func (s *usageStore) Load() error {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	cutoff := s.cutoffHour()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(s.dir, e.Name()))
		if err != nil {
			logger.Warnf("[Usage] read %s failed: %v", e.Name(), err)
			continue
		}
		var f usageFile
		if err := json.Unmarshal(data, &f); err != nil {
			logger.Warnf("[Usage] parse %s failed: %v", e.Name(), err)
			continue
		}
		for _, rec := range f.Records {
			if rec == nil || rec.Hour < cutoff {
				continue
			}
			rec.Hour = truncateHour(rec.Hour)
			k := rec.key()
			if existing, ok := s.records[k]; ok {
				mergeUsageRecord(existing, rec)
				continue
			}
			s.records[k] = rec
		}
	}
	return nil
}

func mergeUsageRecord(dst, src *usageRecord) {
	dst.Requests += src.Requests
	dst.Success += src.Success
	dst.Errors += src.Errors
	dst.InputTokens += src.InputTokens
	dst.OutputTokens += src.OutputTokens
	dst.Credits += src.Credits
	if src.AccountEmail != "" {
		dst.AccountEmail = src.AccountEmail
	}
}

// Record adds one request to its hourly bucket.
func (s *usageStore) Record(ev usageEvent) {
	if s == nil {
		return
	}
	if ev.Time.IsZero() {
		ev.Time = s.now()
	}
	rec := &usageRecord{
		Hour:         truncateHour(ev.Time.Unix()),
		AccountID:    ev.AccountID,
		AccountEmail: ev.AccountEmail,
		Region:       ev.Region,
		Model:        ev.Model,
		Endpoint:     ev.Endpoint,
		ApiKeyID:     ev.ApiKeyID,
		Requests:     1,
		InputTokens:  int64(maxInt(ev.InputTokens, 0)),
		OutputTokens: int64(maxInt(ev.OutputTokens, 0)),
	}
	if ev.Credits > 0 {
		rec.Credits = ev.Credits
	}
	if ev.Success {
		rec.Success = 1
	} else {
		rec.Errors = 1
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	k := rec.key()
	if existing, ok := s.records[k]; ok {
		mergeUsageRecord(existing, rec)
	} else {
		s.records[k] = rec
	}
	s.dirtyDays[usageDay(rec.Hour)] = true
}

// Flush writes changed day files to disk and prunes data outside the
// retention window.
func (s *usageStore) Flush() error {
	if s == nil {
		return nil
	}
	s.flushMu.Lock()
	defer s.flushMu.Unlock()

	cutoff := s.cutoffHour()
	s.mu.Lock()
	for k := range s.records {
		if k.Hour < cutoff {
			delete(s.records, k)
		}
	}
	snapshots := make(map[string][]usageRecord, len(s.dirtyDays))
	for day := range s.dirtyDays {
		snapshots[day] = nil
	}
	for _, rec := range s.records {
		day := usageDay(rec.Hour)
		if _, ok := snapshots[day]; ok {
			snapshots[day] = append(snapshots[day], *rec)
		}
	}
	s.dirtyDays = make(map[string]bool)
	s.mu.Unlock()

	var firstErr error
	if len(snapshots) > 0 {
		if err := os.MkdirAll(s.dir, 0o755); err != nil {
			s.markDirty(snapshots)
			return fmt.Errorf("create usage dir: %w", err)
		}
	}
	for day, recs := range snapshots {
		if err := s.writeDay(day, recs); err != nil {
			s.markDirty(map[string][]usageRecord{day: nil})
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	s.removeExpiredFiles(usageDay(cutoff))
	return firstErr
}

func (s *usageStore) markDirty(days map[string][]usageRecord) {
	s.mu.Lock()
	for day := range days {
		s.dirtyDays[day] = true
	}
	s.mu.Unlock()
}

func (s *usageStore) writeDay(day string, recs []usageRecord) error {
	sort.Slice(recs, func(i, j int) bool {
		a, b := recs[i], recs[j]
		if a.Hour != b.Hour {
			return a.Hour < b.Hour
		}
		return fmt.Sprint(a.key()) < fmt.Sprint(b.key())
	})
	f := usageFile{Version: usageFileVersion, Records: make([]*usageRecord, len(recs))}
	for i := range recs {
		f.Records[i] = &recs[i]
	}
	data, err := json.Marshal(f)
	if err != nil {
		return err
	}
	path := filepath.Join(s.dir, day+".json")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

func (s *usageStore) removeExpiredFiles(cutoffDay string) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".json") {
			continue
		}
		// Day files sort lexically; the cutoff day itself may still hold
		// in-window hours, so only strictly older files are removed.
		if strings.TrimSuffix(name, ".json") < cutoffDay {
			if err := os.Remove(filepath.Join(s.dir, name)); err != nil {
				logger.Warnf("[Usage] remove %s failed: %v", name, err)
			}
		}
	}
}

// ==================== Query ====================

type usageQuery struct {
	From        int64 // inclusive, Unix seconds
	To          int64 // exclusive, Unix seconds
	Granularity string
	TZOffset    int64 // seconds east of UTC, used for day buckets
	GroupBy     string
	Metric      string // ranking metric for top groups: credits | tokens | requests
	Filters     map[string]map[string]bool
}

type usageTotals struct {
	Requests     int64   `json:"requests"`
	Success      int64   `json:"success"`
	Errors       int64   `json:"errors"`
	InputTokens  int64   `json:"inputTokens"`
	OutputTokens int64   `json:"outputTokens"`
	Tokens       int64   `json:"tokens"`
	Credits      float64 `json:"credits"`
}

func (t *usageTotals) add(r *usageRecord) {
	t.Requests += r.Requests
	t.Success += r.Success
	t.Errors += r.Errors
	t.InputTokens += r.InputTokens
	t.OutputTokens += r.OutputTokens
	t.Tokens += r.InputTokens + r.OutputTokens
	t.Credits += r.Credits
}

func (t *usageTotals) metric(name string) float64 {
	switch name {
	case "tokens":
		return float64(t.Tokens)
	case "requests":
		return float64(t.Requests)
	}
	return t.Credits
}

type usageGroup struct {
	Key   string `json:"key"`
	Label string `json:"label"`
	usageTotals
}

type usageBucket struct {
	T int64 `json:"t"`
	usageTotals
	Groups map[string]float64 `json:"groups"`
}

type usageOption struct {
	Value string `json:"value"`
	Label string `json:"label"`
}

type usageResult struct {
	From        int64                    `json:"from"`
	To          int64                    `json:"to"`
	Granularity string                   `json:"granularity"`
	GroupBy     string                   `json:"groupBy"`
	Metric      string                   `json:"metric"`
	Totals      usageTotals              `json:"totals"`
	Breakdown   []usageGroup             `json:"breakdown"`
	TopGroups   []string                 `json:"topGroups"`
	Series      []usageBucket            `json:"series"`
	Options     map[string][]usageOption `json:"options"`
}

// usageLabeler resolves a display label for a dimension value. rec is a
// representative record (used for stored account emails).
type usageLabeler func(dim, value string, rec *usageRecord) string

func (q *usageQuery) matches(rec *usageRecord, skipDim string) bool {
	for dim, allowed := range q.Filters {
		if dim == skipDim || len(allowed) == 0 {
			continue
		}
		if !allowed[rec.dim(dim)] {
			return false
		}
	}
	return true
}

func (q *usageQuery) bucketStart(hour int64) int64 {
	if q.Granularity != "day" {
		return hour
	}
	local := hour + q.TZOffset
	return local - floorMod(local, 86400) - q.TZOffset
}

func floorMod(a, b int64) int64 {
	m := a % b
	if m < 0 {
		m += b
	}
	return m
}

func (s *usageStore) Query(q usageQuery, label usageLabeler) usageResult {
	if s == nil {
		s = newUsageStore("", 0)
	}
	if label == nil {
		label = func(_, v string, _ *usageRecord) string { return v }
	}
	if q.Granularity != "day" {
		q.Granularity = "hour"
	}
	if !isUsageDimension(q.GroupBy) {
		q.GroupBy = usageDimModel
	}
	if q.Metric != "tokens" && q.Metric != "requests" {
		q.Metric = "credits"
	}
	fromHour := truncateHour(q.From)

	groups := make(map[string]*usageGroup)
	groupSample := make(map[string]*usageRecord)
	buckets := make(map[int64]map[string]*usageTotals)
	bucketTotals := make(map[int64]*usageTotals)
	optionSeen := make(map[string]map[string]*usageRecord, len(usageDimensions))
	for _, d := range usageDimensions {
		optionSeen[d] = make(map[string]*usageRecord)
	}
	res := usageResult{
		From: q.From, To: q.To, Granularity: q.Granularity, GroupBy: q.GroupBy, Metric: q.Metric,
	}

	s.mu.Lock()
	for _, rec := range s.records {
		if rec.Hour < fromHour || rec.Hour >= q.To {
			continue
		}
		// Faceted options: each dimension lists values compatible with the
		// other active filters, so choices never lead to an empty result.
		for _, d := range usageDimensions {
			v := rec.dim(d)
			if _, ok := optionSeen[d][v]; ok && (d != usageDimAccount || optionSeen[d][v].AccountEmail != "") {
				continue
			}
			if q.matches(rec, d) {
				cp := *rec
				optionSeen[d][v] = &cp
			}
		}
		if !q.matches(rec, "") {
			continue
		}
		res.Totals.add(rec)
		gk := rec.dim(q.GroupBy)
		g, ok := groups[gk]
		if !ok {
			g = &usageGroup{Key: gk}
			groups[gk] = g
			cp := *rec
			groupSample[gk] = &cp
		} else if rec.AccountEmail != "" {
			groupSample[gk].AccountEmail = rec.AccountEmail
		}
		g.add(rec)

		bt := q.bucketStart(rec.Hour)
		if bucketTotals[bt] == nil {
			bucketTotals[bt] = &usageTotals{}
			buckets[bt] = make(map[string]*usageTotals)
		}
		bucketTotals[bt].add(rec)
		if buckets[bt][gk] == nil {
			buckets[bt][gk] = &usageTotals{}
		}
		buckets[bt][gk].add(rec)
	}
	s.mu.Unlock()

	// Breakdown sorted by the ranking metric.
	res.Breakdown = make([]usageGroup, 0, len(groups))
	for k, g := range groups {
		g.Label = label(q.GroupBy, k, groupSample[k])
		res.Breakdown = append(res.Breakdown, *g)
	}
	sort.Slice(res.Breakdown, func(i, j int) bool {
		a, b := res.Breakdown[i], res.Breakdown[j]
		if am, bm := a.metric(q.Metric), b.metric(q.Metric); am != bm {
			return am > bm
		}
		if a.Requests != b.Requests {
			return a.Requests > b.Requests
		}
		return a.Key < b.Key
	})
	top := make(map[string]bool)
	res.TopGroups = []string{}
	for i, g := range res.Breakdown {
		if i >= usageTopGroups {
			res.TopGroups = append(res.TopGroups, usageOtherGroupKey)
			break
		}
		top[g.Key] = true
		res.TopGroups = append(res.TopGroups, g.Key)
	}

	// Contiguous series from the first to the last bucket in range.
	step := int64(3600)
	if q.Granularity == "day" {
		step = 86400
	}
	res.Series = []usageBucket{}
	start := q.bucketStart(fromHour)
	for bt := start; bt < q.To; bt += step {
		if q.Granularity == "day" {
			// DST-free fixed offset keeps steps exact; re-align defensively.
			bt = q.bucketStart(bt)
		}
		b := usageBucket{T: bt, Groups: map[string]float64{}}
		if tot := bucketTotals[bt]; tot != nil {
			b.usageTotals = *tot
			for gk, gt := range buckets[bt] {
				key := gk
				if !top[gk] {
					key = usageOtherGroupKey
				}
				b.Groups[key] += gt.metric(q.Metric)
			}
		}
		res.Series = append(res.Series, b)
	}

	res.Options = make(map[string][]usageOption, len(usageDimensions))
	for _, d := range usageDimensions {
		opts := make([]usageOption, 0, len(optionSeen[d]))
		for v, rec := range optionSeen[d] {
			opts = append(opts, usageOption{Value: v, Label: label(d, v, rec)})
		}
		sort.Slice(opts, func(i, j int) bool {
			if opts[i].Label != opts[j].Label {
				return opts[i].Label < opts[j].Label
			}
			return opts[i].Value < opts[j].Value
		})
		res.Options[d] = opts
	}
	return res
}
