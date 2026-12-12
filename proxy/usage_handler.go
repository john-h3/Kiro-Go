package proxy

import (
	"encoding/json"
	"kiro-go/config"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func usageDir() string {
	return filepath.Join(config.GetConfigDir(), usageDirName)
}

// recordUsage feeds one finished request into the hourly usage store. The
// account's data-plane region and email are captured at record time so the
// history stays meaningful after an account is edited or deleted.
func (h *Handler) recordUsage(endpoint, model, accountID, apiKeyID string, success bool, inputTokens, outputTokens int, credits float64) {
	if h == nil || h.usage == nil {
		return
	}
	ev := usageEvent{
		Time:         time.Now(),
		AccountID:    accountID,
		Model:        model,
		Endpoint:     endpoint,
		ApiKeyID:     apiKeyID,
		Success:      success,
		InputTokens:  inputTokens,
		OutputTokens: outputTokens,
		Credits:      credits,
	}
	if accountID != "" && h.pool != nil {
		if acc := h.pool.GetByID(accountID); acc != nil {
			cp := *acc
			ev.Region = kiroRegion(&cp)
			ev.AccountEmail = cp.Email
		}
	}
	h.usage.Record(ev)
}

// usageLabel resolves display labels for dimension values. An empty label
// tells the UI to render its localized "none" placeholder.
func (h *Handler) usageLabel(dim, value string, rec *usageRecord) string {
	if value == "" {
		return ""
	}
	switch dim {
	case usageDimAccount:
		if h.pool != nil {
			if acc := h.pool.GetByID(value); acc != nil {
				if acc.Email != "" {
					return acc.Email
				}
				if acc.Nickname != "" {
					return acc.Nickname
				}
			}
		}
		if rec != nil && rec.AccountEmail != "" {
			return rec.AccountEmail
		}
		if len(value) > 8 {
			return value[:8]
		}
		return value
	case usageDimApiKey:
		if e := config.GetApiKeyEntry(value); e != nil {
			if e.Name != "" {
				return e.Name
			}
			return config.MaskApiKey(e.Key)
		}
		if len(value) > 8 {
			return value[:8]
		}
		return value
	}
	return value
}

// apiGetUsage GET /admin/api/usage
//
// Query parameters:
//
//	from, to      Unix seconds (default: last 24h)
//	granularity   hour | day (default: hour when range <= 3 days, else day)
//	tz            client UTC offset in minutes east of UTC (for day buckets)
//	groupBy       account | region | model | endpoint | apiKey (default: model)
//	metric        credits | tokens | requests (default: credits)
//	account, region, model, endpoint, apiKey
//	              comma-separated filter values; "-" matches an empty value
func (h *Handler) apiGetUsage(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	now := time.Now().Unix()
	to := parseInt64(q.Get("to"), now)
	// Future buckets carry no data; capping keeps the series bounded.
	if to > now+3600 {
		to = now + 3600
	}
	from := parseInt64(q.Get("from"), to-24*3600)
	if to <= from {
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]string{"error": "to must be greater than from"})
		return
	}
	// Never scan beyond the retention window.
	if minFrom := now - int64(usageDefaultRetention/time.Second); from < minFrom {
		from = minFrom
	}
	if to <= from {
		from = to - 3600
	}

	granularity := q.Get("granularity")
	if granularity != "hour" && granularity != "day" {
		granularity = "hour"
		if to-from > 3*24*3600 {
			granularity = "day"
		}
	}
	// Cap hourly series length (31 days worth of hours is still fine, but
	// guard against absurd ranges from a hand-crafted request).
	if granularity == "hour" && to-from > 32*24*3600 {
		granularity = "day"
	}

	tzMinutes := parseInt64(q.Get("tz"), 0)
	if tzMinutes < -14*60 || tzMinutes > 14*60 {
		tzMinutes = 0
	}

	uq := usageQuery{
		From:        from,
		To:          to,
		Granularity: granularity,
		TZOffset:    tzMinutes * 60,
		GroupBy:     q.Get("groupBy"),
		Metric:      q.Get("metric"),
		Filters:     make(map[string]map[string]bool),
	}
	for _, d := range usageDimensions {
		raw := strings.TrimSpace(q.Get(d))
		if raw == "" {
			continue
		}
		set := make(map[string]bool)
		for _, v := range strings.Split(raw, ",") {
			v = strings.TrimSpace(v)
			if v == "-" {
				v = ""
			} else if v == "" {
				continue
			}
			set[v] = true
		}
		if len(set) > 0 {
			uq.Filters[d] = set
		}
	}

	json.NewEncoder(w).Encode(h.usage.Query(uq, h.usageLabel))
}

func parseInt64(s string, def int64) int64 {
	if s == "" {
		return def
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return def
	}
	return v
}
