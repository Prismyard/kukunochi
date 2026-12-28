// Package timing provides bounded, opt-in attribution for fixture drivers.
// It never reads environment, writes files, or changes a guard result.
package timing

import (
	"context"
	"sort"
	"sync"
	"time"
)

const maxLabels = 64

type contextKey struct{}

// Sample durations are inclusive. Parallel child totals must not be added to
// their parent span or mistaken for critical-path wall time.
type Sample struct {
	Label            string `json:"label"`
	Calls            uint64 `json:"calls"`
	TotalNanoseconds int64  `json:"total_ns"`
	MaxNanoseconds   int64  `json:"max_ns"`
}

type Report struct {
	Schema  string   `json:"schema"`
	Dropped uint64   `json:"dropped_labels"`
	Samples []Sample `json:"samples"`
}

type Recorder struct {
	mu      sync.Mutex
	samples map[string]Sample
	dropped uint64
}

// Attach is used by the fixture executable, not the production CLI. The
// recorder retains only fixed call-site labels and aggregate durations.
func Attach(ctx context.Context) (context.Context, *Recorder) {
	r := &Recorder{samples: make(map[string]Sample)}
	return context.WithValue(ctx, contextKey{}, r), r
}

func Start(ctx context.Context, label string) func() {
	r, _ := ctx.Value(contextKey{}).(*Recorder)
	if r == nil {
		return func() {}
	}
	start := time.Now()
	return func() { r.record(label, time.Since(start)) }
}

func (r *Recorder) record(label string, duration time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	sample, exists := r.samples[label]
	if !exists && (len(r.samples) >= maxLabels || len(label) > 96) {
		r.dropped++
		return
	}
	sample.Label = label
	sample.Calls++
	sample.TotalNanoseconds += duration.Nanoseconds()
	sample.MaxNanoseconds = max(sample.MaxNanoseconds, duration.Nanoseconds())
	r.samples[label] = sample
}

func (r *Recorder) Report() Report {
	r.mu.Lock()
	defer r.mu.Unlock()
	report := Report{Schema: "bifrost.guard-fixture-attribution.v1", Dropped: r.dropped, Samples: []Sample{}}
	for _, sample := range r.samples {
		report.Samples = append(report.Samples, sample)
	}
	sort.Slice(report.Samples, func(i, j int) bool { return report.Samples[i].Label < report.Samples[j].Label })
	return report
}
