package query

import (
	"context"
	"fmt"
	"iter"
	"testing"
	"time"
)

// generated là Scanner tự sinh n dòng, mới trước, không giữ dòng nào trong bộ nhớ, để benchmark đo chuỗi lệnh chứ
// không đo việc dựng dữ liệu.
type generated struct{ n int }

// Scan đưa dòng i có raw_data "Failed password for root port <i>".
func (g generated) Scan(_ context.Context, _ ScanPlan) iter.Seq2[Row, error] {
	return func(yield func(Row, error) bool) {
		start := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
		for i := range g.n {
			r := Row{Time: start.Add(-time.Duration(i) * time.Millisecond)}
			r.Values[FieldEventID] = fmt.Sprintf("%032x", i)
			r.Values[FieldSourceID] = "bastion"
			r.Values[FieldRawData] = fmt.Sprintf("Failed password for root port %d", i%60000)
			if !yield(r, nil) {
				return
			}
		}
	}
}

// BenchmarkPipeline_RexSortHead đo một triệu dòng qua rex, sort, head: việc nặng nhất mà một câu có lệnh làm ở Go.
func BenchmarkPipeline_RexSortHead(b *testing.B) {
	const rows = 1_000_000
	p, err := Compile(`* | rex "port (?P<cong>\d+)" | sort -cong | head 10 | table cong`)
	if err != nil {
		b.Fatal(err)
	}
	window := TimeRange{From: time.Date(2026, 12, 25, 9, 0, 0, 0, time.UTC), To: time.Date(2026, 12, 25, 11, 0, 0, 0, time.UTC)}
	b.ReportAllocs()
	for b.Loop() {
		t, err := Run(b.Context(), Store{Scanner: generated{rows}}, p, window, AllSources(), DefaultLimits())
		if err != nil || len(t.Rows) != 10 || t.Partial {
			b.Fatalf("Run = %d dòng, cờ %v, %v", len(t.Rows), t.Flags, err)
		}
	}
}
