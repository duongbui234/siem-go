//go:build integration

package row_test

import (
	"strconv"
	"testing"

	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/sink/row"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// BenchmarkInsert đo trọn một INSERT 50.000 dòng vào ClickHouse lab: mã hoá khối native, mạng, MV,
// ghi part. Trừ BenchmarkBatch ra còn phần của driver và máy chủ.
func BenchmarkInsert(b *testing.B) {
	key, values, size := benchBatch(b)
	rows := make([]row.Row, len(values))
	for i, v := range values {
		r, err := row.Decode(key, v, testkit.InstallGate())
		if err != nil {
			b.Fatal(err)
		}
		rows[i] = r
	}
	cols := row.Columns(rows)
	ins, err := chquery.OpenInserter(chtest.Config(chtest.Database(b), "siem_sink"))
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = ins.Close() }()
	b.SetBytes(size)
	b.ReportAllocs()
	n := 0
	for b.Loop() {
		n++ // token mới mỗi lần, nếu không máy chủ bỏ qua phần ghi
		if err := ins.Insert(b.Context(), row.Table, "bench|"+strconv.Itoa(n), cols); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportMetric(float64(b.N)*benchRows/b.Elapsed().Seconds(), "rows/s")
}
