package row_test

import (
	"encoding/binary"
	"testing"

	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/sink/row"
)

const benchRows = 50_000 // một lô đầy (LLD 06-5 mục 3.1)

// benchBatch trả giá trị Kafka của một lô đầy, cỡ mỗi dòng như dòng sshd thật: khoảng 0,9 KB JSON
// OCSF và 100 byte log gốc.
func benchBatch(tb testing.TB) (key []byte, values [][]byte, size int64) {
	tb.Helper()
	values = make([][]byte, benchRows)
	ocsf := make([]byte, 0, 1024)
	ocsf = append(ocsf, `{"class_uid":3002,"unmapped":"`...)
	for len(ocsf) < 900 {
		ocsf = append(ocsf, "Failed password for root "...)
	}
	ocsf = append(ocsf, `"}`...)
	for i := range values {
		ev := event()
		ev.EventId = binary.BigEndian.AppendUint64([]byte("01234567"), uint64(i)) //nolint:gosec // G115: không âm
		ev.OcsfJson = ocsf
		ev.RawData = []byte("<38>Dec 22 08:00:01 web01 sshd[4242]: Failed password for root from 203.0.113.7 port 52144 ssh2")
		values[i] = encode(tb, ev)
		size += int64(len(values[i]))
	}
	return []byte("acme|web01"), values, size
}

// BenchmarkBatch đo phần CPU của một lô 50.000 dòng trước khi vào driver: giải mã, kiểm miền giá
// trị, xoay sang cột.
func BenchmarkBatch(b *testing.B) {
	key, values, size := benchBatch(b)
	b.SetBytes(size)
	b.ReportAllocs()
	for b.Loop() {
		rows := make([]row.Row, len(values))
		for i, v := range values {
			r, err := row.Decode(key, v, testkit.InstallGate())
			if err != nil {
				b.Fatal(err)
			}
			rows[i] = r
		}
		if cols := row.Columns(rows); len(cols) == 0 {
			b.Fatal("không có cột")
		}
	}
	b.ReportMetric(float64(b.N)*benchRows/b.Elapsed().Seconds(), "rows/s")
}
