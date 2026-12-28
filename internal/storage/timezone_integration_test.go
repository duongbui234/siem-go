//go:build integration

package storage_test

import (
	"encoding/binary"
	"encoding/hex"
	"slices"
	"strconv"
	"testing"
	"time"

	gocmp "github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// halfHours dựng cứ 30 phút một sự kiện, bốn ngày trước tới bốn ngày sau mốc đổi giờ, mới nhất trước.
func halfHours(change time.Time) []query.Row {
	var rows []query.Row
	for i := range 8 * 48 {
		row := query.Row{Time: change.Add(4*24*time.Hour - time.Duration(i)*30*time.Minute - time.Second).UTC()}
		row.Values[query.FieldEventID] = hex.EncodeToString(binary.BigEndian.AppendUint32(make([]byte, 12), uint32(i+1))) //nolint:gosec // G115: vài trăm dòng
		row.Values[query.FieldSourceID] = []string{"bastion", "web-01"}[i%2]
		rows = append(rows, row)
	}
	return rows
}

// Ô một ngày, một tuần và giờ, thứ trong ngày cắt theo múi giờ của bản cài cho cùng nhóm ở hai đường, kể cả ngày đổi giờ
// dài 23 hay 25 giờ và ngày mà nửa đêm không tồn tại (ADR-0048, INV-08). hour() và weekday() còn do Go tính trên câu quét.
// Các ngày đổi giờ đều đã qua, nên bản dữ liệu múi giờ nào cũng giống nhau về chúng; luật cho ngày chưa tới thì các bản
// có thể khác, và đó là lý do kho không tự cắt ngày.
func TestTwoPaths_TimeZone_INV08(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		zone   string
		change time.Time // lúc đồng hồ địa phương nhảy
		day    int       // số sự kiện của ngày đổi giờ: 30 phút một sự kiện
	}{
		{"America/New_York", time.Date(2025, 3, 9, 7, 0, 0, 0, time.UTC), 46},
		{"America/New_York", time.Date(2025, 11, 2, 6, 0, 0, 0, time.UTC), 50},
		{"America/Havana", time.Date(2025, 3, 9, 5, 0, 0, 0, time.UTC), 46},  // không có 00:00
		{"America/Havana", time.Date(2025, 11, 2, 5, 0, 0, 0, time.UTC), 50}, // 00:00 có hai lần
		{"America/Santiago", time.Date(2025, 9, 7, 4, 0, 0, 0, time.UTC), 46},
		{"Australia/Lord_Howe", time.Date(2025, 10, 4, 15, 30, 0, 0, time.UTC), 47}, // đổi nửa giờ
		{"Asia/Ho_Chi_Minh", time.Date(2025, 6, 15, 0, 0, 0, 0, time.UTC), 48},
	} {
		t.Run(tc.zone+" "+tc.change.Format(time.DateOnly), func(t *testing.T) {
			t.Parallel()
			zone, err := time.LoadLocation(tc.zone)
			if err != nil {
				t.Fatal(err)
			}
			rows := halfHours(tc.change)
			db := chtest.Database(t)
			insertRows(t, db, rows)
			events := reader(t, chtest.Config(db, "siem_reader"))
			tr := query.TimeRange{From: tc.change.Add(-4 * 24 * time.Hour), To: tc.change.Add(4 * 24 * time.Hour)}

			for src, pushed := range map[string]bool{
				"* | timechart span=1d count":                                  true,
				"* | timechart span=7d count":                                  true,
				"* | timechart span=1h count":                                  true,
				"* | timechart span=1d count by source_id":                     true,
				"* | bin span=1d time | stats count by time":                   true,
				"* | bin span=7d time | stats count, min(time) by time":        true,
				"* | chart count over source_id":                               true,
				"* | eval h=hour(time), d=weekday(time) | stats count by d, h": false,
			} {
				p, err := query.Compile(src)
				if err != nil {
					t.Fatalf("Compile(%q): %v", src, err)
				}
				p = p.At(tr.To, zone)
				want, err := query.Run(t.Context(), query.Store{Scanner: memory(rows)}, p, tr, query.AllSources(), query.DefaultLimits())
				if err != nil {
					t.Fatalf("%q, chuẩn: %v", src, err)
				}
				got, err := query.Run(t.Context(), query.Store{Scanner: events, Aggregator: events}, p, tr, query.AllSources(), query.DefaultLimits())
				if err != nil {
					t.Fatalf("%q, kho: %v", src, err)
				}
				if (got.Path == query.PathClickHouse) != pushed {
					t.Errorf("%q chạy đường %s, muốn đẩy xuống kho: %v", src, got.Path, pushed)
				}
				got.Path = want.Path
				if diff := gocmp.Diff(want, got); diff != "" {
					t.Errorf("%q hai đường khác nhau (-chuẩn +được):\n%s", src, diff)
				}
				// Đáp án không lấy từ mã: ngày đổi giờ có đúng số nửa giờ của nó.
				if src == "* | timechart span=1d count" {
					counts := make([]string, len(got.Rows))
					for i, row := range got.Rows {
						counts[i] = row[1]
					}
					if !slices.Contains(counts, strconv.Itoa(tc.day)) {
						t.Errorf("số sự kiện mỗi ngày %v, muốn có ngày %d", counts, tc.day)
					}
				}
			}
		})
	}
}
