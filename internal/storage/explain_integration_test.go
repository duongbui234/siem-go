//go:build integration

package storage

import (
	"strings"
	"testing"
	"time"

	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// Tìm một từ trong log gốc phải dùng chỉ mục chữ idx_raw: thiếu nó thì ClickHouse giải nén raw_data của cả khoảng. Chỉ
// mục chỉ được dùng khi câu viết đúng biểu thức lower(raw_data), nên đổi cách dịch là test này đỏ.
func TestScan_TextUsesIndex(t *testing.T) {
	t.Parallel()
	db := chtest.Database(t)
	at := time.Now().UTC().Truncate(time.Hour)
	// Câu của test, mọi mảnh do test đặt: không có giá trị người dùng nào để tiêm.
	testkit.ClickHouseExec(t, "INSERT INTO "+db+".events (event_id, time, received_at, expires_at, raw_data)"+
		" SELECT reinterpretAsFixedString(toUInt128(number + 1)), toDateTime64('"+at.Format("2006-01-02 15:04:05")+"', 3, 'UTC'), now64(3), now() + INTERVAL 3 DAY,"+
		" concat('request ', toString(number), if(number = 7, ' root', ''))"+
		" FROM numbers(50000)")
	client, err := chquery.Open(t.Context(), chtest.Config(db, "siem_reader"))
	if err != nil {
		t.Fatalf("chquery.Open: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	for _, src := range []string{"root", `"root request"`, "ioc=evil.example"} {
		p, err := query.Compile(src)
		if err != nil {
			t.Fatalf("Compile(%q): %v", src, err)
		}
		sql, params := scanSQL(query.ScanPlan{
			Filter: p.Filter, Range: query.TimeRange{From: at, To: at.Add(time.Hour)}, Sources: query.AllSources(),
			Fields: []query.Field{query.FieldEventID}, NewestFirst: true, Max: 101,
		})
		rows, err := client.Query(t.Context(), "EXPLAIN indexes = 1 "+sql, params)
		if err != nil {
			t.Fatalf("%s: EXPLAIN: %v", src, err)
		}
		var plan []string
		for rows.Next() {
			var line string
			if err := rows.Scan(&line); err != nil {
				t.Fatalf("%s: Scan: %v", src, err)
			}
			plan = append(plan, line)
		}
		if err := rows.Err(); err != nil {
			t.Fatalf("%s: %v", src, err)
		}
		_ = rows.Close()
		if explain := strings.Join(plan, "\n"); !strings.Contains(explain, "Name: idx_raw") {
			t.Errorf("%s: không dùng chỉ mục chữ\n%s", src, explain)
		}
	}
}
