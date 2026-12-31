//go:build integration

package storage_test

import (
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"

	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/storage"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// seenTable mở bảng first_seen của database db bằng tài khoản siem_lookup_writer, đúng tài khoản jobs dùng.
func seenTable(t *testing.T, db string) *storage.SeenTable {
	t.Helper()
	l, err := storage.OpenLookups(chtest.Config(db, "siem_lookup_writer"),
		storage.LookupSource{User: "siem_lookup_source", Password: chtest.Password})
	if err != nil {
		t.Fatalf("OpenLookups: %v", err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l.Seen()
}

// seenRow là một dòng events tối thiểu cho các bài của lần đầu thấy: chỉ những cột việc gom đọc, cùng cột bắt buộc.
type seenRow struct {
	received                       time.Time // zero: bây giờ
	ingested                       time.Time // giờ vào kho; zero: ClickHouse đóng dấu như đường thật
	source, user, src, dst, domain string
	file                           string
}

// insertSeen ghi các dòng vào events bằng tài khoản quản trị. ingest_time do ClickHouse đóng dấu, như đường thật, trừ dòng
// đặt ingested: bài thử chặn theo giờ vào kho cần mốc chọn trước chứ không dựa vào tốc độ ghi.
func insertSeen(t *testing.T, db string, rows ...seenRow) {
	t.Helper()
	values := make([]string, len(rows))
	for i, r := range rows {
		received := "now64(3)"
		if !r.received.IsZero() {
			received = "'" + r.received.UTC().Format("2006-01-02 15:04:05.000") + "'"
		}
		src, dst := r.src, r.dst
		if src == "" {
			src = "::"
		}
		if dst == "" {
			dst = "::"
		}
		source := r.source
		if source == "" {
			source = "web"
		}
		ingested := "now64(3)"
		if !r.ingested.IsZero() {
			ingested = "'" + r.ingested.UTC().Format("2006-01-02 15:04:05.000") + "'"
		}
		id := uuid.New()
		values[i] = "(unhex('" + hex.EncodeToString(id[:]) + "'), '" + source + "', " + received + ", " + received + ", " + ingested +
			", now() + INTERVAL 3 DAY, '" + r.user + "', toIPv6('" + src + "'), toIPv6('" + dst + "'), '" + r.domain + "', '" + r.file + "')"
	}
	testkit.ClickHouseExec(t, "INSERT INTO "+db+".events (event_id, source_id, time, received_at, ingest_time, expires_at, user_name, "+
		"src_ip, dst_ip, dns_query, file_sha256) VALUES "+strings.Join(values, ", "))
}

// seenRows đọc bảng first_seen (bỏ dòng mốc) thành "kind key", đã gộp theo khoá, xếp tăng dần.
func seenRows(t *testing.T, db string) []string {
	t.Helper()
	out := testkit.ClickHouseExec(t, "SELECT kind, key FROM "+db+".first_seen WHERE kind NOT IN ('_since', '_gap') "+
		"GROUP BY kind, key ORDER BY kind, key FORMAT TabSeparated")
	var rows []string
	for line := range strings.Lines(out) {
		rows = append(rows, strings.ReplaceAll(strings.TrimRight(line, "\n"), "\t", " "))
	}
	return rows
}

// TestSeenTable_Keys: bốn loại khoá đúng dạng của LLD 14 mục 3.1 (tên miền viết thường và bỏ dấu chấm cuối, địa chỉ ở
// dạng chữ của cột IPv6, cặp người và địa chỉ), sự kiện thiếu trường không sinh khoá, dữ liệu của chính siem-go bị bỏ
// qua, và số dòng trả về là số dòng đã ghi.
func TestSeenTable_Keys(t *testing.T) {
	t.Parallel()
	db := chtest.Database(t)
	seen := seenTable(t, db)
	now := time.Now().UTC().Truncate(time.Second)
	insertSeen(t, db,
		seenRow{domain: "Evil.Example."},
		seenRow{domain: "evil.example"}, // cùng khoá với dòng trên
		seenRow{dst: "203.0.113.9"},
		seenRow{file: strings.Repeat("ab", 32)},
		seenRow{user: "Root", src: "10.1.1.1"},
		seenRow{user: "root"},                                 // thiếu địa chỉ: không có cặp
		seenRow{src: "10.9.9.9"},                              // thiếu người: không có cặp
		seenRow{},                                             // không có khoá nào
		seenRow{source: "findings", domain: "signal.example"}, // dữ liệu của chính siem-go
		seenRow{source: "audit", user: "an", src: "10.2.2.2"},
	)
	slice := query.SeenSlice{
		Range: query.TimeRange{From: now.Add(-time.Hour), To: now.Add(time.Hour)}, Kinds: query.SeenKinds(), Limit: 100,
	}
	written, err := seen.GatherKeys(t.Context(), slice)
	if err != nil {
		t.Fatalf("GatherKeys: %v", err)
	}
	if err := seen.GatherSince(t.Context(), slice); err != nil {
		t.Fatalf("GatherSince: %v", err)
	}
	want := []string{
		"domain evil.example",
		"dst_ip ::ffff:203.0.113.9",
		"file_hash " + strings.Repeat("ab", 32),
		"user_ip root\x1f::ffff:10.1.1.1",
	}
	if diff := cmp.Diff(want, seenRows(t, db)); diff != "" {
		t.Errorf("khoá (-muốn +nhận):\n%s", diff)
	}
	if written != uint64(len(want)) {
		t.Errorf("số dòng ghi = %d, muốn %d", written, len(want))
	}
	since := testkit.ClickHouseExec(t, "SELECT key FROM "+db+".first_seen WHERE kind = '_since' ORDER BY key FORMAT TabSeparated")
	if since != "domain\ndst_ip\nfile_hash\nuser_ip\n" {
		t.Errorf("_since = %q, muốn đủ bốn loại", since)
	}
}

// TestAccounts_SeenWriterCannotReadRaw: tài khoản gom đọc được đúng tám cột nó cần, không đọc được dòng log gốc, dòng
// lệnh, URL hay OCSF (T-89, T-91): lộ mật khẩu này không lộ log.
func TestAccounts_SeenWriterCannotReadRaw(t *testing.T) {
	t.Parallel()
	db := chtest.Database(t)
	insertSeen(t, db, seenRow{user: "root", src: "10.1.1.1"})
	client, err := chquery.Open(t.Context(), chtest.Config(db, "siem_lookup_writer"))
	if err != nil {
		t.Fatalf("chquery.Open: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	read := func(column string) error {
		rows, err := client.Query(t.Context(), "SELECT "+column+" FROM events LIMIT 1", nil)
		if err != nil {
			return err
		}
		for rows.Next() {
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		return rows.Close()
	}
	for _, column := range []string{"source_id", "received_at", "ingest_time", "user_name", "src_ip", "dst_ip", "dns_query", "file_sha256"} {
		if err := read(column); err != nil {
			t.Errorf("không đọc được cột %s: %v", column, err)
		}
	}
	for _, column := range []string{"raw_data", "ocsf_json", "unmapped_json", "process_cmd_line", "http_url", "device_hostname", "event_id"} {
		if err := read(column); err == nil {
			t.Errorf("đọc được cột %s, mà tài khoản gom không được phép", column)
		}
	}
}

// Không materialized view nào trên đường ghi: bảng lần đầu thấy do jobs gom, nên INSERT của event-sink không làm thêm gì
// (ADR-0061).
func TestSeen_NoMaterializedView(t *testing.T) {
	t.Parallel()
	db := chtest.Database(t)
	views := testkit.ClickHouseExec(t, "SELECT name FROM system.tables WHERE database = '"+db+"' AND engine LIKE '%View' FORMAT TabSeparated")
	if views != "" {
		t.Errorf("database có view: %q", views)
	}
}
