package archive_test

import (
	"io/fs"
	"strconv"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/archive"
	"github.com/duongbui234/siem-go/migrations"
)

// TestSchema_MatchesMigrations: có migration ClickHouse mới thì bài này đỏ, để người viết nó xem lại: đổi cột của bảng
// events thì tăng archive.Schema, còn không thì chỉ sửa số ở đây.
func TestSchema_MatchesMigrations(t *testing.T) {
	t.Parallel()
	names, err := fs.Glob(migrations.ClickHouse(), "*.up.sql")
	if err != nil || len(names) == 0 {
		t.Fatalf("liệt kê migration: %v, %d tệp", err, len(names))
	}
	latest, err := strconv.Atoi(strings.SplitN(names[len(names)-1], "_", 2)[0])
	if err != nil {
		t.Fatal(err)
	}
	// Migration 9 thêm cột GeoIP vào events (LLD 11d), nên tệp lưu từ đây có thêm các cột đó và archive.Schema là 9. Tệp
	// cũ nạp vào lược đồ mới thì cột thiếu lấy mặc định (LLD 05 mục 3.16). Migration 8 chỉ cấp quyền, không đổi cột nào, và
	// migration 10 chỉ thêm bảng lookup_rows, không vào bản lưu: PostgreSQL giữ bản gốc của bảng tra. Migration 11 chỉ
	// cấp quyền xoá trên lookup_rows. Migration 12 thêm cột file_sha256 vào events (ADR-0061) và bảng first_seen, nên
	// archive.Schema là 12; first_seen không vào bản lưu, việc first-seen gom lại nó từ events.
	if latest != 12 || archive.Schema != 12 {
		t.Errorf("migration mới nhất là %d, archive.Schema là %d; bài này biết tới 12 và 12", latest, archive.Schema)
	}
}

// TestProblems: các mốc 2 giờ và 24 giờ, và câu nói phải làm gì khi có dải vướng.
func TestProblems(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	held := []archive.Held{{Partition: 3, From: 10, To: 20, Missing: 2}}
	for _, tt := range []struct {
		name   string
		rep    archive.Report
		off    time.Duration // máy tắt bao lâu trong lúc trễ
		want   int
		urgent bool
		text   string
	}{
		{name: "chưa có gì để xuất", rep: archive.Report{}},
		{name: "chưa lần nào xuất hết, vướng 1 giờ", rep: archive.Report{StuckSince: now.Add(-time.Hour), Held: held}},
		{name: "chưa lần nào xuất hết, vướng một ngày", rep: archive.Report{StuckSince: now.Add(-24 * time.Hour), Held: held}, want: 1, urgent: true, text: "chưa xuất hết được lần nào"},
		{name: "trễ 119 phút", rep: archive.Report{ExportedTo: now.Add(-119 * time.Minute), Held: held}},
		{name: "trễ 2 giờ", rep: archive.Report{ExportedTo: now.Add(-2 * time.Hour)}, want: 1, text: "trễ 2h0m0s"},
		{name: "đầy 89%", rep: archive.Report{ExportedTo: now, Stored: 899, MaxBytes: 1000}},
		{name: "đầy 90%", rep: archive.Report{ExportedTo: now, Stored: 900e6, MaxBytes: 1000e6}, want: 1, text: "đã dùng 900 trên 1000 MB"},
		{name: "không đặt trần", rep: archive.Report{ExportedTo: now, Stored: 900}},
		{name: "chạm trần thì chỉ báo điều đó, dù đã trễ một ngày", rep: archive.Report{ExportedTo: now.Add(-24 * time.Hour), Stored: 990e6, MaxBytes: 1000e6, Full: true}, want: 1, urgent: true, text: "ngừng gửi"},
		{name: "xuất hai giờ một lượt, trễ 209 phút", rep: archive.Report{ExportedTo: now.Add(-209 * time.Minute), Every: 2 * time.Hour}},
		{name: "xuất hai giờ một lượt, trễ 210 phút", rep: archive.Report{ExportedTo: now.Add(-210 * time.Minute), Every: 2 * time.Hour}, want: 1, text: "trễ 3h30m0s"},
		{name: "tắt máy qua đêm", rep: archive.Report{ExportedTo: now.Add(-9 * time.Hour)}, off: 8 * time.Hour},
		{name: "tắt máy qua đêm, rồi vướng cả buổi", rep: archive.Report{ExportedTo: now.Add(-11 * time.Hour)}, off: 8 * time.Hour, want: 1, text: "trễ 11h0m0s"},
		{name: "trễ 24 giờ", rep: archive.Report{ExportedTo: now.Add(-24 * time.Hour), Held: held}, want: 1, urgent: true, text: "-partition 3 -from 10 -to 20"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := archive.Problems(tt.rep, now, now.Sub(tt.rep.BehindSince())-tt.off)
			if len(got) != tt.want {
				t.Fatalf("%d sự cố, muốn %d: %+v", len(got), tt.want, got)
			}
			if tt.want == 1 && (got[0].Urgent != tt.urgent || !strings.Contains(got[0].Text, tt.text)) {
				t.Errorf("sự cố %+v, muốn urgent=%v và có %q", got[0], tt.urgent, tt.text)
			}
			key := "archive-late"
			if tt.rep.MaxBytes > 0 {
				key = map[bool]string{false: "archive-nearly-full", true: "archive-full"}[tt.rep.Full]
			}
			if tt.want == 1 && got[0].Key != key {
				t.Errorf("khoá %q, muốn %q", got[0].Key, key)
			}
		})
	}
}

// TestNew_Recipients: nhận khoá công khai cả hai loại; khoá riêng, khoá hỏng hay hai khoá thì từ chối mà không chép lại.
func TestNew_Recipients(t *testing.T) {
	t.Parallel()
	pq, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	const classic = "age10wqf89jg9twrddxkjzkkq5ckq7p0k605sd32x5w7y3cn8qwdte7q54lzjj" // khoá công khai của lab
	for _, tt := range []struct {
		name, recipient string
		ok              bool
	}{
		{"X25519", classic, true},
		{"hậu lượng tử", pq.Recipient().String(), true},
		{"khoá riêng", pq.String(), false},
		{"thiếu một ký tự", classic[:len(classic)-1], false},
		{"hai khoá", classic + "\n" + classic, false},
		{"trống", "", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := archive.New(archive.Config{Recipient: tt.recipient, StateDir: t.TempDir()}, prometheus.NewRegistry())
			if (err == nil) != tt.ok {
				t.Fatalf("New = %v, muốn nhận: %v", err, tt.ok)
			}
			if err != nil && tt.recipient != "" && strings.Contains(err.Error(), tt.recipient) {
				t.Errorf("lỗi chép lại khoá: %v", err)
			}
		})
	}
}

// TestParseName: đọc lại đúng tên mà fileKey đặt, cả tệp lẫn bản kê; tên lạ thì từ chối thay vì đọc bừa.
func TestParseName(t *testing.T) {
	t.Parallel()
	want := archive.Name{Day: time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC), Partition: 3, Topic: "0b9d6c1e", From: 18380000, To: 18450000}
	for _, suffix := range []string{".parquet.age", ".json"} {
		if got, ok := archive.ParseName("events/dt=2026-12-23/p=3/0b9d6c1e-18380000-18450000" + suffix); !ok || got != want {
			t.Errorf("đọc tên %s: %+v, %v", suffix, got, ok)
		}
	}
	for _, bad := range []string{
		"", "events/", "events/dt=2026-13-01/p=3/0b9d6c1e-1-2.json", "events/dt=2026-12-23/p=99999999999/0b9d6c1e-1-2.json",
		"events/dt=2026-12-23/p=3/0b9d6c1e-1-99999999999999999999.json", "x/events/dt=2026-12-23/p=3/0b9d6c1e-1-2.json", "events/dt=2026-12-23/p=3/0b9d6c1e-1-2.json.bak",
	} {
		if got, ok := archive.ParseName(bad); ok {
			t.Errorf("nhận tên %q là %+v", bad, got)
		}
	}
}
