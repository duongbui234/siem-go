//go:build integration

package alert_test

import (
	"errors"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/google/go-cmp/cmp"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/contract"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// Seam: alert.Store trên PostgreSQL thật của lab, bằng đúng role siem_app (LLD 04 mục 3.4, 9).
// Mỗi bài một database riêng đã migrate.

// window là đầu cửa sổ của mọi lần phát trong các bài.
var window = time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)

// openStore dựng database đã migrate và trả Store dùng pool của siem_app, cùng DSN quản trị cho
// những bài phải dựng trạng thái mà Store không tạo được. Nhận và đóng cảnh báo không phải việc của siem_app: dùng
// triageStore.
func openStore(t *testing.T) (*alert.Store, *pgxpool.Pool, logging.Secret) {
	t.Helper()
	admin := testkit.MigratedPostgres(t)
	pool, err := pgdb.Open(t.Context(), testkit.PostgresDSNAs(t, admin, "siem_app", testkit.PostgresServicePassword))
	if err != nil {
		t.Fatalf("mở pool bằng siem_app: %v", err)
	}
	t.Cleanup(pool.Close)
	return alert.NewStore(pool), pool, admin
}

// triageStore trả Store trên pool của siem_api, role của target api: đó là bên duy nhất nhận và đóng cảnh báo trong bản
// cài. admin là DSN quản trị từ openStore.
func triageStore(t *testing.T, admin logging.Secret) *alert.Store {
	t.Helper()
	pool, err := pgdb.Open(t.Context(), testkit.PostgresDSNAs(t, admin, "siem_api", testkit.PostgresServicePassword))
	if err != nil {
		t.Fatalf("mở pool bằng siem_api: %v", err)
	}
	t.Cleanup(pool.Close)
	return alert.NewStore(pool)
}

// firing trả một lần phát của luật dò mật khẩu trong cửa sổ window: n sự kiện của địa chỉ
// 45.9.1.2 từ các nguồn sources.
func firing(n int64, sources ...string) alert.Firing {
	return alert.Firing{
		RuleID: "do-mat-khau", RuleVersion: 1, RuleName: "Dò mật khẩu SSH", Severity: alert.SeverityHigh,
		RuleQuery:   "class_uid=3002 status_id=2 | stats count() as lan by src_endpoint.ip | where lan >= 10",
		Entity:      []ids.EntityField{{Name: "src_endpoint.ip", Value: "45.9.1.2"}},
		WindowStart: window, WindowEnd: window.Add(5 * time.Minute),
		EventCount:     n,
		FirstEventTime: window.Add(time.Minute), LastEventTime: window.Add(80 * time.Second),
		SourceIDs: sources,
	}
}

// record ghi f và dừng bài khi lỗi.
func record(t *testing.T, s *alert.Store, f alert.Firing) (ids.AlertID, alert.Outcome) {
	t.Helper()
	id, outcome, err := s.Record(t.Context(), testkit.InstallID, f)
	if err != nil {
		t.Fatalf("Record: %v", err)
	}
	return id, outcome
}

// list trả mọi cảnh báo, mới tạo trước.
func list(t *testing.T, s *alert.Store) []alert.Alert {
	t.Helper()
	alerts, err := s.List(t.Context(), all, "", alert.Position{}, 100)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	return alerts
}

// only trả cảnh báo duy nhất trong kho.
func only(t *testing.T, s *alert.Store) alert.Alert {
	t.Helper()
	alerts := list(t, s)
	if len(alerts) != 1 {
		t.Fatalf("kho có %d cảnh báo, muốn 1", len(alerts))
	}
	return alerts[0]
}

// TestAlert_CountOnlyGrows_INV05: chạy lại cùng cửa sổ không tạo cảnh báo thứ hai, và số đếm chỉ
// tăng. Đúng bốn lần ghi trong ví dụ của LLD 04 mục 3.4.
func TestAlert_CountOnlyGrows_INV05(t *testing.T) {
	t.Parallel()
	s, _, _ := openStore(t)
	var outcomes []alert.Outcome
	var counts []int64
	for _, f := range []alert.Firing{firing(12, "bastion"), firing(31, "bastion"), firing(31, "bastion"), firing(20, "web01")} {
		_, outcome := record(t, s, f)
		outcomes = append(outcomes, outcome)
		counts = append(counts, only(t, s).EventCount)
	}
	if diff := cmp.Diff([]alert.Outcome{alert.Created, alert.Updated, alert.Unchanged, alert.Updated}, outcomes); diff != "" {
		t.Errorf("kết quả từng lần ghi (-muốn +nhận):\n%s", diff)
	}
	if diff := cmp.Diff([]int64{12, 31, 31, 31}, counts); diff != "" {
		t.Errorf("số đếm sau từng lần ghi (-muốn +nhận):\n%s", diff)
	}

	got := only(t, s)
	got.CreatedAt, got.UpdatedAt = time.Time{}, time.Time{}
	want := alert.Alert{
		ID:     ids.NewAlertID(testkit.InstallID, "do-mat-khau", firing(0).Entity, window).String(),
		RuleID: "do-mat-khau", RuleVersion: 1, RuleName: "Dò mật khẩu SSH", Severity: alert.SeverityHigh,
		RuleQuery:   firing(0).RuleQuery,
		Entity:      firing(0).Entity,
		WindowStart: window, WindowEnd: window.Add(5 * time.Minute),
		EventCount:     31,
		FirstEventTime: window.Add(time.Minute), LastEventTime: window.Add(80 * time.Second),
		SourceIDs: []string{"bastion", "web01"},
		Status:    alert.StatusNew,
		RunKind:   alert.RunLive,
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("cảnh báo (-muốn +nhận):\n%s", diff)
	}
}

// TestReason_NamesTheRuleVersion: sửa ngưỡng sau khi cảnh báo đã có, rồi jobs chạy lại đúng cửa sổ đó bằng bản mới:
// câu "vì sao" vẫn nói bản và ngưỡng đã làm nó kêu, không phải ngưỡng đang chạy.
func TestReason_NamesTheRuleVersion(t *testing.T) {
	t.Parallel()
	s, _, _ := openStore(t)
	record(t, s, firing(12, "bastion"))
	edited := firing(31, "bastion")
	edited.RuleVersion, edited.RuleQuery = 2, strings.Replace(edited.RuleQuery, "lan >= 10", "lan >= 30", 1)
	if _, outcome := record(t, s, edited); outcome != alert.Updated {
		t.Fatalf("lần chạy bằng bản mới = %v, muốn cập nhật số đếm", outcome)
	}
	got := only(t, s)
	reason := got.Reason()
	for _, want := range []string{"(bản 1)", "thấy 31 sự kiện", "lan >= 10"} {
		if !strings.Contains(reason, want) {
			t.Errorf("câu vì sao thiếu %q: %s", want, reason)
		}
	}
	if got.RuleVersion != 1 || strings.Contains(reason, "lan >= 30") {
		t.Errorf("cảnh báo mang bản %d, câu: %s; muốn giữ bản lúc nó kêu", got.RuleVersion, reason)
	}
}

// TestAlert_SourcesUnion: nguồn của các lần chạy được hợp lại, không lặp, xếp thứ tự; khoảng thời
// gian của sự kiện chỉ rộng ra.
func TestAlert_SourcesUnion(t *testing.T) {
	t.Parallel()
	s, _, _ := openStore(t)
	record(t, s, firing(5, "web01", "bastion", "web01"))
	if diff := cmp.Diff([]string{"bastion", "web01"}, only(t, s).SourceIDs); diff != "" {
		t.Errorf("nguồn của lần ghi đầu (-muốn +nhận):\n%s", diff)
	}

	f := firing(3, "db01")
	f.FirstEventTime, f.LastEventTime = window, window.Add(2*time.Minute)
	if _, outcome := record(t, s, f); outcome != alert.Updated {
		t.Errorf("lần ghi có nguồn mới = %v, muốn Updated", outcome)
	}
	got := only(t, s)
	if diff := cmp.Diff([]string{"bastion", "db01", "web01"}, got.SourceIDs); diff != "" {
		t.Errorf("nguồn sau khi hợp (-muốn +nhận):\n%s", diff)
	}
	if got.EventCount != 5 || !got.FirstEventTime.Equal(window) || !got.LastEventTime.Equal(window.Add(2*time.Minute)) {
		t.Errorf("số đếm, đầu, cuối = %d %s %s; muốn 5 %s %s", got.EventCount, got.FirstEventTime, got.LastEventTime,
			window, window.Add(2*time.Minute))
	}
}

// TestAlert_NulInEntity_Nano9_T26: kẻ tấn công đặt NUL hay byte UTF-8 hỏng vào tên đăng nhập thì
// cảnh báo vẫn lưu được (PostgreSQL từ chối hai thứ đó trong cột text), và khoá vẫn tính trên giá
// trị gốc nên hai giá trị gốc khác nhau không gộp thành một cảnh báo.
func TestAlert_NulInEntity_Nano9_T26(t *testing.T) {
	t.Parallel()
	s, _, _ := openStore(t)
	entity := func(user string) []ids.EntityField { return []ids.EntityField{{Name: "user.name", Value: user}} }
	var recorded []ids.AlertID
	for _, user := range []string{"root\x00", "root\xff"} {
		f := firing(12, "bastion")
		f.Entity = entity(user)
		id, outcome := record(t, s, f)
		if outcome != alert.Created {
			t.Errorf("ghi %q = %v, muốn Created", user, outcome)
		}
		if want := ids.NewAlertID(testkit.InstallID, f.RuleID, entity(user), window); id != want {
			t.Errorf("mã của %q = %s, muốn %s (tính trên giá trị gốc)", user, id, want)
		}
		recorded = append(recorded, id)
	}
	if recorded[0] == recorded[1] {
		t.Error("hai tên khác nhau cho cùng một cảnh báo")
	}
	alerts := list(t, s)
	if len(alerts) != 2 {
		t.Fatalf("kho có %d cảnh báo, muốn 2", len(alerts))
	}
	for _, a := range alerts {
		if diff := cmp.Diff(entity("root\uFFFD"), a.Entity); diff != "" || a.EntityTruncated {
			t.Errorf("thực thể lưu = %q, cắt %t; muốn root\uFFFD, không cắt", a.Entity, a.EntityTruncated)
		}
	}
}

// TestAlert_LongEntity: giá trị dài hơn 1.024 byte bị cắt đúng ranh giới ký tự và có cờ; hai giá
// trị chỉ khác phần bị cắt vẫn là hai cảnh báo.
func TestAlert_LongEntity(t *testing.T) {
	t.Parallel()
	s, _, _ := openStore(t)
	// "é" chiếm byte 1.023 và 1.024 (đếm từ 0): cắt ở 1.024 byte sẽ xẻ đôi nó.
	prefix := strings.Repeat("a", 1023) + "é"
	for _, tail := range []string{"1", "2"} {
		f := firing(12, "bastion")
		f.Entity = []ids.EntityField{{Name: "user.name", Value: prefix + tail}, {Name: "src_endpoint.ip", Value: "45.9.1.2"}}
		if _, outcome := record(t, s, f); outcome != alert.Created {
			t.Errorf("đuôi %s = %v, muốn Created", tail, outcome)
		}
	}
	alerts := list(t, s)
	if len(alerts) != 2 {
		t.Fatalf("kho có %d cảnh báo, muốn 2", len(alerts))
	}
	for _, a := range alerts {
		long, ip := a.Entity[0], a.Entity[1]
		if long.Value != strings.Repeat("a", 1023) || !utf8.ValidString(long.Value) || !a.EntityTruncated {
			t.Errorf("giá trị lưu dài %d byte, cờ cắt %t; muốn 1023 byte chữ a, có cờ", len(long.Value), a.EntityTruncated)
		}
		if ip.Value != "45.9.1.2" || long.Name != "user.name" || ip.Name != "src_endpoint.ip" {
			t.Errorf("thực thể = %v, muốn giữ thứ tự luật khai", a.Entity)
		}
	}
}

// TestList_StatusAndPosition: danh sách mới tạo trước, lọc theo trạng thái, và đi tiếp đúng sau
// vị trí của trang trước.
func TestList_StatusAndPosition(t *testing.T) {
	t.Parallel()
	s, _, admin := openStore(t)
	var made []string
	for _, ip := range []string{"45.9.1.1", "45.9.1.2", "45.9.1.3"} {
		f := firing(12, "bastion")
		f.Entity = []ids.EntityField{{Name: "src_endpoint.ip", Value: ip}}
		id, _ := record(t, s, f)
		made = append(made, id.String())
	}
	// Nhận và đóng thuộc ticket sau; đặt trạng thái bằng tài khoản quản trị.
	conn, err := pgdb.Open(t.Context(), admin)
	if err != nil {
		t.Fatalf("mở pool quản trị: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Exec(t.Context(),
		"UPDATE siem.alerts SET status = 'acknowledged', acknowledged_at = now() WHERE alert_id = $1", made[1]); err != nil {
		t.Fatalf("đặt trạng thái: %v", err)
	}

	pages := func(status alert.Status, limit int) [][]string {
		var out [][]string
		var after alert.Position
		for range 5 {
			alerts, err := s.List(t.Context(), all, status, after, limit)
			if err != nil {
				t.Fatalf("List(%q, %v): %v", status, after, err)
			}
			if len(alerts) == 0 {
				break
			}
			var page []string
			for _, a := range alerts {
				page = append(page, a.ID)
			}
			out = append(out, page)
			last := alerts[len(alerts)-1]
			after = alert.Position{CreatedAt: last.CreatedAt, AlertID: last.ID}
		}
		return out
	}
	tests := []struct {
		status alert.Status
		want   [][]string
	}{
		{"", [][]string{{made[2], made[1]}, {made[0]}}},
		{alert.StatusNew, [][]string{{made[2], made[0]}}},
		{alert.StatusAcknowledged, [][]string{{made[1]}}},
		{alert.StatusClosed, nil},
	}
	for _, tt := range tests {
		if diff := cmp.Diff(tt.want, pages(tt.status, 2)); diff != "" {
			t.Errorf("status %q (-muốn +nhận):\n%s", tt.status, diff)
		}
	}
}

// TestAppRole_CannotDeleteAlerts: tiến trình bị chiếm không xoá được cảnh báo, khoảng hở hay mốc
// của luật, tức không xoá được dấu vết (LLD 04 mục 4).
func TestAppRole_CannotDeleteAlerts(t *testing.T) {
	t.Parallel()
	_, app, _ := openStore(t)
	for _, table := range []string{"alerts", "rule_state", "rule_gaps"} {
		for _, stmt := range []string{"DELETE FROM siem." + table + " WHERE false", "TRUNCATE siem." + table} {
			_, err := app.Exec(t.Context(), stmt)
			var pgErr *pgconn.PgError
			if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
				t.Errorf("siem_app chạy %q: %v, muốn bị từ chối (42501)", stmt, err)
			}
		}
	}
}

// TestAlert_AcknowledgeAndClose: các bước new → acknowledged → closed. Làm lại đúng bước đã làm thì
// trả cảnh báo như cũ; đóng khác kết luận hay ghi chú, hay nhận một cảnh báo đã đóng, là ErrClosed
// và không đổi gì.
func TestAlert_AcknowledgeAndClose(t *testing.T) {
	t.Parallel()
	s, _, admin := openStore(t)
	api := triageStore(t, admin)
	id, _ := record(t, s, firing(12, "bastion"))

	first, changed, err := api.Acknowledge(t.Context(), all, id.String(), "truc-1")
	if err != nil || !changed || first.Status != alert.StatusAcknowledged || first.AcknowledgedAt.IsZero() || !first.ClosedAt.IsZero() {
		t.Fatalf("Acknowledge = %+v, %v", first, err)
	}
	again, changed, err := api.Acknowledge(t.Context(), all, id.String(), "truc-1")
	if err != nil || changed || !again.AcknowledgedAt.Equal(first.AcknowledgedAt) || !again.UpdatedAt.Equal(first.UpdatedAt) {
		t.Errorf("nhận lần hai = %s %s, %v; muốn giữ nguyên %s", again.AcknowledgedAt, again.UpdatedAt, err, first.AcknowledgedAt)
	}

	closed, changed, err := api.CloseAlert(t.Context(), all, id.String(), alert.FalsePositive, "máy quét của mình", nil)
	if err != nil || !changed || closed.Status != alert.StatusClosed || closed.Verdict != alert.FalsePositive ||
		closed.Note != "máy quét của mình" || closed.ClosedAt.IsZero() || !closed.AcknowledgedAt.Equal(first.AcknowledgedAt) {
		t.Fatalf("CloseAlert = %+v, %v", closed, err)
	}
	same, changed, err := api.CloseAlert(t.Context(), all, id.String(), alert.FalsePositive, "máy quét của mình", nil)
	if err != nil || changed || !same.ClosedAt.Equal(closed.ClosedAt) {
		t.Errorf("đóng lại y hệt = %+v, %v; muốn cảnh báo cũ, không lỗi", same, err)
	}
	for _, tt := range []struct {
		verdict alert.Verdict
		note    string
	}{{alert.TruePositive, "máy quét của mình"}, {alert.FalsePositive, "ghi chú khác"}} {
		if _, _, err := api.CloseAlert(t.Context(), all, id.String(), tt.verdict, tt.note, nil); !errors.Is(err, alert.ErrClosed) {
			t.Errorf("đóng lại khác (%s, %q) = %v, muốn ErrClosed", tt.verdict, tt.note, err)
		}
	}
	if _, _, err := api.Acknowledge(t.Context(), all, id.String(), "truc-1"); !errors.Is(err, alert.ErrClosed) {
		t.Errorf("nhận cảnh báo đã đóng = %v, muốn ErrClosed", err)
	}

	// Đóng rồi vẫn đếm tiếp khi dữ liệu tới muộn, và không mở lại.
	if _, outcome := record(t, s, firing(40, "bastion")); outcome != alert.Updated {
		t.Errorf("ghi thêm sau khi đóng = %v, muốn Updated", outcome)
	}
	got, err := s.Get(t.Context(), all, id.String())
	if err != nil || got.Status != alert.StatusClosed || got.EventCount != 40 || got.Verdict != alert.FalsePositive {
		t.Errorf("Get = %+v, %v; muốn đã đóng, 40 sự kiện", got, err)
	}

	missing := strings.Repeat("0", 64)
	for name, err := range map[string]error{
		"Get":         second(s.Get(t.Context(), all, missing)),
		"Acknowledge": third(api.Acknowledge(t.Context(), all, missing, "truc-1")),
		"CloseAlert":  third(api.CloseAlert(t.Context(), all, missing, alert.Benign, "", nil)),
	} {
		if !errors.Is(err, alert.ErrNotFound) {
			t.Errorf("%s một mã không có = %v, muốn ErrNotFound", name, err)
		}
	}
}

// second trả đúng lỗi của một lời gọi hai kết quả.
func second(_ alert.Alert, err error) error { return err }

// third trả đúng lỗi của một lời gọi ba kết quả.
func third(_ alert.Alert, _ bool, err error) error { return err }

// all là phạm vi thấy mọi nguồn, cho các bài không nói về phạm vi.
var all = contract.AllSources()

// TestAlert_CloseConcurrent: hai người đóng cùng một cảnh báo cùng lúc với hai kết luận khác nhau
// thì đúng một người thắng, người kia nhận ErrClosed; kho giữ nguyên kết luận của người thắng.
func TestAlert_CloseConcurrent(t *testing.T) {
	t.Parallel()
	s, _, admin := openStore(t)
	api := triageStore(t, admin)
	verdicts := []alert.Verdict{alert.TruePositive, alert.FalsePositive}
	for round := range 20 {
		f := firing(12, "bastion")
		f.WindowStart, f.WindowEnd = window.Add(time.Duration(round)*time.Hour), window.Add(time.Duration(round)*time.Hour+time.Minute)
		id, _ := record(t, s, f)
		errs := make([]error, len(verdicts))
		var wg sync.WaitGroup
		for i, v := range verdicts {
			wg.Go(func() { _, _, errs[i] = api.CloseAlert(t.Context(), all, id.String(), v, "", nil) })
		}
		wg.Wait()
		got, err := s.Get(t.Context(), all, id.String())
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		for i, v := range verdicts {
			switch {
			case v == got.Verdict && errs[i] != nil:
				t.Errorf("vòng %d: người thắng (%s) nhận lỗi %v", round, v, errs[i])
			case v != got.Verdict && !errors.Is(errs[i], alert.ErrClosed):
				t.Errorf("vòng %d: người thua (%s) nhận %v, muốn ErrClosed", round, v, errs[i])
			}
		}
	}
}

// TestStore_ByEntityValue giữ câu của trang hồ sơ: chỉ cảnh báo có đúng giá trị ở đúng trường, gập hoa thường A–Z như ô
// tìm (không gập chữ ngoài ASCII), trong phạm vi nguồn của người xem, mới tạo trước và có trần.
func TestStore_ByEntityValue(t *testing.T) {
	t.Parallel()
	s, _, admin := openStore(t)
	var made []string
	for i, c := range []struct {
		field, value string
		sources      []string
	}{
		{"user.name", "An", []string{"bastion"}},
		{"device.hostname", "an", []string{"bastion"}}, // cùng giá trị, khác trường
		{"user.name", "an", []string{"bastion", "web"}},
		{"user.name", "anh", []string{"bastion"}},
		{"user.name", "Ân", []string{"bastion"}},
		{"dst_endpoint.ip", "10.0.0.5", []string{"bastion"}},
		{"src_endpoint.ip", "10.0.0.5", []string{"bastion"}},
	} {
		f := firing(12, c.sources...)
		f.Entity = []ids.EntityField{{Name: c.field, Value: c.value}}
		f.WindowStart = window.Add(time.Duration(i) * time.Hour)
		f.WindowEnd = f.WindowStart.Add(time.Minute)
		id, _ := record(t, s, f)
		made = append(made, id.String())
	}
	api := triageStore(t, admin)
	got := func(scope contract.Scope, value string, limit int, fields ...string) []string {
		alerts, err := api.ByEntityValue(t.Context(), scope, fields, value, limit)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, a := range alerts {
			out = append(out, a.ID)
		}
		return out
	}
	onlyBastion := contract.OnlySources([]string{"bastion"})
	for _, c := range []struct {
		name      string
		got, want []string
	}{
		{"gập hoa thường A–Z", got(all, "AN", 10, "user.name"), []string{made[2], made[0]}},
		{"không gập chữ ngoài ASCII", got(all, "ân", 10, "user.name"), nil},
		{"đúng chữ ngoài ASCII", got(all, "ÂN", 10, "user.name"), []string{made[4]}},
		{"hai đầu của địa chỉ", got(all, "10.0.0.5", 10, "src_endpoint.ip", "dst_endpoint.ip"), []string{made[6], made[5]}},
		{"có trần", got(all, "an", 1, "user.name"), []string{made[2]}},
		{"thiếu một nguồn thì không thấy", got(onlyBastion, "an", 10, "user.name"), []string{made[0]}},
		{"ký tự của LIKE là chữ thường", got(all, "a%", 10, "user.name"), nil},
	} {
		if diff := cmp.Diff(c.want, c.got); diff != "" {
			t.Errorf("%s (-muốn +nhận):\n%s", c.name, diff)
		}
	}
}

// TestAlerts_AllSourcesRequired_Nano16: ai chỉ được xem một phần nguồn của một cảnh báo thì không thấy nó ở đâu cả:
// danh sách, chi tiết, theo mã, theo luật, cảnh báo còn mở, nhận, đóng. Người xem mọi nguồn mà không có audit.read thì
// không thấy cảnh báo góp từ nhật ký kiểm toán. Câu SQL phải nói đúng điều contract.Scope.Covers nói.
func TestAlerts_AllSourcesRequired_Nano16(t *testing.T) {
	t.Parallel()
	s, _, admin := openStore(t)
	api := triageStore(t, admin)
	both, _ := record(t, s, firing(12, "bastion", "web"))
	one := firing(12, "bastion")
	one.WindowStart, one.WindowEnd = window.Add(time.Hour), window.Add(time.Hour+time.Minute)
	only, _ := record(t, s, one)
	own := firing(12, contract.AuditSource)
	own.WindowStart, own.WindowEnd = window.Add(2*time.Hour), window.Add(2*time.Hour+time.Minute)
	guessed, _ := record(t, s, own)
	mixed := firing(12, "bastion", contract.AuditSource)
	mixed.WindowStart, mixed.WindowEnd = window.Add(3*time.Hour), window.Add(3*time.Hour+time.Minute)
	tainted, _ := record(t, s, mixed)
	sources := map[string][]string{
		both.String(): {"bastion", "web"}, only.String(): {"bastion"},
		guessed.String(): {contract.AuditSource}, tainted.String(): {"bastion", contract.AuditSource},
	}

	for name, scope := range map[string]contract.Scope{
		"tất cả":        contract.AllSources(),
		"trừ kiểm toán": contract.AllSources().WithoutAudit(),
		"cả hai nguồn":  contract.OnlySources([]string{"web", "bastion", "khac"}),
		"chỉ bastion":   contract.OnlySources([]string{"bastion"}),
		"chỉ web":       contract.OnlySources([]string{"web"}),
		"không nguồn":   contract.OnlySources(nil),
		"giá trị trống": {},
	} {
		t.Run(name, func(t *testing.T) {
			want := map[string]bool{}
			for id, from := range sources {
				want[id] = scope.Covers(from)
			}
			listed := map[string]bool{}
			for _, status := range []alert.Status{"", alert.StatusNew} {
				alerts, err := s.List(t.Context(), scope, status, alert.Position{}, 10)
				if err != nil {
					t.Fatal(err)
				}
				clear(listed)
				for _, a := range alerts {
					listed[a.ID] = true
				}
				for id, visible := range want {
					if listed[id] != visible {
						t.Errorf("danh sách (%q): thấy %s = %v, muốn %v", status, id[:8], listed[id], visible)
					}
				}
			}
			counts, err := s.Counts(t.Context(), scope, 1000)
			if err != nil {
				t.Fatal(err)
			}
			byID, err := s.ByID(t.Context(), scope, slices.Collect(maps.Keys(sources)))
			if err != nil {
				t.Fatal(err)
			}
			open, err := s.OpenOf(t.Context(), scope, one.RuleID)
			if err != nil {
				t.Fatal(err)
			}
			byRule, err := s.ByRule(t.Context(), scope, one.RuleID, time.Now().Add(-time.Hour), 10)
			if err != nil {
				t.Fatal(err)
			}
			visible := 0
			for id, ok := range want {
				_, getErr := s.Get(t.Context(), scope, id)
				if ok {
					visible++
					if getErr != nil {
						t.Errorf("Get %s = %v", id[:8], getErr)
					}
					continue
				}
				if !errors.Is(getErr, alert.ErrNotFound) {
					t.Errorf("Get %s ngoài phạm vi = %v, muốn ErrNotFound", id[:8], getErr)
				}
				if _, _, err := api.Acknowledge(t.Context(), scope, id, "truc-1"); !errors.Is(err, alert.ErrNotFound) {
					t.Errorf("Acknowledge %s ngoài phạm vi = %v, muốn ErrNotFound", id[:8], err)
				}
				if _, _, err := api.CloseAlert(t.Context(), scope, id, alert.Benign, "", nil); !errors.Is(err, alert.ErrNotFound) {
					t.Errorf("CloseAlert %s ngoài phạm vi = %v, muốn ErrNotFound", id[:8], err)
				}
				got, err := s.Get(t.Context(), all, id)
				if err != nil || got.Status != alert.StatusNew {
					t.Errorf("cảnh báo ngoài phạm vi bị đổi: %+v, %v", got, err)
				}
			}
			if len(byID) != visible || len(open) != visible || len(byRule) != visible {
				t.Errorf("ByID trả %d, OpenOf trả %d, ByRule trả %d, muốn %d", len(byID), len(open), len(byRule), visible)
			}
			if counts != (alert.Counts{New: visible}) {
				t.Errorf("số đếm = %+v, muốn %d cảnh báo mới và không gì khác", counts, visible)
			}
		})
	}
}

// TestAlerts_Counts: mỗi trạng thái đếm riêng, và mỗi số dừng ở trần đã đưa vào, nên trang nói "999+" mà không
// phải đếm hết cả bảng.
func TestAlerts_Counts(t *testing.T) {
	t.Parallel()
	s, _, admin := openStore(t)
	api := triageStore(t, admin)
	var recorded []string
	for i := range 6 {
		f := firing(12, "bastion")
		f.WindowStart = window.Add(time.Duration(i) * time.Hour)
		f.WindowEnd = f.WindowStart.Add(time.Minute)
		id, _ := record(t, s, f)
		recorded = append(recorded, id.String())
	}
	// Ba mới, hai đã nhận, một đã đóng.
	for _, id := range recorded[3:5] {
		if _, _, err := api.Acknowledge(t.Context(), all, id, "truc-1"); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := api.CloseAlert(t.Context(), all, recorded[5], alert.Benign, "", nil); err != nil {
		t.Fatal(err)
	}
	for name, tt := range map[string]struct {
		limit int
		want  alert.Counts
	}{
		"dưới trần": {1000, alert.Counts{New: 3, Acknowledged: 2, Closed: 1}},
		"chạm trần": {2, alert.Counts{New: 2, Acknowledged: 2, Closed: 1}},
		"trần là 1": {1, alert.Counts{New: 1, Acknowledged: 1, Closed: 1}},
	} {
		got, err := s.Counts(t.Context(), all, tt.limit)
		if err != nil {
			t.Fatal(err)
		}
		if got != tt.want {
			t.Errorf("%s: %+v, muốn %+v", name, got, tt.want)
		}
	}
}

// TestRoles_AppCannotCloseAlert_T05: tiến trình ghi cảnh báo (role siem_app) không đóng, không mở lại được cảnh báo và
// không sửa được kết luận, dù bị chiếm: nó hết quyền ghi verdict, note, closed_at, còn hai CHECK của bảng chặn việc chỉ
// đổi status. Đưa một cảnh báo "đã nhận" về "mới" thì được, vì việc nền cần thế (ADR-0047).
func TestRoles_AppCannotCloseAlert_T05(t *testing.T) {
	t.Parallel()
	store, app, admin := openStore(t)
	id, _ := record(t, store, firing(10, "may-1"))
	super, err := pgdb.Open(t.Context(), admin)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(super.Close)

	// run chạy một câu bằng pool rồi trả mã lỗi PostgreSQL, rỗng khi chạy được.
	run := func(pool *pgxpool.Pool, sql string) string {
		t.Helper()
		_, err := pool.Exec(t.Context(), sql, id.String())
		if err == nil {
			return ""
		}
		pgErr, ok := errors.AsType[*pgconn.PgError](err)
		if !ok {
			t.Fatalf("%s: %v", sql, err)
		}
		return pgErr.Code
	}
	const denied, checkFailed = "42501", "23514"

	if got := run(super, "UPDATE siem.alerts SET status = 'acknowledged', acknowledged_at = now() WHERE alert_id = $1"); got != "" {
		t.Fatalf("nhận cảnh báo bằng tài khoản quản trị: %s", got)
	}
	if got := run(app, "UPDATE siem.alerts SET status = 'new', acknowledged_at = NULL WHERE alert_id = $1"); got != "" {
		t.Errorf("đưa 'đã nhận' về 'mới' = %s, muốn được", got)
	}
	for _, tt := range []struct{ sql, want string }{
		{"UPDATE siem.alerts SET status = 'closed', verdict = 'benign', closed_at = now() WHERE alert_id = $1", denied},
		{"UPDATE siem.alerts SET status = 'closed' WHERE alert_id = $1", checkFailed},
		{"UPDATE siem.alerts SET verdict = 'benign' WHERE alert_id = $1", denied},
		{"UPDATE siem.alerts SET note = 'x' WHERE alert_id = $1", denied},
		{"UPDATE siem.alerts SET closed_at = now() WHERE alert_id = $1", denied},
		// jobs ghi được dấu "quay về mới", không giả được việc ai đã nhận hay người đóng đã thấy gì (ADR-0047).
		{"UPDATE siem.alerts SET returned_at = now(), returned_sources = '{web}' WHERE alert_id = $1", ""},
		{"UPDATE siem.alerts SET closed_sources = '{web}' WHERE alert_id = $1", denied},
		{"UPDATE siem.alerts SET acknowledged_by = 'truc-1' WHERE alert_id = $1", denied},
	} {
		if got := run(app, tt.sql); got != tt.want {
			t.Errorf("siem_app chạy %q = %q, muốn %q", tt.sql, got, tt.want)
		}
	}
	// Đã đóng rồi thì cũng không mở lại và không sửa kết luận được.
	if got := run(super, "UPDATE siem.alerts SET status = 'closed', verdict = 'true_positive', closed_at = now() WHERE alert_id = $1"); got != "" {
		t.Fatalf("đóng bằng tài khoản quản trị: %s", got)
	}
	for _, tt := range []struct{ sql, want string }{
		{"UPDATE siem.alerts SET status = 'new' WHERE alert_id = $1", checkFailed},
		{"UPDATE siem.alerts SET status = 'new', verdict = NULL, closed_at = NULL WHERE alert_id = $1", denied},
		{"UPDATE siem.alerts SET verdict = 'benign' WHERE alert_id = $1", denied},
	} {
		if got := run(app, tt.sql); got != tt.want {
			t.Errorf("siem_app chạy %q trên cảnh báo đã đóng = %q, muốn %q", tt.sql, got, tt.want)
		}
	}
	// Việc ghi thường ngày của jobs vẫn chạy.
	if _, outcome := record(t, store, firing(12, "may-1")); outcome != alert.Updated {
		t.Errorf("ghi lại cảnh báo = %v, muốn Updated", outcome)
	}
}

// TestStore_ByRule: cảnh báo của một luật từ một mốc trở đi, mới nhất trước, có trần. Phạm vi nguồn do
// TestAlerts_AllSourcesRequired_Nano16 giữ. Bảng xem trước của ngoại lệ đọc bằng câu này, qua role siem_api.
func TestStore_ByRule(t *testing.T) {
	t.Parallel()
	s, _, admin := openStore(t)
	var made []string
	for i, rule := range []string{"do-mat-khau", "luat-khac", "do-mat-khau", "do-mat-khau"} {
		f := firing(12, "bastion")
		f.RuleID = rule
		f.Entity = []ids.EntityField{{Name: "src_endpoint.ip", Value: "45.9.1." + strconv.Itoa(i)}}
		id, _ := record(t, s, f)
		made = append(made, id.String())
	}
	api := triageStore(t, admin)
	got := func(since time.Time, limit int) []string {
		alerts, err := api.ByRule(t.Context(), all, "do-mat-khau", since, limit)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, a := range alerts {
			out = append(out, a.ID)
		}
		return out
	}
	hourAgo := time.Now().Add(-time.Hour)
	if diff := cmp.Diff([]string{made[3], made[2], made[0]}, got(hourAgo, 10)); diff != "" {
		t.Errorf("(-muốn +nhận):\n%s", diff)
	}
	if diff := cmp.Diff([]string{made[3], made[2]}, got(hourAgo, 2)); diff != "" {
		t.Errorf("có trần (-muốn +nhận):\n%s", diff)
	}
	if out := got(time.Now().Add(time.Hour), 10); out != nil {
		t.Errorf("sau mốc = %q", out)
	}
}
