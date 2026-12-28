//go:build integration

package audit_test

import (
	"cmp"
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// Seam: audit.Do, audit.List và audit.Verify trên PostgreSQL thật của lab, ghi bằng đúng role siem_api
// (LLD 07 mục 3.6). Mỗi bài có database riêng.

// roleDSN đổi DSN quản trị thành DSN của một role dịch vụ trên cùng database.
func roleDSN(t *testing.T, admin logging.Secret, role string) logging.Secret {
	t.Helper()
	return testkit.PostgresDSNAs(t, admin, role, testkit.PostgresServicePassword)
}

// openPool mở một pool tới dsn và đóng nó khi test xong.
func openPool(t *testing.T, dsn logging.Secret) *pgxpool.Pool {
	t.Helper()
	pool, err := pgdb.Open(t.Context(), dsn)
	if err != nil {
		t.Fatalf("mở pool: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// append ghi một dòng qua audit.Do, không đổi dữ liệu nào khác.
func appendRow(ctx context.Context, db pgdb.Beginner, e audit.Entry) error {
	return audit.Do(ctx, db, func(pgx.Tx) (audit.Entry, error) { return e, nil })
}

// entry trả một dòng hợp lệ mang đối tượng object.
func entry(object string) audit.Entry {
	return audit.Entry{
		Actor: "truc-1", Action: "alert.close", Object: object, Result: audit.OK,
		ClientIP: netip.MustParseAddr("203.0.113.9"), RequestID: "r-1", Detail: map[string]string{"verdict": "benign"},
	}
}

// verify chạy audit.Verify và dừng bài nếu không đọc được bảng.
func verify(t *testing.T, db audit.Querier) audit.Report {
	t.Helper()
	rep, err := audit.Verify(t.Context(), db)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	return rep
}

// appends trả số lần đo mà siem_audit_append_seconds đang giữ.
func appends(t *testing.T) uint64 {
	t.Helper()
	reg := prometheus.NewRegistry()
	reg.MustRegister(audit.Collector())
	families, err := reg.Gather()
	if err != nil || len(families) != 1 || families[0].GetName() != "siem_audit_append_seconds" {
		t.Fatalf("gom metric kiểm toán = %v, %v", families, err)
	}
	return families[0].GetMetric()[0].GetHistogram().GetSampleCount()
}

// TestAudit_AppendTimed: mỗi lần ghi, được hay hỏng, đều vào siem_audit_append_seconds, để người vận hành thấy
// khoá kiểm toán bị giữ lâu. Số đo dùng chung cả tiến trình, nên chỉ đòi nó tăng.
func TestAudit_AppendTimed(t *testing.T) {
	t.Parallel()
	api := openPool(t, roleDSN(t, testkit.MigratedPostgres(t), "siem_api"))
	for _, tt := range []struct {
		name  string
		entry audit.Entry
		fails bool
	}{
		{name: "ghi được", entry: entry("5ce1")},
		{name: "bảng từ chối", entry: audit.Entry{Action: "alert.close", Result: audit.OK}, fails: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			before := appends(t)
			if err := appendRow(t.Context(), api, tt.entry); (err != nil) != tt.fails {
				t.Fatalf("Do = %v", err)
			}
			if after := appends(t); after <= before {
				t.Errorf("số lần đo %d → %d, muốn tăng", before, after)
			}
		})
	}
}

// TestAudit_AppendAndRead: ghi qua Do rồi đọc lại đúng từng trường, chuỗi liền; change trả lỗi hay
// ErrNoChange thì không có dòng nào, và lỗi đi ra đúng như mong.
func TestAudit_AppendAndRead(t *testing.T) {
	t.Parallel()
	api := openPool(t, roleDSN(t, testkit.MigratedPostgres(t), "siem_api"))
	if rep := verify(t, api); rep.Rows != 0 || rep.Broken != 0 {
		t.Fatalf("bảng trống: %+v", rep)
	}
	first := entry("5ce1")
	// Địa chỉ IPv4 bọc trong IPv6 được ghi dạng IPv4, để một máy không hiện thành hai địa chỉ.
	first.ClientIP = netip.MustParseAddr("::ffff:203.0.113.9")
	if err := appendRow(t.Context(), api, first); err != nil {
		t.Fatalf("ghi dòng đầu: %v", err)
	}

	broken := errors.New("hỏng giữa chừng")
	for _, tt := range []struct {
		name string
		err  error
		want error
	}{
		{name: "change hỏng", err: broken, want: broken},
		{name: "không đổi gì", err: audit.ErrNoChange, want: nil},
	} {
		err := audit.Do(t.Context(), api, func(pgx.Tx) (audit.Entry, error) { return audit.Entry{}, tt.err })
		if !errors.Is(err, tt.want) || (tt.want == nil && err != nil) {
			t.Errorf("%s: Do = %v, muốn %v", tt.name, err, tt.want)
		}
	}
	// Dòng không có người làm bị bảng từ chối: quên đặt là lỗi thấy ngay, không phải một dòng vô chủ.
	if err := appendRow(t.Context(), api, audit.Entry{Action: "alert.close", Result: audit.OK}); err == nil {
		t.Error("ghi được dòng không có actor")
	}
	if err := appendRow(t.Context(), api, audit.Entry{Actor: "cli:root", Action: "source.confirm", Result: audit.OK}); err != nil {
		t.Fatalf("ghi dòng thứ hai: %v", err)
	}

	rows, err := audit.List(t.Context(), api, 10)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("List trả %d dòng, muốn 2: %+v", len(rows), rows)
	}
	got := rows[0]
	if got.Seq != 1 || got.Actor != "truc-1" || got.Action != "alert.close" || got.Object != "5ce1" || got.Result != audit.OK ||
		got.ClientIP != "203.0.113.9" || got.RequestID != "r-1" || got.Detail != `{"verdict":"benign"}` {
		t.Errorf("dòng 1 = %+v", got)
	}
	if rows[1].Seq != 2 || rows[1].ClientIP != "" || rows[1].Detail != "{}" {
		t.Errorf("dòng 2 = %+v, muốn seq 2, không địa chỉ, detail {}", rows[1])
	}
	if last, err := audit.List(t.Context(), api, 1); err != nil || len(last) != 1 || last[0].Seq != 2 {
		t.Errorf("List(1) = %+v, %v; muốn dòng mới nhất", last, err)
	}
	if rep := verify(t, api); rep.Rows != 2 || rep.Broken != 0 {
		t.Errorf("Verify = %+v, muốn 2 dòng liền", rep)
	}
}

// rehash là công thức băm viết lại bằng SQL, độc lập với mã Go: nó đóng vai kẻ sửa bảng rồi tính lại mã.
// Nối thêm số thứ tự của dòng cần tính lại.
const rehash = `UPDATE siem.audit_log SET hash = sha256(
    convert_to('siem-audit-v1', 'UTF8') || int8send(seq) || int8send((extract(epoch FROM at) * 1000000)::bigint)
    || int8send(octet_length(actor)) || convert_to(actor, 'UTF8')
    || int8send(octet_length(action)) || convert_to(action, 'UTF8')
    || int8send(octet_length(object)) || convert_to(object, 'UTF8')
    || int8send(octet_length(result)) || convert_to(result, 'UTF8')
    || int8send(octet_length(coalesce(host(client_ip), ''))) || convert_to(coalesce(host(client_ip), ''), 'UTF8')
    || int8send(octet_length(request_id)) || convert_to(request_id, 'UTF8')
    || int8send(octet_length(detail)) || convert_to(detail, 'UTF8')
    || prev_hash) WHERE seq = `

// TestAudit_TamperedRow_T07: quản trị sửa thẳng vào bảng thì Verify chỉ đúng số thứ tự đầu tiên bị gãy.
func TestAudit_TamperedRow_T07(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		tamper []string
		broken int64
	}{
		{name: "sửa chữ của dòng giữa", tamper: []string{`UPDATE siem.audit_log SET detail = '{}' WHERE seq = 3`}, broken: 3},
		{name: "sửa người làm", tamper: []string{`UPDATE siem.audit_log SET actor = 'truc-2' WHERE seq = 3`}, broken: 3},
		{name: "sửa giờ một micro giây", tamper: []string{`UPDATE siem.audit_log SET at = at + interval '1 microsecond' WHERE seq = 3`}, broken: 3},
		{name: "nới địa chỉ thành dải", tamper: []string{`UPDATE siem.audit_log SET client_ip = '203.0.113.9/24' WHERE seq = 3`}, broken: 3},
		// Kẻ cẩn thận tính lại mã của chính dòng họ sửa. Dòng đó tự khớp, nhưng dòng sau còn giữ mã cũ.
		{name: "sửa một dòng rồi tính lại mã của nó", tamper: []string{`UPDATE siem.audit_log SET object = 'z' WHERE seq = 3`, rehash + `3`}, broken: 4},
		{name: "xoá một dòng giữa", tamper: []string{`DELETE FROM siem.audit_log WHERE seq = 3`}, broken: 3},
		{name: "đổi chỗ hai dòng", tamper: []string{
			`UPDATE siem.audit_log SET seq = 100 WHERE seq = 2`,
			`UPDATE siem.audit_log SET seq = 2 WHERE seq = 4`,
			`UPDATE siem.audit_log SET seq = 4 WHERE seq = 100`,
		}, broken: 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			admin := testkit.MigratedPostgres(t)
			api := openPool(t, roleDSN(t, admin, "siem_api"))
			for _, object := range []string{"a", "b", "c", "d", "e"} {
				if err := appendRow(t.Context(), api, entry(object)); err != nil {
					t.Fatalf("ghi %s: %v", object, err)
				}
			}
			if rep := verify(t, api); rep.Rows != 5 || rep.Broken != 0 {
				t.Fatalf("trước khi sửa: %+v", rep)
			}
			root := openPool(t, admin)
			for _, stmt := range tt.tamper {
				if _, err := root.Exec(t.Context(), stmt); err != nil {
					t.Fatalf("%s: %v", stmt, err)
				}
			}
			rep := verify(t, api)
			if rep.Broken != tt.broken || rep.Rows != tt.broken-1 || rep.Reason == "" {
				t.Errorf("Verify = %+v, muốn gãy ở %d sau %d dòng đúng", rep, tt.broken, tt.broken-1)
			}
		})
	}
}

// TestAudit_NoUpdateDelete_T07: hai role dịch vụ không sửa, xoá hay dọn được bảng; jobs còn không thêm được.
func TestAudit_NoUpdateDelete_T07(t *testing.T) {
	t.Parallel()
	admin := testkit.MigratedPostgres(t)
	api := openPool(t, roleDSN(t, admin, "siem_api"))
	if err := appendRow(t.Context(), api, entry("a")); err != nil {
		t.Fatalf("siem_api phải ghi được: %v", err)
	}
	app := openPool(t, roleDSN(t, admin, "siem_app"))
	if _, err := audit.List(t.Context(), app, 1); err != nil {
		t.Errorf("siem_app phải đọc được: %v", err)
	}

	change := []string{
		"UPDATE siem.audit_log SET actor = 'x'",
		"DELETE FROM siem.audit_log",
		"TRUNCATE siem.audit_log",
	}
	insert := "INSERT INTO siem.audit_log (seq, at, actor, action, object, result, request_id, detail, prev_hash, hash) " +
		"VALUES (9, now(), 'x', 'a.b', '', 'ok', '', '{}', decode(repeat('00', 32), 'hex'), decode(repeat('00', 32), 'hex'))"
	for _, tt := range []struct {
		role  string
		pool  *pgxpool.Pool
		stmts []string
	}{
		{role: "siem_api", pool: api, stmts: change},
		{role: "siem_app", pool: app, stmts: append([]string{insert}, change...)},
	} {
		for _, stmt := range tt.stmts {
			_, err := tt.pool.Exec(t.Context(), stmt)
			var pgErr *pgconn.PgError
			if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
				t.Errorf("%s: %q = %v, muốn bị từ chối quyền (42501)", tt.role, stmt, err)
			}
		}
	}
}

// TestAudit_ConcurrentAppend: 50 bên ghi cùng lúc qua hai pool, như hai bản api. Số thứ tự liền, chuỗi liền,
// giờ không lùi.
func TestAudit_ConcurrentAppend(t *testing.T) {
	t.Parallel()
	dsn := roleDSN(t, testkit.MigratedPostgres(t), "siem_api")
	pools := []*pgxpool.Pool{openPool(t, dsn), openPool(t, dsn)}
	const writers = 50

	var wg sync.WaitGroup
	errs := make(chan error, writers)
	for i := range writers {
		wg.Go(func() { errs <- appendRow(t.Context(), pools[i%2], entry("x")) })
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("ghi song song: %v", err)
		}
	}

	if rep := verify(t, pools[0]); rep.Rows != writers || rep.Broken != 0 {
		t.Fatalf("Verify = %+v, muốn %d dòng liền", rep, writers)
	}
	rows, err := audit.List(t.Context(), pools[0], writers)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	for i := 1; i < len(rows); i++ {
		if rows[i].At.Before(rows[i-1].At) {
			t.Errorf("giờ lùi giữa seq %d và %d", rows[i-1].Seq, rows[i].Seq)
		}
	}
}

// TestAudit_FrozenHolder: một bên ghi xong dòng kiểm toán, đang giữ khoá, rồi treo không COMMIT. PostgreSQL cắt
// phiên của nó sau 10 giây, bên đang chờ đi tiếp, và dòng của kẻ treo không còn.
func TestAudit_FrozenHolder(t *testing.T) {
	t.Parallel()
	dsn := roleDSN(t, testkit.MigratedPostgres(t), "siem_api")
	frozen, live := openPool(t, dsn), openPool(t, dsn)

	tx, err := frozen.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
	if err := audit.Append(t.Context(), tx, entry("treo")); err != nil {
		t.Fatalf("kẻ giữ khoá: %v", err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	start := time.Now()
	if err := appendRow(ctx, live, entry("song")); err != nil {
		t.Fatalf("bên chờ không đi tiếp được: %v", err)
	}
	if waited := time.Since(start); waited < 5*time.Second {
		t.Errorf("bên chờ đi ngay sau %s: khoá không giữ tới COMMIT", waited)
	}
	if err := tx.Commit(t.Context()); err == nil {
		t.Error("kẻ bị cắt vẫn COMMIT được")
	}
	rows, err := audit.List(t.Context(), live, 10)
	if err != nil || len(rows) != 1 || rows[0].Object != "song" || rows[0].Seq != 1 {
		t.Errorf("List = %+v, %v; muốn đúng một dòng của bên còn sống", rows, err)
	}
}

// TestAudit_ActorOf: trả người của dòng thành công mới nhất ghi đúng thao tác lên đúng đối tượng; dòng bị từ chối,
// thao tác khác và đối tượng khác không tính; không có dòng nào thì rỗng mà không lỗi. Đọc bằng siem_api, role mà trang
// web dùng.
func TestAudit_ActorOf(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db := openPool(t, roleDSN(t, testkit.MigratedPostgres(t), "siem_api"))
	row := func(actor, action, object string, result audit.Result) {
		t.Helper()
		e := entry(object)
		e.Actor, e.Action, e.Result = actor, action, result
		if err := appendRow(ctx, db, e); err != nil {
			t.Fatal(err)
		}
	}
	row("cu-1", "alert.close", "a1", audit.OK)
	row("moi-2", "alert.close", "a1", audit.OK)
	row("khong-duoc", "alert.close", "a1", audit.Denied)
	row("nguoi-nhan", "alert.ack", "a1", audit.OK)
	row("khac-doi-tuong", "alert.close", "a2", audit.OK)

	reader := audit.NewReader(db)
	for _, tt := range []struct{ action, object, want string }{
		{"alert.close", "a1", "moi-2"},
		{"alert.ack", "a1", "nguoi-nhan"},
		{"alert.close", "khong-co", ""},
	} {
		t.Run(tt.action+" "+tt.object, func(t *testing.T) {
			got, err := reader.ActorOf(ctx, tt.action, tt.object)
			if err != nil || got != tt.want {
				t.Errorf("ActorOf = %q, %v; muốn %q", got, err, tt.want)
			}
		})
	}
}

// TestAudit_SearchAndCheck: trang kiểm toán lọc theo người, việc và khoảng giờ, mới nhất trước, đi tiếp bằng Before;
// kết quả kiểm chuỗi được giữ một lúc rồi mới đọc lại bảng, và chuỗi bị sửa thì báo đúng chỗ.
func TestAudit_SearchAndCheck(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dsn := testkit.MigratedPostgres(t)
	api, admin := openPool(t, roleDSN(t, dsn, "siem_api")), openPool(t, dsn)
	for _, e := range []audit.Entry{
		{Actor: "truc-1", Action: "alert.close", Object: "a", Result: audit.OK},
		{Actor: "qt-1", Action: "user.create", Object: "b", Result: audit.OK},
		{Actor: "truc-1", Action: "alert.ack", Object: "c", Result: audit.OK},
		{Actor: "truc-1", Action: "alert.close", Object: "d", Result: audit.OK},
	} {
		if err := appendRow(ctx, api, e); err != nil {
			t.Fatal(err)
		}
	}
	all, err := audit.List(ctx, api, 10)
	if err != nil {
		t.Fatal(err)
	}
	objects := func(f audit.Filter) string {
		t.Helper()
		f.Limit = cmp.Or(f.Limit, 10)
		rows, err := audit.NewReader(api).Search(ctx, f)
		if err != nil {
			t.Fatal(err)
		}
		var out strings.Builder
		for _, r := range rows {
			out.WriteString(r.Object)
		}
		return out.String()
	}
	for name, tt := range map[string]struct {
		filter audit.Filter
		want   string
	}{
		"không lọc":       {audit.Filter{}, "dcba"},
		"theo người":      {audit.Filter{Actor: "truc-1"}, "dca"},
		"theo việc":       {audit.Filter{Action: "alert.close"}, "da"},
		"cả hai":          {audit.Filter{Actor: "qt-1", Action: "alert.close"}, ""},
		"từ giờ dòng hai": {audit.Filter{From: all[1].At}, "dcb"},
		"trước dòng ba":   {audit.Filter{To: all[2].At}, "ba"},
		"trang kế":        {audit.Filter{Before: all[2].Seq}, "ba"},
		"trần":            {audit.Filter{Limit: 2}, "dc"},
	} {
		if got := objects(tt.filter); got != tt.want {
			t.Errorf("%s = %q, muốn %q", name, got, tt.want)
		}
	}

	held, fresh := audit.NewChecker(api, time.Hour), audit.NewChecker(api, 0)
	check := func(c *audit.Checker) audit.Report {
		t.Helper()
		rep, at, err := c.Check(ctx)
		if err != nil || at.IsZero() {
			t.Fatalf("Check = %v, %v", at, err)
		}
		return rep
	}
	if rep := check(held); rep.Broken != 0 || rep.Rows != 4 {
		t.Fatalf("chuỗi mới: %+v", rep)
	}
	if _, err := admin.Exec(ctx, "UPDATE siem.audit_log SET actor = 'ke-khac' WHERE seq = 2"); err != nil {
		t.Fatal(err)
	}
	if rep := check(held); rep.Broken != 0 {
		t.Errorf("kết quả còn hạn mà đã đọc lại: %+v", rep)
	}
	if rep := check(fresh); rep.Broken != 2 || rep.Rows != 1 {
		t.Errorf("chuỗi bị sửa: %+v, muốn gãy ở dòng 2", rep)
	}
}
