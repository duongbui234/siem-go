//go:build integration

package lookup_test

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/duongbui234/siem-go/content"
	"github.com/duongbui234/siem-go/internal/lookup"
	"github.com/duongbui234/siem-go/internal/lookup/lookuptest"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// Seam: Store trên PostgreSQL thật của lab, mỗi bài một database riêng đã migrate (LLD 12 mục 3.10).

// connect mở một kết nối tới dsn và đóng nó khi bài xong.
func connect(t *testing.T, dsn logging.Secret) *pgx.Conn {
	t.Helper()
	c, err := pgx.Connect(t.Context(), dsn.Reveal())
	if err != nil {
		t.Fatalf("kết nối: %v", err)
	}
	t.Cleanup(func() { _ = c.Close(context.Background()) })
	return c
}

// newStore trả Store trên conn với ba bảng đi kèm thật.
func newStore(t *testing.T, conn *pgx.Conn) *lookup.Store {
	t.Helper()
	definitions, err := lookup.Shipped(content.Lookups)
	if err != nil {
		t.Fatal(err)
	}
	return lookup.NewStore(conn, definitions)
}

// load đọc csv thành một bản của bảng name.
func load(t *testing.T, name string, kind lookup.Kind, csv string) *lookup.Table {
	t.Helper()
	table, err := lookup.ReadCSV(strings.NewReader(csv), name, kind)
	if err != nil {
		t.Fatal(err)
	}
	return table
}

// scalar chạy một câu trả một số.
func scalar(t *testing.T, conn *pgx.Conn, sql string, args ...any) int64 {
	t.Helper()
	var v int64
	if err := conn.QueryRow(t.Context(), sql, args...).Scan(&v); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	return v
}

// TestStore_Publish: bảng đi kèm liệt kê được khi còn trống; mỗi lần nạp là một bản mới ở trạng thái chờ, tăng số phiên
// bản cấu hình đúng một và chưa đổi bản đang chạy; nạp bị từ chối không đổi gì; bản chờ cũ hơn bị loại; bản đã lên
// "ready" đọc lại tra ra đúng; bản bị thay quá một giờ được dọn.
func TestStore_Publish(t *testing.T) {
	t.Parallel()
	admin := testkit.MigratedPostgres(t)
	testkit.InstallPostgres(t, admin)
	conn := connect(t, admin)
	store := newStore(t, conn)
	ctx := t.Context()
	config := func() int64 {
		return scalar(t, conn, "SELECT version FROM siem.config_versions WHERE kind = 'lookups'")
	}
	before := config()

	tables, err := store.List(ctx)
	if err != nil || len(tables) != 4 || tables[0].Name != "dia_chi_mien" || tables[0].Version != 0 || !tables[0].Shipped {
		t.Fatalf("List khi chưa nạp: %+v, %v", tables, err)
	}
	if _, err := store.Load(ctx, "dia_chi_mien"); !errors.Is(err, lookup.ErrUnknown) {
		t.Errorf("Load bảng trống: %v", err)
	}

	first, err := store.Publish(ctx, load(t, "ip_rieng", lookup.KindIP, "ip,nguon,ngay\n10.0.0.0/8,tay,hôm nay\n"))
	if err != nil || first.Version != 1 || first.Rows != 1 || first.Shipped || first.UpdatedAt.IsZero() || len(first.Removed) != 0 {
		t.Fatalf("Publish lần đầu: %+v, %v", first, err)
	}
	second, err := store.Publish(ctx, load(t, "ip_rieng", lookup.KindIP, "ip,nguon\n10.0.0.0/8,tay\n192.0.2.1,tay\n"))
	if err != nil || second.Version != 2 || !slices.Equal(second.Removed, []string{"ngay"}) {
		t.Fatalf("Publish lần hai: %+v, %v", second, err)
	}
	for _, tt := range []struct {
		name  string
		table *lookup.Table
		want  error
	}{
		{"y hệt bản đang chạy", load(t, "ip_rieng", lookup.KindIP, "ip,nguon\n192.0.2.1/32,tay\n10.0.0.0/8,tay\n"), lookup.ErrUnchanged},
		{"khác loại khoá", load(t, "ip_rieng", lookup.KindText, "ip\nx\n"), lookup.ErrShape},
		{"bảng đi kèm sai loại", load(t, "dia_chi_mien", lookup.KindText, "dia_chi\nx\n"), lookup.ErrShape},
		{"bảng đi kèm sai cột khoá", load(t, "dia_chi_mien", lookup.KindIP, "ip\n10.0.0.1\n"), lookup.ErrShape},
	} {
		if _, err := store.Publish(ctx, tt.table); !errors.Is(err, tt.want) {
			t.Errorf("%s: lỗi %v, muốn %v", tt.name, err, tt.want)
		}
	}
	if got := config() - before; got != 2 {
		t.Errorf("số phiên bản cấu hình tăng %d, muốn 2: chỉ hai lần nạp được", got)
	}

	// Chưa ai chép bản xuống kho: bảng chưa có bản đang chạy, bản 2 đang chờ, bản 1 đã bị loại.
	tables, err = store.List(ctx)
	if err != nil || len(tables) != 5 || tables[1].Name != "ip_rieng" || tables[1].Version != 0 || tables[1].Pending != 2 {
		t.Fatalf("List khi bản còn chờ: %+v, %v", tables, err)
	}
	if _, err := store.Load(ctx, "ip_rieng"); !errors.Is(err, lookup.ErrUnknown) {
		t.Errorf("Load khi bản còn chờ: %v, muốn ErrUnknown", err)
	}
	if state, err := store.State(ctx, "ip_rieng", 1); err != nil || state != "rejected" {
		t.Errorf("bản 1 = %q, %v; muốn rejected vì có bản mới hơn", state, err)
	}
	lookuptest.Promote(t, conn)
	table, err := store.Load(ctx, "ip_rieng")
	if err != nil {
		t.Fatal(err)
	}
	if hit(table, "192.0.2.1") != "tay" || hit(table, "192.0.2.2") != "-" || table.Len() != 2 {
		t.Errorf("bản đọc lại có %d dòng", table.Len())
	}

	// Bản 1 bị thay đã hai giờ: lần nạp thứ ba dọn nó, giữ bản 2 đang chạy.
	if _, err := conn.Exec(ctx, "UPDATE siem.lookup_versions SET superseded_at = now() - interval '2 hours' "+
		"WHERE superseded_at IS NOT NULL"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Publish(ctx, load(t, "ip_rieng", lookup.KindIP, "ip\n192.0.2.9\n")); err != nil {
		t.Fatal(err)
	}
	if got := scalar(t, conn, "SELECT string_agg(version::text, '' ORDER BY version)::bigint FROM siem.lookup_versions"); got != 23 {
		t.Errorf("còn các bản %d, muốn 2 và 3", got)
	}
	lookuptest.Promote(t, conn)

	tables, err = store.List(ctx)
	if err != nil || len(tables) != 5 || tables[1].Version != 3 || tables[1].Rows != 1 || tables[1].Pending != 0 {
		t.Errorf("List sau khi bản 3 lên ready: %+v, %v", tables, err)
	}
	// Đưa lại một bản đã cũ lên không được: bản đang chạy chỉ tiến.
	if ready, err := store.Ready(ctx, "ip_rieng", 2); err != nil || ready {
		t.Errorf("Ready(bản 2) = %v, %v; muốn false", ready, err)
	}
	if got := scalar(t, conn, "SELECT version FROM siem.lookups WHERE name = 'ip_rieng'"); got != 3 {
		t.Errorf("bản đang chạy = %d, muốn vẫn 3", got)
	}
}

// TestStore_Ceiling_INV10: đủ 50 bảng (kể cả bảng đi kèm chưa nạp) thì không tạo thêm được, nhưng bảng đi kèm và bảng
// đã có vẫn nạp được.
func TestStore_Ceiling_INV10(t *testing.T) {
	t.Parallel()
	conn := connect(t, testkit.MigratedPostgres(t))
	store := newStore(t, conn)
	ctx := t.Context()
	for i := range lookup.MaxTables - 4 {
		if _, err := conn.Exec(ctx, "INSERT INTO siem.lookups (name, kind) VALUES ($1, 'text')", "t"+strconv.Itoa(i)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.Publish(ctx, load(t, "thua", lookup.KindText, "k\nx\n")); !errors.Is(err, lookup.ErrTooMany) {
		t.Errorf("tạo bảng thứ 51: %v, muốn ErrTooMany", err)
	}
	if _, err := store.Publish(ctx, load(t, "t0", lookup.KindText, "k\nx\n")); err != nil {
		t.Errorf("nạp bảng đã có: %v", err)
	}
	if _, err := store.Publish(ctx, load(t, "dia_chi_mien", lookup.KindIP, "dia_chi\n10.0.0.1\n")); err != nil {
		t.Errorf("nạp bảng đi kèm: %v", err)
	}
}

// TestStore_ServiceRolesReadOnly_T13: tài khoản của tiến trình đang chạy (siem_app) và của api đọc được bảng tra nhưng
// không đổi được: chiếm được chúng cũng không thêm được địa chỉ vào danh sách miễn. Việc duy nhất siem_app làm được là
// đưa một bản quản trị đã nạp lên "ready"; siem_api không gọi được cả hàm đó.
func TestStore_ServiceRolesReadOnly_T13(t *testing.T) {
	t.Parallel()
	admin := testkit.MigratedPostgres(t)
	testkit.InstallPostgres(t, admin)
	if _, err := newStore(t, connect(t, admin)).Publish(t.Context(),
		load(t, "dia_chi_mien", lookup.KindIP, "dia_chi\n10.0.0.1\n")); err != nil {
		t.Fatal(err)
	}
	lookuptest.Promote(t, connect(t, testkit.PostgresDSNAs(t, admin, "siem_app", testkit.PostgresServicePassword)))
	for _, role := range []string{"siem_app", "siem_api"} {
		conn := connect(t, testkit.PostgresDSNAs(t, admin, role, testkit.PostgresServicePassword))
		ready, err := newStore(t, conn).Ready(t.Context(), "dia_chi_mien", 1)
		var denied *pgconn.PgError
		switch {
		case role == "siem_app" && (err != nil || ready):
			t.Errorf("siem_app gọi lookup_ready cho bản đã ready = %v, %v; muốn false", ready, err)
		case role == "siem_api" && (!errors.As(err, &denied) || denied.Code != "42501"):
			t.Errorf("siem_api gọi lookup_ready: %v, muốn SQLSTATE 42501", err)
		}
		if table, err := newStore(t, conn).Load(t.Context(), "dia_chi_mien"); err != nil || table.Len() != 1 {
			t.Errorf("%s đọc bảng tra: %v", role, err)
		}
		for _, stmt := range []string{
			"INSERT INTO siem.lookups (name, kind) VALUES ('evil', 'ip')",
			"UPDATE siem.lookups SET version = 1",
			"DELETE FROM siem.lookups",
			"INSERT INTO siem.lookup_versions (name, version, state, rows, columns, sha256, body) " +
				"VALUES ('dia_chi_mien', 2, 'ready', 0, '{a}', decode(repeat('00', 32), 'hex'), 'x')",
			"UPDATE siem.lookup_versions SET body = 'x'",
			"DELETE FROM siem.lookup_versions",
		} {
			_, err := conn.Exec(t.Context(), stmt)
			var pgErr *pgconn.PgError
			if !errors.As(err, &pgErr) || pgErr.Code != "42501" { // insufficient_privilege
				t.Errorf("%s: %s: lỗi %v, muốn SQLSTATE 42501", role, stmt, err)
			}
		}
	}
}
