//go:build integration

package source_test

import (
	"context"
	"errors"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/source"
)

// Seam: source.Store trên PostgreSQL thật của lab (LLD 03 mục 3.2, 4.1, 9). Mỗi bài một database
// riêng đã migrate. Hành vi của từng lệnh thử ở siemctl; ở đây thử những gì một lệnh không lộ ra:
// quyền của role tiến trình, giao dịch, và trần khi nhiều lệnh chạy cùng lúc.

// parsers là danh sách parser giả của các bài này: Store chỉ so tên.
var parsers = []string{"sshd"}

// bastion là một nguồn hợp lệ.
var bastion = source.Source{ID: "bastion", Parser: "sshd", Timezone: "UTC"}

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

// count chạy một câu trả đúng một số.
func count(t *testing.T, conn *pgx.Conn, query string) int64 {
	t.Helper()
	var n int64
	if err := conn.QueryRow(t.Context(), query).Scan(&n); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return n
}

const (
	versionQuery = "SELECT version FROM siem.config_versions WHERE kind = 'sources'"
	sourcesQuery = "SELECT count(*) FROM siem.sources"
)

// TestAppRole_CannotIssueToken_T05: role của tiến trình đọc được bốn bảng nguồn nhưng không thêm, sửa
// hay xoá được dòng nào, nên chiếm được tiến trình cũng không tự cấp token, không bỏ thu hồi, không
// đổi được số phiên bản.
func TestAppRole_CannotIssueToken_T05(t *testing.T) {
	t.Parallel()
	admin := testkit.MigratedPostgres(t)
	if err := source.NewStore(connect(t, admin), parsers).CreateSource(t.Context(), bastion); err != nil {
		t.Fatalf("tạo nguồn bằng quản trị: %v", err)
	}
	app := connect(t, testkit.PostgresDSNAs(t, admin, "siem_app", testkit.PostgresServicePassword))

	for _, table := range []string{"storage_classes", "sources", "source_identities", "config_versions"} {
		if _, err := app.Exec(t.Context(), "SELECT * FROM siem."+table); err != nil {
			t.Errorf("siem_app đọc %s: %v", table, err)
		}
	}

	const hash = "decode(repeat('ab', 32), 'hex')"
	for _, stmt := range []string{
		"INSERT INTO siem.storage_classes (class, retention_days) VALUES (1, 7)",
		"UPDATE siem.storage_classes SET retention_days = 7",
		"DELETE FROM siem.storage_classes",
		"INSERT INTO siem.sources (source_id, parser) VALUES ('evil', 'sshd')",
		"UPDATE siem.sources SET parser = 'syslog5424'",
		"DELETE FROM siem.sources",
		"INSERT INTO siem.source_identities (sha256, kind, source_id) VALUES (" + hash + ", 'token', 'bastion')",
		"UPDATE siem.source_identities SET revoked_at = NULL",
		"DELETE FROM siem.source_identities",
		"INSERT INTO siem.config_versions (kind) VALUES ('rules')",
		"UPDATE siem.config_versions SET confirmed = version",
		"DELETE FROM siem.config_versions",
		"TRUNCATE siem.sources CASCADE",
	} {
		_, err := app.Exec(t.Context(), stmt)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "42501" { // insufficient_privilege
			t.Errorf("siem_app: %s: lỗi %v, muốn SQLSTATE 42501", stmt, err)
		}
	}

	// Cả đường đi qua Store cũng dừng ở cùng chỗ.
	err := source.NewStore(app, parsers).CreateSource(t.Context(), source.Source{ID: "evil", Parser: "sshd", Timezone: "UTC"})
	if err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Errorf("Store của siem_app tạo được nguồn hoặc lỗi khác: %v", err)
	}
}

// TestStore_WritesBumpVersionInSameTransaction: mỗi lần ghi được tăng số phiên bản đúng một; lần ghi
// hỏng không tăng; và khi không tăng được số (dòng bị xoá tay) thì dữ liệu cũng không được ghi.
func TestStore_WritesBumpVersionInSameTransaction(t *testing.T) {
	t.Parallel()
	conn := connect(t, testkit.MigratedPostgres(t))
	store := source.NewStore(conn, parsers)
	tz := "Asia/Tokyo"
	steps := []struct {
		name    string
		write   func() error
		wantErr error
		version int64
	}{
		{name: "tạo", write: func() error { return store.CreateSource(t.Context(), bastion) }, version: 1},
		{name: "tạo trùng tên", write: func() error { return store.CreateSource(t.Context(), bastion) }, wantErr: source.ErrExists, version: 1},
		{name: "sửa", write: func() error { return store.UpdateSource(t.Context(), "bastion", source.Change{Timezone: &tz}) }, version: 2},
		{name: "sửa mà không đổi gì", write: func() error { return store.UpdateSource(t.Context(), "bastion", source.Change{Timezone: &tz}) }, wantErr: source.ErrUnchanged, version: 2},
		{name: "sửa nguồn không có", write: func() error { return store.UpdateSource(t.Context(), "mail", source.Change{Timezone: &tz}) }, wantErr: source.ErrUnknownSource, version: 2},
	}
	for _, s := range steps {
		if err := s.write(); !errors.Is(err, s.wantErr) {
			t.Fatalf("%s: lỗi = %v, muốn %v", s.name, err, s.wantErr)
		}
		if got := count(t, conn, versionQuery); got != s.version {
			t.Errorf("%s: số phiên bản = %d, muốn %d", s.name, got, s.version)
		}
	}

	if _, err := conn.Exec(t.Context(), "DELETE FROM siem.config_versions"); err != nil {
		t.Fatal(err)
	}
	err := store.CreateSource(t.Context(), source.Source{ID: "mail", Parser: "sshd", Timezone: "UTC"})
	if err == nil || !strings.Contains(err.Error(), "no row for sources") {
		t.Errorf("thiếu dòng phiên bản: lỗi = %v, muốn nói rõ thiếu dòng", err)
	}
	if got := count(t, conn, sourcesQuery); got != 1 {
		t.Errorf("còn %d nguồn, muốn 1: nguồn được ghi mà số phiên bản không tăng", got)
	}
}

// TestStore_SourceLimitHoldsUnderConcurrency: bảng còn đúng một chỗ và tám lệnh tạo chạy cùng lúc thì
// đúng một lệnh được, bảy lệnh nhận ErrTooMany. Đếm trước khi khoá dòng phiên bản thì nhiều lệnh cùng
// thấy còn chỗ.
func TestStore_SourceLimitHoldsUnderConcurrency(t *testing.T) {
	t.Parallel()
	dsn := testkit.MigratedPostgres(t)
	conn := connect(t, dsn)
	if _, err := conn.Exec(t.Context(),
		"INSERT INTO siem.sources (source_id, parser) SELECT 's' || g, 'sshd' FROM generate_series(1, $1::int) g",
		source.MaxSources-1); err != nil {
		t.Fatalf("lấp bảng: %v", err)
	}
	pool, err := pgdb.Open(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	store := source.NewStore(pool, parsers)

	const writers = 8
	errs := make([]error, writers) // mỗi goroutine ghi đúng ô của nó, nên không cần khoá
	var wg sync.WaitGroup
	for i := range writers {
		wg.Go(func() {
			errs[i] = store.CreateSource(t.Context(), source.Source{ID: "new-" + strconv.Itoa(i), Parser: "sshd", Timezone: "UTC"})
		})
	}
	wg.Wait()

	created := 0
	for _, err := range errs {
		switch {
		case err == nil:
			created++
		case !errors.Is(err, source.ErrTooMany):
			t.Errorf("lỗi = %v, muốn ErrTooMany", err)
		}
	}
	if created != 1 {
		t.Errorf("%d lệnh tạo được, muốn đúng 1", created)
	}
	if got := count(t, conn, sourcesQuery); got != source.MaxSources {
		t.Errorf("bảng có %d nguồn, muốn %d", got, source.MaxSources)
	}
}

// TestStore_ConcurrentEditsBumpVersion: nhiều lệnh ghi đủ loại chạy cùng lúc thì mỗi lệnh được một số
// phiên bản riêng. Mất một số là bản chụp có thể không thấy một thay đổi, ví dụ một lần thu hồi.
func TestStore_ConcurrentEditsBumpVersion(t *testing.T) {
	t.Parallel()
	dsn := testkit.MigratedPostgres(t)
	pool, err := pgdb.Open(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	store := source.NewStore(pool, parsers)
	if err := store.CreateSource(t.Context(), bastion); err != nil {
		t.Fatal(err)
	}
	// Mỗi byte là một đợt: một token có sẵn để thu hồi, và một mã băm riêng cho chứng chỉ sắp thêm.
	rounds := []byte("abcd")
	for _, b := range rounds {
		if err := store.AddIdentity(t.Context(), source.KindToken, [32]byte{b}, "bastion"); err != nil {
			t.Fatal(err)
		}
	}
	conn := connect(t, dsn)
	before := count(t, conn, versionQuery)

	// Mỗi đợt đổi sang một múi giờ khác: sửa thành đúng thứ đang có thì không ghi gì và không tăng số phiên bản.
	zones := []string{"Asia/Tokyo", "Asia/Seoul", "Europe/Paris", "America/Lima"}
	var writes []func() error
	for i, b := range rounds {
		writes = append(writes,
			func() error {
				return store.CreateSource(t.Context(), source.Source{ID: "new-" + strconv.Itoa(i), Parser: "sshd", Timezone: "UTC"})
			},
			func() error {
				return store.UpdateSource(t.Context(), "bastion", source.Change{Timezone: &zones[i]})
			},
			func() error {
				return store.AddIdentity(t.Context(), source.KindCert, [32]byte{0xff, b}, "bastion")
			},
			func() error {
				_, _, err := store.Revoke(t.Context(), source.KindToken, source.ShortID([32]byte{b}))
				return err
			})
	}
	var wg sync.WaitGroup
	for _, write := range writes {
		wg.Go(func() {
			if err := write(); err != nil {
				t.Errorf("ghi: %v", err)
			}
		})
	}
	wg.Wait()
	if got := count(t, conn, versionQuery) - before; got != int64(len(writes)) {
		t.Errorf("số phiên bản tăng %d sau %d lệnh ghi", got, len(writes))
	}
}

// TestStore_IdentityLimit: trần 50.000 danh tính đếm cả dòng đã thu hồi, vì bản chụp đọc cả chúng.
func TestStore_IdentityLimit(t *testing.T) {
	t.Parallel()
	conn := connect(t, testkit.MigratedPostgres(t))
	store := source.NewStore(conn, parsers)
	if err := store.CreateSource(t.Context(), bastion); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(t.Context(), `INSERT INTO siem.source_identities (sha256, kind, source_id, revoked_at)
		SELECT sha256(convert_to(g::text, 'UTF8')), 'token', 'bastion', now() FROM generate_series(1, $1::int) g`,
		source.MaxIdentities-1); err != nil {
		t.Fatalf("lấp bảng: %v", err)
	}
	if err := store.AddIdentity(t.Context(), source.KindToken, [32]byte{1}, "bastion"); err != nil {
		t.Fatalf("chỗ cuối cùng: %v", err)
	}
	if err := store.AddIdentity(t.Context(), source.KindCert, [32]byte{2}, "bastion"); !errors.Is(err, source.ErrTooMany) {
		t.Errorf("lỗi = %v, muốn ErrTooMany", err)
	}
	if got := count(t, conn, "SELECT count(*) FROM siem.source_identities"); got != source.MaxIdentities {
		t.Errorf("bảng có %d danh tính, muốn %d", got, source.MaxIdentities)
	}
}

// TestStore_SetRetention: đổi hạn và khai lớp mới đều tăng số phiên bản đúng một; số cũ không khớp, giá
// trị bị từ chối thì không đổi gì. Ca "người khác vừa đổi" là lý do SetRetention nhận số cũ: người vận
// hành xác nhận "từ 90 xuống 30" không được áp lên bảng đã thành 365.
func TestStore_SetRetention(t *testing.T) {
	t.Parallel()
	conn := connect(t, testkit.MigratedPostgres(t))
	store := source.NewStore(conn, parsers)
	// Lùi giờ đổi của lớp có sẵn, để thấy được SetRetention có đặt lại nó không.
	if _, err := conn.Exec(t.Context(), "UPDATE siem.storage_classes SET changed_at = now() - interval '1 year'"); err != nil {
		t.Fatal(err)
	}
	for _, s := range []struct {
		name              string
		class, from, days int
		wantErr           error
		version           int64
	}{
		{name: "đổi", class: 0, from: 90, days: 365, version: 1},
		{name: "người khác vừa đổi", class: 0, from: 90, days: 30, wantErr: source.ErrRetentionChanged, version: 1},
		{name: "khai lớp mới", class: 2, days: 30, version: 2},
		{name: "khai lớp người khác vừa khai", class: 2, days: 7, wantErr: source.ErrRetentionChanged, version: 2},
		{name: "dưới 7 ngày", class: 0, from: 365, days: 6, wantErr: source.ErrBadRetention, version: 2},
		{name: "lớp quá 7", class: 8, days: 30, wantErr: source.ErrUnknownClass, version: 2},
	} {
		if err := store.SetRetention(t.Context(), s.class, s.from, s.days); !errors.Is(err, s.wantErr) {
			t.Errorf("%s: lỗi = %v, muốn %v", s.name, err, s.wantErr)
		}
		if got := count(t, conn, versionQuery); got != s.version {
			t.Errorf("%s: số phiên bản = %d, muốn %d", s.name, got, s.version)
		}
	}
	got, err := store.Retention(t.Context())
	if err != nil {
		t.Fatalf("Retention: %v", err)
	}
	days := map[int]int{}
	for class, d := range got {
		days[class] = d.Days
		if age := time.Since(d.ChangedAt); age < -time.Minute || age > time.Minute {
			t.Errorf("lớp %d: giờ đổi cách đây %s, muốn vừa xong", class, age)
		}
	}
	if diff := cmp.Diff(map[int]int{0: 365, 2: 30}, days); diff != "" {
		t.Errorf("Retention (-muốn +được):\n%s", diff)
	}
}

// TestStore_UserParserIsAccepted khoá rằng nguồn khai được parser người vận hành đã thêm, cả lúc tạo lẫn lúc sửa, mà tên
// không ai có thì vẫn bị từ chối kèm danh sách đủ.
func TestStore_UserParserIsAccepted(t *testing.T) {
	t.Parallel()
	conn := connect(t, testkit.MigratedPostgres(t))
	store := source.NewStore(conn, parsers)
	ctx := t.Context()
	app := source.Source{ID: "app01", Parser: "app-login", Timezone: "UTC"}
	if err := store.CreateSource(ctx, app); !errors.Is(err, source.ErrUnknownParser) {
		t.Fatalf("tạo khi parser chưa có: %v", err)
	}
	if _, err := conn.Exec(ctx, "INSERT INTO siem.parsers (name, revision) VALUES ('app-login', 1)"); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateSource(ctx, app); err != nil {
		t.Fatalf("tạo sau khi thêm parser: %v", err)
	}
	if err := store.CreateSource(ctx, bastion); err != nil {
		t.Fatal(err)
	}
	name := "app-login"
	if err := store.UpdateSource(ctx, bastion.ID, source.Change{Parser: &name}); err != nil {
		t.Errorf("sửa sang parser người dùng: %v", err)
	}
	missing := "khong-co"
	err := store.UpdateSource(ctx, bastion.ID, source.Change{Parser: &missing})
	if !errors.Is(err, source.ErrUnknownParser) || !strings.Contains(err.Error(), "this binary has sshd; added here: app-login") {
		t.Errorf("sửa sang tên lạ: %v", err)
	}
}

// TestStore_MaskSwitch_T39: nguồn mới được che, công tắc đi qua kho và bản chụp, và role siem_api (web và REST) đổi được
// nó: cột mới cần GRANT riêng (migration 00044).
func TestStore_MaskSwitch_T39(t *testing.T) {
	t.Parallel()
	admin := testkit.MigratedPostgres(t)
	testkit.InstallPostgres(t, admin) // bản chụp cần mã bản cài
	api := source.NewStore(connect(t, testkit.PostgresDSNAs(t, admin, "siem_api", testkit.PostgresServicePassword)), parsers)
	ctx := t.Context()
	noMask := func(id string) bool {
		t.Helper()
		list, err := api.Sources(ctx)
		if err != nil {
			t.Fatal(err)
		}
		loaded, _, err := source.NewLoader(connect(t, admin), slog.New(slog.DiscardHandler)).Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range list {
			if s.ID == id {
				if loaded.Sources[id].NoMask != s.NoMask {
					t.Fatalf("bản chụp nói NoMask=%v, bảng nói %v", loaded.Sources[id].NoMask, s.NoMask)
				}
				return s.NoMask
			}
		}
		t.Fatalf("không thấy nguồn %s", id)
		return false
	}

	open := bastion
	open.ID, open.NoMask = "gateway", true
	if err := api.CreateSource(ctx, bastion); err != nil {
		t.Fatal(err)
	}
	if err := api.CreateSource(ctx, open); err != nil {
		t.Fatal(err)
	}
	if noMask(bastion.ID) || !noMask(open.ID) {
		t.Fatal("nguồn tạo ra không mang đúng công tắc")
	}
	off, on := false, true
	if err := api.UpdateSource(ctx, bastion.ID, source.Change{Mask: &off}); err != nil {
		t.Fatalf("tắt che bằng siem_api: %v", err)
	}
	if !noMask(bastion.ID) {
		t.Error("tắt che mà vẫn che")
	}
	if err := api.UpdateSource(ctx, bastion.ID, source.Change{Mask: &off}); !errors.Is(err, source.ErrUnchanged) {
		t.Errorf("tắt lần hai: %v", err)
	}
	if err := api.UpdateSource(ctx, bastion.ID, source.Change{Mask: &on}); err != nil || noMask(bastion.ID) {
		t.Errorf("bật lại: %v", err)
	}
}

// TestStore_Skips: normalizer (siem_app) cộng số dòng bỏ vào cùng bảng theo ngày với số lô, và trang nguồn (siem_api) đọc
// được; nguồn không bỏ dòng nào thì vắng mặt. Hai cột mới cần GRANT riêng (migration 00045).
func TestStore_Skips(t *testing.T) {
	t.Parallel()
	admin := testkit.MigratedPostgres(t)
	as := func(role string) *source.Store {
		return source.NewStore(connect(t, testkit.PostgresDSNAs(t, admin, role, testkit.PostgresServicePassword)), parsers)
	}
	app, api := as("siem_app"), as("siem_api")
	ctx := t.Context()
	if err := app.AddBatches(ctx, map[string]source.BatchCount{"a": {Batches: 2, Unnamed: 1}, "b": {Batches: 1}}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := app.AddSkips(ctx, map[string]source.SkipCount{"a": {Dropped: 3, Sampled: 5}, "c": {Sampled: 1}}); err != nil {
			t.Fatal(err)
		}
	}
	skips, err := api.Skips(ctx, 7)
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(map[string]source.SkipCount{"a": {Dropped: 6, Sampled: 10}, "c": {Sampled: 2}}, skips); diff != "" {
		t.Errorf("số dòng bỏ (-muốn +nhận):\n%s", diff)
	}
	batches, err := api.Batches(ctx, 7)
	if err != nil {
		t.Fatal(err)
	}
	if got := batches["a"]; got != (source.BatchCount{Batches: 2, Unnamed: 1}) {
		t.Errorf("số lô của a = %+v", got)
	}
}
