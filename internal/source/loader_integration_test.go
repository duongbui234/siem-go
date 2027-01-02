//go:build integration

package source_test

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/snapshot"
	"github.com/duongbui234/siem-go/internal/source"
)

// Seam: source.Loader qua snapshot.Holder trên PostgreSQL thật, bằng đúng role siem_app và pool một
// kết nối như tiến trình dùng (LLD 03 mục 3.3, 3.4).

// installed tạo database đã cài (có mã bản cài) với một nguồn và một token, trả DSN quản trị và Store
// quản trị.
func installed(t *testing.T) (logging.Secret, *source.Store) {
	t.Helper()
	admin := testkit.MigratedPostgres(t)
	testkit.InstallPostgres(t, admin)
	store := source.NewStore(connect(t, admin), parsers)
	if err := store.CreateSource(t.Context(), bastion); err != nil {
		t.Fatal(err)
	}
	if err := store.AddIdentity(t.Context(), source.KindToken, source.Hash{1}, "bastion"); err != nil {
		t.Fatal(err)
	}
	return admin, store
}

// appPool mở pool một kết nối bằng role của tiến trình.
func appPool(t *testing.T, admin logging.Secret) *pgxpool.Pool {
	t.Helper()
	cfg, err := pgxpool.ParseConfig(testkit.PostgresDSNAs(t, admin, "siem_app", testkit.PostgresServicePassword).Reveal())
	if err != nil {
		t.Fatal(err)
	}
	cfg.MaxConns = 1
	pool, err := pgxpool.NewWithConfig(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// logBuffer giữ log của Loader để bài thử đọc, dùng được từ nhiều goroutine.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

// Write thực hiện io.Writer.
func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

// String trả mọi dòng đã ghi.
func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// runHolder dựng và chạy Holder trên bảng nguồn của pool, chờ lượt đọc đầu xong, và dừng nó khi bài
// xong. Trả cả Holder và log.
func runHolder(t *testing.T, pool *pgxpool.Pool) (*snapshot.Holder[source.Table], *logBuffer) {
	t.Helper()
	logs := &logBuffer{}
	log := slog.New(slog.NewTextHandler(logs, nil))
	h, err := snapshot.New(snapshot.Config[source.Table]{
		Name: "sources", Dir: t.TempDir(), Install: testkit.InstallID,
		Loader: source.NewLoader(pool, log), Sizes: source.Table.Sizes,
	}, log, prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- h.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run: %v", err)
		}
	})
	refresh(t, h)
	return h, logs
}

// refresh chờ một lượt đọc trọn và bắt lỗi nếu lượt đó hỏng.
func refresh(t *testing.T, h *snapshot.Holder[source.Table]) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if err := h.Refresh(ctx); err != nil {
		t.Fatalf("Refresh: %v", err)
	}
}

// table trả bản chụp đang giữ.
func table(t *testing.T, h *snapshot.Holder[source.Table]) *source.Table {
	t.Helper()
	v, _, ok := h.Get()
	if !ok {
		t.Fatal("chưa có bản chụp")
	}
	return v
}

// TestLoader_ReadsWholeTable: bản chụp có đủ lớp thời hạn, nguồn và danh tính, với cả dòng đã thu hồi,
// và đúng từng trường.
func TestLoader_ReadsWholeTable(t *testing.T) {
	t.Parallel()
	admin, store := installed(t)
	if _, err := connect(t, admin).Exec(t.Context(), "INSERT INTO siem.storage_classes (class, retention_days) VALUES (2, 30)"); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateSource(t.Context(), source.Source{ID: "web-09", Parser: "sshd", Timezone: "Asia/Ho_Chi_Minh", StorageClass: 2}); err != nil {
		t.Fatal(err)
	}
	if err := store.AddIdentity(t.Context(), source.KindCert, source.Hash{2}, "web-09"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.Revoke(t.Context(), source.KindCert, source.ShortID(source.Hash{2})); err != nil {
		t.Fatal(err)
	}

	h, _ := runHolder(t, appPool(t, admin))
	want := &source.Table{
		StorageClasses: map[int]int{0: 90, 2: 30},
		Sources: map[string]source.Source{
			"bastion": {ID: "bastion", Parser: "sshd", Timezone: "UTC", MaxBytesPerSecond: source.DefaultMaxBytesPerSecond},
			"web-09":  {ID: "web-09", Parser: "sshd", Timezone: "Asia/Ho_Chi_Minh", StorageClass: 2, MaxBytesPerSecond: source.DefaultMaxBytesPerSecond},
		},
		Identities: map[source.Hash]source.Identity{
			{1}: {Kind: source.KindToken, Sum: source.Hash{1}, SourceID: "bastion"},
			{2}: {Kind: source.KindCert, Sum: source.Hash{2}, SourceID: "web-09"},
		},
	}
	got := table(t, h)
	if diff := cmp.Diff(want, got, cmpopts.IgnoreFields(source.Source{}, "CreatedAt"),
		cmpopts.IgnoreFields(source.Identity{}, "CreatedAt", "RevokedAt")); diff != "" {
		t.Errorf("bảng (-muốn +nhận):\n%s", diff)
	}
	if !got.Identities[source.Hash{1}].RevokedAt.IsZero() || got.Identities[source.Hash{2}].RevokedAt.IsZero() {
		t.Error("trạng thái thu hồi sai")
	}
}

// TestSnapshot_RevokeLastToken_INV09: thu hồi token cuối cùng vẫn tới được tiến trình. Dòng đã thu hồi
// vẫn được đếm, nên bản không bị coi là rỗng.
func TestSnapshot_RevokeLastToken_INV09(t *testing.T) {
	t.Parallel()
	admin, store := installed(t)
	h, _ := runHolder(t, appPool(t, admin))
	if _, _, err := store.Revoke(t.Context(), source.KindToken, source.ShortID(source.Hash{1})); err != nil {
		t.Fatal(err)
	}
	refresh(t, h)
	id, ok := table(t, h).Identities[source.Hash{1}]
	if !ok || id.RevokedAt.IsZero() {
		t.Errorf("token cuối cùng: có = %v, thu hồi lúc %v", ok, id.RevokedAt)
	}
}

// TestSnapshot_ConfirmAcceptsShrunk_T33: xoá tay quá nửa bảng thì tiến trình giữ bản cũ; `source
// confirm` (Store.Confirm) làm nó nhận.
func TestSnapshot_ConfirmAcceptsShrunk_T33(t *testing.T) {
	t.Parallel()
	admin, store := installed(t)
	for _, id := range []string{"web-01", "web-02"} {
		if err := store.CreateSource(t.Context(), source.Source{ID: id, Parser: "sshd", Timezone: "UTC"}); err != nil {
			t.Fatal(err)
		}
	}
	h, _ := runHolder(t, appPool(t, admin))
	if _, err := connect(t, admin).Exec(t.Context(), "DELETE FROM siem.sources WHERE source_id LIKE 'web-%'"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if err := h.Refresh(ctx); err == nil || !strings.Contains(err.Error(), "sources went from 3 to 1") {
		t.Fatalf("Refresh = %v, muốn bị từ chối", err)
	}
	if n := len(table(t, h).Sources); n != 3 {
		t.Fatalf("đang giữ %d nguồn, muốn 3", n)
	}
	counts, err := store.Confirm(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if counts.Sources != 1 || counts.Identities != 1 {
		t.Errorf("Confirm = %+v, muốn 1 nguồn 1 danh tính", counts)
	}
	refresh(t, h)
	if n := len(table(t, h).Sources); n != 1 {
		t.Errorf("sau khi xác nhận giữ %d nguồn, muốn 1", n)
	}
}

// TestSnapshot_ReleasesConnection_Nano19: giữa hai lượt, pool một kết nối của bản chụp rảnh hoàn toàn:
// không giao dịch nào bị bỏ dở, kể cả sau nhiều lượt.
func TestSnapshot_ReleasesConnection_Nano19(t *testing.T) {
	t.Parallel()
	admin, _ := installed(t)
	pool := appPool(t, admin)
	h, _ := runHolder(t, pool)
	for range 3 {
		refresh(t, h)
	}
	if n := pool.Stat().AcquiredConns(); n != 0 {
		t.Fatalf("%d kết nối còn bị giữ giữa hai lượt", n)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	var status string
	// Kết nối duy nhất lấy lại được ngay và không còn trong giao dịch nào.
	if err := pool.QueryRow(ctx, "SELECT current_setting('transaction_read_only')").Scan(&status); err != nil || status != "off" {
		t.Errorf("kết nối sau các lượt: read_only = %q, %v", status, err)
	}
}

// TestLoader_BadTimezone: múi giờ lạ do sửa tay chỉ làm nguồn đó dùng UTC và ghi một dòng ERROR; cả
// bản chụp vẫn được nhận.
func TestLoader_BadTimezone(t *testing.T) {
	t.Parallel()
	admin, _ := installed(t)
	if _, err := connect(t, admin).Exec(t.Context(), "UPDATE siem.sources SET timezone = 'Mars/Base'"); err != nil {
		t.Fatal(err)
	}
	h, logs := runHolder(t, appPool(t, admin))
	if tz := table(t, h).Sources["bastion"].Timezone; tz != "UTC" {
		t.Errorf("múi giờ = %q, muốn UTC", tz)
	}
	if out := logs.String(); !strings.Contains(out, "level=ERROR") || !strings.Contains(out, "source_id=bastion") {
		t.Errorf("log thiếu báo động cho bastion:\n%s", out)
	}
}

// hooked là LoaderDB chạy before ngay trước câu đọc bảng nguồn trong giao dịch của Load, để bài thử ghi
// chen vào giữa hai câu đọc.
type hooked struct {
	*pgxpool.Pool
	before func()
}

// BeginTx bọc giao dịch thật.
func (h hooked) BeginTx(ctx context.Context, opts pgx.TxOptions) (pgx.Tx, error) {
	tx, err := h.Pool.BeginTx(ctx, opts)
	if err != nil {
		return nil, err
	}
	return hookedTx{Tx: tx, before: h.before}, nil
}

// hookedTx là giao dịch thật, chỉ chen thêm lời gọi before.
type hookedTx struct {
	pgx.Tx
	before func()
}

// Query gọi before trước câu đọc bảng nguồn.
func (h hookedTx) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	if strings.Contains(sql, "FROM siem.sources") {
		h.before()
	}
	return h.Tx.Query(ctx, sql, args...)
}

// TestLoader_OneMomentInTime: siemctl ghi trong lúc Load đang đọc thì bản đọc được vẫn là của một thời
// điểm: số phiên bản và các bảng khớp nhau. Lệch nhau là tiến trình giữ số mới với dữ liệu cũ và không
// đọc lại nữa.
func TestLoader_OneMomentInTime(t *testing.T) {
	t.Parallel()
	admin, store := installed(t)
	pool := appPool(t, admin)
	log := slog.New(slog.DiscardHandler)
	before, err := source.NewLoader(pool, log).Meta(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	wrote := false
	db := hooked{Pool: pool, before: func() {
		wrote = true
		if err := store.CreateSource(t.Context(), source.Source{ID: "late", Parser: "sshd", Timezone: "UTC"}); err != nil {
			t.Errorf("ghi chen giữa: %v", err)
		}
	}}
	got, meta, err := source.NewLoader(db, log).Load(t.Context())
	if err != nil || !wrote {
		t.Fatalf("Load = %v, đã ghi chen = %v", err, wrote)
	}
	if _, seen := got.Sources["late"]; seen || meta.Version != before.Version {
		t.Errorf("phiên bản %d (trước khi ghi: %d), thấy nguồn mới = %v; muốn cả hai là của lúc bắt đầu đọc", meta.Version, before.Version, seen)
	}
}

// TestLoader_NotInstalled: database chưa qua `siemctl migrate up` (chưa có mã bản cài) thì lỗi nói rõ.
func TestLoader_NotInstalled(t *testing.T) {
	t.Parallel()
	admin := testkit.MigratedPostgres(t)
	_, err := source.NewLoader(appPool(t, admin), slog.New(slog.DiscardHandler)).Meta(t.Context())
	if err == nil || !strings.Contains(err.Error(), "siemctl migrate up") {
		t.Errorf("Meta = %v, muốn nhắc chạy migrate", err)
	}
}
