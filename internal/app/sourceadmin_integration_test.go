//go:build integration

package app

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/ingest"
	"github.com/duongbui234/siem-go/internal/ingest/identity"
	"github.com/duongbui234/siem-go/internal/normalize"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/source"
)

// Seam: sourceAdmin (api.SourceStore thật) trên PostgreSQL của lab bằng role siem_api, đọc lại bảng và kiểm toán bằng
// tài khoản quản trị. Trang và REST có bài ở gói web và api trên kho giả.

// sourcePool mở pool tới database admin bằng role user, và đóng nó khi bài xong.
func sourcePool(t *testing.T, admin logging.Secret, user string) *pgxpool.Pool {
	t.Helper()
	pool, err := pgxpool.New(t.Context(), testkit.PostgresDSNAs(t, admin, user, testkit.PostgresServicePassword).Reveal())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// sourceWorld dựng một database đã migrate, kho nguồn chạy bằng siem_api, và kết nối quản trị để đọc lại.
func sourceWorld(t *testing.T) (logging.Secret, sourceAdmin, *pgx.Conn) {
	t.Helper()
	admin := testkit.MigratedPostgres(t)
	conn, err := pgx.Connect(t.Context(), admin.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	return admin, sourceAdmin{db: sourcePool(t, admin, "siem_api")}, conn
}

// auditLine là phần của một dòng kiểm toán mà bài so.
type auditLine struct {
	Actor, Action, Object string
	Detail                map[string]any
}

// auditLines trả mọi dòng kiểm toán theo thứ tự ghi, và nguyên văn của cả bảng để quét bí mật.
func auditLines(t *testing.T, conn *pgx.Conn) ([]auditLine, string) {
	t.Helper()
	rows, err := conn.Query(t.Context(),
		"SELECT actor, action, object, coalesce(detail::text, '{}'), a::text FROM siem.audit_log AS a ORDER BY seq")
	if err != nil {
		t.Fatal(err)
	}
	var (
		out         []auditLine
		all         strings.Builder
		line        auditLine
		detail, raw string
	)
	if _, err := pgx.ForEachRow(rows, []any{&line.Actor, &line.Action, &line.Object, &detail, &raw}, func() error {
		next := line
		next.Detail = map[string]any{}
		out = append(out, next)
		all.WriteString(raw)
		return json.Unmarshal([]byte(detail), &out[len(out)-1].Detail)
	}); err != nil {
		t.Fatal(err)
	}
	return out, all.String()
}

// TestSourceAdmin_SameRulesAndAuditAsSiemctl: tạo, sửa, cấp và thu hồi qua api để lại đúng dòng kiểm toán mà siemctl để
// lại (cùng tên việc, cùng chi tiết), đúng một lần cho một thay đổi; token không nằm ở đâu ngoài mã băm (F-11).
func TestSourceAdmin_SameRulesAndAuditAsSiemctl(t *testing.T) {
	t.Parallel()
	_, store, conn := sourceWorld(t)
	ctx, by := t.Context(), api.Caller{Actor: "qt-1"}
	parser := normalize.ParserNames()[0]

	in := api.SourceSettings{ID: "web-1", Parser: parser, Timezone: "UTC", SilentAfter: 8 * time.Minute, MaxBytesPerSecond: source.DefaultMaxBytesPerSecond}
	if err := store.Create(ctx, by, in); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := store.Create(ctx, by, in); !errors.Is(err, api.ErrSourceExists) {
		t.Errorf("Create trùng = %v", err)
	}
	var bad *api.SourceError
	if err := store.Create(ctx, by, api.SourceSettings{ID: "audit", Parser: parser, Timezone: "UTC"}); !errors.As(err, &bad) {
		t.Errorf("Create tên dành riêng = %v", err)
	}
	changed := in
	changed.Timezone, changed.SilentAfter, changed.MaxBytesPerSecond = "Asia/Tokyo", 0, 3_000_000
	if err := store.Update(ctx, by, in, changed); err != nil {
		t.Fatalf("Update: %v", err)
	}
	// Form không đổi gì, và form đổi đúng về giá trị đang có: không dòng nào thêm.
	for name, pair := range map[string][2]api.SourceSettings{"không đổi": {changed, changed}, "đã là vậy": {in, changed}} {
		if err := store.Update(ctx, by, pair[0], pair[1]); err != nil {
			t.Errorf("Update %s: %v", name, err)
		}
	}

	over := changed
	over.MaxBytesPerSecond = source.MaxBytesPerSecond + 1
	if err := store.Update(ctx, by, changed, over); !errors.As(err, &bad) || bad.Field != "max_bytes_per_second" {
		t.Errorf("Update hạn mức ngoài khoảng = %v", err)
	}

	token, short, err := store.CreateToken(ctx, by, "web-1", 0)
	if err != nil || token == "" || short != source.ShortID(source.Sum([]byte(token))) {
		t.Fatalf("CreateToken = %q %q %v", token, short, err)
	}
	if again, _, err := store.CreateToken(ctx, by, "web-1", 0); !errors.Is(err, api.ErrSourceStale) || again != "" {
		t.Errorf("CreateToken lần hai cùng form = %q %v", again, err)
	}
	var identities int
	if err := conn.QueryRow(ctx, "SELECT count(*) FROM siem.source_identities").Scan(&identities); err != nil || identities != 1 {
		t.Errorf("số danh tính = %d %v, muốn 1: lần bị từ chối phải lui cả giao dịch", identities, err)
	}

	if err := store.Create(ctx, by, api.SourceSettings{ID: "db-1", Parser: parser, Timezone: "UTC"}); err != nil {
		t.Fatal(err)
	}
	if err := store.RevokeToken(ctx, by, "db-1", short); !errors.Is(err, api.ErrNoIdentity) {
		t.Errorf("thu hồi token của nguồn khác = %v", err)
	}
	for range 2 { // lần hai không đổi gì và không ghi thêm
		if err := store.RevokeToken(ctx, by, "web-1", short); err != nil {
			t.Fatalf("RevokeToken: %v", err)
		}
	}

	lines, raw := auditLines(t, conn)
	var revokedAt string
	if len(lines) > 0 {
		revokedAt, _ = lines[len(lines)-1].Detail["revoked_at"].(string)
	}
	want := []auditLine{
		{"qt-1", "source.create", "web-1", map[string]any{"parser": parser, "timezone": "UTC", "storage_class": 0.0, "silent_after": "8m0s", "mask_secrets": true, "max_bytes_per_second": 2e6, "syslog_recycle": true}},
		{"qt-1", "source.update", "web-1", map[string]any{"timezone": "Asia/Tokyo", "silent_after": nil, "max_bytes_per_second": 3e6}},
		{"qt-1", "token.create", short, map[string]any{"source": "web-1"}},
		{"qt-1", "source.create", "db-1", map[string]any{"parser": parser, "timezone": "UTC", "storage_class": 0.0, "silent_after": nil, "mask_secrets": true, "max_bytes_per_second": 2e6, "syslog_recycle": true}},
		{"qt-1", "token.revoke", short, map[string]any{"source": "web-1", "revoked_at": revokedAt}},
	}
	if diff := cmp.Diff(want, lines); diff != "" {
		t.Errorf("kiểm toán (-muốn +có):\n%s", diff)
	}
	if strings.Contains(raw, token) {
		t.Error("kiểm toán mang token")
	}
	// Tên việc api dùng để ghi dòng bị từ chối phải trùng tên gói source dùng cho dòng thành công.
	if diff := cmp.Diff(
		[]string{source.ActionCreate, source.ActionUpdate, source.ActionTokenCreate, source.ActionTokenRevoke},
		[]string{api.ActionSourceCreate, api.ActionSourceUpdate, api.ActionTokenCreate, api.ActionTokenRevoke},
	); diff != "" {
		t.Errorf("tên việc lệch (-source +api):\n%s", diff)
	}
}

// TestSourceAdmin_Smoke: nguồn thử của siem-go không sửa, không cấp token qua api.
func TestSourceAdmin_Smoke(t *testing.T) {
	t.Parallel()
	_, store, _ := sourceWorld(t)
	smoke := api.SourceSettings{ID: source.Smoke, Parser: normalize.ParserNames()[0], Timezone: "UTC"}
	var bad *api.SourceError
	if err := store.Update(t.Context(), api.Caller{Actor: "qt-1"}, smoke, smoke); !errors.As(err, &bad) {
		t.Errorf("Update smoke = %v", err)
	}
	if token, _, err := store.CreateToken(t.Context(), api.Caller{Actor: "qt-1"}, source.Smoke, 0); !errors.As(err, &bad) || token != "" {
		t.Errorf("CreateToken smoke = %q %v", token, err)
	}
}

// TestRoles_UnrevokeRefused_T54: đã thu hồi thì không ai đặt lại được revoked_at, kể cả siem_api là role ghi được cột đó
// và cả tài khoản quản trị.
func TestRoles_UnrevokeRefused_T54(t *testing.T) {
	t.Parallel()
	_, store, conn := sourceWorld(t)
	ctx, by := t.Context(), api.Caller{Actor: "qt-1"}
	if err := store.Create(ctx, by, api.SourceSettings{ID: "web-1", Parser: normalize.ParserNames()[0], Timezone: "UTC"}); err != nil {
		t.Fatal(err)
	}
	_, short, err := store.CreateToken(ctx, by, "web-1", 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.RevokeToken(ctx, by, "web-1", short); err != nil {
		t.Fatal(err)
	}
	for name, db := range map[string]interface {
		Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
	}{"siem_api": store.db, "quản trị": conn} {
		for _, stmt := range []string{
			"UPDATE siem.source_identities SET revoked_at = NULL",
			"UPDATE siem.source_identities SET revoked_at = revoked_at + interval '1 year'",
		} {
			_, err := db.Exec(ctx, stmt)
			var pg *pgconn.PgError
			if !errors.As(err, &pg) || pg.Code != "23514" {
				t.Errorf("%s: %s = %v, muốn bị trigger từ chối", name, stmt, err)
			}
		}
	}
}

// fakeBatches là batchSource giả.
type fakeBatches struct{ counts map[string]ingest.BatchCount }

// TakeBatches cài batchSource.
func (f *fakeBatches) TakeBatches() map[string]ingest.BatchCount {
	out := f.counts
	f.counts = nil
	return out
}

// ReturnBatches cài batchSource.
func (f *fakeBatches) ReturnBatches(counts map[string]ingest.BatchCount) { f.counts = counts }

// TestSourceAdmin_Sources: danh sách ghép nguồn, danh tính, giờ log cuối mà jobs ghi và số lô mà app cộng bằng siem_app.
// api chỉ đọc số lô; ghi hỏng thì số được giữ lại cho nhịp sau.
func TestSourceAdmin_Sources(t *testing.T) {
	t.Parallel()
	admin, store, conn := sourceWorld(t)
	ctx, by := t.Context(), api.Caller{Actor: "qt-1"}
	parser := normalize.ParserNames()[0]
	if err := store.Create(ctx, by, api.SourceSettings{ID: "web-1", Parser: parser, Timezone: "UTC", SilentAfter: time.Hour}); err != nil {
		t.Fatal(err)
	}
	_, short, err := store.CreateToken(ctx, by, "web-1", 0)
	if err != nil {
		t.Fatal(err)
	}
	seen := time.Date(2026, 12, 28, 9, 0, 0, 0, time.UTC)
	if _, err := conn.Exec(ctx, "INSERT INTO siem.source_seen (source_id, last_at) VALUES ('web-1', $1)", seen); err != nil {
		t.Fatal(err)
	}

	from := &fakeBatches{counts: map[string]ingest.BatchCount{"web-1": {Batches: 3, Unnamed: 1}}}
	app := source.NewStore(sourcePool(t, admin, "siem_app"), nil)
	log := slog.New(slog.DiscardHandler)
	flushBatches(ctx, from, app, log)
	from.counts = map[string]ingest.BatchCount{"web-1": {Batches: 2}}
	flushBatches(ctx, from, app, log)
	// Số cũ hơn bảy ngày không tính vào trang; số cũ hơn ba mươi ngày bị bỏ ở lần ghi kế.
	if _, err := conn.Exec(ctx, `INSERT INTO siem.source_stats (source_id, day, batches, unnamed)
		VALUES ('web-1', (now() AT TIME ZONE 'utc')::date - 8, 100, 100), ('web-1', (now() AT TIME ZONE 'utc')::date - 40, 1, 1)`); err != nil {
		t.Fatal(err)
	}
	from.counts = map[string]ingest.BatchCount{"web-1": {Batches: 1}}
	flushBatches(ctx, from, app, log)
	if from.counts != nil {
		t.Errorf("ghi được mà số vẫn bị trả lại: %v", from.counts)
	}

	got, err := store.Sources(ctx)
	if err != nil {
		t.Fatalf("Sources: %v", err)
	}
	if len(got) != 1 || len(got[0].Identities) != 1 || got[0].Identities[0].ID != short || got[0].LastSeen == nil ||
		!got[0].LastSeen.Equal(seen) || got[0].SilentAfter != time.Hour || got[0].Batches != 6 || got[0].Unnamed != 1 {
		t.Errorf("Sources = %+v", got)
	}
	var days int
	if err := conn.QueryRow(ctx, "SELECT count(*) FROM siem.source_stats").Scan(&days); err != nil || days != 2 {
		t.Errorf("số dòng giữ lại = %d %v, muốn 2", days, err)
	}
	options, err := store.Options(ctx)
	if err != nil || options.Classes[0] == 0 || len(options.Parsers) == 0 || options.DefaultSilentAfter != source.DefaultSilentAfter {
		t.Errorf("Options = %+v %v", options, err)
	}

	// siem_api không ghi được số lô: ghi hỏng thì số ở lại với bên đếm.
	from.counts = map[string]ingest.BatchCount{"web-1": {Batches: 7}}
	flushBatches(ctx, from, source.NewStore(store.db, nil), log)
	if from.counts["web-1"].Batches != 7 {
		t.Errorf("ghi hỏng mà số mất: %v", from.counts)
	}
}

// fakeSenders là senderSource giả.
type fakeSenders struct{ senders []ingest.UndeclaredSender }

// TakeUndeclared cài senderSource.
func (f *fakeSenders) TakeUndeclared() []ingest.UndeclaredSender {
	out := f.senders
	f.senders = nil
	return out
}

// ReturnUndeclared cài senderSource.
func (f *fakeSenders) ReturnUndeclared(senders []ingest.UndeclaredSender) { f.senders = senders }

// TestSourceAdmin_Addresses_T35: api khai và bỏ khai địa chỉ bằng siem_api, cùng hàm và dòng kiểm toán như siemctl;
// app ghi địa chỉ lạ bằng siem_app, ghi hỏng thì trả lại; trang đọc được cả hai.
func TestSourceAdmin_Addresses_T35(t *testing.T) {
	t.Parallel()
	admin, store, conn := sourceWorld(t)
	ctx, by := t.Context(), api.Caller{Actor: "qt-1"}
	parser := normalize.ParserNames()[0]
	for _, id := range []string{"web-1", "web-2"} {
		if err := store.Create(ctx, by, api.SourceSettings{ID: id, Parser: parser, Timezone: "UTC"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.AddAddress(ctx, by, "web-1", api.ChannelSyslogTCP, "10.1.2.3"); err != nil {
		t.Fatal(err)
	}
	var bad *api.SourceError
	for name, tc := range map[string]struct {
		id, channel, cidr string
		want              error
		field             string // khác rỗng: lỗi là *api.SourceError ở ô này
	}{
		"đã khai":      {"web-2", api.ChannelSyslogTCP, "10.1.2.3/32", api.ErrAddressExists, ""},
		"nguồn lạ":     {"nobody", api.ChannelSyslogTCP, "10.9.9.9", api.ErrNoSource, ""},
		"địa chỉ hỏng": {"web-1", api.ChannelSyslogTCP, "router", nil, "cidr"},
		"quá rộng":     {"web-1", api.ChannelSyslogTCP, "0.0.0.0/0", nil, "cidr"},
		"cổng lạ":      {"web-1", "syslog_tls", "10.9.9.9", nil, "channel"},
		"nguồn thử":    {source.Smoke, api.ChannelSyslogTCP, "10.9.9.9", nil, "id"},
	} {
		err := store.AddAddress(ctx, by, tc.id, tc.channel, tc.cidr)
		if tc.field != "" {
			if !errors.As(err, &bad) || bad.Field != tc.field {
				t.Errorf("%s: %v, muốn lỗi ở ô %s", name, err, tc.field)
			}
		} else if !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, muốn %v", name, err, tc.want)
		}
	}

	got, err := store.Sources(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || len(got[0].Addresses) != 1 || got[0].Addresses[0].CIDR != "10.1.2.3/32" ||
		got[0].Addresses[0].Channel != api.ChannelSyslogTCP || got[0].Addresses[0].CreatedAt.IsZero() || got[1].Addresses != nil {
		t.Errorf("Sources = %+v", got)
	}
	if weak, err := store.WeakSources(ctx); err != nil || !slices.Equal(weak, []string{"web-1"}) {
		t.Errorf("WeakSources = %v, %v", weak, err)
	}

	seen := time.Now().UTC().Truncate(time.Microsecond)
	from := &fakeSenders{senders: []ingest.UndeclaredSender{
		{Channel: identity.ChannelSyslogTCP, Address: netip.MustParseAddr("192.0.2.1"), LastSeen: seen, Dropped: 2},
	}}
	log := slog.New(slog.DiscardHandler)
	flushUndeclared(ctx, from, source.NewStore(store.db, nil), log) // siem_api không ghi được
	if len(from.senders) != 1 {
		t.Fatalf("ghi hỏng mà địa chỉ mất: %v", from.senders)
	}
	flushUndeclared(ctx, from, source.NewStore(sourcePool(t, admin, "siem_app"), nil), log)
	if from.senders != nil {
		t.Errorf("ghi được mà địa chỉ vẫn bị trả lại: %v", from.senders)
	}
	unknown, err := store.Undeclared(ctx)
	want := []api.UndeclaredSender{{Channel: api.ChannelSyslogTCP, Address: "192.0.2.1", LastSeen: seen, Dropped: 2}}
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(want, unknown, cmpopts.EquateApproxTime(0)); diff != "" {
		t.Errorf("Undeclared (-muốn +nhận):\n%s", diff)
	}

	if err := store.RemoveAddress(ctx, by, "web-2", api.ChannelSyslogTCP, "10.1.2.3/32"); !errors.Is(err, api.ErrNoAddress) {
		t.Errorf("bỏ khai của nguồn khác: %v", err)
	}
	if err := store.RemoveAddress(ctx, by, "web-1", api.ChannelSyslogTCP, "10.1.2.3/32"); err != nil {
		t.Fatal(err)
	}
	rows, err := conn.Query(ctx, `SELECT actor || ' ' || action || ' ' || object FROM siem.audit_log
		WHERE action LIKE 'address.%' ORDER BY seq`)
	if err != nil {
		t.Fatal(err)
	}
	logged, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if diff := cmp.Diff([]string{"qt-1 address.add web-1", "qt-1 address.remove web-1"}, logged); err != nil || diff != "" {
		t.Errorf("kiểm toán: %v\n%s", err, diff)
	}
	// Tên việc và cổng của api khớp của kho.
	if api.ActionAddressAdd != source.ActionAddressAdd || api.ActionAddressRemove != source.ActionAddressRemove ||
		api.ChannelSyslogTCP != string(source.ChannelSyslogTCP) || api.ChannelSyslogUDP != string(source.ChannelSyslogUDP) {
		t.Error("tên việc hay cổng của api lệch với source")
	}
}
