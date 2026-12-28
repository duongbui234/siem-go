//go:build integration

package auth_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// discardDenials cài auth.Denials mà không ghi gì: các bài ở tệp này không đăng nhập.
type discardDenials struct{}

// Denied cài auth.Denials.
func (discardDenials) Denied(context.Context, string, audit.Entry) {}

// Seam: khoá API qua auth.Store (tạo, liệt kê, thu hồi bằng tài khoản quản trị, như siemctl) và auth.Authenticator
// (tra khoá bằng role siem_api, đúng role của target api), trên PostgreSQL thật (LLD 08 mục 3.1).

// keyFixture là database đã migrate với một quản trị, một người trực, Store quản trị và Authenticator của api.
type keyFixture struct {
	store *auth.Store
	keys  *auth.Authenticator
	admin logging.Secret
	// sql chạy một câu chuẩn bị dữ liệu bằng tài khoản quản trị.
	sql func(sql string, args ...any)
	// one đọc một giá trị bằng tài khoản quản trị.
	one func(dst any, sql string, args ...any)
}

// newKeys dựng keyFixture với "admin-1" (quản trị) và "truc-1" (analyst).
func newKeys(t *testing.T) keyFixture {
	t.Helper()
	store, pool, dsn := newStore(t)
	create(t, store, "admin-1", auth.RoleAdmin)
	create(t, store, "truc-1", auth.RoleAnalyst)
	api, err := pgdb.Open(t.Context(), testkit.PostgresDSNAs(t, dsn, "siem_api", testkit.PostgresServicePassword))
	if err != nil {
		t.Fatalf("pool siem_api: %v", err)
	}
	t.Cleanup(api.Close)
	return keyFixture{
		store: store, keys: auth.NewAuthenticator(api, discardDenials{}, installKey(t), nil), admin: dsn,
		sql: func(sql string, args ...any) { t.Helper(); exec(t, pool, sql, args...) },
		one: func(dst any, sql string, args ...any) {
			t.Helper()
			if err := pool.QueryRow(t.Context(), sql, args...).Scan(dst); err != nil {
				t.Fatalf("%s: %v", sql, err)
			}
		},
	}
}

// issue tạo một khoá và dừng bài nếu không được.
func (f keyFixture) issue(t *testing.T, owner, name string, perms ...auth.Permission) logging.Secret {
	t.Helper()
	token, _, err := f.store.CreateKey(t.Context(), owner, name, perms, 24*time.Hour)
	if err != nil {
		t.Fatalf("tạo khoá %s của %s: %v", name, owner, err)
	}
	return token
}

// lookup tra khoá token, dừng bài khi không hỏi được.
func (f keyFixture) lookup(t *testing.T, token logging.Secret) auth.Principal {
	t.Helper()
	p, err := f.keys.Key(t.Context(), token)
	if err != nil {
		t.Fatalf("tra khoá: %v", err)
	}
	return p
}

// allowed trả các quyền cảnh báo mà p được dùng, theo thứ tự cố định.
func allowed(p auth.Principal) []auth.Permission {
	var out []auth.Permission
	for _, perm := range []auth.Permission{auth.AlertsRead, auth.AlertsTriage} {
		if p.Allows(perm) {
			out = append(out, perm)
		}
	}
	return out
}

// TestAPIKey_FollowsOwner_INV09: quyền và phạm vi của một khoá là của chủ tại lúc gọi. Hạ vai trò, bớt nguồn, khoá
// người hay mở lại đều có hiệu lực ở yêu cầu kế tiếp, không cần tạo lại khoá.
func TestAPIKey_FollowsOwner_INV09(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := newKeys(t)
	token := f.issue(t, "truc-1", "script-1", auth.AlertsRead, auth.AlertsTriage)

	p := f.lookup(t, token)
	if p.Actor != "key:truc-1/script-1" || !p.Scope.All() || p.TimeZone != "" || p.KeyID == uuid.Nil {
		t.Fatalf("khoá ra %+v", p)
	}
	if got := allowed(p); !slices.Equal(got, []auth.Permission{auth.AlertsRead, auth.AlertsTriage}) {
		t.Fatalf("quyền = %v", got)
	}

	// Hạ xuống viewer: khoá còn đúng quyền đọc.
	if _, err := f.store.SetRole(ctx, "truc-1", auth.RoleViewer); err != nil {
		t.Fatal(err)
	}
	if got := allowed(f.lookup(t, token)); !slices.Equal(got, []auth.Permission{auth.AlertsRead}) {
		t.Errorf("sau khi hạ vai trò, quyền = %v, muốn chỉ alerts.read", got)
	}

	// Bớt nguồn: phạm vi của khoá đổi theo.
	f.sql(`INSERT INTO siem.sources (source_id, parser) VALUES ('bastion', 'sshd')`)
	if err := f.store.CreateRole(ctx, "chi-bastion", auth.RoleViewer, []string{"bastion"}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.SetRole(ctx, "truc-1", "chi-bastion"); err != nil {
		t.Fatal(err)
	}
	if scope := f.lookup(t, token).Scope; scope.All() || !slices.Equal(scope.Sources(), []string{"bastion"}) {
		t.Errorf("phạm vi = %v, muốn chỉ bastion", scope.Sources())
	}

	// Khoá người thì khoá của họ ngừng ngay; mở lại thì dùng tiếp được.
	if _, err := f.store.SetDisabled(ctx, "truc-1", true); err != nil {
		t.Fatal(err)
	}
	if p := f.lookup(t, token); p.Known() {
		t.Errorf("người bị khoá mà khoá vẫn dùng được: %+v", p)
	}
	if _, err := f.store.SetDisabled(ctx, "truc-1", false); err != nil {
		t.Fatal(err)
	}
	if !f.lookup(t, token).Known() {
		t.Error("mở lại người mà khoá không dùng được")
	}
}

// TestAPIKey_ShownOnceStoredHashed: khoá có dạng sgk_ cộng 43 ký tự, kho chỉ giữ SHA-256 của nó, và danh sách không
// trả nó lại.
func TestAPIKey_ShownOnceStoredHashed(t *testing.T) {
	t.Parallel()
	f := newKeys(t)
	token := f.issue(t, "truc-1", "script-1", auth.AlertsRead)
	s := token.Reveal()
	if !strings.HasPrefix(s, "sgk_") || len(s) != 47 {
		t.Fatalf("dạng khoá sai: %d ký tự", len(s))
	}
	var stored []byte
	f.one(&stored, "SELECT token_sha256 FROM siem.api_keys")
	if sum := sha256.Sum256([]byte(s)); string(stored) != string(sum[:]) {
		t.Error("kho không giữ SHA-256 của cả chuỗi khoá")
	}
	if other := f.issue(t, "truc-1", "script-2", auth.AlertsRead); other == token {
		t.Error("hai khoá trùng nhau")
	}
	list, err := f.store.Keys(t.Context(), "truc-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || list[0].Name != "script-1" || list[0].Owner != "truc-1" || list[0].ExpiresAt.Sub(list[0].CreatedAt) != 24*time.Hour ||
		!slices.Equal(list[0].Permissions, []auth.Permission{auth.AlertsRead}) || !list[0].LastUsedAt.IsZero() || !list[0].RevokedAt.IsZero() {
		t.Errorf("danh sách = %+v", list)
	}
}

// TestAPIKey_CreateRefuses: hạn bắt buộc và tối đa một năm; không xin được quyền chủ không có; tên phải đúng dạng và
// không trùng trong cùng chủ. Từ chối thì không có dòng nào được ghi.
func TestAPIKey_CreateRefuses(t *testing.T) {
	t.Parallel()
	f := newKeys(t)
	create(t, f.store, "xem-1", auth.RoleViewer)
	f.issue(t, "truc-1", "co-roi", auth.AlertsRead)
	read := []auth.Permission{auth.AlertsRead}
	for name, tt := range map[string]struct {
		owner, key string
		perms      []auth.Permission
		lifetime   time.Duration
		want       error
	}{
		"quyền chủ không có":   {"xem-1", "kk", []auth.Permission{auth.AlertsRead, auth.AlertsTriage}, time.Hour, auth.ErrNotGranted},
		"quyền không có thật":  {"truc-1", "kk", []auth.Permission{"moi.thu"}, time.Hour, auth.ErrNotGranted},
		"không quyền nào":      {"truc-1", "kk", nil, time.Hour, auth.ErrNotGranted},
		"hạn ngắn hơn một giờ": {"truc-1", "kk", read, time.Hour - time.Second, auth.ErrBadLifetime},
		"hạn dài hơn một năm":  {"truc-1", "kk", read, 365*24*time.Hour + time.Second, auth.ErrBadLifetime},
		"tên có chữ hoa":       {"truc-1", "Khoa", read, time.Hour, auth.ErrBadName},
		"tên có dấu gạch chéo": {"truc-1", "a/b", read, time.Hour, auth.ErrBadName},
		"tên trùng cùng chủ":   {"truc-1", "co-roi", read, time.Hour, auth.ErrExists},
		"không có người đó":    {"khong-ai", "kk", read, time.Hour, auth.ErrNotFound},
	} {
		t.Run(name, func(t *testing.T) {
			token, _, err := f.store.CreateKey(t.Context(), tt.owner, tt.key, tt.perms, tt.lifetime)
			if !errors.Is(err, tt.want) || token != "" {
				t.Errorf("CreateKey = %q, %v; muốn lỗi %v và không có khoá", token.Reveal(), err, tt.want)
			}
		})
	}
	var n int
	f.one(&n, "SELECT count(*) FROM siem.api_keys")
	if n != 1 {
		t.Errorf("kho có %d khoá, muốn 1", n)
	}
	// Người khác được dùng cùng tên; hạn đúng một năm thì được.
	if _, _, err := f.store.CreateKey(t.Context(), "xem-1", "co-roi", read, 365*24*time.Hour); err != nil {
		t.Errorf("cùng tên khác chủ, hạn đúng một năm: %v", err)
	}
}

// TestAPIKey_ExpiredAndRevoked: khoá quá hạn, đã thu hồi hay sai thì không là ai, và đó không phải lỗi.
func TestAPIKey_ExpiredAndRevoked(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := newKeys(t)
	token := f.issue(t, "truc-1", "script-1", auth.AlertsRead)
	for _, wrong := range []logging.Secret{
		"", "sgk_", "sgk_" + logging.Secret(strings.Repeat("A", 43)), logging.Secret(token.Reveal() + "x"),
		logging.Secret(strings.Replace(token.Reveal(), "sgk_", "sgo_", 1)),
	} {
		if p := f.lookup(t, wrong); p.Known() {
			t.Errorf("khoá sai %q được nhận", wrong.Reveal())
		}
	}
	f.sql(`UPDATE siem.api_keys SET created_at = now() - interval '2 hours', expires_at = now() - interval '1 second'`)
	if p := f.lookup(t, token); p.Known() {
		t.Error("khoá quá hạn vẫn dùng được")
	}

	other := f.issue(t, "truc-1", "script-2", auth.AlertsRead)
	for _, want := range []bool{true, false} {
		changed, err := f.store.RevokeKey(ctx, "truc-1", "script-2")
		if err != nil || changed != want {
			t.Errorf("RevokeKey = %v, %v; muốn %v", changed, err, want)
		}
	}
	if p := f.lookup(t, other); p.Known() {
		t.Error("khoá đã thu hồi vẫn dùng được")
	}
	if _, err := f.store.RevokeKey(ctx, "truc-1", "khong-co"); !errors.Is(err, auth.ErrNotFound) {
		t.Errorf("thu hồi khoá không có = %v, muốn ErrNotFound", err)
	}
}

// TestAPIKey_LastUsed: giờ dùng gần nhất được ghi ở lần đầu, và chỉ ghi lại khi đã cũ quá một phút, để mỗi yêu cầu
// không thành một lần ghi.
func TestAPIKey_LastUsed(t *testing.T) {
	t.Parallel()
	f := newKeys(t)
	token := f.issue(t, "truc-1", "script-1", auth.AlertsRead)
	// age trả số giây kể từ lần dùng được ghi, -1 khi chưa ghi.
	age := func() float64 {
		t.Helper()
		var s float64
		f.one(&s, "SELECT coalesce(extract(epoch FROM now() - last_used_at), -1) FROM siem.api_keys")
		return s
	}
	f.lookup(t, token)
	if a := age(); a < 0 || a > 5 {
		t.Fatalf("lần đầu: %v giây", a)
	}
	f.sql(`UPDATE siem.api_keys SET last_used_at = now() - interval '30 seconds'`)
	f.lookup(t, token)
	if a := age(); a < 29 {
		t.Errorf("mới dùng 30 giây trước mà đã ghi lại: %v giây", a)
	}
	f.sql(`UPDATE siem.api_keys SET last_used_at = now() - interval '2 minutes'`)
	f.lookup(t, token)
	if a := age(); a > 5 {
		t.Errorf("cũ hai phút mà không ghi lại: %v giây", a)
	}
}

// TestRoles_APIKeyRights_T54: role của api tạo được khoá và thu hồi được, không đổi được thứ gì khác của một khoá đã có
// (quyền, hạn, chủ, tên, băm) và không xoá được. siem_app không thấy bảng khoá.
func TestRoles_APIKeyRights_T54(t *testing.T) {
	t.Parallel()
	f := newKeys(t)
	f.issue(t, "truc-1", "script-1", auth.AlertsRead)
	newKey := `INSERT INTO siem.api_keys (key_id, token_sha256, name, owner_id, permissions, expires_at)
		SELECT gen_random_uuid(), sha256('x'), 'gia', user_id, '{alerts.read}', now() + interval '1 day' FROM siem.users LIMIT 1`
	// Câu chạy theo thứ tự: tạo một khoá trước rồi mới thu hồi chính nó. code rỗng là được phép.
	type attempt struct{ statement, code string }
	for role, attempts := range map[string][]attempt{
		"siem_api": {
			{newKey, ""},
			{`UPDATE siem.api_keys SET revoked_at = now() WHERE name = 'gia'`, ""},
			{`UPDATE siem.api_keys SET expires_at = now() + interval '300 days'`, "42501"},
			{`UPDATE siem.api_keys SET permissions = '{alerts.triage}'`, "42501"},
			{`UPDATE siem.api_keys SET owner_id = gen_random_uuid()`, "42501"},
			{`UPDATE siem.api_keys SET name = 'khac'`, "42501"},
			{`UPDATE siem.api_keys SET token_sha256 = sha256('y')`, "42501"},
			{`DELETE FROM siem.api_keys`, "42501"},
		},
		"siem_app": {
			{`SELECT 1 FROM siem.api_keys`, "42501"},
			{newKey, "42501"},
			{`UPDATE siem.api_keys SET last_used_at = now()`, "42501"},
		},
	} {
		pool, err := pgdb.Open(t.Context(), testkit.PostgresDSNAs(t, f.admin, role, testkit.PostgresServicePassword))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pool.Close)
		for _, a := range attempts {
			_, err := pool.Exec(t.Context(), a.statement)
			code := ""
			if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok {
				code = pgErr.Code
			} else if err != nil {
				code = err.Error()
			}
			if code != a.code {
				t.Errorf("%s chạy %q: %v, muốn mã lỗi %q", role, a.statement, err, a.code)
			}
		}
	}
}

// TestRoles_UnrevokeRefused_T54: khoá đã thu hồi thì không ai đặt lại được revoked_at, kể cả siem_api là role ghi được
// cột đó và cả tài khoản quản trị: trigger chặn, không chỉ quyền theo cột.
func TestRoles_UnrevokeRefused_T54(t *testing.T) {
	t.Parallel()
	f := newKeys(t)
	f.issue(t, "truc-1", "script-1", auth.AlertsRead)
	f.sql(`UPDATE siem.api_keys SET revoked_at = now()`)
	for _, role := range []string{"siem_api", ""} {
		dsn := f.admin
		if role != "" {
			dsn = testkit.PostgresDSNAs(t, f.admin, role, testkit.PostgresServicePassword)
		}
		pool, err := pgdb.Open(t.Context(), dsn)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pool.Close)
		for _, statement := range []string{
			`UPDATE siem.api_keys SET revoked_at = NULL`,
			`UPDATE siem.api_keys SET revoked_at = revoked_at + interval '1 year'`,
		} {
			_, err := pool.Exec(t.Context(), statement)
			if pgErr, ok := errors.AsType[*pgconn.PgError](err); !ok || pgErr.Code != "23514" {
				t.Errorf("%q chạy %q: %v, muốn bị trigger từ chối", role, statement, err)
			}
		}
	}
}

// TestCurrent_Owner_INV09: quyền cho việc chạy sau, như câu tìm chạy nền. Người bị khoá, khoá thu hồi, hay khoá của
// người khác thì không còn ai; qua khoá thì chỉ được phần giao.
func TestCurrent_Owner_INV09(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := newKeys(t)
	create(t, f.store, "xem-1", auth.RoleViewer)
	token := f.issue(t, "truc-1", "script-1", auth.AlertsRead)
	key := f.lookup(t, token)
	var other uuid.UUID
	f.one(&other, "SELECT user_id FROM siem.users WHERE login = 'xem-1'")

	// current hỏi quyền và dừng bài khi không hỏi được.
	current := func(user, keyID uuid.UUID) auth.Principal {
		t.Helper()
		p, err := f.keys.Current(ctx, user, keyID)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	if p := current(key.UserID, uuid.Nil); p.Actor != "truc-1" || !p.Allows(auth.AlertsTriage) || !p.Allows(auth.EventsSearch) {
		t.Errorf("qua phiên = %+v", p)
	}
	// Câu tìm chạy nền tính hour(), weekday() theo múi giờ của bản cài, dù đặt bằng phiên hay bằng khoá (ADR-0048).
	f.sql(`INSERT INTO siem.install (install_id, profile, time_zone) VALUES (gen_random_uuid(), 'lab', 'Asia/Ho_Chi_Minh')`)
	for _, keyID := range []uuid.UUID{uuid.Nil, key.KeyID} {
		if p := current(key.UserID, keyID); p.TimeZone != "Asia/Ho_Chi_Minh" {
			t.Errorf("múi giờ qua khoá %s = %q", keyID, p.TimeZone)
		}
	}
	if p := current(key.UserID, key.KeyID); p.Actor != "key:truc-1/script-1" || !slices.Equal(allowed(p), []auth.Permission{auth.AlertsRead}) {
		t.Errorf("qua khoá = %+v", p)
	}
	if p := current(other, key.KeyID); p.Known() {
		t.Errorf("khoá của người khác vẫn ra %+v", p)
	}
	if p := current(uuid.New(), uuid.Nil); p.Known() {
		t.Errorf("người không có vẫn ra %+v", p)
	}
	if _, err := f.store.RevokeKey(ctx, "truc-1", "script-1"); err != nil {
		t.Fatal(err)
	}
	if p := current(key.UserID, key.KeyID); p.Known() {
		t.Errorf("khoá đã thu hồi vẫn ra %+v", p)
	}
	if _, err := f.store.SetDisabled(ctx, "truc-1", true); err != nil {
		t.Fatal(err)
	}
	if p := current(key.UserID, uuid.Nil); p.Known() {
		t.Errorf("người bị khoá vẫn ra %+v", p)
	}
}
