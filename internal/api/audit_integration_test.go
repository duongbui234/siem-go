//go:build integration

package api_test

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/search"
)

// Seam: api.Handler trên PostgreSQL thật, đăng nhập bằng siem_api như bản cài (LLD 07 mục 3.6).

// TestAudit_EveryMutatingRoute đi qua mọi đường đổi trạng thái của bảng: đúng một dòng kiểm toán mỗi thay đổi, mang
// đúng người, thao tác, đối tượng, địa chỉ và mã yêu cầu; làm lại không đổi gì hay bị từ chối thì không thêm dòng;
// không ghi được kiểm toán thì trạng thái không đổi. Đường đổi trạng thái thêm sau mà chưa có ở đây thì bài đỏ.
func TestAudit_EveryMutatingRoute(t *testing.T) {
	t.Parallel()
	admin, cfg := targetEnv(t)
	id := recordAlert(t, admin)
	pool, err := pgdb.Open(t.Context(), cfg.PostgresDSN)
	if err != nil {
		t.Fatalf("pool siem_api: %v", err)
	}
	t.Cleanup(pool.Close)
	denials := audit.NewFolder(audit.Writer(pool), slog.New(slog.DiscardHandler))
	// Khoá thật, không phải testKeys: câu tìm mang mã của người đặt, và người đó phải có trong bảng.
	keys := auth.NewAuthenticator(pool, denials)
	searches, err := search.New(search.Config{
		DB: pool, Store: query.Store{Scanner: emptyScanner{}}, Lookup: emptyScanner{}, Owners: keys, Limits: search.DefaultLimits(install.Lab),
		Log: slog.New(slog.DiscardHandler), Metrics: prometheus.NewRegistry(),
	})
	if err != nil {
		t.Fatal(err)
	}
	h, err := api.NewHandler(api.HandlerConfig{
		Key: keys.Key, Alerts: alert.NewStore(pool), Triage: api.NewTriage(pool), Searches: searches, Rules: api.NewRules(pool),
		Log: slog.New(slog.DiscardHandler), Denials: denials,
	})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.Connect(t.Context(), admin.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })

	// sendTo gửi một yêu cầu theo pattern trên đối tượng object, trả mã và mã yêu cầu.
	sendTo := func(pattern, object, body string) (int, string) {
		t.Helper()
		method, path, _ := strings.Cut(pattern, " ")
		r := newRequest(t, method, strings.ReplaceAll(path, "{id}", object), io.NopCloser(strings.NewReader(body)))
		r.Header.Set("Authorization", "Bearer "+serviceKey.Reveal())
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code, w.Header().Get("X-Request-Id")
	}
	// send là sendTo trên cảnh báo của bài.
	send := func(pattern, body string) (int, string) {
		t.Helper()
		return sendTo(pattern, id, body)
	}
	rows := func() []audit.Row {
		t.Helper()
		out, err := audit.List(t.Context(), conn, 100)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	status := func() string {
		t.Helper()
		var s string
		if err := conn.QueryRow(t.Context(), "SELECT status FROM siem.alerts WHERE alert_id = $1", id).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}

	// Thân của từng đường đổi trạng thái, theo thứ tự chạy.
	steps := []struct{ pattern, body, detail string }{
		{"POST /v1/alerts/{id}/ack", "", "{}"},
		{"POST /v1/alerts/{id}/close", `{"verdict":"benign","note":"ghi chú không được vào kiểm toán"}`, `{"verdict":"benign"}`},
	}
	// Các đường của câu tìm thử riêng ở cuối: đối tượng của chúng sinh ra trong lúc thử.
	const (
		searchPattern = "POST /v1/searches"
		cancelPattern = "DELETE /v1/searches/{id}"
		savePattern   = "POST /v1/saved-searches"
		unsavePattern = "DELETE /v1/saved-searches/{id}"
		// Ba đường sửa luật cũng thử riêng: chúng cần một người mang vai trò admin.
		rulePattern   = "PUT /v1/rules/{id}"
		createPattern = "POST /v1/rules"
		modePattern   = "POST /v1/rules/{id}/mode"
	)
	for _, route := range h.Routes() {
		method, _, _ := strings.Cut(route.Pattern, " ")
		separate := slices.Contains([]string{searchPattern, cancelPattern, savePattern, unsavePattern, rulePattern, createPattern, modePattern}, route.Pattern)
		if method != http.MethodGet && !separate && !containsPattern(steps, route.Pattern) {
			t.Errorf("đường %q đổi trạng thái mà bài này chưa thử", route.Pattern)
		}
	}

	// Ghi kiểm toán hỏng thì cảnh báo giữ nguyên.
	exec(t, conn, "ALTER TABLE siem.audit_log ADD CONSTRAINT chan CHECK (false) NOT VALID")
	if code, _ := send(steps[0].pattern, ""); code < 500 {
		t.Errorf("không ghi được kiểm toán mà trả %d", code)
	}
	if status() != "new" || len(rows()) != 0 {
		t.Errorf("cảnh báo %s, %d dòng; muốn không đổi gì", status(), len(rows()))
	}
	exec(t, conn, "ALTER TABLE siem.audit_log DROP CONSTRAINT chan")

	for i, step := range steps {
		code, requestID := send(step.pattern, step.body)
		if code != http.StatusOK {
			t.Fatalf("%s = %d", step.pattern, code)
		}
		got := rows()
		if len(got) != i+1 {
			t.Fatalf("%s: %d dòng, muốn %d", step.pattern, len(got), i+1)
		}
		want := audit.Row{Actor: "key:truc-1/script-1", Object: id, ClientIP: "192.0.2.1", RequestID: requestID, Detail: step.detail}
		last := got[len(got)-1]
		want.Action = actionOf(t, h, step.pattern)
		if last.Actor != want.Actor || last.Action != want.Action || last.Object != want.Object || last.Result != audit.OK ||
			last.ClientIP != want.ClientIP || last.RequestID != want.RequestID || last.Detail != want.Detail {
			t.Errorf("%s: dòng %+v, muốn %+v", step.pattern, last, want)
		}
		if code, _ := send(step.pattern, step.body); code != http.StatusOK || len(rows()) != i+1 {
			t.Errorf("%s lần hai = %d, %d dòng; muốn 200 và không thêm", step.pattern, code, len(rows()))
		}
	}
	// Thao tác bị từ chối vì cảnh báo đã đóng: không đổi, không thêm dòng.
	for _, refused := range []struct{ pattern, body string }{
		{steps[0].pattern, ""},
		{steps[1].pattern, `{"verdict":"true_positive"}`},
	} {
		if code, _ := send(refused.pattern, refused.body); code != http.StatusConflict || len(rows()) != len(steps) {
			t.Errorf("%s trên cảnh báo đã đóng = %d, %d dòng", refused.pattern, code, len(rows()))
		}
	}

	// Đặt câu tìm: ghi kiểm toán hỏng thì không có câu; mỗi lần đặt một dòng events.search mang nguyên câu; câu sai
	// không để lại gì.
	const body = `{"query":"*","earliest":"2026-01-01T00:00:00Z","latest":"2026-01-02T00:00:00Z"}`
	before := len(rows())
	count := func() (n int) {
		t.Helper()
		if err := conn.QueryRow(t.Context(), "SELECT count(*) FROM siem.searches").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	exec(t, conn, "ALTER TABLE siem.audit_log ADD CONSTRAINT chan CHECK (false) NOT VALID")
	if code, _ := send(searchPattern, body); code < 500 {
		t.Errorf("không ghi được kiểm toán mà trả %d", code)
	}
	if count() != 0 || len(rows()) != before {
		t.Errorf("%d câu, %d dòng; muốn không có gì", count(), len(rows())-before)
	}
	exec(t, conn, "ALTER TABLE siem.audit_log DROP CONSTRAINT chan")

	code, requestID := send(searchPattern, body)
	var searchID string
	if err := conn.QueryRow(t.Context(), "SELECT search_id::text FROM siem.searches").Scan(&searchID); code != http.StatusAccepted || err != nil {
		t.Fatalf("%s = %d, %v", searchPattern, code, err)
	}
	got := rows()
	last := got[len(got)-1]
	if len(got) != before+1 || last.Actor != "key:truc-1/script-1" || last.Action != actionOf(t, h, searchPattern) || last.Object != searchID ||
		last.Result != audit.OK || last.ClientIP != "192.0.2.1" || last.RequestID != requestID ||
		last.Detail != `{"earliest":"2026-01-01T00:00:00Z","latest":"2026-01-02T00:00:00Z","query":"*"}` {
		t.Errorf("%s: %d dòng mới, dòng cuối %+v", searchPattern, len(got)-before, last)
	}
	if code, _ := send(searchPattern, `{"query":"| | |"}`); code != http.StatusBadRequest || len(rows()) != before+1 || count() != 1 {
		t.Errorf("câu sai = %d, %d câu", code, count())
	}

	// Huỷ, lưu, xoá câu đã lưu: mỗi đường một dòng khi đổi được, không đổi gì khi không ghi được kiểm toán, không thêm
	// dòng khi làm lại.
	one := func(sql string) (out string) {
		t.Helper()
		if err := conn.QueryRow(t.Context(), sql).Scan(&out); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
		return out
	}
	for _, step := range []struct {
		pattern, body string
		object        func() string // đối tượng của yêu cầu, hỏi ngay trước khi gửi
		state         string        // câu SQL trả trạng thái mà đường này đổi
		status, again int
		detail        string
	}{
		{
			pattern: cancelPattern, object: func() string { return searchID },
			state: "SELECT state FROM siem.searches", status: http.StatusNoContent, again: http.StatusNoContent, detail: "{}",
		},
		{
			pattern: savePattern, body: `{"name":"a","query":"*"}`,
			state: "SELECT count(*)::text FROM siem.saved_searches", status: http.StatusCreated, again: http.StatusConflict,
			detail: `{"name":"a","query":"*"}`,
		},
		{
			pattern: unsavePattern, object: func() string { return one("SELECT saved_id::text FROM siem.saved_searches") },
			state: "SELECT count(*)::text FROM siem.saved_searches", status: http.StatusNoContent, again: http.StatusNotFound,
			detail: `{"name":"a"}`,
		},
	} {
		object := ""
		if step.object != nil {
			object = step.object()
		}
		before, state := len(rows()), one(step.state)
		exec(t, conn, "ALTER TABLE siem.audit_log ADD CONSTRAINT chan CHECK (false) NOT VALID")
		if code, _ := sendTo(step.pattern, object, step.body); code < 500 {
			t.Errorf("%s không ghi được kiểm toán mà trả %d", step.pattern, code)
		}
		if got := one(step.state); got != state || len(rows()) != before {
			t.Errorf("%s: trạng thái %s → %s, thêm %d dòng; muốn không đổi gì", step.pattern, state, got, len(rows())-before)
		}
		exec(t, conn, "ALTER TABLE siem.audit_log DROP CONSTRAINT chan")

		code, requestID := sendTo(step.pattern, object, step.body)
		got := rows()
		if code != step.status || len(got) != before+1 {
			t.Fatalf("%s = %d, thêm %d dòng", step.pattern, code, len(got)-before)
		}
		if object == "" { // đường tạo: đối tượng là thứ vừa sinh ra
			object = one("SELECT saved_id::text FROM siem.saved_searches")
		}
		last := got[len(got)-1]
		if last.Actor != "key:truc-1/script-1" || last.Action != actionOf(t, h, step.pattern) || last.Object != object || last.Result != audit.OK ||
			last.ClientIP != "192.0.2.1" || last.RequestID != requestID || last.Detail != step.detail {
			t.Errorf("%s: dòng %+v", step.pattern, last)
		}
		if code, _ := sendTo(step.pattern, object, step.body); code != step.again || len(rows()) != before+1 {
			t.Errorf("%s lần hai = %d, thêm %d dòng; muốn %d và không thêm", step.pattern, code, len(rows())-before-1, step.again)
		}
	}
	auditRuleEdit(t, h, conn, rows)

	if rep, err := audit.Verify(t.Context(), conn); err != nil || rep.Broken != 0 {
		t.Errorf("chuỗi kiểm toán: %+v, %v", rep, err)
	}
}

// auditRuleEdit là phần sửa luật của TestAudit_EveryMutatingRoute: không ghi được kiểm toán thì luật giữ bản cũ; sửa
// được thì đúng một dòng mang số phiên bản cũ và mới, không mang nội dung luật; gửi lại cùng thân (người thứ hai sửa
// đè lên bản đã cũ) là 409 và không thêm dòng.
func auditRuleEdit(t *testing.T, h http.Handler, conn *pgx.Conn, rows func() []audit.Row) {
	t.Helper()
	bundled, err := detect.LoadDir("../../content/rules")
	if err != nil {
		t.Fatalf("LoadDir: %v", err)
	}
	if err := pgx.BeginFunc(t.Context(), conn, func(tx pgx.Tx) error {
		_, err := detect.Seed(t.Context(), tx, bundled)
		return err
	}); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	key := logging.Secret("sgk_" + strings.Repeat("B", 43))
	exec(t, conn, `INSERT INTO siem.users (user_id, login, role_id, password_hash)
		VALUES (gen_random_uuid(), 'quan-1', 'admin', '$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0c2FsdA$a2V5')`)
	exec(t, conn, `INSERT INTO siem.api_keys (key_id, token_sha256, name, owner_id, permissions, expires_at)
		SELECT gen_random_uuid(), sha256(convert_to($1, 'UTF8')), 'script-2', user_id, '{rules.read,rules.draft,rules.publish}',
		now() + interval '1 day' FROM siem.users WHERE login = 'quan-1'`, key.Reveal())

	file, err := os.ReadFile("../../content/rules/do-mat-khau.yaml")
	if err != nil {
		t.Fatal(err)
	}
	edited := strings.Replace(string(file), "version: 1", "version: 2", 1)
	// put gửi bản sửa bằng khoá của quan-1, trả mã và mã yêu cầu.
	put := func() (int, string) {
		t.Helper()
		r := newRequest(t, http.MethodPut, "/v1/rules/do-mat-khau", strings.NewReader(edited))
		r.Header.Set("Authorization", "Bearer "+key.Reveal())
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code, w.Header().Get("X-Request-Id")
	}
	version := func() (n int) {
		t.Helper()
		if err := conn.QueryRow(t.Context(), "SELECT version FROM siem.rules WHERE rule_id = 'do-mat-khau'").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	before := len(rows())
	exec(t, conn, "ALTER TABLE siem.audit_log ADD CONSTRAINT chan CHECK (false) NOT VALID")
	if code, _ := put(); code < 500 {
		t.Errorf("không ghi được kiểm toán mà trả %d", code)
	}
	if version() != 1 || len(rows()) != before {
		t.Errorf("bản %d, thêm %d dòng; muốn không đổi gì", version(), len(rows())-before)
	}
	exec(t, conn, "ALTER TABLE siem.audit_log DROP CONSTRAINT chan")

	code, requestID := put()
	got := rows()
	if code != http.StatusOK || version() != 2 || len(got) != before+1 {
		t.Fatalf("PUT = %d, bản %d, thêm %d dòng", code, version(), len(got)-before)
	}
	last := got[len(got)-1]
	if last.Actor != "key:quan-1/script-2" || last.Action != api.ActionRuleUpdate || last.Object != "do-mat-khau" || last.Result != audit.OK ||
		last.ClientIP != "192.0.2.1" || last.RequestID != requestID || last.Detail != `{"from":1,"to":2}` {
		t.Errorf("dòng %+v", last)
	}
	if code, _ := put(); code != http.StatusConflict || version() != 2 || len(rows()) != before+1 {
		t.Errorf("sửa đè bản cũ = %d, bản %d, thêm %d dòng; muốn 409 và không thêm", code, version(), len(rows())-before-1)
	}
	auditRuleModes(t, h, conn, rows, key)
}

// auditRuleModes thử tạo luật và đổi chế độ bằng khoá key của người có rules.publish: không ghi được kiểm toán thì
// không tạo, không đổi; làm được thì đúng một dòng mang số phiên bản và chế độ; bị từ chối (mã đã có, chuyển không
// hợp lệ) hay đổi sang chế độ đang có thì không thêm dòng.
func auditRuleModes(t *testing.T, h http.Handler, conn *pgx.Conn, rows func() []audit.Row, key logging.Secret) {
	t.Helper()
	const newRule = "id: moi\nversion: 1\nname: Luật mới\nseverity: low\nmode: draft\nevery: 1m\nwindow: 5m\n" +
		"entity: [src_endpoint.ip]\nquery: '* | stats count() as n by src_endpoint.ip | where n > 3'\n"
	// post gửi body tới path, trả mã và mã yêu cầu.
	post := func(path, body string) (int, string) {
		t.Helper()
		r := newRequest(t, http.MethodPost, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+key.Reveal())
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code, w.Header().Get("X-Request-Id")
	}
	// table đọc mọi luật thành "mã bản chế-độ", để so cả bảng trước và sau.
	table := func() (out string) {
		t.Helper()
		err := conn.QueryRow(t.Context(),
			`SELECT string_agg(rule_id || ' ' || version || ' ' || mode, ', ' ORDER BY rule_id) FROM siem.rules`).Scan(&out)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	for _, step := range []struct {
		path, body, action, object, detail string
	}{
		{
			path: "/v1/rules", body: newRule, action: api.ActionRuleCreate, object: "moi",
			detail: `{"mode_to":"draft","to":1}`,
		},
		{
			path: "/v1/rules/do-mat-khau/mode", body: `{"mode":"record"}`, action: api.ActionRuleMode, object: "do-mat-khau",
			detail: `{"from":2,"mode_from":"alert","mode_to":"record","to":3}`,
		},
		{
			path: "/v1/rules/moi/mode", body: `{"mode":"record"}`, action: api.ActionRuleMode, object: "moi",
			detail: `{"from":1,"mode_from":"draft","mode_to":"record","to":2}`,
		},
	} {
		before, state := len(rows()), table()
		exec(t, conn, "ALTER TABLE siem.audit_log ADD CONSTRAINT chan CHECK (false) NOT VALID")
		if code, _ := post(step.path, step.body); code < 500 {
			t.Errorf("%s không ghi được kiểm toán mà trả %d", step.path, code)
		}
		if got := table(); got != state || len(rows()) != before {
			t.Errorf("%s: bảng %s → %s, thêm %d dòng; muốn không đổi gì", step.path, state, got, len(rows())-before)
		}
		exec(t, conn, "ALTER TABLE siem.audit_log DROP CONSTRAINT chan")

		code, requestID := post(step.path, step.body)
		got := rows()
		if code != http.StatusOK || len(got) != before+1 {
			t.Fatalf("%s = %d, thêm %d dòng", step.path, code, len(got)-before)
		}
		last := got[len(got)-1]
		if last.Actor != "key:quan-1/script-2" || last.Action != step.action || last.Object != step.object || last.Result != audit.OK ||
			last.ClientIP != "192.0.2.1" || last.RequestID != requestID || last.Detail != step.detail {
			t.Errorf("%s: dòng %+v", step.path, last)
		}
		switch step.action {
		case api.ActionRuleMode:
			// Đổi sang chế độ đang có: 200, không thêm phiên bản, không thêm dòng.
			state = table()
			if code, _ := post(step.path, step.body); code != http.StatusOK || table() != state || len(rows()) != before+1 {
				t.Errorf("%s lần hai = %d, bảng %s", step.path, code, table())
			}
		default:
			if code, _ := post(step.path, step.body); code != http.StatusConflict || len(rows()) != before+1 {
				t.Errorf("%s với mã đã có = %d", step.path, code)
			}
		}
	}

	// record sang draft rồi draft sang alert: chuyển không hợp lệ là 409, không đổi gì, không thêm dòng.
	if code, _ := post("/v1/rules/moi/mode", `{"mode":"draft"}`); code != http.StatusOK {
		t.Fatalf("record sang draft = %d", code)
	}
	before, state := len(rows()), table()
	if code, _ := post("/v1/rules/moi/mode", `{"mode":"alert"}`); code != http.StatusConflict || table() != state || len(rows()) != before {
		t.Errorf("draft sang alert = %d, bảng %s", code, table())
	}
}

// containsPattern cho biết steps có thử đường pattern không.
func containsPattern(steps []struct{ pattern, body, detail string }, pattern string) bool {
	for _, s := range steps {
		if s.pattern == pattern {
			return true
		}
	}
	return false
}

// actionOf trả Action mà bảng đường khai cho pattern.
func actionOf(t *testing.T, h *api.Handler, pattern string) string {
	t.Helper()
	for _, r := range h.Routes() {
		if r.Pattern == pattern {
			return r.Action
		}
	}
	t.Fatalf("bảng không có đường %q", pattern)
	return ""
}

// exec chạy một câu SQL bằng tài khoản quản trị.
func exec(t *testing.T, conn *pgx.Conn, sql string, args ...any) {
	t.Helper()
	if _, err := conn.Exec(t.Context(), sql, args...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}
