//go:build integration

package api_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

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
	"github.com/duongbui234/siem-go/internal/platform/secretbox"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/search"
)

// Seam: api.Handler trên PostgreSQL thật, đăng nhập bằng siem_api như bản cài (LLD 07 mục 3.6).

// testInstallKey là khoá bản cài của các bài, để dựng auth.Authenticator.
func testInstallKey(t *testing.T) secretbox.Key {
	t.Helper()
	key, err := secretbox.ParseKey(logging.Secret(strings.Repeat("1ab0", 16)))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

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
	keys := auth.NewAuthenticator(pool, denials, testInstallKey(t), nil)
	searches, err := search.New(search.Config{
		DB: pool, Store: query.Store{Scanner: emptyScanner{}}, Lookup: emptyScanner{}, Owners: keys, Limits: search.DefaultLimits(install.Lab),
		// Bài chỉ đặt lần thử, không chạy vòng nhận, nên bộ thử không bao giờ được gọi.
		Backtest: func(context.Context, []byte, query.TimeRange, query.Sources, *time.Location) (query.Table, error) {
			return query.Table{}, nil
		},
		Log: slog.New(slog.DiscardHandler), Metrics: prometheus.NewRegistry(),
	})
	if err != nil {
		t.Fatal(err)
	}
	h, err := api.NewHandler(api.HandlerConfig{
		Key: keys.Key, Alerts: alert.NewStore(pool), Triage: api.NewTriage(pool), Searches: searches, Rules: api.NewRules(pool),
		Exceptions: api.NewExceptions(pool),
		Log:        slog.New(slog.DiscardHandler), Denials: denials,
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
		testPattern   = "POST /v1/rules/{id}/test"
		// Hai đường của ngoại lệ cũng cần người đó.
		exceptPattern   = "POST /v1/exceptions"
		unexceptPattern = "DELETE /v1/exceptions/{id}"
	)
	for _, route := range h.Routes() {
		method, _, _ := strings.Cut(route.Pattern, " ")
		separate := slices.Contains([]string{searchPattern, cancelPattern, savePattern, unsavePattern, rulePattern, createPattern, modePattern, testPattern, exceptPattern, unexceptPattern}, route.Pattern)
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
	// Khoá của quản trị chỉ chạy khi họ đã có mã hai lớp (LLD 10 mục 3.1); ô này chỉ cần khác NULL.
	exec(t, conn, `INSERT INTO siem.users (user_id, login, role_id, password_hash, totp_secret)
		VALUES (gen_random_uuid(), 'quan-1', 'admin', '$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0c2FsdA$a2V5', '\x00')`)
	exec(t, conn, `INSERT INTO siem.api_keys (key_id, token_sha256, name, owner_id, permissions, expires_at)
		SELECT gen_random_uuid(), sha256(convert_to($1, 'UTF8')), 'script-2', user_id, '{rules.read,rules.draft,rules.publish,exceptions.write,events.search}',
		now() + interval '1 day' FROM siem.users WHERE login = 'quan-1'`, key.Reveal())

	file, err := os.ReadFile("../../content/rules/do-mat-khau.yaml")
	if err != nil {
		t.Fatal(err)
	}
	edited := strings.Replace(string(file), "version: 2", "version: 3", 1)
	if edited == string(file) {
		t.Fatal("do-mat-khau đi kèm không còn là bản 2: sửa các số bản trong bài này")
	}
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
	if version() != 2 || len(rows()) != before {
		t.Errorf("bản %d, thêm %d dòng; muốn không đổi gì", version(), len(rows())-before)
	}
	exec(t, conn, "ALTER TABLE siem.audit_log DROP CONSTRAINT chan")

	code, requestID := put()
	got := rows()
	if code != http.StatusOK || version() != 3 || len(got) != before+1 {
		t.Fatalf("PUT = %d, bản %d, thêm %d dòng", code, version(), len(got)-before)
	}
	last := got[len(got)-1]
	if last.Actor != "key:quan-1/script-2" || last.Action != api.ActionRuleUpdate || last.Object != "do-mat-khau" || last.Result != audit.OK ||
		last.ClientIP != "192.0.2.1" || last.RequestID != requestID || last.Detail != `{"from":2,"to":3}` {
		t.Errorf("dòng %+v", last)
	}
	if code, _ := put(); code != http.StatusConflict || version() != 3 || len(rows()) != before+1 {
		t.Errorf("sửa đè bản cũ = %d, bản %d, thêm %d dòng; muốn 409 và không thêm", code, version(), len(rows())-before-1)
	}
	auditRuleModes(t, h, conn, rows, key)
	auditExceptions(t, h, conn, rows, key)
	auditBacktest(t, h, conn, rows, key)
}

// auditBacktest thử đặt một lần thử luật bằng khoá key: không ghi được kiểm toán thì không có câu tìm; đặt được thì đúng
// một dòng events.search nói đó là lần thử, của luật nào và bao nhiêu ngày.
func auditBacktest(t *testing.T, h http.Handler, conn *pgx.Conn, rows func() []audit.Row, key logging.Secret) {
	t.Helper()
	// post đặt một lần thử 7 ngày.
	post := func() *httptest.ResponseRecorder {
		t.Helper()
		r := newRequest(t, http.MethodPost, "/v1/rules/do-mat-khau/test", strings.NewReader(`{"days":7}`))
		r.Header.Set("Authorization", "Bearer "+key.Reveal())
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	// asked đếm số lần thử đã vào hàng chờ.
	asked := func() (n int) {
		t.Helper()
		if err := conn.QueryRow(t.Context(), "SELECT count(*) FROM siem.searches WHERE kind = 'backtest'").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := len(rows())
	exec(t, conn, "ALTER TABLE siem.audit_log ADD CONSTRAINT chan CHECK (false) NOT VALID")
	if w := post(); w.Code < 500 || asked() != 0 || len(rows()) != before {
		t.Errorf("không ghi được kiểm toán: %d, %d lần thử, thêm %d dòng", w.Code, asked(), len(rows())-before)
	}
	exec(t, conn, "ALTER TABLE siem.audit_log DROP CONSTRAINT chan")

	w := post()
	got := rows()
	if w.Code != http.StatusAccepted || asked() != 1 || len(got) != before+1 {
		t.Fatalf("POST = %d %s, %d lần thử, thêm %d dòng", w.Code, w.Body, asked(), len(got)-before)
	}
	last := got[len(got)-1]
	var detail map[string]string
	if err := json.Unmarshal([]byte(last.Detail), &detail); err != nil {
		t.Fatal(err)
	}
	if last.Actor != "key:quan-1/script-2" || last.Action != search.Action || "/v1/searches/"+last.Object != w.Header().Get("Location") ||
		last.Result != audit.OK || last.RequestID != w.Header().Get("X-Request-Id") ||
		detail["kind"] != "backtest" || detail["rule"] != "do-mat-khau" || detail["days"] != "7" || detail["query"] == "" {
		t.Errorf("dòng %+v", last)
	}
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
			detail: `{"from":3,"mode_from":"alert","mode_to":"record","to":4}`,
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

		ok := http.StatusOK
		if step.action == api.ActionRuleCreate {
			ok = http.StatusCreated
		}
		code, requestID := post(step.path, step.body)
		got := rows()
		if code != ok || len(got) != before+1 {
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

// auditExceptions thử tạo và tắt ngoại lệ bằng khoá key: không ghi được kiểm toán thì không tạo, không tắt; làm được
// thì đúng một dòng, dòng tạo mang luật, điều kiện và hạn mà không mang lý do; điều kiện sai hay tắt lần hai không thêm
// dòng.
func auditExceptions(t *testing.T, h http.Handler, conn *pgx.Conn, rows func() []audit.Row, key logging.Secret) {
	t.Helper()
	// send gửi một yêu cầu bằng key, trả phản hồi.
	send := func(method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		r := newRequest(t, method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+key.Reveal())
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	// table đọc "số ngoại lệ, số đang bật".
	table := func() (out string) {
		t.Helper()
		err := conn.QueryRow(t.Context(),
			`SELECT count(*) || ' ' || count(*) FILTER (WHERE disabled_at IS NULL) FROM siem.exceptions`).Scan(&out)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	// failing gửi yêu cầu lúc bảng kiểm toán không nhận dòng nào: phải lỗi và không đổi gì.
	failing := func(method, path, body string) {
		t.Helper()
		before, state := len(rows()), table()
		exec(t, conn, "ALTER TABLE siem.audit_log ADD CONSTRAINT chan CHECK (false) NOT VALID")
		if w := send(method, path, body); w.Code < 500 {
			t.Errorf("%s %s không ghi được kiểm toán mà trả %d", method, path, w.Code)
		}
		if got := table(); got != state || len(rows()) != before {
			t.Errorf("%s %s: ngoại lệ %s → %s, thêm %d dòng; muốn không đổi gì", method, path, state, got, len(rows())-before)
		}
		exec(t, conn, "ALTER TABLE siem.audit_log DROP CONSTRAINT chan")
	}
	// last kiểm rằng từ lúc có before dòng đã thêm đúng một dòng như want.
	last := func(before int, w *httptest.ResponseRecorder, action, object, detail string) {
		t.Helper()
		got := rows()
		if len(got) != before+1 {
			t.Fatalf("%s: thêm %d dòng", action, len(got)-before)
		}
		row := got[len(got)-1]
		if row.Actor != "key:quan-1/script-2" || row.Action != action || row.Object != object || row.Result != audit.OK ||
			row.ClientIP != "192.0.2.1" || row.RequestID != w.Header().Get("X-Request-Id") || row.Detail != detail {
			t.Errorf("%s: dòng %+v", action, row)
		}
	}

	expires := time.Now().Add(24 * time.Hour).UTC().Truncate(time.Second).Format(time.RFC3339)
	body := `{"rule_id":"do-mat-khau","condition":"src_endpoint.ip=10.0.0.7","reason":"lý do không được vào kiểm toán","expires_at":"` + expires + `"}`
	failing(http.MethodPost, "/v1/exceptions", body)
	before := len(rows())
	created := send(http.MethodPost, "/v1/exceptions", body)
	var answer struct {
		ExceptionID string `json:"exception_id"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &answer); created.Code != http.StatusCreated || err != nil {
		t.Fatalf("POST = %d %s, %v", created.Code, created.Body, err)
	}
	last(before, created, api.ActionExceptionCreate, answer.ExceptionID,
		`{"condition":"src_endpoint.ip=10.0.0.7","expires_at":"`+expires+`","rule_id":"do-mat-khau"}`)
	if w := send(http.MethodPost, "/v1/exceptions", strings.Replace(body, "src_endpoint.ip", "cot_la", 1)); w.Code != http.StatusBadRequest || len(rows()) != before+1 {
		t.Errorf("điều kiện sai = %d, thêm %d dòng", w.Code, len(rows())-before-1)
	}

	path := "/v1/exceptions/" + answer.ExceptionID
	failing(http.MethodDelete, path, "")
	before = len(rows())
	disabled := send(http.MethodDelete, path, "")
	if disabled.Code != http.StatusNoContent || table() != "1 0" {
		t.Fatalf("DELETE = %d, ngoại lệ %s", disabled.Code, table())
	}
	last(before, disabled, api.ActionExceptionDisable, answer.ExceptionID, "{}")
	if w := send(http.MethodDelete, path, ""); w.Code != http.StatusNoContent || len(rows()) != before+1 {
		t.Errorf("tắt lần hai = %d, thêm %d dòng", w.Code, len(rows())-before-1)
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
