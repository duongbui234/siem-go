//go:build integration

package detect_test

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/query"
)

// TestRuleCheck_LookupTable_INV06: luật tức thời tra một bảng không có thì bộ đọc luật trả nó ở dạng hỏng; khi bảng có
// trở lại, việc canh ghi quãng luật đã hỏng thành khoảng hở rule_broken và xoá lỗi, nên không sự kiện nào bị bỏ mà
// không để dấu.
func TestRuleCheck_LookupTable_INV06(t *testing.T) {
	t.Parallel()
	admin, cfg := database(t)
	if err := pgx.BeginFunc(t.Context(), admin, func(tx pgx.Tx) error {
		_, _, err := detect.Create(t.Context(), tx, []byte(lookupRule), "test")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	app := connect(t, cfg.PostgresDSN)
	have := true
	shapes := func(context.Context) (query.Tables, error) {
		if have {
			return badIPs{}, nil
		}
		return noTables{}, nil
	}
	check := detect.CheckJob(app, slog.New(slog.DiscardHandler), shapes)
	run := func() {
		t.Helper()
		if _, err := check.Run(t.Context(), nil); err != nil {
			t.Fatal(err)
		}
	}
	loader := detect.NewLoader(app).WithTables(shapes)
	load := func() detect.Rule {
		t.Helper()
		rules, err := loader.Load(t.Context())
		if err != nil || len(rules) != 1 {
			t.Fatalf("Load = %d luật, %v", len(rules), err)
		}
		return rules[0]
	}

	if r := load(); r.Broken != nil {
		t.Fatalf("bảng có mà luật hỏng: %v", r.Broken)
	}
	run()
	have = false
	if r := load(); r.Broken == nil || !strings.Contains(r.Broken.Error(), `unknown lookup table "xau"`) || r.Every == 0 {
		t.Fatalf("bảng mất: Broken = %v, Every = %v", r.Broken, r.Every)
	}
	// Lỗi do bộ lập lịch ghi khi nó chạy một luật hỏng; dựng thẳng, cùng mốc đứng yên mười phút.
	exec(t, admin, `UPDATE siem.rule_state SET last_error = 'query-error', error_since = now() - interval '10 minutes',
		covered_until = now() - interval '10 minutes' WHERE rule_id = 'do-mat-khau'`)
	run()
	count := func(sql string) (n int) {
		t.Helper()
		if err := admin.QueryRow(t.Context(), sql).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := count("SELECT count(*) FROM siem.rule_state WHERE last_error = 'query-error' AND covered_until < now() - interval '9 minutes'"); n != 1 {
		t.Fatalf("luật còn hỏng mà mốc đã dời hay lỗi đã xoá")
	}

	have = true
	run()
	run() // lần sau không thêm khoảng nào
	if n := count(`SELECT count(*) FROM siem.rule_gaps WHERE rule_id = 'do-mat-khau' AND reason = 'rule_broken'
		AND kind = 'event_window' AND to_time - from_time BETWEEN interval '9 minutes' AND interval '11 minutes'`); n != 1 {
		t.Errorf("số khoảng hở rule_broken = %d, muốn 1", n)
	}
	if n := count("SELECT count(*) FROM siem.rule_state WHERE last_error IS NULL AND error_since IS NULL AND covered_until > now() - interval '1 minute'"); n != 1 {
		t.Errorf("luật chạy lại mà lỗi còn, hay mốc không dời")
	}
}

// noTables là bản cài không có bảng tra nào.
type noTables struct{}

// Table luôn trả không có.
func (noTables) Table(string) (query.LookupTable, bool) { return nil, false }

// TestHealth_LookupEmpty_INV06: luật đang bật tra một bảng chưa có dòng nào thì sức khoẻ nói tên bảng, để "không kêu" không
// bị đọc thành "không có gì"; bảng có dòng thì hết nói; luật về nháp thì không nói, vì nó không canh.
func TestHealth_LookupEmpty_INV06(t *testing.T) {
	t.Parallel()
	admin, api := catalog(t)
	if err := pgx.BeginFunc(t.Context(), admin, func(tx pgx.Tx) error {
		_, _, err := detect.Create(t.Context(), tx, []byte(lookupRule), "test")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	empty := func(want ...string) {
		t.Helper()
		got := readHealth(t, api)["do-mat-khau"].EmptyTables
		if !slices.Equal(got, want) {
			t.Errorf("EmptyTables = %v, muốn %v", got, want)
		}
	}

	empty("xau") // chưa có bảng nào tên đó
	exec(t, admin, "INSERT INTO siem.lookups (name, kind) VALUES ('xau', 'ip')")
	version := func(n, rows int) {
		t.Helper()
		exec(t, admin, fmt.Sprintf(`INSERT INTO siem.lookup_versions (name, version, state, rows, columns, sha256, body)
			VALUES ('xau', %d, 'ready', %d, '{ip,nguon}', sha256('%d'::bytea), '\x00')`, n, rows, n))
		exec(t, admin, fmt.Sprintf("UPDATE siem.lookups SET version = %d WHERE name = 'xau'", n))
	}
	version(1, 0)
	empty("xau") // bản đang chạy không dòng nào: danh sách đã tắt hết
	version(2, 3)
	empty()

	version(3, 0)
	exec(t, admin, "UPDATE siem.rules SET mode = 'draft'")
	empty()
}
