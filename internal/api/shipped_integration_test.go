//go:build integration

package api_test

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
)

// TestRuleDesk_Shipped_T13: sửa luật đi kèm không đổi luật đó; bản sao là một luật mới ở chế độ ghi nhận, có đúng một dòng
// kiểm toán rule.create, và giữ nguyên chú thích của tệp. Chạy bằng siem_api, đúng tài khoản của trang.
func TestRuleDesk_Shipped_T13(t *testing.T) {
	t.Parallel()
	admin, cfg := targetEnv(t)
	conn, err := pgx.Connect(t.Context(), admin.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	rules, err := detect.LoadDir("../../content/rules")
	if err != nil {
		t.Fatalf("LoadDir: %v", err)
	}
	if err := pgx.BeginFunc(t.Context(), conn, func(tx pgx.Tx) error {
		_, err := detect.Seed(t.Context(), tx, rules)
		return err
	}); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	pool, err := pgdb.Open(t.Context(), cfg.PostgresDSN)
	if err != nil {
		t.Fatalf("pool siem_api: %v", err)
	}
	t.Cleanup(pool.Close)
	denials := audit.NewFolder(audit.Writer(pool), slog.New(slog.DiscardHandler))
	desk := api.NewRuleDesk(api.NewRules(pool), nil, denials, api.ShippedRules([]string{"do-mat-khau"}))
	by := api.Caller{Principal: builtin("qt-1", auth.RoleAdmin)}

	file, err := os.ReadFile("../../content/rules/do-mat-khau.yaml")
	if err != nil {
		t.Fatal(err)
	}
	edited := strings.Replace(strings.Replace(string(file), "lan >= 10", "lan >= 5", 1), "version: 2", "version: 3", 1)
	// audited trả các dòng kiểm toán "thao-tác đối-tượng".
	audited := func() (out string) {
		t.Helper()
		if err := conn.QueryRow(t.Context(),
			`SELECT coalesce(string_agg(action || ' ' || object, ', ' ORDER BY seq), '') FROM siem.audit_log`).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	// status là mã HTTP của một lời từ chối.
	status := func(err error) int {
		if refused, ok := errors.AsType[*api.Refused](err); ok {
			return refused.Status()
		}
		return 0
	}

	if _, err := desk.Update(t.Context(), by, "do-mat-khau", []byte(edited)); status(err) != http.StatusConflict {
		t.Errorf("Update luật đi kèm = %v, muốn 409", err)
	}
	if got := audited(); got != "" {
		t.Errorf("lần bị từ chối để lại %q", got)
	}
	change, err := desk.Copy(t.Context(), by, "do-mat-khau", []byte(edited))
	if err != nil || change.RuleID != "do-mat-khau-ban-sao" || change.Version != 1 {
		t.Fatalf("Copy = %+v, %v", change, err)
	}
	if got := audited(); got != "rule.create do-mat-khau-ban-sao" {
		t.Errorf("kiểm toán = %q", got)
	}
	copied, err := desk.Get(t.Context(), change.RuleID)
	if err != nil {
		t.Fatal(err)
	}
	if copied.Mode != "record" || copied.Name != "Dò mật khẩu SSH (bản sao)" || copied.Shipped {
		t.Errorf("bản sao = %+v", copied.RuleInfo)
	}
	for _, want := range []string{"# Dò mật khẩu SSH:", "lan >= 5", "id: do-mat-khau-ban-sao\n", "version: 1\n", "mode: record\n"} {
		if !strings.Contains(copied.Source, want) {
			t.Errorf("bản sao thiếu %q:\n%s", want, copied.Source)
		}
	}
	original, err := desk.Get(t.Context(), "do-mat-khau")
	if err != nil || original.Version != 2 || original.Mode != "alert" || !original.Shipped || original.Source != string(file) {
		t.Errorf("luật gốc = %+v, %v", original.RuleInfo, err)
	}
	if _, err := desk.Copy(t.Context(), by, "do-mat-khau", []byte(edited)); status(err) != http.StatusConflict {
		t.Errorf("chép lần hai = %v, muốn 409 vì mã đã có", err)
	}
	// Đổi chế độ luật đi kèm vẫn được: bật, tắt là việc chính.
	if _, err := desk.SetMode(t.Context(), by, "do-mat-khau", "paused", 0); err != nil {
		t.Errorf("tạm dừng luật đi kèm: %v", err)
	}
}
