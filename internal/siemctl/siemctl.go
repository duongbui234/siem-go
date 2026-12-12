// Package siemctl là thân của CLI quản trị siemctl (quy-trinh-ky-thuat mục 3.1). Phase 1 có
// một lệnh: `siemctl migrate up|down` áp lược đồ ClickHouse và PostgreSQL (LLD 06-13 mục 2.1).
package siemctl

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"slices"
	"strings"

	"github.com/duongbui234/mini-siem/internal/platform/logging"
	"github.com/duongbui234/mini-siem/internal/platform/pgdb/pgmigrate"
	"github.com/duongbui234/mini-siem/internal/storage/chquery"
	"github.com/duongbui234/mini-siem/internal/storage/chquery/chmigrate"
	"github.com/duongbui234/mini-siem/migrations"
)

const usage = "usage: siemctl migrate up|down"

// clickhouseAccounts là tài khoản trong migrations/clickhouse/accounts.sql (06-1 mục 6.4).
var clickhouseAccounts = []string{"siem_sink", "siem_search", "siem_detect", "siem_archive", "siem_monitor"}

// UsageError là lỗi dùng sai lệnh hay thiếu cấu hình; main thoát mã 2.
type UsageError struct{ Err error }

func (e *UsageError) Error() string { return e.Err.Error() }
func (e *UsageError) Unwrap() error { return e.Err }

// ExitCode trả mã thoát: 0 khi nil, 2 khi dùng sai, 1 với lỗi khác.
func ExitCode(err error) int {
	var u *UsageError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &u):
		return 2
	default:
		return 1
	}
}

// Run chạy một lệnh siemctl. env là os.Environ(); kết quả và tiến trình in ra out.
func Run(ctx context.Context, args, env []string, out io.Writer) error {
	if len(args) != 2 || args[0] != "migrate" || (args[1] != "up" && args[1] != "down") {
		return &UsageError{Err: errors.New(usage)}
	}
	cfg, err := loadMigrateConfig(env, args[1] == "up")
	if err != nil {
		return &UsageError{Err: err}
	}
	log := slog.New(slog.NewTextHandler(out, nil))
	if args[1] == "up" {
		return up(ctx, cfg, out, log)
	}
	return down(ctx, cfg, out, log)
}

type migrateConfig struct {
	clickhouse        chquery.Config
	postgresAdmin     logging.Secret
	clickhousePasswds map[string]logging.Secret
	postgresPasswds   map[string]logging.Secret
}

// loadMigrateConfig đọc biến môi trường của LLD 06-13 mục 4.3; thiếu biến thì liệt kê hết một lần.
func loadMigrateConfig(env []string, needPasswords bool) (migrateConfig, error) {
	vars := map[string]string{}
	for _, kv := range env {
		if k, v, ok := strings.Cut(kv, "="); ok {
			vars[k] = v
		}
	}
	var missing []string
	get := func(name string) string {
		v := vars[name]
		if v == "" {
			missing = append(missing, name)
		}
		return v
	}
	cfg := migrateConfig{
		clickhouse: chquery.Config{
			Addr:     strings.Split(get("SIEM_CLICKHOUSE_ADDR"), ","),
			Database: vars["SIEM_CLICKHOUSE_DATABASE"],
			Username: get("SIEM_CLICKHOUSE_ADMIN_USER"),
			Password: logging.Secret(get("SIEM_CLICKHOUSE_ADMIN_PASSWORD")),
		},
		postgresAdmin:     logging.Secret(get("SIEM_POSTGRES_ADMIN_DSN")),
		clickhousePasswds: map[string]logging.Secret{},
		postgresPasswds:   map[string]logging.Secret{},
	}
	if cfg.clickhouse.Database == "" {
		cfg.clickhouse.Database = "siem"
	}
	if needPasswords {
		for _, a := range clickhouseAccounts {
			cfg.clickhousePasswds[a] = logging.Secret(get(passwordVar(a)))
		}
		for _, r := range pgmigrate.ServiceRoles {
			cfg.postgresPasswds[r] = logging.Secret(get(passwordVar(r)))
		}
	}
	if len(missing) > 0 {
		return migrateConfig{}, fmt.Errorf("missing environment variables: %s", strings.Join(missing, ", "))
	}
	return cfg, nil
}

// passwordVar trả tên biến mật khẩu của một tài khoản: siem_sink → SIEM_PASSWORD_SIEM_SINK.
func passwordVar(account string) string { return "SIEM_PASSWORD_" + strings.ToUpper(account) }

func up(ctx context.Context, cfg migrateConfig, out io.Writer, log *slog.Logger) error {
	m, err := chmigrate.New(ctx, cfg.clickhouse, migrations.ClickHouse(), cfg.clickhousePasswds, log)
	if err != nil {
		return err
	}
	defer func() { _ = m.Close() }()
	if _, err := m.Up(ctx); err != nil {
		return fmt.Errorf("clickhouse: %w", err)
	}
	chv, err := m.Version(ctx)
	if err != nil {
		return err
	}
	pgv, err := pgmigrate.Up(ctx, cfg.postgresAdmin, migrations.Postgres(), cfg.postgresPasswds, log)
	if err != nil {
		return fmt.Errorf("postgres: %w", err)
	}
	report(out, cfg.clickhouse.Database, chv, pgv)
	return nil
}

func down(ctx context.Context, cfg migrateConfig, out io.Writer, log *slog.Logger) error {
	m, err := chmigrate.New(ctx, cfg.clickhouse, migrations.ClickHouse(), nil, log)
	if err != nil {
		return err
	}
	defer func() { _ = m.Close() }()
	if _, err := m.Down(ctx); err != nil {
		return fmt.Errorf("clickhouse: %w", err)
	}
	chv, err := m.Version(ctx)
	if err != nil {
		return err
	}
	pgv, err := pgmigrate.Down(ctx, cfg.postgresAdmin, migrations.Postgres(), log)
	if err != nil {
		return fmt.Errorf("postgres: %w", err)
	}
	report(out, cfg.clickhouse.Database, chv, pgv)
	return nil
}

func report(out io.Writer, db string, ch []int, pg map[string]int64) {
	last := 0
	if len(ch) > 0 {
		last = ch[len(ch)-1]
	}
	_, _ = fmt.Fprintf(out, "clickhouse %s: version %d\n", db, last)
	for _, s := range slices.Sorted(maps.Keys(pg)) {
		_, _ = fmt.Fprintf(out, "postgres %s: version %d\n", s, pg[s])
	}
}
