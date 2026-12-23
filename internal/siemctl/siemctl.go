// Package siemctl là thân của CLI quản trị siemctl (quy-trinh-ky-thuat mục 3.1). Có một lệnh:
// `siemctl migrate up|down` áp lược đồ ClickHouse và PostgreSQL; `up` còn ghi mã bản cài (LLD 02
// mục 3.3). siemctl đọc cùng mục cấu hình với siem-go (config.Load), còn mật khẩu quản trị chỉ lấy
// từ biến môi trường của riêng nó.
package siemctl

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"slices"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/platform/config"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/pgdb/pgmigrate"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chmigrate"
	"github.com/duongbui234/siem-go/migrations"
)

const usage = "usage: siemctl migrate up|down [-config path] [-new-store]"

// installLock là khoá advisory của PostgreSQL mà `migrate up` giữ trong lúc đọc rồi ghi mã bản cài.
// Không có nó, hai lệnh chạy cùng lúc trên bản cài mới sinh hai mã và ghi cả hai vào kho.
const installLock = 0x7369656d_696e7374 // "siem" "inst"

// clickhouseAccounts là tài khoản trong migrations/clickhouse/accounts.sql (06-1 mục 6.4).
var clickhouseAccounts = []string{"siem_sink", "siem_search", "siem_detect", "siem_archive", "siem_monitor"}

// UsageError là lỗi dùng sai lệnh hay thiếu cấu hình; main thoát mã 2.
type UsageError struct{ Err error }

// Error trả thông điệp của lỗi bên trong.
func (e *UsageError) Error() string { return e.Err.Error() }

// Unwrap cho errors.Is và errors.As nhìn vào lỗi bên trong.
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

// Run chạy một lệnh siemctl. env là os.Environ(); kết quả và tiến trình in ra out. Lỗi dùng sai hay
// thiếu cấu hình là *UsageError, và khi đó chưa có kết nối nào được mở. Chặn tới khi xong hoặc ctx
// huỷ.
func Run(ctx context.Context, args, env []string, out io.Writer) error {
	if len(args) < 2 || args[0] != "migrate" || (args[1] != "up" && args[1] != "down") {
		return &UsageError{Err: errors.New(usage)}
	}
	isUp := args[1] == "up"
	flags := flag.NewFlagSet("siemctl migrate "+args[1], flag.ContinueOnError)
	flags.SetOutput(io.Discard) // lỗi cờ đi ra qua UsageError, như mọi lỗi dùng sai khác
	path := flags.String("config", "", "path to the YAML config file")
	var newStore bool
	if isUp {
		flags.BoolVar(&newStore, "new-store", false, "the ClickHouse database is new: write the existing install id to it")
	}
	if err := flags.Parse(args[2:]); err != nil {
		return &UsageError{Err: fmt.Errorf("%w; %s", err, usage)}
	}
	if flags.NArg() > 0 {
		return &UsageError{Err: fmt.Errorf("unexpected argument %q; %s", flags.Arg(0), usage)}
	}
	cfg, err := loadMigrateConfig(env, *path, isUp)
	if err != nil {
		return &UsageError{Err: err}
	}
	log := slog.New(slog.NewTextHandler(out, nil))
	if isUp {
		return up(ctx, cfg, newStore, out, log)
	}
	return down(ctx, cfg, out, log)
}

type migrateConfig struct {
	install           config.Install
	clickhouse        chquery.Config
	postgresAdmin     logging.Secret
	clickhousePasswds map[string]logging.Secret
	postgresPasswds   map[string]logging.Secret
}

// loadMigrateConfig đọc cấu hình chung (config.Load) và các biến bí mật riêng của siemctl. Thiếu gì
// thì liệt kê hết một lần. up đòi thêm mục install.* (trừ install.id, lần đầu được sinh) và mật
// khẩu của mọi tài khoản sẽ tạo.
func loadMigrateConfig(env []string, path string, isUp bool) (migrateConfig, error) {
	shared, err := config.Load(env, path)
	if err != nil {
		return migrateConfig{}, fmt.Errorf("invalid config: %w", err)
	}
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
	if len(shared.ClickHouse.Addr) == 0 {
		missing = append(missing, "SIEM_CLICKHOUSE_ADDR")
	}
	cfg := migrateConfig{
		install: shared.Install,
		clickhouse: chquery.Config{
			Addr:     shared.ClickHouse.Addr,
			Database: shared.ClickHouse.Database,
			Username: get("SIEM_CLICKHOUSE_ADMIN_USER"),
			Password: logging.Secret(get("SIEM_CLICKHOUSE_ADMIN_PASSWORD")),
		},
		postgresAdmin:     logging.Secret(get("SIEM_POSTGRES_ADMIN_DSN")),
		clickhousePasswds: map[string]logging.Secret{},
		postgresPasswds:   map[string]logging.Secret{},
	}
	var errs []error
	if isUp {
		for _, a := range clickhouseAccounts {
			cfg.clickhousePasswds[a] = logging.Secret(get(passwordVar(a)))
		}
		for _, r := range pgmigrate.ServiceRoles {
			cfg.postgresPasswds[r] = logging.Secret(get(passwordVar(r)))
		}
		errs = append(errs, shared.MissingInstall(false))
	}
	if len(missing) > 0 {
		errs = append(errs, fmt.Errorf("missing environment variables: %s", strings.Join(missing, ", ")))
	}
	if err := errors.Join(errs...); err != nil {
		return migrateConfig{}, err
	}
	return cfg, nil
}

// passwordVar trả tên biến mật khẩu của một tài khoản: siem_sink → SIEM_PASSWORD_SIEM_SINK.
func passwordVar(account string) string { return "SIEM_PASSWORD_" + strings.ToUpper(account) }

// up áp lược đồ rồi ghi mã bản cài. Thứ tự: khoá, đọc ba chỗ giữ mã, quyết định, và chỉ khi không
// có gì lệch mới sửa. Ghi vào kho trước PostgreSQL: dở giữa chừng thì lần chạy sau thấy "trống
// PostgreSQL, kho có A" và ghi nốt, không cần -new-store.
func up(ctx context.Context, cfg migrateConfig, newStore bool, out io.Writer, log *slog.Logger) error {
	m, err := chmigrate.New(ctx, cfg.clickhouse, migrations.ClickHouse(), cfg.clickhousePasswds, log)
	if err != nil {
		return err
	}
	defer func() { _ = m.Close() }()
	admin, err := connectAdmin(ctx, cfg.postgresAdmin)
	if err != nil {
		return err
	}
	// Đóng kết nối là nhả khoá advisory.
	defer func() { _ = admin.Close(context.WithoutCancel(ctx)) }()
	if _, err := admin.Exec(ctx, "SELECT pg_advisory_lock($1)", int64(installLock)); err != nil {
		return fmt.Errorf("lock install identity: %w", err)
	}

	state := installState{config: cfg.install.UUID(), profile: cfg.install.Profile, newStore: newStore}
	if state.store, err = m.InstallID(ctx); err != nil {
		return err
	}
	stored, found, err := install.Load(ctx, admin)
	if err != nil {
		return err
	}
	if found {
		state.postgres, state.storedProfile = stored.ID, stored.Profile
	}
	plan, err := resolveInstall(state, uuid.NewRandom)
	if err != nil {
		return fmt.Errorf("install identity, nothing was changed: %w", err)
	}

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
	if plan.writeStore {
		if err := m.SetInstallID(ctx, plan.id); err != nil {
			return err
		}
	}
	if plan.writePostgres {
		if err := install.Save(ctx, admin, install.Identity{ID: plan.id, Profile: cfg.install.Profile}); err != nil {
			return err
		}
	}
	report(out, cfg.clickhouse.Database, chv, pgv)
	if plan.printID {
		_, _ = fmt.Fprintf(out, "\ninstall id is %s: put it in the configuration of every siem-go process, "+
			"either install.id in the YAML file or\nSIEM_INSTALL_ID=%s\n", plan.id, plan.id)
	}
	return nil
}

// connectAdmin mở một kết nối PostgreSQL bằng tài khoản quản trị (TD-11). Lỗi nêu máy và cổng,
// không nêu DSN.
func connectAdmin(ctx context.Context, dsn logging.Secret) (*pgx.Conn, error) {
	cfg, err := pgx.ParseConfig(dsn.Reveal())
	if err != nil {
		return nil, fmt.Errorf("parse postgres dsn: %w", err) // pgx che mật khẩu trong lỗi
	}
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("connect postgres %s:%d: %w", cfg.Host, cfg.Port, err)
	}
	return conn, nil
}

// down gỡ phiên bản mới nhất của mỗi kho. Không đụng mã bản cài: gỡ bảng nào thì bảng đó mất.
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

// report in phiên bản đang áp của mỗi kho, để người vận hành thấy migrate đã tới đâu.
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
