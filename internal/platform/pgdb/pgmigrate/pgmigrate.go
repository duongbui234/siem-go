// Package pgmigrate áp lược đồ PostgreSQL (migrations/postgres) theo ADR-0016 và LLD 02 mục 4.2:
// bootstrap.sql bằng tài khoản quản trị (role, schema), mật khẩu role ứng dụng, rồi goose cho từng
// thư mục schema trên kết nối đã SET ROLE siem_migrate, để mọi bảng thuộc siem_migrate. Từ tệp 00016
// không bảng mới nào tự cấp quyền cho role ứng dụng nữa: migration tạo bảng phải viết ra từng GRANT.
package pgmigrate

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/lock"

	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// MigrateRole là role sở hữu schema và chạy migration (ADR-0016).
const MigrateRole = "siem_migrate"

const bootstrapFile = "bootstrap.sql"

// ServiceRoles là các role đăng nhập mà bootstrap.sql tạo; mỗi role cần một mật khẩu khi Up.
// siem_app là role của các target nền (normalizer, sink, jobs, ingest), siem_api là role của target api
// (ADR-0046). Thêm role ở đây thì phải thêm cả vào bootstrap.sql.
var ServiceRoles = []string{"siem_app", "siem_api"}

// ErrMissingPassword là lỗi khi thiếu mật khẩu của một role dịch vụ.
var ErrMissingPassword = errors.New("missing password for postgres service role")

// Up chạy bootstrap, đặt mật khẩu role dịch vụ, rồi goose up mọi schema theo thứ tự tên thư mục.
// Trả phiên bản cuối của từng schema.
func Up(ctx context.Context, adminDSN logging.Secret, fsys fs.FS, passwords map[string]logging.Secret, log *slog.Logger) (map[string]int64, error) {
	var missing []string
	for _, r := range ServiceRoles {
		if passwords[r] == "" {
			missing = append(missing, r)
		}
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("%w: %s", ErrMissingPassword, strings.Join(missing, ", "))
	}
	if err := bootstrap(ctx, adminDSN, fsys, passwords); err != nil {
		return nil, err
	}
	return eachSchema(ctx, adminDSN, fsys, log, func(ctx context.Context, p *goose.Provider) error {
		_, err := p.Up(ctx)
		return err
	})
}

// Down gỡ phiên bản mới nhất của từng schema (các schema độc lập nhau); không gỡ role,
// schema của bootstrap. Trả phiên bản còn lại của từng schema.
func Down(ctx context.Context, adminDSN logging.Secret, fsys fs.FS, log *slog.Logger) (map[string]int64, error) {
	return eachSchema(ctx, adminDSN, fsys, log, func(ctx context.Context, p *goose.Provider) error {
		_, err := p.Down(ctx)
		if errors.Is(err, goose.ErrNoNextVersion) {
			return nil // schema đã ở phiên bản 0
		}
		return err
	})
}

// Latest trả phiên bản mới nhất mà fsys mang của từng schema: số đứng đầu tên tệp migration lớn nhất.
func Latest(fsys fs.FS) (map[string]int64, error) {
	schemas, err := Schemas(fsys)
	if err != nil {
		return nil, err
	}
	latest := make(map[string]int64, len(schemas))
	for _, s := range schemas {
		files, err := fs.Glob(fsys, s+"/*.sql")
		if err != nil {
			return nil, err
		}
		for _, f := range files {
			number, _, _ := strings.Cut(path.Base(f), "_")
			v, err := strconv.ParseInt(number, 10, 64)
			if err != nil {
				return nil, fmt.Errorf("migration %s: the name must start with its version: %w", f, err)
			}
			latest[s] = max(latest[s], v)
		}
	}
	return latest, nil
}

// Applied đọc phiên bản đã áp của từng schema trong fsys trên conn, không đổi gì. Schema chưa có bảng phiên bản là 0.
func Applied(ctx context.Context, conn *pgx.Conn, fsys fs.FS) (map[string]int64, error) {
	schemas, err := Schemas(fsys)
	if err != nil {
		return nil, err
	}
	applied := make(map[string]int64, len(schemas))
	for _, s := range schemas {
		table := pgx.Identifier{s, "goose_db_version"}.Sanitize()
		var v int64
		err := conn.QueryRow(ctx, "SELECT COALESCE(max(version_id), 0) FROM "+table+" WHERE is_applied").Scan(&v)
		if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok && pgErr.Code == undefinedTable {
			err = nil
		}
		if err != nil {
			return nil, fmt.Errorf("version of schema %s: %w", s, err)
		}
		applied[s] = v
	}
	return applied, nil
}

// undefinedTable là mã lỗi của PostgreSQL khi bảng không có.
const undefinedTable = "42P01"

// Schemas trả tên thư mục schema trong fsys, theo thứ tự tên.
func Schemas(fsys fs.FS) ([]string, error) {
	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return nil, fmt.Errorf("read postgres migrations: %w", err)
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() {
			out = append(out, e.Name())
		}
	}
	slices.Sort(out)
	return out, nil
}

func bootstrap(ctx context.Context, adminDSN logging.Secret, fsys fs.FS, passwords map[string]logging.Secret) error {
	script, err := fs.ReadFile(fsys, bootstrapFile)
	if err != nil {
		return fmt.Errorf("read %s: %w", bootstrapFile, err)
	}
	cfg, err := pgx.ParseConfig(adminDSN.Reveal())
	if err != nil {
		return fmt.Errorf("parse postgres dsn: %w", err) // pgx đã che mật khẩu (pgdb)
	}
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return fmt.Errorf("connect postgres %s:%d: %w", cfg.Host, cfg.Port, err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	// Giao thức simple: tệp có nhiều lệnh và khối DO $$…$$.
	if _, err := conn.Exec(ctx, string(script), pgx.QueryExecModeSimpleProtocol); err != nil {
		return fmt.Errorf("%s: %w", bootstrapFile, err)
	}
	for _, r := range ServiceRoles {
		// ALTER ROLE không nhận tham số phía máy chủ; ở giao thức simple pgx tự escape $1 thành
		// chuỗi literal, nên mật khẩu không ghép tay vào SQL. Tên role là hằng của gói.
		stmt := "ALTER ROLE " + pgx.Identifier{r}.Sanitize() + " WITH LOGIN PASSWORD $1"
		if _, err := conn.Exec(ctx, stmt, pgx.QueryExecModeSimpleProtocol, passwords[r].Reveal()); err != nil {
			return fmt.Errorf("set password of %s: %w", r, err)
		}
	}
	return nil
}

func eachSchema(ctx context.Context, adminDSN logging.Secret, fsys fs.FS, log *slog.Logger, run func(context.Context, *goose.Provider) error) (map[string]int64, error) {
	schemas, err := Schemas(fsys)
	if err != nil {
		return nil, err
	}
	db, err := openAsMigrate(adminDSN)
	if err != nil {
		return nil, err
	}
	defer func() { _ = db.Close() }()
	versions := make(map[string]int64, len(schemas))
	for _, s := range schemas {
		sub, err := fs.Sub(fsys, s)
		if err != nil {
			return nil, err
		}
		locker, err := lock.NewPostgresSessionLocker()
		if err != nil {
			return nil, err
		}
		// Bảng phiên bản nằm trong chính schema, nên mỗi schema chạy độc lập.
		p, err := goose.NewProvider(goose.DialectPostgres, db, sub,
			goose.WithTableName(s+".goose_db_version"),
			goose.WithSessionLocker(locker),
			goose.WithDisableGlobalRegistry(true),
			goose.WithSlog(log),
		)
		if err != nil {
			return nil, fmt.Errorf("goose %s: %w", s, err)
		}
		if err := run(ctx, p); err != nil {
			return nil, fmt.Errorf("migrate schema %s: %w", s, err)
		}
		v, err := p.GetDBVersion(ctx)
		if err != nil {
			return nil, fmt.Errorf("version of schema %s: %w", s, err)
		}
		versions[s] = v
	}
	return versions, nil
}

// openAsMigrate mở database/sql cho goose; mỗi kết nối mới SET ROLE siem_migrate, nên tài khoản
// quản trị phải là thành viên của role đó (superuser ở lab, TD-11).
func openAsMigrate(adminDSN logging.Secret) (*sql.DB, error) {
	cfg, err := pgx.ParseConfig(adminDSN.Reveal())
	if err != nil {
		return nil, fmt.Errorf("parse postgres dsn: %w", err)
	}
	return stdlib.OpenDB(*cfg, stdlib.OptionAfterConnect(func(ctx context.Context, c *pgx.Conn) error {
		_, err := c.Exec(ctx, "SET ROLE "+MigrateRole)
		return err
	})), nil
}
