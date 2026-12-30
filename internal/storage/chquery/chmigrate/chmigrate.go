// Package chmigrate áp tệp migration ClickHouse (migrations/clickhouse) lên một database.
// Nằm trong cây chquery vì chỉ cây đó được import clickhouse-go (F-02); depguard chỉ cho
// internal/siemctl và cây chquery (gói trợ giúp test) import gói này.
//
// Thứ tự của Up: accounts.sql (tài khoản của cả máy chủ, không phiên bản, chạy mỗi lần), tạo
// database và bảng phiên bản, rồi từng NNNN_*.up.sql chưa áp. ClickHouse không có giao dịch DDL,
// nên mọi lệnh trong tệp phải chạy lại được (IF NOT EXISTS): hỏng giữa tệp thì chạy lại cả tệp.
package chmigrate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/google/uuid"

	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
	"github.com/duongbui234/siem-go/internal/storage/chquery/internal/chconn"
)

const accountsFile = "accounts.sql"

// Accounts là mọi tài khoản mà accounts.sql tạo; Up đòi mật khẩu của từng tài khoản. Người gọi duyệt danh sách này,
// nên thêm tài khoản chỉ phải thêm ở đây và ở accounts.sql.
var Accounts = []string{"siem_writer", "siem_reader", "siem_search", "siem_lookup_source", "siem_lookup_writer"}

// searchLimits là trần của tài khoản siem_search theo kiểu cài (LLD 08 mục 3.2): giá trị của các chỗ giữ
// ${search_…} trong accounts.sql. max_threads = 0 nghĩa là để ClickHouse tự chọn.
var searchLimits = map[install.Profile]map[string]string{
	install.Single: {
		"search_memory": "800000000", "search_memory_all": "1600000000", "search_spill": "400000000",
		"search_threads": "4", "search_queries": "4",
	},
	install.Lab:     largeSearch,
	install.Cluster: largeSearch,
}

// largeSearch là trần cho máy lab và cụm, nơi ClickHouse có nhiều bộ nhớ hơn.
var largeSearch = map[string]string{
	"search_memory": "4000000000", "search_memory_all": "10000000000", "search_spill": "2000000000",
	"search_threads": "0", "search_queries": "16",
}

var (
	// ErrBadDatabase là lỗi khi tên database không phải định danh đơn giản: tên được thay thẳng
	// vào DDL, nên chỉ nhận chữ thường, số, gạch dưới.
	ErrBadDatabase = errors.New("clickhouse database name must match ^[a-z_][a-z0-9_]*$")
	// ErrMissingValue là lỗi khi tệp có chỗ giữ ${name} không có giá trị, thường là thiếu mật
	// khẩu của một tài khoản trong accounts.sql.
	ErrMissingValue = errors.New("missing value for migration placeholder")
)

var (
	identRe       = regexp.MustCompile(`^[a-z_][a-z0-9_]*$`)
	placeholderRe = regexp.MustCompile(`\$\{([a-z0-9_]+)\}`)
	fileRe        = regexp.MustCompile(`^(\d{4})_[a-z0-9_]+\.(up|down)\.sql$`)
)

// Migrator giữ một kết nối quản trị tới ClickHouse và bộ tệp migration.
type Migrator struct {
	conn      driver.Conn
	db        string
	fsys      fs.FS
	passwords map[string]logging.Secret
	profile   install.Profile
	log       *slog.Logger
}

// New kết nối bằng tài khoản quản trị trong cfg (TD-11) và chuẩn bị áp tệp trong fsys lên
// database cfg.Database. passwords theo tên tài khoản (Accounts) và profile (kiểu cài, quyết trần của tài khoản tìm)
// chỉ Up cần; Down và Version để trống được.
func New(ctx context.Context, cfg chquery.Config, fsys fs.FS, passwords map[string]logging.Secret, profile install.Profile, log *slog.Logger) (*Migrator, error) {
	if !identRe.MatchString(cfg.Database) {
		return nil, ErrBadDatabase
	}
	// Kết nối không chọn database: database đích có thể chưa có.
	conn, err := chconn.Dial(ctx, chconn.Options{Addr: cfg.Addr, Username: cfg.Username, Password: cfg.Password})
	if err != nil {
		return nil, err
	}
	return &Migrator{conn: conn, db: cfg.Database, fsys: fsys, passwords: passwords, profile: profile, log: log}, nil
}

// Close đóng kết nối.
func (m *Migrator) Close() error { return m.conn.Close() }

// Up chạy accounts.sql, tạo database và bảng phiên bản, rồi áp mọi tệp up chưa áp theo thứ tự
// phiên bản. Trả danh sách phiên bản vừa áp (rỗng khi đã mới nhất).
func (m *Migrator) Up(ctx context.Context) ([]int, error) {
	files, err := m.scan()
	if err != nil {
		return nil, err
	}
	if err := m.runFile(ctx, accountsFile, m.accountVars()); err != nil {
		return nil, err
	}
	if err := m.ensureVersionTable(ctx); err != nil {
		return nil, err
	}
	applied, err := m.applied(ctx)
	if err != nil {
		return nil, err
	}
	var done []int
	for _, v := range files.versions {
		if slices.Contains(applied, v) {
			continue
		}
		if err := m.runFile(ctx, files.up[v], nil); err != nil {
			return done, err
		}
		if err := m.record(ctx, v, true); err != nil {
			return done, err
		}
		m.log.InfoContext(ctx, "clickhouse migration applied", logging.KeyFile, files.up[v])
		done = append(done, v)
	}
	if err := m.dropLookups(ctx); err != nil {
		return done, err
	}
	return done, nil
}

// dropLookups xoá mọi dictionary bảng tra của database, là bước cuối của Up. Mật khẩu của siem_lookup_source nằm trong
// DDL của dictionary: Up vừa đặt lại tài khoản đó, nên dictionary tạo bằng mật khẩu cũ còn giữ dữ liệu trong bộ nhớ mà
// sẽ hỏng ở lần nạp sau, sau khi ClickHouse khởi động lại, lúc không ai đang để mắt. jobs tạo lại chúng từ PostgreSQL ở
// lượt sau; trong lúc đó câu tìm tính bằng Go (LLD 12 mục 3.10.3). Chỉ đụng tên bắt đầu bằng lk_. Chạy lại được.
func (m *Migrator) dropLookups(ctx context.Context) error {
	qctx := clickhouse.Context(ctx, clickhouse.WithParameters(clickhouse.Parameters{"db": m.db}))
	rows, err := m.conn.Query(qctx, "SELECT name FROM system.dictionaries WHERE database = {db:String} AND startsWith(name, 'lk_') ORDER BY name")
	if err != nil {
		return fmt.Errorf("list the lookup dictionaries: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return fmt.Errorf("list the lookup dictionaries: %w", err)
		}
		names = append(names, name)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("list the lookup dictionaries: %w", err)
	}
	for _, name := range names {
		// Tên được ghép vào DDL: thứ không phải định danh đơn giản không phải của siem-go.
		if !identRe.MatchString(name) {
			continue
		}
		if err := m.conn.Exec(ctx, "DROP DICTIONARY IF EXISTS "+m.db+"."+name); err != nil {
			return fmt.Errorf("drop lookup dictionary %s: %w", name, err)
		}
	}
	return nil
}

// Down gỡ phiên bản mới nhất đã áp và trả phiên bản đó; 0 khi không còn gì để gỡ.
// Không gỡ tài khoản: chúng thuộc cả máy chủ, database khác có thể đang dùng.
func (m *Migrator) Down(ctx context.Context) (int, error) {
	files, err := m.scan()
	if err != nil {
		return 0, err
	}
	if err := m.ensureVersionTable(ctx); err != nil {
		return 0, err
	}
	applied, err := m.applied(ctx)
	if err != nil {
		return 0, err
	}
	if len(applied) == 0 {
		return 0, nil
	}
	v := applied[len(applied)-1]
	name, ok := files.down[v]
	if !ok {
		return 0, fmt.Errorf("clickhouse migration %04d has no down file", v)
	}
	if err := m.runFile(ctx, name, nil); err != nil {
		return 0, err
	}
	if err := m.record(ctx, v, false); err != nil {
		return 0, err
	}
	m.log.InfoContext(ctx, "clickhouse migration reverted", logging.KeyFile, name)
	return v, nil
}

// Version trả các phiên bản đang áp, tăng dần.
func (m *Migrator) Version(ctx context.Context) ([]int, error) {
	if err := m.ensureVersionTable(ctx); err != nil {
		return nil, err
	}
	return m.applied(ctx)
}

// InstallID đọc mã bản cài đã ghi trong kho, để siemctl so với cấu hình và PostgreSQL trước khi
// sửa bất cứ thứ gì. Trả uuid.Nil khi database hay bảng install chưa có, hoặc bảng trống: kho chưa
// được cài. Nhiều hơn một mã khác nhau là kho đã bị ghi bởi hai bản cài, trả lỗi nêu chúng.
func (m *Migrator) InstallID(ctx context.Context) (uuid.UUID, error) {
	// Hỏi system.tables trước: lần cài đầu chưa có database, và đó không phải lỗi.
	var n uint64
	qctx := clickhouse.Context(ctx, clickhouse.WithParameters(clickhouse.Parameters{"db": m.db}))
	if err := m.conn.QueryRow(qctx, "SELECT count() FROM system.tables WHERE database = {db:String} AND name = 'install'").Scan(&n); err != nil {
		return uuid.Nil, fmt.Errorf("check clickhouse install table: %w", err)
	}
	if n == 0 {
		return uuid.Nil, nil
	}
	rows, err := m.conn.Query(ctx, "SELECT DISTINCT install_id FROM "+m.db+".install ORDER BY install_id LIMIT 3")
	if err != nil {
		return uuid.Nil, fmt.Errorf("read clickhouse install id: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var ids []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return uuid.Nil, fmt.Errorf("read clickhouse install id: %w", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return uuid.Nil, fmt.Errorf("read clickhouse install id: %w", err)
	}
	switch len(ids) {
	case 0:
		return uuid.Nil, nil
	case 1:
		return ids[0], nil
	default:
		return uuid.Nil, fmt.Errorf("table %s.install holds more than one install id: %v", m.db, ids)
	}
}

// SetInstallID ghi mã bản cài vào kho; chỉ gọi sau Up (bảng đã có) và khi InstallID trả uuid.Nil.
func (m *Migrator) SetInstallID(ctx context.Context, id uuid.UUID) error {
	qctx := clickhouse.Context(ctx, clickhouse.WithParameters(clickhouse.Parameters{"id": id.String()}))
	// Bảng nhân bản bỏ khối giống khối đã ghi trước đó. Bảng bị làm trống rồi ghi lại cùng mã phải
	// ghi thật, nên tắt khử trùng cho đúng câu này.
	if err := m.conn.Exec(qctx, "INSERT INTO "+m.db+".install SETTINGS deduplicate_insert = 'disable' SELECT {id:UUID}"); err != nil {
		return fmt.Errorf("record clickhouse install id: %w", err)
	}
	return nil
}

type fileSet struct {
	versions []int
	up, down map[int]string
}

// scan đọc tên tệp NNNN_ten.{up,down}.sql; mỗi phiên bản phải có đủ up và down.
func (m *Migrator) scan() (fileSet, error) {
	entries, err := fs.ReadDir(m.fsys, ".")
	if err != nil {
		return fileSet{}, fmt.Errorf("read clickhouse migrations: %w", err)
	}
	fsSet := fileSet{up: map[int]string{}, down: map[int]string{}}
	for _, e := range entries {
		match := fileRe.FindStringSubmatch(e.Name())
		if match == nil {
			continue
		}
		v, _ := strconv.Atoi(match[1]) // regex đã bảo đảm là số
		if match[2] == "up" {
			fsSet.up[v] = e.Name()
		} else {
			fsSet.down[v] = e.Name()
		}
	}
	for v := range fsSet.up {
		if _, ok := fsSet.down[v]; !ok {
			return fileSet{}, fmt.Errorf("clickhouse migration %s has no down file", fsSet.up[v])
		}
		fsSet.versions = append(fsSet.versions, v)
	}
	for v, name := range fsSet.down {
		if _, ok := fsSet.up[v]; !ok {
			return fileSet{}, fmt.Errorf("clickhouse migration %s has no up file", name)
		}
	}
	sort.Ints(fsSet.versions)
	return fsSet, nil
}

// accountVars trả giá trị các chỗ giữ của accounts.sql: trần của tài khoản tìm theo kiểu cài, và mật khẩu đổi thành
// SHA-256 hex cho ${<tài khoản>_sha256}, nên mật khẩu rõ không nằm trong SQL gửi đi. Kiểu cài lạ
// thì thiếu trần, và substitute từ chối cả tệp thay vì tạo tài khoản không trần.
func (m *Migrator) accountVars() map[string]string {
	vars := maps.Clone(searchLimits[m.profile])
	if vars == nil {
		vars = map[string]string{}
	}
	for account, pw := range m.passwords {
		sum := sha256.Sum256([]byte(pw.Reveal()))
		vars[account+"_sha256"] = hex.EncodeToString(sum[:])
	}
	return vars
}

func (m *Migrator) ensureVersionTable(ctx context.Context) error {
	stmts := []string{
		"CREATE DATABASE IF NOT EXISTS " + m.db,
		// ReplacingMergeTree(at) giữ dòng mới nhất của mỗi phiên bản; down ghi applied = 0 thay
		// vì xoá, vì DELETE của ClickHouse là mutation chạy nền. Nhân bản và fsync như mọi bảng của
		// siem-go (ADR-0037): mất bảng này sau mất điện thì lần chạy sau áp lại từ đầu.
		"CREATE TABLE IF NOT EXISTS " + m.db + ".schema_migrations " +
			"(version UInt32, applied UInt8, at DateTime64(9, 'UTC')) " +
			"ENGINE = ReplicatedReplacingMergeTree('/clickhouse/tables/{shard}/" + m.db + "/schema_migrations', '{replica}', at) " +
			"ORDER BY version " +
			"SETTINGS storage_policy = 'siem_hot', fsync_after_insert = 1, fsync_part_directory = 1, min_rows_to_fsync_after_merge = 1",
	}
	for _, s := range stmts {
		if err := m.conn.Exec(ctx, s); err != nil {
			return fmt.Errorf("create clickhouse version table: %w", err)
		}
	}
	return nil
}

func (m *Migrator) applied(ctx context.Context) ([]int, error) {
	rows, err := m.conn.Query(ctx, "SELECT version FROM "+m.db+".schema_migrations FINAL WHERE applied = 1 ORDER BY version")
	if err != nil {
		return nil, fmt.Errorf("read clickhouse versions: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []int
	for rows.Next() {
		var v uint32
		if err := rows.Scan(&v); err != nil {
			return nil, fmt.Errorf("read clickhouse versions: %w", err)
		}
		out = append(out, int(v))
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read clickhouse versions: %w", err)
	}
	return out, nil
}

func (m *Migrator) record(ctx context.Context, v int, applied bool) error {
	flag := "0"
	if applied {
		flag = "1"
	}
	qctx := clickhouse.Context(ctx, clickhouse.WithParameters(clickhouse.Parameters{"v": strconv.Itoa(v), "applied": flag}))
	err := m.conn.Exec(qctx, "INSERT INTO "+m.db+".schema_migrations SELECT {v:UInt32}, {applied:UInt8}, now64(9, 'UTC')")
	if err != nil {
		return fmt.Errorf("record clickhouse version %04d: %w", v, err)
	}
	return nil
}

// runFile thay chỗ giữ rồi chạy từng lệnh của tệp. Lỗi chỉ nêu tên tệp và số thứ tự lệnh, không
// có câu SQL; giá trị băm của mật khẩu bị che nếu ClickHouse trích lại câu lệnh trong lỗi.
func (m *Migrator) runFile(ctx context.Context, name string, extra map[string]string) error {
	raw, err := fs.ReadFile(m.fsys, name)
	if err != nil {
		return fmt.Errorf("read %s: %w", name, err)
	}
	vars := map[string]string{"db": m.db}
	maps.Copy(vars, extra)
	sql, err := substitute(string(raw), vars)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	for i, stmt := range Split(sql) {
		if err := m.conn.Exec(ctx, stmt); err != nil {
			return fmt.Errorf("%s statement %d: %s", name, i+1, redact(err.Error(), extra))
		}
	}
	return nil
}

// substitute thay mọi ${name} bằng vars[name]; chỗ giữ không có giá trị là lỗi, để tệp mới cần
// mật khẩu mới không chạy với chuỗi rỗng.
func substitute(sql string, vars map[string]string) (string, error) {
	var missing []string
	out := placeholderRe.ReplaceAllStringFunc(sql, func(ph string) string {
		key := placeholderRe.FindStringSubmatch(ph)[1]
		v, ok := vars[key]
		if !ok {
			missing = append(missing, key)
			return ph
		}
		return v
	})
	if len(missing) > 0 {
		slices.Sort(missing)
		return "", fmt.Errorf("%w: %s", ErrMissingValue, strings.Join(slices.Compact(missing), ", "))
	}
	return out, nil
}

func redact(msg string, secrets map[string]string) string {
	for _, v := range secrets {
		msg = strings.ReplaceAll(msg, v, "[REDACTED]")
	}
	return msg
}
