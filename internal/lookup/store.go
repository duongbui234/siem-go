package lookup

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/platform/pgdb"
)

// Lỗi canh gác của Store. Người gọi so bằng errors.Is để biết lỗi nào là do tệp hay lệnh sai.
var (
	// ErrUnknown: chưa có bảng tên đó, hay bảng chưa có bản nào.
	ErrUnknown = errors.New("unknown lookup table")
	// ErrUnchanged: nội dung y hệt bản đang chạy.
	ErrUnchanged = errors.New("the file is the same as the running version")
	// ErrShape: loại khoá hay cột khoá không đúng với bảng đã có.
	ErrShape = errors.New("the file does not fit this table")
	// ErrTooMany: đã đủ MaxTables.
	ErrTooMany = fmt.Errorf("there are already %d lookup tables", MaxTables)
)

// keepVersions là khoảng giữ một bản đã bị thay: nơi đang dùng bản chụp cũ kịp đổi sang bản mới.
const keepVersions = time.Hour

// DB là phần của *pgx.Conn, *pgxpool.Pool và pgx.Tx mà Store dùng.
type DB interface {
	Begin(ctx context.Context) (pgx.Tx, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// Info mô tả một bảng và bản đang chạy của nó, không kèm dữ liệu.
type Info struct {
	Name      string
	Kind      Kind
	Version   int64 // 0 khi chưa có bản nào
	Rows      int
	Columns   []string
	UpdatedAt time.Time // zero khi chưa có bản nào
	Shipped   bool
}

// Published là kết quả của một lần nạp.
type Published struct {
	Info
	Removed []string // cột mà bản trước có và bản này không còn
}

// Store đọc và ghi bảng tra trong PostgreSQL. Mọi câu SQL của hai bảng lookups, lookup_versions nằm ở đây. Dùng được từ
// nhiều goroutine khi db của nó dùng được.
type Store struct {
	db      DB
	shipped []Definition
}

// NewStore trả Store trên db. shipped là bảng đi kèm binary (Shipped). db là một giao dịch đang mở thì thay đổi đi cùng
// giao dịch đó, như dòng kiểm toán của lệnh gọi (T-13).
func NewStore(db DB, shipped []Definition) *Store {
	return &Store{db: db, shipped: slices.Clone(shipped)}
}

// definition trả bảng đi kèm tên name.
func (s *Store) definition(name string) (Definition, bool) {
	i := slices.IndexFunc(s.shipped, func(d Definition) bool { return d.Name == name })
	if i < 0 {
		return Definition{}, false
	}
	return s.shipped[i], true
}

// Shape trả thứ một tệp nạp vào bảng name phải theo: loại khoá, và tên cột khoá khi bảng đi kèm buộc nó (rỗng khi
// không). known sai khi chưa có bảng nào tên đó; lúc đó người nạp phải nói loại.
func (s *Store) Shape(ctx context.Context, name string) (kind Kind, key string, known bool, err error) {
	if d, ok := s.definition(name); ok {
		return d.Kind, d.Key, true, nil
	}
	err = s.db.QueryRow(ctx, "SELECT kind FROM siem.lookups WHERE name = $1", name).Scan(&kind)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", false, nil
	}
	if err != nil {
		return "", "", false, fmt.Errorf("read lookup %q: %w", name, err)
	}
	return kind, "", true, nil
}

// Publish ghi t thành bản mới của bảng t.Name và cho nó chạy, tạo bảng khi chưa có. Cả việc nằm trong một giao dịch,
// cùng với việc tăng số phiên bản cấu hình để tiến trình đang chạy biết mà đọc lại, và việc xoá bản cũ hơn bản liền
// trước đã quá keepVersions. Lỗi: ErrShape, ErrUnchanged, ErrTooMany. Có lỗi thì không gì đổi.
func (s *Store) Publish(ctx context.Context, t *Table) (Published, error) {
	if d, ok := s.definition(t.name); ok && (d.Kind != t.kind || d.Key != t.columns[0]) {
		return Published{}, fmt.Errorf("%w: %s holds %s keys in a column named %q", ErrShape, d.Name, d.Kind, d.Key)
	}
	body, err := t.Encode()
	if err != nil {
		return Published{}, err
	}
	out := Published{Name: t.name, Kind: t.kind, Rows: t.Len(), Columns: t.Columns()}
	_, out.Shipped = s.definition(t.name)
	err = pgdb.Transact(ctx, s.db, func(tx pgx.Tx) error {
		// Câu này đứng đầu để khoá dòng: hai lệnh nạp cùng lúc xếp hàng, nên số bản và phép đếm trần đúng.
		tag, err := tx.Exec(ctx, "UPDATE siem.config_versions SET version = version + 1 WHERE kind = 'lookups'")
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return errors.New("siem.config_versions has no row for lookups: run `siemctl migrate up`")
		}
		previous, err := s.running(ctx, tx, t)
		if err != nil {
			return err
		}
		out.Removed = slices.DeleteFunc(previous, func(c string) bool { return slices.Contains(t.columns, c) })
		return s.insert(ctx, tx, &out, t, body)
	})
	if err != nil {
		return Published{}, fmt.Errorf("publish lookup %q: %w", t.name, err)
	}
	return out, nil
}

// running kiểm t với bảng đang có, tạo dòng lookups khi chưa có, và trả cột của bản đang chạy (rỗng khi chưa có bản).
// Lỗi ErrShape khi khác loại, ErrUnchanged khi cùng băm, ErrTooMany khi tạo thêm bảng sẽ vượt trần.
func (s *Store) running(ctx context.Context, tx pgx.Tx, t *Table) ([]string, error) {
	var kind Kind
	var columns []string
	var sum []byte
	err := tx.QueryRow(ctx, `SELECT l.kind, v.columns, v.sha256 FROM siem.lookups AS l
		LEFT JOIN siem.lookup_versions AS v ON v.name = l.name AND v.version = l.version WHERE l.name = $1`,
		t.name).Scan(&kind, &columns, &sum)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		if _, shipped := s.definition(t.name); !shipped {
			names := make([]string, len(s.shipped))
			for i, d := range s.shipped {
				names[i] = d.Name
			}
			var others int
			err := tx.QueryRow(ctx, "SELECT count(*) FROM siem.lookups WHERE NOT (name = ANY($1))", names).Scan(&others)
			if err != nil {
				return nil, err
			}
			if others+len(s.shipped) >= MaxTables {
				return nil, ErrTooMany
			}
		}
		_, err := tx.Exec(ctx, "INSERT INTO siem.lookups (name, kind) VALUES ($1, $2)", t.name, t.kind)
		return nil, err
	case err != nil:
		return nil, err
	case kind != t.kind:
		return nil, fmt.Errorf("%w: %s holds %s keys", ErrShape, t.name, kind)
	}
	want := t.Sum()
	if slices.Equal(sum, want[:]) {
		return nil, ErrUnchanged
	}
	return columns, nil
}

// insert ghi một dòng lookup_versions cho t, trỏ bảng vào nó và dọn bản cũ; điền số bản và giờ ghi vào out.
func (s *Store) insert(ctx context.Context, tx pgx.Tx, out *Published, t *Table, body []byte) error {
	sum := t.Sum()
	// Bản luôn được ghi thẳng là "ready": ticket 31 chen bước tạo dictionary ở ClickHouse vào giữa "loading" và "ready".
	err := tx.QueryRow(ctx, `INSERT INTO siem.lookup_versions (name, version, state, rows, columns, sha256, body)
		SELECT $1, COALESCE(max(version), 0) + 1, 'ready', $2, $3, $4, $5 FROM siem.lookup_versions WHERE name = $1
		RETURNING version, created_at`, t.name, t.Len(), t.columns, sum[:], body).Scan(&out.Version, &out.UpdatedAt)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, "UPDATE siem.lookups SET version = $2 WHERE name = $1", t.name, out.Version); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, "DELETE FROM siem.lookup_versions WHERE name = $1 AND version < $2 AND created_at < now() - $3::interval",
		t.name, out.Version-1, keepVersions)
	return err
}

// List trả mọi bảng, xếp theo tên: bảng đã nạp, và bảng đi kèm chưa có dữ liệu.
func (s *Store) List(ctx context.Context) ([]Info, error) {
	rows, err := s.db.Query(ctx, `SELECT l.name, l.kind, COALESCE(v.version, 0), COALESCE(v.rows, 0),
		COALESCE(v.columns, '{}'), v.created_at FROM siem.lookups AS l
		LEFT JOIN siem.lookup_versions AS v ON v.name = l.name AND v.version = l.version`)
	if err != nil {
		return nil, fmt.Errorf("list lookups: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Info, error) {
		var i Info
		var at *time.Time // NULL khi bảng chưa có bản
		err := row.Scan(&i.Name, &i.Kind, &i.Version, &i.Rows, &i.Columns, &at)
		if at != nil {
			i.UpdatedAt = *at
		}
		_, i.Shipped = s.definition(i.Name)
		return i, err
	})
	if err != nil {
		return nil, fmt.Errorf("list lookups: %w", err)
	}
	for _, d := range s.shipped {
		if !slices.ContainsFunc(out, func(i Info) bool { return i.Name == d.Name }) {
			out = append(out, Info{Name: d.Name, Kind: d.Kind, Columns: append([]string{d.Key}, d.Columns...), Shipped: true})
		}
	}
	slices.SortFunc(out, func(a, b Info) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

// Load đọc bản đang chạy của bảng name và kiểm lại băm của nó. Lỗi ErrUnknown khi chưa có bảng hay chưa có bản.
func (s *Store) Load(ctx context.Context, name string) (*Table, error) {
	v, err := s.current(ctx, name)
	return v.Table, err
}

// current như Load, kèm số bản của đúng thân đã đọc: hai thứ lấy trong một câu.
func (s *Store) current(ctx context.Context, name string) (Versioned, error) {
	var kind Kind
	var number int64
	var sum, body []byte
	err := s.db.QueryRow(ctx, `SELECT l.kind, v.version, v.sha256, v.body FROM siem.lookups AS l
		JOIN siem.lookup_versions AS v ON v.name = l.name AND v.version = l.version WHERE l.name = $1`,
		name).Scan(&kind, &number, &sum, &body)
	if errors.Is(err, pgx.ErrNoRows) {
		return Versioned{}, fmt.Errorf("%w %q, or it has no data yet", ErrUnknown, name)
	}
	if err != nil {
		return Versioned{}, fmt.Errorf("read lookup %q: %w", name, err)
	}
	t, err := Decode(name, kind, body, sum)
	if err != nil {
		return Versioned{}, err
	}
	return Versioned{Table: t, Number: number}, nil
}
