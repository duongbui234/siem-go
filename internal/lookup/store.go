package lookup

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/duongbui234/siem-go/internal/platform/pgdb"
)

// Lỗi canh gác của Store. Người gọi so bằng errors.Is để biết lỗi nào là do tệp hay lệnh sai.
var (
	// ErrUnknown: chưa có bảng tên đó, hay bảng chưa có bản nào.
	ErrUnknown = errors.New("unknown lookup table")
	// ErrUnchanged: nội dung y hệt bản đang chạy.
	ErrUnchanged = errors.New("the file is the same as the running version")
	// ErrReservedName: tên bảng mang tiền tố dành cho lịch sử lần đầu thấy (ReservedName).
	ErrReservedName = errors.New(`a table name that starts with "first_seen_" is reserved for the first-seen history`)
	// ErrShape: loại khoá hay cột khoá không đúng với bảng đã có.
	ErrShape = errors.New("the file does not fit this table")
	// ErrTooMany: đã đủ MaxTables.
	ErrTooMany = fmt.Errorf("there are already %d lookup tables", MaxTables)
)

// keepVersions là khoảng giữ một bản đã bị thay: nơi đang dùng bản chụp cũ, và câu đang chạy trên dictionary cũ, kịp
// đổi sang bản mới hay chạy xong.
const keepVersions = time.Hour

// DB là phần của *pgx.Conn, *pgxpool.Pool và pgx.Tx mà Store dùng.
type DB interface {
	Begin(ctx context.Context) (pgx.Tx, error)
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// Info mô tả một bảng và bản đang chạy của nó, không kèm dữ liệu.
type Info struct {
	Name      string
	Kind      Kind
	Version   int64 // bản đang chạy, 0 khi chưa có bản nào
	Rows      int
	Columns   []string
	UpdatedAt time.Time // zero khi chưa có bản nào
	Shipped   bool
	Pending   int64 // bản đã nạp còn chờ jobs đưa lên "ready", 0 khi không có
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

// Publish ghi t thành bản mới của bảng t.Name ở trạng thái "loading", tạo bảng khi chưa có. Bản đang chạy không đổi:
// jobs đưa bản mới xuống kho sự kiện rồi mới cho nó chạy (Publisher, Ready). Cả việc nằm trong một giao dịch, cùng với
// việc loại bản "loading" cũ hơn và xoá bản đã bị thay quá keepVersions. Lỗi: ErrReservedName (kiểm trước khi chạm cơ sở
// dữ liệu: đây là cửa ghi duy nhất, nên mọi đường nạp đều bị chặn), ErrShape, ErrUnchanged (so với bản mới nhất chưa bị
// loại), ErrTooMany. Có lỗi thì không gì đổi.
func (s *Store) Publish(ctx context.Context, t *Table) (Published, error) {
	if ReservedName(t.name) {
		return Published{}, fmt.Errorf("publish lookup %q: %w", t.name, ErrReservedName)
	}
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

// running kiểm t với bảng đang có, tạo dòng lookups khi chưa có, và trả cột của bản mới nhất chưa bị loại, là bản mà
// t sẽ thay (rỗng khi chưa có bản). Lỗi ErrShape khi khác loại, ErrUnchanged khi cùng băm, ErrTooMany khi tạo thêm bảng
// sẽ vượt trần.
func (s *Store) running(ctx context.Context, tx pgx.Tx, t *Table) ([]string, error) {
	var kind Kind
	var columns []string
	var sum []byte
	err := tx.QueryRow(ctx, `SELECT l.kind, v.columns, v.sha256 FROM siem.lookups AS l
		LEFT JOIN LATERAL (SELECT columns, sha256 FROM siem.lookup_versions
			WHERE name = l.name AND state <> 'rejected' ORDER BY version DESC LIMIT 1) AS v ON true
		WHERE l.name = $1`, t.name).Scan(&kind, &columns, &sum)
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

// insert ghi một dòng lookup_versions "loading" cho t và dọn bản cũ; điền số bản và giờ ghi vào out. Bản "loading" cũ
// hơn bị loại ngay, nên một bảng có nhiều nhất một bản đang chờ. Bản mà việc dò lùi còn đọc (siem.retro_state) không bị
// xoá dù đã bị thay lâu (ADR-0062); hàm siem.lookup_load_feed làm đúng như vậy cho danh sách tải.
func (s *Store) insert(ctx context.Context, tx pgx.Tx, out *Published, t *Table, body []byte) error {
	sum := t.Sum()
	err := tx.QueryRow(ctx, `INSERT INTO siem.lookup_versions (name, version, state, rows, columns, sha256, body)
		SELECT $1, COALESCE(max(version), 0) + 1, 'loading', $2, $3, $4, $5 FROM siem.lookup_versions WHERE name = $1
		RETURNING version, created_at`, t.name, t.Len(), t.columns, sum[:], body).Scan(&out.Version, &out.UpdatedAt)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE siem.lookup_versions
		SET state = 'rejected', reject_reason = 'superseded by a newer version', superseded_at = now()
		WHERE name = $1 AND state = 'loading' AND version < $2`, t.name, out.Version); err != nil {
		return err
	}
	// Bản đang chạy không bao giờ bị xoá, dù nó được nạp từ lâu.
	_, err = tx.Exec(ctx, `DELETE FROM siem.lookup_versions AS v USING siem.lookups AS l
		WHERE v.name = $1 AND l.name = v.name AND v.version IS DISTINCT FROM l.version
		AND v.superseded_at < now() - $2::interval AND NOT `+heldByRetro, t.name, keepVersions)
	return err
}

// heldByRetro đúng khi bản v của siem.lookup_versions là bản đã dò hay đang dò của một lượt dò lùi: hai bản đó còn được
// đọc lại nhiều giờ, có khi nhiều ngày, sau khi bị thay.
const heldByRetro = `EXISTS (SELECT 1 FROM siem.retro_state AS r
	WHERE r.table_name = v.name AND v.version IN (r.scanned_version, r.target_version))`

// List trả mọi bảng, xếp theo tên: bảng đã nạp, và bảng đi kèm chưa có dữ liệu.
func (s *Store) List(ctx context.Context) ([]Info, error) {
	rows, err := s.db.Query(ctx, `SELECT l.name, l.kind, COALESCE(v.version, 0), COALESCE(v.rows, 0),
		COALESCE(v.columns, '{}'), v.created_at, COALESCE(p.version, 0) FROM siem.lookups AS l
		LEFT JOIN siem.lookup_versions AS v ON v.name = l.name AND v.version = l.version
		LEFT JOIN siem.lookup_versions AS p ON p.name = l.name AND p.state = 'loading'`)
	if err != nil {
		return nil, fmt.Errorf("list lookups: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Info, error) {
		var i Info
		var at *time.Time // NULL khi bảng chưa có bản
		err := row.Scan(&i.Name, &i.Kind, &i.Version, &i.Rows, &i.Columns, &at, &i.Pending)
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

// State trả trạng thái của bản version của bảng name: "loading", "ready" hay "rejected". Lỗi ErrUnknown khi không có
// bản đó.
func (s *Store) State(ctx context.Context, name string, version int64) (string, error) {
	var state string
	err := s.db.QueryRow(ctx, "SELECT state FROM siem.lookup_versions WHERE name = $1 AND version = $2", name, version).Scan(&state)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", fmt.Errorf("%w %q version %d", ErrUnknown, name, version)
	}
	if err != nil {
		return "", fmt.Errorf("read lookup %q version %d: %w", name, version, err)
	}
	return state, nil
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

// Ready cho bản version của bảng name chạy, qua hàm siem.lookup_ready, và trả false khi bản đó không còn "loading" (đã
// bị bản mới hơn thay). Hàm chạy bằng quyền của chủ bảng: siem_app không tự ghi được bảng nào.
func (s *Store) Ready(ctx context.Context, name string, version int64) (bool, error) {
	var ready bool
	if err := s.db.QueryRow(ctx, "SELECT siem.lookup_ready($1, $2)", name, version).Scan(&ready); err != nil {
		return false, fmt.Errorf("mark lookup %q version %d ready: %w", name, version, err)
	}
	return ready, nil
}

// copyOf là một bản mà kho sự kiện phải giữ: bản đang chờ, bản đang chạy, bản bị thay chưa quá keepVersions, hay bản mà
// việc dò lùi còn đọc.
type copyOf struct {
	name             string
	version          int64
	rows             int
	sum              []byte
	loading, current bool
}

// dictionary là tên bản đó trong kho, "" khi bản không có dòng nào.
func (c copyOf) dictionary() string { return DictionaryName(c.name, c.version, c.sum, c.rows) }

// wanted đọc các bản kho sự kiện phải giữ, xếp theo tên rồi số bản.
func (s *Store) wanted(ctx context.Context) ([]copyOf, error) {
	rows, err := s.db.Query(ctx, `SELECT v.name, v.version, v.rows, v.sha256, v.state = 'loading',
		v.version IS NOT DISTINCT FROM l.version
		FROM siem.lookup_versions AS v JOIN siem.lookups AS l ON l.name = v.name
		WHERE v.state = 'loading' OR v.version IS NOT DISTINCT FROM l.version
			OR (v.state = 'ready' AND v.superseded_at > now() - $1::interval)
			OR `+heldByRetro+`
		ORDER BY v.name, v.version`, keepVersions)
	if err != nil {
		return nil, fmt.Errorf("read the lookup versions to keep: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (c copyOf, err error) {
		err = row.Scan(&c.name, &c.version, &c.rows, &c.sum, &c.loading, &c.current)
		return c, err
	})
	if err != nil {
		return nil, fmt.Errorf("read the lookup versions to keep: %w", err)
	}
	return out, nil
}

// version đọc một bản đã cất của bảng name và kiểm băm của nó.
func (s *Store) version(ctx context.Context, name string, number int64) (*Table, error) {
	var kind Kind
	var sum, body []byte
	err := s.db.QueryRow(ctx, `SELECT l.kind, v.sha256, v.body FROM siem.lookups AS l
		JOIN siem.lookup_versions AS v ON v.name = l.name WHERE l.name = $1 AND v.version = $2`,
		name, number).Scan(&kind, &sum, &body)
	if err != nil {
		return nil, fmt.Errorf("read lookup %q version %d: %w", name, number, err)
	}
	return Decode(name, kind, body, sum)
}
