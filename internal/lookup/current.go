package lookup

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Tệp này đưa bản đang chạy của các bảng tra tới nơi dùng chúng (LLD 12 mục 3.10.4). Có hai đường: matcher giữ một bản
// chụp của mọi bảng, lưu được xuống đĩa (Image); api đọc từng bảng khi một câu tìm cần và giữ trong bộ nhớ (Cache).

// Versioned là một bản của một bảng cùng số bản của nó. Số bản 0 là bảng đi kèm chưa được nạp: không dòng nào.
type Versioned struct {
	*Table
	Number int64
}

// matches báo sum là băm của đúng bản đang giữ.
func (v Versioned) matches(sum []byte) bool {
	held := v.Sum()
	return bytes.Equal(held[:], sum)
}

// Empty trả bản không dòng nào của bảng name với các cột columns, cột khoá đứng đầu: bảng đi kèm chưa nạp vẫn gọi được
// trong câu, và không khớp gì. Lỗi khi tên cột không đúng dạng.
func Empty(name string, kind Kind, columns []string) (*Table, error) {
	t, err := build(name, kind, strings.Join(columns, "\t")+"\n")
	if err != nil {
		return nil, fmt.Errorf("lookup %s: %w", name, err)
	}
	return t, nil
}

// Stored là một bảng trong bản chụp: đủ để dựng lại Table mà không cần PostgreSQL. Đi xuống đĩa dưới dạng JSON.
type Stored struct {
	Name    string   `json:"name"`
	Kind    Kind     `json:"kind"`
	Version int64    `json:"version"`
	Columns []string `json:"columns"`
	Sum     []byte   `json:"sum,omitempty"`  // rỗng ở bản 0
	Body    []byte   `json:"body,omitempty"` // thân nén như trong lookup_versions
}

// Image là bản chụp của mọi bảng tra, xếp theo tên.
type Image struct {
	Tables []Stored `json:"tables"`
}

// Table dựng lại bản của s. Lỗi khi thân hỏng hay không khớp băm.
func (s Stored) Table() (*Table, error) {
	if s.Version == 0 {
		return Empty(s.Name, s.Kind, s.Columns)
	}
	return Decode(s.Name, s.Kind, s.Body, s.Sum)
}

// Revision nói các bảng tra đang ở bản nào, và thuộc bản cài nào.
type Revision struct {
	Install   uuid.UUID
	Version   int64 // mỗi lần nạp một bảng tăng một
	Confirmed int64 // phiên bản người vận hành đã xác nhận là cố ý
}

// revisionQuery đọc mã bản cài cùng số phiên bản trong một câu, nên hai giá trị cùng một thời điểm.
const revisionQuery = `SELECT (SELECT install_id::text FROM siem.install), version, confirmed
FROM siem.config_versions WHERE kind = 'lookups'`

// Revision là câu hỏi rẻ mà bản chụp đặt mỗi vài giây: có bảng nào đổi chưa.
func (s *Store) Revision(ctx context.Context) (Revision, error) {
	return revision(ctx, s.db)
}

// revision chạy revisionQuery trên q, là pool hay giao dịch đang đọc các bảng.
func revision(ctx context.Context, q interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
},
) (Revision, error) {
	var install *string // NULL khi chưa có dòng nào ở siem.install
	var rev Revision
	err := q.QueryRow(ctx, revisionQuery).Scan(&install, &rev.Version, &rev.Confirmed)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return Revision{}, errors.New("siem.config_versions has no row for lookups: run `siemctl migrate up`")
	case err != nil:
		return Revision{}, fmt.Errorf("read the lookup revision: %w", err)
	case install == nil:
		return Revision{}, errors.New("this database has no install id: run `siemctl migrate up`")
	}
	if rev.Install, err = uuid.Parse(*install); err != nil {
		return Revision{}, fmt.Errorf("siem.install holds an unreadable install id: %w", err)
	}
	return rev, nil
}

// versionBody đọc băm của một bản, và thân của nó chỉ khi băm khác $3. So bằng băm chứ không bằng số bản: sau khi khôi
// phục PostgreSQL từ bản lưu, cùng một số bản có thể mang nội dung khác.
const versionBody = `SELECT sha256, CASE WHEN sha256 = $3 THEN NULL ELSE body END
FROM siem.lookup_versions WHERE name = $1 AND version = $2`

// Image đọc bản chụp cùng số phiên bản của nó trong một giao dịch REPEATABLE READ chỉ đọc, nên mọi thứ cùng một thời
// điểm. have là bản chụp lần trước: bảng nào còn đúng nội dung thì dùng lại thân đang có thay vì tải lại, vì bản chụp
// được đọc trọn mỗi phút. Store phải đứng trên pool hay kết nối, không phải một giao dịch.
func (s *Store) Image(ctx context.Context, have Image) (Image, Revision, error) {
	var out Image
	var rev Revision
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return Image{}, Revision{}, fmt.Errorf("read lookups: %w", err)
	}
	// Giao dịch chỉ đọc: huỷ hay ghi nhận đều như nhau. WithoutCancel để ctx hết hạn không bỏ rơi giao dịch mở.
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	if _, err := tx.Exec(ctx, "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY"); err != nil {
		return Image{}, Revision{}, fmt.Errorf("read lookups: %w", err)
	}
	if rev, err = revision(ctx, tx); err != nil {
		return Image{}, Revision{}, err
	}
	infos, err := NewStore(tx, s.shipped).List(ctx)
	if err != nil {
		return Image{}, Revision{}, err
	}
	for _, i := range infos {
		if len(i.Columns) == 0 {
			continue // bảng người vận hành tạo mà bản đầu còn đang chờ: chưa có cột nào để gắn
		}
		entry := Stored{Name: i.Name, Kind: i.Kind, Version: i.Version, Columns: i.Columns}
		if i.Version > 0 {
			var held Stored // bản đang có của bảng này, rỗng khi chưa có
			if k := slices.IndexFunc(have.Tables, func(t Stored) bool { return t.Name == i.Name }); k >= 0 {
				held = have.Tables[k]
			}
			err := tx.QueryRow(ctx, versionBody, i.Name, i.Version, held.Sum).Scan(&entry.Sum, &entry.Body)
			if err != nil {
				return Image{}, Revision{}, fmt.Errorf("read lookup %q version %d: %w", i.Name, i.Version, err)
			}
			if entry.Body == nil {
				entry.Body = held.Body
			}
		}
		out.Tables = append(out.Tables, entry)
	}
	return out, rev, nil
}

// currentVersion đọc số bản và băm của bản đang chạy của một bảng.
const currentVersion = `SELECT v.version, v.sha256 FROM siem.lookups AS l
JOIN siem.lookup_versions AS v ON v.name = l.name AND v.version = l.version WHERE l.name = $1`

// Cache giữ bản mới nhất đã đọc của những bảng từng được hỏi. Dùng được từ nhiều goroutine. Mỗi lần hỏi là một câu
// SELECT rẻ cho mỗi bảng; thân chỉ tải lại khi số bản đổi. Bộ nhớ bị chặn bởi MaxTables bảng, mỗi bảng một bản.
type Cache struct {
	store *Store

	// mu giữ suốt một lần đọc: hai câu cùng cần một bảng lớn chỉ tải nó một lần.
	mu   sync.Mutex
	held map[string]Versioned
}

// NewCache trả Cache đọc qua store. Không đọc gì tới lần Load đầu.
func NewCache(store *Store) *Cache { return &Cache{store: store, held: map[string]Versioned{}} }

// Load trả bản đang chạy của từng bảng trong names mà có thật; tên không có bảng thì không nằm trong kết quả, để người
// gọi nói đúng bảng nào thiếu. Lỗi là của PostgreSQL hay một bản hỏng. Chặn tới khi đọc xong.
func (c *Cache) Load(ctx context.Context, names []string) (map[string]Versioned, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make(map[string]Versioned, len(names))
	for _, name := range names {
		var version int64
		var sum []byte
		err := c.store.db.QueryRow(ctx, currentVersion, name).Scan(&version, &sum)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			d, shipped := c.store.definition(name)
			if !shipped {
				delete(c.held, name)
				continue
			}
			t, err := Empty(name, d.Kind, append([]string{d.Key}, d.Columns...))
			if err != nil {
				return nil, err
			}
			out[name] = Versioned{Table: t}
			continue
		case err != nil:
			return nil, fmt.Errorf("read lookup %q: %w", name, err)
		}
		if held, ok := c.held[name]; ok && held.Number == version && held.matches(sum) {
			out[name] = held
			continue
		}
		v, err := c.store.current(ctx, name)
		if err != nil {
			return nil, err
		}
		c.held[name], out[name] = v, v
	}
	return out, nil
}
