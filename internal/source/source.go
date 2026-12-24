// Package source giữ nguồn log trong PostgreSQL (LLD 03 mục 3.2): tên nguồn, parser, múi giờ, lớp
// thời hạn, và số phiên bản mà mỗi lần ghi làm tăng. Đây là nơi duy nhất viết SQL cho các bảng
// nguồn: siemctl ghi qua Store, tiến trình sẽ đọc chúng qua bản chụp.
//
// Ghi cần tài khoản quản trị. Role siem_app của tiến trình chỉ đọc được các bảng này (T-05).
package source

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	// Nạp cơ sở dữ liệu múi giờ vào binary. Không có nó thì trên image không kèm
	// /usr/share/zoneinfo, mọi múi giờ khác UTC đều bị coi là lạ.
	_ "time/tzdata"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// MaxSources là trần số nguồn của một bản cài (LLD 03 mục 5): bản chụp đọc cả bảng, nên bảng phải
// có cỡ biết trước.
const MaxSources = 10000

// Lỗi canh gác của Store. Người gọi hỏi bằng errors.Is; lỗi trả về luôn bọc thêm ngữ cảnh.
var (
	// ErrExists: đã có nguồn mang tên này.
	ErrExists = errors.New("already exists")
	// ErrUnknownSource: không có nguồn mang tên này.
	ErrUnknownSource = errors.New("unknown source")
	// ErrTooMany: đã đủ MaxSources nguồn.
	ErrTooMany = errors.New("limit reached")

	// Bốn lỗi dưới là giá trị người gọi đưa vào bị từ chối, và khi đó chưa có gì được ghi.

	// ErrBadName: tên nguồn sai dạng hoặc là tên dành riêng.
	ErrBadName = errors.New("bad source name")
	// ErrUnknownParser: binary này không có parser mang tên đó.
	ErrUnknownParser = errors.New("unknown parser")
	// ErrBadTimezone: không phải tên múi giờ dùng được.
	ErrBadTimezone = errors.New("unknown timezone")
	// ErrUnknownClass: lớp thời hạn chưa được khai trong siem.storage_classes.
	ErrUnknownClass = errors.New("storage class not declared")
)

// Source là một nguồn log.
type Source struct {
	ID           string // tên, không đổi được sau khi tạo vì nằm trong event_id
	Parser       string // tên parser gán cho nguồn
	Timezone     string // tên IANA như "UTC" hay "Asia/Ho_Chi_Minh", cho log không ghi múi giờ
	StorageClass int    // lớp thời hạn, 0 tới 7
	CreatedAt    time.Time
}

// Change là phần cần sửa của một nguồn. Trường nil là giữ nguyên, khác với giá trị zero: lớp thời
// hạn 0 là một lớp thật.
type Change struct {
	Parser       *string
	Timezone     *string
	StorageClass *int
}

// DB là phần của *pgx.Conn và *pgxpool.Pool mà Store dùng: siemctl đưa một kết nối, tiến trình đưa
// một pool.
type DB interface {
	Begin(ctx context.Context) (pgx.Tx, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// Store đọc và ghi các bảng nguồn. Dùng được từ nhiều goroutine khi db của nó dùng được, tức với
// pool; với một *pgx.Conn thì không.
type Store struct {
	db      DB
	parsers []string
}

// NewStore trả Store trên db. parsers là tên mọi parser có trong binary: nguồn chỉ được khai một
// trong số đó. Danh sách rỗng thì không tạo được nguồn nào, nên quên đưa nó là lỗi thấy ngay. Danh
// sách được sao chép: người gọi sửa slice của mình sau đó không đổi được điều Store chấp nhận.
func NewStore(db DB, parsers []string) *Store {
	return &Store{db: db, parsers: slices.Clone(parsers)}
}

// CreateSource tạo một nguồn; CreatedAt do PostgreSQL điền, giá trị người gọi đưa bị bỏ qua. Lỗi:
// ErrExists, ErrTooMany, và bốn lỗi giá trị bị từ chối.
func (s *Store) CreateSource(ctx context.Context, src Source) error {
	if err := s.check(&src.Parser, &src.Timezone, &src.StorageClass); err != nil {
		return fmt.Errorf("create source %q: %w", src.ID, err)
	}
	err := s.write(ctx, func(tx pgx.Tx) error {
		// Đếm rồi mới chèn là đúng vì write đã khoá dòng phiên bản: không lệnh ghi nào khác chen vào.
		var n int
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM siem.sources").Scan(&n); err != nil {
			return err
		}
		if n >= MaxSources {
			return fmt.Errorf("%w: %d sources", ErrTooMany, n)
		}
		_, err := tx.Exec(ctx,
			"INSERT INTO siem.sources (source_id, parser, timezone, storage_class) VALUES ($1, $2, $3, $4)",
			src.ID, src.Parser, src.Timezone, src.StorageClass)
		return err
	})
	if err != nil {
		return fmt.Errorf("create source %q: %w", src.ID, constraintError(err))
	}
	return nil
}

// UpdateSource sửa các trường khác nil của c trên nguồn id. Lỗi: ErrUnknownSource, ErrUnknownParser,
// ErrBadTimezone, ErrUnknownClass; khi có lỗi thì không trường nào đổi.
func (s *Store) UpdateSource(ctx context.Context, id string, c Change) error {
	if err := s.check(c.Parser, c.Timezone, c.StorageClass); err != nil {
		return fmt.Errorf("update source %q: %w", id, err)
	}
	err := s.write(ctx, func(tx pgx.Tx) error {
		// Con trỏ nil đi tới PostgreSQL thành NULL, và coalesce giữ giá trị đang có.
		tag, err := tx.Exec(ctx, `UPDATE siem.sources SET
				parser = coalesce($2, parser),
				timezone = coalesce($3, timezone),
				storage_class = coalesce($4, storage_class)
			WHERE source_id = $1`, id, c.Parser, c.Timezone, c.StorageClass)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrUnknownSource
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("update source %q: %w", id, constraintError(err))
	}
	return nil
}

// Sources trả mọi nguồn, xếp theo tên.
func (s *Store) Sources(ctx context.Context) ([]Source, error) {
	rows, err := s.db.Query(ctx,
		"SELECT source_id, parser, timezone, storage_class, created_at FROM siem.sources ORDER BY source_id")
	if err != nil {
		return nil, fmt.Errorf("list sources: %w", err)
	}
	// CollectRows đóng rows và trả cả lỗi xảy ra giữa chừng khi đọc.
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Source, error) {
		var src Source
		err := row.Scan(&src.ID, &src.Parser, &src.Timezone, &src.StorageClass, &src.CreatedAt)
		return src, err
	})
	if err != nil {
		return nil, fmt.Errorf("list sources: %w", err)
	}
	return out, nil
}

// check từ chối giá trị mà bảng không tự chặn được, trước khi mở giao dịch: parser không có trong
// binary, múi giờ lạ, lớp ngoài 0 tới 7 (để giá trị quá lớn không thành lỗi mã hoá khó hiểu). Trường
// nil là không sửa.
func (s *Store) check(parser, timezone *string, class *int) error {
	if parser != nil && !slices.Contains(s.parsers, *parser) {
		return fmt.Errorf("%w %q: this binary has %s", ErrUnknownParser, *parser, strings.Join(s.parsers, ", "))
	}
	if timezone != nil {
		// time.LoadLocation nhận "" là UTC, còn "Local" và "localtime" là múi giờ của máy đang chạy:
		// máy gõ lệnh và máy đọc log hiểu khác nhau, nên cả ba bị từ chối.
		if _, err := time.LoadLocation(*timezone); err != nil || *timezone == "" || *timezone == "Local" || *timezone == "localtime" {
			return fmt.Errorf("%w %q", ErrBadTimezone, *timezone)
		}
	}
	if class != nil && (*class < 0 || *class > 7) {
		return fmt.Errorf("%w: %d", ErrUnknownClass, *class)
	}
	return nil
}

// write chạy fn trong một giao dịch và tăng số phiên bản của bảng nguồn trong chính giao dịch đó: ghi
// được thì số mới xuất hiện cùng lúc với dữ liệu, fn lỗi thì cả hai cùng huỷ.
//
// Câu tăng số đứng đầu để khoá dòng config_versions: lệnh ghi thứ hai chờ ở câu này tới khi lệnh
// trước COMMIT, rồi mới đọc bảng.
func (s *Store) write(ctx context.Context, fn func(pgx.Tx) error) error {
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "UPDATE siem.config_versions SET version = version + 1 WHERE kind = 'sources'")
		if err != nil {
			return err
		}
		// Thiếu dòng này (bị xoá tay) thì ghi vẫn chạy nhưng không tiến trình nào biết: báo lỗi.
		if tag.RowsAffected() != 1 {
			return errors.New("siem.config_versions has no row for sources")
		}
		return fn(tx)
	})
}

// constraintError đổi lỗi ràng buộc của PostgreSQL thành lỗi canh gác của gói, để người gọi không cần
// biết SQL. Nhận diện theo tên ràng buộc chứ không chỉ theo mã lỗi: mã 23505 là "trùng khoá" của bất kỳ
// bảng nào. Lỗi khác trả nguyên.
func constraintError(err error) error {
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) {
		return err
	}
	switch pgErr.ConstraintName {
	case "sources_pkey":
		return ErrExists
	case "sources_source_id_check":
		return fmt.Errorf("%w: want 2 to 32 characters of a-z, 0-9 and -, starting with a letter; "+
			"audit, findings and smoke are reserved", ErrBadName)
	case "sources_storage_class_fkey":
		return ErrUnknownClass
	}
	return err
}
