// Package content giữ nội dung mà người vận hành thêm vào một bản cài: hôm nay là parser, sau này luật và dashboard
// (LLD 11 mục 3.4). Nội dung đi kèm thì nằm trong binary, không chép vào đây, nên nâng cấp không đè bản của người dùng.
// Mọi câu SQL đọc và ghi hai bảng parser nằm ở đây, trừ phép hỏi tên của gói source. Gói chỉ biết PostgreSQL và
// platform: trình biên dịch và bản chụp do người gọi nối vào (depguard, F-01).
package content

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/duongbui234/siem-go/internal/platform/pgdb"
)

// MaxParsers là số parser người dùng tối đa: cả bảng nằm trong bộ nhớ của normalizer và được biên dịch ở đó.
const MaxParsers = 200

// Lỗi canh gác của ParserStore. Người gọi so bằng errors.Is để biết lỗi nào là do tệp hay lệnh sai.
var (
	// ErrInvalid: tệp không qua được sáu cổng; thông điệp đi kèm nêu cổng nào và vì sao.
	ErrInvalid = errors.New("invalid parser file")
	// ErrShipped: id trùng một parser đi kèm binary. Muốn sửa nó thì chép ra dưới id khác.
	ErrShipped = errors.New("a parser that ships with siem-go has this id; copy it under another id")
	// ErrExists: Add một id đã có.
	ErrExists = errors.New("a parser with this id already exists")
	// ErrUnknown: id chưa có.
	ErrUnknown = errors.New("unknown parser")
	// ErrUnchanged: tệp và mẫu y hệt bản đang chạy.
	ErrUnchanged = errors.New("the file and its samples are the same as the running revision")
	// ErrTooMany: đã đủ MaxParsers.
	ErrTooMany = fmt.Errorf("there are already %d parsers", MaxParsers)
)

// Check chạy sáu cổng (ADR-0032) trên một tệp parser và dòng mẫu của nó, trả id cùng phiên bản khai trong tệp; previous
// là mẫu của bản đang chạy, rỗng khi chưa có. Trả id cả khi có cổng hỏng, miễn tệp biên dịch được. Lỗi là lời nói với
// người đã đưa tệp vào. siemctl đưa gate.Check vào.
type Check func(src, samples, previous []byte) (name, version string, err error)

// Parser là một parser người dùng như lệnh liệt kê thấy.
type Parser struct {
	Name      string
	Version   string // semver khai trong tệp
	Revision  int    // số lần sửa, bắt đầu từ 1
	UpdatedAt time.Time
}

// DB là phần của *pgx.Conn, *pgxpool.Pool và pgx.Tx mà ParserStore dùng.
type DB interface {
	Begin(ctx context.Context) (pgx.Tx, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// ParserStore đọc và ghi parser người dùng. Dùng được từ nhiều goroutine khi db của nó dùng được.
type ParserStore struct {
	db      DB
	shipped []string
	gates   Check
}

// NewParserStore trả ParserStore trên db. shipped là tên các parser của binary (normalize.ParserNames): id của người
// dùng không được trùng chúng. db là một giao dịch đang mở thì thay đổi đi cùng giao dịch đó, như dòng kiểm toán của
// lệnh gọi (T-13). gates bắt buộc: Add và Update không ghi tệp nào nó chưa nhận.
func NewParserStore(db DB, shipped []string, gates Check) *ParserStore {
	return &ParserStore{db: db, shipped: slices.Clone(shipped), gates: gates}
}

// Add thêm một parser mới từ nội dung tệp và dòng mẫu. Lỗi: ErrInvalid, ErrShipped, ErrExists, ErrTooMany. Có lỗi thì
// không gì đổi.
func (s *ParserStore) Add(ctx context.Context, src, samples []byte) (Parser, error) {
	out, err := s.check(src, samples)
	if err != nil {
		return Parser{}, fmt.Errorf("add parser: %w", err)
	}
	err = s.write(ctx, func(tx pgx.Tx) error {
		var n int
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM siem.parsers").Scan(&n); err != nil {
			return err
		}
		if n >= MaxParsers {
			return ErrTooMany
		}
		if _, err := tx.Exec(ctx, "INSERT INTO siem.parsers (name, revision) VALUES ($1, 1)", out.Name); err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.ConstraintName == "parsers_pkey" {
				return ErrExists
			}
			return err
		}
		out.Revision = 1
		return insertVersion(ctx, tx, &out, src, samples)
	})
	if err != nil {
		return Parser{}, fmt.Errorf("add parser %q: %w", out.Name, err)
	}
	return out, nil
}

// Update thêm một bản mới cho parser đã có và cho nó chạy. Bản cũ còn nguyên trong parser_versions. Ngoài năm cổng đầu,
// bản mới còn phải cho mẫu của bản đang chạy ra như cũ (cổng 6). Lỗi: ErrInvalid, ErrShipped, ErrUnknown, ErrUnchanged.
func (s *ParserStore) Update(ctx context.Context, src, samples []byte) (Parser, error) {
	out, err := s.check(src, samples)
	if err != nil {
		return Parser{}, fmt.Errorf("update parser: %w", err)
	}
	err = s.write(ctx, func(tx pgx.Tx) error {
		var revision int
		var current, previous string
		err := tx.QueryRow(ctx, `SELECT p.revision, v.source, v.samples FROM siem.parsers AS p
			JOIN siem.parser_versions AS v ON v.name = p.name AND v.revision = p.revision WHERE p.name = $1`,
			out.Name).Scan(&revision, &current, &previous)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrUnknown
		}
		if err != nil {
			return err
		}
		if current == string(src) && previous == string(samples) {
			return ErrUnchanged
		}
		// Cổng 6 cần mẫu của đúng bản đang chạy, nên chạy sau khi giao dịch đã khoá bảng. Các cổng có trần thời gian,
		// và khoá này chỉ chặn lệnh ghi parser khác, không chặn normalizer đọc.
		if previous != "" {
			if _, _, err := s.gates(src, samples, []byte(previous)); err != nil {
				return fmt.Errorf("%w: %w", ErrInvalid, err)
			}
		}
		out.Revision = revision + 1
		if err := insertVersion(ctx, tx, &out, src, samples); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "UPDATE siem.parsers SET revision = $2 WHERE name = $1", out.Name, out.Revision)
		return err
	})
	if err != nil {
		return Parser{}, fmt.Errorf("update parser %q: %w", out.Name, err)
	}
	return out, nil
}

// List trả mọi parser người dùng, xếp theo tên.
func (s *ParserStore) List(ctx context.Context) ([]Parser, error) {
	rows, err := s.db.Query(ctx, `SELECT p.name, v.version, p.revision, v.created_at FROM siem.parsers AS p
		JOIN siem.parser_versions AS v ON v.name = p.name AND v.revision = p.revision ORDER BY p.name`)
	if err != nil {
		return nil, fmt.Errorf("list parsers: %w", err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Parser])
	if err != nil {
		return nil, fmt.Errorf("list parsers: %w", err)
	}
	return out, nil
}

// Source trả nội dung tệp đang chạy của parser name. Lỗi ErrUnknown khi không có.
func (s *ParserStore) Source(ctx context.Context, name string) (string, error) {
	return s.running(ctx, name, "source")
}

// Samples trả dòng mẫu của bản đang chạy của parser name, rỗng khi bản đó không có. Lỗi ErrUnknown khi không có parser.
func (s *ParserStore) Samples(ctx context.Context, name string) (string, error) {
	return s.running(ctx, name, "samples")
}

// running đọc một cột chữ của bản đang chạy. column là "source" hay "samples", do hai hàm trên đặt, không bao giờ từ
// người dùng.
func (s *ParserStore) running(ctx context.Context, name, column string) (string, error) {
	var text string
	err := s.db.QueryRow(ctx, `SELECT v.`+column+` FROM siem.parsers AS p
		JOIN siem.parser_versions AS v ON v.name = p.name AND v.revision = p.revision WHERE p.name = $1`, name).Scan(&text)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", fmt.Errorf("%w %q", ErrUnknown, name)
	}
	if err != nil {
		return "", fmt.Errorf("read parser %q: %w", name, err)
	}
	return text, nil
}

// check chạy các cổng không cần bản trước và từ chối id trùng parser đi kèm, trước khi mở giao dịch nào. Id trùng được
// báo trước lỗi cổng: sửa mẫu cũng không làm tệp đó được nhận. Trả Parser mang tên và phiên bản đọc từ tệp.
func (s *ParserStore) check(src, samples []byte) (Parser, error) {
	name, version, err := s.gates(src, samples, nil)
	if name != "" && slices.Contains(s.shipped, name) {
		return Parser{}, fmt.Errorf("%w: %q", ErrShipped, name)
	}
	if err != nil {
		return Parser{}, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	return Parser{Name: name, Version: version}, nil
}

// write chạy fn trong một giao dịch và tăng số phiên bản của bảng parser trong chính giao dịch đó, để normalizer biết
// lúc nào phải đọc lại. Câu tăng số đứng đầu để khoá dòng: hai lệnh ghi cùng lúc xếp hàng, nên phép đếm trần đúng.
func (s *ParserStore) write(ctx context.Context, fn func(pgx.Tx) error) error {
	return pgdb.Transact(ctx, s.db, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "UPDATE siem.config_versions SET version = version + 1 WHERE kind = 'parsers'")
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return errors.New("siem.config_versions has no row for parsers: run `siemctl migrate up`")
		}
		return fn(tx)
	})
}

// insertVersion ghi một dòng parser_versions cho bản out.Revision và điền giờ ghi vào out.
func insertVersion(ctx context.Context, tx pgx.Tx, out *Parser, src, samples []byte) error {
	return tx.QueryRow(ctx, `INSERT INTO siem.parser_versions (name, revision, version, source, samples)
		VALUES ($1, $2, $3, $4, $5) RETURNING created_at`, out.Name, out.Revision, out.Version, string(src), string(samples)).
		Scan(&out.UpdatedAt)
}
