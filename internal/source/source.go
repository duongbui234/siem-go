// Package source giữ nguồn log trong PostgreSQL (LLD 03 mục 3.2): tên nguồn, parser, múi giờ, lớp
// thời hạn, danh tính kết nối (token, chứng chỉ), và số phiên bản mà mỗi lần ghi làm tăng. Đây là nơi
// duy nhất viết SQL cho các bảng nguồn: siemctl ghi qua Store, tiến trình sẽ đọc chúng qua bản chụp.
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

	"github.com/duongbui234/siem-go/internal/platform/pgdb"
)

// MaxSources là trần số nguồn của một bản cài (LLD 03 mục 5): bản chụp đọc cả bảng, nên bảng phải
// có cỡ biết trước.
const MaxSources = 10000

// Lỗi canh gác của Store. Người gọi hỏi bằng errors.Is; lỗi trả về luôn bọc thêm ngữ cảnh.
var (
	// ErrExists: đã có nguồn mang tên này, hay đã có danh tính mang mã băm này.
	ErrExists = errors.New("already exists")
	// ErrUnknownSource: không có nguồn mang tên này.
	ErrUnknownSource = errors.New("unknown source")
	// ErrUnchanged: nguồn đã mang đúng những giá trị được đưa; không gì được ghi, số phiên bản giữ nguyên.
	ErrUnchanged = errors.New("source already has these values")
	// ErrTooMany: đã đủ MaxSources nguồn, hay MaxIdentities danh tính.
	ErrTooMany = errors.New("limit reached")
	// ErrNotFound: không danh tính nào mở đầu bằng mã đã đưa.
	ErrNotFound = errors.New("not found")
	// ErrAmbiguous: nhiều danh tính cùng mở đầu bằng mã đã đưa.
	ErrAmbiguous = errors.New("ambiguous id")
	// ErrCommitUnknown là pgdb.ErrCommitUnknown: không biết COMMIT đã xong chưa.
	ErrCommitUnknown = pgdb.ErrCommitUnknown

	// Các lỗi dưới là giá trị người gọi đưa vào bị từ chối, và khi đó chưa có gì được ghi.

	// ErrBadName: tên nguồn sai dạng hoặc là tên dành riêng.
	ErrBadName = errors.New("bad source name")
	// ErrUnknownParser: binary này không có parser mang tên đó.
	ErrUnknownParser = errors.New("unknown parser")
	// ErrBadTimezone: không phải tên múi giờ dùng được.
	ErrBadTimezone = errors.New("unknown timezone")
	// ErrUnknownClass: lớp thời hạn chưa được khai trong siem.storage_classes.
	ErrUnknownClass = errors.New("storage class not declared")
	// ErrBadSilence: ngưỡng im lặng ngắn hơn MinSilentAfter.
	ErrBadSilence = errors.New("silence threshold too short")
	// ErrBadLimit: hạn mức byte mỗi giây ngoài khoảng MinBytesPerSecond tới MaxBytesPerSecond.
	ErrBadLimit = errors.New("byte limit out of range")
	// ErrBadID: mã danh tính sai dạng.
	ErrBadID = errors.New("bad identity id")
)

// Source là một nguồn log.
type Source struct {
	ID           string    `json:"id"`            // tên, không đổi được sau khi tạo vì nằm trong event_id
	Parser       string    `json:"parser"`        // tên parser gán cho nguồn
	Timezone     string    `json:"timezone"`      // tên IANA như "UTC" hay "Asia/Ho_Chi_Minh", cho log không ghi múi giờ
	StorageClass int       `json:"storage_class"` // lớp thời hạn, 0 tới 7
	CreatedAt    time.Time `json:"created_at"`
	// NoMask tắt việc che mật khẩu và token của nguồn (T-39). Đặt ngược để giá trị zero là che: bản chụp trên đĩa của bản
	// cũ không có trường này, và người tạo nguồn không nói gì thì phải được che.
	NoMask bool `json:"no_mask,omitempty"`
	// SilentAfter là ngưỡng im lặng: quá ngần ấy không có log nào thì là một sự cố. nil là không canh, và là giá trị zero, nên người tạo nguồn phải nói ra
	// DefaultSilentAfter. Không vào bản chụp trên đĩa: chỉ jobs cần nó, và jobs đọc thẳng PostgreSQL.
	SilentAfter *time.Duration `json:"-"`
	// MaxBytesPerSecond là hạn mức byte mỗi giây sau giải nén (ADR-0068). 0 là chưa biết: bản chụp ghi bởi bản cũ chưa có
	// cột này, hay người tạo nguồn không nói gì. Đọc qua ByteLimit, không đọc thẳng.
	MaxBytesPerSecond int64 `json:"max_bytes_per_second,omitempty"`
	// NoRecycle: không đóng êm kết nối syslog của nguồn khi tới tuổi (LLD 15c). Viết ngược để giá trị zero là có đóng, như
	// NoMask.
	NoRecycle bool `json:"no_recycle,omitempty"`
}

// Ba số của hạn mức một nguồn, byte mỗi giây; cùng số với ràng buộc và giá trị mặc định của migration 00062.
const (
	DefaultMaxBytesPerSecond = 2_000_000
	MinBytesPerSecond        = 100_000
	MaxBytesPerSecond        = 1_000_000_000
)

// ByteLimit trả hạn mức của nguồn, byte mỗi giây. Thiếu số, hay số không dương, thành DefaultMaxBytesPerSecond: không cấm
// nguồn, cũng không để nó gửi vô hạn.
func (s Source) ByteLimit() int64 {
	if s.MaxBytesPerSecond <= 0 {
		return DefaultMaxBytesPerSecond
	}
	return s.MaxBytesPerSecond
}

// Hai số của ngưỡng im lặng. Mặc định tám phút: cộng nhịp hỏi và lúc gửi tin thì vẫn dưới mười phút (NFR-27).
const (
	DefaultSilentAfter = 8 * time.Minute
	MinSilentAfter     = 2 * time.Minute
)

// Change là phần cần sửa của một nguồn. Trường nil là giữ nguyên, khác với giá trị zero: lớp thời
// hạn 0 là một lớp thật.
type Change struct {
	Parser       *string
	Timezone     *string
	StorageClass *int
	Mask         *bool // che bí mật trước khi lưu
	// SilentAfter có ba trạng thái: nil là giữ nguyên, trỏ tới nil là thôi canh, trỏ tới một số là ngưỡng mới.
	SilentAfter       **time.Duration
	MaxBytesPerSecond *int64 // hạn mức, byte mỗi giây
	Recycle           *bool  // đóng êm kết nối syslog khi tới tuổi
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

// Smoke là nguồn dành riêng cho sự kiện thử của chính siem-go (LLD 06 mục 3.3).
const Smoke = "smoke"

// CreateSource tạo một nguồn; CreatedAt do PostgreSQL điền, giá trị người gọi đưa bị bỏ qua. Lỗi:
// ErrExists, ErrTooMany, và các lỗi giá trị bị từ chối. MaxBytesPerSecond bằng 0 là hạn mức có sẵn. Tên Smoke bị từ chối ở đây chứ không ở ràng buộc của bảng, vì EnsureSmoke tạo nó.
func (s *Store) CreateSource(ctx context.Context, src Source) error {
	if src.ID == Smoke {
		return fmt.Errorf("create source %q: %w", src.ID, errReserved)
	}
	return s.createSource(ctx, src)
}

// EnsureSmoke tạo nguồn Smoke nếu chưa có, dùng parser mà nó đưa: sự kiện thử là một dòng syslog do siem-go viết, nên người vận hành không có gì để chọn. Gọi lại thì không đổi gì, và không tăng số phiên bản.
func (s *Store) EnsureSmoke(ctx context.Context, parser string) error {
	// Không canh im lặng: sự kiện thử có ngân sách lỗi của riêng nó.
	err := s.createSource(ctx, Source{ID: Smoke, Parser: parser, Timezone: "UTC"})
	if errors.Is(err, ErrExists) {
		return nil
	}
	return err
}

// createSource là thân chung của CreateSource và EnsureSmoke.
func (s *Store) createSource(ctx context.Context, src Source) error {
	limit := src.MaxBytesPerSecond
	if limit == 0 {
		limit = DefaultMaxBytesPerSecond
	}
	if err := s.check(&src.Timezone, &src.StorageClass, &limit); err != nil {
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
		if err := s.checkParser(ctx, tx, &src.Parser); err != nil {
			return err
		}
		_, err := tx.Exec(ctx,
			`INSERT INTO siem.sources (source_id, parser, timezone, storage_class, silent_after, mask_secrets,
				max_bytes_per_second, syslog_recycle)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
			src.ID, src.Parser, src.Timezone, src.StorageClass, src.SilentAfter, !src.NoMask, limit, !src.NoRecycle)
		return err
	})
	if err != nil {
		return fmt.Errorf("create source %q: %w", src.ID, constraintError(err))
	}
	return nil
}

// UpdateSource sửa các trường khác nil của c trên nguồn id. Lỗi: ErrUnchanged (mọi trường đã đúng như vậy),
// ErrUnknownSource, ErrUnknownParser, ErrBadTimezone, ErrUnknownClass, ErrBadSilence, ErrBadLimit; khi có lỗi thì
// không trường nào đổi.
func (s *Store) UpdateSource(ctx context.Context, id string, c Change) error {
	if err := s.check(c.Timezone, c.StorageClass, c.MaxBytesPerSecond); err != nil {
		return fmt.Errorf("update source %q: %w", id, err)
	}
	err := s.write(ctx, func(tx pgx.Tx) error {
		var silent *time.Duration
		if c.SilentAfter != nil {
			silent = *c.SilentAfter
		}
		if err := s.checkParser(ctx, tx, c.Parser); err != nil {
			return err
		}
		// Con trỏ nil đi tới PostgreSQL thành NULL, và coalesce giữ giá trị đang có. Riêng silent_after thì NULL là một giá trị thật, nên có cờ đi kèm.
		tag, err := tx.Exec(ctx, `UPDATE siem.sources SET
				parser = coalesce($2, parser),
				timezone = coalesce($3, timezone),
				storage_class = coalesce($4, storage_class),
				silent_after = CASE WHEN $5::boolean THEN $6::interval ELSE silent_after END,
				mask_secrets = coalesce($7, mask_secrets),
				max_bytes_per_second = coalesce($8, max_bytes_per_second),
				syslog_recycle = coalesce($9, syslog_recycle)
			WHERE source_id = $1
			  AND (parser, timezone, storage_class, silent_after, mask_secrets, max_bytes_per_second, syslog_recycle) IS DISTINCT FROM (coalesce($2, parser),
				coalesce($3, timezone), coalesce($4, storage_class),
				CASE WHEN $5::boolean THEN $6::interval ELSE silent_after END, coalesce($7, mask_secrets),
				coalesce($8, max_bytes_per_second), coalesce($9, syslog_recycle))`,
			id, c.Parser, c.Timezone, c.StorageClass, c.SilentAfter != nil, silent, c.Mask, c.MaxBytesPerSecond, c.Recycle)
		if err != nil {
			return err
		}
		if tag.RowsAffected() > 0 {
			return nil
		}
		// Không dòng nào đổi: tên không có, hay nguồn đã đúng như vậy. Trả lỗi ở cả hai ca, nên số phiên bản không tăng.
		var exists bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM siem.sources WHERE source_id = $1)", id).Scan(&exists); err != nil {
			return err
		}
		if exists {
			return ErrUnchanged
		}
		return ErrUnknownSource
	})
	if err != nil {
		return fmt.Errorf("update source %q: %w", id, constraintError(err))
	}
	return nil
}

// Sources trả mọi nguồn, xếp theo tên.
func (s *Store) Sources(ctx context.Context) ([]Source, error) {
	rows, err := s.db.Query(ctx,
		`SELECT source_id, parser, timezone, storage_class, created_at, silent_after, NOT mask_secrets,
			max_bytes_per_second, NOT syslog_recycle
		FROM siem.sources ORDER BY source_id`)
	if err != nil {
		return nil, fmt.Errorf("list sources: %w", err)
	}
	// CollectRows đóng rows và trả cả lỗi xảy ra giữa chừng khi đọc.
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Source, error) {
		var src Source
		err := row.Scan(&src.ID, &src.Parser, &src.Timezone, &src.StorageClass, &src.CreatedAt, &src.SilentAfter, &src.NoMask,
			&src.MaxBytesPerSecond, &src.NoRecycle)
		return src, err
	})
	if err != nil {
		return nil, fmt.Errorf("list sources: %w", err)
	}
	return out, nil
}

// Watched là một nguồn như việc canh im lặng cần thấy (LLD 06 mục 3.6).
type Watched struct {
	ID          string
	SilentAfter *time.Duration // nil là không canh
	Active      bool           // còn ít nhất một token hay chứng chỉ chưa thu hồi; hết thì nguồn đã được cho nghỉ, im là đúng
}

// Watched trả mọi nguồn cùng ngưỡng im lặng, xếp theo tên.
func (s *Store) Watched(ctx context.Context) ([]Watched, error) {
	rows, err := s.db.Query(ctx, `SELECT source_id, silent_after,
    EXISTS (SELECT FROM siem.source_identities AS i WHERE i.source_id = s.source_id AND i.revoked_at IS NULL)
FROM siem.sources AS s ORDER BY source_id`)
	if err != nil {
		return nil, fmt.Errorf("list watched sources: %w", err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Watched])
	if err != nil {
		return nil, fmt.Errorf("list watched sources: %w", err)
	}
	return out, nil
}

// checkParser từ chối parser không có trong binary và cũng không phải parser người vận hành đã thêm. Chạy trong giao
// dịch ghi nguồn, nên thấy đúng bảng parser lúc đó. Bảng siem.parsers do gói content ghi; ở đây chỉ đọc tên, như một
// khoá ngoại mà database không khai được vì parser đi kèm không nằm trong bảng. nil là không sửa.
func (s *Store) checkParser(ctx context.Context, tx pgx.Tx, parser *string) error {
	if parser == nil || slices.Contains(s.parsers, *parser) {
		return nil
	}
	rows, err := tx.Query(ctx, "SELECT name FROM siem.parsers ORDER BY name")
	if err != nil {
		return err
	}
	added, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	if slices.Contains(added, *parser) {
		return nil
	}
	known := "this binary has " + strings.Join(s.parsers, ", ")
	if len(added) > 0 {
		known += "; added here: " + strings.Join(added, ", ")
	}
	return fmt.Errorf("%w %q: %s", ErrUnknownParser, *parser, known)
}

// check từ chối giá trị mà bảng không tự chặn được, trước khi mở giao dịch: múi giờ lạ, lớp ngoài 0 tới 7 (để giá trị
// quá lớn không thành lỗi mã hoá khó hiểu), hạn mức ngoài khoảng (để câu lỗi nói được khoảng đúng). Trường nil là không sửa.
func (s *Store) check(timezone *string, class *int, limit *int64) error {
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
	if limit != nil && (*limit < MinBytesPerSecond || *limit > MaxBytesPerSecond) {
		return errLimitRange
	}
	return nil
}

// write chạy fn trong một giao dịch và tăng số phiên bản của bảng nguồn trong chính giao dịch đó: ghi
// được thì số mới xuất hiện cùng lúc với dữ liệu, fn lỗi thì cả hai cùng huỷ.
//
// Câu tăng số đứng đầu để khoá dòng config_versions: lệnh ghi thứ hai chờ ở câu này tới khi lệnh
// trước COMMIT, rồi mới đọc bảng.
func (s *Store) write(ctx context.Context, fn func(pgx.Tx) error) error {
	return s.transact(ctx, func(tx pgx.Tx) error {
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

// transact chạy fn trong một giao dịch của db (pgdb.Transact). db là một giao dịch đang mở, như khi
// siemctl ghi kiểm toán cùng thay đổi, thì đây là savepoint.
func (s *Store) transact(ctx context.Context, fn func(pgx.Tx) error) error {
	return pgdb.Transact(ctx, s.db, fn)
}

// errReserved là ErrBadName kèm luật đặt tên, cho cả tên mà PostgreSQL từ chối lẫn tên Smoke.
var errReserved = fmt.Errorf("%w: want 2 to 32 characters of a-z, 0-9 and -, starting with a letter; "+
	"audit, findings and smoke are reserved", ErrBadName)

// errLimitRange là ErrBadLimit kèm khoảng được nhận.
var errLimitRange = fmt.Errorf("%w: want %d to %d bytes per second", ErrBadLimit, MinBytesPerSecond, MaxBytesPerSecond)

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
		return errReserved
	case "sources_silent_after_check":
		return fmt.Errorf("%w: want at least %s, or none to stop watching the source", ErrBadSilence, MinSilentAfter)
	case "sources_max_bytes_per_second_check":
		return errLimitRange
	case "sources_storage_class_fkey":
		return ErrUnknownClass
	case "source_identities_pkey":
		return ErrExists
	case "source_identities_source_id_fkey":
		return ErrUnknownSource
	case "source_addresses_pkey":
		return ErrExists
	case "source_addresses_source_id_fkey":
		return ErrUnknownSource
	}
	return err
}
