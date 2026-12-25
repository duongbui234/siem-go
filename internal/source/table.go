package source

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/snapshot"
)

// Phần đọc cả bảng cho bản chụp (LLD 03 mục 3.3): tiến trình không hỏi PostgreSQL cho từng yêu cầu mà
// giữ toàn bộ bảng trong bộ nhớ.

// Hash là SHA-256 của một danh tính. Kiểu riêng để ghi ra JSON bằng hex, kể cả khi làm khoá map.
type Hash [32]byte

// MarshalText thực hiện encoding.TextMarshaler.
func (h Hash) MarshalText() ([]byte, error) { return hex.AppendEncode(nil, h[:]), nil }

// UnmarshalText thực hiện encoding.TextUnmarshaler. Chuỗi không đúng 64 ký tự hex là lỗi.
func (h *Hash) UnmarshalText(text []byte) error {
	if len(text) != hex.EncodedLen(len(h)) {
		return fmt.Errorf("hash of %d characters, want %d", len(text), hex.EncodedLen(len(h)))
	}
	_, err := hex.Decode(h[:], text)
	return err
}

// Table là cả bảng nguồn trong một bản chụp, xếp sẵn theo cách người đọc tra: nguồn theo tên, danh
// tính theo mã băm. Không sửa sau khi dựng: mọi goroutine đọc chung.
type Table struct {
	StorageClasses map[int]int       `json:"storage_classes"` // lớp thời hạn → số ngày giữ
	Sources        map[string]Source `json:"sources"`
	Identities     map[Hash]Identity `json:"identities"` // cả dòng đã thu hồi
}

// Sizes trả cỡ hai phần mà bản chụp canh (rỗng, vượt trần, mất quá nửa). Lớp thời hạn không canh:
// thiếu lớp 0 thì dùng 90 ngày.
func (t Table) Sizes() []snapshot.Size {
	return []snapshot.Size{
		{Name: "sources", N: len(t.Sources), Max: MaxSources},
		{Name: "identities", N: len(t.Identities), Max: MaxIdentities},
	}
}

// LoaderDB là phần của *pgxpool.Pool và *pgx.Conn mà Loader dùng.
type LoaderDB interface {
	BeginTx(ctx context.Context, opts pgx.TxOptions) (pgx.Tx, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// Loader đọc bảng nguồn cho snapshot.Holder, bằng role của tiến trình (chỉ đọc). Một Holder gọi nó từ
// một goroutine; không dùng chung giữa nhiều goroutine.
type Loader struct {
	db     LoaderDB
	log    *slog.Logger
	warned time.Time // lần gần nhất báo múi giờ lạ
}

// NewLoader trả Loader trên db. log nhận báo động về dòng sai do sửa tay.
func NewLoader(db LoaderDB, log *slog.Logger) *Loader { return &Loader{db: db, log: log} }

// metaQuery đọc mã bản cài cùng số phiên bản trong một câu, nên hai giá trị cùng một thời điểm.
const metaQuery = `SELECT (SELECT install_id::text FROM siem.install), version, confirmed
	FROM siem.config_versions WHERE kind = 'sources'`

// Meta thực hiện snapshot.Loader: một câu SELECT, chạy mỗi 5 giây.
func (l *Loader) Meta(ctx context.Context) (snapshot.Meta, error) {
	return readMeta(ctx, l.db)
}

// rowQuerier là phần chung của LoaderDB và pgx.Tx mà readMeta cần.
type rowQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// readMeta chạy metaQuery trên q, là pool hay giao dịch đang đọc bảng.
func readMeta(ctx context.Context, q rowQuerier) (snapshot.Meta, error) {
	var install *string // NULL khi chưa có dòng nào ở siem.install
	var meta snapshot.Meta
	err := q.QueryRow(ctx, metaQuery).Scan(&install, &meta.Version, &meta.Confirmed)
	if errors.Is(err, pgx.ErrNoRows) {
		return snapshot.Meta{}, errors.New("siem.config_versions has no row for sources")
	}
	if err != nil {
		return snapshot.Meta{}, err
	}
	if install == nil {
		return snapshot.Meta{}, errors.New("this database has no install id: run `siemctl migrate up`")
	}
	if meta.Install, err = uuid.Parse(*install); err != nil {
		return snapshot.Meta{}, fmt.Errorf("siem.install holds an unreadable install id: %w", err)
	}
	return meta, nil
}

// Load thực hiện snapshot.Loader: đọc mã bản cài, phiên bản và ba bảng trong một giao dịch REPEATABLE
// READ chỉ đọc, nên cả bốn nhìn cùng một thời điểm dù siemctl đang ghi. Đọc nhiều nhất một dòng quá
// trần: đủ để bản chụp từ chối, mà bộ nhớ vẫn có giới hạn.
func (l *Loader) Load(ctx context.Context) (Table, snapshot.Meta, error) {
	t := Table{StorageClasses: map[int]int{}, Sources: map[string]Source{}, Identities: map[Hash]Identity{}}
	var meta snapshot.Meta
	err := pgx.BeginTxFunc(ctx, l.db, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly},
		func(tx pgx.Tx) error {
			var err error
			if meta, err = readMeta(ctx, tx); err != nil {
				return err
			}
			if err := readClasses(ctx, tx, t.StorageClasses); err != nil {
				return err
			}
			if err := l.readSources(ctx, tx, t.Sources); err != nil {
				return err
			}
			return readIdentities(ctx, tx, t.Identities)
		})
	if err != nil {
		return Table{}, snapshot.Meta{}, fmt.Errorf("load sources: %w", err)
	}
	return t, meta, nil
}

// querier là phần chung của một giao dịch và một kết nối mà readClasses cần.
type querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// readClasses đọc các lớp thời hạn vào into: khoá là lớp, giá trị là số ngày giữ. Bản chụp gọi nó
// trong giao dịch của mình, Store.Retention gọi nó trên kết nối thường.
func readClasses(ctx context.Context, db querier, into map[int]int) error {
	rows, err := db.Query(ctx, "SELECT class, retention_days FROM siem.storage_classes")
	if err != nil {
		return err
	}
	var class, days int
	_, err = pgx.ForEachRow(rows, []any{&class, &days}, func() error {
		into[class] = days
		return nil
	})
	return err
}

// readSources đọc bảng nguồn vào into. Múi giờ lạ (chỉ xảy ra khi sửa tay) thì nguồn đó dùng UTC và ghi
// một dòng ERROR, nhiều nhất mỗi phút, thay vì từ chối cả bảng: một dòng sai không được làm mọi nguồn
// đứng.
func (l *Loader) readSources(ctx context.Context, tx pgx.Tx, into map[string]Source) error {
	rows, err := tx.Query(ctx,
		"SELECT source_id, parser, timezone, storage_class, created_at FROM siem.sources LIMIT $1", MaxSources+1)
	if err != nil {
		return err
	}
	var src Source
	var bad []string
	_, err = pgx.ForEachRow(rows, []any{&src.ID, &src.Parser, &src.Timezone, &src.StorageClass, &src.CreatedAt}, func() error {
		if _, err := time.LoadLocation(src.Timezone); err != nil {
			bad = append(bad, src.ID)
			src.Timezone = "UTC"
		}
		into[src.ID] = src
		return nil
	})
	if err == nil && len(bad) > 0 && time.Since(l.warned) >= time.Minute {
		l.warned = time.Now()
		l.log.ErrorContext(ctx, "unknown timezone in siem.sources, using UTC",
			logging.KeySourceID, bad[0], logging.KeyCount, len(bad))
	}
	return err
}

// readIdentities đọc bảng danh tính vào into, cả dòng đã thu hồi: tiến trình phải biết một token đã bị
// thu hồi, và phần đã thu hồi giữ bảng không bao giờ rỗng đi.
func readIdentities(ctx context.Context, tx pgx.Tx, into map[Hash]Identity) error {
	rows, err := tx.Query(ctx,
		"SELECT kind, sha256, source_id, created_at, revoked_at FROM siem.source_identities LIMIT $1", MaxIdentities+1)
	if err != nil {
		return err
	}
	var kind Kind
	var sum []byte
	var id Identity
	var revoked *time.Time
	_, err = pgx.ForEachRow(rows, []any{&kind, &sum, &id.SourceID, &id.CreatedAt, &revoked}, func() error {
		id.Kind, id.Sum, id.RevokedAt = kind, Hash(sum), time.Time{}
		if revoked != nil {
			id.RevokedAt = *revoked
		}
		into[id.Sum] = id
		return nil
	})
	return err
}

// Counts là số dòng của bảng tại lúc xác nhận.
type Counts struct {
	Version    int64
	Sources    int
	Identities int
}

// Confirm đánh dấu phiên bản hiện tại là đúng dù bảng nhỏ đi nhiều (siemctl source confirm): đặt
// confirmed = version, KHÔNG tăng phiên bản, để con số được xác nhận đúng là con số tiến trình đang
// thấy. Câu UPDATE khoá dòng phiên bản, nên số dòng đếm sau đó là của đúng phiên bản được xác nhận.
// Lỗi: ErrCommitUnknown khi không biết đã ghi hay chưa.
func (s *Store) Confirm(ctx context.Context) (Counts, error) {
	var c Counts
	err := s.transact(ctx, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx,
			"UPDATE siem.config_versions SET confirmed = version WHERE kind = 'sources' RETURNING version").Scan(&c.Version)
		if errors.Is(err, pgx.ErrNoRows) {
			return errors.New("siem.config_versions has no row for sources")
		}
		if err != nil {
			return err
		}
		return tx.QueryRow(ctx, "SELECT (SELECT count(*) FROM siem.sources), (SELECT count(*) FROM siem.source_identities)").
			Scan(&c.Sources, &c.Identities)
	})
	if err != nil {
		return c, fmt.Errorf("confirm sources: %w", err)
	}
	return c, nil
}
