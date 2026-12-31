package content

// Kho trang dashboard người dùng (LLD 14 mục 3.9, 4.1; ADR-0063). Mọi câu SQL lên siem.dashboards nằm ở đây. Gói này
// không biết định dạng tệp trang và không quyết ai được làm gì: tệp được kiểm bằng hàm do người gọi nối vào, còn quyền
// là việc của internal/dashboard.

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/platform/pgdb"
)

// Trần số trang (ADR-0063): danh sách trang dựng từ cả bảng, và một người không được lấp hết chỗ của người khác.
const (
	MaxDashboards         = 1000
	MaxDashboardsPerOwner = 100
)

// dashboardLock là khoá advisory của việc thêm trang ("siemdash"): hai lượt thêm cùng lúc phải xếp hàng, không thì cả
// hai đếm 99 và cùng ghi.
const dashboardLock = 0x7369656d_64617368

// Lỗi canh gác của DashboardStore; người gọi so bằng errors.Is.
var (
	// ErrUnknownDashboard: không có trang mang mã đó.
	ErrUnknownDashboard = errors.New("unknown dashboard page")
	// ErrDashboardChanged: trang còn đó nhưng chủ hay bản đã khác điều lệnh ghi đòi.
	ErrDashboardChanged = errors.New("the dashboard page was changed since it was read")
	// ErrOwnerFull: chủ trang đã đủ MaxDashboardsPerOwner trang.
	ErrOwnerFull = fmt.Errorf("the owner already has %d dashboard pages", MaxDashboardsPerOwner)
	// ErrInstallFull: bản cài đã đủ MaxDashboards trang.
	ErrInstallFull = fmt.Errorf("there are already %d dashboard pages", MaxDashboards)
)

// PageMeta là thứ kho chép ra cạnh tệp: khoá "id", "name", và tóm tắt dạng JSON mà kho chỉ cất chứ không đọc.
type PageMeta struct {
	ID, Name string
	Summary  []byte
}

// PageCheck đọc và kiểm một tệp trang người dùng rồi trả PageMeta của nó. internal/dashboard cài phần kiểm; kho đòi nó
// để không đường ghi nào đưa được vào bảng một tệp chưa kiểm, và để name, summary luôn khớp tệp.
type PageCheck func(source []byte) (PageMeta, error)

// Dashboard là một dòng của siem.dashboards. Khi ghi, người gọi điền Key, OwnerID, Shared, Source (và Revision ở
// Update); Name, Summary và UpdatedAt do kho điền.
type Dashboard struct {
	Key       string
	OwnerID   uuid.UUID // zero: trang không chủ
	Owner     string    // tên đăng nhập của chủ, rỗng khi không chủ
	Shared    bool
	Revision  int
	Name      string
	Source    string // rỗng ở List
	Summary   []byte // nil ở trang riêng của người khác trong List
	UpdatedAt time.Time
}

// DashboardStore đọc và ghi trang người dùng. Dùng được từ nhiều goroutine khi db của nó dùng được. db là một giao dịch
// đang mở thì mọi thay đổi đi cùng giao dịch đó, như dòng kiểm toán của người gọi.
type DashboardStore struct {
	db    DB
	check PageCheck
}

// NewDashboardStore trả DashboardStore trên db. check bắt buộc ở mọi đường ghi.
func NewDashboardStore(db DB, check PageCheck) *DashboardStore {
	return &DashboardStore{db: db, check: check}
}

// noOwner là giá trị thay NULL của owner_id khi đọc, khớp uuid.Nil.
const noOwner = "00000000-0000-0000-0000-000000000000"

// dashboardColumns là các cột chung của Get và List; hai %s là biểu thức của cột source và summary.
const dashboardColumns = `d.page_key, COALESCE(d.owner_id, '` + noOwner + `'::uuid), COALESCE(u.login, ''), d.shared,
	d.revision, d.name, %s, %s, d.updated_at
	FROM siem.dashboards AS d LEFT JOIN siem.users AS u ON u.user_id = d.owner_id`

// scanDashboard đọc một dòng theo thứ tự của dashboardColumns.
func scanDashboard(row pgx.CollectableRow) (Dashboard, error) {
	var d Dashboard
	err := row.Scan(&d.Key, &d.OwnerID, &d.Owner, &d.Shared, &d.Revision, &d.Name, &d.Source, &d.Summary, &d.UpdatedAt)
	return d, err
}

// List trả trang chia sẻ và trang của viewer; khi all thì thêm trang riêng của người khác với Summary nil: chỉ tên rời
// PostgreSQL. Không trang nào kèm tệp. Trang của viewer là trang có owner_id bằng viewer; uuid.Nil không là chủ trang nào.
func (s *DashboardStore) List(ctx context.Context, viewer uuid.UUID, all bool) ([]Dashboard, error) {
	rows, err := s.db.Query(ctx, `SELECT `+
		fmt.Sprintf(dashboardColumns, `''`, `CASE WHEN d.shared OR d.owner_id = $1 THEN d.summary END`)+`
		WHERE d.shared OR d.owner_id = $1 OR $2 ORDER BY d.name, d.page_key LIMIT $3`, viewer, all, MaxDashboards)
	if err != nil {
		return nil, fmt.Errorf("list dashboard pages: %w", err)
	}
	out, err := pgx.CollectRows(rows, scanDashboard)
	if err != nil {
		return nil, fmt.Errorf("list dashboard pages: %w", err)
	}
	return out, nil
}

// Get trả trang key, của bất cứ ai: người gọi xét quyền. Lỗi ErrUnknownDashboard.
func (s *DashboardStore) Get(ctx context.Context, key string) (Dashboard, error) {
	rows, err := s.db.Query(ctx, `SELECT `+fmt.Sprintf(dashboardColumns, "d.source", "d.summary")+` WHERE d.page_key = $1`, key)
	if err != nil {
		return Dashboard{}, fmt.Errorf("read dashboard page %s: %w", key, err)
	}
	out, err := pgx.CollectExactlyOneRow(rows, scanDashboard)
	if errors.Is(err, pgx.ErrNoRows) {
		return Dashboard{}, fmt.Errorf("%w %q", ErrUnknownDashboard, key)
	}
	if err != nil {
		return Dashboard{}, fmt.Errorf("read dashboard page %s: %w", key, err)
	}
	return out, nil
}

// Add kiểm tệp rồi thêm trang d và trả nó như đã ghi. Lỗi: lỗi của check, ErrOwnerFull, ErrInstallFull, hay lỗi của
// PostgreSQL. Khoá advisory giữ tới hết giao dịch ngoài cùng, nên các lượt thêm xếp hàng và phép đếm đúng.
func (s *DashboardStore) Add(ctx context.Context, d Dashboard) (Dashboard, error) {
	meta, err := s.check([]byte(d.Source))
	if err != nil {
		return Dashboard{}, err
	}
	d.Name, d.Summary, d.Revision = meta.Name, meta.Summary, 1
	err = pgdb.Transact(ctx, s.db, func(tx pgx.Tx) error {
		if err := room(ctx, tx, d.OwnerID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO siem.dashboards (page_key, owner_id, shared, name, source, summary)
			VALUES ($1, NULLIF($2::uuid, '`+noOwner+`'::uuid), $3, $4, $5, $6)`,
			d.Key, d.OwnerID, d.Shared, d.Name, d.Source, d.Summary); err != nil {
			return err
		}
		return fill(ctx, tx, &d)
	})
	if err != nil {
		return Dashboard{}, fmt.Errorf("add dashboard page: %w", err)
	}
	return d, nil
}

// room lấy khoá của việc thêm rồi đếm: còn chỗ cho một trang nữa của owner không. Trang không chủ chỉ chịu trần chung.
func room(ctx context.Context, tx pgx.Tx, owner uuid.UUID) error {
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", int64(dashboardLock)); err != nil {
		return err
	}
	var all, mine int
	if err := tx.QueryRow(ctx, "SELECT count(*), count(*) FILTER (WHERE owner_id = $1) FROM siem.dashboards", owner).
		Scan(&all, &mine); err != nil {
		return err
	}
	switch {
	case owner != uuid.Nil && mine >= MaxDashboardsPerOwner:
		return ErrOwnerFull
	case all >= MaxDashboards:
		return ErrInstallFull
	}
	return nil
}

// fill đọc hai thứ PostgreSQL điền khi ghi: tên đăng nhập của chủ và giờ sửa.
func fill(ctx context.Context, tx pgx.Tx, d *Dashboard) error {
	return tx.QueryRow(ctx, `SELECT COALESCE(u.login, ''), d.updated_at FROM siem.dashboards AS d
		LEFT JOIN siem.users AS u ON u.user_id = d.owner_id WHERE d.page_key = $1`, d.Key).Scan(&d.Owner, &d.UpdatedAt)
}

// Update đổi tệp của trang d.Key khi chủ còn là d.OwnerID và bản còn là d.Revision, rồi trả nó với bản mới. Điều kiện
// nằm trong chính câu UPDATE nên hai người sửa cùng lúc thì đúng một người được. Lỗi: lỗi của check,
// ErrUnknownDashboard, ErrDashboardChanged, hay lỗi của PostgreSQL.
func (s *DashboardStore) Update(ctx context.Context, d Dashboard) (Dashboard, error) {
	meta, err := s.check([]byte(d.Source))
	if err != nil {
		return Dashboard{}, err
	}
	d.Name, d.Summary = meta.Name, meta.Summary
	err = pgdb.Transact(ctx, s.db, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `UPDATE siem.dashboards
			SET name = $4, source = $5, summary = $6, revision = revision + 1, updated_at = now()
			WHERE page_key = $1 AND owner_id = $2 AND revision = $3 RETURNING revision, shared`,
			d.Key, d.OwnerID, d.Revision, d.Name, d.Source, d.Summary).Scan(&d.Revision, &d.Shared)
		if errors.Is(err, pgx.ErrNoRows) {
			var exists bool
			if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT FROM siem.dashboards WHERE page_key = $1)", d.Key).Scan(&exists); err != nil {
				return err
			}
			if !exists {
				return ErrUnknownDashboard
			}
			return ErrDashboardChanged
		}
		if err != nil {
			return err
		}
		return fill(ctx, tx, &d)
	})
	if err != nil {
		return Dashboard{}, fmt.Errorf("update dashboard page %s: %w", d.Key, err)
	}
	return d, nil
}

// Delete xoá trang key và trả dòng vừa xoá, cho kiểm toán. Lỗi: ErrUnknownDashboard, hay lỗi của PostgreSQL.
func (s *DashboardStore) Delete(ctx context.Context, key string) (Dashboard, error) {
	var d Dashboard
	err := pgdb.Transact(ctx, s.db, func(tx pgx.Tx) error {
		// Khoá dòng trước rồi đọc, để thứ ghi vào kiểm toán đúng là thứ bị xoá.
		if _, err := tx.Exec(ctx, "SELECT 1 FROM siem.dashboards WHERE page_key = $1 FOR UPDATE", key); err != nil {
			return err
		}
		var err error
		if d, err = NewDashboardStore(tx, s.check).Get(ctx, key); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "DELETE FROM siem.dashboards WHERE page_key = $1", key)
		return err
	})
	if err != nil {
		return Dashboard{}, fmt.Errorf("delete dashboard page %s: %w", key, err)
	}
	return d, nil
}
