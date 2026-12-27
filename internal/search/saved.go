package search

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/query"
)

// Câu đã lưu (LLD 08 mục 3.3): một người đặt tên cho một câu hay dùng. Chỉ lưu tên và câu, không lưu khoảng giờ hay kết
// quả: chạy lại là đặt một câu tìm mới, với quyền của người đó lúc ấy. Của ai người nấy thấy, kể cả admin.

// Tên trong kiểm toán.
const (
	SaveAction   = "search.save"
	UnsaveAction = "search.unsave"
)

// maxSavedName là trần byte của tên, bằng ràng buộc của cột.
const maxSavedName = 128

var (
	// ErrNameTaken là người này đã có một câu lưu tên đó.
	ErrNameTaken = errors.New("you already have a saved search with this name")
	// ErrSavedFull là người này đã lưu đủ số câu cho phép.
	ErrSavedFull = errors.New("you have reached the limit of saved searches: delete one first")
	// ErrSavedName là tên không dùng được.
	ErrSavedName = errors.New("the name must be 1 to 128 bytes of text without control characters")
)

// savedLock là khoá advisory mà việc đếm rồi thêm câu lưu giữ, để trần mỗi người đúng khi nhiều yêu cầu tới cùng lúc:
// "siem" "save".
const savedLock int64 = 0x7369656d_73617665

// Saved là một câu đã lưu.
type Saved struct {
	ID          uuid.UUID
	Name, Query string
	CreatedAt   time.Time
}

// Save lưu câu q của by dưới tên name (bỏ khoảng trắng hai đầu). Câu được biên dịch trước, nên câu sai không lưu được.
// Lỗi: ErrSavedName, *query.SyntaxError, ErrNameTaken, ErrSavedFull, hay lỗi của PostgreSQL. Có một dòng kiểm toán
// trong cùng giao dịch.
func (s *Service) Save(ctx context.Context, by auth.Principal, name, q string, from Origin) (Saved, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > maxSavedName || !utf8.ValidString(name) || strings.ContainsFunc(name, unicode.IsControl) {
		return Saved{}, ErrSavedName
	}
	if _, err := query.Compile(q); err != nil {
		return Saved{}, err
	}
	out := Saved{ID: uuid.Must(uuid.NewV7()), Name: name, Query: q}
	err := audit.Do(ctx, s.cfg.DB, func(tx pgx.Tx) (audit.Entry, error) {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", savedLock); err != nil {
			return audit.Entry{}, fmt.Errorf("lock the saved searches: %w", err)
		}
		var n int
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM siem.saved_searches WHERE user_id = $1", by.UserID).Scan(&n); err != nil {
			return audit.Entry{}, fmt.Errorf("count saved searches: %w", err)
		}
		if n >= s.cfg.Limits.Saved {
			return audit.Entry{}, ErrSavedFull
		}
		err := tx.QueryRow(ctx, "INSERT INTO siem.saved_searches (saved_id, user_id, name, query) VALUES ($1, $2, $3, $4) RETURNING created_at",
			out.ID, by.UserID, out.Name, out.Query).Scan(&out.CreatedAt)
		if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok && pgErr.ConstraintName == "saved_searches_user_id_name_key" {
			return audit.Entry{}, ErrNameTaken
		}
		if err != nil {
			return audit.Entry{}, fmt.Errorf("save the search: %w", err)
		}
		return audit.Entry{
			Actor: by.Actor, Action: SaveAction, Object: out.ID.String(), Result: audit.OK,
			ClientIP: from.ClientIP, RequestID: from.RequestID,
			Detail: map[string]string{"name": out.Name, "query": out.Query},
		}, nil
	})
	if err != nil {
		return Saved{}, err
	}
	return out, nil
}

// SavedSearches trả các câu by đã lưu, theo tên.
func (s *Service) SavedSearches(ctx context.Context, by auth.Principal) ([]Saved, error) {
	rows, err := s.cfg.DB.Query(ctx, "SELECT saved_id, name, query, created_at FROM siem.saved_searches WHERE user_id = $1 ORDER BY name, saved_id", by.UserID)
	if err != nil {
		return nil, fmt.Errorf("list saved searches: %w", err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Saved])
	if err != nil {
		return nil, fmt.Errorf("list saved searches: %w", err)
	}
	return out, nil
}

// Unsave xoá câu đã lưu id của by, và ghi một dòng kiểm toán. Không có, hay của người khác: ErrNotFound.
func (s *Service) Unsave(ctx context.Context, by auth.Principal, id uuid.UUID, from Origin) error {
	return audit.Do(ctx, s.cfg.DB, func(tx pgx.Tx) (audit.Entry, error) {
		var name string
		err := tx.QueryRow(ctx, "DELETE FROM siem.saved_searches WHERE saved_id = $1 AND user_id = $2 RETURNING name", id, by.UserID).Scan(&name)
		if errors.Is(err, pgx.ErrNoRows) {
			return audit.Entry{}, ErrNotFound
		}
		if err != nil {
			return audit.Entry{}, fmt.Errorf("delete the saved search: %w", err)
		}
		return audit.Entry{
			Actor: by.Actor, Action: UnsaveAction, Object: id.String(), Result: audit.OK,
			ClientIP: from.ClientIP, RequestID: from.RequestID, Detail: map[string]string{"name": name},
		}, nil
	})
}
