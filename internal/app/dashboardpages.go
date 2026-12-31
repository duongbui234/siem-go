package app

// Nối kho trang người dùng (content) với dịch vụ quyền (dashboard) và kiểm toán: ba gói đó không import nhau theo chiều
// này (depguard, F-01), nên chỗ ghép nằm ở đây.

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/content"
	"github.com/duongbui234/siem-go/internal/dashboard"
)

// checkPage là PageCheck của kho: đúng bộ kiểm trang người dùng của dịch vụ, kèm tóm tắt cho danh sách.
func checkPage(source []byte) (content.PageMeta, error) {
	id, name, summary, err := dashboard.Describe(source)
	if err != nil {
		return content.PageMeta{}, err
	}
	return content.PageMeta{ID: id, Name: name, Summary: summary}, nil
}

// dashboardPages cài dashboard.UserPages trên bảng siem.dashboards. Mỗi thay đổi đi cùng một dòng kiểm toán trong một
// giao dịch.
type dashboardPages struct{ db *pgxpool.Pool }

// store trả content.DashboardStore trên db, là pool hay giao dịch kiểm toán đang mở.
func (d dashboardPages) store(db content.DB) *content.DashboardStore {
	return content.NewDashboardStore(db, checkPage)
}

// List cài dashboard.UserPages.
func (d dashboardPages) List(ctx context.Context, viewer uuid.UUID, all bool) ([]dashboard.Stored, error) {
	rows, err := d.store(d.db).List(ctx, viewer, all)
	if err != nil {
		return nil, err
	}
	out := make([]dashboard.Stored, len(rows))
	for i, row := range rows {
		out[i] = storedDashboard(row)
	}
	return out, nil
}

// Get cài dashboard.UserPages.
func (d dashboardPages) Get(ctx context.Context, key string) (dashboard.Stored, error) {
	row, err := d.store(d.db).Get(ctx, key)
	if err != nil {
		return dashboard.Stored{}, dashboardError(err)
	}
	return storedDashboard(row), nil
}

// Add cài dashboard.UserPages.
func (d dashboardPages) Add(ctx context.Context, p dashboard.Stored, note dashboard.Note) error {
	return d.change(ctx, note, func(tx pgx.Tx) (content.Dashboard, error) {
		return d.store(tx).Add(ctx, dashboardRow(p))
	})
}

// Update cài dashboard.UserPages.
func (d dashboardPages) Update(ctx context.Context, p dashboard.Stored, note dashboard.Note) error {
	return d.change(ctx, note, func(tx pgx.Tx) (content.Dashboard, error) {
		return d.store(tx).Update(ctx, dashboardRow(p))
	})
}

// SetShared cài dashboard.UserPages. Trang đã đúng vậy (hai người cùng bấm) thì audit.Do bỏ giao dịch và trả nil.
func (d dashboardPages) SetShared(ctx context.Context, key string, shared bool, note dashboard.Note) error {
	return d.change(ctx, note, func(tx pgx.Tx) (content.Dashboard, error) {
		row, err := d.store(tx).SetShared(ctx, key, shared)
		if errors.Is(err, content.ErrDashboardUnchanged) {
			err = audit.ErrNoChange
		}
		return row, err
	})
}

// Delete cài dashboard.UserPages.
func (d dashboardPages) Delete(ctx context.Context, key string, note dashboard.Note) error {
	return d.change(ctx, note, func(tx pgx.Tx) (content.Dashboard, error) {
		return d.store(tx).Delete(ctx, key)
	})
}

// change chạy write rồi ghi dòng kiểm toán của trang nó trả, trong một giao dịch: không ghi được dòng thì không đổi gì.
func (d dashboardPages) change(ctx context.Context, note dashboard.Note, write func(pgx.Tx) (content.Dashboard, error)) error {
	err := audit.Do(ctx, d.db, func(tx pgx.Tx) (audit.Entry, error) {
		row, err := write(tx)
		if err != nil {
			return audit.Entry{}, err
		}
		return note(storedDashboard(row)), nil
	})
	return dashboardError(err)
}

// dashboardError đổi lỗi của kho thành lỗi mà dịch vụ và web hiểu; lỗi khác (PostgreSQL) giữ nguyên.
func dashboardError(err error) error {
	switch {
	case errors.Is(err, content.ErrUnknownDashboard):
		return dashboard.ErrNoPage
	case errors.Is(err, content.ErrDashboardChanged):
		return dashboard.ErrStale
	case errors.Is(err, content.ErrOwnerFull):
		return &dashboard.LimitError{Max: content.MaxDashboardsPerOwner, PerOwner: true}
	case errors.Is(err, content.ErrInstallFull):
		return &dashboard.LimitError{Max: content.MaxDashboards}
	}
	return err
}

// storedDashboard đổi một dòng của kho sang kiểu của dịch vụ. Tóm tắt không đọc được (chỉ khi ai đó sửa tay bảng) thành
// tóm tắt rỗng: trang vẫn liệt kê, mở và xoá được.
func storedDashboard(d content.Dashboard) dashboard.Stored {
	out := dashboard.Stored{
		Key: d.Key, OwnerID: d.OwnerID, Owner: d.Owner, Shared: d.Shared, Revision: d.Revision, Name: d.Name,
		Source: d.Source, UpdatedAt: d.UpdatedAt,
	}
	if len(d.Summary) > 0 {
		_ = json.Unmarshal(d.Summary, &out.Summary)
	}
	return out
}

// dashboardRow đổi ngược lại, cho đường ghi: chỉ những trường người gọi được đặt.
func dashboardRow(p dashboard.Stored) content.Dashboard {
	return content.Dashboard{Key: p.Key, OwnerID: p.OwnerID, Shared: p.Shared, Revision: p.Revision, Source: p.Source}
}
