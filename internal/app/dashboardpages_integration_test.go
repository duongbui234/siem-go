//go:build integration

package app

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"

	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/dashboard"
)

// Seam: dashboardPages (dashboard.UserPages thật) trên PostgreSQL của lab bằng role siem_api, đọc lại bảng và kiểm toán
// bằng tài khoản quản trị.

// TestDashboardPages_SiemAPI: mỗi thay đổi của trang người dùng đi cùng một dòng kiểm toán, bằng quyền của siem_api; dòng
// kiểm toán không ghi được thì trang không đổi; lỗi của kho thành lỗi dịch vụ hiểu.
func TestDashboardPages_SiemAPI(t *testing.T) {
	t.Parallel()
	_, sources, conn := sourceWorld(t)
	pages := dashboardPages(sources)
	ctx := t.Context()
	owner := uuid.New()
	if _, err := conn.Exec(ctx, "INSERT INTO siem.users (user_id, login, role_id) VALUES ($1, 'an', 'analyst')", owner); err != nil {
		t.Fatal(err)
	}
	key := dashboard.NewKey()
	source := "id: " + key + "\nname: Thử\npanels:\n  - {title: Tổng, viz: number, query: '* | stats count()', size: {w: 3, h: 2}}\n"
	// note ghi action với đúng hàm của dịch vụ.
	note := func(action string) dashboard.Note {
		return func(p dashboard.Stored) audit.Entry {
			return dashboard.ChangeEntry("an", action, dashboard.Origin{}, p, nil)
		}
	}

	row := dashboard.Stored{Key: key, OwnerID: owner, Source: source}
	if err := pages.Add(ctx, row, note(dashboard.ActionCreate)); err != nil {
		t.Fatalf("Add: %v", err)
	}
	got, err := pages.Get(ctx, key)
	if err != nil || got.Name != "Thử" || got.Owner != "an" || got.Revision != 1 || got.OwnerID != owner {
		t.Fatalf("Get = %+v, %v", got, err)
	}
	if err := pages.Update(ctx, dashboard.Stored{Key: key, OwnerID: owner, Revision: 7, Source: source}, note(dashboard.ActionUpdate)); !errors.Is(err, dashboard.ErrStale) {
		t.Errorf("Update bản cũ: %v", err)
	}
	// Dòng kiểm toán thiếu actor bị bảng từ chối: cả giao dịch phải lùi lại.
	broken := func(p dashboard.Stored) audit.Entry {
		return audit.Entry{Action: dashboard.ActionUpdate, Object: p.Key, Result: audit.OK}
	}
	if err := pages.Update(ctx, dashboard.Stored{Key: key, OwnerID: owner, Revision: 1, Source: source + "# hai\n"}, broken); err == nil {
		t.Error("Update không ghi được kiểm toán mà vẫn nil")
	}
	if got, err := pages.Get(ctx, key); err != nil || got.Revision != 1 || got.Source != source {
		t.Errorf("trang đã đổi dù kiểm toán hỏng: %+v, %v", got, err)
	}
	if err := pages.Update(ctx, dashboard.Stored{Key: key, OwnerID: owner, Revision: 1, Source: source + "# hai\n"}, note(dashboard.ActionUpdate)); err != nil {
		t.Fatalf("Update: %v", err)
	}
	if list, err := pages.List(ctx, owner, false); err != nil || len(list) != 1 || list[0].Revision != 2 {
		t.Errorf("List = %+v, %v", list, err)
	}
	// Chia sẻ bằng quyền của siem_api; bấm lần hai không đổi gì nên không có dòng kiểm toán nào, và không lỗi.
	for range 2 {
		if err := pages.SetShared(ctx, key, true, note(dashboard.ActionShare)); err != nil {
			t.Fatalf("SetShared: %v", err)
		}
	}
	if got, err := pages.Get(ctx, key); err != nil || !got.Shared || got.Revision != 2 {
		t.Errorf("sau khi chia sẻ = %+v, %v", got, err)
	}
	if err := pages.SetShared(ctx, key, false, note(dashboard.ActionUnshare)); err != nil {
		t.Fatalf("bỏ chia sẻ: %v", err)
	}
	if err := pages.SetShared(ctx, dashboard.NewKey(), true, note(dashboard.ActionShare)); !errors.Is(err, dashboard.ErrNoPage) {
		t.Errorf("chia sẻ mã lạ: %v", err)
	}
	if err := pages.Delete(ctx, key, note(dashboard.ActionDelete)); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := pages.Get(context.Background(), key); !errors.Is(err, dashboard.ErrNoPage) {
		t.Errorf("Get sau khi xoá: %v", err)
	}

	lines, _ := auditLines(t, conn)
	var actions []string
	for _, l := range lines {
		actions = append(actions, l.Action+" "+l.Object)
	}
	want := []string{
		"dashboard.create " + key, "dashboard.update " + key, "dashboard.share " + key, "dashboard.unshare " + key,
		"dashboard.delete " + key,
	}
	if !slices.Equal(actions, want) {
		t.Errorf("kiểm toán = %q, muốn %q", actions, want)
	}
	if queries, ok := lines[0].Detail["queries"].([]any); !ok || len(queries) != 1 || queries[0] != "* | stats count()" || lines[0].Detail["owner"] != "an" {
		t.Errorf("chi tiết kiểm toán = %v", lines[0].Detail)
	}
}
