//go:build integration

package content_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/content"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// Seam: DashboardStore trên PostgreSQL thật của lab, mỗi bài một database riêng đã migrate (LLD 14 mục 3.9).

// pageCheck đứng thay bộ kiểm trang: kho chỉ cần id, name, tóm tắt và lỗi. Tệp là các dòng "id: …" và "name: …"; tóm
// tắt là độ dài tệp, để bài thấy nó đi theo tệp qua mỗi lần ghi.
func pageCheck(src []byte) (content.PageMeta, error) {
	meta := content.PageMeta{Summary: fmt.Appendf(nil, `{"panels": %d}`, len(src))}
	for line := range strings.SplitSeq(string(src), "\n") {
		if v, ok := strings.CutPrefix(line, "id: "); ok {
			meta.ID = v
		}
		if v, ok := strings.CutPrefix(line, "name: "); ok {
			meta.Name = v
		}
	}
	if meta.Name == "" {
		return content.PageMeta{}, errors.New("missing name")
	}
	return meta, nil
}

// addUser thêm một người vào siem.users để làm chủ trang (khoá ngoại).
func addUser(t *testing.T, conn *pgx.Conn, login string) uuid.UUID {
	t.Helper()
	id := uuid.New()
	if _, err := conn.Exec(t.Context(), "INSERT INTO siem.users (user_id, login, role_id) VALUES ($1, $2, 'analyst')", id, login); err != nil {
		t.Fatalf("thêm người %s: %v", login, err)
	}
	return id
}

// dashboardFile trả một tệp trang tối thiểu mang tên name.
func dashboardFile(name string) string { return "id: x\nname: " + name + "\n" }

// newKey trả một mã trang đúng dạng, khác nhau theo n.
func newKey(n int) string { return fmt.Sprintf("u-%016x", n) }

// TestDashboardStore_Lifecycle: thêm, đọc, liệt kê theo người, sửa có điều kiện số bản và chủ, xoá; tên lấy từ tệp, và
// trang riêng của người khác không rời PostgreSQL kèm tệp.
func TestDashboardStore_Lifecycle(t *testing.T) {
	t.Parallel()
	conn := connect(t, testkit.MigratedPostgres(t))
	ctx := t.Context()
	an, binh := addUser(t, conn, "an"), addUser(t, conn, "binh")
	store := content.NewDashboardStore(conn, pageCheck)

	added, err := store.Add(ctx, content.Dashboard{Key: newKey(1), OwnerID: an, Source: dashboardFile("Của An")})
	if err != nil || added.Name != "Của An" || added.Revision != 1 || added.Owner != "an" || added.UpdatedAt.IsZero() {
		t.Fatalf("Add = %+v, %v", added, err)
	}
	if _, err := store.Add(ctx, content.Dashboard{Key: newKey(2), OwnerID: binh, Source: "id: x\n"}); err == nil {
		t.Error("tệp không qua bộ kiểm vẫn được thêm")
	}
	if _, err := store.Add(ctx, content.Dashboard{Key: newKey(2), OwnerID: binh, Shared: true, Source: dashboardFile("Chung")}); err != nil {
		t.Fatal(err)
	}

	// Get trả cả trang riêng: quyền là việc của người gọi.
	if got, err := store.Get(ctx, newKey(1)); err != nil || got.OwnerID != an || got.Source != dashboardFile("Của An") {
		t.Errorf("Get = %+v, %v", got, err)
	}
	// list trả "tên:có tóm tắt" của các trang người viewer thấy, và đòi không dòng nào kèm tệp.
	list := func(viewer uuid.UUID, all bool) string {
		rows, err := store.List(ctx, viewer, all)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, r := range rows {
			if r.Source != "" {
				t.Errorf("List trả cả tệp của %q", r.Name)
			}
			out = append(out, fmt.Sprintf("%s:%t", r.Name, r.Summary != nil))
		}
		return strings.Join(out, ",")
	}
	for _, c := range []struct {
		viewer uuid.UUID
		all    bool
		want   string
	}{
		{an, false, "Chung:true,Của An:true"},
		{binh, false, "Chung:true"},
		{binh, true, "Chung:true,Của An:false"},
		{uuid.Nil, false, "Chung:true"},
	} {
		if got := list(c.viewer, c.all); got != c.want {
			t.Errorf("List(%v, %t) = %q, muốn %q", c.viewer, c.all, got, c.want)
		}
	}

	change := content.Dashboard{Key: newKey(1), OwnerID: an, Revision: 1, Source: dashboardFile("Mới")}
	updated, err := store.Update(ctx, change)
	if err != nil || updated.Revision != 2 || updated.Name != "Mới" {
		t.Fatalf("Update = %+v, %v", updated, err)
	}
	if got, err := store.Get(ctx, newKey(1)); err != nil || string(got.Summary) != fmt.Sprintf(`{"panels": %d}`, len(dashboardFile("Mới"))) {
		t.Errorf("tóm tắt sau khi sửa = %s, %v", got.Summary, err)
	}
	for name, tt := range map[string]struct {
		edit func(*content.Dashboard)
		want error
	}{
		"số bản cũ":      {func(*content.Dashboard) {}, content.ErrDashboardChanged},
		"không phải chủ": {func(d *content.Dashboard) { d.OwnerID, d.Revision = binh, 2 }, content.ErrDashboardChanged},
		"mã lạ":          {func(d *content.Dashboard) { d.Key = newKey(9) }, content.ErrUnknownDashboard},
	} {
		d := change
		tt.edit(&d)
		if _, err := store.Update(ctx, d); !errors.Is(err, tt.want) {
			t.Errorf("%s: %v, muốn %v", name, err, tt.want)
		}
	}

	gone, err := store.Delete(ctx, newKey(1))
	if err != nil || gone.Name != "Mới" || gone.Owner != "an" {
		t.Errorf("Delete = %+v, %v", gone, err)
	}
	for name, err := range map[string]error{
		"Get":    func() error { _, err := store.Get(ctx, newKey(1)); return err }(),
		"Delete": func() error { _, err := store.Delete(ctx, newKey(1)); return err }(),
	} {
		if !errors.Is(err, content.ErrUnknownDashboard) {
			t.Errorf("%s sau khi xoá: %v", name, err)
		}
	}
}

// TestDashboardStore_ShareAndImport: chia sẻ không đổi nội dung, số bản hay giờ sửa; nhập theo "id" tạo một trang
// không chủ, cập nhật đúng nó ở lần sau, không đụng trang của người khác cùng "id"; hai lượt nhập cùng lúc ra một trang.
func TestDashboardStore_ShareAndImport(t *testing.T) {
	t.Parallel()
	admin := testkit.MigratedPostgres(t)
	conn := connect(t, admin)
	ctx := t.Context()
	store := content.NewDashboardStore(conn, pageCheck)

	mine, err := store.Add(ctx, content.Dashboard{Key: newKey(1), OwnerID: addUser(t, conn, "an"), Source: dashboardFile("Của An")})
	if err != nil {
		t.Fatal(err)
	}
	shared, err := store.SetShared(ctx, mine.Key, true)
	if err != nil || !shared.Shared || shared.Revision != 1 || !shared.UpdatedAt.Equal(mine.UpdatedAt) || shared.Source != mine.Source {
		t.Errorf("SetShared = %+v, %v", shared, err)
	}
	if _, err := store.SetShared(ctx, mine.Key, true); !errors.Is(err, content.ErrDashboardUnchanged) {
		t.Errorf("SetShared lần hai: %v, muốn ErrDashboardUnchanged", err)
	}
	if _, err := store.SetShared(ctx, newKey(9), true); !errors.Is(err, content.ErrUnknownDashboard) {
		t.Errorf("SetShared mã lạ: %v, muốn ErrUnknownDashboard", err)
	}
	if got, err := store.SetShared(ctx, mine.Key, false); err != nil || got.Shared {
		t.Errorf("bỏ chia sẻ = %+v, %v", got, err)
	}

	// An có một trang mang "id" x; nhập tệp cùng "id" tạo trang không chủ riêng, không đè trang của An.
	added, created, err := store.Import(ctx, content.Dashboard{Key: newKey(2), Source: dashboardFile("Nhập")})
	if err != nil || !created || added.Key != newKey(2) || added.OwnerID != uuid.Nil || !added.Shared || added.Revision != 1 {
		t.Fatalf("Import = %+v, %t, %v", added, created, err)
	}
	if _, _, err := store.Import(ctx, content.Dashboard{Key: newKey(3), Source: dashboardFile("Nhập")}); !errors.Is(err, content.ErrDashboardUnchanged) {
		t.Errorf("Import tệp y hệt: %v, muốn ErrDashboardUnchanged", err)
	}
	changed, created, err := store.Import(ctx, content.Dashboard{Key: newKey(3), Source: dashboardFile("Nhập lại")})
	if err != nil || created || changed.Key != added.Key || changed.Revision != 2 || changed.Name != "Nhập lại" {
		t.Errorf("Import tệp đã sửa = %+v, %t, %v", changed, created, err)
	}
	if got, err := store.Get(ctx, mine.Key); err != nil || got.Name != "Của An" {
		t.Errorf("trang của An sau khi nhập = %+v, %v", got, err)
	}
	if _, err := store.SetShared(ctx, added.Key, false); err == nil {
		t.Error("bỏ chia sẻ được trang không chủ: CHECK của bảng phải chặn")
	}

	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i := range errs {
		c := connect(t, admin)
		wg.Go(func() {
			_, _, errs[i] = content.NewDashboardStore(c, pageCheck).Import(context.Background(),
				content.Dashboard{Key: newKey(10 + i), Source: "id: y\nname: Cùng lúc\n"})
		})
	}
	wg.Wait()
	var n int
	if err := conn.QueryRow(ctx, "SELECT count(*) FROM siem.dashboards WHERE file_id = 'y'").Scan(&n); err != nil || n != 1 {
		t.Errorf("%d trang mang \"id\" y (%v), muốn 1; lỗi của hai lượt: %v", n, err, errs)
	}
	for _, err := range errs {
		if err != nil && !errors.Is(err, content.ErrDashboardUnchanged) {
			t.Errorf("Import cùng lúc: %v", err)
		}
	}
}

// TestDashboard_StoreLimits: một người nhiều nhất 100 trang, bản cài nhiều nhất 1.000, và hai lượt thêm cùng lúc ở sát
// trần thì đúng một lượt được.
func TestDashboard_StoreLimits(t *testing.T) {
	t.Parallel()
	admin := testkit.MigratedPostgres(t)
	conn := connect(t, admin)
	ctx := t.Context()
	an, binh := addUser(t, conn, "an"), addUser(t, conn, "binh")
	// fill chèn thẳng n trang của owner, mã bắt đầu từ first; "id" của tệp khác nhau vì trang không chủ đòi vậy.
	fill := func(owner *uuid.UUID, first, n int) {
		if _, err := conn.Exec(ctx, `INSERT INTO siem.dashboards (page_key, owner_id, shared, file_id, name, source, summary)
			SELECT 'u-' || lpad(to_hex($2::int + i), 16, '0'), $1, $1::uuid IS NULL, 'f' || ($2::int + i), 'n', 's', '{}'
			FROM generate_series(0, $3::int - 1) AS i`,
			owner, first, n); err != nil {
			t.Fatal(err)
		}
	}
	fill(&an, 1000, content.MaxDashboardsPerOwner-1)

	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i := range errs {
		c := connect(t, admin)
		wg.Go(func() {
			_, errs[i] = content.NewDashboardStore(c, pageCheck).Add(context.Background(),
				content.Dashboard{Key: newKey(i + 1), OwnerID: an, Source: dashboardFile("x")})
		})
	}
	wg.Wait()
	full := 0
	for _, err := range errs {
		switch {
		case errors.Is(err, content.ErrOwnerFull):
			full++
		case err != nil:
			t.Errorf("Add: %v", err)
		}
	}
	if full != 1 {
		t.Errorf("%d lượt bị từ chối, muốn đúng 1: %v", full, errs)
	}

	store := content.NewDashboardStore(conn, pageCheck)
	if _, err := store.Add(ctx, content.Dashboard{Key: newKey(10), OwnerID: binh, Source: dashboardFile("x")}); err != nil {
		t.Errorf("người khác thêm khi An đã đủ: %v", err)
	}
	fill(nil, 5000, content.MaxDashboards-content.MaxDashboardsPerOwner-1)
	if _, err := store.Add(ctx, content.Dashboard{Key: newKey(11), OwnerID: binh, Source: dashboardFile("x")}); !errors.Is(err, content.ErrInstallFull) {
		t.Errorf("Add khi bản cài đã đủ: %v", err)
	}
	if rows, err := store.List(ctx, binh, true); err != nil || len(rows) != content.MaxDashboards {
		t.Errorf("List = %d trang, %v", len(rows), err)
	}
}
