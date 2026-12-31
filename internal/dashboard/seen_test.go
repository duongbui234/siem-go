package dashboard_test

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/dashboard"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/search"
)

// seenHistory là kho lịch sử giả: trả history hay fail, và đếm số lần được hỏi.
type seenHistory struct {
	history query.SeenHistory
	fail    error
	calls   atomic.Int32
}

// SeenHistory trả đúng một lịch sử cho mọi câu hỏi.
func (s *seenHistory) SeenHistory(context.Context, query.SeenKind, string, int) (query.SeenHistory, error) {
	s.calls.Add(1)
	return s.history, s.fail
}

// seenProfile là trang hồ sơ người có một ô "seen" và một ô câu dùng lookup first_seen_*.
const seenProfile = `id: nguoi
name: Hồ sơ người
vars:
  - {name: v, field: user.name, required: true}
panels:
  - title: Địa chỉ đã dùng
    viz: table
    seen: {kind: user_ip, var: v}
    size: {w: 12, h: 3}
  - title: Tên miền mới
    viz: table
    query: 'user.name=$v | lookup first_seen_domain query.hostname as fs | where fs.age < 86400 | stats count() by query.hostname'
    size: {w: 12, h: 3}
`

// newSeenService dựng dịch vụ có đúng trang hồ sơ seenProfile trên một kho sự kiện rỗng và kho lịch sử h.
func newSeenService(t *testing.T, h *seenHistory) *dashboard.Service {
	t.Helper()
	profiles, err := dashboard.LoadProfiles(fstest.MapFS{"p/nguoi.yaml": {Data: []byte(seenProfile)}}, "p")
	if err != nil {
		t.Fatalf("LoadProfiles: %v", err)
	}
	svc, err := dashboard.New(dashboard.Config{
		Profiles: profiles, Seen: h,
		Reader: search.Reader{Store: query.Store{Scanner: &eventStore{}}, Limits: search.DefaultLimits(install.Single)},
		Audit:  &book{}, Lane: 2, Log: slog.New(slog.DiscardHandler), Metrics: prometheus.NewRegistry(),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(svc.Close)
	return svc
}

// scopedAnalyst trả người trực đọc mọi nguồn, hay chỉ những nguồn sources khi có nêu.
func scopedAnalyst(sources ...string) auth.Principal {
	return auth.UserPrincipal(auth.User{Login: "truc-1"}, auth.NewRole(auth.RoleAnalyst, []string{"events.search"}, sources, false))
}

// TestSeenPanel: ô "seen" đổi lịch sử thành bảng có giờ UTC kèm mốc lịch sử; lỗi của kho thành lỗi của ô, không phải của
// trang.
func TestSeenPanel(t *testing.T) {
	t.Parallel()
	first := time.Date(2026, 12, 20, 9, 30, 0, 0, time.UTC)
	since := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	view := func(t *testing.T, h *seenHistory) dashboard.Result {
		t.Helper()
		res, err := newSeenService(t, h).View(t.Context(), scopedAnalyst(), dashboard.Request{Page: "nguoi", Profile: true, Vars: map[string]string{"v": "an"}}, dashboard.Origin{})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	h := &seenHistory{history: query.SeenHistory{
		Entries: []query.SeenEntry{{Value: "203.0.113.5", First: first, Last: first.Add(time.Hour)}}, Since: since, More: true,
	}}
	panel := view(t, h).Panels[0]
	if panel.State != dashboard.StateDone || panel.Seen == nil || !panel.Seen.Since.Equal(since) || !panel.Seen.More {
		t.Fatalf("ô = %s %s %+v", panel.State, panel.ErrorText, panel.Seen)
	}
	want := [][]string{{"203.0.113.5", "2026-12-20T09:30:00Z", "2026-12-20T10:30:00Z"}}
	if diff := cmp.Diff(want, panel.Rows); diff != "" || !slices.Equal(panel.Columns, []string{"src_endpoint.ip", "first_seen", "last_seen"}) {
		t.Errorf("bảng %v (-muốn +có):\n%s", panel.Columns, diff)
	}
	broken := view(t, &seenHistory{fail: errors.New("hỏng")}).Panels[0]
	if broken.State != dashboard.StateFailed || broken.ErrorCode != search.CodeInternal || len(broken.Rows) != 0 {
		t.Errorf("kho hỏng: ô = %s %s %v", broken.State, broken.ErrorCode, broken.Rows)
	}
}

// TestSeenPanel_NeedsAllSources_T89: người chỉ đọc vài nguồn thì cả ô "seen" lẫn ô câu dùng lookup first_seen_* hỏng với
// mã needs-all-sources, và kho lịch sử không được hỏi.
func TestSeenPanel_NeedsAllSources_T89(t *testing.T) {
	t.Parallel()
	h := &seenHistory{}
	res, err := newSeenService(t, h).View(t.Context(), scopedAnalyst("web-01"), dashboard.Request{Page: "nguoi", Profile: true, Vars: map[string]string{"v": "an"}}, dashboard.Origin{})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range res.Panels {
		if p.State != dashboard.StateFailed || p.ErrorCode != dashboard.CodeNeedsAllSources {
			t.Errorf("ô %q = %s %s", p.Spec.Title, p.State, p.ErrorCode)
		}
	}
	if n := h.calls.Load(); n != 0 {
		t.Errorf("kho lịch sử bị hỏi %d lần", n)
	}
}

// TestNew_SeenNeedsReader: trang hồ sơ có ô "seen" mà không đưa kho đọc lịch sử thì dựng dịch vụ lỗi ngay, không đợi tới
// lúc có người xem.
func TestNew_SeenNeedsReader(t *testing.T) {
	t.Parallel()
	profiles, err := dashboard.LoadProfiles(fstest.MapFS{"p/nguoi.yaml": {Data: []byte(seenProfile)}}, "p")
	if err != nil {
		t.Fatal(err)
	}
	_, err = dashboard.New(dashboard.Config{
		Profiles: profiles,
		Reader:   search.Reader{Store: query.Store{Scanner: &eventStore{}}, Limits: search.DefaultLimits(install.Single)},
		Audit:    &book{}, Lane: 1, Log: slog.New(slog.DiscardHandler), Metrics: prometheus.NewRegistry(),
	})
	if err == nil {
		t.Error("New nhận trang có ô seen mà không có kho đọc")
	}
}
