//go:build integration

package detect_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/contract"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/ids"
)

// Seam: target jobs trên ClickHouse và PostgreSQL thật: luật "ít hơn N" (ticket 35), cùng PostgresState trên bảng thật
// cho phần xét lại cảnh báo cũ.

// fewLogins là tệp của luật "dưới 3 lần đăng nhập hỏng trong 5 phút", cửa sổ không gối, chờ 1 phút, không thời gian
// nguội để hai cửa sổ không nhập vào nhau.
func fewLogins() string {
	return strings.Replace(ruleYAML("it-dang-nhap", 1, "step: 5m\n", "wait: 1m\n", "cooldown: 0\n"), "lan >= 2", "lan < 3", 1)
}

// TestRule_LessThan_ClosedOnly_TD16: địa chỉ có 2 lần trong một cửa sổ đã đóng từ lâu thì có cảnh báo; địa chỉ có 1 lần
// trong cửa sổ đang mở thì chưa, dù cả hai nạp cùng câu INSERT. Sau đó log tới muộn đưa cửa sổ cũ lên 12 lần: cảnh báo
// còn nguyên với số lúc kêu và nói thêm "tính lại ra 12".
func TestRule_LessThan_ClosedOnly_TD16(t *testing.T) {
	t.Parallel()
	admin, cfg, db := windowLab(t, fewLogins())
	b := boundary()
	old := spread("10.0.0.1", b.Add(time.Minute), b.Add(2*time.Minute), 2)
	insertLogins(t, db, append(old, login{at: time.Now(), src: "10.0.0.2"})...)
	start(t, cfg, prometheus.NewRegistry())
	waitAlerts(t, admin, map[string]int64{"10.0.0.1": 2})

	insertLogins(t, db, spread("10.0.0.1", b.Add(3*time.Minute), b.Add(4*time.Minute), 10)...)
	var got []alert.Alert
	eventually(t, "số tính lại 12", func() bool {
		var err error
		got, err = alert.NewStore(admin).List(t.Context(), contract.AllSources(), "", alert.Position{}, 100)
		if err != nil {
			t.Fatalf("List: %v", err)
		}
		return len(got) == 1 && got[0].Recount == 12
	})
	if a := got[0]; a.EventCount != 2 || a.Entity[0].Value != "10.0.0.1" || !strings.Contains(a.Reason(), "tính lại ra 12 sự kiện") {
		t.Errorf("cảnh báo = %d sự kiện của %s; câu: %s", a.EventCount, a.Entity[0].Value, a.Reason())
	}
}

// TestStanding_GoneAndBack_TD16: cảnh báo của cửa sổ đã xét mà không còn lần khớp thì phải đếm lại; còn khớp thì thôi;
// đang mang số tính lại mà khớp trở lại thì xoá. Cảnh báo sinh từ câu khác hay cửa sổ dài khác không bị đụng tới.
func TestStanding_GoneAndBack_TD16(t *testing.T) {
	t.Parallel()
	pool, cfg := database(t)
	r := bruteForce(t)
	begin := boundary()
	f := alert.Firing{
		RuleID: r.ID, RuleVersion: r.Version, RuleName: r.Name, Severity: r.Severity, RuleQuery: r.Query,
		Entity:      []ids.EntityField{{Name: "src_endpoint.ip", Value: "10.0.0.9"}},
		WindowStart: begin, WindowEnd: begin.Add(r.Window),
		EventCount: 2, FirstEventTime: begin, LastEventTime: begin.Add(time.Second), SourceIDs: []string{"bastion"},
	}
	store := alert.NewStore(pool)
	id, _, err := store.Record(t.Context(), cfg.Install.ID, f)
	if err != nil {
		t.Fatalf("Record: %v", err)
	}
	state := detect.NewPostgresState(pool, cfg.Install.ID, nil)
	// standing trả mã các cảnh báo phải đếm lại và các cảnh báo khớp trở lại.
	standing := func(r detect.Rule, firings ...alert.Firing) (gone, back []string) {
		t.Helper()
		spans, back, err := state.Standing(t.Context(), r, []time.Time{begin}, firings)
		if err != nil {
			t.Fatalf("Standing: %v", err)
		}
		for _, s := range spans {
			gone = append(gone, s.AlertID)
		}
		return gone, back
	}
	// check so kết quả của một lần hỏi với mong đợi.
	check := func(name string, wantGone, wantBack, gone, back []string) {
		t.Helper()
		if !slices.Equal(gone, wantGone) || !slices.Equal(back, wantBack) {
			t.Errorf("%s: đếm lại %v, khớp lại %v; muốn %v và %v", name, gone, back, wantGone, wantBack)
		}
	}
	this := []string{id.String()}
	gone, back := standing(r)
	check("không còn khớp", this, nil, gone, back)
	gone, back = standing(r, f)
	check("vẫn khớp", nil, nil, gone, back)
	if err := store.SetRecount(t.Context(), alert.Recheck{AlertID: id.String(), Events: 12}); err != nil {
		t.Fatalf("SetRecount: %v", err)
	}
	gone, back = standing(r, f)
	check("khớp trở lại", nil, this, gone, back)
	other := r
	other.Query += " "
	gone, back = standing(other)
	check("câu khác", nil, nil, gone, back)
	other = r
	other.Window = 2 * r.Window
	gone, back = standing(other)
	check("cửa sổ dài khác", nil, nil, gone, back)

	if err := store.SetRecount(t.Context(), alert.Recheck{AlertID: id.String()}); err != nil {
		t.Fatalf("SetRecount: %v", err)
	}
	a, err := store.Get(t.Context(), contract.AllSources(), id.String())
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if diff := cmp.Diff(int64(0), a.Recount); diff != "" {
		t.Errorf("số tính lại sau khi xoá (-muốn +nhận):\n%s", diff)
	}
}
