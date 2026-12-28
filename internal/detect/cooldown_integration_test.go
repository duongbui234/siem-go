//go:build integration

package detect_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/contract"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// Seam: target jobs trên ClickHouse và PostgreSQL thật: thời gian nguội và số đếm lại đi trọn đường từ sự kiện tới dòng
// cảnh báo.

// merged trả "số cửa sổ đã nhập" của cảnh báo duy nhất của địa chỉ src.
func merged(t *testing.T, admin *pgxpool.Pool, src string) int {
	t.Helper()
	list, err := alert.NewStore(admin).List(t.Context(), contract.AllSources(), "", alert.Position{}, 100)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	for _, a := range list {
		if a.Entity[0].Value == src {
			return a.MergedWindows
		}
	}
	t.Fatalf("không có cảnh báo của %s", src)
	return 0
}

// TestRule_Cooldown_INV11: hai đợt của một địa chỉ cách nhau 15 phút là một cảnh báo, và số trên nó là số sự kiện khớp
// từ đầu tới giờ, kể cả lần lẻ loi ở giữa không đủ ngưỡng để tự kêu: đếm lại ở kho, không cộng các cửa sổ. Một đợt
// nữa tới sau thì nhập tiếp vào cảnh báo đã có.
func TestRule_Cooldown_INV11(t *testing.T) {
	t.Parallel()
	admin, cfg, db := ruleLab(t)
	cfg.Events = reader(t, chtest.Config(db, "siem_reader"))
	base := time.Now().Add(-45 * time.Minute).Truncate(5 * time.Minute)
	logins := func(after time.Duration, n int) []login {
		var out []login
		for i := range n {
			out = append(out, login{at: base.Add(after + time.Minute + time.Duration(i)*time.Second), src: "10.0.0.9"})
		}
		return out
	}
	// Cả ba có sẵn trước khi jobs chạy: cảnh báo được tạo và được nhập trong cùng một lần chạy.
	var all []login
	for _, part := range [][]login{logins(0, 2), logins(7*time.Minute, 1), logins(15*time.Minute, 3)} {
		all = append(all, part...)
	}
	insertLogins(t, db, all...)
	start(t, cfg, prometheus.NewRegistry())
	waitAlerts(t, admin, map[string]int64{"10.0.0.9": 6})
	// Cửa sổ gối nhau (mặc định nửa cửa sổ): mỗi đợt đủ ngưỡng khớp ở hai cửa sổ. Hai đợt đủ ngưỡng là bốn cửa sổ,
	// một tạo cảnh báo và ba nhập vào; số sự kiện vẫn là 6, không cộng đôi.
	if n := merged(t, admin, "10.0.0.9"); n != 3 {
		t.Errorf("merged_windows = %d, muốn 3", n)
	}
	insertLogins(t, db, logins(25*time.Minute, 2)...)
	waitAlerts(t, admin, map[string]int64{"10.0.0.9": 8})
	if n := merged(t, admin, "10.0.0.9"); n != 5 {
		t.Errorf("merged_windows = %d, muốn 5", n)
	}
}

// TestRule_ResentUntimedLine_TD30: dòng không ghi giờ được gửi lại mang giờ nhận mới, nên cùng event_id nằm ở hai cửa
// sổ và cả hai cùng đủ ngưỡng. Vẫn một cảnh báo, đếm mỗi dòng một lần.
func TestRule_ResentUntimedLine_TD30(t *testing.T) {
	t.Parallel()
	admin, cfg, db := ruleLab(t)
	cfg.Events = reader(t, chtest.Config(db, "siem_reader"))
	first := time.Now().Add(-30 * time.Minute).Truncate(5 * time.Minute).Add(time.Minute)
	one, two := uuid.New(), uuid.New()
	send := func(at time.Time) {
		insertLogins(t, db, login{at: at, src: "10.0.0.8", id: one}, login{at: at.Add(time.Second), src: "10.0.0.8", id: two})
	}
	send(first)
	start(t, cfg, prometheus.NewRegistry())
	waitAlerts(t, admin, map[string]int64{"10.0.0.8": 2})
	send(first.Add(10 * time.Minute))
	eventually(t, "cửa sổ thứ hai nhập vào", func() bool { return merged(t, admin, "10.0.0.8") == 1 })
	if got := alerts(t, admin); got["10.0.0.8"] != 2 {
		t.Errorf("số đếm = %v, muốn 2", got)
	}
}

// TestRule_Cooldown_ClosedKeepsSources: cảnh báo "báo nhầm" của bastion, rồi địa chỉ đó đánh sang web thành cảnh báo
// mới. Đợt bastion sau đó vẫn im trên cảnh báo cũ, và số đếm lại của nó không kéo sự kiện hay nguồn web vào: cảnh báo cũ
// không biến khỏi màn hình người chỉ xem bastion (ADR-0047 quy tắc 3). Giờ đóng đặt tay, ngay sau cửa sổ đầu.
func TestRule_Cooldown_ClosedKeepsSources(t *testing.T) {
	t.Parallel()
	admin, cfg, db := ruleLab(t)
	cfg.Events = reader(t, chtest.Config(db, "siem_reader"))
	base := time.Now().Add(-45 * time.Minute).Truncate(5 * time.Minute)
	logins := func(after time.Duration, source string) []login {
		at := base.Add(after + time.Minute)
		return []login{{at: at, src: "10.0.0.7", source: source}, {at: at.Add(time.Second), src: "10.0.0.7", source: source}}
	}
	insertLogins(t, db, logins(0, "")...)
	start(t, cfg, prometheus.NewRegistry())
	waitAlerts(t, admin, map[string]int64{"10.0.0.7": 2})
	store := alert.NewStore(admin)
	list, err := store.List(t.Context(), contract.AllSources(), "", alert.Position{}, 10)
	if err != nil || len(list) != 1 {
		t.Fatalf("List = %v, %v", list, err)
	}
	old := list[0].ID
	if _, _, err := store.CloseAlert(t.Context(), contract.AllSources(), old, alert.FalsePositive, "", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(t.Context(), "UPDATE siem.alerts SET closed_at = $2 WHERE alert_id = $1", old, base.Add(6*time.Minute)); err != nil {
		t.Fatal(err)
	}
	// counts trả "số đếm nguồn" của mọi cảnh báo, cũ trước.
	counts := func() (out []string) {
		list, err := store.List(t.Context(), contract.AllSources(), "", alert.Position{}, 10)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range slices.Backward(list) {
			out = append(out, fmt.Sprintf("%d %s", a.EventCount, strings.Join(a.SourceIDs, ",")))
		}
		return out
	}
	insertLogins(t, db, logins(10*time.Minute, "web")...)
	eventually(t, "cảnh báo mới cho web", func() bool { return cmp.Equal(counts(), []string{"2 bastion", "2 web"}) })
	insertLogins(t, db, logins(20*time.Minute, "")...)
	eventually(t, "bastion nhập vào cảnh báo cũ", func() bool { return cmp.Equal(counts(), []string{"4 bastion", "2 web"}) })
}
