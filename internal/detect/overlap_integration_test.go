//go:build integration

package detect_test

import (
	"context"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// Seam: target jobs trên ClickHouse và PostgreSQL thật: cửa sổ gối nhau đi trọn đường từ sự kiện tới dòng cảnh báo
// (ticket 34, bài thoát 7).

// tenLogins là tệp của luật dò mật khẩu với ngưỡng 10 lần trong 5 phút; extra là các khoá thêm, ví dụ step.
func tenLogins(version int, extra ...string) string {
	return strings.Replace(ruleYAML("do-mat-khau", version, extra...), "lan >= 2", "lan >= 10", 1)
}

// windowLab dựng hai database như ruleLab nhưng gieo đúng tệp luật file, và cho jobs đọc sự kiện thật.
func windowLab(t *testing.T, file string) (*pgxpool.Pool, detect.Config, string) {
	t.Helper()
	admin, cfg := database(t)
	seed(t, admin, file)
	cfg.WrapLoad = everySecond
	db := chtest.Database(t)
	cfg.Events = reader(t, chtest.Config(db, "siem_reader"))
	return admin, cfg, db
}

// spread là n lần đăng nhập hỏng của src rải đều trên [from, to], mỗi lần một event_id.
func spread(src string, from, to time.Time, n int) []login {
	out := make([]login, n)
	for i := range out {
		out[i] = login{at: from.Add(to.Sub(from) * time.Duration(i) / time.Duration(n-1)), src: src, id: uuid.New()}
	}
	return out
}

// boundary là một ranh giới 5 phút đã qua một giờ: B trong các bài này là "09:05" của ví dụ trong kế hoạch.
func boundary() time.Time { return time.Now().Add(-time.Hour).Truncate(5 * time.Minute) }

// TestRule_BurstAcrossBoundary_TD15: mười hai lần thử từ 09:03:50 tới 09:06:20 vắt qua ranh giới 09:05, mỗi bên sáu.
// Cửa sổ gối nhau ra đúng một cảnh báo đếm đủ 12; tắt gối nhau (step bằng window) thì không cửa sổ nào đủ 10. Một địa
// chỉ đối chứng đủ 10 lần gọn trong một cửa sổ nạp cùng câu INSERT, để "không có cảnh báo" là đã tính mà không kêu
// chứ không phải chưa tính.
func TestRule_BurstAcrossBoundary_TD15(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, step string
		want       map[string]int64
	}{
		{"gối nhau mỗi phút", "step: 1m\n", map[string]int64{"10.0.0.7": 12, "10.0.0.2": 10}},
		{"mặc định nửa cửa sổ", "", map[string]int64{"10.0.0.7": 12, "10.0.0.2": 10}},
		{"tắt gối nhau", "step: 5m\n", map[string]int64{"10.0.0.2": 10}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			admin, cfg, db := windowLab(t, tenLogins(1, tc.step))
			b := boundary()
			control := spread("10.0.0.2", b.Add(-20*time.Minute+10*time.Second), b.Add(-20*time.Minute+20*time.Second), 10)
			insertLogins(t, db, append(spread("10.0.0.7", b.Add(-70*time.Second), b.Add(80*time.Second), 12), control...)...)
			r := start(t, cfg, prometheus.NewRegistry())
			waitAlerts(t, admin, tc.want)
			r.cancel()
			if err := <-r.done; err != nil {
				t.Fatalf("Run: %v", err)
			}
			// jobs đã dừng nên đây là trạng thái cuối, không phải ảnh chụp giữa chừng.
			if got := alerts(t, admin); !maps.Equal(got, tc.want) {
				t.Errorf("cảnh báo = %v, muốn %v", got, tc.want)
			}
		})
	}
}

// TestRule_BurstArrivesInTwoBatches_TD15: nửa đầu của đợt đã nằm trong kho từ mười phút trước, nằm ngoài khoảng ingest
// mà lần chạy này xét; chỉ nửa sau làm bước của nó "bị chạm". Cửa sổ chứa cả đợt bắt đầu trước các bước đó, nên chỉ
// được tính nếu jobs suy ngược từ bước ra mọi cửa sổ trùm tới nó.
func TestRule_BurstArrivesInTwoBatches_TD15(t *testing.T) {
	t.Parallel()
	admin, cfg, db := windowLab(t, tenLogins(1, "step: 1m\n"))
	b := boundary()
	burst := spread("10.0.0.7", b.Add(-70*time.Second), b.Add(80*time.Second), 12)
	for i := range 6 {
		burst[i].arrived = time.Now().Add(-10 * time.Minute)
	}
	insertLogins(t, db, burst...)
	start(t, cfg, prometheus.NewRegistry())
	waitAlerts(t, admin, map[string]int64{"10.0.0.7": 12})
}

// TestRule_OverlapStillOneAlert_INV05_F07: đợt 20 phút, mỗi 30 giây một lần, chạm hàng chục cửa sổ gối nhau nhưng vẫn là
// một cảnh báo, và số trên nó là số sự kiện trong kho (đếm lại, không cộng cửa sổ: cộng thì mỗi lần được tính hai lần).
// Nửa sau tới ở lần chạy khác, để việc nhập đi qua cả đường "cảnh báo đã có trong bảng".
func TestRule_OverlapStillOneAlert_INV05_F07(t *testing.T) {
	t.Parallel()
	admin, cfg, db := windowLab(t, tenLogins(1))
	from := boundary()
	attack := spread("10.0.0.7", from, from.Add(19*time.Minute+30*time.Second), 40)
	insertLogins(t, db, attack[:20]...)
	start(t, cfg, prometheus.NewRegistry())
	waitAlerts(t, admin, map[string]int64{"10.0.0.7": 20})
	insertLogins(t, db, attack[20:]...)
	waitAlerts(t, admin, map[string]int64{"10.0.0.7": 40})
}

// TestRule_UpgradeNoSecondAlert_INV05: bản cũ tính cửa sổ sát nhau rồi ghi cảnh báo; nâng lên thì cùng phiên bản luật tự
// có bước nửa cửa sổ, và một sự kiện tới muộn làm các cửa sổ gối quanh cửa sổ cũ được tính. Chúng phải nhập vào cảnh
// báo cũ, không đẻ cái mới. "Bản cũ" dựng bằng WrapLoad ép Step bằng Window.
func TestRule_UpgradeNoSecondAlert_INV05(t *testing.T) {
	t.Parallel()
	admin, cfg, db := windowLab(t, tenLogins(1))
	b := boundary()
	old := cfg
	old.WrapLoad = func(load func(context.Context) ([]detect.Rule, error)) func(context.Context) ([]detect.Rule, error) {
		return everySecond(func(ctx context.Context) ([]detect.Rule, error) {
			rules, err := load(ctx)
			for i := range rules {
				rules[i].Step = rules[i].Window
			}
			return rules, err
		})
	}
	insertLogins(t, db, spread("10.0.0.7", b.Add(time.Minute), b.Add(4*time.Minute), 12)...)
	r := start(t, old, prometheus.NewRegistry())
	waitAlerts(t, admin, map[string]int64{"10.0.0.7": 12})
	r.cancel()
	if err := <-r.done; err != nil {
		t.Fatalf("Run: %v", err)
	}
	insertLogins(t, db, login{at: b.Add(2 * time.Minute), src: "10.0.0.7"})
	start(t, cfg, prometheus.NewRegistry())
	// alerts làm bài hỏng ngay khi một địa chỉ có hai cảnh báo.
	waitAlerts(t, admin, map[string]int64{"10.0.0.7": 13})
}
