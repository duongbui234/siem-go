//go:build integration

package alert_test

import (
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// Seam: alert.Store trên PostgreSQL thật, ghi bằng siem_app và đóng, nhận bằng siem_api: chuyện mới trên cảnh báo đã có
// người xử lý (ADR-0047).

// shutCase dựng một cảnh báo của cửa sổ 09:00 chỉ có nguồn bastion, nguội tới 10:05, rồi đóng nó với kết luận v. Giờ
// đóng đặt tay thành 09:12 (đồng hồ giả), nên "trước", "vắt qua" và "sau lúc đóng" là những cửa sổ cố định.
func shutCase(t *testing.T, v alert.Verdict) (*alert.Store, ids.AlertID) {
	t.Helper()
	app, _, admin := openStore(t)
	triage := triageStore(t, admin)
	id, _ := record(t, app, burst(0, 10))
	if _, _, err := triage.CloseAlert(t.Context(), all, id.String(), v, "", nil); err != nil {
		t.Fatalf("CloseAlert: %v", err)
	}
	super, err := pgdb.Open(t.Context(), admin)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(super.Close)
	if _, err := super.Exec(t.Context(), "UPDATE siem.alerts SET closed_at = $2 WHERE alert_id = $1",
		id.String(), window.Add(12*time.Minute)); err != nil {
		t.Fatal(err)
	}
	return app, id
}

// sent là burst(after, n) với các nguồn sources.
func sent(after time.Duration, n int64, sources ...string) alert.Firing {
	f := burst(after, n)
	f.SourceIDs = sources
	return f
}

// TestCooldown_ClosedTruePositive_NewAlert: đóng "đúng là tấn công" thì hết nguội. Cửa sổ trước và vắt qua lúc đóng vẫn
// nhập vào cảnh báo cũ; cửa sổ bắt đầu sau đó ra một cảnh báo mới, có thời gian nguội của riêng nó.
func TestCooldown_ClosedTruePositive_NewAlert(t *testing.T) {
	t.Parallel()
	s, old := shutCase(t, alert.TruePositive)
	for _, after := range []time.Duration{5 * time.Minute, 10 * time.Minute} {
		if id, _ := record(t, s, burst(after, 30)); id != old {
			t.Errorf("cửa sổ +%s bắt đầu trước lúc đóng mà ra cảnh báo khác", after)
		}
	}
	next, outcome := record(t, s, burst(15*time.Minute, 40))
	if next == old || outcome != alert.Created {
		t.Errorf("cửa sổ sau lúc đóng: %v, muốn cảnh báo mới", outcome)
	}
	if id, _ := record(t, s, burst(20*time.Minute, 5)); id != next {
		t.Error("cửa sổ kế tiếp không nhập vào cảnh báo mới")
	}
	if diff := cmp.Diff([][3]int64{{0, 30, 2}, {15, 40, 1}}, summary(t, s)); diff != "" {
		t.Errorf("cảnh báo (-muốn +nhận):\n%s", diff)
	}
}

// TestCooldown_ClosedFalsePositive_Silent: đóng "báo nhầm" mà nguồn không đổi thì im tới hết nguội, trước, vắt qua và
// sau lúc đóng như nhau; cảnh báo vẫn đóng.
func TestCooldown_ClosedFalsePositive_Silent(t *testing.T) {
	t.Parallel()
	s, old := shutCase(t, alert.FalsePositive)
	for _, after := range []time.Duration{5 * time.Minute, 10 * time.Minute, 15 * time.Minute, 60 * time.Minute} {
		if id, _ := record(t, s, burst(after, 20)); id != old {
			t.Errorf("cửa sổ +%s ra cảnh báo khác", after)
		}
	}
	if got := only(t, s); got.Status != alert.StatusClosed || got.MergedWindows != 4 {
		t.Errorf("cảnh báo %s, %d cửa sổ đã nhập; muốn đã đóng và 4", got.Status, got.MergedWindows)
	}
}

// TestCooldown_ClosedFalsePositive_NewSourceAlerts: kết luận chỉ làm im những nguồn có lúc đóng. Địa chỉ đó sang web thì
// ra đúng một cảnh báo mới; nguồn cũ vẫn im trên cảnh báo cũ, và cửa sổ có cả hai nguồn thuộc về cảnh báo mới.
func TestCooldown_ClosedFalsePositive_NewSourceAlerts(t *testing.T) {
	t.Parallel()
	s, old := shutCase(t, alert.FalsePositive)
	next, outcome := record(t, s, sent(15*time.Minute, 7, "web"))
	if next == old || outcome != alert.Created {
		t.Fatalf("nguồn mới sau lúc đóng: %v, muốn cảnh báo mới", outcome)
	}
	for _, tt := range []struct {
		f    alert.Firing
		want ids.AlertID
	}{
		{sent(20*time.Minute, 9, "web"), next},
		{sent(25*time.Minute, 3, "bastion"), old},
		{sent(30*time.Minute, 4, "bastion", "web"), next},
	} {
		if id, _ := record(t, s, tt.f); id != tt.want {
			t.Errorf("cửa sổ %s nguồn %v vào nhầm cảnh báo", tt.f.WindowStart.Format("15:04"), tt.f.SourceIDs)
		}
	}
	var got [][]string
	for _, a := range slices.Backward(list(t, s)) {
		got = append(got, a.SourceIDs)
	}
	if diff := cmp.Diff([][]string{{"bastion"}, {"bastion", "web"}}, got); diff != "" {
		t.Errorf("nguồn của từng cảnh báo (-muốn +nhận):\n%s", diff)
	}
}

// TestAlert_CloseRacesNewSource_INV05: một người đóng "báo nhầm" khi chỉ thấy bastion đúng lúc jobs thêm web, 1.000 lần,
// nửa số đó cảnh báo đã được nhận. Chỉ có hai kết cục được phép: câu đóng bị từ chối và cảnh báo còn mở, "mới", mang cả
// web; hoặc đóng được và web nằm trên một cảnh báo mới. Không lần nào web vào một cảnh báo đã đóng trong im lặng.
func TestAlert_CloseRacesNewSource_INV05(t *testing.T) {
	t.Parallel()
	app, pool, admin := openStore(t)
	triage := triageStore(t, admin)
	start := time.Now().UTC().Truncate(5 * time.Minute).Add(-10 * time.Minute)
	// one dựng một lần đua cho địa chỉ thứ i và báo kết cục nào đã xảy ra.
	one := func(i int) (refused bool) {
		entity := fmt.Sprintf("10.%d.%d.%d", i>>16, i>>8&0xff, i&0xff)
		f := of(burst(0, 10), entity)
		f.Cooldown = 3 * time.Hour
		f.WindowStart, f.WindowEnd = start, start.Add(5*time.Minute)
		f.FirstEventTime, f.LastEventTime = start, start
		old, _, err := app.Record(t.Context(), testkit.InstallID, f)
		if err != nil {
			t.Error(err)
			return false
		}
		if i%2 == 0 {
			if _, _, err := triage.Acknowledge(t.Context(), all, old.String(), "truc-1"); err != nil {
				t.Error(err)
			}
		}
		// Cửa sổ của web bắt đầu sau lúc đóng, dù câu nào tới trước.
		web := f
		web.SourceIDs = []string{"web"}
		web.WindowStart, web.WindowEnd = start.Add(time.Hour), start.Add(time.Hour+5*time.Minute)
		web.FirstEventTime, web.LastEventTime = web.WindowStart, web.WindowStart
		var (
			wg       sync.WaitGroup
			closeErr error
			taken    ids.AlertID
		)
		wg.Go(func() {
			_, _, closeErr = triage.CloseAlert(t.Context(), all, old.String(), alert.FalsePositive, "", []string{"bastion"})
		})
		wg.Go(func() {
			// Trong một giao dịch như jobs: khoá dòng ứng viên phải còn tới khi ghi xong.
			if err := pgx.BeginFunc(t.Context(), pool, func(tx pgx.Tx) (err error) {
				taken, _, err = alert.NewStore(tx).Record(t.Context(), testkit.InstallID, web)
				return err
			}); err != nil {
				t.Error(err)
			}
		})
		wg.Wait()
		got, err := triage.ByID(t.Context(), all, []string{old.String(), taken.String()})
		if err != nil {
			t.Error(err)
			return false
		}
		at := func(id ids.AlertID) alert.Alert {
			i := slices.IndexFunc(got, func(a alert.Alert) bool { return a.ID == id.String() })
			if i < 0 {
				return alert.Alert{}
			}
			return got[i]
		}
		a, b := at(old), at(taken)
		switch {
		case errors.Is(closeErr, alert.ErrNewSources):
			if taken != old || a.Status != alert.StatusNew || !slices.Equal(a.SourceIDs, []string{"bastion", "web"}) {
				t.Errorf("lần %d, đóng bị từ chối: cảnh báo %s %v", i, a.Status, a.SourceIDs)
			}
			return true
		case closeErr == nil:
			if taken == old || a.Status != alert.StatusClosed || !slices.Equal(a.SourceIDs, []string{"bastion"}) ||
				b.Status != alert.StatusNew || !slices.Equal(b.SourceIDs, []string{"web"}) {
				t.Errorf("lần %d, đóng được: cũ %s %v, nhận web %s %v", i, a.Status, a.SourceIDs, b.Status, b.SourceIDs)
			}
		default:
			t.Errorf("lần %d: CloseAlert = %v", i, closeErr)
		}
		return false
	}
	var (
		wg      sync.WaitGroup
		refused int
		mu      sync.Mutex
		slots   = make(chan struct{}, 4)
	)
	for i := range 1000 {
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			if one(i) {
				mu.Lock()
				defer mu.Unlock()
				refused++
			}
		})
	}
	wg.Wait()
	t.Logf("câu đóng thua %d/1000 lần, thắng %d lần", refused, 1000-refused)
}
