package detect_test

import (
	"context"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/ids"
)

// Seam: vòng lập lịch thật với kho giả, trên đồng hồ của synctest. Lần tính trả sẵn các lần khớp; bài xét cái nào thành
// cảnh báo, tín hiệu nào mang cờ bị chặn. Câu SQL và số lần chặn thử ở exception_integration_test.go.

// exceptionID trả mã ngoại lệ thứ n của bài.
func exceptionID(n byte) uuid.UUID { return uuid.UUID{15: n} }

// excepted là một ngoại lệ tạo lúc created, hết hạn lúc expires.
func excepted(n byte, rule, cond string, created, expires time.Time) detect.Exception {
	return detect.Exception{ID: exceptionID(n), RuleID: rule, Condition: cond, CreatedAt: created, ExpiresAt: expires}
}

// sourceFirings trả một lần khớp của luật r cho mỗi địa chỉ, với số đếm đã cho.
func sourceFirings(r detect.Rule, end time.Time, counts map[string]int64) []alert.Firing {
	var out []alert.Firing
	for _, src := range []string{"10.0.0.7", "45.9.1.2"} {
		if n, ok := counts[src]; ok {
			out = append(out, alert.Firing{
				RuleID: r.ID, Entity: []ids.EntityField{{Name: "src_endpoint.ip", Value: src}}, EventCount: n, WindowEnd: end,
			})
		}
	}
	return out
}

// alertedAndBlocked đọc từ một kết quả đã ghi: địa chỉ nào ra cảnh báo, và ngoại lệ nào chặn tín hiệu của địa chỉ nào.
func alertedAndBlocked(res detect.Result) (alerted []string, blocked map[string]byte) {
	for _, f := range res.Firings {
		alerted = append(alerted, f.Entity[0].Value)
	}
	blocked = map[string]byte{}
	for _, s := range res.Signals {
		if s.Exception != uuid.Nil {
			blocked[s.Entity[0].Value] = s.Exception[15]
		}
	}
	return alerted, blocked
}

// TestException_SuppressedSignalVisible: lần khớp bị ngoại lệ chặn vẫn thành tín hiệu, mang mã ngoại lệ, mà không thành
// cảnh báo. Nhiều ngoại lệ cùng khớp thì lấy cái tạo sớm nhất; ngoại lệ của luật khác hay không còn hợp thì không chặn.
func TestException_SuppressedSignalVisible(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name       string
		exceptions func(now time.Time) []detect.Exception
		alerted    []string
		blocked    map[string]byte
	}{
		{"không có ngoại lệ", func(time.Time) []detect.Exception { return nil }, []string{"10.0.0.7", "45.9.1.2"}, map[string]byte{}},
		{"một địa chỉ", func(now time.Time) []detect.Exception {
			return []detect.Exception{excepted(1, "do-mat-khau", "src_endpoint.ip=10.0.0.7", now, now.Add(time.Hour))}
		}, []string{"45.9.1.2"}, map[string]byte{"10.0.0.7": 1}},
		{"cột đếm của luật", func(now time.Time) []detect.Exception {
			return []detect.Exception{excepted(2, "do-mat-khau", "lan<100", now, now.Add(time.Hour))}
		}, []string{"10.0.0.7"}, map[string]byte{"45.9.1.2": 2}},
		{"cho mọi luật", func(now time.Time) []detect.Exception {
			return []detect.Exception{excepted(3, "", "src_endpoint.ip=10.0.0.0/8", now, now.Add(time.Hour))}
		}, []string{"45.9.1.2"}, map[string]byte{"10.0.0.7": 3}},
		{"cho mọi luật, nhắc trường luật không có", func(now time.Time) []detect.Exception {
			return []detect.Exception{excepted(4, "", "NOT user.name=root", now, now.Add(time.Hour))}
		}, []string{"10.0.0.7", "45.9.1.2"}, map[string]byte{}},
		{"cái tạo sớm nhất thắng", func(now time.Time) []detect.Exception {
			return []detect.Exception{
				excepted(6, "", "src_endpoint.ip=10.0.0.7", now.Add(-time.Minute), now.Add(time.Hour)),
				excepted(5, "do-mat-khau", "src_endpoint.ip=*", now.Add(-time.Hour), now.Add(time.Hour)),
			}
		}, nil, map[string]byte{"10.0.0.7": 5, "45.9.1.2": 5}},
		{"luật khác, hay không còn hợp", func(now time.Time) []detect.Exception {
			return []detect.Exception{
				excepted(7, "luat-khac", "src_endpoint.ip=10.0.0.7", now, now.Add(time.Hour)),
				excepted(8, "do-mat-khau", "count>1", now, now.Add(time.Hour)), // cột đếm của luật tên "lan"
			}
		}, []string{"10.0.0.7", "45.9.1.2"}, map[string]byte{}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rule := bruteForce(t)
			synctest.Test(t, func(t *testing.T) {
				begin := time.Now()
				rule.ModeSince = begin.Add(-time.Hour)
				store := &recorder{fakeState: newFakeState()}
				store.exceptions = tt.exceptions(begin)
				var logs strings.Builder
				startScheduler(t, detect.SchedulerConfig{
					Load: detect.Fixed([]detect.Rule{rule}), Store: store, Log: slog.New(slog.NewTextHandler(&logs, nil)),
					Signals: sinkFunc(func(context.Context, []detect.Signal) error { return nil }),
					Evaluator: evalFunc(func(_ context.Context, r detect.Rule, _, now time.Time) (detect.Result, error) {
						return detect.Result{CoveredUntil: now, Firings: sourceFirings(r, now, map[string]int64{"10.0.0.7": 300, "45.9.1.2": 12})}, nil
					}),
				})
				synctest.Wait()
				alerted, blocked := alertedAndBlocked(store.first(t))
				if diff := cmp.Diff(tt.alerted, alerted); diff != "" {
					t.Errorf("cảnh báo (-muốn +nhận):\n%s", diff)
				}
				if diff := cmp.Diff(tt.blocked, blocked); diff != "" {
					t.Errorf("tín hiệu bị chặn (-muốn +nhận):\n%s", diff)
				}
				// Ngoại lệ không còn hợp thì log một lần cho mỗi bản luật, không lặp mỗi phút, và không chép điều kiện.
				time.Sleep(3 * time.Minute)
				synctest.Wait()
				stale := strings.Count(logs.String(), "no longer fits the rule")
				want := 0
				if tt.name == "luật khác, hay không còn hợp" {
					want = 1
				}
				if stale != want || strings.Contains(logs.String(), "count>1") {
					t.Errorf("log ngoại lệ lỗi thời %d lần, muốn %d:\n%s", stale, want, logs.String())
				}
			})
		})
	}
}

// TestException_Expires: hạn xét bằng giờ lúc lần chạy bắt đầu. Trước hạn thì chặn, sau hạn thì lần chạy kế kêu lại.
func TestException_Expires(t *testing.T) {
	t.Parallel()
	rule := bruteForce(t)
	synctest.Test(t, func(t *testing.T) {
		begin := time.Now()
		rule.ModeSince = begin.Add(-time.Hour)
		store := &recorder{fakeState: newFakeState()}
		store.exceptions = []detect.Exception{excepted(1, "do-mat-khau", "src_endpoint.ip=10.0.0.7", begin, begin.Add(90*time.Second))}
		startScheduler(t, detect.SchedulerConfig{
			Load: detect.Fixed([]detect.Rule{rule}), Store: store,
			Signals: sinkFunc(func(context.Context, []detect.Signal) error { return nil }),
			Evaluator: evalFunc(func(_ context.Context, r detect.Rule, _, now time.Time) (detect.Result, error) {
				return detect.Result{CoveredUntil: now, Firings: sourceFirings(r, now, map[string]int64{"10.0.0.7": 300})}, nil
			}),
		})
		time.Sleep(2*time.Minute + time.Second) // ba lần chạy: 0, 1 và 2 phút
		synctest.Wait()
		store.mu.Lock()
		defer store.mu.Unlock()
		var alerts []int
		for _, res := range store.committed {
			alerts = append(alerts, len(res.Firings))
		}
		if diff := cmp.Diff([]int{0, 0, 1}, alerts); diff != "" {
			t.Errorf("số cảnh báo mỗi lần chạy (-muốn +nhận):\n%s", diff)
		}
	})
}

// TestException_Blocked: xem trước một ngoại lệ trên các cảnh báo đã có dùng đúng cách tìm cột của hàm chặn thật: cột
// "by" và cột đếm mang tên luật đặt; thiếu cột thì không chặn, kể cả với NOT. Điều kiện nhắc thứ cảnh báo không giữ
// (luật khớp từng sự kiện được mọi trường) thì nói là không xem trước được, chứ không trả "không chặn gì".
func TestException_Blocked(t *testing.T) {
	t.Parallel()
	parse := func(source string) detect.Rule {
		r, err := detect.Parse("rule.yaml", []byte(source))
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	counting := parse("id: do\nversion: 1\nname: Dò\nseverity: high\nmode: alert\nevery: 1m\nwindow: 5m\nstep: 1m\n" +
		"entity: [src_endpoint.ip]\nquery: |\n  class_uid=3002 | stats count() as lan by src_endpoint.ip | where lan>=10\n")
	instant := parse("id: moi\nversion: 1\nname: Mỗi lần\nseverity: low\nmode: alert\nevery: 1m\nwindow: 5m\n" +
		"entity: [src_endpoint.ip]\nquery: class_uid=3002\n")
	// Lần khớp chỉ mang các trường "by" và số của count(): cột của phép gộp khác không có chỗ để xét.
	distinct := parse("id: nhieu\nversion: 1\nname: Nhiều người\nseverity: low\nmode: alert\nevery: 1m\nwindow: 5m\n" +
		"entity: [src_endpoint.ip]\nquery: |\n  class_uid=3002 | stats count() as lan, dc(user.name) as nguoi by src_endpoint.ip | where nguoi>=10\n")
	at := func(ip string, count int64) alert.Alert {
		return alert.Alert{ID: ip, Entity: []ids.EntityField{{Name: "src_endpoint.ip", Value: ip}}, EventCount: count}
	}
	// Cảnh báo của một bản luật cũ, gom theo người: bản đang chạy không có cột đó.
	older := alert.Alert{ID: "cu", Entity: []ids.EntityField{{Name: "user.name", Value: "root"}}, EventCount: 50}
	alerts := []alert.Alert{at("10.0.0.7", 12), at("45.9.1.2", 300), older}

	for name, tc := range map[string]struct {
		rule    detect.Rule
		cond    string
		blocked []string
		unseen  []string
		fails   bool
	}{
		"một địa chỉ":                           {rule: counting, cond: "src_endpoint.ip=10.0.0.7", blocked: []string{"10.0.0.7"}},
		"cột đếm mang tên luật":                 {rule: counting, cond: "lan>100", blocked: []string{"45.9.1.2"}},
		"NOT không chặn cảnh báo thiếu cột":     {rule: counting, cond: "NOT src_endpoint.ip=10.0.0.7", blocked: []string{"45.9.1.2"}},
		"luật từng sự kiện, trường là thực thể": {rule: instant, cond: "src_endpoint.ip=10.0.0.0/8", blocked: []string{"10.0.0.7"}},
		"trường cảnh báo không giữ":             {rule: instant, cond: "src_endpoint.ip=10.0.0.7 user.name=root", unseen: []string{"user.name"}},
		"điều kiện sai":                         {rule: counting, cond: "count>1", fails: true},
		"cột đếm đứng cạnh phép gộp khác":       {rule: distinct, cond: "lan>100", blocked: []string{"45.9.1.2"}},
		"cột của phép gộp khác":                 {rule: distinct, cond: "nguoi<20", fails: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			blocked, unseen, err := detect.Blocked(tc.rule, tc.cond, alerts)
			if (err != nil) != tc.fails {
				t.Fatalf("lỗi = %v", err)
			}
			var got []string
			for _, a := range blocked {
				got = append(got, a.ID)
			}
			if diff := cmp.Diff(tc.blocked, got); diff != "" {
				t.Errorf("bị chặn (-muốn +nhận):\n%s", diff)
			}
			if diff := cmp.Diff(tc.unseen, unseen); diff != "" {
				t.Errorf("không xem được (-muốn +nhận):\n%s", diff)
			}
		})
	}

	// Ngoại lệ còn hợp với luật đang chạy hay không.
	for cond, want := range map[string]bool{"src_endpoint.ip=10.0.0.7": true, "count>1": false, "user.name=root": false} {
		if got := detect.Usable(counting, detect.Exception{RuleID: "do", Condition: cond}); got != want {
			t.Errorf("Usable(%q) = %t", cond, got)
		}
	}
	// Ngoại lệ đã lưu từ trước mà nhắc cột đó thì không chặn gì, nên trang phải nói vậy.
	if detect.Usable(distinct, detect.Exception{RuleID: "nhieu", Condition: "nguoi<20"}) {
		t.Error("Usable(nguoi<20) = true, mà lần khớp không mang cột nguoi")
	}
	if !detect.Usable(counting, detect.Exception{Condition: "user.name=root"}) {
		t.Error("ngoại lệ cho mọi luật được nhắc mọi trường cơ bản")
	}
}

// TestException_AllRules_EntityOnly_ADR0034: ngoại lệ cho mọi luật chỉ chặn lần khớp có đủ mọi trường nó nhắc trong thực
// thể (LLD 09 mục 3.5). Luật khớp từng sự kiện đọc được mọi cột của sự kiện, nên bài này canh nó giữ đúng giới hạn đó:
// không thì một ngoại lệ viết để quét một luật lặng lẽ làm câm luật khác. Ngoại lệ của riêng luật vẫn xét trên sự kiện.
func TestException_AllRules_EntityOnly_ADR0034(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name, rule, cond string
		alerted          []string
		blocked          map[string]byte
	}{
		{"mọi luật, trường ngoài thực thể", "", "status_id=2", []string{"10.0.0.7", "45.9.1.2"}, map[string]byte{}},
		{"mọi luật, trường là thực thể", "", "src_endpoint.ip=10.0.0.7", []string{"45.9.1.2"}, map[string]byte{"10.0.0.7": 1}},
		{"mọi luật, thực thể kèm trường ngoài", "", "src_endpoint.ip=10.0.0.7 status_id=2", []string{"10.0.0.7", "45.9.1.2"}, map[string]byte{}},
		{"riêng luật, trường ngoài thực thể", "moi-lan", "status_id=2", nil, map[string]byte{"10.0.0.7": 1, "45.9.1.2": 1}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rule := instantRule(t, "src_endpoint.ip")
			synctest.Test(t, func(t *testing.T) {
				begin := time.Now()
				rule.ModeSince = begin.Add(-time.Hour)
				store := &recorder{fakeState: newFakeState()}
				store.exceptions = []detect.Exception{excepted(1, tt.rule, tt.cond, begin, begin.Add(time.Hour))}
				events := &fakeEvents{clock: time.Now, events: []fakeEvent{
					{at: begin.Add(-time.Minute), ingest: begin.Add(-time.Second), src: "10.0.0.7"},
					{at: begin.Add(-time.Minute), ingest: begin.Add(-time.Second), src: "45.9.1.2"},
				}}
				startScheduler(t, detect.SchedulerConfig{
					Load: detect.Fixed([]detect.Rule{rule}), Store: store, Evaluator: detect.NewEvaluator(events),
					Signals: sinkFunc(func(context.Context, []detect.Signal) error { return nil }),
				})
				synctest.Wait()
				alerted, blocked := alertedAndBlocked(store.first(t))
				slices.Sort(alerted)
				if diff := cmp.Diff(tt.alerted, alerted); diff != "" {
					t.Errorf("cảnh báo (-muốn +nhận):\n%s", diff)
				}
				if diff := cmp.Diff(tt.blocked, blocked); diff != "" {
					t.Errorf("tín hiệu bị chặn (-muốn +nhận):\n%s", diff)
				}
			})
		})
	}
}
