//go:build integration

package match_test

import (
	"encoding/binary"
	"slices"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	alertv1 "github.com/duongbui234/siem-go/gen/siem/alert/v1"
	eventv1 "github.com/duongbui234/siem-go/gen/siem/event/v1"
	ingestv1 "github.com/duongbui234/siem-go/gen/siem/ingest/v1"
	"github.com/duongbui234/siem-go/internal/contract"
	"github.com/duongbui234/siem-go/internal/match"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/query"
)

// eventAt trả bản ghi events.norm số n của người dùng user, nhận lúc received: nhiều sự kiện hơn event, và giờ nhận cố
// định để mọi bản rơi vào đúng một phút của trần.
func (w *world) eventAt(n int, user string, received time.Time) []byte {
	w.t.Helper()
	id := make([]byte, 16)
	binary.BigEndian.PutUint64(id, uint64(n)+1) //nolint:gosec // G115: n không âm
	ev := &eventv1.NormalizedEvent{
		SchemaVersion: 1, EventId: id, SourceId: "web01",
		Time: timestamppb.New(received), ReceivedAt: timestamppb.New(received),
		ExpiresAt: timestamppb.New(received.AddDate(0, 0, 30)), ClassUid: 3002, Columns: &eventv1.Columns{UserName: user},
		RawData: []byte("Failed password"), OcsfJson: []byte("{}"),
		InstallId: testkit.InstallID[:], SourceAuth: ingestv1.SourceAuth_SOURCE_AUTH_TOKEN,
	}
	v, err := proto.Marshal(ev)
	if err != nil {
		w.t.Fatal(err)
	}
	return v
}

// alerts là nội dung của topic alert, tách theo loại: số tín hiệu của từng luật và các bản tin sức khoẻ theo thứ tự.
type alerts struct {
	signals map[string]int
	health  []*alertv1.RuleHealth
}

// readAlerts đọc mọi bản ghi đang có trong topic alert.
func (w *world) readAlerts() alerts {
	w.t.Helper()
	out := alerts{signals: map[string]int{}}
	n := int(w.alertEnd())
	if n == 0 {
		return out
	}
	for _, r := range w.signals(n) {
		out.add(w.t, r)
	}
	return out
}

// add giải một bản ghi của alert vào out.
func (out *alerts) add(t *testing.T, r *kgo.Record) {
	t.Helper()
	kind := ""
	for _, h := range r.Headers {
		if h.Key == contract.AlertKindHeader {
			kind = string(h.Value)
		}
	}
	switch kind {
	case contract.AlertKindSignal:
		var s alertv1.Signal
		if err := proto.Unmarshal(r.Value, &s); err != nil {
			t.Fatal(err)
		}
		out.signals[s.GetRuleId()]++
	case contract.AlertKindRuleHealth:
		h := &alertv1.RuleHealth{}
		if err := proto.Unmarshal(r.Value, h); err != nil {
			t.Fatal(err)
		}
		if string(r.Key) != h.GetRuleId() {
			t.Errorf("khoá của bản tin = %q, muốn mã luật %q", r.Key, h.GetRuleId())
		}
		out.health = append(out.health, h)
	default:
		t.Errorf("bản ghi loại %q", kind)
	}
}

// states trả "luật trạng-thái lý-do" của mọi bản tin, bỏ bản lặp do nhịp báo.
func (out alerts) states() []string {
	var s []string
	for _, h := range out.health {
		s = append(s, h.GetRuleId()+" "+h.GetState().String()+" "+h.GetReason())
	}
	return slices.Compact(s)
}

// TestMatch_PanicRule_T16: một luật panic trên mọi sự kiện bị ngắt riêng; luật bên cạnh vẫn ra đủ tín hiệu, lô vẫn
// được commit, và jobs nhận bản tin ngắt.
func TestMatch_PanicRule_T16(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	for i := range 20 {
		w.send(w.eventAt(i, "root", time.Now()))
	}
	r := w.start(fixedRules(rule(t, "hong", "user.name=root"), rule(t, "lanh", "user.name=root")),
		match.WithEvaluate(func(next match.EvaluateFunc) match.EvaluateFunc {
			return func(rl *match.Rule, row *query.Row) bool {
				if rl.ID == "hong" {
					panic("chữ của người gửi")
				}
				return next(rl, row)
			}
		}))
	w.eventually("đọc hết", func() bool { return w.committed() == w.sent })
	got := w.readAlerts()
	if diff := cmp.Diff(map[string]int{"lanh": 20}, got.signals); diff != "" {
		t.Errorf("tín hiệu (-muốn +nhận):\n%s", diff)
	}
	if diff := cmp.Diff([]string{"hong RULE_STATE_DISABLED matcher_panic"}, got.states()); diff != "" {
		t.Errorf("bản tin (-muốn +nhận):\n%s", diff)
	}
	if got := r.metric("siem_record_panics_total"); got != 1 {
		t.Errorf("siem_record_panics_total = %v, muốn 1: luật đã ngắt không được thử lại mỗi sự kiện", got)
	}
}

// TestMatch_SlowRule_T16: luật tốn quá hạn mức CPU của một phút log bị ngắt; luật bên cạnh ra đủ tín hiệu. Đồng hồ giả:
// mỗi lần thử luật chậm đẩy nó 5 ms.
func TestMatch_SlowRule_T16(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	received := time.Now().Truncate(time.Minute).Add(time.Second)
	values := make([][]byte, 900)
	for i := range values {
		values[i] = w.eventAt(i, "root", received)
	}
	w.send(values...)
	now := time.Now() // chỉ goroutine khớp đọc và ghi
	r := w.start(fixedRules(rule(t, "cham", "user.name=root"), rule(t, "nhanh", "user.name=root")),
		match.WithClock(func() time.Time { return now }),
		match.WithEvaluate(func(next match.EvaluateFunc) match.EvaluateFunc {
			return func(rl *match.Rule, row *query.Row) bool {
				if rl.ID == "cham" {
					now = now.Add(5 * time.Millisecond)
				}
				return next(rl, row)
			}
		}))
	w.eventually("đọc hết", func() bool { return w.committed() == w.sent })
	got := w.readAlerts()
	if got.signals["nhanh"] != 900 || got.signals["cham"] >= 900 || got.signals["cham"] == 0 {
		t.Errorf("tín hiệu = %v, muốn nhanh đủ 900 còn cham bị ngắt giữa chừng", got.signals)
	}
	if diff := cmp.Diff([]string{"cham RULE_STATE_DISABLED matcher_cpu"}, got.states()); diff != "" {
		t.Errorf("bản tin (-muốn +nhận):\n%s", diff)
	}
	if got := r.metric("siem_match_disabled"); got != 1 {
		t.Errorf("siem_match_disabled = %v, muốn 1", got)
	}
}

// TestMatch_FlushLimit_INV10: luật khớp mọi thứ dừng ở trần của một phút và báo số đã bỏ. 1.100 sự kiện của một người rồi
// 1.200 người khác nhau: 1.000 tín hiệu đầu, rồi chỉ người mới tới 2.000.
func TestMatch_FlushLimit_INV10(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	received := time.Now().Truncate(time.Minute).Add(time.Second)
	values := make([][]byte, 2300)
	for i := range values {
		user := "root"
		if i >= 1100 {
			user = "u" + string(rune('A'+i%26)) + time.Duration(i).String()
		}
		values[i] = w.eventAt(i, user, received)
	}
	w.send(values...)
	rl := rule(t, "moi", "user.name=*")
	rl.Entity = []query.Field{query.FieldUserName}
	r := w.start(fixedRules(rl))
	w.eventually("đọc hết", func() bool { return w.committed() == w.sent })
	got := w.readAlerts()
	if got.signals["moi"] != 2000 {
		t.Errorf("tín hiệu = %d, muốn 2000", got.signals["moi"])
	}
	var dropped uint64
	for _, h := range got.health {
		if h.GetState() != alertv1.RuleState_RULE_STATE_TRUNCATED || h.GetReason() != contract.ReasonRateLimit {
			t.Errorf("bản tin lạ: %v", h)
		}
		dropped = max(dropped, h.GetDropped())
		if !h.GetTo().AsTime().After(h.GetFrom().AsTime()) {
			t.Errorf("khoảng rỗng: %v", h)
		}
	}
	if dropped != 300 {
		t.Errorf("số đã bỏ báo cao nhất = %d, muốn 300", dropped)
	}
	if got := r.metric("siem_match_dropped_total"); got != 300 {
		t.Errorf("siem_match_dropped_total = %v, muốn 300", got)
	}
}

// TestMatch_LostEvents_INV06: Kafka xoá một đoạn events.norm lúc matcher đang nghỉ: lần chạy sau báo "mất" cho mọi luật,
// từ giờ của bản ghi cuối đã xử lý, rồi khớp tiếp phần còn lại.
func TestMatch_LostEvents_INV06(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	rules := fixedRules(rule(t, "a", "user.name=root"), rule(t, "b", "user.name=khong-ai"))
	w.send(w.eventAt(1, "root", time.Now()), w.eventAt(2, "root", time.Now()))
	first := w.start(rules)
	w.eventually("đọc hai bản đầu", func() bool { return w.committed() == 2 })
	if err := first.stop(); err != nil {
		t.Fatalf("Run() = %v", err)
	}
	w.send(w.eventAt(3, "root", time.Now()), w.eventAt(4, "root", time.Now()), w.eventAt(5, "root", time.Now()))
	offsets := kadm.Offsets{}
	offsets.Add(kadm.Offset{Topic: w.events, Partition: 0, At: 4}) // mất bản 3 và 4
	deleted, err := w.adm.DeleteRecords(t.Context(), offsets)
	if err == nil {
		err = deleted.Error()
	}
	if err != nil {
		t.Fatalf("DeleteRecords: %v", err)
	}
	w.start(rules)
	w.eventually("đọc phần còn lại", func() bool { return w.committed() == w.sent })
	got := w.readAlerts()
	if got.signals["a"] != 3 {
		t.Errorf("tín hiệu của a = %d, muốn 3 (hai bản đầu và bản còn lại)", got.signals["a"])
	}
	if diff := cmp.Diff([]string{"a RULE_STATE_LOST events_lost", "b RULE_STATE_LOST events_lost"}, got.states()); diff != "" {
		t.Errorf("bản tin (-muốn +nhận):\n%s", diff)
	}
	for _, h := range got.health {
		if from, to := h.GetFrom().AsTime(), h.GetTo().AsTime(); !to.After(from) || time.Since(from) > time.Minute {
			t.Errorf("khoảng %v tới %v không phải quãng vừa mất", from, to)
		}
	}
}
