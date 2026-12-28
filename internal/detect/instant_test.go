package detect_test

import (
	"context"
	"fmt"
	"iter"
	"slices"
	"testing"
	"time"

	gocmp "github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/query"
)

// Seam: detect.Evaluator trên kho giả: phần tính của luật khớp từng sự kiện (ticket 36). Đường đi trọn, cùng ngoại lệ,
// ở instant_integration_test.go.

// perEvent là tệp của luật moi-lan: mỗi lần đăng nhập hỏng một tín hiệu, cảnh báo gộp theo entity.
func perEvent(entity string) string {
	return fmt.Sprintf(`id: moi-lan
version: 1
name: Đăng nhập hỏng
severity: low
mode: alert
every: 1m
window: 5m
entity: [%s]
query: "class_uid=3002 status_id=2"
`, entity)
}

// instantRule đọc perEvent(entity) như jobs đọc tệp luật.
func instantRule(t *testing.T, entity string) detect.Rule {
	t.Helper()
	r, err := detect.Parse("moi-lan.yaml", []byte(perEvent(entity)))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return r
}

// TestRule_Evaluate_Instant_Cap_INV10: hai cửa sổ, mỗi cái 1.500 sự kiện của một máy ồn, cộng một sự kiện cũ nhất của
// máy im. Trần một lần chạy giữ máy im, rồi giữ tín hiệu mới nhất: cả 1.500 của cửa sổ sau và 499 cái mới nhất của cửa
// sổ trước. Chỉ cửa sổ bị cắt có khoảng hở. Cảnh báo vẫn đếm đủ.
func TestRule_Evaluate_Instant_Cap_INV10(t *testing.T) {
	t.Parallel()
	now := at(9, 11, 0)
	events := &fakeEvents{clock: func() time.Time { return now }}
	add := func(from time.Time, n int, src string) {
		for i := range n {
			events.events = append(events.events, fakeEvent{at: from.Add(time.Duration(i) * 100 * time.Millisecond), ingest: at(9, 10, 0), src: src})
		}
	}
	add(at(9, 0, 0), 1, "10.0.0.2")
	add(at(9, 1, 0), 1500, "10.0.0.1")
	add(at(9, 5, 0), 1500, "10.0.0.1")

	rule := instantRule(t, "src_endpoint.ip")
	res, err := detect.NewEvaluator(events).Evaluate(t.Context(), rule, at(9, 10, 30), now)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	bySrc := map[string]int{}
	oldest := at(10, 0, 0) // tín hiệu cũ nhất còn giữ của máy ồn
	for _, m := range res.Matches {
		bySrc[m.Entity[0].Value]++
		if m.Entity[0].Value == "10.0.0.1" && m.At.Before(oldest) {
			oldest = m.At
		}
	}
	// 1.500 sự kiện của cửa sổ 09:00 cách nhau 100 ms; giữ 499 cái mới nhất, tức từ cái thứ 1.001.
	if want := at(9, 1, 0).Add(1001 * 100 * time.Millisecond); len(res.Matches) != 2000 || bySrc["10.0.0.2"] != 1 || !oldest.Equal(want) {
		t.Errorf("%d tín hiệu %v, cũ nhất của máy ồn %s; muốn 2000, 1 của máy im, cũ nhất %s",
			len(res.Matches), bySrc, oldest.Format("15:04:05.000"), want.Format("15:04:05.000"))
	}
	var counts []string
	for _, f := range res.Firings {
		counts = append(counts, fmt.Sprintf("%s %s %d", f.WindowStart.Format("15:04"), f.Entity[0].Value, f.EventCount))
	}
	slices.Sort(counts)
	if diff := gocmp.Diff([]string{"09:00 10.0.0.1 1500", "09:00 10.0.0.2 1", "09:05 10.0.0.1 1500"}, counts); diff != "" {
		t.Errorf("cảnh báo (-muốn +nhận):\n%s", diff)
	}
	want := []detect.Gap{{RuleID: rule.ID, Kind: "event_window", Reason: "too_many_results", From: at(9, 0, 0), To: at(9, 5, 0)}}
	if diff := gocmp.Diff(want, res.Gaps); diff != "" || !res.Limited {
		t.Errorf("khoảng hở (-muốn +nhận), limited %v:\n%s", res.Limited, diff)
	}
}

// endless là kho giả có rows sự kiện khớp trong một cửa sổ, sinh dần để không phải giữ cả triệu cái trong bộ nhớ.
type endless struct {
	*fakeEvents
	rows int
}

// Scan đưa rows sự kiện của cùng một máy, cùng giờ, event_id giảm dần như kho thật.
func (e endless) Scan(context.Context, query.ScanPlan) iter.Seq2[query.Row, error] {
	return func(yield func(query.Row, error) bool) {
		row := query.Row{Time: at(9, 1, 0)}
		row.Values[query.FieldSourceID], row.Values[query.FieldClassUID], row.Values[query.FieldStatusID] = "bastion", "3002", "2"
		row.Values[query.FieldSrcIP] = "10.0.0.1"
		for i := e.rows; i > 0; i-- {
			row.Values[query.FieldEventID] = fmt.Sprintf("%032x", i)
			if !yield(row, nil) {
				return
			}
		}
	}
}

// TestRule_Evaluate_Instant_RowCap_INV10: cửa sổ có nhiều sự kiện khớp hơn trần số dòng thì phần đọc được vẫn ra tín
// hiệu và cảnh báo, còn phần không đọc thành khoảng hở riêng, để việc canh báo "không phủ hết".
func TestRule_Evaluate_Instant_RowCap_INV10(t *testing.T) {
	t.Parallel()
	now := at(9, 6, 0)
	rows := query.DefaultLimits().ScanRows
	events := endless{
		fakeEvents: &fakeEvents{clock: func() time.Time { return now }, events: []fakeEvent{{at: at(9, 1, 0), ingest: at(9, 5, 0)}}},
		rows:       rows + 1,
	}
	rule := instantRule(t, "src_endpoint.ip")
	res, err := detect.NewEvaluator(events).Evaluate(t.Context(), rule, at(9, 5, 30), now)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if len(res.Firings) != 1 || res.Firings[0].EventCount != int64(rows) {
		t.Errorf("cảnh báo = %+v, muốn một cái đếm %d", res.Firings, rows)
	}
	gap := detect.Gap{RuleID: rule.ID, Kind: "event_window", Reason: "too_many_events", From: at(9, 0, 0), To: at(9, 5, 0)}
	if !slices.Contains(res.Gaps, gap) || !res.Limited {
		t.Errorf("khoảng hở = %+v, limited %v; muốn có %+v", res.Gaps, res.Limited, gap)
	}
}

// TestRule_Recount_Instant_INV11: đếm lại cho cảnh báo gộp đếm đúng sự kiện của đúng thực thể trên quãng được hỏi; quãng
// không còn sự kiện nào thì để nil.
func TestRule_Recount_Instant_INV11(t *testing.T) {
	t.Parallel()
	events := &fakeEvents{clock: time.Now, events: []fakeEvent{
		{at: at(9, 1, 0), src: "10.0.0.1"},
		{at: at(9, 7, 0), src: "10.0.0.1"},
		{at: at(9, 8, 0), src: "10.0.0.1", ok: true}, // không khớp bộ lọc
		{at: at(9, 9, 0), src: "10.0.0.2"},
	}}
	entity := func(src string) []ids.EntityField { return []ids.EntityField{{Name: "src_endpoint.ip", Value: src}} }
	got, err := detect.NewEvaluator(events).Recount(t.Context(), instantRule(t, "src_endpoint.ip"), []alert.Span{
		{AlertID: "a", Entity: entity("10.0.0.1"), From: at(9, 0, 0), To: at(9, 10, 0)},
		{AlertID: "b", Entity: entity("10.0.0.3"), From: at(9, 0, 0), To: at(9, 10, 0)},
	})
	if err != nil {
		t.Fatalf("Recount: %v", err)
	}
	if diff := gocmp.Diff([]*alert.Recount{{AlertID: "a", Events: 2, Sources: []string{"bastion"}}, nil}, got); diff != "" {
		t.Errorf("số đếm lại (-muốn +nhận):\n%s", diff)
	}
}

// TestRule_Evaluate_Instant_MarksEmptyEntity: tín hiệu của sự kiện không có giá trị thực thể mang dấu, để sức khoẻ của
// luật đếm được. Nhìn thực thể thì không biết, vì nó đã được thay bằng event_id.
func TestRule_Evaluate_Instant_MarksEmptyEntity(t *testing.T) {
	t.Parallel()
	now := at(9, 11, 0)
	events := &fakeEvents{clock: func() time.Time { return now }, events: []fakeEvent{
		{at: at(9, 1, 0), ingest: at(9, 10, 0), src: ""}, {at: at(9, 1, 1), ingest: at(9, 10, 0), src: "10.0.0.1"},
	}}
	res, err := detect.NewEvaluator(events).Evaluate(t.Context(), instantRule(t, "src_endpoint.ip"), at(9, 10, 30), now)
	if err != nil || len(res.Matches) != 2 {
		t.Fatalf("Evaluate = %d tín hiệu, %v", len(res.Matches), err)
	}
	for _, m := range res.Matches {
		if empty := m.Entity[0].Name == "event_id"; m.EmptyEntity != empty {
			t.Errorf("tín hiệu %v: EmptyEntity = %v, muốn %v", m.Entity, m.EmptyEntity, empty)
		}
	}
}
