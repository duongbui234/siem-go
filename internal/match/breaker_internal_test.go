package match

import (
	"bytes"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"

	alertv1 "github.com/duongbui234/siem-go/gen/siem/alert/v1"
	"github.com/duongbui234/siem-go/internal/contract"
	"github.com/duongbui234/siem-go/internal/query"
)

// harness là một bộ ngắt với đồng hồ tay và phép thử do bài điều khiển: luật trong panics thì panic, luật trong costs thì
// đẩy đồng hồ đi ngần đó mỗi lần thử.
type harness struct {
	t      *testing.T
	b      *breaker
	at     time.Time
	panics map[string]bool
	costs  map[string]time.Duration
}

// newHarness dựng bộ ngắt chưa có luật; giờ bắt đầu cố định, và giờ nhận của sự kiện bằng giờ đó.
func newHarness(t *testing.T) *harness {
	t.Helper()
	m, err := newMetrics(prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{t: t, at: time.Date(2026, 12, 30, 9, 0, 5, 0, time.UTC), panics: map[string]bool{}, costs: map[string]time.Duration{}}
	h.b = newBreaker(uuid.UUID{1}, func() time.Time { return h.at }, func(r *Rule, _ *query.Row) bool {
		h.at = h.at.Add(h.costs[r.ID])
		if h.panics[r.ID] {
			panic("chữ trong sự kiện")
		}
		return true
	}, slog.New(slog.DiscardHandler), m)
	h.b.received = h.at
	return h
}

// set dựng tập luật "mã@bản" khớp mọi sự kiện lớp bất kỳ, thực thể user.name, rồi chuyển bộ ngắt sang đó.
func (h *harness) set(rules ...string) *Set {
	h.t.Helper()
	plan, err := query.Compile("user.name=*")
	if err != nil {
		h.t.Fatal(err)
	}
	out := make([]Rule, len(rules))
	for i, spec := range rules {
		id, version := spec, uint32(1)
		if n := len(spec); n > 2 && spec[n-2] == '@' {
			id = spec[:n-2]
			v, _ := strconv.Atoi(spec[n-1:])
			version = uint32(v) //nolint:gosec // G115: một chữ số
		}
		out[i] = Rule{ID: id, Version: version, Plan: plan, Entity: []query.Field{query.FieldUserName}}
	}
	s := NewSet(out)
	h.b.use(s)
	return s
}

// offer thử một sự kiện của người dùng user qua tập s rồi trần tín hiệu, trả mã các luật có tín hiệu đi.
func (h *harness) offer(s *Set, user string) []string {
	return h.offerAt(s, user, h.at)
}

// offerAt là offer với giờ sự kiện eventTime, tách riêng khỏi giờ nhận (breaker.received), để bài đọc được hai thứ giờ
// đi hai đường.
func (h *harness) offerAt(s *Set, user string, eventTime time.Time) []string {
	row := &query.Row{Time: eventTime}
	row.Values[query.FieldUserName] = user
	row.Values[query.FieldEventID] = "e-" + user
	var out []string
	for _, r := range s.match(0, row, nil, h.b.match) {
		if h.b.admit(r, row) {
			out = append(out, r.ID)
		}
	}
	return out
}

// summary viết mỗi bản tin thành "luật trạng-thái lý-do [bỏ]".
func summary(reports []*alertv1.RuleHealth) []string {
	var out []string
	for _, r := range reports {
		line := fmt.Sprintf("%s %s %s", r.GetRuleId(), r.GetState().String()[len("RULE_STATE_"):], r.GetReason())
		if r.GetDropped() > 0 {
			line += " " + strconv.FormatUint(r.GetDropped(), 10)
		}
		out = append(out, line)
	}
	return out
}

// wantReports đòi lượt reports này ra đúng want.
func (h *harness) wantReports(when string, want ...string) []*alertv1.RuleHealth {
	h.t.Helper()
	got := h.b.reports()
	if diff := cmp.Diff(want, summary(got)); diff != "" {
		h.t.Errorf("%s: bản tin (-muốn +nhận):\n%s", when, diff)
	}
	return got
}

// TestBreaker_PanicBacksOff_T16: luật panic bị ngắt riêng, luật bên cạnh vẫn khớp; thử lại sau 5 phút, 30 phút, rồi 6
// giờ; chạy yên một giờ thì đếm lại từ 5 phút. Đang ngắt thì báo lại mỗi phút.
func TestBreaker_PanicBacksOff_T16(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	s := h.set("hong", "lanh")
	h.panics["hong"] = true
	if diff := cmp.Diff([]string{"lanh"}, h.offer(s, "an")); diff != "" {
		t.Fatalf("lần đầu (-muốn +nhận):\n%s", diff)
	}
	first := h.wantReports("ngay sau panic", "hong DISABLED matcher_panic")
	if got := first[0].GetRetryAt().AsTime().Sub(h.at); got != 5*time.Minute {
		t.Errorf("hẹn thử lại sau %s, muốn 5m", got)
	}
	h.wantReports("chưa tới nhịp")
	h.at = h.at.Add(beatEvery)
	h.wantReports("nhịp một phút", "hong DISABLED matcher_panic")

	for i, wait := range []time.Duration{5 * time.Minute, 30 * time.Minute, 6 * time.Hour, 6 * time.Hour} {
		if i == 0 {
			h.at = h.at.Add(wait - beatEvery)
		} else {
			h.at = h.at.Add(wait)
		}
		h.wantReports("tới hạn lần "+strconv.Itoa(i+1), "hong RESUMED matcher_panic")
		h.offer(s, "an") // panic lại
		next := []time.Duration{30 * time.Minute, 6 * time.Hour, 6 * time.Hour, 6 * time.Hour}[i]
		got := h.wantReports("ngắt lại", "hong DISABLED matcher_panic")
		if d := got[0].GetRetryAt().AsTime().Sub(h.at); d != next {
			t.Errorf("lần %d: hẹn sau %s, muốn %s", i+2, d, next)
		}
	}

	h.panics["hong"] = false
	h.at = h.at.Add(6 * time.Hour)
	h.wantReports("bật lại khi đã sửa", "hong RESUMED matcher_panic")
	h.at = h.at.Add(quietReset)
	h.wantReports("chạy yên một giờ")
	h.panics["hong"] = true
	h.offer(s, "an")
	got := h.wantReports("ngắt sau một giờ yên", "hong DISABLED matcher_panic")
	if d := got[0].GetRetryAt().AsTime().Sub(h.at); d != 5*time.Minute {
		t.Errorf("sau một giờ yên: hẹn sau %s, muốn 5m", d)
	}
}

// TestBreaker_PanicLogHasNoValue_T17: giá trị của panic có thể là một mảnh log của người gửi, nên dòng log của bộ ngắt
// chỉ được mang kiểu của giá trị và stack. Bài chụp log ra bộ đệm vì đây là chỗ duy nhất giá trị đó có thể lọt ra.
func TestBreaker_PanicLogHasNoValue_T17(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	var out bytes.Buffer
	h.b.log = slog.New(slog.NewTextHandler(&out, nil))
	s := h.set("hong")
	h.panics["hong"] = true
	h.offer(s, "an")
	got := out.String()
	if !strings.Contains(got, "panic_type=string") || strings.Contains(got, "chữ trong sự kiện") {
		t.Errorf("log của panic phải có kiểu và không có giá trị:\n%s", got)
	}
}

// TestBreaker_CPUBudget_T16: luật tốn 5 ms mỗi lần thử bị ngắt ở lần đo thứ mười của cùng một phút log (10 × 5 ms × 64 >
// 3 s); luật nhanh không sao, và một lần khựng chỉ rơi vào một trong hai lần đo thì không tính.
func TestBreaker_CPUBudget_T16(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	s := h.set("cham", "nhanh")
	h.costs["cham"] = 5 * time.Millisecond
	last := 0
	for i := 1; i <= 700; i++ {
		if len(h.offer(s, "an")) == 2 {
			last = i
		}
	}
	// Lần đo ở các lần thử 1, 65, ..., 577; lần thứ mười vượt ngân sách, và lần đó vẫn có tín hiệu.
	if last != 9*sampleEvery+1 {
		t.Errorf("luật chậm có tín hiệu tới lần %d, muốn %d", last, 9*sampleEvery+1)
	}
	h.wantReports("sau 700 sự kiện", "cham DISABLED matcher_cpu")

	// Khựng 500 ms đúng một lần, ở lần đo đầu: lần đo lại nhanh nên không tính.
	h = newHarness(t)
	s = h.set("nhanh")
	stalls := 1
	fast := h.b.eval
	h.b.eval = func(r *Rule, row *query.Row) bool {
		if stalls > 0 {
			stalls--
			h.at = h.at.Add(500 * time.Millisecond)
		}
		return fast(r, row)
	}
	for range 200 {
		h.offer(s, "an")
	}
	h.wantReports("một lần khựng")
}

// TestBreaker_SignalCap_INV10: 1.000 tín hiệu đầu của một phút đi hết; sau đó chỉ thực thể chưa thấy, tới 2.000. Phần bỏ
// được báo cộng dồn, đầu khoảng đứng yên; phút log mới đếm lại.
func TestBreaker_SignalCap_INV10(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	s := h.set("moi")
	count := func(n int, user func(int) string) (sent int) {
		for i := range n {
			sent += len(h.offer(s, user(i)))
		}
		return sent
	}
	same := func(int) string { return "an" }
	fresh := func(i int) string { return "u" + strconv.Itoa(i) }

	if got := count(1100, same); got != softSignals {
		t.Errorf("cùng một thực thể: %d tín hiệu, muốn %d", got, softSignals)
	}
	first := h.wantReports("chạm trần mềm", "moi TRUNCATED rate_limit 100")
	if got := count(1200, fresh); got != hardSignals-softSignals {
		t.Errorf("thực thể mới sau trần mềm: %d tín hiệu, muốn %d", got, hardSignals-softSignals)
	}
	second := h.wantReports("chạm trần cứng", "moi TRUNCATED rate_limit 300")
	if !first[0].GetFrom().AsTime().Equal(second[0].GetFrom().AsTime()) {
		t.Errorf("đầu khoảng đổi giữa hai lần báo: %v rồi %v; khoảng hở sẽ thành hai dòng", first[0].GetFrom().AsTime(), second[0].GetFrom().AsTime())
	}
	if !second[0].GetTo().AsTime().After(second[0].GetFrom().AsTime()) {
		t.Errorf("khoảng rỗng: %v", second[0])
	}
	h.wantReports("không có gì mới")
	h.b.received = h.b.received.Add(time.Minute)
	if got := count(5, same); got != 5 {
		t.Errorf("phút mới: %d tín hiệu, muốn 5", got)
	}
	if reason := first[0].GetReason(); reason != contract.ReasonRateLimit {
		t.Errorf("lý do %q", reason)
	}
}

// TestBreaker_TruncatedEventRange_INV10: bản tin "bị cắt" mang giờ SỰ KIỆN sớm nhất và muộn nhất của đúng những sự kiện
// đã bỏ (ADR-0055), không phải giờ nhận và không tính sự kiện được đi. Lần báo sau giữ quãng cũ và chỉ nới thêm; bản
// tin khác loại không mang quãng này.
func TestBreaker_TruncatedEventRange_INV10(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	s := h.set("moi")
	base := time.Date(2026, 12, 30, 6, 0, 0, 0, time.UTC) // log của ba giờ trước, nhận lúc 09:00
	// Đầy trần mềm bằng một thực thể: những giờ này được đi nên không vào quãng.
	for range softSignals {
		h.offerAt(s, "an", base.Add(-time.Hour))
	}
	for _, offset := range []time.Duration{5 * time.Second, time.Second, 9 * time.Second} {
		if got := h.offerAt(s, "an", base.Add(offset)); len(got) != 0 {
			t.Fatalf("sự kiện quá trần vẫn có tín hiệu: %q", got)
		}
	}
	span := func(r *alertv1.RuleHealth) [2]time.Time {
		return [2]time.Time{r.GetEventFrom().AsTime(), r.GetEventTo().AsTime()}
	}
	first := h.wantReports("lần bỏ đầu", "moi TRUNCATED rate_limit 3")
	if diff := cmp.Diff([2]time.Time{base.Add(time.Second), base.Add(9 * time.Second)}, span(first[0])); diff != "" {
		t.Errorf("quãng giờ sự kiện (-muốn +nhận):\n%s", diff)
	}
	h.offerAt(s, "an", base.Add(-time.Minute))
	h.offerAt(s, "an", base.Add(5*time.Second)) // nằm trong quãng: không nới
	second := h.wantReports("bỏ thêm trong cùng phút", "moi TRUNCATED rate_limit 5")
	if diff := cmp.Diff([2]time.Time{base.Add(-time.Minute), base.Add(9 * time.Second)}, span(second[0])); diff != "" {
		t.Errorf("quãng nới ra (-muốn +nhận):\n%s", diff)
	}
	// Phút nhận khác có quãng riêng, và bản tin không phải "bị cắt" không mang quãng.
	h.b.received = h.b.received.Add(time.Minute)
	h.panics["moi"] = true
	h.offerAt(s, "an", base)
	for _, r := range h.b.reports() {
		if r.GetEventFrom() != nil || r.GetEventTo() != nil {
			t.Errorf("bản tin %s mang quãng giờ sự kiện", r.GetState())
		}
	}
}

// TestBreaker_NewVersionStartsClean_T16: luật đang bị ngắt mà được sửa thì bản mới chạy ngay, và bản cũ được báo "bật
// lại" để jobs đóng quãng của nó. Luật đứng yên qua lần đổi tập vẫn bị ngắt.
func TestBreaker_NewVersionStartsClean_T16(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	s := h.set("sua", "giu")
	h.panics["sua"], h.panics["giu"] = true, true
	h.offer(s, "an")
	h.wantReports("cả hai panic", "sua DISABLED matcher_panic", "giu DISABLED matcher_panic")
	h.panics["sua"] = false
	s = h.set("giu", "sua@2")
	if diff := cmp.Diff([]string{"sua"}, h.offer(s, "an")); diff != "" {
		t.Errorf("sau khi sửa (-muốn +nhận):\n%s", diff)
	}
	got := h.wantReports("đổi tập", "sua RESUMED matcher_panic")
	if got[0].GetRuleVersion() != 1 {
		t.Errorf("bản được báo bật lại = %d, muốn 1", got[0].GetRuleVersion())
	}
}

// BenchmarkBreaker_Match đo giá của bộ ngắt trên đường nóng: cùng 1.000 luật của BenchmarkSet_Match, khớp trần (bare) và
// qua breaker.match (defer, recover và lấy mẫu CPU).
func BenchmarkBreaker_Match(b *testing.B) {
	rules := make([]Rule, 1000)
	for i := range rules {
		plan, err := query.Compile(fmt.Sprintf(`process.name=*.exe OR process.cmd_line=*%s*`, strings.Repeat("x", 1+i%9)))
		if err != nil {
			b.Fatal(err)
		}
		rules[i] = Rule{ID: fmt.Sprintf("r%d", i), Version: 1, Plan: plan}
	}
	m, err := newMetrics(prometheus.NewRegistry())
	if err != nil {
		b.Fatal(err)
	}
	breaker := newBreaker(uuid.UUID{1}, time.Now, matchPlan, slog.New(slog.DiscardHandler), m)
	set := NewSet(rules)
	breaker.use(set)
	breaker.received = time.Now()
	row := &query.Row{}
	row.Values[query.FieldProcessName] = `C:\Windows\System32\svchost.exe`
	row.Values[query.FieldProcessCmdLine] = strings.Repeat("-k netsvcs -p ", 8)
	for _, bench := range []struct {
		name string
		eval EvaluateFunc
	}{{"bare", matchPlan}, {"breaker", breaker.match}} {
		b.Run(bench.name, func(b *testing.B) {
			var out []*Rule
			b.ReportAllocs()
			for b.Loop() {
				out = set.match(3002, row, out[:0], bench.eval)
			}
		})
	}
}
