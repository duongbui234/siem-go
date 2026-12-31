//go:build integration

package detect_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/storage"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// Seam: luật theo lịch đọc "lookup first_seen_domain" chạy bằng bộ tính cửa sổ thật (siem_reader trên ClickHouse, mốc gom ở
// PostgreSQL), trên bảng first_seen do việc first-seen gom từ events thật.

// seenDomainRule là luật "tên miền mới" của bài: cửa sổ 10 phút, tên mới thấy chưa quá một ngày.
const seenDomainRule = `id: ten-moi
version: 1
name: Tên miền mới
severity: low
mode: record
every: 1m
window: 10m
entity: [query.hostname]
query: |
  class_uid=4003 query.hostname=* | lookup first_seen_domain query.hostname as fs
  | where fs.age < 86400 | stats count() by query.hostname
`

// seenRule đọc seenDomainRule.
func seenRule(t *testing.T) detect.Rule {
	t.Helper()
	r, err := detect.Parse("ten-moi.yaml", []byte(seenDomainRule))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return r
}

// evaluator dựng bộ tính cửa sổ đọc events của l bằng tài khoản chạy luật, đọc mốc gom từ PostgreSQL của l.
func (l seenLab) evaluator(t *testing.T) detect.Evaluator {
	t.Helper()
	client, err := chquery.Open(t.Context(), chtest.Config(l.db, "siem_reader"))
	if err != nil {
		t.Fatalf("chquery.Open: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return detect.NewEvaluator(storage.NewEvents(client), detect.WithGatheredUpTo(detect.GatheredUpTo(l.pg)))
}

// fired chạy luật r từ mốc mark và trả "tên đầu-cửa-sổ số-sự-kiện" của mọi lần khớp, đã sắp. Cửa sổ trượt nên một sự
// kiện khớp ở nhiều cửa sổ.
func fired(t *testing.T, e detect.Evaluator, r detect.Rule, mark time.Time) []string {
	t.Helper()
	res, err := e.Evaluate(t.Context(), r, mark, time.Now())
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	var out []string
	for _, f := range res.Firings {
		out = append(out, fmt.Sprintf("%s %s %d", f.Entity[0].Value, f.WindowStart.UTC().Format(time.RFC3339), f.EventCount))
	}
	slices.Sort(out)
	return out
}

// names trả các tên có trong kết quả của fired, mỗi tên một lần.
func names(firings []string) []string {
	var out []string
	for _, f := range firings {
		name, _, _ := strings.Cut(f, " ")
		out = append(out, name)
	}
	return slices.Compact(out)
}

// TestFirstSeen_Unknown14d: chưa đủ 14 ngày lịch sử thì mọi tên là "chưa biết" và luật không kêu dù tên chưa từng thấy;
// đủ rồi thì tên mới thấy chưa quá một ngày kêu, còn tên đã thấy từ hơn một ngày trước thì không (ADR-0034, ADR-0061).
func TestFirstSeen_Unknown14d(t *testing.T) {
	t.Parallel()
	l := newSeenLab(t)
	recent := ago(time.Hour)
	l.insert(t,
		seenEvent{received: recent, domain: "moi.example", class: 4003},
		seenEvent{received: ago(30 * time.Hour), domain: "quen.example", class: 4003},
		seenEvent{received: recent, domain: "quen.example", class: 4003})
	f, _ := l.job(t, nil, detect.FirstSeenConfig{})
	l.run(t, f)
	r, e := seenRule(t), l.evaluator(t)
	mark := ago(2 * time.Minute)
	if got := fired(t, e, r, mark); len(got) != 0 {
		t.Fatalf("lịch sử mới có 30 giờ mà luật kêu: %v", got)
	}

	// Một sự kiện nhận từ 15 ngày trước vào kho (như nạp lại từ bản lưu): lịch sử tên miền lùi về đó.
	l.insert(t, seenEvent{received: ago(15 * 24 * time.Hour), domain: "cu.example", class: 4003})
	l.run(t, f)
	if diff := cmp.Diff([]string{"moi.example"}, names(fired(t, e, r, mark))); diff != "" {
		t.Errorf("lịch sử đủ 15 ngày (-muốn +nhận):\n%s", diff)
	}
}

// TestFirstSeen_Recompute_INV08 của luật: tính lại cửa sổ cũ sau khi đã gom thêm (kể cả sự kiện mới hơn của cùng tên) ra
// đúng kết quả cũ, vì tuổi tính theo giờ nhận của chính sự kiện và lần đầu thấy không bao giờ muộn đi.
func TestFirstSeen_Recompute_INV08_Rule(t *testing.T) {
	t.Parallel()
	l := newSeenLab(t)
	early := ago(3 * time.Hour)
	l.insert(t,
		seenEvent{received: ago(15 * 24 * time.Hour), domain: "cu.example", class: 4003},
		seenEvent{received: early, domain: "moi.example", class: 4003})
	f, _ := l.job(t, nil, detect.FirstSeenConfig{})
	l.run(t, f)
	r, e := seenRule(t), l.evaluator(t)
	mark := ago(2 * time.Minute)
	first := fired(t, e, r, mark)
	if diff := cmp.Diff([]string{"moi.example"}, names(first)); diff != "" {
		t.Fatalf("lần tính đầu (-muốn +nhận):\n%s", diff)
	}

	// Cùng tên được hỏi lại hai giờ sau và được gom vào: cửa sổ cũ tính lại vẫn như cũ.
	l.insert(t, seenEvent{received: ago(time.Hour), domain: "moi.example", class: 4003})
	l.run(t, f)
	again := fired(t, e, r, mark)
	for _, was := range first {
		if !slices.Contains(again, was) {
			t.Errorf("cửa sổ cũ tính lại đổi: thiếu %q trong %v", was, again)
		}
	}
}
