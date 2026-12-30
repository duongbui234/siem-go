//go:build integration

package detect_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/query"
)

// Seam: target jobs ghi, ReadHealth đọc bằng siem_api, và việc canh mở sự cố: cả ba trên PostgreSQL thật.

// canary là chuỗi đóng vai nội dung log nằm trong lỗi và giá trị panic; nó không được tới sức khoẻ của luật.
const canary = "GIA-TRI-BI-MAT-7f3a"

// poisoned làm hai luật hỏng: "nem-panic" panic, "qua-nang" chạm trần thời gian. Luật khác tính như thường.
type poisoned struct{ detect.Evaluator }

// Evaluate cài detect.Evaluator.
func (p poisoned) Evaluate(ctx context.Context, r detect.Rule, mark, now time.Time) (detect.Result, error) {
	switch r.ID {
	case "nem-panic":
		panic(canary)
	case "qua-nang":
		return detect.Result{}, &query.LimitError{Limit: query.LimitTime, Err: errors.New(canary)}
	}
	return p.Evaluator.Evaluate(ctx, r, mark, now)
}

// readHealth đọc sức khoẻ bằng tài khoản của api.
func readHealth(t *testing.T, api *pgxpool.Pool) map[string]detect.Health {
	t.Helper()
	out, err := detect.ReadHealth(t.Context(), api)
	if err != nil {
		t.Fatalf("ReadHealth: %v", err)
	}
	return out
}

// asAPI mở pool đăng nhập bằng siem_api vào database của admin.
func asAPI(t *testing.T, admin *pgxpool.Pool) *pgxpool.Pool {
	t.Helper()
	dsn := logging.Secret(admin.Config().ConnString())
	return connect(t, testkit.PostgresDSNAs(t, dsn, "siem_api", testkit.PostgresServicePassword))
}

// signalOf là tín hiệu mã n của luật r1, thực thể ip; empty là tín hiệu không có giá trị thực thể.
func signalOf(n byte, ip string, empty bool) detect.Signal {
	start := time.Now().Truncate(5 * time.Minute)
	return detect.Signal{
		ID: ids.SignalID{n}, RuleID: "r1", RuleVersion: 1, Entity: []ids.EntityField{{Name: "src_endpoint.ip", Value: ip}},
		WindowStart: start, WindowEnd: start.Add(5 * time.Minute), Count: 1, Revision: 1, EmptyEntity: empty,
	}
}

// TestRules_OnePoisonedRule_T16: một luật panic và một luật quá nặng đứng cạnh một luật lành. Luật quá nặng bị ngắt,
// luật panic bị lùi và hỏng, cả hai có sự cố; luật lành vẫn chạy (NFR-17). Loại lỗi không mang gì của log (F-11).
func TestRules_OnePoisonedRule_T16(t *testing.T) {
	t.Parallel()
	admin, cfg := database(t, "lanh", "nem-panic", "qua-nang")
	api := asAPI(t, admin)
	cfg.WrapLoad = everySecond
	cfg.WrapEvaluator = func(e detect.Evaluator) detect.Evaluator { return poisoned{e} }
	start(t, cfg, prometheus.NewRegistry())

	var h map[string]detect.Health
	eventually(t, "luật quá nặng bị ngắt, luật panic hỏng, luật lành khoẻ", func() bool {
		// Lần quá hạn sau cách một phút: kéo nó về ngay để bài không chờ. Điều kiện next_run_at > now() là bắt buộc:
		// thiếu nó thì mỗi 20 ms dòng này bị khoá một lần, Acquire bỏ qua dòng đang khoá (SKIP LOCKED), và máy có
		// commit chậm thì luật gần như không bao giờ được nhận.
		exec(t, admin, "UPDATE siem.rule_state SET next_run_at = now() WHERE rule_id = 'qua-nang' AND next_run_at > now()")
		h = readHealth(t, api)
		return h["qua-nang"].State == detect.HealthDisabled && h["nem-panic"].State == detect.HealthBroken &&
			h["lanh"].State == detect.HealthOK
	})
	for id, want := range map[string]string{"qua-nang": "timeout", "nem-panic": "panic"} {
		got := h[id]
		if got.Error != want || got.ErrorSince.IsZero() || got.LastRun.IsZero() || !got.LastOK.IsZero() {
			t.Errorf("%s = %+v; muốn lỗi %q, hỏng từ một lúc, chưa lần nào chạy tốt", id, got, want)
		}
		if len(got.Gaps) != 1 || got.Gaps[0].Cause != "broken" || !got.Gaps[0].To.After(got.Gaps[0].From) {
			t.Errorf("%s: khoảng hở = %+v; muốn một quãng \"broken\" còn mở", id, got.Gaps)
		}
	}
	if all := fmt.Sprintf("%+v", h); strings.Contains(all, canary) {
		t.Errorf("giá trị của lỗi vào sức khoẻ luật: %s", all)
	}
	before := h["lanh"].LastOK
	eventually(t, "luật lành vẫn chạy sau khi hai luật kia hỏng", func() bool { return readHealth(t, api)["lanh"].LastOK.After(before) })

	// Sự cố: luật bị ngắt báo ngay; luật bị lùi báo khi mốc của nó đã đứng quá lâu, ở đây dựng bằng cách lùi mốc.
	exec(t, admin, "INSERT INTO siem.run_spans VALUES (now() - interval '3 hours', now())")
	exec(t, admin, "UPDATE siem.rule_state SET covered_until = now() - interval '20 minutes' WHERE rule_id = 'nem-panic'")
	out, err := detect.CheckJob(connect(t, cfg.PostgresDSN), slog.New(slog.DiscardHandler), nil).Run(t.Context(), nil)
	if err != nil {
		t.Fatalf("CheckJob: %v", err)
	}
	text := ""
	for _, p := range out.Problems {
		text += p.Key + ": " + p.Text + "\n"
	}
	for _, part := range []string{"rule-disabled:qua-nang:", "rule-late:nem-panic:", "lỗi gần nhất: panic"} {
		if !strings.Contains(text, part) {
			t.Errorf("sự cố thiếu %q:\n%s", part, text)
		}
	}
	if strings.Contains(text, "lanh") || strings.Contains(text, canary) {
		t.Errorf("sự cố nhắc luật lành hay mang giá trị lỗi:\n%s", text)
	}

	// Sửa luật (phiên bản mới) thì mọi dấu hỏng của bản cũ đi theo nó.
	v2 := ruleYAML("qua-nang", 2)
	if _, err := save(t, api, "qua-nang", v2, "truc-1"); err != nil {
		t.Fatalf("Save: %v", err)
	}
	eventually(t, "bản mới được đăng ký và không còn mang lỗi ngắt", func() bool {
		got := readHealth(t, api)["qua-nang"]
		return got.DisabledAt.IsZero()
	})
}

// TestRules_HealthCounts: luật chưa chạy, luật khớp và luật lâu không khớp là ba câu trả lời khác nhau; tín hiệu không
// có giá trị thực thể được đếm kèm cỡ mẫu, lần chạy phải bỏ bớt được nhắc.
func TestRules_HealthCounts(t *testing.T) {
	t.Parallel()
	admin, cfg := database(t, "r1", "moi")
	api := asAPI(t, admin)
	for id, got := range readHealth(t, api) {
		if got.State != detect.HealthNeverRan || got.Matches != 0 || len(got.Gaps) != 0 {
			t.Errorf("%s lúc chưa có jobs = %+v, muốn chưa từng chạy", id, got)
		}
	}

	pool := connect(t, cfg.PostgresDSN)
	store := detect.NewPostgresState(pool, cfg.Install.ID, nil)
	ref := detect.RuleRef{ID: "r1", Version: 1, Every: time.Minute}
	if _, err := store.Register(t.Context(), ref); err != nil {
		t.Fatalf("Register: %v", err)
	}
	// commit nhận quyền của r1 rồi ghi res.
	commit := func(res detect.Result) {
		t.Helper()
		leases, err := store.Acquire(t.Context(), "a", []detect.RuleRef{ref}, 1)
		if err != nil || len(leases) != 1 {
			t.Fatalf("Acquire = %v, %v", leases, err)
		}
		res.CoveredUntil = leases[0].Mark.Add(time.Second)
		if _, held, err := store.Commit(t.Context(), leases[0], res, 0); err != nil || !held {
			t.Fatalf("Commit = %v, %v", held, err)
		}
	}
	commit(detect.Result{Signals: []detect.Signal{
		signalOf(1, "10.0.0.1", false), signalOf(2, "", true), signalOf(3, "", true), signalOf(4, "10.0.0.2", false),
	}})
	got := readHealth(t, api)["r1"]
	if got.State != detect.HealthOK || got.Matches != 4 || got.EmptyEntities != 2 || got.LastMatch.IsZero() {
		t.Errorf("sau bốn tín hiệu = %+v", got)
	}

	whole := got.LastOK

	// Ghi lại đúng tín hiệu đó không đếm thêm.
	again := signalOf(2, "", true)
	again.Revision = 2
	from := time.Date(2026, 12, 28, 1, 0, 0, 0, time.UTC)
	commit(detect.Result{
		Signals: []detect.Signal{again, signalOf(5, "10.0.0.3", false)},
		Gaps:    []detect.Gap{{RuleID: "r1", Kind: "event_window", Reason: "too_many_results", From: from, To: from.Add(5 * time.Minute)}},
	})
	got = readHealth(t, api)["r1"]
	if got.State != detect.HealthPartial || got.Matches != 5 || got.EmptyEntities != 2 || got.PartialAt.IsZero() {
		t.Errorf("sau lần chạy bỏ bớt = %+v, muốn một phần, 5 tín hiệu và 2 rỗng", got)
	}
	// Lần chạy chạm trần không phải lần chạy trọn: giờ "trọn gần nhất" đứng yên.
	if !got.LastOK.Equal(whole) {
		t.Errorf("LastOK sau lần chạy bỏ bớt = %v, muốn giữ %v", got.LastOK, whole)
	}
	want := detect.HealthGap{Cause: "cut", Reason: "too_many_results", From: from, To: from.Add(5 * time.Minute)}
	if len(got.Gaps) != 1 || !got.Gaps[0].From.Equal(want.From) || got.Gaps[0].Cause != want.Cause || got.Gaps[0].Reason != want.Reason {
		t.Errorf("khoảng hở = %+v, muốn %+v", got.Gaps, want)
	}

	// Luật có stats: tín hiệu của một lần khớp mà mọi giá trị thực thể đều rỗng cũng mang dấu.
	pending, err := store.PendingSignals(t.Context(), []alert.Firing{
		{RuleID: "r1", Entity: []ids.EntityField{{Name: "user.name"}, {Name: "src_endpoint.ip"}}},
		{RuleID: "r1", Entity: []ids.EntityField{{Name: "user.name"}, {Name: "src_endpoint.ip", Value: "10.0.0.9"}}},
	}, nil)
	if err != nil || len(pending) != 2 || !pending[0].EmptyEntity || pending[1].EmptyEntity {
		t.Errorf("PendingSignals = %+v, %v; muốn chỉ cái đầu là rỗng", pending, err)
	}

	// Một lần hỏng rồi một lần chạy được: hết hỏng ngay, không còn mang lỗi cũ.
	leases, err := store.Acquire(t.Context(), "a", []detect.RuleRef{ref}, 1)
	if err != nil || len(leases) != 1 {
		t.Fatalf("Acquire = %v, %v", leases, err)
	}
	if _, err := store.Release(t.Context(), leases[0], detect.Failure{LastError: "store-unavailable"}); err != nil {
		t.Fatalf("Release: %v", err)
	}
	if got := readHealth(t, api)["r1"]; got.State != detect.HealthBroken || got.Error != "store-unavailable" {
		t.Errorf("sau lần hỏng = %+v", got)
	}
	commit(detect.Result{})
	if got := readHealth(t, api)["r1"]; got.State != detect.HealthPartial || got.Error != "" || !got.ErrorSince.IsZero() {
		t.Errorf("sau lần chạy lại được = %+v, muốn hết hỏng, còn \"một phần\"", got)
	}

	exec(t, admin, "UPDATE siem.rule_state SET partial_at = now() - interval '25 hours', last_match_at = now() - interval '31 days' WHERE rule_id = 'r1'")
	exec(t, admin, "UPDATE siem.rule_versions SET created_at = now() - interval '40 days' WHERE rule_id = 'r1'")
	if got := readHealth(t, api)["r1"]; got.State != detect.HealthSilent {
		t.Errorf("31 ngày không khớp = %+v", got)
	}
	if got := readHealth(t, api)["moi"]; got.State != detect.HealthNeverRan {
		t.Errorf("luật chưa đăng ký = %+v", got)
	}

	// Phiên bản mới đếm lại từ đầu; lần khớp cuối thì giữ, vì câu "lâu chưa khớp" nói về luật.
	if _, err := store.Register(t.Context(), detect.RuleRef{ID: "r1", Version: 2, Every: time.Minute}); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if got := readHealth(t, api)["r1"]; got.Matches != 0 || got.EmptyEntities != 0 || !got.PartialAt.IsZero() || got.LastMatch.IsZero() {
		t.Errorf("sau khi đổi phiên bản = %+v", got)
	}
}
