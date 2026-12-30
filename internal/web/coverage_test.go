package web_test

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/net/html"

	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/coverage"
	"github.com/duongbui234/siem-go/internal/dashboard"
	platforminstall "github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/search"
	"github.com/duongbui234/siem-go/internal/web"
)

// fakeCoverage là api.Coverage trả một lượt đọc cố định và nhớ người hỏi.
type fakeCoverage struct {
	view api.CoverageView
	asks []auth.Principal
}

// Coverage trả lượt đọc đã đặt.
func (f *fakeCoverage) Coverage(_ context.Context, by auth.Principal) (api.CoverageView, error) {
	f.asks = append(f.asks, by)
	return f.view, nil
}

// noCoverage là bàn đọc độ phủ rỗng, cho những bài không nói về trang đó.
func noCoverage() *fakeCoverage { return &fakeCoverage{} }

// coverageHandler dựng cổng có trang trên bàn đọc desk, phiên "token-cu" của who.
func coverageHandler(t *testing.T, desk api.Coverage, who auth.Principal) http.Handler {
	t.Helper()
	f := &fakeAuth{sessions: map[logging.Secret]auth.Principal{"token-cu": who}}
	site, err := web.New(web.Config{
		Dashboards: &fakeDashboards{}, Coverage: desk,
		Sources: noSources(), Parsers: noParsers(), Health: noHealth(), People: noPeople(), Channels: noChannels(), Feeds: noFeeds(), Chain: noChain{},
		Rules: api.NewRuleDesk(&fakeRules{}, nil, noDenials{}), Exceptions: noExceptions(),
		Auth: f, Alerts: &fakeAlerts{}, Triage: &fakeTriage{}, History: &fakeHistory{}, Searches: &fakeSearches{}, InstallID: install,
		Metrics: prometheus.NewRegistry(), Log: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	h, err := api.NewHandler(api.HandlerConfig{Web: site, Alerts: emptyStore{}, Triage: emptyStore{}, Denials: noDenials{}, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// coverageView là một lượt đọc: T1110 có phủ, T1110.001 có phủ, T1059 thiếu dữ liệu, T1105 trống; kênh Security thấy,
// kênh Sysmon không.
func coverageView(measured bool) api.CoverageView {
	technique := func(id, name string, state api.CoverageState, rules ...coverage.RuleState) api.CoverageTechnique {
		if !measured && state == api.CoverageNoData {
			state = api.CoverageUnmeasured
		}
		return api.CoverageTechnique{ID: id, Name: name, Tactics: []string{"execution"}, State: state, Rules: rules}
	}
	covered := coverage.RuleState{ID: "do-mat-khau", Name: hostile, HasData: true}
	missing := coverage.RuleState{ID: "ps", Name: "PowerShell lạ"}
	state := func(s api.CoverageState) api.CoverageState {
		if !measured {
			return api.CoverageUnmeasured
		}
		return s
	}
	return api.CoverageView{
		Measured: measured, MeasuredUntil: time.Date(2026, 12, 30, 8, 0, 0, 0, time.UTC),
		Tactics: []api.CoverageTactic{{ID: "TA0002", Shortname: "execution", Name: "Execution"}},
		Version: "20.2", Copyright: "© 2026 The MITRE Corporation.", License: "chữ giấy phép", Rules: 2,
		Grid: api.CoverageGrid{
			Techniques: []api.CoverageTechnique{
				technique("T1059", "Command and Scripting Interpreter", api.CoverageNoData, missing),
				technique("T1105", "Ingress Tool Transfer", api.CoverageNone),
				technique("T1110", "Brute Force", state(api.CoverageCovered), covered),
				technique("T1110.001", "Password Guessing", state(api.CoverageCovered), covered),
			},
			Channels: []coverage.ChannelState{
				{Name: "Security", Rules: 3, LastSeen: time.Date(2026, 12, 30, 7, 0, 0, 0, time.UTC)},
				{Name: "Microsoft-Windows-Sysmon/Operational", Rules: 40},
			},
			Unknown: []string{"T9999"},
		},
	}
}

// gridCells trả lớp và chữ đầu của mỗi ô kỹ thuật cha trong lưới, theo thứ tự trang.
func gridCells(doc *html.Node) []string {
	var out []string
	for _, div := range elements(doc, "div") {
		class := attr(div, "class")
		if strings.HasPrefix(class, "tech ") && !strings.Contains(class, " sub ") {
			id, _, _ := strings.Cut(text(div), " ")
			out = append(out, strings.TrimPrefix(class, "tech ")+" "+id)
		}
	}
	return out
}

// TestCoverage_Page: ô tô theo trạng thái và ghi trạng thái bằng chữ, có phủ đứng trước; kênh không thấy được nói rõ; tên
// luật do người viết đặt không thành thẻ; dòng bản quyền MITRE có trên trang. Chưa đo thì không ô nào tô.
func TestCoverage_Page(t *testing.T) {
	t.Parallel()
	who := principal("truc-1", auth.RoleAnalyst)
	code, doc, body := page(t, coverageHandler(t, &fakeCoverage{view: coverageView(true)}, who), "/coverage")
	if code != http.StatusOK {
		t.Fatalf("GET /coverage = %d %s", code, body)
	}
	if got, want := gridCells(doc), []string{"covered T1110", "no_data T1059", "none T1105"}; !slices.Equal(got, want) {
		t.Errorf("ô = %q, muốn %q", got, want)
	}
	all := mainText(doc)
	for _, part := range []string{
		"có luật, không có dữ liệu", "Password Guessing có phủ (1 luật)", "1 kỹ thuật có phủ · 1 có luật, không có dữ liệu · 1 chưa có luật, trên 3 kỹ thuật",
		"Microsoft-Windows-Sysmon/Operational 40 không thấy", "© 2026 The MITRE Corporation.", "T9999", "(thiếu dữ liệu)",
	} {
		if !strings.Contains(all, part) {
			t.Errorf("trang thiếu %q", part)
		}
	}
	if !slices.Contains(hrefs(doc), "/rules/ps") {
		t.Errorf("không có liên kết tới luật: %q", hrefs(doc))
	}
	if strings.Contains(body, "<script>alert") {
		t.Error("tên luật vào trang thành thẻ")
	}

	_, doc, _ = page(t, coverageHandler(t, &fakeCoverage{view: coverageView(false)}, who), "/coverage")
	if got, want := gridCells(doc), []string{"unmeasured T1059", "unmeasured T1110", "none T1105"}; !slices.Equal(got, want) {
		t.Errorf("chưa đo: ô = %q, muốn %q", got, want)
	}
	all = mainText(doc)
	if !strings.Contains(all, "Chưa đo") || strings.Contains(all, "không thấy") {
		t.Errorf("trang chưa đo vẫn nói như đã đo: %s", all)
	}
}

// failingCoverage là bàn đọc độ phủ luôn hỏng, cho ca "một ô lỗi thì riêng ô đó hiện lỗi".
type failingCoverage struct{}

// Coverage trả lỗi có chuỗi giống thứ một driver trả, để bài thử thấy nó không lọt ra trang.
func (failingCoverage) Coverage(context.Context, auth.Principal) (api.CoverageView, error) {
	return api.CoverageView{}, errors.New("pq: mật khẩu sai cho siem_api")
}

// TestDashboard_AttackPanel: ô "viz: attack" vẽ cùng lưới với /coverage theo quyền người xem, ở cả trang và phần tự làm
// mới; đọc độ phủ hỏng thì chỉ ô đó báo lỗi, ô số bên cạnh vẫn có số, và chữ lỗi của kho không lên trang.
func TestDashboard_AttackPanel(t *testing.T) {
	t.Parallel()
	parsed, err := dashboard.Parse([]byte(`id: phu
name: Phủ
refresh: 60s
panels:
  - {title: Tổng, viz: number, query: '* | stats count()', size: {w: 3, h: 2}}
  - {title: Lưới, viz: attack, size: {w: 12, h: 4}}
`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	handler := func(t *testing.T, desk api.Coverage) http.Handler {
		t.Helper()
		svc, err := dashboard.New(dashboard.Config{
			Pages:  []dashboard.Page{parsed},
			Reader: search.Reader{Store: query.Store{Scanner: sliceStore{}}, Limits: search.DefaultLimits(platforminstall.Single)},
			Audit:  &auditLog{}, Lane: 1, Log: slog.New(slog.DiscardHandler), Metrics: prometheus.NewRegistry(),
		})
		if err != nil {
			t.Fatalf("dashboard.New: %v", err)
		}
		t.Cleanup(svc.Close)
		f := &fakeAuth{sessions: map[logging.Secret]auth.Principal{"token-cu": principal("truc-1", auth.RoleAnalyst)}}
		site, err := web.New(web.Config{
			Dashboards: svc, Coverage: desk,
			Sources: noSources(), Parsers: noParsers(), Health: noHealth(), People: noPeople(), Channels: noChannels(), Feeds: noFeeds(), Chain: noChain{},
			Rules: api.NewRuleDesk(&fakeRules{}, nil, noDenials{}), Exceptions: noExceptions(),
			Auth: f, Alerts: &fakeAlerts{}, Triage: &fakeTriage{}, History: &fakeHistory{}, Searches: &fakeSearches{}, InstallID: install,
			Metrics: prometheus.NewRegistry(), Log: slog.New(slog.DiscardHandler),
		})
		if err != nil {
			t.Fatal(err)
		}
		h, err := api.NewHandler(api.HandlerConfig{Web: site, Alerts: emptyStore{}, Triage: emptyStore{}, Denials: noDenials{}, Log: slog.New(slog.DiscardHandler)})
		if err != nil {
			t.Fatal(err)
		}
		return h
	}

	desk := &fakeCoverage{view: coverageView(true)}
	h := handler(t, desk)
	for _, target := range []string{"/dashboards/phu", "/dashboards/phu/panels?earliest=-24h&latest=now"} {
		body := open(t, h, target, http.StatusOK)
		for _, want := range []string{`<h2>Lưới</h2>`, `class="tech covered"`, `class="tech no_data"`, "© 2026 The MITRE Corporation.", `href="/rules/do-mat-khau"`} {
			if !strings.Contains(body, want) {
				t.Errorf("%s thiếu %q", target, want)
			}
		}
		if strings.Contains(body, "Kiểu vẽ này chưa vẽ được") || strings.Contains(body, "<script>alert") {
			t.Errorf("%s: ô lưới vẽ sai: %.300s", target, body)
		}
	}
	if len(desk.asks) != 2 || desk.asks[0].Actor != "truc-1" {
		t.Errorf("bàn đọc được hỏi %d lần, muốn 2 lần theo quyền truc-1", len(desk.asks))
	}

	body := open(t, handler(t, failingCoverage{}), "/dashboards/phu", http.StatusOK)
	if !strings.Contains(body, "Không đọc được độ phủ ATT&amp;CK") || !strings.Contains(body, `>0</text>`) {
		t.Errorf("ô lưới hỏng phải báo lỗi riêng, ô số vẫn có: %.600s", body)
	}
	if strings.Contains(body, "mật khẩu sai") || strings.Contains(body, `class="tech `) {
		t.Errorf("chữ lỗi của kho hay lưới rỗng lọt ra trang: %.600s", body)
	}
}
