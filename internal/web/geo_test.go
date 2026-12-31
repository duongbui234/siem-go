package web_test

import (
	"context"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/net/html"

	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/search"
	"github.com/duongbui234/siem-go/internal/web"
)

// dbipLink là liên kết mà DB-IP đòi (CC BY 4.0) trên trang hiện vị trí hay nhà mạng.
const dbipLink = "https://db-ip.com"

// credited báo trang body có liên kết ghi công DB-IP.
func credited(t *testing.T, body string) bool {
	t.Helper()
	doc, err := html.Parse(strings.NewReader(body))
	if err != nil {
		t.Fatalf("trang không đọc được: %v", err)
	}
	return slices.Contains(hrefs(doc), dbipLink)
}

// TestWeb_GeoCredit_Event: trang sự kiện ghi công DB-IP đúng khi sự kiện mang dữ liệu GeoIP (có geo_version).
func TestWeb_GeoCredit_Event(t *testing.T) {
	t.Parallel()
	for name, version := range map[string]string{"có GeoIP": "dbip-2026-12", "không GeoIP": ""} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			rec := record(func(*[query.NumFields]string) {})
			rec.Others = append(rec.Others, query.Column{Name: "geo_version", Value: version})
			f := &fakeSearches{events: map[string]query.Record{eventID: rec}}
			code, _, body := page(t, eventsHandler(t, &fakeAlerts{}, f, vnAnalyst()), eventPath)
			if code != http.StatusOK {
				t.Fatalf("= %d %s", code, body)
			}
			if got := credited(t, body); got != (version != "") {
				t.Errorf("ghi công = %v: %s", got, body)
			}
		})
	}
}

// TestWeb_GeoCredit_Results: trang kết quả ghi công khi câu đọc một trường GeoIP, ở bộ lọc hay sau dấu |.
func TestWeb_GeoCredit_Results(t *testing.T) {
	t.Parallel()
	for q, want := range map[string]bool{
		"* | top src_endpoint.location.country":     true,
		"dst_endpoint.autonomous_system.number=209": true,
		"user.name=root": false,
	} {
		t.Run(q, func(t *testing.T) {
			t.Parallel()
			f := withJob(job(search.Done, q))
			f.pages = map[int]search.Page{0: {Columns: []string{"time"}, Rows: [][]string{{"t"}}, Path: query.PathClickHouse}}
			code, _, body := page(t, searchHandler(t, f, vnAnalyst()), "/search/"+jobID.String())
			if code != http.StatusOK {
				t.Fatalf("= %d %s", code, body)
			}
			if got := credited(t, body); got != want {
				t.Errorf("ghi công = %v, muốn %v: %s", got, want, body)
			}
		})
	}
}

// geoDashboard là api.WebDashboards có đúng một trang một ô chạy câu query. Phần ghi lấy của fakeDashboards.
type geoDashboard struct {
	query string
	*fakeDashboards
}

// List trả trang đó.
func (d geoDashboard) List(context.Context, auth.Principal) ([]api.DashboardListed, error) {
	return []api.DashboardListed{{ID: "nuoc", Name: "Nước", Builtin: true, Openable: true}}, nil
}

// View trả trang với ô còn đang tính: dòng ghi công không chờ số.
func (d geoDashboard) View(context.Context, auth.Principal, api.DashboardRequest, api.DashboardOrigin) (api.DashboardResult, error) {
	spec := api.DashboardPanelSpec{Title: "Nước", Viz: api.DashboardTable, Query: d.query, Width: 6, Height: 3}
	plan, err := query.Compile(d.query)
	if err != nil {
		return api.DashboardResult{}, err
	}
	return api.DashboardResult{
		Page:     api.DashboardPage{ID: "nuoc", Name: "Nước", Panels: []api.DashboardPanelSpec{spec}},
		Earliest: "-24h", Latest: "now",
		Panels: []api.DashboardPanel{{Spec: spec, Plan: plan, State: api.DashboardPending}},
	}, nil
}

// TestWeb_GeoCredit_Dashboard: trang dashboard ghi công khi có ô đọc dữ liệu GeoIP.
func TestWeb_GeoCredit_Dashboard(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		query string
		geo   bool
	}{
		"ô vị trí": {"* | top src_endpoint.location.country", true},
		"ô khác":   {"* | top src_endpoint.ip", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := &fakeAuth{sessions: map[logging.Secret]auth.Principal{"token-cu": vnAnalyst()}}
			site, err := web.New(web.Config{
				Dashboards: geoDashboard{query: tt.query}, Coverage: noCoverage(), Parsers: noParsers(), Sources: noSources(), Health: noHealth(), People: noPeople(), Channels: noChannels(), Feeds: noFeeds(), Chain: noChain{},
				Rules: api.NewRuleDesk(&fakeRules{}, nil, noDenials{}), Exceptions: noExceptions(), Auth: f, Alerts: &fakeAlerts{},
				Triage: &fakeTriage{}, History: &fakeHistory{}, Searches: &fakeSearches{}, InstallID: install,
				Metrics: prometheus.NewRegistry(), Log: slog.New(slog.DiscardHandler),
			})
			if err != nil {
				t.Fatal(err)
			}
			h, err := api.NewHandler(api.HandlerConfig{Web: site, Alerts: emptyStore{}, Triage: emptyStore{}, Denials: noDenials{}, Log: slog.New(slog.DiscardHandler)})
			if err != nil {
				t.Fatal(err)
			}
			if got := credited(t, open(t, h, "/dashboards/nuoc", http.StatusOK)); got != tt.geo {
				t.Errorf("ghi công = %v, muốn %v", got, tt.geo)
			}
		})
	}
}
