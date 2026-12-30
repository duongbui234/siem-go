package api_test

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/sigma"
)

const (
	// provenID là luật của kho giả đã kêu trên mẫu thật; unprovenID thì chưa.
	provenID   = "sigma-11111111-1111-1111-1111-111111111111"
	unprovenID = "sigma-22222222-2222-2222-2222-222222222222"
)

// fakeSigma trả một kho hai luật đã dịch từ tệp Sigma giả: provenID có trong verified.yaml, unprovenID thì không. Dùng
// kho giả để test cổng không phụ thuộc bản SigmaHQ đang ghim, và để không tốn vài giây dịch cả kho.
func fakeSigma(t *testing.T) api.Library {
	t.Helper()
	rule := func(id, title, level, image string) string {
		return "title: " + title + "\nid: " + strings.TrimPrefix(id, "sigma-") + "\nauthor: Tác giả " + title + "\nlevel: " +
			level + "\ntags: [attack.t1059.001]\nlogsource: {product: windows, category: process_creation}\n" +
			"detection:\n  sel: {Image|endswith: '\\" + image + "'}\n  condition: sel\n"
	}
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for name, body := range map[string]string{
		"rules/a.yml": rule(provenID, "Alpha", "high", "a.exe"),
		"rules/b.yml": rule(unprovenID, "Beta", "low", "b.exe"),
	} {
		f, err := w.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	fsys := fstest.MapFS{
		"sigma/rules.zip": {Data: buf.Bytes()},
		"sigma/pin.yaml": {Data: []byte("repository: https://example.org/sigma\nrelease: r1\ncommit: abc\nlicense: DRL-1.1\n" +
			"license_url: https://example.org/drl\n")},
		"sigma/verified.yaml": {Data: []byte("license: MIT\nrules: [" + provenID + "]\n")},
	}
	sources, err := sigma.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	load := sync.OnceValues(func() (*sigma.Catalog, error) { return sigma.Load(fsys, sources) })
	if c, err := load(); err != nil || c.Report().Translated != 2 {
		t.Fatalf("fake library: %v", err)
	}
	return load
}

// rawRunner là bộ chạy mẫu giả: một dòng thô thành một sự kiện của máy web-01 mà raw_data là đúng dòng đó, để luật tìm từ khoá khớp hay
// không theo chính chữ của mẫu. Bộ thật (rulesample) không import được ở đây (depguard) và được thử ở gói của nó.
var rawRunner = detect.Runner{Raw: func(s detect.RawSample) ([]*query.Row, error) {
	row := &query.Row{}
	row.Values[query.FieldRawData], row.Values[query.FieldDeviceHostname] = s.Line, "web-01"
	return []*query.Row{row}, nil
}}

// sigmaRule là tệp một luật mang mã id ở chế độ mode; tests (có thể rỗng) là phần mẫu của nó.
func sigmaRule(id, mode, tests string) string {
	return "id: " + id + "\nversion: 1\nname: Luật Sigma\nseverity: high\nmode: " + mode + "\nkind: realtime\n" +
		"entity: [device.hostname]\nquery: 'evil'\n" + tests
}

// storedSigma là luật sigmaRule như bảng giữ nó.
func storedSigma(id, mode, tests string) detect.Stored {
	s := storedRule(id)
	s.Mode, s.Source = mode, sigmaRule(id, mode, tests)
	return s
}

// libraryHandler dựng cổng có bộ luật f và kho giả, người gọi là who.
func libraryHandler(t *testing.T, f *fakeRules, who auth.Principal) http.Handler {
	t.Helper()
	library := fakeSigma(t)
	return newHandler(t, &fakeStore{}, func(c *api.HandlerConfig) {
		c.Rules, c.Denials, c.Library, c.Samples = f, &fakeDenials{}, library, rawRunner
		c.Session = func(*http.Request) (auth.Principal, error) { return who, nil }
	})
}

// matchSample, missSample là phần tests với một mẫu dòng thô mà luật bắt được, và một mẫu dòng thô gần giống.
const (
	matchSample = "tests:\n  - match: {parser: p, raw: 'evil.exe ran'}\n"
	missSample  = "tests:\n  - no_match: {parser: p, raw: 'good.exe ran'}\n"
	eventSample = "tests:\n  - match: {raw_data: 'evil.exe ran'}\n"
)

// TestRuleDesk_SigmaLeavesDraftNeedsSample: luật Sigma chưa kêu trên mẫu thật chỉ rời nháp khi tệp có một mẫu match là
// dòng log thô chạy đạt; mẫu viết bằng trường sự kiện, mẫu no_match và không có mẫu đều không đủ (ADR-0058).
func TestRuleDesk_SigmaLeavesDraftNeedsSample(t *testing.T) {
	t.Parallel()
	admin := builtin("qt-1", auth.RoleAdmin)
	for _, tc := range []struct {
		name, id, tests string
		allowed         bool
	}{
		{"đã kêu trên mẫu thật", provenID, "", true},
		{"chưa kêu, không có mẫu", unprovenID, "", false},
		{"chưa kêu, chỉ có mẫu no_match", unprovenID, missSample, false},
		{"chưa kêu, mẫu là trường sự kiện", unprovenID, eventSample, false},
		{"chưa kêu, có mẫu dòng thô khớp", unprovenID, matchSample, true},
		// Mã sigma- không có trong kho (bản kho mới đã bỏ nó) cũng không được tin.
		{"mã lạ trong kho", "sigma-33333333-3333-3333-3333-333333333333", "", false},
		// Cổng chỉ của luật Sigma: luật viết tay rời nháp như trước.
		{"luật viết tay", "luat-cua-toi", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := &fakeRules{rules: []detect.Stored{storedSigma(tc.id, "draft", tc.tests)}}
			h := libraryHandler(t, f, admin)

			w := ruleRequest(t, h, http.MethodPost, "/v1/rules/"+tc.id+"/mode", `{"mode":"record"}`)
			switched := strings.Contains(strings.Join(f.calls, "|"), "mode "+tc.id+" to record")
			if tc.allowed && (w.Code != http.StatusOK || !switched) {
				t.Fatalf("đổi chế độ = %d %s, calls %v; muốn được", w.Code, w.Body, f.calls)
			}
			if !tc.allowed {
				wantProblem(t, w, http.StatusConflict, "conflict")
				if switched || !strings.Contains(w.Body.String(), "SigmaHQ") {
					t.Errorf("đổi chế độ = %s, calls %v; muốn bị cổng chặn", w.Body, f.calls)
				}
			}
		})
	}
}

// TestRuleDesk_SigmaCreateNeedsSample: cổng cũng đứng ở đường tạo, nên không tạo thẳng được một luật Sigma đang ghi nhận
// hay đang canh. Tạo ở nháp thì được.
func TestRuleDesk_SigmaCreateNeedsSample(t *testing.T) {
	t.Parallel()
	admin := builtin("qt-1", auth.RoleAdmin)
	for _, tc := range []struct {
		name, mode, tests string
		want              int
	}{
		{"nháp", "draft", "", http.StatusCreated},
		{"ghi nhận, không mẫu", "record", "", http.StatusConflict},
		{"cảnh báo, không mẫu", "alert", "", http.StatusConflict},
		{"ghi nhận, có mẫu", "record", matchSample, http.StatusCreated},
		// Mẫu sai là lỗi của tệp, báo trước cổng: người viết thấy đúng dòng hỏng.
		{"mẫu không khớp", "record", "tests:\n  - match: {parser: p, raw: 'nothing'}\n", http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := &fakeRules{}
			h := libraryHandler(t, f, admin)
			w := ruleRequest(t, h, http.MethodPost, "/v1/rules", sigmaRule(unprovenID, tc.mode, tc.tests))
			created := strings.Contains(strings.Join(f.calls, "|"), "create")
			if w.Code != tc.want || created != (tc.want == http.StatusCreated) {
				t.Errorf("POST = %d %s, calls %v; muốn %d", w.Code, w.Body, f.calls, tc.want)
			}
		})
	}
}

// TestRuleDesk_SigmaModeWrongVersion: người bấm trên trang nhìn bản cũ thì nhận 409 của phiên bản, không phải câu của
// cổng, và không có lần đổi nào. REST không mang phiên bản nên bài này gọi thẳng bàn làm việc, như trang web gọi.
func TestRuleDesk_SigmaModeWrongVersion(t *testing.T) {
	t.Parallel()
	f := &fakeRules{rules: []detect.Stored{storedSigma(unprovenID, "draft", matchSample)}}
	desk := api.NewRuleDesk(f, nil, &fakeDenials{}, api.SigmaLibrary(fakeSigma(t)), api.SampleRunner(rawRunner))
	_, err := desk.SetMode(t.Context(), api.Caller{Principal: builtin("qt-1", auth.RoleAdmin)}, unprovenID, "record", 7)
	refused, ok := errors.AsType[*api.Refused](err)
	if !ok || refused.Status() != http.StatusConflict || refused.Detail() == api.DetailUnprovenSigma {
		t.Errorf("SetMode() error = %v, muốn 409 về phiên bản", err)
	}
	if strings.Contains(strings.Join(f.calls, "|"), "mode ") {
		t.Errorf("calls %v: không được đổi chế độ", f.calls)
	}
}

// TestLibrary_Read: danh sách lọc và chia trang được, một luật có tệp siem-go, tác giả, giấy phép; tham số sai là 400.
func TestLibrary_Read(t *testing.T) {
	t.Parallel()
	f := &fakeRules{rules: []detect.Stored{storedSigma(unprovenID, "draft", "")}}
	h := libraryHandler(t, f, builtin("truc-1", auth.RoleAnalyst))

	list := func(target string) api.LibraryPage {
		t.Helper()
		w := ruleRequest(t, h, http.MethodGet, target, "")
		var page api.LibraryPage
		if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil || w.Code != http.StatusOK {
			t.Fatalf("GET %s = %d %s", target, w.Code, w.Body)
		}
		return page
	}
	ids := func(p api.LibraryPage) []string {
		out := []string{}
		for _, r := range p.Rules {
			out = append(out, r.RuleID)
		}
		return out
	}
	for _, tc := range []struct {
		target string
		want   []string
		total  int
		next   string
	}{
		{"/v1/library", []string{provenID, unprovenID}, 2, ""},
		{"/v1/library?limit=1", []string{provenID}, 2, provenID},
		{"/v1/library?limit=1&cursor=" + provenID, []string{unprovenID}, 2, ""},
		{"/v1/library?level=low", []string{unprovenID}, 1, ""},
		{"/v1/library?technique=T1059", []string{provenID, unprovenID}, 2, ""},
		{"/v1/library?technique=t1059", []string{provenID, unprovenID}, 2, ""},
		{"/v1/library?technique=T1003", []string{}, 0, ""},
		{"/v1/library?log_source=linux%2Fauditd", []string{}, 0, ""},
	} {
		p := list(tc.target)
		if diff := cmp.Diff(tc.want, ids(p)); diff != "" || p.Total != tc.total || p.NextCursor != tc.next {
			t.Errorf("%s: total %d next %q (-muốn +nhận):\n%s", tc.target, p.Total, p.NextCursor, diff)
		}
	}
	first := list("/v1/library").Rules[0]
	want := api.LibraryEntry{
		RuleID: provenID, Name: "Alpha", Severity: "high", LogSource: first.LogSource, Technique: []string{"T1059.001"},
		Author: "Tác giả Alpha", Reference: "https://example.org/sigma/blob/abc/rules/a.yml", License: "DRL-1.1",
		Verified: true, Added: false,
	}
	if diff := cmp.Diff(want, first); diff != "" {
		t.Errorf("dòng đầu (-muốn +nhận):\n%s", diff)
	}
	if !list("/v1/library").Rules[1].Added {
		t.Error("luật đã có trong bảng phải mang added")
	}

	w := ruleRequest(t, h, http.MethodGet, "/v1/library/"+provenID, "")
	var one api.LibraryRule
	if err := json.Unmarshal(w.Body.Bytes(), &one); err != nil || w.Code != http.StatusOK {
		t.Fatalf("GET một luật = %d %s", w.Code, w.Body)
	}
	if !strings.Contains(one.Source, "mode: draft") || one.LicenseURL != "https://example.org/drl" || one.Author != "Tác giả Alpha" {
		t.Errorf("một luật = %+v", one)
	}
	for _, id := range []string{"sigma-33333333-3333-3333-3333-333333333333", "KHONG-DUNG-DANG"} {
		wantProblem(t, ruleRequest(t, h, http.MethodGet, "/v1/library/"+id, ""), http.StatusNotFound, "not-found")
	}
	for _, target := range []string{
		"/v1/library?limit=0", "/v1/library?limit=201", "/v1/library?cursor=khong-co", "/v1/library?la=1",
		"/v1/library?level=high&level=low", "/v1/library?level=High",
	} {
		wantProblem(t, ruleRequest(t, h, http.MethodGet, target, ""), http.StatusBadRequest, "invalid-parameter")
	}
}

// TestLibrary_Add: thêm đúng một luật, ở nháp, qua đường tạo luật; người không có rules.draft bị từ chối; không có đường
// nào thêm nhiều luật một lần.
func TestLibrary_Add(t *testing.T) {
	t.Parallel()
	f := &fakeRules{}
	h := libraryHandler(t, f, builtin("qt-1", auth.RoleAdmin))
	w := ruleRequest(t, h, http.MethodPost, "/v1/library/"+unprovenID, "")
	if w.Code != http.StatusCreated || len(f.calls) != 1 || !strings.HasPrefix(f.calls[0], "create by qt-1: ") {
		t.Fatalf("thêm = %d %s, calls %v", w.Code, w.Body, f.calls)
	}
	// Không có đường thêm cả kho.
	if w := ruleRequest(t, h, http.MethodPost, "/v1/library", ""); w.Code < http.StatusBadRequest {
		t.Errorf("POST /v1/library = %d, muốn bị từ chối", w.Code)
	}

	viewer := &fakeRules{}
	w = ruleRequest(t, libraryHandler(t, viewer, builtin("xem-1", auth.RoleViewer)), http.MethodPost, "/v1/library/"+unprovenID, "")
	if w.Code != http.StatusForbidden || len(viewer.calls) != 0 {
		t.Errorf("người xem thêm được: %d, calls %v", w.Code, viewer.calls)
	}

	full := &fakeRules{err: fmt.Errorf("%w: 4000 rules including drafts", detect.ErrTooManyRules)}
	w = ruleRequest(t, libraryHandler(t, full, builtin("qt-1", auth.RoleAdmin)), http.MethodPost, "/v1/library/"+provenID, "")
	wantProblem(t, w, http.StatusConflict, "conflict")
	if !strings.Contains(w.Body.String(), "4000 rules") {
		t.Errorf("trần số luật = %s, muốn nói trần nào", w.Body)
	}

	down := &fakeRules{err: context.DeadlineExceeded}
	w = ruleRequest(t, libraryHandler(t, down, builtin("qt-1", auth.RoleAdmin)), http.MethodPost, "/v1/library/"+provenID, "")
	if w.Code != http.StatusServiceUnavailable {
		t.Errorf("kho chết = %d %s, muốn 503", w.Code, w.Body)
	}
}

// TestLibrary_Broken: kho không đọc được thì các đường của kho trả 503, còn cổng rời nháp đóng lại chứ không mở.
func TestLibrary_Broken(t *testing.T) {
	t.Parallel()
	f := &fakeRules{rules: []detect.Stored{storedSigma(provenID, "draft", "")}}
	h := newHandler(t, &fakeStore{}, func(c *api.HandlerConfig) {
		c.Rules, c.Denials = f, &fakeDenials{}
		c.Library = func() (*sigma.Catalog, error) { return nil, errors.New("sigma: bad zip") }
		c.Session = func(*http.Request) (auth.Principal, error) { return builtin("qt-1", auth.RoleAdmin), nil }
	})
	wantProblem(t, ruleRequest(t, h, http.MethodGet, "/v1/library", ""), http.StatusServiceUnavailable, "unavailable")
	w := ruleRequest(t, h, http.MethodPost, "/v1/rules/"+provenID+"/mode", `{"mode":"record"}`)
	wantProblem(t, w, http.StatusConflict, "conflict")
}
