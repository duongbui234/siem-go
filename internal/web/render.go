package web

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"html/template"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"time"

	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Mẫu trang và tệp tĩnh nhúng trong binary: bản cài không có tệp nào để quên chép hay để ai sửa.
//
//go:embed templates static
var files embed.FS

// pages là các mẫu đã phân tích, mỗi trang một bộ riêng ghép với khung chung.
type pages struct {
	alert, alerts, event, help, login, me, message, search, result *template.Template
	rules, rule, newRule, ruleTest                                 *template.Template
	library, libraryRule                                           *template.Template
	exceptions, newException                                       *template.Template
	sources, source, token, health, todo                           *template.Template
	admin, audit, secret, channels, feeds                          *template.Template
	code, totp                                                     *template.Template
	dashboards, dashboard, pageEdit, coverage, profile             *template.Template
	pageImport                                                     *template.Template
	parsers, parser                                                *template.Template
}

// view là dữ liệu của khung chung.
type view struct {
	Title string
	Who   auth.Principal // người đang xem; zero thì thanh đầu không có phần của người dùng
	Data  any            // dữ liệu của riêng trang
}

// User trả tên đăng nhập hiện ở thanh đầu, hay rỗng khi chưa đăng nhập.
func (v view) User() string { return v.Who.Actor }

// CanAlerts cho biết thanh đầu có mục cảnh báo không, cùng lý do như CanSearch. Người còn mật khẩu đầu tiên không có
// quyền nào nên không thấy mục nào.
func (v view) CanAlerts() bool { return v.Who.Allows(auth.AlertsRead) }

// CanAdmin cho biết thanh đầu có mục quản trị không.
func (v view) CanAdmin() bool { return v.Who.Allows(auth.UsersWrite) }

// CanParsers cho biết thanh đầu có mục parser không: ghi nguồn và xem được mọi nguồn, như bàn làm việc với parser đòi.
func (v view) CanParsers() bool { return v.Who.Allows(auth.SourcesWrite) && v.Who.Scope.All() }

// CanNotify cho biết thanh đầu có mục kênh thông báo không.
func (v view) CanNotify() bool { return v.Who.Allows(auth.NotifyWrite) }

// CanAudit cho biết thanh đầu có mục kiểm toán không.
func (v view) CanAudit() bool { return v.Who.Allows(auth.AuditRead) }

// CanSearch cho biết thanh đầu có mục tìm kiếm không. Ẩn mục là cho đỡ rối, không phải phép bảo vệ: đường /search tự
// kiểm quyền.
func (v view) CanSearch() bool { return v.Who.Allows(auth.EventsSearch) }

// CanRules cho biết thanh đầu có mục luật không, cùng lý do như CanSearch.
func (v view) CanRules() bool { return v.Who.Allows(auth.RulesRead) }

// CanExceptions cho biết thanh đầu có mục ngoại lệ không: đọc luật và xem được mọi nguồn, vì điều kiện có thể chứa giá
// trị từ log.
func (v view) CanExceptions() bool { return v.Who.Allows(auth.RulesRead) && v.Who.Scope.All() }

// CanSources cho biết thanh đầu có mục nguồn không, cùng lý do như CanSearch.
func (v view) CanSources() bool { return v.Who.Allows(auth.SourcesRead) }

// CanHealth cho biết thanh đầu có mục sức khoẻ không, cùng lý do như CanSearch.
func (v view) CanHealth() bool { return v.Who.Allows(auth.HealthRead) }

// parsePages phân tích mọi mẫu lúc khởi động. missingkey=error để một tên viết sai thành lỗi thấy được thay vì một
// chỗ trống trong trang.
func parsePages() (pages, error) {
	var p pages
	for name, out := range map[string]**template.Template{
		"alert": &p.alert, "alerts": &p.alerts, "event": &p.event, "login": &p.login, "me": &p.me,
		"message": &p.message, "search": &p.search, "result": &p.result, "help": &p.help,
		"rules": &p.rules, "rule": &p.rule, "newrule": &p.newRule, "ruletest": &p.ruleTest,
		"library": &p.library, "libraryrule": &p.libraryRule,
		"exceptions": &p.exceptions, "newexception": &p.newException,
		"sources": &p.sources, "source": &p.source, "token": &p.token, "health": &p.health, "todo": &p.todo,
		"admin": &p.admin, "audit": &p.audit, "secret": &p.secret, "channels": &p.channels, "feeds": &p.feeds,
		"code": &p.code, "totp": &p.totp,
		"dashboards": &p.dashboards, "dashboard": &p.dashboard, "pageedit": &p.pageEdit, "coverage": &p.coverage,
		"pageimport": &p.pageImport,
		"profile":    &p.profile,
		"parsers":    &p.parsers, "parser": &p.parser,
	} {
		parts := []string{"templates/layout.html", "templates/" + name + ".html"}
		if name == "search" || name == "result" {
			parts = append(parts, "templates/searchform.html") // hai trang dùng chung một form
		}
		if name == "rule" || name == "newrule" {
			parts = append(parts, "templates/ruleeditor.html") // ô sửa YAML và danh sách chỗ sai
		}
		if name == "sources" || name == "source" {
			parts = append(parts, "templates/sourceform.html") // tạo và sửa dùng chung một form
		}
		if name == "dashboard" || name == "profile" {
			parts = append(parts, "templates/chart.html", "templates/panels.html") // hình và khung của mỗi ô
		}
		if name == "coverage" || name == "dashboard" || name == "profile" {
			parts = append(parts, "templates/coveragegrid.html") // lưới ATT&CK
		}
		if name == "source" || name == "token" {
			parts = append(parts, "templates/sourcesamples.html") // mẫu gửi log
		}
		t, err := template.New(name).Option("missingkey=error").ParseFS(files, parts...)
		if err != nil {
			return pages{}, fmt.Errorf("parse page %s: %w", name, err)
		}
		*out = t
	}
	return p, nil
}

// typed là chữ người dùng vừa gõ trong CHÍNH yêu cầu này, trả lại vào ô chữ để họ sửa rồi gửi lại. Nó không qua bộ
// lọc ký tự giấu mặt: lọc thì "⚠️" thành "⚠⟨U+FE0F⟩", và gửi lại là lưu đúng chuỗi đó. Không lộ thêm gì, vì ô chữ
// đã hiện y như vậy lúc họ gõ. Mẫu đặt slot vào chỗ của chữ; sau khi cả trang đã lọc, slot được thay bằng chữ đã
// thoát HTML.
//
// Chỉ cho ô chữ. Chữ đọc từ kho, và chữ chỉ để xem, vẫn qua bộ lọc.
type typed struct{ slot, text string }

// newTyped trả typed cho text. slot là mã ngẫu nhiên mỗi lần, nên chữ trong log không giả được nó để hút chữ người
// dùng vào chỗ khác. text rỗng cho giá trị rỗng, để {{with}} trong mẫu vẫn coi là không có gì.
func newTyped(text string) typed {
	if text == "" {
		return typed{}
	}
	return typed{slot: "typed-" + rand.Text(), text: text}
}

// render trả cả trang: khung chung ghép với phần của t. echoes là chữ vừa gõ mà v chỉ mang slot của nó.
func (s *Site) render(w http.ResponseWriter, r *http.Request, status int, t *template.Template, v view, echoes ...typed) {
	s.execute(w, r, status, t, "layout", v, echoes...)
}

// execute dựng mẫu tên name của t vào bộ đệm, qua bộ lọc ký tự giấu mặt, rồi mới gửi: lỗi giữa mẫu thành một phản hồi
// 500, không phải nửa trang mang mã 200. Mọi HTML của gói đi qua đây, cả trang lẫn mảnh, nên không chuỗi nào ra ngoài
// mà chưa lọc, trừ echoes (xem typed).
func (s *Site) execute(w http.ResponseWriter, r *http.Request, status int, t *template.Template, name string, data any,
	echoes ...typed,
) {
	var buf bytes.Buffer
	out := &visibleWriter{w: &buf}
	err := t.ExecuteTemplate(out, name, data)
	if err == nil {
		err = out.Close()
	}
	if err != nil {
		s.log.ErrorContext(r.Context(), "render page failed", logging.KeyRequestID, w.Header().Get("X-Request-Id"),
			logging.KeyError, err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	page := buf.Bytes()
	for _, e := range echoes {
		if e.slot != "" {
			page = bytes.Replace(page, []byte(e.slot), []byte(template.HTMLEscapeString(e.text)), 1)
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(page) // lỗi ghi nghĩa là trình duyệt đã đi
}

// asset là một tệp tĩnh đã đọc sẵn.
type asset struct {
	body  []byte
	etag  string // băm của nội dung, trong dấu nháy
	ctype string
}

// loadAssets đọc mọi tệp dưới static/ và tính ETag của chúng.
func loadAssets() (map[string]asset, error) {
	out := map[string]asset{}
	entries, err := fs.ReadDir(files, "static")
	if err != nil {
		return nil, fmt.Errorf("read static files: %w", err)
	}
	for _, e := range entries {
		body, err := files.ReadFile("static/" + e.Name())
		if err != nil {
			return nil, fmt.Errorf("read static file %s: %w", e.Name(), err)
		}
		sum := sha256.Sum256(body)
		ctype := mime.TypeByExtension(path.Ext(e.Name()))
		if ctype == "" {
			return nil, fmt.Errorf("static file %s has no known content type", e.Name())
		}
		out[e.Name()] = asset{body: body, etag: `"` + hex.EncodeToString(sum[:16]) + `"`, ctype: ctype}
	}
	return out, nil
}

// static là GET /static/{file}. Trình duyệt được giữ tệp nhưng phải hỏi lại (no-cache): tệp không đổi thì 304, và bản
// mới của siem-go có hiệu lực ngay ở lần tải kế.
func (s *Site) static(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
	a, ok := s.assets[r.PathValue("file")]
	if !ok {
		s.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", a.ctype)
	w.Header().Set("ETag", a.etag)
	w.Header().Set("Cache-Control", "no-cache")
	// ServeContent tự trả 304 khi If-None-Match khớp ETag đã đặt.
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(a.body))
}
