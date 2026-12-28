//go:build integration

package e2e_test

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// Đăng nhập qua Dex của lab (deploy/lab/dex), đi đúng đường mà trình duyệt đi: trang của siem-go, trang đăng nhập của
// Dex, rồi quay về. Cần `make lab-up` (hay chỉ dịch vụ dex) và CA lab trong deploy/lab/certs; SIEM_TEST_LAB_CA chỉ chỗ
// khác khi lab được dựng từ một bản sao khác của cây mã.

const (
	dexIssuer   = "https://127.0.0.1:5558/dex"
	dexRedirect = "http://127.0.0.1:8086/login/oidc/callback" // đăng ký sẵn ở Dex lab; bài đổi sang cổng thật của api
	dexPassword = "lab-only-oidc-user"                        //nolint:gosec // G101: mật khẩu công khai của Dex lab
)

// labFile trả đường tuyệt đối của một tệp trong deploy/lab, và đòi nó có thật.
func labFile(t *testing.T, name string) string {
	t.Helper()
	path, err := filepath.Abs(filepath.Join("../../deploy/lab", name))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("thiếu tệp của lab: %v", err)
	}
	return path
}

// labCA trả đường tới CA của lab: SIEM_TEST_LAB_CA khi lab được dựng từ một bản sao khác của cây mã, không thì
// deploy/lab/certs của cây đang chạy.
func labCA(t *testing.T) string {
	t.Helper()
	if ca := os.Getenv("SIEM_TEST_LAB_CA"); ca != "" {
		return ca
	}
	return labFile(t, "certs/ca.crt")
}

// dexBrowser là một trình duyệt tối thiểu: giữ cookie, tin CA lab cho Dex, và không tự theo chuyển hướng để bài xem được
// từng bước.
type dexBrowser struct {
	t      *testing.T
	client *http.Client
}

// newDexBrowser dựng một trình duyệt mới, không cookie.
func newDexBrowser(t *testing.T, ca []byte) dexBrowser {
	t.Helper()
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		t.Fatal("CA lab không đọc được")
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return dexBrowser{t: t, client: &http.Client{
		Jar: jar, Timeout: 10 * time.Second,
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// do gửi GET (form nil) hay POST form, trả mã, địa chỉ chuyển tới đã giải thành tuyệt đối, và thân.
func (b dexBrowser) do(target string, form url.Values) (int, string, string) {
	b.t.Helper()
	method, body := http.MethodGet, io.Reader(http.NoBody)
	if form != nil {
		method, body = http.MethodPost, strings.NewReader(form.Encode())
	}
	req, err := http.NewRequestWithContext(b.t.Context(), method, target, body)
	if err != nil {
		b.t.Fatal(err)
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	resp, err := b.client.Do(req)
	if err != nil {
		b.t.Fatalf("%s %s: %v", method, req.URL.Redacted(), err)
	}
	defer func() { _ = resp.Body.Close() }()
	page, err := io.ReadAll(resp.Body)
	if err != nil {
		b.t.Fatal(err)
	}
	location := ""
	if l, err := resp.Location(); err == nil {
		location = l.String()
	}
	return resp.StatusCode, location, string(page)
}

// formAction tìm địa chỉ gửi của form đầu tiên trong trang đăng nhập của Dex.
var formAction = regexp.MustCompile(`<form[^>]*\saction="([^"]+)"`)

// atProvider đi từ /login/oidc của siem-go tới lúc Dex trả trình duyệt về: gõ email và mật khẩu ở Dex, rồi trả địa chỉ
// quay về đã đổi sang cổng thật của api.
func (b dexBrowser) atProvider(api, email, next string) string {
	b.t.Helper()
	status, location, page := b.do("http://"+api+"/login/oidc?next="+url.QueryEscape(next), nil)
	if status != http.StatusSeeOther || !strings.HasPrefix(location, dexIssuer+"/auth?") {
		b.t.Fatalf("/login/oidc = %d %q %s", status, location, page)
	}
	follow := func(target string, form url.Values) (string, string) {
		for range 6 {
			status, location, page := b.do(target, form)
			switch {
			case location == "" && status == http.StatusOK:
				return target, page
			case strings.HasPrefix(location, dexRedirect+"?"):
				return location, ""
			case location == "":
				b.t.Fatalf("Dex trả %d: %s", status, page)
			}
			target, form = location, nil
		}
		b.t.Fatal("Dex chuyển hướng quá nhiều lần")
		return "", ""
	}
	at, page := follow(location, nil)
	action := formAction.FindStringSubmatch(page)
	if action == nil {
		b.t.Fatalf("không thấy form đăng nhập ở %s: %s", at, page)
	}
	base, err := url.Parse(at)
	if err != nil {
		b.t.Fatal(err)
	}
	post, err := base.Parse(html.UnescapeString(action[1]))
	if err != nil {
		b.t.Fatal(err)
	}
	back, page := follow(post.String(), url.Values{"login": {email}, "password": {dexPassword}})
	if !strings.HasPrefix(back, dexRedirect+"?") {
		b.t.Fatalf("Dex không trả về siem-go (sai mật khẩu?): %s", page)
	}
	return "http://" + api + strings.TrimPrefix(back, "http://127.0.0.1:8086")
}

// TestE2E_LoginThroughLabProvider: với Dex thật, người thuộc nhóm trong role_map đăng nhập được và thành người mới
// đúng vai trò; người ngoài role_map bị từ chối; link quay về chỉ dùng một lần. Bài chạy cả đường vì discovery, TLS với
// CA riêng, PKCE, client secret và hình dạng claim của một nhà cung cấp thật không bản giả nào chứng minh được.
func TestE2E_LoginThroughLabProvider(t *testing.T) {
	t.Parallel()
	ca, err := os.ReadFile(labCA(t))
	if err != nil {
		t.Fatalf("đọc CA lab: %v", err)
	}
	in := newInstall(t)
	settings := fmt.Sprintf(`oidc:
  issuer: %s
  client_id: siem-go
  client_secret_file: %q
  redirect_url: %s
  scopes: [openid, profile, email, offline_access, groups]
  ca_file: %q
  role_map:
    - {group: siem-admins, role: admin}
    - {group: soc, role: analyst}
`, dexIssuer, labFile(t, "dex/client-secret"), dexRedirect, labCA(t))
	file := filepath.Join(t.TempDir(), "siem.yaml")
	if err := os.WriteFile(file, []byte(settings), 0o600); err != nil {
		t.Fatal(err)
	}
	in.flags = []string{"-config=" + file}
	in.env = append(in.env, "SIEM_LOG_LEVEL=debug")
	run := in.startTarget(t, "api")

	lan := newDexBrowser(t, ca)
	if _, _, page := lan.do("http://"+run.api+"/login", nil); !strings.Contains(page, "/login/oidc?next=") {
		t.Fatalf("trang đăng nhập không có nút nhà cung cấp: %s", page)
	}
	back := lan.atProvider(run.api, "lan@lab.example", "/rules")
	if status, location, page := lan.do(back, nil); status != http.StatusSeeOther || location != "http://"+run.api+"/rules" {
		t.Fatalf("quay về = %d %q %s, muốn 303 /rules", status, location, page)
	}
	if status, _, page := lan.do("http://"+run.api+"/rules", nil); status != http.StatusOK || !strings.Contains(page, `<a href="/me">lan</a>`) {
		t.Fatalf("/rules = %d, muốn trang của lan: %s", status, page)
	}
	if status, _, _ := lan.do(back, nil); status != http.StatusBadRequest {
		t.Errorf("dùng lại link quay về = %d, muốn 400", status)
	}

	guest := newDexBrowser(t, ca)
	status, _, page := guest.do(guest.atProvider(run.api, "khach@lab.example", "/"), nil)
	if status != http.StatusForbidden || !strings.Contains(page, "Bạn không có quyền vào") {
		t.Errorf("người ngoài role_map = %d %s, muốn 403", status, page)
	}

	db, err := pgx.Connect(t.Context(), in.pg.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close(t.Context()) }()
	var users, role string
	if err := db.QueryRow(t.Context(), `SELECT string_agg(login, ',' ORDER BY login),
		max(role_id) FILTER (WHERE login = 'lan') FROM siem.users WHERE oidc_issuer = $1`, dexIssuer).Scan(&users, &role); err != nil {
		t.Fatal(err)
	}
	if users != "lan" || role != "analyst" {
		t.Errorf("người qua Dex = %q, vai của lan %q; muốn chỉ lan, analyst", users, role)
	}

	// Hỏi lại Dex thật (ticket 53). stored đọc ô niêm của lan; due kéo giờ hẹn về quá khứ, thay cho chờ 15 phút.
	stored := func() (sealed []byte) {
		t.Helper()
		if err := db.QueryRow(t.Context(), "SELECT oidc_refresh_token FROM siem.users WHERE login = 'lan'").Scan(&sealed); err != nil {
			t.Fatal(err)
		}
		return sealed
	}
	due := func() {
		t.Helper()
		if _, err := db.Exec(t.Context(), "UPDATE siem.users SET oidc_refresh_at = now() - interval '1 second' WHERE login = 'lan'"); err != nil {
			t.Fatal(err)
		}
	}
	first := stored()
	due()
	if status, _, page := lan.do("http://"+run.api+"/rules", nil); status != http.StatusOK {
		t.Fatalf("/rules sau một lượt hỏi lại = %d, muốn 200: %s", status, page)
	}
	if len(first) == 0 || len(stored()) == 0 || bytes.Equal(first, stored()) {
		t.Errorf("Dex không xoay refresh token, hay token mới không được cất (%d, %d byte)", len(first), len(stored()))
	}

	// Đem lại token Dex đã dùng: nhà cung cấp thật từ chối nó, và phiên phải đóng. Đây là chỗ chứng minh mã lỗi của Dex
	// được đọc đúng là "bị từ chối" chứ không phải "không hỏi được".
	if _, err := db.Exec(t.Context(), "UPDATE siem.users SET oidc_refresh_token = $1 WHERE login = 'lan'", first); err != nil {
		t.Fatal(err)
	}
	due()
	if status, location, _ := lan.do("http://"+run.api+"/rules", nil); status != http.StatusSeeOther || !strings.Contains(location, "/login") {
		t.Errorf("/rules sau khi Dex từ chối = %d %q, muốn về /login; log: %s", status, location, run.logs.String())
	}
	var reason string
	if err := db.QueryRow(t.Context(), `SELECT detail::jsonb->>'reason' FROM siem.audit_log
		WHERE action = 'auth.oidc' AND result = 'denied' AND object = 'lan' ORDER BY seq DESC LIMIT 1`).Scan(&reason); err != nil || reason != "refresh_rejected" {
		t.Errorf("kiểm toán = %q, %v; muốn refresh_rejected", reason, err)
	}

	// F-11: ở mức debug, log của api không chứa client secret, mật khẩu hay mã đăng nhập.
	returned, err := url.Parse(back)
	if err != nil {
		t.Fatal(err)
	}
	for name, secret := range map[string]string{ //nolint:gosec // G101: mồi công khai của Dex lab, đem đi quét log
		"client secret": "lab-only-oidc-client", "mật khẩu ở Dex": dexPassword, "mã đăng nhập": returned.Query().Get("code"),
	} {
		if secret == "" || strings.Contains(run.logs.String(), secret) {
			t.Errorf("%s nằm trong log, hay không lấy được để quét", name)
		}
	}
}
