package config_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/platform/config"
	"github.com/duongbui234/siem-go/internal/platform/install"
)

// oidcYAML là một mục oidc hợp lệ; extra thêm dòng vào cuối mục (đã thụt đầu dòng).
func oidcYAML(extra ...string) string {
	return `oidc:
  issuer: https://id.example.org
  client_id: siem-go
  client_secret_file: /run/secrets/oidc.secret
  redirect_url: https://may-siem:8086/login/oidc/callback
` + strings.Join(extra, "\n")
}

// TestLoad_OIDC: mục oidc đủ thì bật, scopes và claim nhóm có mặc định, role_map giữ đúng thứ tự dòng.
func TestLoad_OIDC(t *testing.T) {
	t.Parallel()
	c, err := config.Load(nil, writeYAML(t, oidcYAML("  role_map:", "    - {group: siem-admins, role: admin}", "    - {group: soc, role: analyst}")))
	if err != nil {
		t.Fatal(err)
	}
	want := config.OIDC{ //nolint:gosec // G101: đường dẫn tệp bí mật, không phải bí mật
		Issuer: "https://id.example.org", ClientID: "siem-go", ClientSecretFile: "/run/secrets/oidc.secret",
		RedirectURL: "https://may-siem:8086/login/oidc/callback", Scopes: []string{"openid", "profile", "email", "offline_access"},
		GroupsClaim: "groups", RoleMap: []config.RoleRule{{Group: "siem-admins", Role: "admin"}, {Group: "soc", Role: "analyst"}},
	}
	if diff := cmp.Diff(want, c.OIDC); diff != "" || !c.OIDC.Enabled() {
		t.Errorf("oidc (-muốn +nhận):\n%s", diff)
	}

	plain, err := config.Load(nil, "")
	if err != nil || plain.OIDC.Enabled() {
		t.Errorf("không khai gì: Enabled = %v, %v", plain.OIDC.Enabled(), err)
	}
}

// TestLoad_OIDCRejected: mục khai dở, địa chỉ không an toàn và đường quay về sai đều là lỗi khởi động, và lỗi nêu đúng
// khoá mà không chép lại URL.
func TestLoad_OIDCRejected(t *testing.T) {
	t.Parallel()
	replace := func(from, to string) string { return strings.Replace(oidcYAML(), from, to, 1) }
	for name, tt := range map[string]struct{ yaml, key string }{
		"khai dở":              {"oidc:\n  client_id: siem-go\n", "oidc.issuer"},
		"chỉ role_map":         {"oidc:\n  role_map:\n    - {group: a, role: admin}\n", "oidc.issuer"},
		"issuer http qua mạng": {replace("issuer: https://id.example.org", "issuer: http://id.example.org"), "oidc.issuer"},
		"issuer có mật khẩu":   {replace("https://id.example.org", "https://u:mat-khau@id.example.org"), "oidc.issuer"},
		"redirect http":        {replace("https://may-siem:8086", "http://may-siem:8086"), "oidc.redirect_url"},
		"redirect sai đường":   {replace("/login/oidc/callback", "/callback"), "oidc.redirect_url"},
		"redirect có query":    {replace("/login/oidc/callback", "/login/oidc/callback?x=1"), "oidc.redirect_url"},
		"thiếu client_id":      {replace("  client_id: siem-go\n", ""), "oidc.client_id"},
		"thiếu tệp secret":     {replace("  client_secret_file: /run/secrets/oidc.secret\n", ""), "oidc.client_secret_file"},
		"scopes thiếu openid":  {oidcYAML("  scopes: [profile]"), "oidc.scopes"},
		"claim nhóm rỗng":      {oidcYAML(`  groups_claim: ""`), "oidc.groups_claim"},
		"dòng role_map thiếu":  {oidcYAML("  role_map:", "    - {group: soc}"), "oidc.role_map[0]"},
		"khoá lạ":              {oidcYAML("  client_secret: x"), "oidc.client_secret"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := config.Load(nil, writeYAML(t, tt.yaml))
			if err == nil || !strings.Contains(err.Error(), tt.key) {
				t.Fatalf("err = %v, muốn nêu %s", err, tt.key)
			}
			if strings.Contains(err.Error(), "mat-khau") {
				t.Errorf("lỗi chép lại mật khẩu: %v", err)
			}
		})
	}
	if _, err := config.Load(nil, writeYAML(t, strings.ReplaceAll(oidcYAML(), "https://id.example.org", "http://127.0.0.1:5558/dex"))); err != nil {
		t.Errorf("issuer http loopback phải được nhận: %v", err)
	}
}

// TestOIDCSecret_T11: client secret đọc từ tệp, bỏ dấu xuống dòng cuối; tệp thiếu hay rỗng là lỗi; bản không phải lab
// từ chối giá trị công khai trong repo và không chép nó vào lỗi.
func TestOIDCSecret_T11(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	file := func(content string) string {
		t.Helper()
		f := filepath.Join(t.TempDir(), "secret")
		if err := os.WriteFile(f, []byte(content+"\n"), 0o400); err != nil {
			t.Fatal(err)
		}
		return f
	}
	read := func(path string, profile install.Profile) (string, error) {
		c := config.Config{OIDC: config.OIDC{ClientSecretFile: path}}
		c.Install.Profile = profile
		got, err := c.OIDCSecret()
		return got.Reveal(), err
	}
	if got, err := read(file("bi-mat-that"), install.Single); err != nil || got != "bi-mat-that" {
		t.Errorf("= %q, %v", got, err)
	}
	if got, err := read(file("lab-only-oidc-client"), install.Lab); err != nil || got != "lab-only-oidc-client" {
		t.Errorf("lab: = %q, %v", got, err)
	}
	for name, tt := range map[string]struct {
		path    string
		profile install.Profile
	}{
		"giá trị công khai ở bản thật": {file("lab-only-oidc-client"), install.Single},
		"tệp rỗng":                     {file(""), install.Lab},
		"không có tệp":                 {filepath.Join(dir, "khong-co"), install.Lab},
	} {
		if got, err := read(tt.path, tt.profile); err == nil || got != "" {
			t.Errorf("%s: err = %v, muốn lỗi không chép giá trị", name, err)
		}
	}
}
