package app

import (
	"fmt"
	"os"

	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/auth/oidcclient"
	"github.com/duongbui234/siem-go/internal/platform/config"
)

// signInOptions đổi mục oidc.* của cấu hình thành tuỳ chọn cho Authenticator của trang web: đọc client secret và CA
// của nhà cung cấp từ tệp, rồi dựng client. Bản cài không bật OIDC thì trả nil. Không chạm mạng, nên nhà cung cấp chết
// lúc khởi động không chặn api; tệp thiếu hay sai thì api không khởi động, vì đó là lỗi của máy này.
func signInOptions(c config.Config) ([]auth.Option, error) {
	if !c.OIDC.Enabled() {
		return nil, nil
	}
	secret, err := c.OIDCSecret()
	if err != nil {
		return nil, err
	}
	var ca []byte
	if c.OIDC.CAFile != "" {
		if ca, err = os.ReadFile(c.OIDC.CAFile); err != nil {
			return nil, fmt.Errorf("oidc.ca_file: %w", err)
		}
	}
	provider, err := oidcclient.New(oidcclient.Config{
		Issuer: c.OIDC.Issuer, ClientID: c.OIDC.ClientID, ClientSecret: secret, RedirectURL: c.OIDC.RedirectURL,
		Scopes: c.OIDC.Scopes, GroupsClaim: c.OIDC.GroupsClaim, CA: ca,
	})
	if err != nil {
		return nil, fmt.Errorf("oidc: %w", err)
	}
	rules := make([]auth.RoleRule, len(c.OIDC.RoleMap))
	for i, r := range c.OIDC.RoleMap {
		rules[i] = auth.RoleRule{Group: r.Group, Role: r.Role}
	}
	return []auth.Option{auth.WithOIDC(provider, rules)}, nil
}
