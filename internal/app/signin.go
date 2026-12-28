package app

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/auth/oidcclient"
	"github.com/duongbui234/siem-go/internal/platform/config"
	"github.com/duongbui234/siem-go/internal/platform/logging"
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

// noEmergencyWarning là câu api ghi lúc khởi động khi đăng nhập qua nhà cung cấp đang bật mà không có tài khoản khẩn
// cấp nào đang bật.
const noEmergencyWarning = "sign-in through the identity provider is on and there is no enabled emergency account: " +
	"nobody can sign in while the provider is down; create one with siemctl user create -emergency <name>"

// warnNoEmergency nhắc ngay lúc api khởi động (LLD 10 mục 3.6): người vừa bật OIDC là người đang nhìn log, và đây là
// lúc còn sửa được. jobs mở sự cố gấp cho cùng chuyện đó, để nó không chỉ nằm trong log.
//
// Không hỏi được PostgreSQL thì cũng chỉ ghi log: một lời nhắc không được chặn api khởi động. Chặn tối đa 5 giây.
func warnNoEmergency(ctx context.Context, users *auth.Store, log *slog.Logger) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	switch has, err := users.HasEmergency(ctx); {
	case err != nil:
		log.WarnContext(ctx, "could not check for an emergency account", logging.KeyError, err)
	case !has:
		log.WarnContext(ctx, noEmergencyWarning)
	}
}
