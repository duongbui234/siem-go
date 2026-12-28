package app

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/prometheus/client_golang/prometheus"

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

// refreshReport đếm mỗi lần hỏi lại nhà cung cấp vào siem_oidc_refresh_total{result}, và ghi log những lần không ra ok:
// auth không có logger, mà sai client_secret chỉ lộ ra ở đây (phiên cũ vẫn chạy). Lỗi trả về là lỗi đăng ký số đo.
func refreshReport(reg prometheus.Registerer, log *slog.Logger) (auth.RefreshReport, error) {
	results := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "siem_oidc_refresh_total",
		Help: "Checks of signed-in users with the identity provider by result.",
	}, []string{"result"})
	if err := reg.Register(results); err != nil {
		return nil, fmt.Errorf("register refresh metric: %w", err)
	}
	// Ba nhãn có từ đầu, để luật cảnh báo trên Prometheus thấy số 0 chứ không thấy trống.
	for _, r := range []auth.RefreshResult{auth.RefreshOK, auth.RefreshRejected, auth.RefreshUnavailable} {
		results.WithLabelValues(string(r))
	}
	return func(ctx context.Context, result auth.RefreshResult, login string, err error) {
		results.WithLabelValues(string(result)).Inc()
		switch result {
		case auth.RefreshRejected:
			log.InfoContext(ctx, "the identity provider rejected a signed-in user; their sessions are closed",
				logging.KeyActor, login, logging.KeyError, err)
		case auth.RefreshUnavailable:
			log.WarnContext(ctx, "could not check a signed-in user with the identity provider; their sessions stay open",
				logging.KeyActor, login, logging.KeyError, err)
		case auth.RefreshOK:
		}
	}, nil
}
