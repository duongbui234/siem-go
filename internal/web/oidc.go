package web

import (
	"context"
	"errors"
	"net/http"

	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Đăng nhập qua nhà cung cấp OIDC (LLD 10 mục 3.5): hai trang chỉ chuyển trình duyệt đi và nhận nó về. Mọi quyết định
// nằm ở auth; ở đây là cookie gắn lượt với trình duyệt, và câu nói cho người dùng khi không vào được. Câu đó không bao
// giờ nói lý do cụ thể của một lời từ chối: lý do nằm ở kiểm toán, cho quản trị.

// oidcStart là GET /login/oidc?next=: ghi cookie của lượt rồi chuyển tới nhà cung cấp.
func (s *Site) oidcStart(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
	next := safeNext(r.URL.Query().Get("next"))
	ctx, cancel := context.WithTimeout(r.Context(), loginTimeout)
	defer cancel()
	start, err := s.auth.StartOIDC(ctx, next, origin(w, r))
	if throttled, ok := errors.AsType[*auth.ThrottledError](err); ok {
		s.loginPage(w, r, http.StatusTooManyRequests, loginData{Next: next, Message: throttledText(w, throttled.Wait)})
		return
	}
	if err != nil {
		s.oidcFailed(w, r, next, err)
		return
	}
	s.writeCookie(w, s.flow, start.Browser.Reveal(), int(auth.FlowLifetime.Seconds()))
	http.Redirect(w, r, start.URL, http.StatusSeeOther) // địa chỉ của nhà cung cấp do cấu hình và discovery, không do người gọi
}

// oidcCallback là GET oidc.redirect_url: nhà cung cấp trả trình duyệt về đây với state và code. Đúng thì ghi cookie
// phiên và chuyển tới đường đã nhớ; người còn phải gõ mã hai lớp của siem-go thì được chuyển tới trang hỏi mã. Cookie
// của lượt bị bỏ dù kết quả ra sao, vì lượt chỉ dùng được một lần.
func (s *Site) oidcCallback(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
	q := r.URL.Query()
	back := auth.OIDCCallback{
		State: logging.Secret(q.Get("state")), Code: logging.Secret(q.Get("code")), Error: q.Get("error"),
	}
	if c, err := r.Cookie(s.flow); err == nil {
		back.Browser = logging.Secret(c.Value)
	}
	s.writeCookie(w, s.flow, "", -1)

	ctx, cancel := context.WithTimeout(r.Context(), loginTimeout)
	defer cancel()
	in, err := s.auth.FinishOIDC(ctx, back, origin(w, r))
	switch {
	case err != nil:
		s.oidcFailed(w, r, homePath, err)
	case in.Pending != "":
		s.setStep(w, in.Pending.Reveal(), int(auth.StepLifetime.Seconds()))
		http.Redirect(w, r, "/login/code", http.StatusSeeOther)
	default:
		s.setCookie(w, in.Session.Token.Reveal(), int(auth.SessionLife.Seconds()))
		http.Redirect(w, r, safeNext(in.Next), http.StatusSeeOther) //nolint:gosec // G710: next đã qua safeNext (TestOIDC_NextStaysInside_T49)
	}
}

// oidcFailed trả trang cho một lượt không vào được, và ghi nguyên nhân vào log khi người vận hành cần biết. next đi
// cùng trang đăng nhập để thử lại vẫn tới đúng chỗ.
func (s *Site) oidcFailed(w http.ResponseWriter, r *http.Request, next string, err error) {
	if r.Context().Err() != nil {
		return
	}
	logIt := func() {
		s.log.WarnContext(r.Context(), "sign-in through the identity provider failed",
			logging.KeyRequestID, w.Header().Get("X-Request-Id"), logging.KeyError, err)
	}
	page := func(status int, message string) {
		s.loginPage(w, r, status, loginData{Next: next, Message: message})
	}
	switch {
	case errors.Is(err, auth.ErrNoProvider):
		s.NotFound(w, r)
	case errors.Is(err, auth.ErrNoFlow):
		page(http.StatusBadRequest, "Lượt đăng nhập này đã hết hạn, đã dùng, hay bắt đầu ở trình duyệt khác. Bắt đầu lại.")
	case errors.Is(err, auth.ErrNoAccess):
		page(http.StatusForbidden, "Bạn không có quyền vào. Nhờ quản trị xem trang kiểm toán.")
	case errors.Is(err, auth.ErrTokenTime):
		logIt()
		page(http.StatusBadGateway, "Giờ của máy siem-go và của nhà cung cấp lệch nhau. Nhờ người vận hành kiểm đồng hồ (NTP).")
	case errors.Is(err, auth.ErrProviderRefused):
		logIt()
		page(http.StatusBadGateway, "Nhà cung cấp không cho đăng nhập, hay câu trả lời của nó không được nhận. Thử lại; nếu vẫn vậy thì báo người vận hành.")
	case errors.Is(err, auth.ErrProviderUnreachable):
		logIt()
		w.Header().Set("Retry-After", retryAfter)
		page(http.StatusServiceUnavailable, "Không tới được nhà cung cấp đăng nhập. Thử lại sau, hay vào bằng tài khoản khẩn cấp.")
	default:
		s.failed(w, r, err)
	}
}
