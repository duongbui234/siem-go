package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Các trang của ticket đăng nhập: /login, /logout, /me, và những trang từ chối.

// loginData là dữ liệu của trang đăng nhập.
type loginData struct {
	Next    string // đường sẽ tới sau khi đăng nhập, đã qua safeNext
	Login   string // tên vừa gõ, để không phải gõ lại
	Message string // vì sao đang ở trang này; rỗng khi mới mở
}

// home là GET /: chuyển tới trang đầu.
func (s *Site) home(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
	http.Redirect(w, r, homePath, http.StatusSeeOther)
}

// loginForm là GET /login. Không chạm PostgreSQL.
func (s *Site) loginForm(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
	q := r.URL.Query()
	data := loginData{Next: safeNext(q.Get("next"))}
	if q.Has("expired") {
		data.Message = "Phiên đã hết. Thao tác vừa rồi chưa được ghi."
	}
	s.render(w, r, http.StatusOK, s.pages.login, view{Title: "Đăng nhập", Data: data})
}

// login là POST /login: đúng thì ghi cookie phiên và chuyển tới next, sai thì hiện lại form. Mỗi lần kiểm đếm một
// lần vào siem_login_total theo kết quả.
func (s *Site) login(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
	r.Body = http.MaxBytesReader(w, r.Body, maxForm)
	if err := r.ParseForm(); err != nil {
		status, message := http.StatusBadRequest, "Không đọc được form."
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			status, message = http.StatusRequestEntityTooLarge, "Form quá lớn."
		}
		s.message(w, r, status, "Không đăng nhập được", message)
		return
	}
	// PostForm chứ không Form: mật khẩu không bao giờ được nhận từ địa chỉ, vốn nằm lại trong lịch sử trình duyệt.
	name, next := r.PostForm.Get("login"), safeNext(r.PostForm.Get("next"))

	ctx, cancel := context.WithTimeout(r.Context(), loginTimeout)
	defer cancel()
	session, err := s.auth.Login(ctx, name, logging.Secret(r.PostForm.Get("password")), origin(w, r))
	form := loginData{Next: next, Login: name}
	throttled, isThrottled := errors.AsType[*auth.ThrottledError](err)
	switch {
	case err == nil:
		s.logins.WithLabelValues("ok").Inc()
		s.setCookie(w, session.Token.Reveal(), int(auth.SessionLife.Seconds()))
		http.Redirect(w, r, next, http.StatusSeeOther) //nolint:gosec // G710: next đã qua safeNext (TestLogin_NextStaysInside_T49)
	case errors.Is(err, auth.ErrDenied):
		s.logins.WithLabelValues("denied").Inc()
		form.Message = "Sai tên hoặc mật khẩu, hoặc tài khoản đang phải chờ. Đợi một phút rồi thử lại."
		s.render(w, r, http.StatusUnauthorized, s.pages.login, view{Title: "Đăng nhập", Data: form})
	case isThrottled:
		s.logins.WithLabelValues("throttled").Inc()
		wait := int((throttled.Wait + time.Second - 1) / time.Second) // làm tròn lên
		w.Header().Set("Retry-After", strconv.Itoa(wait))
		form.Message = fmt.Sprintf("Có quá nhiều lần đăng nhập hỏng từ máy này. Đợi %d giây rồi thử lại.", wait)
		s.render(w, r, http.StatusTooManyRequests, s.pages.login, view{Title: "Đăng nhập", Data: form})
	default:
		result := "error"
		if errors.Is(err, auth.ErrBusy) {
			result = "busy"
		}
		s.logins.WithLabelValues(result).Inc()
		s.failed(w, r, err)
	}
}

// logout là POST /logout: xoá phiên, bỏ cookie, về trang đăng nhập.
func (s *Site) logout(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
	defer cancel()
	if err := s.auth.Logout(ctx, s.token(r), who, origin(w, r)); err != nil {
		s.failed(w, r, err)
		return
	}
	s.setCookie(w, "", -1)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// meData là dữ liệu của trang "của tôi".
type meData struct {
	Role        string
	AllSources  bool
	Sources     []string
	Permissions []string
}

// permissionNames là tên tiếng Việt của quyền, theo thứ tự in.
var permissionNames = []struct {
	perm auth.Permission
	name string
}{
	{auth.AlertsRead, "xem cảnh báo"},
	{auth.AlertsTriage, "nhận và đóng cảnh báo"},
}

// me là GET /me: người đang đăng nhập là ai, làm được gì, xem được nguồn nào.
func (s *Site) me(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	data := meData{Role: who.Role, AllSources: who.Scope.All(), Sources: who.Scope.Sources()}
	for _, p := range permissionNames {
		if who.Allows(p.perm) {
			data.Permissions = append(data.Permissions, p.name)
		}
	}
	s.render(w, r, http.StatusOK, s.pages.me, view{Title: "Của tôi", User: who.Actor, Data: data})
}

// failed trả trang 503 cho một lỗi của auth, và ghi nguyên nhân. Người dùng đã bỏ đi thì không làm gì. Lỗi của auth
// có thể mang tên một người có thật, không bao giờ mang mật khẩu hay token.
func (s *Site) failed(w http.ResponseWriter, r *http.Request, err error) {
	if r.Context().Err() != nil {
		return
	}
	s.log.WarnContext(r.Context(), "web request failed", logging.KeyRequestID, w.Header().Get("X-Request-Id"),
		logging.KeyError, err)
	w.Header().Set("Retry-After", retryAfter)
	s.message(w, r, http.StatusServiceUnavailable, "Chưa làm được", unavailable(err))
}

// Refuse cài api.Web. Không hỏi được là ai thì 503 và giữ nguyên cookie: trả về trang đăng nhập là bắt người ta đăng
// nhập lại mỗi lần PostgreSQL chớp. Chưa đăng nhập thì về trang đăng nhập; thiếu quyền thì 403.
func (s *Site) Refuse(w http.ResponseWriter, r *http.Request, who auth.Principal, err error) {
	switch {
	case err != nil:
		w.Header().Set("Retry-After", retryAfter)
		s.message(w, r, http.StatusServiceUnavailable, "Chưa làm được", unavailable(err))
	case !who.Known():
		s.toLogin(w, r)
	default:
		s.render(w, r, http.StatusForbidden, s.pages.message,
			view{Title: "Không được phép", User: who.Actor, Data: "Vai trò của bạn không được làm việc này."})
	}
}

// toLogin chuyển tới trang đăng nhập. Yêu cầu đọc thì đăng nhập xong quay lại đúng chỗ. Yêu cầu đổi thì không: thao
// tác đó chưa được làm, và người dùng cần biết.
func (s *Site) toLogin(w http.ResponseWriter, r *http.Request) {
	target := "/login"
	switch {
	case r.Method != http.MethodGet && r.Method != http.MethodHead:
		target += "?expired=1"
	case r.URL.Path != "/":
		target += "?" + url.Values{"next": {r.URL.RequestURI()}}.Encode()
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

// NotFound cài api.Web.
func (s *Site) NotFound(w http.ResponseWriter, r *http.Request) {
	s.message(w, r, http.StatusNotFound, "Không có", "Không có trang này.")
}

// MethodNotAllowed cài api.Web.
func (s *Site) MethodNotAllowed(w http.ResponseWriter, r *http.Request, allow string) {
	w.Header().Set("Allow", allow)
	s.message(w, r, http.StatusMethodNotAllowed, "Không làm được", "Trang này không nhận kiểu yêu cầu đó.")
}

// message trả một trang chỉ có một câu.
func (s *Site) message(w http.ResponseWriter, r *http.Request, status int, title, text string) {
	s.render(w, r, status, s.pages.message, view{Title: title, Data: text})
}
