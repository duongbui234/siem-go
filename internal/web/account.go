package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/localtime"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Trang "của tôi" (LLD 07 mục 3.5, 3.7): người đang đăng nhập là ai, các phiên đang mở, đổi mật khẩu, đóng phiên
// khác. Mọi việc đều trên tài khoản của phiên đang gọi; không form nào chở tên người hay mã phiên.

// meData là dữ liệu của trang "của tôi".
type meData struct {
	Role        string
	AllSources  bool
	Sources     []string
	Permissions []string
	Sessions    []sessionRow
	MinPassword int    // độ dài tối thiểu của mật khẩu mới, cho nhãn của ô nhập
	Others      bool   // có phiên khác để đóng
	Notice      string // kết quả việc vừa làm, hay vì sao không làm được
}

// sessionRow là một dòng của bảng phiên, mọi ô đã là chữ.
type sessionRow struct {
	Current                          bool
	From, Browser, Created, LastSeen string
}

// permissionNames là tên tiếng Việt của quyền, theo thứ tự in.
var permissionNames = []struct {
	perm auth.Permission
	name string
}{
	{auth.AlertsRead, "xem cảnh báo"},
	{auth.AlertsTriage, "nhận và đóng cảnh báo"},
	{auth.EventsSearch, "tìm sự kiện"},
	{auth.AuditRead, "đọc nhật ký kiểm toán"},
	{auth.SearchesCancelAny, "huỷ câu tìm của người khác"},
	{auth.RulesRead, "xem luật"},
	{auth.RulesDraft, "viết nháp và thử luật"},
	{auth.RulesPublish, "bật, tạm dừng và sửa luật đang chạy"},
	{auth.ExceptionsWrite, "tạo và tắt ngoại lệ của luật"},
}

// me là GET /me.
func (s *Site) me(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	var notice string
	switch q := r.URL.Query(); {
	case q.Has("changed"):
		notice = "Đã đổi mật khẩu. Mọi phiên khác đã đóng."
	case q.Has("closed"):
		notice = "Đã đóng các phiên khác."
	}
	s.mePage(w, r, who, http.StatusOK, notice)
}

// mePage đọc phiên của who rồi trả trang "của tôi" với mã status và câu notice. Dùng cả khi một form bị từ chối, để
// người dùng ở nguyên chỗ và thấy vì sao. Không đọc được phiên thì trang 503.
func (s *Site) mePage(w http.ResponseWriter, r *http.Request, who auth.Principal, status int, notice string) {
	ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
	defer cancel()
	sessions, err := s.auth.Sessions(ctx, s.token(r), who)
	if err != nil {
		s.failed(w, r, err)
		return
	}
	data := meData{
		Role: who.Role, AllSources: who.Scope.All(), Sources: who.Scope.Sources(), Notice: notice,
		MinPassword: auth.MinPasswordLen,
	}
	for _, p := range permissionNames {
		if who.Allows(p.perm) {
			data.Permissions = append(data.Permissions, p.name)
		}
	}
	zone := localtime.Zone(who.TimeZone)
	for _, x := range sessions {
		row := sessionRow{
			Current: x.Current, From: "không rõ", Browser: x.UserAgent,
			Created: localtime.Format(x.Created, zone), LastSeen: localtime.Format(x.LastSeen, zone),
		}
		if x.ClientIP.IsValid() {
			row.From = x.ClientIP.String()
		}
		if row.Browser == "" {
			row.Browser = "không rõ"
		}
		data.Others = data.Others || !x.Current
		data.Sessions = append(data.Sessions, row)
	}
	s.render(w, r, status, s.pages.me, view{Title: "Của tôi", Who: who, Data: data})
}

// changePassword là POST /me/password. Đổi xong thì nhận cookie của phiên mới rồi chuyển về /me, nên tải lại trang
// không gửi lại mật khẩu. Ô mật khẩu không bao giờ được điền lại.
func (s *Site) changePassword(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	const title = "Không đổi được mật khẩu"
	if !s.readForm(w, r, maxForm, title) {
		return
	}
	next := r.PostForm.Get("password")
	if next != r.PostForm.Get("again") {
		s.mePage(w, r, who, http.StatusUnprocessableEntity, "Hai lần gõ mật khẩu mới không giống nhau.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), loginTimeout)
	defer cancel()
	session, err := s.auth.ChangePassword(ctx, who, logging.Secret(r.PostForm.Get("current")), logging.Secret(next), origin(w, r))
	throttled, isThrottled := errors.AsType[*auth.ThrottledError](err)
	switch {
	case err == nil:
		s.setCookie(w, session.Token.Reveal(), int(auth.SessionLife.Seconds()))
		http.Redirect(w, r, "/me?changed=1", http.StatusSeeOther)
	case errors.Is(err, auth.ErrBadPassword):
		s.mePage(w, r, who, http.StatusUnprocessableEntity,
			fmt.Sprintf("Mật khẩu mới phải dài từ %d tới %d ký tự, có ít nhất %d ký tự khác nhau và không chứa tên đăng nhập.",
				auth.MinPasswordLen, auth.MaxPasswordLen, auth.MinDistinct))
	case errors.Is(err, auth.ErrDenied):
		s.mePage(w, r, who, http.StatusUnprocessableEntity,
			"Mật khẩu đang dùng không đúng, hoặc tài khoản đang phải chờ. Đợi một phút rồi thử lại.")
	case isThrottled:
		s.mePage(w, r, who, http.StatusTooManyRequests, throttledText(w, throttled.Wait))
	default:
		s.failed(w, r, err)
	}
}

// closeSessions là POST /me/sessions/close: đóng mọi phiên khác của mình.
func (s *Site) closeSessions(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
	defer cancel()
	if err := s.auth.CloseOtherSessions(ctx, s.token(r), who, origin(w, r)); err != nil {
		s.failed(w, r, err)
		return
	}
	http.Redirect(w, r, "/me?closed=1", http.StatusSeeOther)
}
