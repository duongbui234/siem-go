package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/localtime"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Trang "của tôi" (LLD 07 mục 3.5, 3.7; LLD 09 mục 3.10): người đang đăng nhập là ai, các phiên đang mở, đổi mật khẩu,
// đóng phiên khác, mã hai lớp (LLD 10 mục 3.1), khoá API của mình. Mọi việc đều trên tài khoản của phiên đang gọi;
// không form nào chở tên người hay mã phiên. Người còn mật khẩu đầu tiên chỉ thấy form đổi mật khẩu; người còn phải
// đăng ký mã thì thấy thêm lối tới trang đăng ký.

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
	MustChange  bool   // còn mật khẩu đầu tiên: chỉ hiện form đổi
	MustEnroll  bool   // vai trò đòi mã hai lớp mà chưa có: chỉ hiện lối đăng ký và form đổi
	HasTOTP     bool   // đã bật mã hai lớp: hiện form gỡ thay vì lối đăng ký
	NoPassword  bool   // vào qua nhà cung cấp: không có form đổi mật khẩu, gỡ mã không hỏi mật khẩu
	// Khoá API của chính mình; CanKeys false thì không có phần này.
	CanKeys  bool
	Keys     []keyRow
	KeyPerms []permChoice
	KeyDays  int
}

// permChoice là một ô đánh dấu quyền của form tạo khoá.
type permChoice struct {
	Value auth.Permission
	Name  string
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
	{auth.SourcesRead, "xem nguồn"},
	{auth.SourcesWrite, "thêm nguồn và cấp token"},
	{auth.HealthRead, "xem sức khoẻ"},
	{auth.APIKeysOwn, "tạo khoá API của mình"},
	{auth.UsersWrite, "quản người, vai trò và khoá"},
	{auth.NotifyWrite, "khai kênh thông báo và xem tin đã gửi"},
}

// me là GET /me.
func (s *Site) me(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	var notice string
	switch q := r.URL.Query(); {
	case q.Has("changed"):
		notice = "Đã đổi mật khẩu. Mọi phiên khác đã đóng."
	case q.Has("closed"):
		notice = "Đã đóng các phiên khác."
	case q.Has("revoked"):
		notice = "Đã thu hồi khoá. Script dùng khoá đó bị từ chối từ giờ."
	case q.Has("mfa"):
		notice = "Đã gỡ mã hai lớp. Mọi phiên khác đã đóng, mã khôi phục cũ không còn dùng được."
	}
	s.mePage(w, r, who, http.StatusOK, notice)
}

// mePage đọc phiên của who rồi trả trang "của tôi" với mã status và câu notice. Dùng cả khi một form bị từ chối, để
// người dùng ở nguyên chỗ và thấy vì sao. Không đọc được phiên thì trang 503.
func (s *Site) mePage(w http.ResponseWriter, r *http.Request, who auth.Principal, status int, notice string) {
	data := meData{
		Role: who.Role, AllSources: who.Scope.All(), Sources: who.Scope.Sources(), Notice: notice,
		MinPassword: auth.MinPasswordLen, MustChange: who.MustChangePassword, MustEnroll: who.MustEnroll, HasTOTP: who.HasTOTP,
		NoPassword: who.NoPassword,
	}
	switch {
	case who.MustChangePassword:
		s.render(w, r, status, s.pages.me, view{Title: "Đổi mật khẩu đầu tiên", Who: who, Data: data})
		return
	case who.MustEnroll:
		s.render(w, r, status, s.pages.me, view{Title: "Thiết lập tài khoản", Who: who, Data: data})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
	defer cancel()
	sessions, err := s.auth.Sessions(ctx, s.token(r), who)
	if err != nil {
		s.failed(w, r, err)
		return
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
	if who.Allows(auth.APIKeysOwn) {
		keys, err := s.people.Keys(ctx, who.Actor)
		if err != nil {
			s.failed(w, r, err)
			return
		}
		data.CanKeys, data.KeyDays, data.Keys = true, defaultKeyDays, keyRows(keys, zone, time.Now())
		// Khoá chỉ vào REST, nên ba quyền chỉ dùng được trên trang thì không mời chọn.
		for _, p := range permissionNames {
			if who.Allows(p.perm) && p.perm != auth.APIKeysOwn && p.perm != auth.UsersWrite && p.perm != auth.NotifyWrite {
				data.KeyPerms = append(data.KeyPerms, permChoice{Value: p.perm, Name: p.name})
			}
		}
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
	case errors.Is(err, auth.ErrCannotGrant):
		// Không có mật khẩu để đổi (vào qua nhà cung cấp): trang của tôi nói điều đó.
		http.Redirect(w, r, "/me", http.StatusSeeOther)
	case errors.Is(err, auth.ErrSamePassword):
		s.mePage(w, r, who, http.StatusUnprocessableEntity, "Mật khẩu mới phải khác mật khẩu đang dùng.")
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

// createKey là POST /me/keys. Thành công trả 200 kèm khoá, không chuyển hướng: khoá chỉ nằm trong một phản hồi. Gửi lại
// form thì tên khoá đã có, ra 409, không tạo khoá nào.
func (s *Site) createKey(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	if !s.readForm(w, r, maxForm, "Không tạo được khoá") {
		return
	}
	lifetime, ok := keyDays(r.PostForm.Get("days"))
	if !ok {
		s.mePage(w, r, who, http.StatusUnprocessableEntity, "Chưa tạo khoá: khoá sống từ 1 tới 365 ngày.")
		return
	}
	var perms []auth.Permission
	for _, p := range r.PostForm["perm"] {
		perms = append(perms, auth.Permission(p))
	}
	name := strings.TrimSpace(r.PostForm.Get("name"))
	ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
	defer cancel()
	token, _, err := s.people.CreateKey(ctx, who, origin(w, r), name, perms, lifetime)
	if token == "" {
		if status, notice, ok := peopleProblem(err); ok {
			s.mePage(w, r, who, status, "Chưa tạo khoá: "+notice)
			return
		}
		s.failed(w, r, err)
		return
	}
	data := secretData{
		Intro: "Gửi nó trong header Authorization: Bearer … khi gọi REST. Khoá có đúng những quyền bạn vừa chọn, và không hơn quyền của bạn lúc nó được dùng.",
		Kind:  "khoá", Secret: token.Reveal(), Back: "/me", BackText: "Về trang của tôi",
	}
	status := http.StatusOK
	if err != nil {
		status = http.StatusServiceUnavailable
		data.Warning = "Không chắc khoá đã được tạo. Chép nó, rồi mở trang của tôi: thấy khoá " + name +
			" trong danh sách thì dùng được, không thấy thì tạo lại."
	}
	s.secretPage(w, r, who, status, "Khoá API mới: "+name, data)
}

// revokeOwnKey là POST /me/keys/{name}/revoke: thu hồi khoá của chính mình.
func (s *Site) revokeOwnKey(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
	defer cancel()
	if err := s.people.RevokeKey(ctx, who, origin(w, r), who.Actor, r.PathValue("name")); err != nil {
		if status, notice, ok := peopleProblem(err); ok {
			s.mePage(w, r, who, status, "Chưa thu hồi: "+notice)
			return
		}
		s.failed(w, r, err)
		return
	}
	http.Redirect(w, r, "/me?revoked=1", http.StatusSeeOther)
}
