package web

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/localtime"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
)

// Trang quản trị người, vai trò và khoá API (LLD 09 mục 3.10). Trang chỉ dựng và đọc form; mọi luật (không cấp thứ mình
// không có, quản trị cuối, mật khẩu đầu) nằm ở auth.Directory, nên không form nào đi vòng được.

// People là việc trên người, vai trò và khoá mà trang cần. *auth.Directory cài nó; bài thử của trang dùng bản giả.
type People interface {
	Users(ctx context.Context) ([]auth.User, error)
	Roles(ctx context.Context) ([]auth.Role, error)
	// Keys trả khoá của owner, hay của mọi người khi owner rỗng.
	Keys(ctx context.Context, owner string) ([]auth.APIKey, error)
	// CreateUser trả mật khẩu đầu tiên; mật khẩu khác rỗng kèm lỗi là không biết đã tạo chưa.
	CreateUser(ctx context.Context, by auth.Principal, from auth.Origin, login, role string) (logging.Secret, error)
	SetRole(ctx context.Context, by auth.Principal, from auth.Origin, login, role string) error
	SetDisabled(ctx context.Context, by auth.Principal, from auth.Origin, login string, disabled bool) error
	CreateRole(ctx context.Context, by auth.Principal, from auth.Origin, id, like string, sources []string) error
	UpdateRole(ctx context.Context, by auth.Principal, from auth.Origin, id string, c auth.RoleChange) error
	// CreateKey trả khoá; khoá khác rỗng kèm lỗi là không biết đã tạo chưa.
	CreateKey(ctx context.Context, by auth.Principal, from auth.Origin, name string, perms []auth.Permission, lifetime time.Duration) (logging.Secret, auth.APIKey, error)
	RevokeKey(ctx context.Context, by auth.Principal, from auth.Origin, owner, name string) error
}

// Các giá trị của ô "phạm vi nguồn" trong form vai trò. Phải chọn một: để trống mà hiểu là "mọi nguồn" thì quên đánh
// dấu là cho thấy hết.
const (
	scopeAll  = "all"
	scopeSome = "some"
	scopeKeep = "" // chỉ ở form sửa: giữ nguyên
)

// adminData là dữ liệu của trang quản trị.
type adminData struct {
	Notice  string
	Users   []userRow
	Roles   []roleRow
	Grant   []string // vai trò người xem cho được, cho ô chọn
	Keys    []keyRow
	Sources []string // tên nguồn để đánh dấu khi tạo, sửa vai trò
}

// userRow là một dòng người, mọi ô đã là chữ.
type userRow struct {
	Login, Role, Status, Created string
	Disabled                     bool
	Emergency                    bool // tài khoản khẩn cấp: gắn nhãn, không có form đổi vai trò
}

// roleRow là một dòng vai trò.
type roleRow struct {
	ID, Permissions, Sources string
	Builtin                  bool
}

// keyRow là một dòng khoá API.
type keyRow struct {
	Owner, Name, Permissions, Status, Expires, LastUsed string
	Active                                              bool // còn thu hồi được
}

// admin là GET /admin.
func (s *Site) admin(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	var notice string
	switch r.URL.Query().Get("done") {
	case "role":
		notice = "Đã đổi vai trò. Người đó thấy thay đổi ở yêu cầu kế tiếp."
	case "disabled":
		notice = "Đã khoá. Mọi phiên và khoá API của người đó thôi dùng được."
	case "enabled":
		notice = "Đã mở lại."
	case "newrole":
		notice = "Đã tạo vai trò."
	case "updatedrole":
		notice = "Đã sửa vai trò. Mọi người đang mang nó thấy thay đổi ở yêu cầu kế tiếp."
	case "revoked":
		notice = "Đã thu hồi khoá. Script dùng khoá đó bị từ chối từ giờ."
	}
	s.adminPage(w, r, who, http.StatusOK, notice)
}

// adminPage đọc người, vai trò, khoá rồi trả trang quản trị với mã status và câu notice. Dùng cả khi một form bị từ
// chối, để quản trị ở nguyên chỗ và thấy vì sao.
func (s *Site) adminPage(w http.ResponseWriter, r *http.Request, who auth.Principal, status int, notice string) {
	ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
	defer cancel()
	users, err := s.people.Users(ctx)
	if err != nil {
		s.failed(w, r, err)
		return
	}
	roles, err := s.people.Roles(ctx)
	if err != nil {
		s.failed(w, r, err)
		return
	}
	keys, err := s.people.Keys(ctx, "")
	if err != nil {
		s.failed(w, r, err)
		return
	}
	zone, now := localtime.Zone(who.TimeZone), time.Now()
	data := adminData{Notice: notice, Keys: keyRows(keys, zone, now)}
	for _, u := range users {
		data.Users = append(data.Users, userRow{
			Login: u.Login, Role: u.Role, Disabled: u.Disabled, Emergency: u.Emergency, Status: userStatus(u, zone, now),
			Created: localtime.Format(u.CreatedAt, zone),
		})
	}
	for _, role := range roles {
		row := roleRow{ID: role.ID, Builtin: role.Builtin, Permissions: permissionText(role.Allows)}
		switch sources := role.Scope.Sources(); {
		case role.Scope.All():
			row.Sources = "mọi nguồn"
		case len(sources) == 0:
			row.Sources = "không nguồn nào"
		default:
			row.Sources = strings.Join(sources, ", ")
		}
		data.Roles = append(data.Roles, row)
		if who.CanGrant(role) {
			data.Grant = append(data.Grant, role.ID)
		}
	}
	// Danh sách nguồn chỉ để đánh dấu; không đọc được thì form vẫn còn lựa chọn "mọi nguồn".
	sources, err := s.sources.List(r.Context(), actor(w, r, who))
	if err != nil {
		s.log.WarnContext(r.Context(), "list sources for the role form failed", logging.KeyRequestID, w.Header().Get("X-Request-Id"),
			logging.KeyError, err)
	}
	for _, src := range sources {
		data.Sources = append(data.Sources, src.ID)
	}
	s.render(w, r, status, s.pages.admin, view{Title: "Quản trị", Who: who, Data: data})
}

// userStatus nói một người đang dùng được hay không, và nếu còn mật khẩu đầu thì hạn của nó.
func userStatus(u auth.User, zone *time.Location, now time.Time) string {
	switch {
	case u.Disabled:
		return "bị khoá"
	case !u.MustChangePassword:
		return "đang dùng"
	case !u.PasswordExpiresAt.IsZero() && !u.PasswordExpiresAt.After(now):
		// Trang không đặt lại mật khẩu của ai; siemctl thì đặt được (LLD 09 mục 3.10).
		return "mật khẩu đầu đã hết hạn: đặt lại bằng siemctl user password"
	}
	return "chờ đổi mật khẩu đầu, hạn " + localtime.Format(u.PasswordExpiresAt, zone)
}

// permissionText viết tên tiếng Việt của những quyền mà has cho là có.
func permissionText(has func(auth.Permission) bool) string {
	var names []string
	for _, p := range permissionNames {
		if has(p.perm) {
			names = append(names, p.name)
		}
	}
	if names == nil {
		return "không việc gì"
	}
	return strings.Join(names, ", ")
}

// keyRows đổi khoá thành dòng bảng, tính trạng thái tại lúc now: thu hồi thắng hết hạn.
func keyRows(keys []auth.APIKey, zone *time.Location, now time.Time) []keyRow {
	rows := make([]keyRow, 0, len(keys))
	for _, k := range keys {
		perms := permissionText(func(p auth.Permission) bool { return slices.Contains(k.Permissions, p) })
		row := keyRow{
			Owner: k.Owner, Name: k.Name, Permissions: perms, Status: "đang dùng", Active: true,
			Expires: localtime.Format(k.ExpiresAt, zone), LastUsed: "chưa dùng",
		}
		switch {
		case !k.RevokedAt.IsZero():
			row.Status, row.Active = "đã thu hồi", false
		case !k.ExpiresAt.After(now):
			row.Status, row.Active = "hết hạn", false
		}
		if !k.LastUsedAt.IsZero() {
			row.LastUsed = localtime.Format(k.LastUsedAt, zone)
		}
		rows = append(rows, row)
	}
	return rows
}

// createUser là POST /admin/users. Thành công trả 200 kèm mật khẩu đầu, không chuyển hướng: mật khẩu chỉ nằm trong một
// phản hồi. Gửi lại form thì tên đã có, ra 409, không cấp mật khẩu nào.
func (s *Site) createUser(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	if !s.readForm(w, r, maxForm, "Không thêm được người") {
		return
	}
	login := auth.NormaliseLogin(r.PostForm.Get("login"))
	ctx, cancel := context.WithTimeout(r.Context(), loginTimeout)
	defer cancel()
	password, err := s.people.CreateUser(ctx, who, origin(w, r), login, r.PostForm.Get("role"))
	if password == "" {
		s.peopleFailed(w, r, who, err)
		return
	}
	data := secretData{
		Intro: "Đưa mật khẩu này cho " + login + ". Họ phải đổi nó ở lần đăng nhập đầu, trong 72 giờ; đổi xong thì bạn không còn đăng nhập thay được.",
		Kind:  "mật khẩu", Secret: password.Reveal(), Back: "/admin", BackText: "Về trang quản trị",
	}
	status := http.StatusOK
	if err != nil {
		status = http.StatusServiceUnavailable
		data.Warning = "Không chắc người này đã được tạo. Chép mật khẩu, rồi mở trang quản trị: thấy " + login +
			" trong danh sách thì mật khẩu dùng được, không thấy thì tạo lại."
	}
	s.secretPage(w, r, who, status, "Mật khẩu đầu tiên của "+login, data)
}

// setRole là POST /admin/users/{login}/role.
func (s *Site) setRole(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	s.adminChange(w, r, who, "role", func(ctx context.Context) error {
		return s.people.SetRole(ctx, who, origin(w, r), r.PathValue("login"), r.PostForm.Get("role"))
	})
}

// disableUser là POST /admin/users/{login}/disable.
func (s *Site) disableUser(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	s.adminChange(w, r, who, "disabled", func(ctx context.Context) error {
		return s.people.SetDisabled(ctx, who, origin(w, r), r.PathValue("login"), true)
	})
}

// enableUser là POST /admin/users/{login}/enable.
func (s *Site) enableUser(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	s.adminChange(w, r, who, "enabled", func(ctx context.Context) error {
		return s.people.SetDisabled(ctx, who, origin(w, r), r.PathValue("login"), false)
	})
}

// createRole là POST /admin/roles.
func (s *Site) createRole(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	s.adminChange(w, r, who, "newrole", func(ctx context.Context) error {
		change, err := roleForm(r)
		if err != nil {
			return err
		}
		if !change.AllSources && change.Sources == nil {
			return errNoScope
		}
		return s.people.CreateRole(ctx, who, origin(w, r), strings.TrimSpace(r.PostForm.Get("id")), change.Like, change.Sources)
	})
}

// updateRole là POST /admin/roles/{id}. Ô để "giữ nguyên" thì phần đó không đổi.
func (s *Site) updateRole(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	s.adminChange(w, r, who, "updatedrole", func(ctx context.Context) error {
		change, err := roleForm(r)
		if err != nil {
			return err
		}
		return s.people.UpdateRole(ctx, who, origin(w, r), r.PathValue("id"), change)
	})
}

// revokeKey là POST /admin/keys/{owner}/{name}/revoke: thu hồi khoá của bất kỳ ai.
func (s *Site) revokeKey(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	s.adminChange(w, r, who, "revoked", func(ctx context.Context) error {
		return s.people.RevokeKey(ctx, who, origin(w, r), r.PathValue("owner"), r.PathValue("name"))
	})
}

// adminChange đọc form, chạy change với hạn queryTimeout, rồi chuyển về /admin?done=<done>, nên tải lại trang không gửi
// lại việc vừa làm. Lỗi thì ở lại trang quản trị kèm câu nói vì sao.
func (s *Site) adminChange(w http.ResponseWriter, r *http.Request, who auth.Principal, done string, change func(context.Context) error) {
	if !s.readForm(w, r, maxForm, "Không làm được") {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
	defer cancel()
	if err := change(ctx); err != nil {
		s.peopleFailed(w, r, who, err)
		return
	}
	http.Redirect(w, r, "/admin?done="+done, http.StatusSeeOther)
}

// errNoScope là form vai trò mới chưa chọn phạm vi nguồn.
var errNoScope = errors.New("choose the sources of the role")

// roleForm đọc phần chung của form tạo và sửa vai trò: ô "giống vai trò", và phạm vi nguồn.
func roleForm(r *http.Request) (auth.RoleChange, error) {
	c := auth.RoleChange{Like: r.PostForm.Get("like")}
	switch r.PostForm.Get("scope") {
	case scopeAll:
		c.AllSources = true
	case scopeSome:
		c.Sources = append([]string{}, r.PostForm["source"]...)
	case scopeKeep:
	default:
		return auth.RoleChange{}, errNoScope
	}
	return c, nil
}

// peopleFailed trả lời một việc trên người, vai trò hay khoá bị từ chối: ở lại trang quản trị với mã HTTP đúng loại và
// câu nói được cho người dùng. Lỗi lạ là PostgreSQL, thành 503.
func (s *Site) peopleFailed(w http.ResponseWriter, r *http.Request, who auth.Principal, err error) {
	status, notice, ok := peopleProblem(err)
	if !ok {
		s.failed(w, r, err)
		return
	}
	s.adminPage(w, r, who, status, "Chưa làm: "+notice)
}

// peopleProblem đổi lỗi của auth thành mã HTTP và câu tiếng Việt; ok false là lỗi không phải do người dùng.
func peopleProblem(err error) (status int, notice string, ok bool) {
	for _, p := range []struct {
		err    error
		status int
		notice string
	}{
		{auth.ErrCannotGrant, http.StatusForbidden, "bạn không cho được, cũng không lấy được, quyền hay nguồn mà chính bạn không có."},
		{auth.ErrNotGranted, http.StatusForbidden, "khoá không được có quyền mà bạn không có, và cần ít nhất một quyền."},
		{auth.ErrLastAdmin, http.StatusConflict, "đây là quản trị viên cuối cùng còn dùng được. Cho người khác làm quản trị trước."},
		{auth.ErrExists, http.StatusConflict, "tên đó đã có. Nếu bạn vừa gửi form này rồi thì việc đã làm xong ở lần trước."},
		{auth.ErrNotFound, http.StatusNotFound, "không có người hay khoá đó."},
		{auth.ErrUnknownRole, http.StatusUnprocessableEntity, "không có vai trò đó; vai trò mới giống viewer hoặc analyst."},
		{auth.ErrBuiltinRole, http.StatusConflict, "vai trò dựng sẵn không sửa được."},
		{auth.ErrEmergency, http.StatusConflict, "tài khoản khẩn cấp luôn là quản trị, luôn có mã hai lớp và không có khoá API."},
		{auth.ErrBadName, http.StatusUnprocessableEntity, "tên gồm a-z, 0-9 và dấu . _ -, bắt đầu bằng chữ cái; tên người và khoá 2 tới 64 ký tự, tên vai trò 2 tới 32."},
		{auth.ErrUnknownSource, http.StatusUnprocessableEntity, "có nguồn không tồn tại."},
		{auth.ErrTooManySources, http.StatusUnprocessableEntity, "quá nhiều nguồn cho một vai trò."},
		{auth.ErrBadLifetime, http.StatusUnprocessableEntity, "khoá sống từ 1 tới 365 ngày."},
		{errNoScope, http.StatusUnprocessableEntity, "chọn mọi nguồn, hoặc chỉ các nguồn đánh dấu."},
		{pgdb.ErrCommitUnknown, http.StatusServiceUnavailable, "không biết đã ghi hay chưa. Xem danh sách bên dưới trước khi làm lại."},
	} {
		if errors.Is(err, p.err) {
			return p.status, p.notice, true
		}
	}
	return 0, "", false
}

// secretData là trang hiện một bí mật đúng một lần: mật khẩu đầu tiên hay khoá API.
type secretData struct {
	Intro, Kind, Secret, Warning, Back, BackText string
}

// secretPage trả trang hiện bí mật. Phản hồi mang Cache-Control no-store như mọi trang của api, nên trình duyệt không
// giữ lại.
func (s *Site) secretPage(w http.ResponseWriter, r *http.Request, who auth.Principal, status int, title string, data secretData) {
	s.render(w, r, status, s.pages.secret, view{Title: title, Who: who, Data: data})
}

// Trần của form khoá API.
const (
	defaultKeyDays = 90
	maxKeyDays     = 365
)

// keyDays đọc số ngày sống của khoá; không phải số trong 1..365 thì trả false.
func keyDays(s string) (time.Duration, bool) {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < 1 || n > maxKeyDays {
		return 0, false
	}
	return time.Duration(n) * 24 * time.Hour, true
}
