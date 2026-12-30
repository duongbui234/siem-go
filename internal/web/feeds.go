package web

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/localtime"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Trang danh sách tải (LLD 12 mục 3.11.2, ADR-0056): bật, tắt một danh sách IP xấu khai sẵn, đọc điều khoản và lời ghi
// công, xem bản đang dùng. web không import gói lookup hay detect: phần làm thật nằm ở app, sau interface Feeds.

// Feeds là các danh sách tải mà trang cần. app cài nó; bài thử của trang dùng bản giả.
type Feeds interface {
	// List trả mọi danh sách đi kèm, theo tên.
	List(ctx context.Context) ([]Feed, error)
	// Enable bật danh sách, ghi by là người nhận điều khoản; alert thì chuyển các luật đang "chỉ ghi nhận" dùng danh
	// sách sang cảnh báo. Enable, Disable, SetKey ghi kiểm toán cùng giao dịch. Lỗi: ErrNoFeed, hay lỗi của PostgreSQL.
	Enable(ctx context.Context, by auth.Principal, from auth.Origin, name string, alert bool) error
	Disable(ctx context.Context, by auth.Principal, from auth.Origin, name string) error
	// SetKey cất khoá của nguồn. Lỗi thêm: ErrFeedKey (sai dạng hay danh sách không đòi khoá), ErrNoInstallKey.
	SetKey(ctx context.Context, by auth.Principal, from auth.Origin, name string, key logging.Secret) error
}

// Tên việc trên danh sách tải trong kiểm toán, dùng cho dòng "denied" của bảng đường. Cùng chữ với lookup.Action*; app có
// bài thử so hai bên.
const (
	ActionFeedEnable  = "feed.enable"
	ActionFeedDisable = "feed.disable"
	ActionFeedKey     = "feed.key"
)

// Lỗi mà Feeds trả cho việc người dùng làm sai.
var (
	ErrNoFeed       = errors.New("no such download list")
	ErrFeedKey      = errors.New("the key cannot be used for this list")
	ErrNoInstallKey = errors.New("this install has no install key")
)

// Feed là một danh sách tải như trang hiện.
type Feed struct {
	Name, Title, Table           string
	Terms, TermsURL, Attribution string
	NeedsKey, HasKey, Enabled    bool
	TermsChanged                 bool // điều khoản đã đổi từ lúc người bật nhận chúng
	AcceptedBy                   string
	AcceptedAt                   time.Time
	ReceivedAt, Stated           time.Time // zero khi chưa nhận bản nào
	Copyright                    string    // dòng bản quyền của tệp
	Ranges                       int
	Problem                      string // vì sao lần tải gần nhất hỏng, bằng tiếng Việt; rỗng là không hỏng
}

// feedsData là dữ liệu của trang danh sách tải.
type feedsData struct {
	Notice     string
	CanPublish bool
	Feeds      []feedRow
}

// feedRow là một danh sách đã viết thành chữ.
type feedRow struct {
	Feed
	State, Copy, Accepted string
}

// feedNotices là câu báo sau mỗi việc, theo ?done=.
var feedNotices = map[string]string{
	"enabled":  "Đã bật danh sách. jobs tải nó trong vòng một phút; luật do Git quản vẫn giữ nguyên chế độ.",
	"disabled": "Đã tắt danh sách. Dải của nó rời bảng trong vòng một phút; luật đã chuyển sang cảnh báo giữ nguyên.",
	"keyed":    "Đã cất khoá. jobs thử nó ở lượt kế.",
}

// feedsPage là GET /feeds.
func (s *Site) feedsPage(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	s.showFeeds(w, r, who, http.StatusOK, feedNotices[r.URL.Query().Get("done")])
}

// showFeeds đọc các danh sách rồi trả trang với mã status và câu notice. Dùng cả khi một form bị từ chối.
func (s *Site) showFeeds(w http.ResponseWriter, r *http.Request, who auth.Principal, status int, notice string) {
	ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
	defer cancel()
	feeds, err := s.feeds.List(ctx)
	if err != nil {
		s.failed(w, r, err)
		return
	}
	zone := localtime.Zone(who.TimeZone)
	data := feedsData{Notice: notice, CanPublish: who.Allows(auth.RulesPublish)}
	for _, f := range feeds {
		data.Feeds = append(data.Feeds, feedText(f, zone))
	}
	s.render(w, r, status, s.pages.feeds, view{Title: "Danh sách tải", Who: who, Data: data})
}

// feedText viết một danh sách thành chữ, giờ theo múi zone của người xem.
func feedText(f Feed, zone *time.Location) feedRow {
	row := feedRow{Feed: f, State: "đang tắt"}
	if f.Enabled {
		row.State = "đang bật, chờ bản đầu tiên"
		if !f.ReceivedAt.IsZero() {
			row.State = "đang bật"
		}
		if f.Problem != "" {
			row.State += "; " + f.Problem
		}
		row.Accepted = f.AcceptedBy + " nhận điều khoản lúc " + localtime.Format(f.AcceptedAt, zone)
	}
	if !f.ReceivedAt.IsZero() {
		row.Copy = strconv.Itoa(f.Ranges) + " dải, nhận lúc " + localtime.Format(f.ReceivedAt, zone) +
			", tệp ghi lúc " + localtime.Format(f.Stated, zone)
	}
	return row
}

// enableFeed là POST /feeds/{name}/enable. Form phải tích "đã đọc điều khoản": bật là nhận điều khoản thay cho tổ chức.
func (s *Site) enableFeed(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	s.changeFeed(w, r, who, "enabled", func(ctx context.Context) error {
		if r.PostForm.Get("accept") != "yes" {
			return errNotAccepted
		}
		return s.feeds.Enable(ctx, who, origin(w, r), r.PathValue("name"), r.PostForm.Get("alert") == "yes")
	})
}

// disableFeed là POST /feeds/{name}/disable.
func (s *Site) disableFeed(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	s.changeFeed(w, r, who, "disabled", func(ctx context.Context) error {
		return s.feeds.Disable(ctx, who, origin(w, r), r.PathValue("name"))
	})
}

// keyFeed là POST /feeds/{name}/key.
func (s *Site) keyFeed(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	s.changeFeed(w, r, who, "keyed", func(ctx context.Context) error {
		return s.feeds.SetKey(ctx, who, origin(w, r), r.PathValue("name"), logging.Secret(r.PostForm.Get("key")))
	})
}

// errNotAccepted là bật mà chưa tích đã đọc điều khoản.
var errNotAccepted = errors.New("the terms were not accepted")

// changeFeed đọc form, chạy change rồi chuyển hướng về trang. Lỗi do người dùng thành câu trên trang; lỗi khác là trang
// lỗi chung.
func (s *Site) changeFeed(w http.ResponseWriter, r *http.Request, who auth.Principal, done string, change func(context.Context) error) {
	if !s.readForm(w, r, maxForm, "Không làm được") {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
	defer cancel()
	err := change(ctx)
	switch {
	case err == nil:
		http.Redirect(w, r, "/feeds?done="+done, http.StatusSeeOther)
	case errors.Is(err, errNotAccepted):
		s.showFeeds(w, r, who, http.StatusBadRequest, "Chưa làm: đọc điều khoản rồi tích vào ô đồng ý.")
	case errors.Is(err, ErrNoFeed):
		s.showFeeds(w, r, who, http.StatusNotFound, "Chưa làm: không có danh sách đó.")
	case errors.Is(err, ErrFeedKey):
		s.showFeeds(w, r, who, http.StatusBadRequest, "Chưa làm: khoá sai dạng, hoặc danh sách này không cần khoá.")
	case errors.Is(err, ErrNoInstallKey):
		s.showFeeds(w, r, who, http.StatusBadRequest, "Chưa làm: tiến trình này không có khoá bản cài để niêm khoá (SIEM_INSTALL_KEY).")
	default:
		s.failed(w, r, err)
	}
}
