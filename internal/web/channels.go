package web

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/localtime"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Trang kênh thông báo và tin đã gửi (LLD 09 mục 3.10). web không import gói notify: phần làm thật nằm ở app, sau
// interface Channels. Bí mật chỉ đi một chiều, từ form vào kho; không trang nào đọc lại được nó.

// Channels là kênh thông báo và hộp thư chờ mà trang cần. app cài nó; bài thử của trang dùng bản giả.
type Channels interface {
	// List trả mọi kênh, theo tên, không kèm bí mật.
	List(ctx context.Context) ([]Channel, error)
	// Messages trả tối đa limit tin mới nhất.
	Messages(ctx context.Context, limit int) ([]SentMessage, error)
	// Add, Update, SetEnabled ghi kiểm toán cùng giao dịch. Lỗi: ErrNoChannel, ErrChannelExists, ErrSecretNeeded,
	// *ChannelValueError, hay lỗi của PostgreSQL.
	Add(ctx context.Context, by auth.Principal, from auth.Origin, name, kind string, in ChannelForm) error
	Update(ctx context.Context, by auth.Principal, from auth.Origin, name string, in ChannelForm) error
	SetEnabled(ctx context.Context, by auth.Principal, from auth.Origin, name string, on bool) error
	// Test đưa một tin thử rồi chờ jobs gửi, tối đa within. reason rỗng là tin đã tới nơi; khác rỗng là mã vì sao
	// không: một loại lỗi của kênh, hay TestOff, TestNotPickedUp, TestNoAnswer.
	Test(ctx context.Context, by auth.Principal, from auth.Origin, name string, within time.Duration) (reason string, err error)
}

// Tên việc trên kênh trong kiểm toán, dùng cho dòng "denied" của bảng đường. Cùng chữ với notify.Action*; app có bài
// thử so hai bên.
const (
	ActionChannelAdd    = "notify.add"
	ActionChannelUpdate = "notify.update"
	ActionChannelTest   = "notify.test"
)

// Lỗi mà Channels trả cho việc người dùng làm sai.
var (
	ErrNoChannel     = errors.New("no such channel")
	ErrChannelExists = errors.New("channel already exists")
	ErrSecretNeeded  = errors.New("the secret must be entered again")
)

// ChannelValueError là giá trị không dùng được cho một kênh loại Kind. Err là lỗi gốc, không mang bí mật.
type ChannelValueError struct {
	Kind string
	Err  error
}

// Error cài error.
func (e *ChannelValueError) Error() string { return e.Err.Error() }

// Unwrap trả lỗi gốc.
func (e *ChannelValueError) Unwrap() error { return e.Err }

// Vì sao tin thử không tới nơi, ngoài các loại lỗi của kênh.
const (
	TestOff         = "off"
	TestNotPickedUp = "not-picked-up"
	TestNoAnswer    = "no-answer"
)

// ChannelForm là các ô của form thêm hay sửa kênh. Ô trống là không dùng (khi thêm) hay giữ nguyên (khi sửa);
// MinSeverity và UrgentOnly nil là theo mặc định của loại kênh (khi thêm) hay giữ nguyên.
type ChannelForm struct {
	Target, Server, User, From string
	Secret, SigningKey         logging.Secret
	MinSeverity                *int
	UrgentOnly                 *bool
}

// Channel là một kênh như trang hiện. Target là phần hiện được: người nhận thư, mã cuộc trò chuyện, hay tên máy.
type Channel struct {
	Name, Kind, Target       string
	Server, User, From       string // chỉ email
	MinSeverity              int
	UrgentOnly, Enabled, Red bool
	LastOK                   *time.Time
	LastError                string
	Waiting                  int
	Oldest                   time.Time // tin chờ lâu nhất; zero khi không chờ gì
}

// SentMessage là một tin trong hộp thư chờ. Subject mang giá trị lấy từ log.
type SentMessage struct {
	ID                     uuid.UUID
	Channel, Kind, Subject string
	Created                time.Time
	SentAt, Dropped        *time.Time
	Attempts               int
	LastError              string
}

const (
	// messagesShown là số tin mới nhất trang hiện.
	messagesShown = 100
	// testWithin là hạn chờ tin thử: một nhịp tìm tin của jobs (5 giây) và một lần gửi, còn dư so với hạn ghi 30 giây
	// của máy chủ.
	testWithin = 20 * time.Second
)

// channelsData là dữ liệu của trang kênh.
type channelsData struct {
	Notice   string
	Channels []channelRow
	Messages []messageRow
}

// channelRow là một kênh đã viết thành chữ, kèm giá trị điền sẵn cho form sửa.
type channelRow struct {
	Channel
	Gets, State, Owes string
}

// messageRow là một tin đã viết thành chữ.
type messageRow struct {
	At, Channel, Subject, State string
}

// channelsNotices là câu báo sau mỗi việc, theo ?done=.
var channelsNotices = map[string]string{
	"added":    "Đã thêm kênh. Bấm Gửi thử để chắc nó tới nơi.",
	"updated":  "Đã sửa kênh. Tin đang chờ được thử lại ngay.",
	"enabled":  "Đã bật kênh.",
	"disabled": "Đã tắt kênh. Tin nó còn nợ được giao cho các kênh đang bật; không còn kênh nào thì tin nằm lại.",
	"tested":   "Tin thử đã tới nơi nhận. Xem nó trong danh sách tin bên dưới.",
}

// channelsPage là GET /admin/channels.
func (s *Site) channelsPage(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	s.showChannels(w, r, who, http.StatusOK, channelsNotices[r.URL.Query().Get("done")])
}

// showChannels đọc kênh và tin rồi trả trang với mã status và câu notice. Dùng cả khi một form bị từ chối. Form không
// được điền lại: nó có ô bí mật, và không giá trị nào từ yêu cầu này được trả về trang.
func (s *Site) showChannels(w http.ResponseWriter, r *http.Request, who auth.Principal, status int, notice string) {
	ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
	defer cancel()
	channels, err := s.channels.List(ctx)
	if err != nil {
		s.failed(w, r, err)
		return
	}
	messages, err := s.channels.Messages(ctx, messagesShown)
	if err != nil {
		s.failed(w, r, err)
		return
	}
	zone := localtime.Zone(who.TimeZone)
	data := channelsData{Notice: notice}
	for _, c := range channels {
		data.Channels = append(data.Channels, channelText(c, zone))
	}
	for _, m := range messages {
		data.Messages = append(data.Messages, messageRow{
			At: localtime.Format(m.Created, zone), Channel: m.Channel, Subject: m.Subject, State: messageState(m, zone),
		})
	}
	s.render(w, r, status, s.pages.channels, view{Title: "Kênh thông báo", Who: who, Data: data})
}

// channelText viết một kênh thành các ô của bảng.
func channelText(c Channel, zone *time.Location) channelRow {
	row := channelRow{Channel: c, Gets: "từ mức " + strconv.Itoa(c.MinSeverity), Owes: "không"}
	if c.UrgentOnly {
		row.Gets += ", chỉ sự cố gấp"
	} else {
		row.Gets += ", mọi sự cố"
	}
	if c.Waiting > 0 {
		row.Owes = strconv.Itoa(c.Waiting) + " tin, cũ nhất " + localtime.Format(c.Oldest, zone)
	}
	switch {
	case !c.Enabled:
		row.State = "đã tắt"
	case c.LastError != "":
		row.State = "đang hỏng: " + failureText(c.LastError)
		if c.Red {
			row.State = "ĐỎ, kênh khác đang nhận thay: " + failureText(c.LastError)
		}
	case c.LastOK != nil:
		row.State = "tốt, gửi được lúc " + localtime.Format(*c.LastOK, zone)
	default:
		row.State = "chưa thử"
	}
	return row
}

// messageState viết tin đã đi, đang chờ hay đã bỏ, và vì sao.
func messageState(m SentMessage, zone *time.Location) string {
	why := ""
	if m.LastError != "" {
		why = ": " + failureText(m.LastError)
	}
	switch {
	case m.SentAt != nil:
		return "đã gửi lúc " + localtime.Format(*m.SentAt, zone)
	case m.Dropped != nil:
		return "đã bỏ lúc " + localtime.Format(*m.Dropped, zone) + why
	case m.Attempts == 0:
		return "đang chờ"
	}
	return "đang chờ, đã thử " + strconv.Itoa(m.Attempts) + " lần" + why
}

// failureText đổi loại lỗi lưu trong bảng thành câu người đọc được. Loại lạ (bản mới hơn ghi) giữ nguyên.
func failureText(kind string) string {
	if code, ok := strings.CutPrefix(kind, "http-"); ok {
		return "bên nhận trả mã " + code
	}
	if code, ok := strings.CutPrefix(kind, "smtp-"); ok {
		return "máy chủ thư trả mã " + code
	}
	switch kind {
	case "timeout":
		return "bên nhận không trả lời kịp"
	case "dns":
		return "không tìm được tên máy"
	case "network":
		return "không nối được"
	case "blocked":
		return "địa chỉ nội bộ bị chặn (xem egress.allow)"
	case "bad-certificate":
		return "chứng chỉ của bên nhận không tin được"
	case "no-tls":
		return "máy chủ thư không dùng TLS"
	case "bad-address":
		return "địa chỉ hay bí mật sai dạng"
	case "secret-unreadable":
		return "không mở được bí mật; khoá bản cài có đúng không?"
	case TestOff:
		return "kênh đang tắt"
	case TestNotPickedUp:
		return "jobs chưa nhặt tin; target jobs có đang chạy không?"
	case TestNoAnswer:
		return "bên nhận chưa trả lời trong 20 giây"
	}
	return kind
}

// valueHints là câu nhắc khi giá trị của một loại kênh không dùng được.
var valueHints = map[string]string{
	"email":    "máy chủ thư viết dạng máy:cổng, người nhận và người gửi là địa chỉ thư, và phải có mật khẩu.",
	"telegram": "mã cuộc trò chuyện là một số hay @tên-kênh; token là chuỗi BotFather đưa, dạng 123456789:AA…",
	"slack":    "bí mật là cả địa chỉ webhook, bắt đầu bằng https://hooks.slack.com/services/",
	"webhook":  "địa chỉ là https (http chỉ cho IP nội bộ viết thẳng), khoá ký tối thiểu 16 ký tự, và phải nhập cả hai.",
	"teams":    "bí mật là cả địa chỉ https mà luồng Workflows trong Teams hiện ra.",
}

// channelProblem đổi lỗi của Channels thành mã HTTP và câu tiếng Việt; ok false là lỗi không phải do người dùng.
func channelProblem(err error) (status int, notice string, ok bool) {
	if value, isValue := errors.AsType[*ChannelValueError](err); isValue {
		hint, known := valueHints[value.Kind]
		if !known {
			hint = "tên kênh gồm 1 tới 32 ký tự a-z, 0-9 và dấu -, bắt đầu bằng chữ; loại và mức phải chọn trong danh sách."
		}
		return http.StatusUnprocessableEntity, "giá trị không dùng được: " + hint, true
	}
	switch {
	case errors.Is(err, ErrNoChannel):
		return http.StatusNotFound, "không có kênh đó.", true
	case errors.Is(err, ErrChannelExists):
		return http.StatusConflict, "đã có kênh mang tên đó.", true
	case errors.Is(err, ErrSecretNeeded):
		return http.StatusUnprocessableEntity, "đổi địa chỉ thì phải nhập lại bí mật.", true
	}
	return 0, "", false
}

// channelForm đọc các ô của form thêm hay sửa kênh. Mức hay "chỉ việc gấp" để trống là nil.
func channelForm(r *http.Request) (ChannelForm, error) {
	f := r.PostForm
	in := ChannelForm{
		Target: strings.TrimSpace(f.Get("target")), Server: strings.TrimSpace(f.Get("server")),
		User: strings.TrimSpace(f.Get("user")), From: strings.TrimSpace(f.Get("from")),
		Secret: logging.Secret(strings.TrimSpace(f.Get("secret"))), SigningKey: logging.Secret(f.Get("signing_key")),
	}
	if v := f.Get("min_severity"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 5 {
			return in, &ChannelValueError{Err: errors.New("severity out of range")}
		}
		in.MinSeverity = &n
	}
	switch f.Get("urgent_only") {
	case "yes":
		in.UrgentOnly = new(true)
	case "no":
		in.UrgentOnly = new(false)
	case "":
	default:
		return in, &ChannelValueError{Err: errors.New("urgent_only must be yes or no")}
	}
	return in, nil
}

// addChannel là POST /admin/channels.
func (s *Site) addChannel(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	s.changeChannel(w, r, who, "added", func(ctx context.Context) error {
		in, err := channelForm(r)
		if err != nil {
			return err
		}
		return s.channels.Add(ctx, who, origin(w, r), strings.TrimSpace(r.PostForm.Get("name")), r.PostForm.Get("kind"), in)
	})
}

// updateChannel là POST /admin/channels/{name}.
func (s *Site) updateChannel(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	s.changeChannel(w, r, who, "updated", func(ctx context.Context) error {
		in, err := channelForm(r)
		if err != nil {
			return err
		}
		return s.channels.Update(ctx, who, origin(w, r), r.PathValue("name"), in)
	})
}

// enableChannel là POST /admin/channels/{name}/enable.
func (s *Site) enableChannel(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	s.changeChannel(w, r, who, "enabled", func(ctx context.Context) error {
		return s.channels.SetEnabled(ctx, who, origin(w, r), r.PathValue("name"), true)
	})
}

// disableChannel là POST /admin/channels/{name}/disable.
func (s *Site) disableChannel(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	s.changeChannel(w, r, who, "disabled", func(ctx context.Context) error {
		return s.channels.SetEnabled(ctx, who, origin(w, r), r.PathValue("name"), false)
	})
}

// changeChannel đọc form, chạy change, rồi chuyển về trang kênh kèm ?done=. Lỗi của người dùng thì ở lại trang với câu
// nói vì sao.
func (s *Site) changeChannel(w http.ResponseWriter, r *http.Request, who auth.Principal, done string, change func(context.Context) error) {
	if !s.readForm(w, r, maxForm, "Không làm được") {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
	defer cancel()
	if err := change(ctx); err != nil {
		s.channelFailed(w, r, who, err)
		return
	}
	http.Redirect(w, r, "/admin/channels?done="+done, http.StatusSeeOther)
}

// channelFailed trả lời một việc trên kênh bị từ chối.
func (s *Site) channelFailed(w http.ResponseWriter, r *http.Request, who auth.Principal, err error) {
	status, notice, ok := channelProblem(err)
	if !ok {
		s.failed(w, r, err)
		return
	}
	s.showChannels(w, r, who, status, "Chưa làm: "+notice)
}

// testChannel là POST /admin/channels/{name}/test. Trang chờ tới khi biết kết quả: tin thử chỉ có ích khi người bấm
// thấy nó tới hay không.
func (s *Site) testChannel(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	if !s.readForm(w, r, maxForm, "Không gửi thử được") {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), testWithin+queryTimeout)
	defer cancel()
	reason, err := s.channels.Test(ctx, who, origin(w, r), r.PathValue("name"), testWithin)
	switch {
	case err != nil:
		s.channelFailed(w, r, who, err)
	case reason != "":
		s.showChannels(w, r, who, http.StatusUnprocessableEntity, "Tin thử không tới nơi: "+failureText(reason)+".")
	default:
		http.Redirect(w, r, "/admin/channels?done=tested", http.StatusSeeOther)
	}
}
