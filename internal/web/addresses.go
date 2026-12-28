package web

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/localtime"
)

// Địa chỉ syslog không mã hoá trên trang nguồn (LLD 10 mục 3.11, ticket 57): POST /source-addresses khai,
// POST /source-addresses/remove bỏ khai. Đường không nằm dưới /sources/{id} vì form "khai cho nguồn" của địa chỉ lạ để
// người bấm chọn nguồn, mà form không JavaScript thì không đổi được địa chỉ gửi tới. Mọi nơi hiện một địa chỉ đều nói đó
// là danh tính yếu (ADR-0023, T-35).

// weakNotKnown là câu nói trên trang cảnh báo khi không hỏi được kho nguồn: im lặng thì người đọc tưởng không có
// nguồn yếu nào.
const weakNotKnown = "Không hỏi được nguồn nào của cảnh báo này nhận danh tính yếu."

// channelChoices là hai cổng theo thứ tự hiện.
var channelChoices = []string{api.ChannelSyslogTCP, api.ChannelSyslogUDP}

// channelName viết tên cổng cho người đọc. Giá trị lạ (bản mới của kho) được giữ nguyên chữ.
func channelName(channel string) string {
	switch channel {
	case api.ChannelSyslogTCP:
		return "syslog TCP (không mã hoá)"
	case api.ChannelSyslogUDP:
		return "syslog UDP (không mã hoá)"
	}
	return channel
}

// addressRow là một dải đã khai trên trang một nguồn.
type addressRow struct {
	Channel, ChannelName, CIDR, Created string
}

// addressForm là form khai địa chỉ của trang một nguồn. CIDR khác rỗng chỉ sau một lần gửi hỏng, và khi đó mang slot của
// typed chứ không mang chữ.
type addressForm struct {
	Channels []selectOption
	CIDR     string
}

// senderRow là một địa chỉ đang gửi mà chưa được khai, trên trang danh sách nguồn.
type senderRow struct {
	Address, Channel, ChannelName, LastSeen, Dropped string
}

// addressRows đổi địa chỉ của một nguồn thành dòng của trang, giờ theo múi zone.
func addressRows(addresses []api.SourceAddress, zone *time.Location) []addressRow {
	out := make([]addressRow, len(addresses))
	for i, a := range addresses {
		out[i] = addressRow{
			Channel: a.Channel, ChannelName: channelName(a.Channel), CIDR: a.CIDR, Created: localtime.Format(a.CreatedAt, zone),
		}
	}
	return out
}

// newAddressForm dựng form khai, chọn sẵn cổng channel (rỗng hay lạ thì cổng đầu).
func newAddressForm(channel, cidr string) *addressForm {
	form := &addressForm{CIDR: cidr}
	for _, c := range channelChoices {
		form.Channels = append(form.Channels, selectOption{Value: c, Label: channelName(c), Selected: c == channel})
	}
	return form
}

// senderRows đổi các địa chỉ lạ thành dòng của trang. Đơn vị của số đã bỏ khác nhau: TCP đếm kết nối bị đóng, UDP đếm
// gói.
func senderRows(senders []api.UndeclaredSender, now time.Time) []senderRow {
	out := make([]senderRow, len(senders))
	for i, s := range senders {
		unit := " kết nối"
		if s.Channel == api.ChannelSyslogUDP {
			unit = " gói"
		}
		out[i] = senderRow{
			Address: s.Address, Channel: s.Channel, ChannelName: channelName(s.Channel), LastSeen: ago(now.Sub(s.LastSeen)),
			Dropped: strconv.FormatInt(s.Dropped, 10) + unit,
		}
	}
	return out
}

// sourceAddressAdd là POST /source-addresses: khai một địa chỉ cho nguồn chọn trong form, rồi chuyển về trang nguồn.
// Kho từ chối thì trả trang nguồn đó với lý do, giữ chữ đã gõ.
func (s *Site) sourceAddressAdd(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	const failed = "Không khai được địa chỉ"
	if !s.readForm(w, r, maxForm, failed) {
		return
	}
	id, channel := r.PostForm.Get("source"), r.PostForm.Get("channel")
	cidr := strings.TrimSpace(r.PostForm.Get("cidr"))
	if id == "" {
		s.message(w, r, http.StatusBadRequest, failed, "Chọn nguồn cho địa chỉ này rồi gửi lại.")
		return
	}
	if err := s.sources.AddAddress(r.Context(), actor(w, r, who), id, channel, cidr); err != nil {
		if status, notice, ok := s.refusedSource(w, r, who, err); ok {
			s.showSource(w, r, who, id, status, &sourceAttempt{notice: notice, channel: channel, cidr: cidr})
		}
		return
	}
	http.Redirect(w, r, "/sources/"+url.PathEscape(id)+"?address=added", http.StatusSeeOther)
}

// sourceAddressRemove là POST /source-addresses/remove: bỏ khai một dải của nguồn, rồi chuyển về trang nguồn.
func (s *Site) sourceAddressRemove(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	const failed = "Không bỏ khai được địa chỉ"
	if !s.readForm(w, r, maxForm, failed) {
		return
	}
	id := r.PostForm.Get("source")
	if err := s.sources.RemoveAddress(r.Context(), actor(w, r, who), id, r.PostForm.Get("channel"), r.PostForm.Get("cidr")); err != nil {
		s.sourceFailed(w, r, who, err)
		return
	}
	http.Redirect(w, r, "/sources/"+url.PathEscape(id)+"?address=removed", http.StatusSeeOther)
}
