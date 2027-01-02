package app

import (
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/duongbui234/siem-go/internal/ingest/identity"
	"github.com/duongbui234/siem-go/internal/source"
)

// staleForUnknown: bản chụp cũ hơn ngần này thì một danh tính không có trong đó không được coi là lạ,
// vì có thể nó vừa được tạo mà ta chưa đọc được (LLD 03 mục 3.4).
const staleForUnknown = time.Minute

// sourceReader là phần của *snapshot.Holder[source.Table] mà sourceDirectory cần.
type sourceReader interface {
	Get() (table *source.Table, age time.Duration, ok bool)
}

// sourceDirectory nối bản chụp nguồn và tệp chặn khẩn vào identity.Directory của cửa nhận. Khác
// sourceTable, nó không chỉ đổi kiểu: đây là nơi quyết định một danh tính được nhận hay không, theo
// bảng ở LLD 03 mục 3.4. Dùng được từ nhiều goroutine, không chặn, và chỉ cấp phát khi bản chụp đổi.
type sourceDirectory struct {
	sources sourceReader
	blocked *source.Blocklist
	// addresses nhớ chỉ mục địa chỉ của bản chụp đang dùng: dựng nó ở mỗi bản ghi thì quá đắt.
	addresses atomic.Pointer[addressCache]
}

// addressCache là chỉ mục địa chỉ cùng bản chụp nó được dựng từ đó.
type addressCache struct {
	table *source.Table
	index *source.AddressIndex
}

// Lookup thực hiện identity.Directory. Thứ tự các câu hỏi là bảng của LLD: chặn khẩn trước hết, vì nó
// phải có hiệu lực cả khi không đọc được gì.
func (d *sourceDirectory) Lookup(k identity.Kind, sum [32]byte) (string, identity.Verdict) {
	kind := sourceKind(k)
	if d.blocked.Blocked(kind, sum) {
		return "", identity.Blocked
	}
	table, age, ok := d.sources.Get()
	if !ok {
		return "", identity.Unsure
	}
	id, found := table.Identities[source.Hash(sum)]
	switch {
	case found && (id.Kind != kind || !id.RevokedAt.IsZero()):
		// Bản chụp cũ vẫn biết chắc việc này: thu hồi không bao giờ bị rút lại.
		return "", identity.Revoked
	case found:
		return id.SourceID, identity.Known
	case age <= staleForUnknown:
		return "", identity.Unknown
	default:
		return "", identity.Unsure
	}
}

// LookupAddr thực hiện identity.Directory cho syslog không mã hoá (LLD 10 mục 3.11). Địa chỉ đã khai được nhận kể cả
// khi bản chụp rất cũ: PostgreSQL chết thì thiết bị đã khai vẫn gửi được (INV-15). Không dải nào chứa nó thì chỉ coi là
// lạ khi bản chụp còn mới, cùng quy tắc với token: quá 60 giây có thể dải vừa được khai mà ta chưa đọc được.
func (d *sourceDirectory) LookupAddr(c identity.Channel, addr netip.Addr) (string, identity.Verdict) {
	table, age, ok := d.sources.Get()
	if !ok {
		return "", identity.Unsure
	}
	if a, found := d.index(table).Find(sourceChannel(c), addr); found {
		return a.SourceID, identity.Known
	}
	if age <= staleForUnknown {
		return "", identity.Unknown
	}
	return "", identity.Unsure
}

// index trả chỉ mục địa chỉ của table, dựng lại khi bản chụp đã đổi. Hai goroutine cùng dựng một lúc thì chỉ tốn công
// dựng hai lần: hai chỉ mục giống nhau.
func (d *sourceDirectory) index(table *source.Table) *source.AddressIndex {
	if c := d.addresses.Load(); c != nil && c.table == table {
		return c.index
	}
	c := &addressCache{table: table, index: source.IndexAddresses(table.Addresses)}
	d.addresses.Store(c)
	return c.index
}

// sourceChannel đổi cổng của cửa nhận sang cổng trong kho. Cổng không biết thành chuỗi rỗng, nên không khớp dải nào.
func sourceChannel(c identity.Channel) source.Channel {
	switch c {
	case identity.ChannelSyslogTCP:
		return source.ChannelSyslogTCP
	case identity.ChannelSyslogUDP:
		return source.ChannelSyslogUDP
	default:
		return ""
	}
}

// ByteLimit trả hạn mức byte mỗi giây của nguồn sourceID theo bản chụp đang giữ, cho ingest.Policy; 0 khi chưa có bản chụp
// hay nguồn vừa bị xoá, và cửa nhận hiểu 0 là hạn mức có sẵn. Bản chụp cũ vẫn dùng được: PostgreSQL chết thì hạn mức giữ số
// cũ (INV-15). Gọi ở mỗi yêu cầu; không chặn, không cấp phát.
func (d *sourceDirectory) ByteLimit(sourceID string) int64 {
	if table, _, ok := d.sources.Get(); ok {
		if src, found := table.Sources[sourceID]; found {
			return src.ByteLimit()
		}
	}
	return 0
}

// Recycle báo có được đóng êm kết nối syslog của nguồn sourceID khi tới tuổi không, cho ingest.Policy. Không biết nguồn thì
// là có, như giá trị mặc định của cột syslog_recycle.
func (d *sourceDirectory) Recycle(sourceID string) bool {
	table, _, ok := d.sources.Get()
	return !ok || !table.Sources[sourceID].NoRecycle
}

// Loaded thực hiện identity.Directory: đã đọc được bản chụp nào chưa, từ PostgreSQL hay từ tệp trên đĩa.
func (d *sourceDirectory) Loaded() bool {
	_, _, ok := d.sources.Get()
	return ok
}

// sourceKind đổi loại danh tính của cửa nhận sang loại trong kho. Loại không biết thành chuỗi rỗng, nên
// không khớp dòng nào.
func sourceKind(k identity.Kind) source.Kind {
	switch k {
	case identity.KindToken:
		return source.KindToken
	case identity.KindCert:
		return source.KindCert
	default:
		return ""
	}
}
