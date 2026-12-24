package app

import (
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
// bảng ở LLD 03 mục 3.4. Dùng được từ nhiều goroutine, không chặn và không cấp phát.
type sourceDirectory struct {
	sources sourceReader
	blocked *source.Blocklist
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
