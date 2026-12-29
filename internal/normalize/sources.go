package normalize

import (
	"context"
	"sync"
	"time"

	"github.com/duongbui234/siem-go/internal/retention"
)

// Tra nguồn khi chuẩn hoá (LLD 03 mục 3.5). Normalizer không biết bảng nguồn nằm ở đâu: app đưa vào
// một Table đứng trên bản chụp, còn chính sách "nguồn chưa thấy thì chờ" nằm ở đây.

const (
	// unknownWait là lâu nhất một bản ghi của nguồn chưa thấy phải chờ bản chụp mới. Một bản chụp được
	// làm mới mỗi 5 giây và một lượt có hạn 4 giây, nên 10 giây đủ cho một nguồn vừa tạo hiện ra.
	unknownWait = 10 * time.Second
	// unknownTTL là thời gian một kết luận "nguồn lạ" còn hiệu lực. ingest.raw không có khoá nên trong
	// lúc chờ cả normalizer đứng: nhớ lại để một nguồn lạ chỉ làm đứng 10 giây mỗi phút.
	unknownTTL = time.Minute
	// retryPause là khoảng nghỉ giữa hai lần làm mới hỏng, để PostgreSQL từ chối ngay không thành một
	// vòng lặp quay liên tục.
	retryPause = time.Second
)

// Source là cấu hình một nguồn mà Normalizer dùng.
type Source struct {
	Parser   string           // tên parser gán cho nguồn
	Location *time.Location   // múi giờ cho định dạng không ghi múi giờ (RFC 3164); không nil
	Policy   retention.Policy // lớp thời hạn
	NoMask   bool             // nguồn tắt việc che bí mật; giá trị zero là che (T-39)
}

// Sources là thứ duy nhất Process biết về nguồn. ok = false nghĩa là không có nguồn đó; khi ấy
// src.Policy vẫn phải là lớp thời hạn dùng cho nguồn lạ. Lookup có thể chặn tới 10 giây khi gặp nguồn
// chưa thấy, và chỉ trả lỗi khi ctx bị huỷ. NewSources là hiện thực của sản phẩm.
type Sources interface {
	Lookup(ctx context.Context, sourceID string) (src Source, ok bool, err error)
}

// Table là bảng nguồn đang giữ trong bộ nhớ, như Normalizer cần; app viết nó trên snapshot.Holder.
// Dùng được từ nhiều goroutine.
type Table interface {
	// Find tra trong bản đang giữ. Không chặn và không hỏi đâu; false cả khi chưa có bản nào.
	Find(sourceID string) (Source, bool)
	// Fallback trả lớp thời hạn 0 của bản đang giữ, cho nguồn không tra được.
	Fallback() retention.Policy
	// Refresh chờ một lượt đọc trọn BẮT ĐẦU SAU lời gọi, hoặc trả lỗi của lượt đó hay của ctx.
	Refresh(ctx context.Context) error
	// Loaded trả kênh đóng khi đã có bản đầu tiên.
	Loaded() <-chan struct{}
}

// waitingSources là Sources đứng trên một Table: nguồn chưa thấy thì chờ bản mới.
type waitingSources struct {
	table Table

	mu sync.Mutex // bảo vệ unknown
	// unknown ghi lúc từng nguồn bị kết luận là lạ. Tên nguồn đến từ danh tính kết nối chứ không từ nội
	// dung log, nên số mục bị chặn bởi số nguồn thật; mục quá hạn bị dọn ở lần thêm kế tiếp.
	unknown map[string]time.Time
}

// NewSources trả Sources tra trong table. Dùng được từ nhiều goroutine.
func NewSources(table Table) Sources {
	return &waitingSources{table: table, unknown: map[string]time.Time{}}
}

// Lookup thực hiện Sources. Nguồn có trong bản đang giữ thì trả ngay, dù bản đó cũ: PostgreSQL chết
// không làm nguồn đang chạy đứng lại. Nguồn không có thì làm mới bản chụp và chờ, tối đa unknownWait;
// đọc được bảng mà vẫn không có thì kết luận ngay, vì lượt đọc bắt đầu sau khi bản ghi đã tới nên mọi
// nguồn tạo trước bản ghi đó đều đã hiện ra.
func (s *waitingSources) Lookup(ctx context.Context, sourceID string) (Source, bool, error) {
	if src, ok := s.table.Find(sourceID); ok {
		return src, true, nil
	}
	if s.recentlyUnknown(sourceID) {
		return Source{Policy: s.table.Fallback()}, false, nil
	}

	wait, cancel := context.WithTimeout(ctx, unknownWait)
	defer cancel()
	for wait.Err() == nil {
		err := s.table.Refresh(wait)
		if src, ok := s.table.Find(sourceID); ok {
			return src, true, nil
		}
		if err == nil {
			break
		}
		select {
		case <-wait.Done():
		case <-time.After(retryPause):
		}
	}
	// Bị cắt vì tắt tiến trình thì chưa biết nguồn có lạ không: không được kết luận.
	if err := ctx.Err(); err != nil {
		return Source{}, false, err
	}
	s.remember(sourceID)
	return Source{Policy: s.table.Fallback()}, false, nil
}

// recentlyUnknown báo sourceID đã bị kết luận là lạ trong unknownTTL vừa qua.
func (s *waitingSources) recentlyUnknown(sourceID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	at, ok := s.unknown[sourceID]
	return ok && time.Since(at) < unknownTTL
}

// remember ghi sourceID là lạ kể từ lúc này, và dọn các mục đã hết hạn.
func (s *waitingSources) remember(sourceID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, at := range s.unknown {
		if time.Since(at) >= unknownTTL {
			delete(s.unknown, id)
		}
	}
	s.unknown[sourceID] = time.Now()
}
