package auth

import (
	"container/list"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/duongbui234/siem-go/internal/audit"
)

// Đếm lần đăng nhập hỏng theo địa chỉ gửi (LLD 07 mục 3.4). Đếm theo tài khoản không thấy được kiểu thử một mật khẩu
// với nhiều tên: mỗi tên mới sai một lần. Đếm ở đây thấy nó.
//
// Số đếm nằm trong bộ nhớ của từng api: hai bản api thì kẻ tấn công được gấp đôi. Đếm theo tài khoản nằm ở
// PostgreSQL nên không bị thế.

const (
	addressWindow  = 10 * time.Minute
	addressLimit   = 20 // từ lần hỏng thứ này trong cửa sổ thì lần kế phải chờ
	addressMaxWait = time.Minute
	addressMaxStep = 6                             // 1s << 6 đã quá addressMaxWait
	addressTries   = addressLimit + addressMaxStep // nhớ nhiều hơn thì quãng chờ cũng không dài thêm
	addressKept    = 10_000                        // số địa chỉ được nhớ
)

// AddressLimiter làm một địa chỉ hỏng nhiều lần phải chờ lâu dần. Bộ nhớ có trần: 10.000 địa chỉ, mỗi cái tối đa 26
// mốc giờ. Dùng đồng thời được.
type AddressLimiter struct {
	mu     sync.Mutex
	byAddr map[netip.Prefix]*list.Element // giá trị của phần tử là *addressState
	recent *list.List                     // địa chỉ vừa thử ở đầu
	// strict: đủ addressLimit lần trong cửa sổ thì chờ tới khi lần cũ nhất ra khỏi cửa sổ, thay vì chờ lâu dần.
	strict bool
}

// addressState là các lần hỏng gần đây của một địa chỉ.
type addressState struct {
	group netip.Prefix
	tries []time.Time // tăng dần
}

// NewAddressLimiter trả bộ đếm rỗng.
func NewAddressLimiter() *AddressLimiter {
	return &AddressLimiter{byAddr: map[netip.Prefix]*list.Element{}, recent: list.New()}
}

// newStartLimiter trả bộ đếm lượt bắt đầu đăng nhập OIDC: đúng tối đa addressLimit lượt trong addressWindow cho một
// địa chỉ (LLD 10 mục 3.5). Không dùng kiểu chờ lâu dần của mật khẩu, vì kiểu đó vẫn cho thêm mỗi phút một lượt.
func newStartLimiter() *AddressLimiter {
	l := NewAddressLimiter()
	l.strict = true
	return l
}

// Take xin một lần thử cho addr. wait lớn hơn 0 là phải chờ chừng đó, và lần này không được tính. wait bằng 0 là được
// thử, và lần này ĐÃ được tính là hỏng: đếm trước khi kiểm, để một trăm yêu cầu cùng lúc không cùng lọt qua (cũng như
// đếm theo tài khoản). Lần thử hoá ra không hỏng thì người gọi gọi giveBack để trả lại; nó không xoá lần nào khác, nên
// có một tài khoản thật không giúp kẻ tấn công xoá số đếm.
func (l *AddressLimiter) Take(addr netip.Addr) (giveBack func(), wait time.Duration) {
	group := audit.AddressGroup(addr)
	l.mu.Lock()
	defer l.mu.Unlock()

	now := time.Now()
	s := l.state(group)
	s.tries = slices.DeleteFunc(s.tries, func(t time.Time) bool { return now.Sub(t) > addressWindow })
	if n := len(s.tries); n >= addressLimit {
		delay := min(time.Second<<min(n-addressLimit, addressMaxStep), addressMaxWait)
		wait := s.tries[n-1].Add(delay).Sub(now)
		if l.strict {
			wait = s.tries[0].Add(addressWindow).Sub(now) + time.Nanosecond // đúng mốc thì lần cũ nhất còn trong cửa sổ
		}
		if wait > 0 {
			return nil, wait
		}
	}
	if len(s.tries) == addressTries {
		s.tries = slices.Delete(s.tries, 0, 1)
	}
	s.tries = append(s.tries, now)

	return func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		if i, found := slices.BinarySearchFunc(s.tries, now, time.Time.Compare); found {
			s.tries = slices.Delete(s.tries, i, i+1)
		}
	}, 0
}

// state trả bản ghi của group, tạo nếu chưa có, và đưa nó lên đầu danh sách. Đầy thì quên địa chỉ lâu nhất không thử.
// Người gọi cầm l.mu.
func (l *AddressLimiter) state(group netip.Prefix) *addressState {
	if e, ok := l.byAddr[group]; ok {
		l.recent.MoveToFront(e)
		s, _ := e.Value.(*addressState)
		return s
	}
	if len(l.byAddr) == addressKept {
		if oldest, ok := l.recent.Remove(l.recent.Back()).(*addressState); ok {
			delete(l.byAddr, oldest.group)
		}
	}
	s := &addressState{group: group}
	l.byAddr[group] = l.recent.PushFront(s)
	return s
}
