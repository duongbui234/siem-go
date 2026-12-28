package ingest

import (
	"container/list"
	"net/netip"
	"sync"
	"time"

	"github.com/duongbui234/siem-go/internal/ingest/identity"
)

// Địa chỉ lạ: máy gửi tới cổng syslog không mã hoá mà chưa được khai (LLD 10 mục 3.11, T-35). Bản ghi của chúng bị bỏ,
// nên người vận hành phải thấy được để khai, hoặc để biết có kẻ đang gửi bậy. ingest không nói chuyện với PostgreSQL
// (F-20): nó chỉ nhớ trong bộ nhớ, app lấy ra mỗi phút rồi ghi, như số lô HTTP.

// maxUndeclared là trần số địa chỉ lạ được nhớ (LLD 10 mục 5). Địa chỉ UDP giả được, nên không có trần thì một kẻ gửi
// gói với địa chỉ nguồn ngẫu nhiên làm bộ nhớ lớn mãi.
const maxUndeclared = 100

// UndeclaredSender là một địa chỉ chưa khai đã gửi tới cổng Channel.
type UndeclaredSender struct {
	Channel  identity.Channel
	Address  netip.Addr // đã bỏ dạng IPv4-mapped và zone
	LastSeen time.Time
	Dropped  int64 // số kết nối TCP bị đóng, hay số gói UDP bị bỏ
}

// senderKey là khoá của một địa chỉ lạ: cùng một máy gửi vào hai cổng là hai dòng.
type senderKey struct {
	channel identity.Channel
	address netip.Addr
}

// senderMemory giữ nhiều nhất maxUndeclared địa chỉ lạ, địa chỉ thấy gần đây nhất ở đầu danh sách; đầy thì địa chỉ lâu
// không thấy nhất ra. Danh sách liên kết cộng map để mỗi lần thêm là O(1): với UDP, mỗi gói từ địa chỉ giả là một lần
// thêm. Dùng được từ nhiều goroutine; giá trị zero dùng được.
type senderMemory struct {
	mu    sync.Mutex
	order *list.List // phần tử là *UndeclaredSender
	byKey map[senderKey]*list.Element
}

// add ghi một lần bị bỏ của addr trên cổng c lúc at. first = true khi địa chỉ này chưa có trong bộ nhớ, để người gọi
// ghi log một lần thay vì ở mỗi lần.
func (m *senderMemory) add(c identity.Channel, addr netip.Addr, at time.Time) (first bool) {
	k := senderKey{c, addr.Unmap().WithZone("")}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.init()
	if e, ok := m.byKey[k]; ok {
		s := e.Value.(*UndeclaredSender) //nolint:forcetypeassert // danh sách chỉ chứa *UndeclaredSender
		s.LastSeen, s.Dropped = at, s.Dropped+1
		m.order.MoveToFront(e)
		return false
	}
	if m.order.Len() >= maxUndeclared {
		last := m.order.Remove(m.order.Back()).(*UndeclaredSender) //nolint:forcetypeassert // như trên
		delete(m.byKey, senderKey{last.Channel, last.Address})
	}
	m.byKey[k] = m.order.PushFront(&UndeclaredSender{Channel: c, Address: k.address, LastSeen: at, Dropped: 1})
	return true
}

// take trả mọi địa chỉ đang nhớ, mới nhất trước, và đếm lại từ đầu.
func (m *senderMemory) take() []UndeclaredSender {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.order == nil || m.order.Len() == 0 {
		return nil
	}
	out := make([]UndeclaredSender, 0, m.order.Len())
	for e := m.order.Front(); e != nil; e = e.Next() {
		out = append(out, *e.Value.(*UndeclaredSender)) //nolint:forcetypeassert // như trên
	}
	m.order, m.byKey = nil, nil
	return out
}

// put trả lại những địa chỉ đã lấy mà chưa ghi được (mới nhất trước, như take trả). Chúng cũ hơn mọi địa chỉ thêm từ
// lúc lấy, nên vào cuối danh sách, và hết chỗ thì chúng là phần bị bỏ; địa chỉ đã gửi lại thì cộng số.
func (m *senderMemory) put(senders []UndeclaredSender) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.init()
	for _, s := range senders {
		k := senderKey{s.Channel, s.Address}
		if e, ok := m.byKey[k]; ok {
			kept := e.Value.(*UndeclaredSender) //nolint:forcetypeassert // như trên
			kept.Dropped += s.Dropped
			continue
		}
		if m.order.Len() < maxUndeclared {
			m.byKey[k] = m.order.PushBack(&s)
		}
	}
}

// init tạo danh sách và map khi chưa có. Người gọi giữ khoá.
func (m *senderMemory) init() {
	if m.order == nil {
		m.order, m.byKey = list.New(), map[senderKey]*list.Element{}
	}
}

// TakeUndeclared trả các địa chỉ lạ từ lần gọi trước, mới nhất trước, rồi nhớ lại từ đầu. Gọi được trong lúc Run đang
// chạy.
func (g *Gateway) TakeUndeclared() []UndeclaredSender { return g.m.undeclared.take() }

// ReturnUndeclared trả lại phần đã lấy mà chưa ghi được, để lần lấy sau có chúng.
func (g *Gateway) ReturnUndeclared(senders []UndeclaredSender) { g.m.undeclared.put(senders) }
