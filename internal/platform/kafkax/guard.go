package kafkax

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"
)

// guardInterval là nhịp Guard hỏi mã của các topic. Client đọc không phải lúc nào cũng báo topic bị
// tạo lại: tạo lại sau hơn 20 giây thì nó im lặng mãi (LLD 02 mục 3.6). Chỉ nhịp hỏi này thấy.
// guardTimeout là hạn một lần hỏi: quá hạn thì bỏ lần đó, nên broker treo không chặn các lần sau
// (LLD 02 mục 5).
const (
	guardInterval = 10 * time.Second
	guardTimeout  = 5 * time.Second
)

// Guard canh mã của các topic mà một tiến trình dùng. Cùng tên mà khác mã nghĩa là topic đã bị xoá
// rồi tạo lại: client của tiến trình đọc và ghi theo mã cũ, nên chỉ còn cách thoát để khởi động lại.
// Một Guard cho cả tiến trình.
type Guard struct {
	cl     *kgo.Client
	adm    *kadm.Client
	topics []string
	// ids là mã thấy lần đầu của từng topic; chỉ goroutine của Run đụng tới.
	ids map[string][16]byte
}

// NewGuard tạo Guard cho topics (tên đã ghép tiền tố, trùng thì gộp). Chưa kết nối gì: việc bắt đầu
// ở Run.
func NewGuard(cfg Config, topics []string) (*Guard, error) {
	if len(cfg.Brokers) == 0 {
		return nil, ErrNoBrokers
	}
	cl, err := kgo.NewClient(cfg.opts()...)
	if err != nil {
		return nil, fmt.Errorf("create kafka topic guard: %w", err)
	}
	sorted := slices.Sorted(slices.Values(topics))
	return &Guard{cl: cl, adm: kadm.NewClient(cl), topics: slices.Compact(sorted), ids: map[string][16]byte{}}, nil
}

// Run hỏi mã các topic ngay rồi mỗi 10 giây, tới khi ctx bị huỷ (trả nil) hoặc thấy một topic đổi
// mã (ErrTopicRecreated) hay broker không trả mã (ErrNoTopicID). Lỗi nêu tên topic. Kafka không trả
// lời, hay topic chưa có hoặc đã xoá mà chưa tạo lại, thì không phải lỗi: lần sau hỏi lại. Đóng
// client trước khi trả về, nên chỉ gọi một lần.
func (g *Guard) Run(ctx context.Context) error {
	defer g.cl.Close()
	t := time.NewTicker(guardInterval)
	defer t.Stop()
	for {
		if err := g.check(ctx); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// check hỏi mã một lần, trong hạn guardTimeout, và so với mã đã nhớ.
func (g *Guard) check(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, guardTimeout)
	defer cancel()
	meta, err := g.adm.Metadata(ctx, g.topics...)
	if err != nil {
		return nil // Kafka không trả lời: việc của target là chờ, không phải của Guard
	}
	for _, name := range g.topics {
		t, ok := meta.Topics[name]
		if !ok || t.Err != nil {
			continue // chưa có, hoặc đã xoá mà chưa tạo lại: chưa biết gì
		}
		if err := g.remember(name, [16]byte(t.ID)); err != nil {
			return err
		}
	}
	return nil
}

// remember so id của topic name với mã đã thấy. Mã đầu tiên được nhớ, mã sau phải giống nó.
func (g *Guard) remember(name string, id [16]byte) error {
	if id == ([16]byte{}) {
		return fmt.Errorf("topic %s: %w", name, ErrNoTopicID)
	}
	if old, ok := g.ids[name]; ok && old != id {
		return fmt.Errorf("topic %s: %w", name, ErrTopicRecreated)
	}
	g.ids[name] = id
	return nil
}
