package kafkax

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/duongbui234/siem-go/internal/platform/atomicfile"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Tệp này giữ các mẫu đo của Fill qua lần khởi động lại (LLD 05 mục 3.6). Không có nó thì tiến trình bật lại giữa lúc đang ứ không biết
// phần chưa đọc nặng bao nhiêu, phải chia đều, và có thể tưởng còn chỗ trong khi Kafka sắp xoá phần chưa đọc (INV-01).
//
// Mất tệp, tệp hỏng hay tệp của topic khác đều chỉ là "không có trí nhớ": Fill chạy như một bản cài mới. Vì vậy không lỗi nào ở đây làm hỏng phép đo.

const (
	memoryVersion = 1
	// saveEvery là nhịp ghi. Chết đột ngột thì mất nhiều nhất chừng ấy mẫu, và chúng gộp thành một mẫu đo được bằng hiệu hai cỡ. Ghi ở mọi
	// lần đo thì lúc ứ lâu là hơn 1 MB mỗi 10 giây.
	saveEvery = time.Minute
	// maxPartitions chặn một tệp hỏng đòi cấp phát vô lý.
	maxPartitions = 10_000
)

// memory là nội dung tệp. Chỉ có số: không tên nguồn, không nội dung log.
type memory struct {
	Version int       `json:"version"`
	TopicID string    `json:"topic_id"` // hex; topic bị xoá rồi tạo lại thì mọi offset đã nhớ hết nghĩa
	SavedAt time.Time `json:"saved_at"`
	// Parts theo số thứ tự partition; nil là partition chưa đo được lần nào.
	Parts []*partMemory `json:"parts"`
}

// partMemory là backlog của một partition.
type partMemory struct {
	Start  int64 `json:"start"`
	End    int64 `json:"end"`
	Size   int64 `json:"size"`
	Leader int32 `json:"leader"`
	// Own là byte tiến trình cũ đã ghi từ lần đo cuối tới lúc lưu. Lần đo kế tiếp không được thấy ít hơn số này.
	Own     int64      `json:"own"`
	Cut     bool       `json:"cut,omitempty"`
	Origin  int64      `json:"origin"`
	Samples [][2]int64 `json:"samples"` // offset cuối, byte
	Rates   []float64  `json:"rates"`
}

// remembered chép backlog b thành dạng lưu được. written là tổng byte tiến trình đã ghi tới lúc này.
func remembered(b *backlog, written int64) *partMemory {
	m := &partMemory{
		Start: b.last.start, End: b.last.end, Size: b.last.size, Leader: b.last.leader, Own: written - b.last.written,
		Cut: b.cut, Origin: b.origin, Samples: make([][2]int64, len(b.samples)), Rates: slices.Clone(b.rates),
	}
	for i, s := range b.samples {
		m.Samples[i] = [2]int64{s.end, s.bytes}
	}
	return m
}

// check trả lỗi khi các con số không thể là của một backlog thật. Tệp do chính siem-go ghi, nhưng đĩa hỏng hay người sửa tay thì một số sai ở đây làm
// phép đo nói còn chỗ khi không còn.
func (m *partMemory) check() error {
	if m.Start < 0 || m.Origin < m.Start || m.End < m.Origin || m.Size < 0 || m.Own < 0 || len(m.Samples) > maxSamples {
		return errors.New("numbers out of range")
	}
	if len(m.Rates) == 0 || len(m.Rates) > rateWindow || slices.ContainsFunc(m.Rates, func(r float64) bool { return !(r >= 0) || math.IsInf(r, 0) }) {
		return errors.New("bad record sizes")
	}
	at := m.Origin
	for _, s := range m.Samples {
		if s[0] <= at || s[0] > m.End || s[1] < 0 {
			return errors.New("samples out of order")
		}
		at = s[0]
	}
	return nil
}

// backlog dựng lại backlog. Bộ đếm byte tự ghi của tiến trình mới bắt đầu từ 0, nên mốc cũ là số âm: hiệu hai số vẫn đúng bằng phần đã ghi từ lần đo cuối.
func (m *partMemory) backlog() backlog {
	b := backlog{
		last: reading{start: m.Start, end: m.End, size: m.Size, leader: m.Leader, written: -m.Own},
		seen: true, resumed: true, cut: m.Cut, origin: m.Origin, samples: make([]sample, len(m.Samples)), rates: m.Rates,
	}
	for i, s := range m.Samples {
		b.samples[i] = sample{end: s[0], bytes: s[1]}
	}
	return b
}

// memoryPath là tệp của phép đo này, rỗng khi không được cho chỗ lưu. Tên topic chỉ gồm chữ, số và . _ - nên dùng làm tên tệp được.
func (f *Fill) memoryPath() string {
	if f.cfg.Dir == "" {
		return ""
	}
	return filepath.Join(f.cfg.Dir, "queue-"+f.cfg.Topic+".json")
}

// load đọc tệp của lần chạy trước vào f.recalled, chờ lần đo đầu tiên nói đó có đúng là topic này không. Tệp vắng thì im lặng, tệp hỏng thì log rồi bỏ qua.
// Gọi một lần, trước lần đo đầu tiên.
func (f *Fill) load(ctx context.Context) {
	path := f.memoryPath()
	if path == "" {
		return
	}
	m, err := readMemory(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		f.log.WarnContext(ctx, "kafka queue history is unreadable, starting without it", logging.KeyTopic, f.cfg.Topic, logging.KeyFile, path, logging.KeyError, err)
	default:
		f.recalled = m
	}
}

// readMemory đọc và kiểm một tệp. Một partition sai là bỏ cả tệp: không có lý do gì để tin phần còn lại.
func readMemory(path string) (*memory, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // G304: tên tệp ghép từ state_dir và tên topic của cấu hình
	if err != nil {
		return nil, err
	}
	var m memory
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	if m.Version != memoryVersion {
		return nil, fmt.Errorf("version %d, want %d", m.Version, memoryVersion)
	}
	if len(m.Parts) > maxPartitions {
		return nil, fmt.Errorf("%d partitions", len(m.Parts))
	}
	for i, p := range m.Parts {
		if p == nil {
			continue
		}
		if err := p.check(); err != nil {
			return nil, fmt.Errorf("partition %d: %w", i, err)
		}
	}
	return &m, nil
}

// recall đặt trí nhớ đã đọc vào các partition chưa đo lần nào, nếu nó là của đúng topic id; không thì bỏ. Chỉ có tác dụng một lần. Gọi khi đang giữ mu, trước khi
// ghi nhận lần đo đầu tiên biết được mã topic.
func (f *Fill) recall(id [16]byte, now time.Time) {
	m := f.recalled
	f.recalled = nil
	if m == nil || m.TopicID != hex.EncodeToString(id[:]) {
		return
	}
	for i, p := range m.Parts {
		if p == nil {
			continue
		}
		if at := f.part(int32(i)); !at.backlog.seen { //nolint:gosec // G115: readMemory đã chặn số partition
			at.backlog = p.backlog()
		}
	}
	f.recalledAge = max(now.Sub(m.SavedAt), 1) // đồng hồ lùi thì vẫn là "có dùng"
}

// save ghi các mẫu ra tệp, mỗi saveEvery nhiều nhất một lần; last là lần cuối trước khi tắt và luôn ghi. Chưa có lần đo đủ nào thì chưa ghi, để không đè một trí nhớ
// tốt bằng một trí nhớ trống. Ghi hỏng thì log một lần cho tới khi ghi lại được. Chỉ goroutine của Run gọi.
func (f *Fill) save(ctx context.Context, last bool) {
	path, now := f.memoryPath(), time.Now()
	if path == "" || !last && now.Sub(f.saved) < saveEvery {
		return
	}
	f.mu.Lock()
	if !f.ready {
		f.mu.Unlock()
		return
	}
	m := memory{Version: memoryVersion, TopicID: hex.EncodeToString(f.topic[:]), SavedAt: now.UTC(), Parts: make([]*partMemory, len(f.parts))}
	for i := range f.parts {
		if p := &f.parts[i]; p.backlog.seen {
			m.Parts[i] = remembered(&p.backlog, p.written)
		}
	}
	f.mu.Unlock() // phần còn lại là JSON và đĩa: người ghi không phải chờ

	raw, err := json.Marshal(m)
	if err == nil {
		err = atomicfile.Write(path, raw, 0o600)
	}
	f.saved = now // hỏng cũng tính: đĩa đầy thì thử lại sau một phút, không phải mỗi 10 giây
	if err != nil && !f.unsaved {
		f.log.WarnContext(ctx, "kafka queue history could not be saved; a restart during a backlog would have to guess",
			logging.KeyTopic, f.cfg.Topic, logging.KeyFile, path, logging.KeyError, err)
	}
	f.unsaved = err != nil
}
