package enrich

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/duongbui234/siem-go/internal/enrich/mmdb"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Thay tệp GeoIP khi đang chạy (LLD 11d mục 6.1). Tệp mới được đọc và kiểm xong mới đổi một con trỏ; người tra không
// khoá, không chờ, và không bao giờ thấy nửa tệp này nửa tệp kia.

// reloadEvery là nhịp xét lại tệp trên đĩa. Một lượt không có gì đổi chỉ tốn hai lời gọi stat.
const reloadEvery = 30 * time.Second

// Problem là vì sao tệp trên đĩa không phải là tệp đang dùng. Giá trị của nó nằm trong siem.geoip_status.
type Problem string

// Các vấn đề của một tệp.
const (
	ProblemNone    Problem = ""        // tệp trên đĩa đang được dùng
	ProblemMissing Problem = "missing" // không có tệp
	ProblemBroken  Problem = "broken"  // không đọc được, hỏng hay sai loại
	ProblemShrunk  Problem = "shrunk"  // cây tìm nhỏ hơn một nửa bản đang dùng
)

// Status là tình trạng một tệp ở lượt xét gần nhất.
type Status struct {
	Kind    Kind
	Path    string
	Problem Problem
	Since   time.Time // lúc vấn đề hiện tại bắt đầu; zero khi không có
	Built   time.Time // giờ dựng của tệp đang dùng; zero khi chưa dùng tệp nào
}

// Store giữ hai tệp GeoIP của một tiến trình và thay chúng khi tệp trên đĩa đổi. Current gọi được từ mọi goroutine mà
// không khoá; Reload và Status dùng chung một khoá, nên gọi đồng thời được nhưng chờ nhau.
type Store struct {
	log     *slog.Logger
	metrics *Metrics
	current atomic.Pointer[Snapshot]

	mu    sync.Mutex // giữ suốt một lượt xét, gồm cả lúc đọc tệp
	files []*watched
}

// watched là một tệp đang canh. Chỉ đọc và sửa khi giữ Store.mu.
type watched struct {
	kind    Kind
	path    string
	stamp   fs.FileInfo  // tệp đã xét lần gần nhất, dùng được hay không; nil khi không có tệp
	reader  *mmdb.Reader // bản đang dùng; nil khi chưa nạp được bản nào
	problem Problem
	since   time.Time
}

// Open đọc hai tệp và trả Store đã có bản chụp đầu. Không trả lỗi: tệp thiếu hay hỏng chỉ được ghi log, loại đó để
// trống, và log vẫn được nhận (INV-15). Đường dẫn rỗng là không dùng loại đó. Chặn khi đọc đĩa, hàng trăm mili giây với
// tệp thành phố. m bắt buộc, không được nil. Muốn tệp được thay khi đang chạy thì người gọi chạy thêm Watch.
func Open(files Files, log *slog.Logger, m *Metrics) *Store {
	s := &Store{log: log, metrics: m}
	for i, path := range [...]string{files.City, files.ASN} {
		if path != "" {
			s.files = append(s.files, &watched{kind: Kinds[i], path: path})
		}
	}
	s.current.Store(newSnapshot(nil, nil, m))
	s.Reload()
	return s
}

// Current trả bản chụp đang dùng. Người gọi lấy một lần cho mỗi sự kiện, để hai địa chỉ của sự kiện đó tra cùng một bản.
func (s *Store) Current() *Snapshot { return s.current.Load() }

// Watch xét lại các tệp mỗi 30 giây cho tới khi ctx huỷ. Chặn; người gọi chạy nó trong goroutine riêng. Một lượt đang
// đọc tệp thì chạy nốt rồi mới dừng: đọc tệp trên đĩa không huỷ ngang được, và chỉ mất dưới một giây.
func (s *Store) Watch(ctx context.Context) {
	ticker := time.NewTicker(reloadEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.Reload()
		}
	}
}

// Reload xét mọi tệp một lượt và đổi bản chụp nếu có tệp mới dùng được. Tệp không đổi từ lượt trước thì không đọc, kể cả
// tệp đang hỏng: đọc lại 120 MB mỗi 30 giây chỉ để thấy nó vẫn hỏng là phí.
func (s *Store) Reload() {
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := false
	for _, f := range s.files {
		if s.check(f) {
			changed = true
		}
	}
	if changed {
		var readers [len(Kinds)]*mmdb.Reader
		for _, f := range s.files {
			for i, kind := range Kinds {
				if f.kind == kind {
					readers[i] = f.reader
				}
			}
		}
		// Bản chụp mới có bộ nhớ đệm mới, nên không giá trị nào của tệp cũ được trả ra nữa. Bản cũ được bộ gom rác dọn
		// khi người tra cuối cùng bỏ nó.
		s.current.Store(newSnapshot(readers[0], readers[1], s.metrics))
	}
}

// Status trả tình trạng từng tệp đang canh, theo thứ tự thành phố rồi nhà mạng.
func (s *Store) Status() []Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Status, len(s.files))
	for i, f := range s.files {
		out[i] = Status{Kind: f.kind, Path: f.path, Problem: f.problem, Since: f.since}
		if f.reader != nil {
			out[i].Built = f.reader.Metadata().Built
		}
	}
	return out
}

// check xét một tệp và trả true khi bản đang dùng của nó đổi. Người gọi giữ s.mu. Mọi đường hỏng giữ nguyên bản đang
// dùng: mất một lần cập nhật nhẹ hơn mất vị trí của mọi sự kiện.
func (s *Store) check(f *watched) bool {
	info, err := os.Stat(f.path)
	if errors.Is(err, fs.ErrNotExist) {
		s.unreadable(f, ProblemMissing, nil)
		return false
	}
	if err != nil {
		s.unreadable(f, ProblemBroken, err)
		return false
	}
	if Unchanged(f.stamp, info) {
		return false
	}
	// Dấu lấy trước khi đọc: tệp đổi trong lúc đọc thì lượt sau thấy khác dấu và đọc lại.
	f.stamp = info
	r, err := open(f.kind, f.path)
	switch {
	case errors.Is(err, fs.ErrNotExist): // bị xoá giữa stat và lúc đọc
		s.unreadable(f, ProblemMissing, nil)
	case err != nil:
		s.reject(f, ProblemBroken, err)
	case f.reader != nil && Shrunk(r.Metadata(), f.reader.Metadata()):
		s.reject(f, ProblemShrunk, fmt.Errorf("the new file has %d search tree nodes, the one in use has %d",
			r.Metadata().NodeCount, f.reader.Metadata().NodeCount))
	default:
		f.reader, f.problem, f.since = r, ProblemNone, time.Time{}
		s.log.Info("geoip database loaded", logging.KeyGeoIP, f.kind, logging.KeyPath, f.path)
		return true
	}
	return false
}

// unreadable ghi nhận rằng không lấy được tệp (không có, hay stat lỗi). Lượt nào cũng gặp lại, nên chỉ ghi log khi tình
// trạng đổi. Bỏ dấu để tệp quay lại, kể cả đúng tệp cũ, được đọc lại.
func (s *Store) unreadable(f *watched, p Problem, err error) {
	f.stamp = nil
	if f.problem == p {
		return
	}
	f.problem, f.since = p, time.Now()
	if p == ProblemMissing {
		if f.reader != nil {
			s.log.Warn("geoip file is gone; the copy in memory stays in use", logging.KeyGeoIP, f.kind, logging.KeyPath, f.path)
		} else {
			s.log.Warn("geoip file is missing; events will carry no data from it", logging.KeyGeoIP, f.kind, logging.KeyPath, f.path)
		}
		return
	}
	s.log.Warn("geoip file cannot be examined", logging.KeyGeoIP, f.kind, logging.KeyPath, f.path, logging.KeyError, err)
}

// reject ghi nhận một tệp đã đọc mà không dùng được. Mỗi phiên bản tệp chỉ tới đây một lần (dấu đã đổi), nên đếm và ghi
// log mỗi lần.
func (s *Store) reject(f *watched, p Problem, err error) {
	if f.problem != p {
		f.problem, f.since = p, time.Now()
	}
	s.metrics.reloadFailures.WithLabelValues(string(f.kind)).Inc()
	if f.reader != nil {
		s.log.Warn("new geoip file was rejected; the previous one stays in use",
			logging.KeyGeoIP, f.kind, logging.KeyPath, f.path, logging.KeyError, err)
	} else {
		s.log.Warn("geoip file cannot be used; events will carry no data from it",
			logging.KeyGeoIP, f.kind, logging.KeyPath, f.path, logging.KeyError, err)
	}
}

// Unchanged báo tệp đang nằm ở đường dẫn đúng là tệp đã xét: cùng inode, cùng cỡ, cùng giờ sửa. Đổi tên đè (cách
// siem-go ghi) đổi inode; chép đè tại chỗ đổi cỡ hay giờ sửa. before nil là chưa xét tệp nào. Gói geoupdate dùng cùng
// phép so này để không đọc lại tệp không đổi.
func Unchanged(before, now fs.FileInfo) bool {
	return before != nil && os.SameFile(before, now) && before.Size() == now.Size() && before.ModTime().Equal(now.ModTime())
}

// Shrunk báo tệp next có cây tìm nhỏ hơn một nửa tệp current. Số nút của cây tăng giảm theo số dải địa chỉ, nên đây là
// dấu hiệu rẻ của một tệp bị cụt nội dung hay nhầm bộ nhỏ (LLD 11d mục 6.1). Dùng cả lúc thay tệp lẫn lúc kiểm tệp vừa
// tải về.
func Shrunk(next, current mmdb.Metadata) bool {
	return next.NodeCount*2 < current.NodeCount
}
