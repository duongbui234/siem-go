package audit

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
)

// Gộp các dòng "bị từ chối" (LLD 07 mục 3.6). Đăng nhập sai và thiếu quyền không đổi gì, và người lạ gây ra được bao
// nhiêu tuỳ thích; ghi mỗi lần một dòng thì ai cũng làm đầy được một bảng không bao giờ được dọn, và chiếm khoá
// kiểm toán mà việc đóng cảnh báo cũng cần.

const (
	// FoldWindow là một cửa sổ gộp.
	FoldWindow = 10 * time.Minute

	foldPerPair = 5   // dòng riêng của một cặp (việc, người, địa chỉ) trong một cửa sổ
	foldRows    = 200 // dòng riêng và dòng tổng của cả tiến trình trong một cửa sổ, chưa kể dòng chung
	foldTimeout = 5 * time.Second

	// overflowActor mang dấu ':' nên không trùng tên đăng nhập nào.
	overflowActor  = "api:overflow"
	overflowAction = "audit.overflow"
)

// foldDetail là detail của một dòng tổng.
type foldDetail struct {
	Count int       `json:"count"` // số lần dòng này đại diện
	Since time.Time `json:"since"` // đầu cửa sổ
}

// Folded trả số lần bị từ chối mà r đại diện khi r là một dòng tổng, và 0 khi r là đúng một lần.
func (r Row) Folded() int64 {
	var d foldDetail
	if r.Result != Denied || json.Unmarshal([]byte(r.Detail), &d) != nil || d.Since.IsZero() {
		return 0 // detail của việc khác cũng có thể có khoá "count", mang nghĩa khác
	}
	return int64(d.Count)
}

// foldKey nhận ra một cặp. who là SHA-256 của chữ người gọi đưa: dài cố định, và chữ đó không nằm lại trong bộ nhớ.
type foldKey struct {
	action string
	who    [sha256.Size]byte
	from   netip.Prefix
}

// foldPair là số đếm của một cặp trong cửa sổ đang mở.
type foldPair struct {
	entry   Entry // dòng đầu của cặp, làm mẫu cho dòng tổng
	written int   // dòng riêng đã ghi
	held    int   // số lần chờ vào dòng tổng; lớn hơn 0 nghĩa là đã giữ một chỗ trong foldRows
}

// Folder ghi những lần bị từ chối, có trần: mỗi cặp 5 dòng rồi một dòng tổng, cả tiến trình 200 dòng mỗi cửa sổ rồi
// một dòng chung. Phần đang cộng dồn nằm trong bộ nhớ: tiến trình bị giết thì mất con số, không mất dòng đã ghi.
// Dùng đồng thời được.
type Folder struct {
	write func(context.Context, Entry) error
	log   *slog.Logger

	mu    sync.Mutex
	pairs map[foldKey]*foldPair
	rows  int // dòng đã ghi hay đã giữ chỗ trong cửa sổ này, tối đa foldRows
	extra int // số lần không còn chỗ cho dòng riêng
	since time.Time
}

// Writer trả hàm ghi một dòng trong giao dịch riêng của nó trên db, cho những dòng không đi cùng thay đổi nào.
func Writer(db pgdb.Beginner) func(context.Context, Entry) error {
	return func(ctx context.Context, e Entry) error {
		return Do(ctx, db, func(pgx.Tx) (Entry, error) { return e, nil })
	}
}

// NewFolder trả Folder ghi từng dòng bằng write (thường là Writer). Phải chạy Run để dòng tổng được ghi.
func NewFolder(write func(context.Context, Entry) error, log *slog.Logger) *Folder {
	return &Folder{write: write, log: log, pairs: map[foldKey]*foldPair{}, since: time.Now()}
}

// Denied ghi một lần bị từ chối; e.Result được đặt thành Denied. typed tách các cặp: tên người gọi đã gõ, dù e.Actor
// chỉ ghi "unknown". Nó KHÔNG được ghi ra đâu cả. Tách theo chữ đã gõ chứ không theo e.Actor để tên có thật và tên
// không có được đối xử y như nhau: nếu mọi tên lạ chung một cặp thì sau 5 lần chúng hết ghi dòng và trả lời nhanh
// hơn, và đồng hồ cho người lạ biết tên nào có thật.
//
// Lần được ghi ngay thì chặn tới khi ghi xong. ctx huỷ không dừng lần ghi: người lạ đóng kết nối ngay sau khi sai
// không được làm mất dấu của họ.
func (f *Folder) Denied(ctx context.Context, typed string, e Entry) {
	e.Result = Denied
	key := foldKey{action: e.Action, who: sha256.Sum256([]byte(typed)), from: AddressGroup(e.ClientIP)}

	write := false
	f.mu.Lock()
	p := f.pairs[key]
	switch {
	case p != nil && p.held > 0:
		p.held++
	case f.rows >= foldRows:
		f.extra++ // không tạo cặp mới ở đây, nên map không lớn quá foldRows phần tử
	case p == nil:
		f.pairs[key] = &foldPair{entry: e, written: 1}
		f.rows++
		write = true
	case p.written < foldPerPair:
		p.written++
		f.rows++
		write = true
	default:
		p.held = 1
		f.rows++
	}
	f.mu.Unlock()

	if write {
		f.put(context.WithoutCancel(ctx), e, 1)
	}
}

// Run ghi các dòng tổng mỗi khi một cửa sổ hết, và ghi nốt khi ctx bị huỷ rồi mới trả về. Chỉ gọi một lần. Người gọi
// huỷ ctx SAU khi đã thôi nhận yêu cầu, không thì lần bị từ chối cuối không được ghi.
func (f *Folder) Run(ctx context.Context) {
	t := time.NewTicker(FoldWindow)
	defer t.Stop()
	// Cả một lượt ghi có chung một hạn: PostgreSQL chết thì tắt vẫn xong sau foldTimeout, không phải 200 lần hạn đó.
	flush := func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), foldTimeout)
		defer cancel()
		f.flush(ctx)
	}
	for {
		select {
		case <-t.C:
			flush()
		case <-ctx.Done():
			flush()
			return
		}
	}
}

// flush đóng cửa sổ đang mở, mở cửa sổ mới, rồi ghi dòng tổng của từng cặp và dòng chung. Ghi ngoài khoá, để một kho
// chậm không chặn Denied. Một lần ghi hỏng thì thôi thử, các con số còn lại chuyển hết sang cửa sổ mới.
func (f *Folder) flush(ctx context.Context) {
	f.mu.Lock()
	pairs, extra, since := f.pairs, f.extra, f.since
	f.pairs, f.rows, f.extra, f.since = map[foldKey]*foldPair{}, 0, 0, time.Now()
	f.mu.Unlock()

	broken := false
	write := func(e Entry, count int) {
		if broken {
			f.keep(count)
			return
		}
		broken = !f.put(ctx, e, count)
	}
	for _, p := range pairs {
		if p.held == 0 {
			continue
		}
		e := p.entry
		e.RequestID = "" // dòng tổng không thuộc một yêu cầu nào
		e.Detail = foldDetail{Count: p.held, Since: since.UTC()}
		write(e, p.held)
	}
	if extra > 0 {
		write(Entry{
			Actor: overflowActor, Action: overflowAction, Result: Denied,
			Detail: foldDetail{Count: extra, Since: since.UTC()},
		}, extra)
	}
}

// put ghi một dòng đại diện cho count lần và báo có ghi được không. Ghi hỏng thì count được giữ lại cho dòng chung,
// nên con số không mất khi PostgreSQL chớp.
func (f *Folder) put(ctx context.Context, e Entry, count int) bool {
	ctx, cancel := context.WithTimeout(ctx, foldTimeout)
	defer cancel()
	if err := f.write(ctx, e); err != nil {
		f.log.WarnContext(ctx, "audit of a refused request failed, counted for later", logging.KeyError, err)
		f.keep(count)
		return false
	}
	return true
}

// keep cộng count vào số của dòng chung trong cửa sổ đang mở.
func (f *Folder) keep(count int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.extra += count
}

// AddressGroup gộp địa chỉ để đếm: một máy IPv6 có cả một /64 để đổi địa chỉ, nên đếm theo từng địa chỉ thì không
// đếm được gì. Địa chỉ không đọc được (zero) là một nhóm riêng.
func AddressGroup(a netip.Addr) netip.Prefix {
	a = a.Unmap().WithZone("")
	bits := 32
	if a.Is6() {
		bits = 64
	}
	p, err := a.Prefix(bits)
	if err != nil {
		return netip.Prefix{} // chỉ xảy ra với địa chỉ zero
	}
	return p
}
