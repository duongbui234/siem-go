package kafkax

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/duongbui234/siem-go/internal/platform/logging"
)

const (
	// fillInterval là nhịp đo. Ngắn hơn thì mẫu mịn hơn mà gần như không đáng gì: phần ghi giữa hai lần đo
	// đã được Hook đếm từng byte.
	fillInterval = 10 * time.Second
	// fillTimeout là hạn của một lần đo, để Kafka treo không làm lỡ các nhịp sau.
	fillTimeout = 5 * time.Second
	// blindAfter là lúc mất số đo thành chuyện phải có người xem (ADR-0042).
	blindAfter = 5 * time.Minute
)

// Các ngưỡng của mức đầy, tính theo retention.bytes của partition đầy nhất (LLD 05 mục 3.6 và 5).
const (
	// stopRatio là ngưỡng dừng ghi. Kafka chỉ xoá một đoạn khi phần còn lại vẫn đủ retention.bytes, nên
	// phần chưa đọc còn dưới 100% là chưa bị đụng; 10% còn lại trả cho sai số.
	stopRatio = 0.90
	// roughRatio thay stopRatio khi còn phải chia đều phần có từ trước lần đo đầu tiên.
	roughRatio = 0.70
	// reopenGap là khoảng phải xuống dưới ngưỡng dừng mới mở lại: 80%, hay 60% khi còn chia đều. Không có
	// khoảng này thì cửa đóng mở liên tục quanh đúng một mức.
	reopenGap = 0.10
)

// Các ngưỡng chỗ trống của ổ đĩa, byte.
const (
	gigabyte   = 1_000_000_000
	diskWarn   = 15 * gigabyte
	diskStop   = 5 * gigabyte
	diskReopen = 6 * gigabyte
)

const (
	// batchHeader là phần đầu của một lô bản ghi Kafka. franz-go báo cỡ sau nén mà không tính nó; cộng vào
	// thì tổng khớp đúng từng byte với cỡ broker báo.
	batchHeader = 61

	// historyStep và historyWindow là nhịp và độ dài của phần quá khứ dùng để dự báo; trendSpan là quãng
	// gần nhất mà hàng đợi cũng phải đang tăng. Có trendSpan thì hàng đợi vừa quay đầu giảm không còn bị
	// báo là sắp đầy suốt một giờ sau đó.
	historyStep   = time.Minute
	historyWindow = time.Hour
	trendSpan     = 5 * time.Minute
	// maxForecast là dự báo xa nhất còn đáng nói; xa hơn thì coi như đứng yên.
	maxForecast = 30 * 24 * time.Hour
)

// alarms là các mức đầy có dòng log riêng, mỗi mức một lần. Xuống dưới mức đó reopenGap thì lần sau chạm
// lại mới log tiếp.
var alarms = []struct {
	ratio float64
	level slog.Level
}{
	{0.50, slog.LevelWarn},
	{0.80, slog.LevelError},
	{stopRatio, slog.LevelError},
}

// FillConfig nói phép đo canh topic nào, và ai phải đọc xong thì phần đó mới là đã đọc.
type FillConfig struct {
	// Kafka dùng cho kết nối riêng của phép đo, không chung với người ghi: người ghi nghẽn thì vẫn đo được.
	Kafka Config
	// Topic là topic mà người dùng Fill ghi vào, đã ghép tiền tố.
	Topic string
	// Readers là các nhóm phải đọc xong; nhóm chậm nhất quyết định. Nhóm chưa chốt gì thì coi như chưa
	// đọc gì. Nhóm nào chậm mà không được phép làm ngừng nhận log thì đừng đưa vào đây.
	Readers []string
	// Writers trả số tiến trình đang cùng ghi topic này; nil hay số dưới 1 nghĩa là một. Fill chỉ đếm được byte của chính nó,
	// nên mỗi byte đó được tính ngần ấy lần: mất số đo thì các bên cộng lại vẫn không vượt ngưỡng (TD-37). Số được phép đổi
	// giữa chừng (LLD 15b mục 3.3). Hàm được gọi khi Fill đang giữ khoá, từ nhiều goroutine: không được chặn, không được gọi
	// ngược lại Fill.
	Writers func() int
	// Disk bật việc đóng khi ổ của Kafka gần hết chỗ. Chỉ ingest bật: những target phía sau dừng theo thì
	// phần đã nhận không bao giờ vào kho để Kafka dọn được.
	Disk bool
	// Dir là chỗ giữ các mẫu đo qua lần khởi động lại (state_dir), riêng cho mỗi máy; rỗng là không giữ, và khởi động lại giữa lúc đang ứ thì phải đoán.
	Dir string
}

// ErrFillConfig là lỗi NewFill khi thiếu topic hay nhóm đọc: không có nhóm thì mọi thứ trông như đã đọc,
// và phép đo canh vào khoảng không.
var ErrFillConfig = errors.New("kafka queue measurement needs a topic and at least one reader group")

// Fill đo hàng đợi của một topic đầy bao nhiêu: số byte chưa đọc chia cho số byte Kafka hứa giữ. Người
// ghi topic đó hỏi Open hay Wait trước khi nhận thêm việc, để Kafka không bao giờ phải xoá phần chưa đọc
// (INV-01, ADR-0021).
//
// Con số có hai phần. Phần đo: mỗi 10 giây hỏi Kafka một lần. Phần tự đếm: số byte tiến trình này đã ghi
// từ lần đo đó, do Hook đếm, cộng phần còn nằm trong bộ đệm của producer. Phần tự đếm luôn được cộng, nên
// một đợt lũ giữa hai lần đo vẫn thấy được, và mất số đo không cần nhánh xử lý riêng: con số cứ tăng theo
// phần tự ghi, tới ngưỡng thì dừng (ADR-0042).
//
// Chỉ hỏi Kafka, không cần PostgreSQL hay ClickHouse (INV-15). Mọi phương thức dùng đồng thời được; Run
// chỉ gọi một lần.
type Fill struct {
	cfg  FillConfig
	log  *slog.Logger
	disk prometheus.Gauge // dùng chung giữa các Fill của tiến trình
	born time.Time

	// mu bảo vệ mọi trường dưới. Nó chỉ được giữ trong lúc tính, không bao giờ trong lúc hỏi Kafka hay ghi
	// log. Dùng một Mutex thay cho nhiều biến atomic vì Open đọc mười mấy số phải khớp nhau rồi
	// còn đổi trạng thái đóng mở (bài học 09 có số đo).
	mu    sync.Mutex
	parts []part
	topic [16]byte // mã topic thấy ở lần đo đầu tiên
	limit int64    // retention.bytes; -1 là không giới hạn
	// ready: đã có ít nhất một lần đo đủ mọi partition. Chưa có thì chưa có con số nào để cộng tiếp.
	ready bool
	// pending trả số byte đã nhận mà Kafka chưa xác nhận: bộ đệm của producer (Hook), hay con số rộng hơn
	// mà người ghi đưa (CountHeld). nil khi chưa ai gắn.
	pending func() int64
	// full và diskFull là hai lý do đang đóng, tách nhau vì mỗi lý do có ngưỡng mở lại riêng. why là câu
	// nói lý do, rỗng là đang mở; nó được dựng sẵn để Open không phải cấp phát.
	full, diskFull bool
	why            string
	usable         int64 // chỗ trống của ổ ở lần đo cuối; -1 khi không biết
	// kept là giờ của bản ghi cũ nhất ở partition giữ được ít giờ nhất; zero khi không biết.
	kept    time.Time
	history []point
	// changed đóng sau mỗi lần đo rồi được thay bằng kênh mới, để đánh thức mọi người đang Wait.
	changed chan struct{}
	// measured đóng một lần, khi ready thành true.
	measured chan struct{}
	// recalled là trí nhớ của lần chạy trước, chờ lần đo đầu tiên; nil là không có hay đã dùng.
	recalled *memory
	// recalledAge là tuổi của trí nhớ vừa được dùng, chờ report log; 0 là không có gì để log.
	recalledAge time.Duration

	// Các trường dưới nhớ điều đã log, để mỗi chuyện chỉ một dòng. Chỉ goroutine của Run đụng tới.
	alarmed int       // số mức của alarms đã log mà chưa xuống lại
	diskLow bool      // đã log ổ đĩa sắp hết
	failing bool      // đã log lần đo hỏng
	blind   bool      // đã log mất số đo quá lâu
	saved   time.Time // lần ghi trí nhớ gần nhất
	unsaved bool      // đã log lần ghi trí nhớ hỏng
}

// part là một partition: phần đo được và phần tự đếm.
type part struct {
	backlog          backlog
	unread           unreadPart // ở lần đo cuối
	written, records int64      // tổng byte và số bản ghi tiến trình này đã ghi, chỉ tăng
	base             int64      // written ngay trước lần đo cuối
	// writers là số bên ghi lớn nhất thấy từ lần đo cuối. Một bên chết giữa lúc mất số đo thì phần nó đã ghi vẫn nằm trong Kafka
	// mà không ai còn đếm; nhân với số bên còn sống là quên phần đó, và tổng vượt ngưỡng (LLD 15b mục 3.3).
	writers int
	at      time.Time
}

// point là mức đầy tại một lúc, cho phép dự báo.
type point struct {
	at    time.Time
	ratio float64
}

// view là điều một lần đo hỏi được. Partition nào vắng trong bounds hay sizes thì giữ số cũ.
type view struct {
	bounds Bounds
	sizes  Sizes
	read   map[int32]int64 // offset mà mọi nhóm đã đọc xong; vắng là có nhóm chưa chốt gì
	limit  int64
	oldest map[int32]time.Time
}

// NewFill tạo phép đo cho một topic và đăng ký số đo của nó vào reg. reg nil là chỉ xem: không số đo nào được đăng ký, dành cho
// tiến trình không ghi topic đó mà cần biết nó đầy tới đâu (Status). Chưa kết nối gì: Run mở và đóng kết
// nối của nó, nên người gọi bỏ dở trước Run không phải dọn; thiếu broker cũng chỉ lộ ra ở Run. Tới lần đo
// đầu tiên thì Open trả false. Lỗi khi thiếu topic hay nhóm đọc, hay khi trùng số đo.
func NewFill(cfg FillConfig, log *slog.Logger, reg prometheus.Registerer) (*Fill, error) {
	if cfg.Topic == "" || len(cfg.Readers) == 0 {
		return nil, ErrFillConfig
	}
	disk, err := diskGauge(reg)
	if err != nil {
		return nil, err
	}
	f := &Fill{cfg: cfg, log: log, disk: disk, born: time.Now(), usable: -1, changed: make(chan struct{}), measured: make(chan struct{})}
	f.why = "kafka queue " + cfg.Topic + " has not been measured yet"
	if reg == nil {
		return f, nil
	}
	if err := reg.Register(newFillCollector(f)); err != nil {
		return nil, fmt.Errorf("register queue metrics of topic %s: %w", cfg.Topic, err)
	}
	return f, nil
}

// Run đo ngay rồi đo lại mỗi 10 giây, tới khi ctx huỷ (trả nil). Đo hỏng không phải lỗi của Run: con số
// cũ được giữ và cộng thêm phần tự ghi. Chờ Config.Ready trước, vì topic chưa kiểm xong thì chưa ai ghi
// gì. Lỗi chỉ khi không tạo được client. Chặn suốt đời tiến trình.
func (f *Fill) Run(ctx context.Context) error {
	insp, err := NewInspector(f.cfg.Kafka)
	if err != nil {
		return err
	}
	defer insp.Close()
	if Await(ctx, f.cfg.Kafka.Ready) != nil {
		return nil
	}
	f.load(ctx)
	f.loop(ctx, func(ctx context.Context) (view, error) { return ask(ctx, insp, f.cfg) })
	return nil
}

// loop là vòng đo của Run, tách ra để test đưa vào một Kafka giả và đồng hồ giả. fillTimeout ngắn hơn
// nhịp đo, nên một lần đo treo không lấn sang nhịp sau. Lúc tắt thì lưu lại những gì vừa đo.
func (f *Fill) loop(ctx context.Context, look func(context.Context) (view, error)) {
	t := time.NewTicker(fillInterval)
	defer t.Stop()
	for {
		f.measure(ctx, look)
		select {
		case <-ctx.Done():
			f.save(ctx, true)
			return
		case <-t.C:
		}
	}
}

// ask hỏi Kafka mọi thứ cho một lần đo. Thứ tự có nghĩa: mỗi bước chỉ được sai về phía thấy nhiều phần
// chưa đọc hơn thật. Hỏi "đã đọc tới đâu" trước thì phần đọc thêm trong lúc đo chưa được tính. Hỏi cỡ
// trước offset cuối thì bản ghi tới giữa hai câu rơi vào mẫu sau, chứ không lọt vào một mẫu sắp bị bỏ.
// Một broker từ chối kết nối thì kết quả thiếu các partition nó dẫn đầu và lỗi khác nil. Broker đó đang
// giữ nhóm đọc, hay treo tới hết hạn của ctx, thì cả lần đo hỏng.
func ask(ctx context.Context, insp *Inspector, cfg FillConfig) (view, error) {
	var v view
	var err error
	for i, group := range cfg.Readers {
		read, err := insp.Committed(ctx, group, cfg.Topic)
		if err != nil {
			return view{}, err
		}
		if i == 0 {
			v.read = read
		} else {
			v.read = slowest(v.read, read)
		}
	}
	if v.limit, err = insp.RetentionBytes(ctx, cfg.Topic); err != nil {
		return view{}, err
	}
	var sizeErr, boundErr error
	v.sizes, sizeErr = insp.Sizes(ctx, cfg.Topic)
	v.bounds, boundErr = insp.Bounds(ctx, cfg.Topic, time.Time{})
	// Chỉ để hiện số giờ còn giữ: hỏi không được thì số đó vắng, phép đo vẫn đủ. Hỏi sau cùng để nó không
	// ăn vào hạn của các câu trên.
	v.oldest, _ = insp.Oldest(ctx, cfg.Topic)
	return v, errors.Join(sizeErr, boundErr)
}

// slowest trả offset nhỏ hơn của hai nhóm ở từng partition; một nhóm chưa chốt thì partition đó vắng mặt.
func slowest(a, b map[int32]int64) map[int32]int64 {
	out := map[int32]int64{}
	for p, at := range a {
		if other, ok := b[p]; ok {
			out[p] = min(at, other)
		}
	}
	return out
}

// measure là một nhịp đo: hỏi, ghi nhận, rồi log những gì vừa đổi. Bộ đếm byte tự ghi được chụp TRƯỚC khi
// hỏi: lô nào vào Kafka trong lúc hỏi thì bị đếm hai lần, chứ không lô nào bị bỏ sót.
func (f *Fill) measure(ctx context.Context, look func(context.Context) (view, error)) {
	written := f.writtenSoFar()
	lookCtx, cancel := context.WithTimeout(ctx, fillTimeout)
	v, err := look(lookCtx)
	cancel()
	if ctx.Err() != nil {
		return // đang tắt: lỗi, nếu có, là do chính ta huỷ
	}
	if err = f.record(v, err, written); err == nil {
		f.disk.Set(knownBytes(v.sizes.Usable))
	}
	f.report(ctx, err)
	f.save(ctx, false)
}

// writtenSoFar chụp bộ đếm byte tự ghi của mọi partition.
func (f *Fill) writtenSoFar() []int64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]int64, len(f.parts))
	for i := range f.parts {
		out[i] = f.parts[i].written
	}
	return out
}

// record ghi nhận kết quả một lần hỏi. Hỏi hỏng ở vài partition thì các partition kia vẫn lấy số mới; chỉ
// lần đo đủ mới mở cửa lần đầu. Trả lỗi của lần đo: lỗi đưa vào, hay ErrTopicRecreated khi mã topic đã
// đổi, vì khi đó mọi offset đã nhớ hết nghĩa (Guard sẽ dừng tiến trình).
func (f *Fill) record(v view, err error, written []int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	var none [16]byte
	if v.bounds.TopicID != none && f.topic != none && v.bounds.TopicID != f.topic {
		return fmt.Errorf("measure topic %s: %w", f.cfg.Topic, ErrTopicRecreated)
	}
	now := time.Now()
	if v.bounds.TopicID != none {
		f.recall(v.bounds.TopicID, now)
	}
	for id, end := range v.bounds.End {
		size, ok := v.sizes.Bytes[id]
		if !ok {
			continue
		}
		p := f.part(id)
		p.base = 0
		if int(id) < len(written) {
			p.base = written[id]
		}
		p.writers = 0 // phần của mọi bên tới lúc này đã nằm trong số đo; standing đặt lại ngay dưới đây
		p.backlog.observe(reading{start: v.bounds.Start[id], end: end, size: size, leader: v.sizes.Leader[id], written: p.base})
		p.unread = p.backlog.unread(v.read[id]) // nhóm chưa chốt thì là 0: chưa đọc gì
		p.at = now
	}
	if err == nil {
		if !f.ready {
			close(f.measured)
		}
		f.topic, f.limit, f.usable, f.ready = v.bounds.TopicID, v.limit, v.sizes.Usable, true
		f.kept = time.Time{}
		for _, at := range v.oldest {
			if at.After(f.kept) {
				f.kept = at
			}
		}
	} else if u := v.sizes.Usable; len(v.sizes.Bytes) > 0 && u >= 0 && (f.usable < 0 || u < f.usable) {
		// Broker im lặng có thể là broker ít chỗ nhất, nên câu trả lời thiếu chỉ được làm số này nhỏ đi.
		// Bytes rỗng là chưa hỏi được gì, và Usable khi đó là 0 chứ không phải hết chỗ.
		f.usable = u
	}
	if s := f.judge(); f.why != "" && f.ready {
		f.explain(s) // vẫn đóng: câu lý do nói con số mới
	}
	// Đánh thức cả khi chỉ đo được một phần: một partition hỏng nhiều giờ không được giữ người chờ, trong
	// khi các partition kia đã vơi.
	close(f.changed)
	f.changed = make(chan struct{})
	return err
}

// part trả partition id, thêm mới khi chưa có: cả phép đo lẫn Hook đều có thể gặp một partition trước.
// Kafka đánh số partition liền nhau từ 0 nên dùng slice. Gọi khi đang giữ mu.
func (f *Fill) part(id int32) *part {
	for int(id) >= len(f.parts) {
		f.parts = append(f.parts, part{})
	}
	return &f.parts[id]
}

// standing là hàng đợi đang đứng ở đâu so với các ngưỡng.
type standing struct {
	ratio float64 // mức đầy của partition đầy nhất
	// room là khoảng còn lại tới ngưỡng dừng, ở partition gần ngưỡng của nó nhất; từ 0 trở xuống là đã
	// chạm. Tách khỏi ratio vì hai partition có thể mang hai ngưỡng khác nhau.
	room float64
	stop float64 // ngưỡng dừng của partition cho ra room
}

// standing tính mức đầy ngay lúc này: số đo cuối, cộng phần tiến trình tự ghi từ đó, cộng phần đã nhận mà
// Kafka chưa xác nhận (pending) chia đều cho các partition. Gọi khi đang giữ mu, sau khi đã ready.
//
// Phần tự ghi nhân với số bên ghi: mỗi bên dừng khi "số bên × phần mình" chạm chỗ còn lại, nên phần mỗi bên không quá một
// phần đều của chỗ đó, và cộng lại không quá nó, dù họ ghi không đều.
func (f *Fill) standing() standing {
	s := standing{room: stopRatio, stop: stopRatio}
	if f.limit <= 0 || len(f.parts) == 0 { // retention.bytes = -1: Kafka không bao giờ xoá theo dung lượng
		return s
	}
	var buffered int64
	if f.pending != nil {
		buffered = f.pending() / int64(len(f.parts))
	}
	writers := 1
	if f.cfg.Writers != nil {
		writers = max(f.cfg.Writers(), 1)
	}
	for i := range f.parts {
		p := &f.parts[i]
		queued, stop := p.unread.bytes, stopRatio
		if p.unread.records > 0 {
			stop = roughRatio
			if p.records >= minOwnRecords {
				queued = p.unread.atLeast(perRecord(p.written, p.records))
			}
		}
		p.writers = max(p.writers, writers)
		own := int64(p.writers) * (p.written - p.base + buffered)
		ratio := float64(queued+own) / float64(f.limit)
		s.ratio = max(s.ratio, ratio)
		if room := stop - ratio; room < s.room {
			s.room, s.stop = room, stop
		}
	}
	return s
}

// judge tính lại hai lý do đóng và trả mức đầy. Đóng thì đóng ngay, mở thì phải xuống dưới ngưỡng một
// khoảng. Câu lý do chỉ được dựng khi lý do đổi. Gọi khi đang giữ mu.
func (f *Fill) judge() standing {
	if !f.ready {
		return standing{}
	}
	s := f.standing()
	full := s.room <= 0 || f.full && s.room <= reopenGap
	diskFull := f.cfg.Disk && f.usable >= 0 && (f.usable < diskStop || f.diskFull && f.usable < diskReopen)
	was, wasDisk := f.full, f.diskFull
	f.full, f.diskFull = full, diskFull
	switch {
	case !full && !diskFull:
		f.why = "" // gồm cả câu "chưa đo được" của lúc khởi động
	case full != was || diskFull != wasDisk:
		f.explain(s)
	}
	return s
}

// explain dựng câu lý do cho trạng thái đang đóng; hàng đợi đầy được nói trước vì nó là thứ làm mất log.
// Gọi khi đang giữ mu.
func (f *Fill) explain(s standing) {
	if f.full {
		f.why = f.describe(s, 0)
		return
	}
	f.why = "kafka disk has only " + gigabytes(f.usable) + " GB left"
}

// Open trả lời người ghi: còn được nhận thêm không, và nếu không thì vì sao. Không chặn, không cấp phát,
// nên gọi ở mỗi yêu cầu được. Trước lần đo đầu tiên thì là không: lúc đó chưa có con số nào để tin.
func (f *Fill) Open() (ok bool, why string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.judge()
	return f.why == "", f.why
}

// FillStatus là hàng đợi đang đứng ở đâu, theo lần đo cuối.
type FillStatus struct {
	// Measured là đã có lần đo đủ đầu tiên. Chưa có thì chỉ Age là có nghĩa.
	Measured bool
	Age      time.Duration // từ số đo cũ nhất đang dùng; chưa đo được lần nào thì từ lúc tạo Fill
	Ratio    float64       // mức đầy của partition đầy nhất
	Stopped  bool          // người ghi phải dừng, vì hàng đợi hay vì ổ đĩa
	StopIn   time.Duration // còn bao lâu tới lúc phải dừng nếu cứ tăng thế này; 0 là không có dự báo
	Usable   int64         // chỗ trống của ổ Kafka ít chỗ nhất, byte; -1 là không biết
}

// Status trả trạng thái cho người chỉ xem. Không hỏi Kafka, nên không chặn. Người chỉ xem không thấy phần còn nằm trong bộ đệm của
// người ghi, nên con số có thể thấp hơn của người ghi vài phần trăm.
func (f *Fill) Status() FillStatus {
	now := time.Now()
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.judge()
	out := FillStatus{Measured: f.ready, Age: now.Sub(f.measuredAt()), Usable: f.usable}
	if f.ready {
		out.Ratio, out.Stopped, out.StopIn = s.ratio, f.why != "", forecast(f.history, now, s)
	}
	return out
}

// Wait chặn tới khi Open trả true, hay ctx huỷ (trả lỗi của ctx). Đang mở thì trả về ngay, không cấp phát
// và không nhìn ctx. Đang đóng thì chỉ thức dậy sau mỗi lần đo. Giữa hai lần đo con số chỉ có thể giảm khi
// producer xả bộ đệm (byte trong đó chưa nén); bỏ lỡ lúc đó thì chờ thêm nhiều nhất một nhịp.
func (f *Fill) Wait(ctx context.Context) error {
	for {
		f.mu.Lock()
		f.judge()
		open, changed := f.why == "", f.changed
		f.mu.Unlock()
		if open {
			return nil
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// Measured trả kênh đóng khi đã có lần đo đầu tiên. Trước đó Open luôn là không, và người ghi chưa sẵn
// sàng nhận việc.
func (f *Fill) Measured() <-chan struct{} { return f.measured }

// CountHeld thay phần "đang nằm trong bộ đệm của producer" bằng số byte mà held trả: mọi thứ người ghi đã
// hứa nhận mà Kafka chưa xác nhận, gồm cả chỗ đã giữ cho một thân còn chưa đọc xong. Không có nó thì hai
// mươi yêu cầu cùng hỏi Open một lúc đều nghe "còn chỗ", rồi cùng gửi. held phải gồm trọn bộ đệm của
// producer, được gọi khi Fill đang giữ khoá nên không được gọi ngược lại Fill, và được gọi từ nhiều
// goroutine. Gọi CountHeld sau khi producer mang Hook đã tạo, trước khi nhận việc đầu tiên.
func (f *Fill) CountHeld(held func() int64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pending = held
}

// Hook trả tuỳ chọn để producer ghi topic này báo từng lô đã ghi cho phép đo. Đưa cho đúng một producer:
// phần còn nằm trong bộ đệm chỉ được đọc từ producer nhận Hook sau cùng.
func (f *Fill) Hook() ProducerOption { return ProducerOption{[]kgo.Opt{kgo.WithHooks(fillHook{f})}} }

// fillHook là đầu nối với franz-go: thư viện gọi các phương thức On… của nó. Kiểu riêng để chúng không
// thành phương thức của Fill.
type fillHook struct{ f *Fill }

// OnNewClient được gọi một lần khi producer vừa tạo, trước khi goroutine nào của nó chạy.
func (h fillHook) OnNewClient(cl *kgo.Client) {
	h.f.mu.Lock()
	defer h.f.mu.Unlock()
	h.f.pending = cl.BufferedProduceBytes
}

// OnProduceBatchWritten được gọi sau khi broker xác nhận một lô, trên một goroutine riêng của thư viện:
// nó có thể tới sau khi người ghi đã nhận kết quả, và nhiều lời gọi có thể chạy cùng lúc. Producer có thể
// ghi cả topic khác (topic lỗi), phần đó bỏ qua.
func (h fillHook) OnProduceBatchWritten(_ kgo.BrokerMetadata, topic string, partition int32, m kgo.ProduceBatchMetrics) {
	if topic != h.f.cfg.Topic {
		return
	}
	h.f.mu.Lock()
	defer h.f.mu.Unlock()
	p := h.f.part(partition)
	p.written += int64(m.CompressedBytes) + batchHeader
	p.records += int64(m.NumRecords)
}

// report log những gì vừa đổi sau một nhịp đo, mỗi chuyện một dòng, và ghi một điểm cho phép dự báo. err
// là lỗi của lần đo vừa xong. Chỉ goroutine của Run gọi; log nằm ngoài khoá.
func (f *Fill) report(ctx context.Context, err error) {
	now := time.Now()
	f.mu.Lock()
	s := f.judge()
	ready, usable, age := f.ready, f.usable, now.Sub(f.measuredAt())
	if ready {
		f.history = remember(f.history, point{now, s.ratio})
	}
	ahead := forecast(f.history, now, s)
	recalled := f.recalledAge
	f.recalledAge = 0
	f.mu.Unlock()

	topic := []any{logging.KeyTopic, f.cfg.Topic}
	if recalled > 0 {
		f.log.InfoContext(ctx, "kafka queue history restored", append(topic, logging.KeyDuration, recalled.Round(time.Second))...)
	}
	switch {
	case err != nil && !f.failing:
		f.log.WarnContext(ctx, "kafka queue could not be measured", append(topic, logging.KeyError, err)...)
	case err == nil && f.failing:
		f.log.InfoContext(ctx, "kafka queue measured again", topic...)
	}
	f.failing = err != nil
	blind := age > blindAfter
	if blind && !f.blind {
		f.log.ErrorContext(ctx, "kafka queue has not been measured for too long",
			append(topic, logging.KeyDuration, age.Round(time.Second), logging.KeyError, err)...)
	}
	f.blind = blind
	if !ready {
		return
	}

	for f.alarmed > 0 && s.ratio < alarms[f.alarmed-1].ratio-reopenGap {
		f.alarmed--
	}
	reached := 0
	for i, a := range alarms {
		if s.ratio >= a.ratio {
			reached = i + 1
		}
	}
	if reached > f.alarmed {
		f.alarmed = reached
		f.log.Log(ctx, alarms[reached-1].level, "kafka queue is filling up", append(topic, logging.KeyReason, f.describe(s, ahead))...)
	}
	low := usable >= 0 && (usable < diskWarn || f.diskLow && usable < diskWarn+gigabyte)
	if low && !f.diskLow {
		f.log.ErrorContext(ctx, "kafka disk is running out of space", append(topic, logging.KeyReason, gigabytes(usable)+" GB left")...)
	}
	f.diskLow = low
}

// measuredAt là giờ của số đo cũ nhất đang dùng; chưa đo đủ lần nào thì là lúc tạo Fill, để một phép đo
// không bao giờ chạy được cũng trông cũ dần. Gọi khi đang giữ mu.
func (f *Fill) measuredAt() time.Time {
	if !f.ready {
		return f.born
	}
	oldest := f.parts[0].at
	for i := range f.parts {
		if f.parts[i].at.Before(oldest) {
			oldest = f.parts[i].at
		}
	}
	return oldest
}

// remember thêm p vào phần quá khứ, mỗi phút nhiều nhất một điểm, và bỏ điểm quá một giờ trước p. Vì vậy
// danh sách không bao giờ quá khoảng 60 điểm.
func remember(history []point, p point) []point {
	if n := len(history); n > 0 && p.at.Sub(history[n-1].at) < historyStep {
		return history
	}
	for len(history) > 0 && p.at.Sub(history[0].at) > historyWindow {
		history = history[1:]
	}
	return append(history, p)
}

// forecast trả thời gian còn lại tới khi chạm ngưỡng dừng, nếu hàng đợi cứ tăng như trong một giờ qua; 0
// là không có dự báo. Không dự báo khi hàng đợi đang giảm hay đứng yên, đã chạm ngưỡng, còn hơn 30 ngày,
// hay chưa đủ 5 phút quá khứ. Hàm thuần.
func forecast(history []point, now time.Time, s standing) time.Duration {
	if len(history) == 0 || s.room <= 0 {
		return 0
	}
	old := history[0]
	recent := old
	for _, p := range history {
		if now.Sub(p.at) >= trendSpan {
			recent = p
		}
	}
	if now.Sub(old.at) < trendSpan || s.ratio <= old.ratio || s.ratio <= recent.ratio {
		return 0
	}
	perSecond := (s.ratio - old.ratio) / now.Sub(old.at).Seconds()
	left := s.room / perSecond
	if left > maxForecast.Seconds() {
		return 0
	}
	return time.Duration(left * float64(time.Second))
}

// describe là câu nói hàng đợi đang ở đâu, dùng cho log và cho lý do ngừng nhận. ahead là dự báo; 0 thì
// câu không nhắc tới giờ nào, để không ai đọc nhầm một hàng đợi đang vơi là sắp đầy.
func (f *Fill) describe(s standing, ahead time.Duration) string {
	text := "kafka queue " + f.cfg.Topic + " is " + percent(s.ratio) + " full"
	if ahead > 0 {
		text += ", reaches " + percent(s.stop) + " in " + strings.TrimSuffix(max(ahead, time.Minute).Round(time.Minute).String(), "0s")
	}
	return text
}

// percent viết một tỉ lệ thành phần trăm, bỏ phần lẻ: 0,899 là 89%, vì viết 90% thì trông như đã chạm
// ngưỡng. Phần cộng thêm rất nhỏ bù sai số nhị phân: 0,57 × 100 ra 56,99….
func percent(ratio float64) string { return strconv.Itoa(int(math.Floor(ratio*100+1e-6))) + "%" }

// gigabytes viết số byte thành GB với một chữ số lẻ, bỏ phần dư.
func gigabytes(n int64) string {
	return strconv.FormatInt(n/gigabyte, 10) + "." + strconv.FormatInt(n%gigabyte/(gigabyte/10), 10)
}

// knownBytes đổi -1, nghĩa là broker không nói, thành NaN: số 0 sẽ đọc là hết đĩa.
func knownBytes(n int64) float64 {
	if n < 0 {
		return math.NaN()
	}
	return float64(n)
}

// diskGauge đăng ký số đo chỗ trống của ổ Kafka. Số đó là của ổ, không của topic, nên không có nhãn; hai
// target chung tiến trình (-target=all) dùng chung một cái thay vì trùng tên.
func diskGauge(reg prometheus.Registerer) (prometheus.Gauge, error) {
	g := prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "siem_disk_usable_bytes",
		Help: "Free bytes on the fullest Kafka disk that holds the measured topics; NaN until measured.",
	})
	g.Set(math.NaN())
	if reg == nil {
		return g, nil
	}
	err := reg.Register(g)
	if err == nil {
		return g, nil
	}
	if dup, ok := errors.AsType[prometheus.AlreadyRegisteredError](err); ok {
		if old, ok := dup.ExistingCollector.(prometheus.Gauge); ok {
			return old, nil
		}
	}
	return nil, fmt.Errorf("register kafka disk metric: %w", err)
}

// fillCollector đưa số đo của một Fill ra /metrics. Tính lúc Prometheus hỏi thay vì đẩy vào gauge ở mỗi
// nhịp đo, nên con số gồm cả phần vừa ghi, và số đo nào không có nghĩa thì vắng hẳn.
type fillCollector struct {
	f                             *Fill
	ratio, stopped, held, age, in *prometheus.Desc
}

// newFillCollector dựng mô tả các số đo; topic là nhãn cố định để hai Fill trong một tiến trình không
// trùng nhau.
func newFillCollector(f *Fill) *fillCollector {
	desc := func(name, help string) *prometheus.Desc {
		return prometheus.NewDesc("siem_queue_"+name, help, nil, prometheus.Labels{"topic": f.cfg.Topic})
	}
	return &fillCollector{
		f:       f,
		ratio:   desc("fill_ratio", "Unread bytes over retention.bytes, on the fullest partition, plus what this process wrote since the last measurement."),
		stopped: desc("stopped", "1 while the writer of this topic is told to stop, including before the first measurement."),
		held:    desc("held_hours", "Age of the oldest record still kept, on the partition that keeps the shortest history."),
		age:     desc("measure_age_seconds", "Seconds since Kafka last answered for every partition; since start if it never did."),
		in:      desc("stop_in_seconds", "Seconds until the writer has to stop if the queue keeps growing like in the last hour; absent when it is not growing."),
	}
}

// Describe thực hiện prometheus.Collector.
func (c *fillCollector) Describe(ch chan<- *prometheus.Desc) {
	for _, d := range []*prometheus.Desc{c.ratio, c.stopped, c.held, c.age, c.in} {
		ch <- d
	}
}

// Collect thực hiện prometheus.Collector. Không hỏi Kafka nên Kafka chết không làm chậm lần scrape. Trước
// lần đo đầu tiên chỉ có hai số: đang dừng, và đã chờ bao lâu.
func (c *fillCollector) Collect(ch chan<- prometheus.Metric) {
	now := time.Now()
	c.f.mu.Lock()
	s := c.f.judge()
	ready, stopped, kept, age := c.f.ready, c.f.why != "", c.f.kept, now.Sub(c.f.measuredAt())
	ahead := forecast(c.f.history, now, s)
	c.f.mu.Unlock()

	send := func(d *prometheus.Desc, v float64) {
		ch <- prometheus.MustNewConstMetric(d, prometheus.GaugeValue, v)
	}
	closed := 0.0
	if stopped {
		closed = 1
	}
	send(c.stopped, closed)
	send(c.age, age.Seconds())
	if !ready {
		return
	}
	send(c.ratio, s.ratio)
	if !kept.IsZero() {
		send(c.held, max(0, now.Sub(kept).Hours()))
	}
	if ahead > 0 {
		send(c.in, ahead.Seconds())
	}
}
