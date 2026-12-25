// Package archive xuất sự kiện đã đối soát ra khỏi máy: mỗi dải offset thành một tệp Parquet đã mã hoá ở kho đối
// tượng, kèm một bản kê có băm (LLD 05 mục 3.11, ADR-0044). Có bản kê nghĩa là tệp đã nằm trọn ở đó.
//
// Việc này chỉ cầm khoá công khai, nên ai chiếm được jobs cũng không đọc được bản lưu. Nó không xoá gì: hết hạn thì
// quy tắc của bucket xoá.
package archive

import (
	"context"
	"errors"
	"fmt"
	"io"
	"iter"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"

	"filippo.io/age"
	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/offsets"
	"github.com/duongbui234/siem-go/internal/platform/s3x"
	"github.com/duongbui234/siem-go/internal/reconcile"
)

// JobName là tên việc trong siem.job_state; siemctl đọc trạng thái của nó.
const JobName = "archive"

const (
	every      = 30 * time.Minute
	retryAfter = 5 * time.Minute
	// maxRows là số offset của một tệp: khoảng 50 MB Parquet, hai giây của kho (báo cáo đo ngày 25/12/2026).
	maxRows = 500_000
	// maxExcused là số dải có lý do của một tệp; hơn thì dải ngắn lại. Bản kê phải đọc được bằng mắt.
	maxExcused = 10_000
	// Trễ hơn ngần này thì là sự cố. Hạn giữ log ngắn nhất là 7 ngày: hết hạn thì kho tự xoá cả phần chưa xuất (TD-36).
	lateAfter   = 2 * time.Hour
	urgentAfter = 24 * time.Hour
	// checkTimeout là hạn hỏi cấu hình bucket; s3x tự thử lại trong đó.
	checkTimeout = 30 * time.Second
	// shownHeld là số dải chưa xuất được ghi trong báo cáo.
	shownHeld = 20
)

// noEpoch là "chưa lượt nào". Không dùng 0 được: lần chạy đầu tiên của một PostgreSQL mới mang số 1, và 1 đứng liền sau 0, nên
// một bản cài dựng lại sẽ tưởng kho đối tượng trống.
const noEpoch = -1

// Replica là những gì việc xuất hỏi kho sự kiện. storage.Events và storage.Exporter hiện thực nó, qua một lớp nối ở app.
type Replica interface {
	// Summarize tóm tắt những gì kho có trong dải r.
	Summarize(ctx context.Context, topicID [16]byte, partition int32, r offsets.Range) (Summary, error)
	// CountOffsets đếm bao nhiêu offset của mỗi tập có trong kho; partition không có gì thì vắng.
	CountOffsets(ctx context.Context, topicID [16]byte, sets map[int32]offsets.Set) (map[int32]int64, error)
	// WriteParquet ghi dải r vào w, mỗi offset một dòng, xếp theo offset, và trả số dòng đã ghi.
	WriteParquet(ctx context.Context, topicID [16]byte, partition int32, r offsets.Range, w io.Writer) (int64, error)
}

// Summary là tóm tắt một dải offset trong kho; dải không có dòng nào thì mọi trường là zero.
type Summary struct {
	Offsets          int64 // số offset khác nhau, cũng là số dòng của tệp Parquet
	EventIDs         int64 // số event_id khác nhau
	MinTime, MaxTime time.Time
	MinReceived      time.Time
	MaxIngest        time.Time
}

// Store là phần của s3x.Client mà việc này dùng. Mọi lời gọi phải mang ctx có hạn.
type Store interface {
	Check(ctx context.Context) error
	Put(ctx context.Context, key string, f io.ReadSeeker, size int64) (version string, err error)
	Get(ctx context.Context, key, version string) (io.ReadCloser, error)
	Versions(ctx context.Context, prefix string) iter.Seq2[s3x.Version, error]
}

// Config là những gì một Archiver cần; mọi trường bắt buộc.
type Config struct {
	Install   uuid.UUID
	Recipient string // khoá công khai age1…, dạng thường hay hậu lượng tử
	StateDir  string // tệp tạm nằm ở <StateDir>/archive
	Replica   Replica
	Store     Store
	DB        lease.DB // đăng nhập bằng siem_app
	Log       *slog.Logger
}

// Archiver là việc xuất. Mỗi lúc chỉ một lượt chạy: vòng việc nền giữ quyền cho nó.
type Archiver struct {
	cfg        Config
	dir        string // chỗ của tệp tạm
	recipients []age.Recipient
	maxRows    int64
	rows       prometheus.Counter
	lag        prometheus.Gauge

	// epoch là số của lượt tốt gần nhất do chính tiến trình này chạy; noEpoch khi chưa có. Chỉ run chạm nó, và mỗi lúc chỉ
	// một lượt chạy.
	epoch int64
}

// New kiểm khoá công khai, đăng ký số đo và trả Archiver; chưa hỏi hệ nào và chưa tạo tệp nào. Lỗi là lỗi cấu hình, và
// không chép lại khoá.
func New(cfg Config, reg prometheus.Registerer) (*Archiver, error) {
	if cfg.StateDir == "" {
		return nil, errors.New("state_dir (SIEM_STATE_DIR) is not set: the archive needs it for one temporary file")
	}
	// Nhận cả khoá X25519 lẫn khoá hậu lượng tử (age1pq1…). Thư viện khuyên bỏ loại đầu: ai chép bản mã hôm nay thì một
	// máy tính lượng tử về sau mở được. Lab và khoá đã có sẵn thì vẫn dùng được.
	recipients, err := age.ParseRecipients(strings.NewReader(cfg.Recipient)) //nolint:staticcheck // SA1019: lý do ở dòng trên
	if err != nil || len(recipients) != 1 {
		return nil, errors.New("archive.recipient: not a valid age public key")
	}
	a := &Archiver{
		cfg: cfg, dir: filepath.Join(cfg.StateDir, "archive"), recipients: recipients, maxRows: maxRows, epoch: noEpoch,
		rows: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "siem_archive_exported_rows_total",
			Help: "Events this process wrote to the archive, each counted once its file was read back and recorded.",
		}),
		lag: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "siem_archive_lag_seconds",
			Help: "Age of the oldest moment not fully in the archive: events stored before it are all there. Before the first full export, time since exporting began to fail. NaN when there is nothing to export yet.",
		}),
	}
	a.lag.Set(math.NaN()) // 0 nghĩa là "đã xuất hết"; trước lượt đầu thì chưa biết
	if err := errors.Join(reg.Register(a.rows), reg.Register(a.lag)); err != nil {
		return nil, fmt.Errorf("register archive metrics: %w", err)
	}
	return a, nil
}

// Job trả việc để đưa cho vòng việc nền.
func (a *Archiver) Job() lease.Job {
	return lease.Job{Name: JobName, Period: every, Retry: retryAfter, Run: a.run, Observe: a.observe}
}

// observe đặt số đo trễ từ báo cáo của lượt tốt gần nhất. Vòng việc nền gọi nó vài giây một lần, nên kho đối tượng chết
// thì con số vẫn tăng dù không lượt nào xong. Chưa lượt nào tốt thì tính từ lúc việc được đăng ký: một khoá không có quyền ghi
// làm mọi lượt hỏng từ ngày đầu, và khi đó cũng phải có một con số đang tăng.
func (a *Archiver) observe(s lease.Status) {
	rep, ok := ReadReport(s)
	switch since := rep.behindSince(); {
	case !since.IsZero():
		a.lag.Set(time.Since(since).Seconds())
	case !ok:
		a.lag.Set(s.Age.Seconds())
	}
}

// behindSince là giờ để tính độ trễ: chỗ đã xuất hết tới, hay lúc bắt đầu vướng khi chưa từng xuất hết. Zero là chưa có gì để xuất.
func (rep Report) behindSince() time.Time {
	if rep.ExportedTo.IsZero() {
		return rep.StuckSince
	}
	return rep.ExportedTo
}

// Report là kết quả một lượt, lưu trong job_state để siemctl in và số đo đọc lại.
type Report struct {
	// ExportedTo: mọi sự kiện event-sink đã ghi vào kho trước giờ này đều có trong bản lưu. Zero là chưa lần nào xuất hết được.
	ExportedTo time.Time `json:"exported_to"`
	// StuckSince là lúc lượt đầu tiên thấy có dải không xuất được trong khi ExportedTo còn zero. Không có nó thì một bản lưu vướng từ
	// ngày đầu không có con số nào để gọi là trễ.
	StuckSince time.Time     `json:"stuck_since,omitzero"`
	Files      int           `json:"files"` // lượt này đã xuất, cùng hai trường dưới
	Rows       int64         `json:"rows"`
	Bytes      int64         `json:"bytes"`
	Adopted    int           `json:"adopted,omitempty"` // số tệp có sẵn trên kho được ghi nhận lại
	Held       []Held        `json:"held,omitempty"`    // tối đa shownHeld dải đầu
	Took       time.Duration `json:"took_ns"`
}

// Held là một dải chưa xuất vì kho thiếu sự kiện mà đối soát chưa nói được vì sao.
type Held struct {
	TopicID   uuid.UUID `json:"topic_id"`
	Partition int32     `json:"partition"`
	offsets.Range
	Missing  int64 `json:"missing"`
	Until    int64 `json:"until"`               // cuối phần đã đối soát mà chưa xuất của partition: Range chỉ là tệp đầu tiên trong đó
	OldTopic bool  `json:"old_topic,omitempty"` // của một topic đã bị xoá: không ai đối soát nó nữa, và nó không làm trễ topic đang dùng
}

// ReadReport lấy báo cáo của lượt tốt gần nhất ra khỏi trạng thái việc; ok = false khi chưa có lượt nào.
func ReadReport(s lease.Status) (rep Report, ok bool) {
	return lease.ReportOf[Report](s)
}

// run là một lượt: xuất mọi phần đã đối soát mà chưa có trong bản lưu, từng partition một, từng tệp một. Mỗi tệp xong thì
// được ghi nhận ngay, nên lỗi hay chết giữa chừng chỉ mất công của tệp đang làm.
//
// Dải còn thiếu sự kiện mà không rõ lý do thì không xuất: bản lưu thiếu dòng mà trông như đủ thì tệ hơn chưa có. Partition
// đó chờ đối soát, các partition khác vẫn đi tiếp. Lỗi của kho đối tượng thì dừng cả lượt.
func (a *Archiver) run(ctx context.Context, h *lease.Held) (lease.Outcome, error) {
	started := time.Now()
	status, err := lease.ReadStatus(ctx, a.cfg.DB, JobName)
	if err != nil {
		return lease.Outcome{}, err
	}
	last, _ := ReadReport(status)
	if err := a.sweep(); err != nil {
		return lease.Outcome{}, err
	}
	if err := a.check(ctx); errors.Is(err, s3x.ErrUnprotected) {
		// Xuất vào một bucket không khoá là hứa T-34 mà không giữ được. Đây là một kết luận, không phải một lần lỗi: trả
		// nó thành sự cố thì nó hiện ra ở trạng thái, còn trả lỗi thì chỉ có tên loại lỗi.
		a.cfg.Log.ErrorContext(ctx, "the archive bucket does not protect what is written to it, exporting nothing", logging.KeyError, err)
		last.Files, last.Rows, last.Bytes, last.Took = 0, 0, 0, time.Since(started)
		return lease.Outcome{Report: last, Problems: []lease.Problem{{
			Key: "archive-unprotected", Urgent: true,
			Text: "bucket của bản lưu không giữ được bản gốc khi bị đè hay xoá, nên chưa xuất gì; siemctl archive status nói thiếu gì",
		}}}, nil
	} else if err != nil {
		return lease.Outcome{}, err
	}

	parts, err := pending(ctx, a.cfg.DB)
	if err != nil {
		return lease.Outcome{}, err
	}
	// Lượt liền trước là lượt tốt của chính tiến trình này thì mọi tệp trên kho đối tượng đều đã được ghi nhận, khỏi phải liệt
	// kê. Còn lại đều có thể sót: tiến trình vừa khởi động, lượt trước lỗi, sập hay bị ngắt, một bản jobs khác vừa chạy, hay
	// PostgreSQL vừa quay về quá khứ (số thế hệ cũng quay về). Không dựa vào LastError được: lượt bị ngắt vì tắt không ghi lỗi.
	var s *shelf
	if h.Epoch() != a.epoch+1 {
		s = newShelf(a.cfg.Store)
	}
	live, to := reached(parts)
	rep := Report{ExportedTo: to}
	var old []Held // của topic đã bị xoá: đứng sau, để không chiếm chỗ của topic đang dùng
	for _, p := range parts {
		held, err := a.partition(ctx, h, s, p, &rep)
		switch {
		case err != nil:
			return lease.Outcome{}, err
		case held == nil:
		case p.TopicID != live:
			held.OldTopic = true
			old = append(old, *held)
		default:
			rep.ExportedTo = last.ExportedTo // chỗ này chưa qua được, nên không biết gì hơn lượt trước
			rep.Held = append(rep.Held, *held)
		}
	}
	if len(rep.Held) > 0 && rep.ExportedTo.IsZero() {
		if rep.StuckSince = last.StuckSince; rep.StuckSince.IsZero() {
			rep.StuckSince = started
		}
	}
	rep.Held = append(rep.Held, old...)
	rep.Held = rep.Held[:min(len(rep.Held), shownHeld)]
	a.epoch = h.Epoch()
	rep.Took = time.Since(started)
	return lease.Outcome{Report: rep, Problems: Problems(rep, time.Now())}, nil
}

// check hỏi bucket có giữ được T-34 không, có hạn.
func (a *Archiver) check(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	return a.cfg.Store.Check(ctx)
}

// partition xuất phần còn lại của p, từng tệp, và cộng vào rep. Trả dải đầu tiên không xuất được vì thiếu sự kiện, nil khi
// đã đuổi kịp. s như ở export.
func (a *Archiver) partition(ctx context.Context, h *lease.Held, s *shelf, p reconcile.Verified, rep *Report) (*Held, error) {
	for p.From < p.To {
		r := offsets.Range{From: p.From, To: min(p.To, p.From+a.maxRows)}
		f, err := a.export(ctx, h, s, p.TopicID, p.Partition, r)
		if short, ok := errors.AsType[*shortError](err); ok {
			a.cfg.Log.WarnContext(ctx, "not archiving a range while the store lacks part of it",
				logging.KeyPartition, p.Partition, logging.KeyFirstOffset, short.r.From, logging.KeyLastOffset, short.r.To-1, logging.KeyCount, short.missing)
			return &Held{TopicID: p.TopicID, Partition: p.Partition, Range: short.r, Missing: short.missing, Until: p.To}, nil
		}
		if err != nil {
			return nil, err
		}
		p.From = f.To
		if !f.fresh {
			rep.Adopted++
			continue
		}
		a.rows.Add(float64(f.Rows))
		rep.Files++
		rep.Rows += f.Rows
		rep.Bytes += f.Bytes
	}
	return nil, nil
}

// reached trả topic đang dùng, tức topic được đối soát gần đây nhất, và giờ mà mọi thứ kho nhận trước đó đều nằm trong phần sắp
// xuất: giờ đối soát sớm nhất trong các partition của topic đó. Topic đã bị xoá thì không ai đối soát nữa; tính cả nó thì độ trễ
// tăng mãi. Có partition chưa đuổi kịp lần nào thì giờ là zero.
func reached(parts []reconcile.Verified) (live uuid.UUID, to time.Time) {
	var newest reconcile.Verified
	for _, p := range parts {
		if p.At.After(newest.At) {
			newest = p
		}
	}
	at := newest.At
	for _, p := range parts {
		if p.TopicID == newest.TopicID && p.At.Before(at) {
			at = p.At
		}
	}
	return newest.TopicID, at
}

// Problems đổi độ trễ của bản lưu thành sự cố, theo giờ now: quá 2 giờ là nhẹ, quá 24 giờ là gấp. Dưới 2 giờ thì chưa gì:
// đối soát chạy 5 phút một lần và thường tự lấy lại được chỗ thiếu.
//
// Lệnh nêu trong câu báo phủ hết phần chưa xuất của partition, không chỉ tệp đầu tiên: bật bản lưu trên một bản cài đã chạy lâu
// thì có thể vướng ở hàng trăm tệp liền nhau.
func Problems(rep Report, now time.Time) []lease.Problem {
	since := rep.behindSince()
	late := now.Sub(since)
	if since.IsZero() || late < lateAfter {
		return nil
	}
	text := fmt.Sprintf("bản lưu trễ %s; hết hạn giữ log thì kho xoá cả phần chưa xuất", late.Truncate(time.Minute))
	if rep.ExportedTo.IsZero() {
		text = fmt.Sprintf("bản lưu chưa xuất hết được lần nào, đã vướng %s; hết hạn giữ log thì kho xoá cả phần chưa xuất", late.Truncate(time.Minute))
	}
	if len(rep.Held) > 0 && !rep.Held[0].OldTopic {
		g := rep.Held[0]
		text += fmt.Sprintf(". Vướng ở partition %d offset %s: kho thiếu %d sự kiện chưa rõ lý do; chạy siemctl reconcile run -partition %d -from %d -to %d, rồi thêm -mark-lost nếu nó nói Kafka không còn giữ",
			g.Partition, g.Range, g.Missing, g.Partition, g.From, max(g.To, g.Until))
	}
	return []lease.Problem{{Key: "archive-late", Urgent: late >= urgentAfter, Text: text}}
}

// sweep tạo chỗ của tệp tạm, 0700, và xoá tệp của lần chết trước. Nội dung của chúng đã mã hoá, nhưng mỗi tệp khoảng 50 MB
// và không ai khác dọn.
func (a *Archiver) sweep() error {
	if err := os.MkdirAll(a.dir, 0o700); err != nil {
		return fmt.Errorf("archive temporary directory: %w", err)
	}
	old, err := filepath.Glob(filepath.Join(a.dir, tempPattern))
	if err != nil {
		return fmt.Errorf("archive temporary directory: %w", err)
	}
	for _, name := range old {
		if err := os.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove a leftover archive file: %w", err)
		}
	}
	return nil
}
