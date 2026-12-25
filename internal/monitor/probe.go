package monitor

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Sự kiện thử (LLD 06 mục 3.3): cứ mười giây siem-go gửi một dòng log vào chính cửa nhận của nó, bằng token của nguồn dành riêng smoke, rồi đi tìm dòng đó trong kho. Mọi thứ khác siem-go đo về mình đều là đoán từ bên trong; đây là phép đo duy nhất đi
// đúng đường mà log của người dùng đi.

// ProbeJobName là tên việc trong siem.job_state.
const ProbeJobName = "probe"

// ProbeParser là parser mà nguồn của sự kiện thử phải dùng.
const ProbeParser = "syslog5424"

const (
	probeEvery   = 10 * time.Second
	probesPerRun = 6 // một lượt của việc là một phút
	// lateAfter là hạn tìm thấy của NFR-03.
	lateAfter = time.Minute
	// dropAfter phải nhỏ hơn khoảng mà Finder nhìn lại (năm phút): quá khoảng đó thì sự kiện đã vào kho cũng trông như chưa vào.
	dropAfter = 4 * time.Minute
	// probeKeep là cửa sổ của NFR-19.
	probeKeep = 28 * 24 * time.Hour
)

const (
	countProbe = `INSERT INTO siem.probe_buckets AS b (bucket, sent, refused) VALUES ($1, 1, $2)
ON CONFLICT (bucket) DO UPDATE SET sent = b.sent + 1, refused = b.refused + excluded.refused`
	countLate   = `UPDATE siem.probe_buckets SET late = late + 1 WHERE bucket = $1`
	dropBuckets = `DELETE FROM siem.probe_buckets WHERE bucket < $1`
	readBuckets = `SELECT bucket, sent, refused, late FROM siem.probe_buckets WHERE bucket >= $1 ORDER BY bucket`
	sumBuckets  = `SELECT coalesce(sum(sent), 0)::bigint, coalesce(sum(refused), 0)::bigint, coalesce(sum(late), 0)::bigint, min(bucket) FROM siem.probe_buckets`
)

// Door gửi một lô một dòng vào cửa nhận. Lỗi là "không được nhận", vì bất cứ lý do gì.
type Door interface {
	Send(ctx context.Context, batch, line string) error
}

// Finder tìm sự kiện trong kho theo mã, ít nhất trong năm phút gần nhất. Mã nào chưa có thì vắng trong kết quả; giá trị là giờ kho nhận nó.
type Finder interface {
	Arrived(ctx context.Context, events []ids.EventID) (map[ids.EventID]time.Time, error)
}

// ProbeConfig là những gì một Prober cần; mọi trường bắt buộc.
type ProbeConfig struct {
	Install uuid.UUID
	Source  string // nguồn mang sự kiện thử, tức chủ của token mà Door cầm: tên nó nằm trong mã sự kiện
	Door    Door
	Finder  Finder
	DB      lease.DB // đăng nhập bằng siem_app
	Log     *slog.Logger
}

// sent là một sự kiện đã được nhận mà chưa tìm thấy.
type sent struct {
	id ids.EventID
	at time.Time
}

// Prober là việc gửi sự kiện thử. Mỗi lúc chỉ một lượt chạy: vòng việc nền giữ quyền cho nó.
type Prober struct {
	cfg     ProbeConfig
	every   time.Duration // probeEvery; test rút ngắn
	results *prometheus.CounterVec
	seconds prometheus.Histogram
	// waiting là những sự kiện đang chờ tìm thấy, cũ trước. Chỉ run chạm nó. Khởi động lại thì mất vài cái cuối: chúng không được đếm là trễ, nên con số chỉ có thể đẹp hơn thật vài phần nghìn.
	waiting []sent
	failing bool // đã log cửa nhận từ chối
}

// NewProber đăng ký số đo và trả Prober; chưa gửi gì.
func NewProber(cfg ProbeConfig, reg prometheus.Registerer) (*Prober, error) {
	p := &Prober{
		cfg: cfg, every: probeEvery,
		results: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "siem_probe_total",
			Help: "Test events by result: ok when found in the store within 60 seconds, refused when the ingest door did not answer 200, late otherwise.",
		}, []string{"result"}),
		seconds: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name: "siem_probe_seconds", Buckets: []float64{1, 2, 5, 10, 20, 30, 45, 60},
			Help: "Seconds from sending a test event to the store holding it.",
		}),
	}
	for _, r := range []string{"ok", "refused", "late"} {
		p.results.WithLabelValues(r)
	}
	if err := errors.Join(reg.Register(p.results), reg.Register(p.seconds)); err != nil {
		return nil, fmt.Errorf("register probe metrics: %w", err)
	}
	return p, nil
}

// ProbeReport là kết quả một lượt, lưu trong job_state.
type ProbeReport struct {
	Refused int           `json:"refused"` // trong lượt này; lượt dừng ở lần hỏng đầu tiên
	Late    int           `json:"late"`
	Slowest time.Duration `json:"slowest_ns,omitempty"` // lâu nhất trong những cái tìm thấy ở lượt này
}

// Job trả việc để đưa cho vòng việc nền. Một lượt kéo dài một phút rồi chạy tiếp ngay, thay vì mỗi mười giây một lượt: nhận và trả quyền là hai lần ghi PostgreSQL cho mỗi sự kiện thử.
func (p *Prober) Job() lease.Job {
	return lease.Job{Name: ProbeJobName, Period: probesPerRun * probeEvery, Retry: probeEvery, Run: p.run}
}

// run gửi sáu sự kiện, cách nhau mười giây, rồi xét lại ngân sách lỗi. Có cái nào hỏng thì xét ngay thay vì đợi hết phút: lúc đang hỏng, một phút là phần lớn thời gian từ lúc hỏng tới lúc có người biết.
func (p *Prober) run(ctx context.Context, h *lease.Held) (lease.Outcome, error) {
	var rep ProbeReport
	for range probesPerRun {
		// Chờ tới mốc tròn mười giây kế tiếp, nên khoảng cách vẫn đều qua các lượt và qua lần khởi động lại.
		select {
		case <-ctx.Done():
			return lease.Outcome{}, ctx.Err()
		case <-time.After(time.Until(time.Now().Truncate(p.every).Add(p.every))):
		}
		if err := p.once(ctx, h, &rep); err != nil {
			return lease.Outcome{}, err
		}
		if rep.Refused+rep.Late > 0 {
			break
		}
	}
	now := time.Now()
	if _, err := p.cfg.DB.Exec(ctx, dropBuckets, now.Add(-probeKeep)); err != nil {
		return lease.Outcome{}, fmt.Errorf("drop old test event counts: %w", err)
	}
	history, err := readHistory(ctx, p.cfg.DB, now.Add(-speeds[len(speeds)-1].long-bucketSize))
	if err != nil {
		return lease.Outcome{}, err
	}
	return lease.Outcome{Report: rep, Problems: burnProblems(history, now), Again: true}, nil
}

// once gửi một sự kiện, tìm những cái còn đang chờ, rồi ghi kết quả của cả hai trong một giao dịch. Lỗi chỉ khi PostgreSQL không ghi được: cửa nhận hỏng và kho hỏng chính là thứ đang đo.
func (p *Prober) once(ctx context.Context, h *lease.Held, rep *ProbeReport) error {
	at, batch := time.Now(), uuid.Must(uuid.NewV7()).String()
	line := "<14>1 " + at.UTC().Format("2006-01-02T15:04:05.000Z") + " siem-go probe - - - siem-go test event " + batch
	// Ngắn hơn nhịp gửi: Kafka treo thì cửa nhận cũng treo, và chờ nó trọn mười giây là lỡ nhịp kế tiếp, tức mất nửa số mẫu đúng lúc cần chúng nhất.
	sendCtx, cancel := context.WithTimeout(ctx, p.every*8/10)
	err := p.cfg.Door.Send(sendCtx, batch, line)
	cancel()
	if ctx.Err() != nil {
		return ctx.Err() // đang tắt: yêu cầu hỏng là do chính ta huỷ
	}
	refused := 0
	if err != nil {
		refused = 1
		rep.Refused++
		p.results.WithLabelValues("refused").Inc()
	} else {
		p.waiting = append(p.waiting, sent{ids.HTTPEventID(p.cfg.Install, p.cfg.Source, batch, 0, []byte(line)), at})
	}
	p.say(ctx, err)

	late := p.look(ctx, rep)
	return h.Tx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, countProbe, at.Truncate(bucketSize), refused); err != nil {
			return fmt.Errorf("count a test event: %w", err)
		}
		for _, s := range late {
			if _, err := tx.Exec(ctx, countLate, s.at.Truncate(bucketSize)); err != nil {
				return fmt.Errorf("count a late test event: %w", err)
			}
		}
		return nil
	})
}

// say log khi cửa nhận bắt đầu và thôi từ chối, mỗi lần đổi một dòng.
func (p *Prober) say(ctx context.Context, err error) {
	switch {
	case err != nil && !p.failing:
		p.cfg.Log.WarnContext(ctx, "the ingest door did not take a test event", logging.KeyError, err)
	case err == nil && p.failing:
		p.cfg.Log.InfoContext(ctx, "the ingest door takes test events again")
	}
	p.failing = err != nil
}

// look tìm các sự kiện đang chờ, bỏ những cái đã thấy khỏi waiting, và trả những cái đã quá hạn. Không hỏi được kho thì chúng cứ chờ, và quá hạn thì là trễ: người dùng lúc đó cũng không tìm được gì.
func (p *Prober) look(ctx context.Context, rep *ProbeReport) (late []sent) {
	if len(p.waiting) == 0 {
		return nil
	}
	want := make([]ids.EventID, len(p.waiting))
	for i, s := range p.waiting {
		want[i] = s.id
	}
	lookCtx, cancel := context.WithTimeout(ctx, p.every)
	found, err := p.cfg.Finder.Arrived(lookCtx, want)
	cancel()
	if err != nil {
		p.cfg.Log.DebugContext(ctx, "could not look for test events", logging.KeyError, err)
	}
	var still []sent
	for _, s := range p.waiting {
		stored, ok := found[s.id]
		took := max(0, stored.Sub(s.at)) // kho và jobs có thể lệch giờ vài mili giây
		if ok {
			p.seconds.Observe(took.Seconds())
		}
		switch {
		case ok && took <= lateAfter:
			p.results.WithLabelValues("ok").Inc()
			rep.Slowest = max(rep.Slowest, took)
		case !ok && time.Since(s.at) > dropAfter:
			// Lần tìm trước đã lâu (mất quyền, PostgreSQL chết): không ai tìm sự kiện này đúng lúc, nên không nói được nó trễ hay không.
		case ok || time.Since(s.at) > lateAfter:
			p.results.WithLabelValues("late").Inc()
			rep.Late++
			late = append(late, s)
		default:
			still = append(still, s)
		}
	}
	p.waiting = still
	return late
}

// readHistory đọc các thùng từ since tới giờ, cũ trước.
func readHistory(ctx context.Context, db lease.DB, since time.Time) ([]Bucket, error) {
	rows, err := db.Query(ctx, readBuckets, since)
	if err != nil {
		return nil, fmt.Errorf("read test event counts: %w", err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Bucket])
	if err != nil {
		return nil, fmt.Errorf("read test event counts: %w", err)
	}
	return out, nil
}

// Availability là số đo của NFR-19 và NFR-03 trong 28 ngày qua. Chỉ gồm lúc siem-go chạy: máy tắt thì không có sự kiện thử nào.
type Availability struct {
	Sent, Refused, Late int64
	Since               time.Time // thùng cũ nhất còn giữ; zero là chưa có gì
}

// ReadAvailability cộng mọi thùng còn giữ.
func ReadAvailability(ctx context.Context, db lease.DB) (a Availability, err error) {
	var since *time.Time
	if err := db.QueryRow(ctx, sumBuckets).Scan(&a.Sent, &a.Refused, &a.Late, &since); err != nil {
		return a, fmt.Errorf("read test event counts: %w", err)
	}
	if since != nil {
		a.Since = *since
	}
	return a, nil
}

// String nói các con số cho người vận hành.
func (a Availability) String() string {
	if a.Sent == 0 {
		return "Chưa có sự kiện thử nào: chạy siemctl smoke setup, rồi khai token cho jobs"
	}
	part := func(good, all int64) string {
		if all == 0 {
			return "chưa đo"
		}
		// Cắt chứ không làm tròn: 99,996% in thành 100,00% thì trông như chưa từng hỏng lần nào.
		return strings.Replace(fmt.Sprintf("%.2f%%", float64(good*10_000/all)/100), ".", ",", 1)
	}
	taken := a.Sent - a.Refused
	return fmt.Sprintf("%d sự kiện thử từ %s\n  nhận: %s (đích 99,9%%), %d lần bị từ chối\n  tìm thấy trong 60 giây: %s (đích 99%%), %d lần trễ\nKhông gồm lúc máy tắt.",
		a.Sent, a.Since.UTC().Format(time.RFC3339), part(taken, a.Sent), a.Refused, part(taken-a.Late, taken), a.Late)
}
