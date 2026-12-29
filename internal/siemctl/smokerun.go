package siemctl

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	eventv1 "github.com/duongbui234/siem-go/gen/siem/event/v1"
	ingestv1 "github.com/duongbui234/siem-go/gen/siem/ingest/v1"
	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/contract"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/monitor"
	"github.com/duongbui234/siem-go/internal/notify"
	"github.com/duongbui234/siem-go/internal/platform/config"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/source"
	"github.com/duongbui234/siem-go/internal/storage"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
)

// `siemctl smoke`, không có từ nào đứng sau: gửi một dòng log rồi đi theo nó qua bảy chặng, từ cửa nhận tới tin báo (LLD 06 mục 3.10). Mỗi chặng là một câu hỏi có hay không, và chặng đầu tiên trả lời "không" là chỗ phải sửa: các chặng sau nó
// không nói thêm được gì.

const (
	smokeRule  = "thu-duong-di" // content/rules/thu-duong-di.yaml
	smokeEvery = 500 * time.Millisecond
	// smokeTell là hạn chờ tin thử của một kênh. Ngắn hơn hạn của chặng, để người chạy thấy lý do thật chứ không phải "quá một phút".
	smokeTell = 40 * time.Second
	smokeNote = "đóng bởi siemctl smoke"
	// stageNotify là tên chặng cuối, chặng mà -no-notify bỏ.
	stageNotify = "báo tin"
)

// answer là câu trả lời của một chặng, cùng chi tiết bằng tiếng Việt cho người đọc: đã thấy gì, hay còn thiếu gì.
type answer struct {
	state  state
	detail string
}

// state là một trong ba kết cục của một lần hỏi.
type state int

const (
	waiting state = iota // chưa tới; hỏi lại sau
	passed
	broken // hỏng hẳn; hỏi lại cũng vậy
)

// stage là một chặng.
type stage struct {
	name  string
	limit time.Duration // hỏi lại tới chừng này
	hint  string        // chặng hỏng thì xem gì tiếp
	// check hỏi một lần. Lỗi là không hỏi được, và làm chặng hỏng ngay.
	check func(ctx context.Context) (answer, error)
}

// runStages đi qua các chặng theo thứ tự, in mỗi chặng một dòng, và dừng ở chặng đầu tiên hỏng. Trả nil khi mọi chặng đạt. wait khác 0 thì thay hạn của mọi chặng.
func runStages(ctx context.Context, out io.Writer, stages []stage, wait time.Duration) error {
	begin := time.Now()
	for i, s := range stages {
		limit := s.limit
		if wait > 0 {
			limit = wait
		}
		detail, ok := s.run(ctx, limit)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !ok {
			if _, err := fmt.Fprintf(out, "%d %-11s HỎNG   %s\n  Xem tiếp: %s\n", i+1, s.name, detail, s.hint); err != nil {
				return err
			}
			return fmt.Errorf("smoke test stopped at stage %d of %d", i+1, len(stages))
		}
		if _, err := fmt.Fprintf(out, "%d %-11s đạt    %s sau %s\n", i+1, s.name, detail, time.Since(begin).Round(100*time.Millisecond)); err != nil {
			return err
		}
	}
	return nil
}

// run hỏi một chặng tới khi đạt, hỏng hẳn, hay hết limit. detail nói đã thấy gì khi đạt, và vì sao khi không.
func (s stage) run(ctx context.Context, limit time.Duration) (detail string, ok bool) {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	missing := "không có câu trả lời"
	for {
		a, err := s.check(ctx)
		switch {
		case err == nil && a.state != waiting: // kết luận rồi thì tin nó, kể cả khi hạn vừa hết đúng lúc đó
			return a.detail, a.state == passed
		case ctx.Err() != nil: // câu hỏi bị cắt vì hết hạn: lỗi của nó không nói gì hơn "quá lâu"
			return fmt.Sprintf("quá %s: %s", limit, missing), false
		case err != nil:
			return err.Error(), false
		}
		missing = a.detail
		select {
		case <-ctx.Done():
			return fmt.Sprintf("quá %s: %s", limit, missing), false
		case <-time.After(smokeEvery):
		}
	}
}

// smokeRun là một lần thử: dòng log của nó và mọi kết nối mà các chặng cần.
type smokeRun struct {
	conn   *pgx.Conn
	env    []string // cho tên người làm trong kiểm toán
	insp   *kafkax.Inspector
	kafka  kafkax.Config
	events *storage.Events
	door   *monitor.HTTPDoor

	batch, host, line string
	event             ids.EventID
	alert             string // rỗng tới khi chặng "luật" thấy cảnh báo
	// ends là offset cuối của hai topic lúc chưa gửi: dòng log chỉ có thể nằm sau đó.
	ends map[string]kafkax.Bounds
	// told là tin thử đã đưa vào hộp chờ của từng kênh không nhận cảnh báo mức thấp nhất.
	told map[string]bool
}

// smokeThrough chạy `siemctl smoke [-config path] [-wait duration] [-no-notify]`. Cần tài khoản quản trị PostgreSQL, tài khoản đọc ClickHouse, Kafka, và mục probe.* như target jobs. Ghi đúng một dòng log vào nguồn smoke, một cảnh báo rồi tự đóng nó, và gửi một tin thử
// qua mỗi kênh. Lỗi nghĩa là có chặng hỏng (mã thoát 1).
//
// -no-notify bỏ chặng "báo tin". `siemctl install` dùng nó: bản vừa cài chưa có kênh nào, và chặng đó coi vậy là hỏng.
func smokeThrough(ctx context.Context, args, env []string, out, errOut io.Writer) error {
	flags := newFlags("siemctl smoke")
	path := flags.String("config", "", "path to the YAML config file")
	wait := flags.Duration("wait", 0, "give every stage this long instead of its own limit")
	noNotify := flags.Bool("no-notify", false, "skip the last stage, for an installation that has no channel yet")
	if err := parseFlags(flags, args, 0); err != nil {
		return err
	}
	cfg, err := config.Load(env, *path)
	if err != nil {
		return &UsageError{Err: fmt.Errorf("invalid config: %w", err)}
	}
	if cfg.Probe.Token == "" || len(cfg.Kafka.Brokers) == 0 {
		return &UsageError{Err: errors.New("smoke needs SIEM_PROBE_URL and SIEM_PROBE_TOKEN (from siemctl smoke setup) and SIEM_KAFKA_BROKERS")}
	}
	store, err := loadReaderConfig(env, *path)
	if err != nil {
		return &UsageError{Err: err}
	}
	conn, closeConn, err := adminConn(ctx, env, errOut)
	if err != nil {
		return err
	}
	defer closeConn()
	identity, found, err := install.Load(ctx, conn)
	if err != nil {
		return err
	}
	if !found {
		return errors.New("this database has no install id: run siemctl migrate up")
	}

	r := &smokeRun{conn: conn, env: env, kafka: kafkax.Config{Brokers: cfg.Kafka.Brokers, ClientID: "siemctl"}, ends: map[string]kafkax.Bounds{}, told: map[string]bool{}}
	if r.door, err = monitor.NewHTTPDoor(cfg.Probe.URL, cfg.Probe.CAFile, cfg.Probe.Token); err != nil {
		return &UsageError{Err: err}
	}
	defer r.door.Close()
	if r.insp, err = kafkax.NewInspector(r.kafka); err != nil {
		return err
	}
	defer r.insp.Close()
	client, err := chquery.OpenLazy(store) // kho chết thì chặng 4 nói, không phải ở đây
	if err != nil {
		return err
	}
	defer func() { _ = client.Close() }()
	r.events = storage.NewEvents(client)
	r.write(identity.ID)

	stages := r.stages(kafkax.NewNames(cfg.Kafka.TopicPrefix))
	if *noNotify {
		stages = slices.DeleteFunc(stages, func(s stage) bool { return s.name == stageNotify })
	}
	err = runStages(ctx, out, stages, *wait)
	return errors.Join(err, closeSmokeAlerts(context.WithoutCancel(ctx), conn, env))
}

// closeSmokeAlerts đóng mọi cảnh báo còn mở của luật thử, mỗi cái một dòng kiểm toán "alert.close". Không chỉ của lần này: lần trước dừng ở chặng giữa thì dòng log của nó vẫn đi tiếp, và cảnh báo hiện ra sau khi lệnh đã thoát.
func closeSmokeAlerts(ctx context.Context, conn *pgx.Conn, env []string) error {
	open, err := alert.NewStore(conn).OpenOf(ctx, contract.AllSources(), smokeRule)
	if err != nil {
		return err
	}
	for _, id := range open {
		err := audited(ctx, conn, env, "alert.close", id, func(tx pgx.Tx, e *audit.Entry) error {
			e.Detail = map[string]string{"verdict": string(alert.Benign), "by": "siemctl smoke"}
			_, changed, err := alert.NewStore(tx).CloseAlert(ctx, contract.AllSources(), id, alert.Benign, smokeNote, nil)
			if err == nil && !changed {
				return audit.ErrNoChange // ai đó vừa đóng nó: không có gì để ghi
			}
			return err
		})
		if err != nil {
			return fmt.Errorf("close the test alert %s: %w", id, err)
		}
	}
	return nil
}

// write soạn dòng log và tính trước mã của sự kiện mà nó sẽ thành: mã là hàm của nội dung, nên biết được từ trước khi gửi. Mỗi lần chạy một tên máy riêng, nên một cảnh báo riêng, tìm được theo tên máy đó.
func (r *smokeRun) write(installID uuid.UUID) {
	at := time.Now().UTC().Truncate(time.Millisecond)
	id := uuid.New()
	r.batch, r.host = id.String(), "thu-"+id.String()[:8]
	r.line = "<14>1 " + at.Format("2006-01-02T15:04:05.000Z") + " " + r.host + " siemctl - - - siem-go smoke run " + r.batch
	r.event = ids.HTTPEventID(installID, source.Smoke, r.batch, 0, []byte(r.line))
}

// stages là bảy chặng, theo thứ tự.
func (r *smokeRun) stages(topics kafkax.Names) []stage {
	return []stage{
		{"nhận", 20 * time.Second, "log của target ingest; siemctl token list; token mới có hiệu lực sau 10 giây", func(ctx context.Context) (answer, error) { return r.send(ctx, topics) }},
		{"Kafka", 10 * time.Second, "Kafka có sống không; siemctl issues", func(ctx context.Context) (answer, error) {
			return r.inTopic(ctx, topics.IngestRaw, func(value []byte) ([]byte, string, error) {
				var rec ingestv1.RawRecord
				err := proto.Unmarshal(value, &rec)
				return rec.GetEventId(), "", err
			})
		}},
		{"chuẩn hoá", 30 * time.Second, "log của target normalizer", func(ctx context.Context) (answer, error) {
			return r.inTopic(ctx, topics.EventsNorm, func(value []byte) ([]byte, string, error) {
				var ev eventv1.NormalizedEvent
				err := proto.Unmarshal(value, &ev)
				return ev.GetEventId(), ev.GetParseError(), err
			})
		}},
		{"ghi kho", time.Minute, "log của target event-sink; ClickHouse có sống không", r.stored},
		{"tìm thấy", 10 * time.Second, "siemctl query -from -15m 'source_id=smoke'", r.queried},
		{"luật", 3 * time.Minute, "siemctl rule status; bảng luật có " + smokeRule + " chưa (siemctl migrate up gieo)", r.fired},
		{stageNotify, time.Minute, "siemctl notify list", r.delivered},
	}
}

// send nhớ hai topic đang dài tới đâu rồi gửi dòng log. Cửa nhận trả khác 200 thì gửi lại cùng mã lô, nên không sinh sự kiện thứ hai.
func (r *smokeRun) send(ctx context.Context, topics kafkax.Names) (answer, error) {
	for _, topic := range []string{topics.IngestRaw, topics.EventsNorm} {
		if _, ok := r.ends[topic]; ok {
			continue
		}
		b, err := r.insp.Bounds(ctx, topic, time.Time{})
		if err != nil {
			return answer{}, err
		}
		r.ends[topic] = b
	}
	start := time.Now()
	if err := r.door.Send(ctx, r.batch, r.line); err != nil {
		return answer{detail: "cửa nhận không nhận: " + err.Error()}, nil //nolint:nilerr // bị từ chối là "chưa tới": ingest có thể đang khởi động
	}
	return answer{passed, "cửa nhận trả 200 trong " + time.Since(start).Round(time.Millisecond).String() + ","}, nil
}

// inTopic tìm sự kiện trong phần của topic dài thêm từ lúc gửi. read trả mã sự kiện của một bản ghi, và lý do khi nó đã hỏng.
func (r *smokeRun) inTopic(ctx context.Context, topic string, read func(value []byte) (event []byte, broken string, err error)) (answer, error) {
	before := r.ends[topic]
	now, err := r.insp.Bounds(ctx, topic, time.Time{})
	if err != nil {
		return answer{}, err
	}
	for p, end := range now.End {
		if end <= before.End[p] {
			continue
		}
		part := kafkax.Slice{Topic: topic, TopicID: now.TopicID, Partition: p, From: before.End[p], To: end}
		for rec, err := range kafkax.ReadRange(ctx, r.kafka, part) {
			if err != nil {
				return answer{}, err
			}
			event, why, err := read(rec.Value)
			if err != nil || !slices.Equal(event, r.event[:]) {
				continue
			}
			if why != "" {
				return answer{broken, "parser không đọc được dòng thử: " + why}, nil
			}
			return answer{passed, fmt.Sprintf("%s[%d] offset %d,", topic, p, rec.Offset)}, nil
		}
	}
	return answer{detail: "chưa thấy sự kiện trong " + topic}, nil
}

// stored hỏi kho bằng mã sự kiện.
func (r *smokeRun) stored(ctx context.Context) (answer, error) {
	found, err := r.events.Arrived(ctx, []ids.EventID{r.event})
	if err != nil {
		return answer{}, err
	}
	if _, ok := found[r.event]; !ok {
		return answer{detail: "sự kiện chưa vào kho"}, nil
	}
	return answer{passed, "kho có sự kiện " + r.event.String()[:12] + ","}, nil
}

// queried tìm như một người tìm: bằng ngôn ngữ truy vấn, theo tên máy.
func (r *smokeRun) queried(ctx context.Context) (answer, error) {
	plan, err := query.Compile("source_id=" + source.Smoke + " device.hostname=" + r.host)
	if err != nil {
		return answer{}, err
	}
	t, err := query.Run(ctx, query.Store{Scanner: r.events, Aggregator: r.events}, plan, query.TimeRange{From: time.Now().Add(-15 * time.Minute), To: time.Now().Add(time.Minute)}, query.AllSources(), query.DefaultLimits())
	if err != nil {
		return answer{}, err
	}
	if len(t.Rows) == 0 {
		return answer{detail: "truy vấn không ra dòng nào"}, nil
	}
	return answer{passed, "truy vấn ra " + r.host + ","}, nil
}

// fired hỏi cảnh báo của luật thử về tên máy của lần này. Tìm theo luật và thực thể chứ không tính trước mã: cửa sổ
// của luật gối nhau, nên cửa sổ nào tạo cảnh báo là tuỳ lúc jobs chạy.
func (r *smokeRun) fired(ctx context.Context) (answer, error) {
	id, err := alert.NewStore(r.conn).ByEntity(ctx, smokeRule, []ids.EntityField{{Name: "device.hostname", Value: r.host}})
	if errors.Is(err, alert.ErrNotFound) {
		return answer{detail: "luật thử chưa kêu"}, nil
	}
	if err != nil {
		return answer{}, err
	}
	r.alert = id
	return answer{passed, "có cảnh báo " + id[:12] + ","}, nil
}

// delivered đòi mọi kênh đang bật gửi được một tin. Kênh nhận cảnh báo mức thấp nhất thì phải gửi được tin về chính cảnh báo thử; kênh chỉ nhận mức cao hơn thì nhận một tin thử, để lệnh này không bỏ sót điện thoại. Chưa có kênh nào là hỏng: cả đường đi thông mà
// không ai được báo thì chưa phải là thông.
func (r *smokeRun) delivered(ctx context.Context) (answer, error) {
	all, err := notify.Channels(ctx, r.conn)
	if err != nil {
		return answer{}, err
	}
	var names []string
	for _, c := range all {
		if !c.Enabled {
			continue
		}
		var a answer
		if c.MinSeverity > int(alert.SeverityInfo) {
			a, err = r.testChannel(ctx, c.Name)
		} else {
			a, err = r.alertThrough(ctx, c)
		}
		if err != nil || a.state != passed {
			return a, err
		}
		names = append(names, c.Name)
	}
	if len(names) == 0 {
		return answer{broken, "chưa có kênh nào: thêm bằng siemctl notify add"}, nil
	}
	return answer{passed, "đã gửi qua " + strings.Join(names, ", ") + ","}, nil
}

// testChannel gửi một tin thử qua kênh name, một lần cho cả lượt chạy.
func (r *smokeRun) testChannel(ctx context.Context, name string) (answer, error) {
	if r.told[name] {
		return answer{state: passed}, nil
	}
	switch _, err := sendTest(ctx, r.conn, r.env, name, smokeTell); {
	case errors.Is(err, notify.ErrNotSent):
		return answer{broken, "kênh " + name + ": " + err.Error()}, nil
	case err != nil:
		return answer{}, err
	}
	r.told[name] = true
	return answer{state: passed}, nil
}

// alertThrough hỏi tin về cảnh báo thử đã đi qua kênh c chưa.
func (r *smokeRun) alertThrough(ctx context.Context, c notify.Channel) (answer, error) {
	queued, sent, err := notify.AlertSent(ctx, r.conn, c.ID, r.alert)
	switch {
	case err != nil:
		return answer{}, err
	case !queued:
		return answer{broken, "cảnh báo thử không để lại tin nào cho kênh " + c.Name}, nil
	case !sent && c.LastError != nil && c.Failures > 0:
		return answer{detail: "kênh " + c.Name + " đang hỏng: " + *c.LastError}, nil
	case !sent:
		return answer{detail: "kênh " + c.Name + " chưa gửi xong"}, nil
	}
	return answer{state: passed}, nil
}
