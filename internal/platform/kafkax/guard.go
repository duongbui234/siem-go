package kafkax

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// guardInterval là nhịp Guard hỏi mã của các topic sau khi đã kiểm đạt. Client đọc không phải lúc
// nào cũng báo topic bị tạo lại: tạo lại sau hơn 20 giây thì nó im lặng mãi (LLD 02 mục 3.6). Chỉ
// nhịp hỏi này thấy. guardTimeout là hạn một lần hỏi: quá hạn thì bỏ lần đó, nên broker treo không
// chặn các lần sau (LLD 02 mục 5).
const (
	guardInterval = 10 * time.Second
	guardTimeout  = 5 * time.Second
)

// Trước khi kiểm đạt, Guard hỏi lại sau verifyFirstWait, gấp đôi mỗi lần tới verifyMaxWait. Topic
// thiếu liên tục missingLimit mới là lỗi: ngay sau khi tạo, có broker chưa biết topic mới (TD-22).
const (
	verifyFirstWait = time.Second
	verifyMaxWait   = 10 * time.Second
	missingLimit    = 30 * time.Second
)

// Guard canh các topic mà một tiến trình dùng, theo hai bước. Trước hết kiểm cấu hình: chưa mọi
// topic đạt thì kênh Ready chưa đóng, và client mang Config.Ready chưa đọc, chưa ghi gì. Sau đó
// canh mã topic: cùng tên mà khác mã nghĩa là topic đã bị xoá rồi tạo lại, client của tiến trình
// đọc và ghi theo mã cũ, nên chỉ còn cách thoát để khởi động lại. Một Guard cho cả tiến trình.
type Guard struct {
	cfg   Config
	want  []TopicSpec
	log   *slog.Logger
	ready chan struct{}
	// missingLimit là trường chứ không chỉ là hằng để test không phải chờ 30 giây.
	missingLimit time.Duration
	// ids là mã thấy lần đầu của từng topic; chỉ goroutine của Run đụng tới.
	ids map[string][16]byte
	// onKafka nhận kết quả mỗi lần hỏi lúc khởi động; nil thì không ai nghe.
	onKafka func(up bool)
}

// OnKafka đăng ký hàm nhận kết quả mỗi lần Guard hỏi Kafka trước khi topic đạt: false khi không
// hỏi được. Lúc Kafka chết từ đầu thì chưa target nào đọc hay ghi, nên đây là chỗ duy nhất biết.
// Sau khi Ready đóng thì không gọi nữa: trạng thái đến từ việc thật của target (LLD 02 mục 3.12).
// Gọi trước Run; f chạy trong goroutine của Run nên không được chặn.
func (g *Guard) OnKafka(f func(up bool)) { g.onKafka = f }

// NewGuard tạo Guard cho các topic của want, tên đã ghép tiền tố, mỗi topic một phần tử. log nhận
// các dòng chờ Kafka, để người vận hành biết vì sao tiến trình chưa nhận việc. Chưa kết nối gì:
// client được tạo và đóng trong Run, nên người gọi bỏ dở trước Run không phải dọn.
func NewGuard(cfg Config, want []TopicSpec, log *slog.Logger) (*Guard, error) {
	if len(cfg.Brokers) == 0 {
		return nil, ErrNoBrokers
	}
	return &Guard{
		cfg: cfg, want: want, log: log, ready: make(chan struct{}),
		missingLimit: missingLimit, ids: map[string][16]byte{},
	}, nil
}

// Ready trả kênh được đóng khi mọi topic đạt. Đóng kênh báo cho mọi goroutine đang chờ cùng lúc,
// và ai tới sau cũng đi qua ngay. Kênh không bao giờ đóng nếu Run trả về trước khi kiểm đạt.
func (g *Guard) Ready() <-chan struct{} { return g.ready }

// Run kiểm cấu hình các topic, đóng Ready, rồi hỏi mã của chúng mỗi 10 giây, tới khi ctx bị huỷ
// (trả nil). Lỗi, lúc nào cũng nêu tên topic: cấu hình yếu hơn spec, topic thiếu liên tục 30 giây,
// ErrTopicRecreated khi mã đổi, ErrNoTopicID khi broker không trả mã. Kafka không trả lời không
// phải lỗi: hỏi lại mãi. Chặn suốt đời tiến trình; chỉ gọi một lần.
func (g *Guard) Run(ctx context.Context) error {
	cl, err := kgo.NewClient(g.cfg.opts()...)
	if err != nil {
		return fmt.Errorf("create kafka topic guard: %w", err)
	}
	defer cl.Close()
	adm := kadm.NewClient(cl)
	if err := g.verify(ctx, adm); err != nil || ctx.Err() != nil {
		return err
	}
	g.log.InfoContext(ctx, "kafka topics verified, reading and writing", logging.KeyCount, len(g.want))
	close(g.ready)
	return g.watch(ctx, adm)
}

// verify hỏi cấu hình các topic tới khi mọi topic đạt và đã nhớ mã (trả nil) hay ctx bị huỷ (trả
// nil; người gọi xét ctx). Cấu hình yếu là lỗi ngay, vì chờ không làm nó khá hơn. Không hỏi được
// thì chờ và hỏi lại; topic thiếu thì chờ tới missingLimit, tính từ lần đầu thấy thiếu trong một
// chuỗi hỏi được liên tục.
func (g *Guard) verify(ctx context.Context, adm *kadm.Client) error {
	var missingSince time.Time
	for wait := verifyFirstWait; ; wait = min(2*wait, verifyMaxWait) {
		states, err := g.describe(ctx, adm)
		if g.onKafka != nil && ctx.Err() == nil {
			g.onKafka(err == nil)
		}
		pause := wait
		switch {
		case ctx.Err() != nil:
			return nil
		case err != nil:
			missingSince = time.Time{} // không hỏi được thì không biết có thiếu hay không
			g.log.WarnContext(ctx, "cannot check kafka topics yet, not reading or writing",
				logging.KeyDependency, "kafka", logging.KeyError, err, logging.KeyRetryIn, wait)
		default:
			missing, err := g.judge(states)
			if err != nil {
				return err
			}
			if len(missing) == 0 {
				return nil
			}
			if missingSince.IsZero() {
				missingSince = time.Now()
			}
			left := g.missingLimit - time.Since(missingSince)
			if left <= 0 {
				errs := make([]error, len(missing))
				for i, name := range missing {
					errs[i] = fmt.Errorf("topic %s: does not exist after %s; create it with siemctl migrate up", name, g.missingLimit)
				}
				return errors.Join(errs...)
			}
			pause = min(wait, left)
			g.log.WarnContext(ctx, "kafka topics are missing, not reading or writing",
				logging.KeyTopic, strings.Join(missing, ","), logging.KeyRetryIn, pause)
		}
		if sleep(ctx, pause) != nil {
			return nil
		}
	}
}

// judge so mỗi topic đang có với spec của nó. missing là tên các topic chưa có. Lỗi nêu mọi chỗ
// yếu của mọi topic để người vận hành sửa một lượt, hoặc là broker không trả mã (ErrNoTopicID).
// Topic đạt thì mã của nó được nhớ cho bước canh.
func (g *Guard) judge(states map[string]topicState) (missing []string, err error) {
	var errs []error
	for _, spec := range g.want {
		st, ok := states[spec.Name]
		if !ok {
			missing = append(missing, spec.Name)
			continue
		}
		if err := checkTopic(spec, st); err != nil {
			errs = append(errs, err)
			continue
		}
		errs = append(errs, g.remember(spec.Name, st.id))
	}
	return missing, errors.Join(errs...)
}

// describe hỏi trạng thái các topic của Guard một lần, trong hạn guardTimeout.
func (g *Guard) describe(ctx context.Context, adm *kadm.Client) (map[string]topicState, error) {
	ctx, cancel := context.WithTimeout(ctx, guardTimeout)
	defer cancel()
	names := make([]string, len(g.want))
	for i, s := range g.want {
		names[i] = s.Name
	}
	return describeTopics(ctx, adm, names)
}

// watch hỏi mã các topic mỗi guardInterval tới khi ctx bị huỷ (trả nil) hay một mã đổi.
func (g *Guard) watch(ctx context.Context, adm *kadm.Client) error {
	t := time.NewTicker(guardInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
		if err := g.check(ctx, adm); err != nil {
			return err
		}
	}
}

// check hỏi mã một lần, trong hạn guardTimeout, và so với mã đã nhớ. Chỉ hỏi metadata: cấu hình đã
// kiểm lúc khởi động, không kiểm lại mỗi 10 giây.
func (g *Guard) check(ctx context.Context, adm *kadm.Client) error {
	ctx, cancel := context.WithTimeout(ctx, guardTimeout)
	defer cancel()
	names := slices.Sorted(maps.Keys(g.ids))
	meta, err := adm.Metadata(ctx, names...)
	if err != nil {
		return nil // Kafka không trả lời: việc của target là chờ, không phải của Guard
	}
	for _, name := range names {
		t, ok := meta.Topics[name]
		if !ok || t.Err != nil {
			continue // đã xoá mà chưa tạo lại: chưa biết gì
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

// checkTopic so topic đang có với spec và trả lỗi nêu mọi chỗ yếu hơn, mỗi chỗ một dòng gồm tên
// topic, giá trị đang có, giá trị cần, và lệnh sửa nếu có lệnh sửa được (số partition và số bản sao thì
// siemctl không tự đổi). Hàm thuần, nên mọi ca kiểm được không cần Kafka. Khác
// planTopic (của siemctl) ở chỗ nó không sửa gì, và chấp nhận mọi giá trị không yếu hơn:
// segment.bytes không xét, vì nó chỉ đổi mức partition phình quá trần giữ.
func checkTopic(spec TopicSpec, have topicState) error {
	var errs []error
	if have.partitions != int(spec.Partitions) {
		errs = append(errs, fmt.Errorf("topic %s: has %d partitions, need %d", spec.Name, have.partitions, spec.Partitions))
	}
	if have.replicas < int(spec.Replicas) {
		errs = append(errs, fmt.Errorf("topic %s: replication factor is %d, need at least %d", spec.Name, have.replicas, spec.Replicas))
	}
	want := spec.configs()
	delete(want, cfgSegmentBytes)
	for _, k := range slices.Sorted(maps.Keys(want)) {
		if gap := weakConfig(k, have.configs[k], want[k], have.replicas); gap != "" {
			errs = append(errs, errors.New("topic "+spec.Name+": "+k+" "+gap+"; siemctl migrate up fixes it"))
		}
	}
	return errors.Join(errs...)
}

// weakConfig trả phần sau tên mục của dòng lỗi khi giá trị have của mục key yếu hơn want; rỗng khi
// chấp nhận được. replicas là số bản sao đang có: đòi nhiều bản sao đồng bộ hơn số đó thì không
// bản ghi nào ghi được.
func weakConfig(key, have, want string, replicas int) string {
	h, herr := strconv.ParseInt(have, 10, 64)
	w, werr := strconv.ParseInt(want, 10, 64)
	numbers := herr == nil && werr == nil
	if have == want || stronger(key, have, want, replicas) || (key == cfgMaxMessage && numbers && h > w) {
		return ""
	}
	if have == "" {
		have = "unknown"
	}
	switch key {
	case cfgMinInSync:
		if numbers && h > int64(replicas) {
			return "is " + have + ", but it has only " + strconv.Itoa(replicas) + " replicas"
		}
		return "is " + have + ", need at least " + want
	case cfgMaxMessage, cfgRetentionBytes, cfgRetentionMs:
		if want == "-1" {
			return "is " + have + ", need -1 (no limit)"
		}
		return "is " + have + ", need at least " + want
	default:
		return "is " + have + ", need " + want
	}
}
