// Package normalize là target normalizer: bản ghi thô trên ingest.raw thành sự kiện OCSF trên
// events.norm. Bản ghi không parse được thành Base Event; bản ghi không đọc
// được envelope hoặc làm parser panic vào ingest.raw.dlq. Không bản ghi nào bị bỏ mà không
// để lại dấu vết (INV-04).
//
// Normalizer.Process là hàm thuần (không I/O) biến một bản ghi Kafka thành đúng một đầu ra, nhiều sự kiện khi parser tách
// một mảng (split_array), hoặc không đầu ra nào khi parser cố ý bỏ dòng; Service quanh nó lo đọc, ghi và commit offset.
package normalize

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/duongbui234/siem-go/content"
	dlqv1 "github.com/duongbui234/siem-go/gen/siem/dlq/v1"
	eventv1 "github.com/duongbui234/siem-go/gen/siem/event/v1"
	ingestv1 "github.com/duongbui234/siem-go/gen/siem/ingest/v1"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/normalize/decl"
	"github.com/duongbui234/siem-go/internal/normalize/ocsf"
	"github.com/duongbui234/siem-go/internal/normalize/parsers"
	"github.com/duongbui234/siem-go/internal/normalize/parsers/syslog"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/retention"
)

// Giai đoạn ghi vào DeadLetter.stage (quy-tac-code mục 3).
const (
	StageNormalize = "normalize"
	StagePanic     = "normalize-panic"
)

// reasonTooLarge là lý do khi đầu ra lớn hơn trần một bản ghi Kafka. Nó cũng là giá trị của nhãn
// stage ở siem_dlq_records_total, để người vận hành thấy riêng loại này.
const reasonTooLarge = "too_large"

// Lý do parse_error của Base Event. Base Event không có lý do nào là dòng đọc được mà chưa có lớp OCSF (ADR-0050): nó
// không hỏng, nên chỗ nào đếm dòng hỏng phải đếm theo parse_error, không theo class_uid 0.
const (
	ParseErrorNoParser      = "no_parser"
	ParseErrorSyntax        = "syntax"
	ParseErrorTimeout       = "timeout"
	ParseErrorUnknownSource = "unknown_source"
	// ParseErrorTooBig: phân tích được nhưng sự kiện vượt maxEventBytes, nên chỉ còn dòng gốc.
	ParseErrorTooBig = "too_big"
	// ParseErrorEnvelope: parser đọc được nhưng phần vỏ của bản ghi hỏng (RawRecord.envelope_error).
	ParseErrorEnvelope = "envelope"
	// ParseErrorSplitLimit: parser có split_array nhưng mảng vượt trần, nên cả dòng là một Base Event (ADR-0057).
	ParseErrorSplitLimit = "split_limit"
)

// Lý do trong DeadLetter.error: chuỗi cố định, không bao giờ chứa nội dung bản ghi (T-17).
const (
	reasonEnvelope = "decode envelope"
	reasonEventID  = "invalid event id"
	reasonNoSource = "missing source id"
	reasonPanic    = "parser panic"
	reasonInstall  = "invalid install id"
	reasonAuth     = "invalid source auth"
)

// maxEventBytes là trần của một sự kiện đã mã hoá (LLD 03 mục 3.9), chừa khoảng trống dưới trần một
// bản ghi Kafka (kafkax.MaxRecordBytes, 1 MiB) cho phần khung của lô ghi.
const maxEventBytes = 900_000

// Giờ trong log được tin khi nằm trong khoảng này quanh lúc nhận (LLD 03 mục 3.11). Ngoài khoảng là
// đồng hồ nguồn sai hay bị giả: dùng nó thì sự kiện rơi ra ngoài mọi cửa sổ đang được xét (T-28).
const (
	maxFutureSkew = 15 * time.Minute
	maxLogAge     = 365 * 24 * time.Hour
)

// schemaVersion là NormalizedEvent.schema_version hiện tại.
const schemaVersion = 1

// Record là một bản ghi đọc từ ingest.raw cùng toạ độ của nó.
type Record struct {
	Topic     string
	TopicID   [16]byte // mã topic của lần đọc này; đi vào thư lỗi
	Partition int32
	Offset    int64
	Key       []byte
	Value     []byte
}

// Result là đầu ra của đúng một bản ghi: Event; hoặc Children khi parser tách dòng thành nhiều sự kiện; hoặc DeadLetter
// khi bản ghi phải vào DLQ; hoặc không gì cả khi parser cố ý bỏ dòng (Skipped khác SkipNone, Source là nguồn của dòng).
type Result struct {
	Event *eventv1.NormalizedEvent
	// Children có ít nhất một sự kiện khi khác nil; phần tử bị drop hay sample không có mặt.
	Children   []*eventv1.NormalizedEvent
	DeadLetter *dlqv1.DeadLetter
	Skipped    Skip
	Source     string // chỉ có khi Skipped
}

// Normalizer biến bản ghi thô thành sự kiện chuẩn hoá. Dùng đồng thời được.
type Normalizer struct {
	gate    *install.Gate
	sources Sources
	now     func() time.Time
	log     *slog.Logger
	m       *Metrics
	// dlqTopic là nhãn topic của siem_dlq_records_total: tên thật, để người vận hành tìm đúng topic.
	dlqTopic string
	geo      GeoIP // nil khi không nối GeoIP

	base      map[string]parsers.Parser // parser của binary
	overrides map[string]parsers.Parser // WithParser, chỉ test đặt; thắng mọi thứ cùng tên
	user      UserParsers               // nil khi không có bảng người dùng
	static    *parserSet                // tập khi user nil
	set       atomic.Pointer[parserSet] // tập dựng từ bản chụp người dùng gần nhất
	building  sync.Mutex                // chỉ một goroutine dựng tập mới
}

// shipped là các parser khai báo đi kèm binary, biên dịch một lần cho cả tiến trình. Tệp hỏng là lỗi của bản phát
// hành, không phải của người vận hành, nên panic ngay lần gọi đầu; bài thử của gói này gọi nó.
var shipped = sync.OnceValue(func() []parsers.Parser {
	entries, err := content.Parsers.ReadDir("parsers")
	if err != nil {
		panic(fmt.Sprintf("read shipped parsers: %v", err))
	}
	out := make([]parsers.Parser, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() { // parsers/samples/ giữ dòng mẫu, không phải tệp parser
			continue
		}
		src, err := content.Parsers.ReadFile("parsers/" + e.Name())
		if err != nil {
			panic(fmt.Sprintf("read shipped parser %s: %v", e.Name(), err))
		}
		p, err := decl.Compile(src)
		if err != nil {
			panic(fmt.Sprintf("compile shipped parser %s: %v", e.Name(), err))
		}
		out = append(out, p)
	}
	return out
})

// builtin trả mọi parser có sẵn trong binary: hai parser header syslog viết bằng Go và các parser khai báo đi kèm.
// New đăng ký đúng danh sách này. Chương trình khai báo bất biến nên nhiều Normalizer dùng chung được.
func builtin() []parsers.Parser {
	return append([]parsers.Parser{syslog.New5424(), syslog.New3164()}, shipped()...)
}

// ParserNames trả tên các parser có sẵn, xếp theo chữ cái. siemctl dùng nó để từ chối nguồn khai
// parser mà Normalizer sẽ không tìm thấy; cùng một danh sách nên hai bên không lệch nhau được.
func ParserNames() []string {
	var names []string
	for _, p := range builtin() {
		names = append(names, p.Name())
	}
	slices.Sort(names)
	return names
}

// ShippedParser là một parser của binary như lệnh liệt kê thấy.
type ShippedParser struct {
	Name, Version string
	// Core là các trường tệp parser khai là cốt lõi (ticket 36); rỗng với parser viết bằng Go và tệp không khai.
	Core []string
}

// Shipped trả mọi parser của binary cùng phiên bản và trường cốt lõi, xếp theo tên. Người gọi không được sửa Core.
func Shipped() []ShippedParser {
	var out []ShippedParser
	for _, p := range builtin() {
		s := ShippedParser{Name: p.Name(), Version: p.Version()}
		if declared, ok := p.(interface{ Core() []string }); ok {
			s.Core = declared.Core()
		}
		out = append(out, s)
	}
	slices.SortFunc(out, func(a, b ShippedParser) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// Option chỉnh Normalizer.
type Option func(*Normalizer)

// WithParser thêm hoặc thay parser cùng tên. Dùng trong test để cài parser panic.
func WithParser(p parsers.Parser) Option {
	return func(n *Normalizer) { n.overrides[p.Name()] = p }
}

// WithUserParsers nối bảng parser của người vận hành; không đặt thì chỉ có parser của binary.
func WithUserParsers(u UserParsers) Option { return func(n *Normalizer) { n.user = u } }

// WithGeoIP nối nguồn vị trí và nhà mạng của địa chỉ IP (LLD 11d); không đặt thì sự kiện không có các trường đó.
func WithGeoIP(g GeoIP) Option { return func(n *Normalizer) { n.geo = g } }

// WithClock thay đồng hồ ghi DeadLetter.failed_at.
func WithClock(now func() time.Time) Option { return func(n *Normalizer) { n.now = now } }

// WithLogger đặt logger cho dòng ERROR khi parser panic; mặc định bỏ log.
func WithLogger(l *slog.Logger) Option { return func(n *Normalizer) { n.log = l } }

// WithDLQTopic đặt tên topic DLQ ghi vào nhãn metric; mặc định là tên gốc, không tiền tố.
func WithDLQTopic(topic string) Option { return func(n *Normalizer) { n.dlqTopic = topic } }

// WithMetrics đặt metric đã đăng ký bằng NewMetrics; mặc định là metric không đăng ký.
func WithMetrics(m *Metrics) Option { return func(n *Normalizer) { n.m = m } }

// NewNormalizer tạo Normalizer của bản cài mà gate kiểm, với các parser của builtin.
func NewNormalizer(src Sources, gate *install.Gate, opts ...Option) *Normalizer {
	n := &Normalizer{
		gate:      gate,
		sources:   src,
		base:      map[string]parsers.Parser{},
		overrides: map[string]parsers.Parser{},
		now:       time.Now,
		log:       slog.New(slog.DiscardHandler),
		dlqTopic:  kafkax.NewNames("").IngestRawDLQ,
	}
	n.m, _ = NewMetrics(nil) // reg nil: không đăng ký nên không có lỗi
	for _, p := range builtin() {
		n.base[p.Name()] = p
	}
	for _, o := range opts {
		o(n)
	}
	n.static = n.compileSet(context.Background(), nil, nil) // không có tệp người dùng nên không biên dịch gì
	return n
}

// Events trả mọi sự kiện của bản ghi, rỗng khi nó vào DLQ hay bị bỏ.
func (r Result) Events() []*eventv1.NormalizedEvent {
	if r.Event != nil {
		return []*eventv1.NormalizedEvent{r.Event}
	}
	return r.Children
}

// Process biến một bản ghi ingest.raw thành đúng một đầu ra, hoặc trả lỗi khi không được ra đầu ra
// nào và người gọi không được commit bản ghi: bản ghi thuộc bản cài khác (*install.MismatchError), hay
// ctx bị huỷ trong lúc chờ một nguồn chưa thấy. Có thể chặn tới 10 giây (Sources). Các đầu ra:
//   - envelope, mã bản cài, source_auth, source_id hay event_id hỏng: DeadLetter stage "normalize";
//   - parser panic: DeadLetter stage "normalize-panic", log ERROR không kèm nội dung bản ghi;
//   - nguồn không tra được, parser lỗi hoặc không có parser: Base Event có parse_error, giữ nguyên
//     dòng gốc;
//   - parser đọc được mà chưa xếp vào lớp nào (ca class 0 của parser khai báo, ADR-0050): Base Event không có
//     parse_error, Result tính như một sự kiện thường;
//   - ca khớp của parser có bước drop, hay bước sample loại dòng: không đầu ra nào, Result.Skipped nói lý do;
//   - parser có split_array và dòng tách được: Result.Children, mỗi phần tử một sự kiện mang event_id
//     ids.SplitEventID(mã dòng, chỉ số trong mảng) và raw_data là byte của phần tử (ADR-0057). drop, sample, lỗi đọc và
//     too_big xét riêng từng phần tử; mọi phần tử bị bỏ thì là Skipped. Mảng quá trần: một Base Event "split_limit";
//   - sự kiện mã hoá ra quá maxEventBytes: Base Event parse_error "too_big", chỉ còn dòng gốc;
//   - còn lại: sự kiện OCSF của parser.
//
// Bản ghi đi qua HTTP (POST /ingest, HEC, OTLP) của nguồn dùng parser đọc chữ mà là vỏ JSON của bộ chuyển
// log thì parser nhận dòng bên trong, các khoá ngoài vào unmapped dưới "envelope." (unwrap). Phần vỏ mà cửa
// nhận đã tách (attributes, envelope_time, envelope_error) được gộp vào sự kiện ở mọi nhánh trên
// (withShell, build). Giờ trong log ngoài khoảng tin được thì time là lúc nhận (pickTime). raw_data là cả
// bản ghi đã nhận, trừ sự kiện tách từ mảng.
//
// Nguồn lấy từ envelope, do cửa nhận đặt từ danh tính kết nối (INV-03): ingest.raw không có khoá,
// và chỉ cửa nhận được ghi topic này.
func (n *Normalizer) Process(ctx context.Context, r Record) (Result, error) {
	return n.process(ctx, r, n.current(ctx))
}

// process là Process với tập parser đã chọn sẵn: Service lấy tập một lần cho cả lô, để đổi bảng giữa lô không làm hai
// dòng liền nhau của một lô chạy hai bản parser.
func (n *Normalizer) process(ctx context.Context, r Record, set *parserSet) (Result, error) {
	var env ingestv1.RawRecord
	if err := proto.Unmarshal(r.Value, &env); err != nil {
		return n.dead(r, sourceUnknown, StageNormalize, reasonEnvelope), nil
	}
	// Mã bản cài trước mọi kiểm khác: bản ghi của bản cài khác phải làm cả đường dừng, không được
	// rơi vào topic lỗi vì một lý do phụ (nguồn lạ, chẳng hạn).
	switch err := n.gate.Check(env.GetInstallId()); {
	case errors.Is(err, install.ErrMalformed):
		return n.dead(r, sourceUnknown, StageNormalize, reasonInstall), nil
	case err != nil:
		return Result{}, fmt.Errorf("%w (topic %s, partition %d, offset %d)", err, r.Topic, r.Partition, r.Offset)
	}
	// "internal" cũng bị từ chối ở đây: nó dành cho tín hiệu của luật, do jobs ghi thẳng vào
	// events.norm. Bản ghi thô mang nó không đi qua cửa nhận nào.
	if a := env.GetSourceAuth(); a == ingestv1.SourceAuth_SOURCE_AUTH_UNSPECIFIED ||
		a == ingestv1.SourceAuth_SOURCE_AUTH_INTERNAL || ingestv1.SourceAuth_name[int32(a)] == "" {
		return n.dead(r, sourceUnknown, StageNormalize, reasonAuth), nil
	}
	if len(env.GetEventId()) != 16 {
		return n.dead(r, sourceUnknown, StageNormalize, reasonEventID), nil
	}
	if env.GetSourceId() == "" {
		return n.dead(r, sourceUnknown, StageNormalize, reasonNoSource), nil
	}
	src, known, err := n.sources.Lookup(ctx, env.GetSourceId())
	if err != nil {
		return Result{}, fmt.Errorf("look up source %s: %w", env.GetSourceId(), err)
	}

	// Che trước mọi thứ đọc nội dung, để raw_data, ocsf_json, unmapped và cột đều là bản đã che (T-39). Nguồn lạ thì che.
	// event_id đã tính ở cửa nhận trên dòng gốc nên không đổi.
	hidden := !src.NoMask && maskRecord(&env)

	line := record{env: &env, id: env.GetEventId(), raw: env.GetPayload(), policy: src.Policy, hidden: hidden}
	ev, parseErr := ocsf.Event{}, ParseErrorNoParser
	if !known {
		// Không parse thử: không biết parser nào thì đoán còn tệ hơn giữ nguyên dòng gốc.
		parseErr = ParseErrorUnknownSource
		n.m.unknownSource.Inc()
	} else if p, ok := set.byName[src.Parser]; ok {
		line.parser, line.version = p.Name(), p.Version()
		// Bước mask là của người viết parser, nên chạy cả khi nguồn tắt việc che mật khẩu.
		if m, ok := p.(parsers.Masker); ok {
			if masked, changed := m.Mask(env.GetPayload()); changed {
				env.Payload, line.raw, line.hidden = masked, masked, true
			}
		}
		input := env.GetPayload()
		// Chỉ bóc cho bản ghi đi qua HTTP và parser đọc chữ (ADR-0040): syslog là giao thức của chính
		// dòng log, còn parser đọc JSON cần cả đối tượng. raw_data vẫn là cả dòng đã nhận.
		if overHTTP(env.GetChannel()) && p.Format() == parsers.Text {
			if msg, extra, ok := unwrap(input); ok {
				input, line.wrapper = msg, extra
			}
		}
		in := parsers.Input{
			Payload: input, Location: src.Location, ReceivedAt: env.GetReceivedAt().AsTime(),
			// event_id là SHA-256 nên 32 bit bất kỳ của nó chia đều; đọc lại Kafka ra đúng số cũ (INV-11).
			Sample: binary.BigEndian.Uint32(env.GetEventId()),
		}
		parts, split, panicked := n.safeSplit(ctx, p, in, ids.EventID(env.GetEventId()), r, env.GetSourceId())
		if panicked {
			return n.dead(r, env.GetSourceId(), StagePanic, reasonPanic), nil
		}
		var err error
		switch {
		// Quá trần thì Split trả đúng một phần mang cả dòng: nó đi đường thường, giữ mã của dòng.
		case split && len(parts) == 1 && errors.Is(parts[0].Err, parsers.ErrSplitLimit):
			ev, err = parts[0].Event, parts[0].Err
		case split:
			return n.children(line, parts), nil
		default:
			ev, panicked, err = n.safeParse(ctx, p, in, r, env.GetSourceId())
			if panicked {
				return n.dead(r, env.GetSourceId(), StagePanic, reasonPanic), nil
			}
		}
		if errors.Is(err, parsers.ErrDropped) {
			return n.skip(env.GetSourceId(), SkipDropped), nil
		}
		if errors.Is(err, parsers.ErrSampled) {
			return n.skip(env.GetSourceId(), SkipSampled), nil
		}
		parseErr = parseErrorKind(err)
	}
	event := n.event(line, ev, parseErr)
	// Đếm sau khi đã biết kết cục, để một bản ghi vào chỉ được đếm một lần.
	result, label := "event", env.GetSourceId()
	if !known {
		label = sourceUnknown
	}
	if event.GetParseError() != "" {
		result = "base_event"
		n.m.parseErrors.WithLabelValues(label, line.parser, event.GetParseError()).Inc()
	}
	n.m.records.WithLabelValues(label, result).Inc()
	return Result{Event: event}, nil
}

// record là những gì của một bản ghi mà mọi sự kiện dựng từ nó dùng chung, cộng mã và dòng gốc của riêng sự kiện đang
// dựng: với sự kiện tách từ mảng, id và raw là của phần tử.
type record struct {
	env             *ingestv1.RawRecord
	id, raw         []byte
	wrapper         map[string]string // khoá ngoài của vỏ JSON mà bộ chuyển log bọc quanh dòng
	policy          retention.Policy
	parser, version string
	hidden          bool // đã che bí mật
}

// event dựng NormalizedEvent từ phần parser đã đọc: thêm phần vỏ, rút thành Base Event khi có lỗi, và dựng lại chỉ còn
// dòng gốc khi quá to. parseErr rỗng là đọc được. Sửa map của ev.
func (n *Normalizer) event(rec record, ev ocsf.Event, parseErr string) *eventv1.NormalizedEvent {
	// Khoá của vỏ có tiền tố "envelope." nên không đè khoá của parser, và không thành siem.*.
	if len(rec.wrapper) > 0 {
		if ev.Unmapped == nil {
			ev.Unmapped = make(map[string]string, len(rec.wrapper))
		}
		maps.Copy(ev.Unmapped, rec.wrapper)
	}
	switch {
	case parseErr != "":
		// Base Event giữ phần parser đã đọc được trước chỗ hỏng: thời gian, máy, header.
		ev = ocsf.Event{Time: ev.Time, Device: ev.Device, Unmapped: ev.Unmapped}
	case rec.env.GetEnvelopeError() != "":
		// Phần vỏ hỏng không làm mất phần parser đã đọc được.
		parseErr = ParseErrorEnvelope
	}
	event := n.build(rec, withShell(ev, rec.env), parseErr)
	// Chữ parser chép từ dòng nằm trong ocsf_json, unmapped_json và cột, và một byte điều khiển thành
	// sáu ký tự \u00XX, nên dòng 256 KiB có thể ra sự kiện 2 MB. Dựng lại không mang gì đã phân tích:
	// còn dòng gốc, không quá trần một bản ghi, nên vừa. Để nguyên thì Kafka từ chối và dòng chỉ còn
	// là một thư lỗi không nội dung (TooLarge, giờ chỉ là lưới cuối).
	if proto.Size(event) > maxEventBytes {
		// Phần vỏ vẫn đi theo: nó có trần (256 thuộc tính, 64 KiB) và không nằm trong dòng gốc.
		event = n.build(rec, withShell(ocsf.Event{}, rec.env), ParseErrorTooBig)
	}
	return event
}

// children dựng đầu ra của một dòng đã tách. Mã của mỗi sự kiện theo chỉ số của phần tử trong mảng, kể cả những phần tử
// đứng trước bị bỏ, nên đọc lại Kafka ra đúng mã cũ (INV-11). Bản ghi vẫn chỉ được đếm một lần ở
// siem_normalize_records_total; số sự kiện nó sinh ra có metric riêng.
func (n *Normalizer) children(line record, parts []parsers.Part) Result {
	source := line.env.GetSourceId()
	parent := ids.EventID(line.env.GetEventId())
	out := make([]*eventv1.NormalizedEvent, 0, len(parts))
	skipped, result := SkipSampled, "base_event"
	for i, part := range parts {
		switch {
		case errors.Is(part.Err, parsers.ErrDropped):
			skipped = SkipDropped
			continue
		case errors.Is(part.Err, parsers.ErrSampled):
			continue
		}
		child := line
		id := ids.SplitEventID(parent, uint64(i)) //nolint:gosec // G115: chỉ số của slice không âm
		child.id, child.raw = id[:], part.Raw
		event := n.event(child, part.Event, parseErrorKind(part.Err))
		if kind := event.GetParseError(); kind != "" {
			n.m.parseErrors.WithLabelValues(source, line.parser, kind).Inc()
		} else {
			result = "event"
		}
		out = append(out, event)
	}
	if len(out) == 0 {
		return n.skip(source, skipped)
	}
	n.m.records.WithLabelValues(source, result).Inc()
	n.m.splitEvents.WithLabelValues(source).Add(float64(len(out)))
	return Result{Children: out}
}

// skip là đầu ra của một dòng parser cố ý không giữ.
func (n *Normalizer) skip(source string, why Skip) Result {
	result := "dropped"
	if why == SkipSampled {
		result = "sampled"
	}
	n.m.records.WithLabelValues(source, result).Inc()
	return Result{Skipped: why, Source: source}
}

// overHTTP báo kênh là một cửa đi qua HTTP, nơi bộ chuyển log có thể bọc dòng gốc trong JSON.
func overHTTP(c ingestv1.Channel) bool {
	return c == ingestv1.Channel_CHANNEL_HTTP || c == ingestv1.Channel_CHANNEL_SPLUNK_HEC || c == ingestv1.Channel_CHANNEL_OTLP_HTTP
}

// withShell gộp phần vỏ mà cửa nhận đã tách khỏi bản ghi (HEC, OTLP) vào ev, trước khi dựng sự kiện. Thuộc
// tính chỉ vào unmapped dưới "envelope.", nên tên nào cũng không chạm được nguồn, máy hay khoá hệ thống
// (INV-03, T-01); khoá trùng với vỏ JSON của payload thì thuộc tính thắng, vì khoá kia còn trong raw_data.
// Giờ của vỏ chỉ lấp chỗ trống: log có giờ thì dùng giờ của log. Sửa map của ev, không dùng chung được.
func withShell(ev ocsf.Event, env *ingestv1.RawRecord) ocsf.Event {
	if attrs := env.GetAttributes(); len(attrs) > 0 {
		if ev.Unmapped == nil {
			ev.Unmapped = make(map[string]string, len(attrs))
		}
		for name, value := range attrs {
			ev.Unmapped[wrapperPrefix+name] = value
		}
	}
	if ts := env.GetEnvelopeTime(); ev.Time == 0 && ts.IsValid() {
		ev.Time = ts.AsTime().UnixMilli()
	}
	return ev
}

// safeParse gọi parser và chặn panic của riêng bản ghi này (quy-tac-code mục 3, ngoại lệ của
// Normalizer): một dòng log lạ của một nguồn không được dừng xử lý của mọi nguồn (NFR-17).
// sourceID chỉ để ghi log.
func (n *Normalizer) safeParse(ctx context.Context, p parsers.Parser, in parsers.Input, r Record, sourceID string) (ev ocsf.Event, panicked bool, err error) {
	defer n.recoverParser(ctx, p, r, sourceID, &panicked)
	ev, err = p.Parse(ctx, in)
	return ev, false, err
}

// safeSplit hỏi parser có tách dòng này không, chặn panic như safeParse. split = false khi parser không biết tách hay
// dòng này không tách. parent là mã của dòng: số sample của mỗi phần tử lấy từ mã sự kiện con, nên đọc lại Kafka giữ
// đúng những phần tử cũ.
func (n *Normalizer) safeSplit(
	ctx context.Context, p parsers.Parser, in parsers.Input, parent ids.EventID, r Record, sourceID string,
) (parts []parsers.Part, split, panicked bool) {
	s, ok := p.(parsers.Splitter)
	if !ok {
		return nil, false, false
	}
	defer n.recoverParser(ctx, p, r, sourceID, &panicked)
	parts, split = s.Split(ctx, in, func(index int) uint32 {
		id := ids.SplitEventID(parent, uint64(index)) //nolint:gosec // G115: chỉ số của slice không âm
		return binary.BigEndian.Uint32(id[:])
	})
	return parts, split, false
}

// recoverParser phải được gọi trực tiếp bằng defer: nó chặn panic của parser, đếm, và ghi một dòng ERROR không mang nội
// dung bản ghi.
func (n *Normalizer) recoverParser(ctx context.Context, p parsers.Parser, r Record, sourceID string, panicked *bool) {
	v := recover()
	if v == nil {
		return
	}
	*panicked = true
	n.m.panics.WithLabelValues(StagePanic).Inc()
	// Không ghi v: giá trị panic có thể chứa byte của bản ghi (T-17). Stack chỉ có
	// tên hàm và địa chỉ, đủ để sửa parser.
	n.log.ErrorContext(ctx, "parser panic",
		logging.KeyParser, p.Name(),
		logging.KeySourceID, sourceID,
		logging.KeyPartition, r.Partition,
		logging.KeyOffset, r.Offset,
		logging.KeyStack, string(debug.Stack()))
}

func parseErrorKind(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, context.DeadlineExceeded):
		return ParseErrorTimeout
	case errors.Is(err, parsers.ErrSplitLimit):
		return ParseErrorSplitLimit
	default:
		// ErrSyntax và mọi lỗi khác của parser đều do dữ liệu (nhóm Data): thử lại vô ích.
		return ParseErrorSyntax
	}
}

// build điền trường hệ thống từ envelope và cấu hình rồi dựng NormalizedEvent. Mọi giá trị ở
// đây ghi đè đầu ra của parser (T-19).
func (n *Normalizer) build(rec record, ev ocsf.Event, parseErr string) *eventv1.NormalizedEvent {
	env, parserName, parserVersion := rec.env, rec.parser, rec.version
	receivedAt := env.GetReceivedAt().AsTime()

	// Lớp 2: khoá siem.* đến từ log bị xoá trước khi Normalizer ghi phần của nó.
	for k := range ev.Unmapped {
		if k == "siem" || strings.HasPrefix(k, "siem.") {
			delete(ev.Unmapped, k)
			n.m.reservedStripped.WithLabelValues(parserName).Inc()
		}
	}
	// Lý do phần vỏ hỏng là phần Normalizer tự ghi, nên đặt sau bước xoá, log không giả được.
	if reason := env.GetEnvelopeError(); reason != "" {
		if ev.Unmapped == nil {
			ev.Unmapped = map[string]string{}
		}
		ev.Unmapped["siem.envelope_error"] = reason
	}
	// Phần chưa hiểu và dòng gốc đi bằng trường riêng, không nằm thêm lần nữa trong ocsf_json: cả
	// hai nặng và nén kém, mà lúc đọc chquery.JoinOCSF ghép lại được.
	unmapped := unmappedJSON(ev.Unmapped)
	ev.Unmapped = nil

	eventTime, originalTime := pickTime(ev.Time, receivedAt)
	ev.Time = eventTime.UnixMilli()
	timeSuspect := originalTime != ""

	ev.Metadata.Version = ocsf.Version
	ev.Metadata.UID = hex.EncodeToString(rec.id)
	ev.Metadata.OriginalTime = originalTime // ghi đè cả khi rỗng: parser không được tự đặt (T-19)
	ev.Metadata.LogName = strings.ToLower(strings.TrimPrefix(env.GetChannel().String(), "CHANNEL_"))
	ev.Siem = &ocsf.Siem{
		SourceID:      env.GetSourceId(), // lớp 3: luôn từ envelope
		Parser:        parserName,
		ParserVersion: parserVersion,
		ReceivedAt:    receivedAt.UnixMilli(),
		ParseError:    parseErr,
		TimeSuspect:   timeSuspect,
		Masked:        rec.hidden,
	}

	cols := columns(&ev)
	// Sau columns vì dùng địa chỉ đã phân tích, trước marshal vì ghi cả vào ocsf_json.
	n.locate(&ev, cols)

	return &eventv1.NormalizedEvent{
		SchemaVersion: schemaVersion,
		EventId:       rec.id,
		SourceId:      env.GetSourceId(),
		Time:          timestamppb.New(eventTime),
		ReceivedAt:    env.GetReceivedAt(),
		ClassUid:      ev.ClassUID,
		CategoryUid:   ev.CategoryUID,
		ActivityId:    ev.ActivityID,
		TypeUid:       ev.TypeUID,
		SeverityId:    ev.SeverityID,
		StatusId:      ev.StatusID,
		OcsfVersion:   ocsf.Version,
		Parser:        parserName,
		ParserVersion: parserVersion,
		StorageClass:  rec.policy.StorageClass,
		ExpiresAt:     timestamppb.New(rec.policy.ExpiresAt(receivedAt)),
		Columns:       cols,
		OcsfJson:      marshal(ev),
		RawData:       rec.raw,
		UnmappedJson:  unmapped,
		ParseError:    parseErr,
		TimeSuspect:   timeSuspect,
		Traceparent:   env.GetTraceparent(),
		// Chép, không thay bằng mã của mình: bản ghi được cho qua giữ nguyên nguồn gốc, và
		// event-sink kiểm lại bằng cùng accept_ids.
		InstallId:  env.GetInstallId(),
		SourceAuth: env.GetSourceAuth(),
		// Cửa nhận đã đo lúc còn thấy cả dòng; ở đây payload có thể chỉ còn phần đầu.
		Truncated:    env.GetTruncated(),
		OriginalSize: env.GetOriginalSize(),
	}
}

// pickTime chọn time của sự kiện từ giờ trong log (mili giây epoch, 0 là log không ghi) và lúc nhận.
// Giờ trong log được dùng khi nằm từ maxLogAge trước tới maxFutureSkew sau lúc nhận, tính cả hai mốc.
// Ngoài khoảng thì trả lúc nhận, và original là giờ trong log (RFC 3339, UTC) để người đọc còn thấy;
// original khác rỗng nghĩa là giờ đáng ngờ. Hàm thuần.
func pickTime(loggedMillis int64, receivedAt time.Time) (t time.Time, original string) {
	if loggedMillis == 0 {
		return receivedAt, ""
	}
	logged := time.UnixMilli(loggedMillis).UTC()
	if logged.After(receivedAt.Add(maxFutureSkew)) || logged.Before(receivedAt.Add(-maxLogAge)) {
		return receivedAt, logged.Format(time.RFC3339Nano)
	}
	return logged, ""
}

// columns trích cột lọc nhanh. Mọi chuỗi lấy từ nội dung log phải đi qua validUTF8: trường string
// của protobuf từ chối byte không phải UTF-8, và một bản ghi không mã hoá được làm normalizer
// thoát, khởi động lại đọc đúng dòng đó rồi thoát tiếp (T-40).
func columns(ev *ocsf.Event) *eventv1.Columns {
	c := &eventv1.Columns{}
	if ev.User != nil {
		c.UserName = validUTF8(ev.User.Name)
	}
	// Một đầu của kết nối thành hai cột: địa chỉ và cổng.
	c.SrcIp, c.SrcPort = endpointColumns(ev.SrcEndpoint)
	c.DstIp, c.DstPort = endpointColumns(ev.DstEndpoint)
	switch {
	case ev.Device != nil:
		c.DeviceHostname = validUTF8(ev.Device.Hostname)
	case ev.DstEndpoint != nil:
		c.DeviceHostname = validUTF8(ev.DstEndpoint.Hostname)
	}
	switch {
	case ev.Process != nil:
		c.ProcessName, c.ProcessCmdLine = validUTF8(ev.Process.Name), validUTF8(ev.Process.CmdLine)
	case ev.Actor != nil && ev.Actor.Process != nil:
		// Ở sự kiện mạng, tệp, DNS và registry thì "process.name" trong câu tìm là tiến trình đã làm việc đó.
		c.ProcessName = validUTF8(ev.Actor.Process.Name)
	}
	if ev.Query != nil {
		c.DnsQuery = validUTF8(ev.Query.Hostname)
	}
	if ev.HTTPRequest != nil && ev.HTTPRequest.URL != nil {
		c.HttpUrl = validUTF8(ev.HTTPRequest.URL.URLString)
	}
	if ev.HTTPResponse != nil {
		c.HttpStatus = ev.HTTPResponse.Code
	}
	c.FileSha256 = validUTF8(fileSHA256(ev))
	return c
}

// fileSHA256 trả băm SHA-256 của tệp trong sự kiện, hoặc của tệp chạy của tiến trình khi tệp của sự kiện không có băm, ""
// khi cả hai đều không có. Đó là giá trị của cột file_sha256, mà câu tìm file.hashes.sha256 và loại file_hash của "lần
// đầu thấy" đọc (ADR-0061, LLD 14 mục 3.3). Tệp của sự kiện đứng trước vì ở sự kiện tệp, nó là thứ được ghi hay mở,
// còn tiến trình chỉ là kẻ làm việc đó.
func fileSHA256(ev *ocsf.Event) string {
	files := [2]*ocsf.File{ev.File}
	if ev.Process != nil {
		files[1] = ev.Process.File
	}
	for _, f := range files {
		if f == nil {
			continue
		}
		for _, h := range f.Hashes {
			if h.AlgorithmID == ocsf.AlgorithmSHA256 {
				return h.Value
			}
		}
	}
	return ""
}

// endpointColumns trả cột địa chỉ (16 byte, nil khi không đọc được) và cổng của một đầu kết nối; e được nil.
func endpointColumns(e *ocsf.Endpoint) ([]byte, uint32) {
	if e == nil {
		return nil, 0
	}
	a, err := netip.ParseAddr(e.IP)
	if err != nil {
		return nil, e.Port
	}
	ip := a.As16() // IPv4 thành dạng IPv4-mapped, khớp cột IPv6 của ClickHouse
	return ip[:], e.Port
}

// validUTF8 thay mỗi byte hỏng bằng một U+FFFD, đúng như encoding/json làm khi ghi ocsf_json, để
// cột và JSON cùng một giá trị. Chuỗi đã hợp lệ thì trả nguyên, không cấp phát. Byte đúng nguyên
// văn vẫn nằm ở raw_data.
func validUTF8(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	return string([]rune(s))
}

// marshal ghi JSON không thoát < > &: giá trị lấy từ log hay có các ký tự này, thoát HTML làm cột
// khó đọc mà không được gì vì ocsf_json không bao giờ nhúng vào HTML.
func marshal(v any) []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		// Chỉ có map[string]string, chuỗi và số: Encode không thể lỗi. Lỗi ở đây là lỗi lập trình.
		panic(fmt.Sprintf("marshal ocsf event: %v", err))
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n"))
}

func unmappedJSON(m map[string]string) string {
	if len(m) == 0 {
		return ""
	}
	return string(marshal(m))
}

// dead dựng DeadLetter giữ nguyên khoá và giá trị gốc, để phát lại về ingest.raw sau khi sửa.
// source là nhãn của số đo: tên nguồn khi bảng nguồn có nó, không thì sourceUnknown.
func (n *Normalizer) dead(r Record, source, stage, reason string) Result {
	n.m.records.WithLabelValues(source, "dlq").Inc()
	n.m.dlq.WithLabelValues(n.dlqTopic, stage).Inc()
	return Result{DeadLetter: &dlqv1.DeadLetter{
		SourceTopic:     r.Topic,
		SourceTopicId:   r.TopicID[:],
		SourcePartition: r.Partition,
		SourceOffset:    r.Offset,
		Key:             r.Key,
		Value:           r.Value,
		Stage:           stage,
		Error:           reason,
		FailedAt:        timestamppb.New(n.now()),
		InstallId:       n.gate.ID(),
	}}
}

// TooLarge đổi đầu ra res của bản ghi r, thứ Kafka từ chối vì quá to, thành một thư lỗi đủ nhỏ: chỉ
// lý do và vị trí, không khoá không giá trị. Vị trí đủ để đọc lại bản gốc ở ingest.raw khi nó còn
// trong thời gian giữ. Không chép nội dung vì topic lỗi cùng trần, và cắt ngắn thì thư lỗi trông
// như bản gốc mà không phải. res là thư lỗi quá to thì giữ giai đoạn và lý do cũ: bản ghi đó đã
// được đếm rồi. Không sửa res.
func (n *Normalizer) TooLarge(r Record, res Result) Result {
	if d := res.DeadLetter; d != nil {
		small := proto.Clone(d).(*dlqv1.DeadLetter) // Clone trả đúng kiểu đã đưa vào
		small.Key, small.Value = nil, nil
		small.Error += " (content omitted: " + reasonTooLarge + ")"
		return Result{DeadLetter: small}
	}
	n.m.dlq.WithLabelValues(n.dlqTopic, reasonTooLarge).Inc()
	return Result{DeadLetter: &dlqv1.DeadLetter{
		SourceTopic:     r.Topic,
		SourceTopicId:   r.TopicID[:],
		SourcePartition: r.Partition,
		SourceOffset:    r.Offset,
		Stage:           StageNormalize,
		Error:           reasonTooLarge,
		FailedAt:        timestamppb.New(n.now()),
		InstallId:       n.gate.ID(),
	}}
}
