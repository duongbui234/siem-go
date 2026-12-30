package normalize

import (
	"errors"
	"fmt"

	"github.com/prometheus/client_golang/prometheus"
)

// sourceUnknown là nhãn nguồn của bản ghi mà bảng nguồn không có, hay không đọc được tới tên nguồn. Tên trong bản ghi không bao giờ thành nhãn khi chưa thấy nó
// trong bảng: nhãn chỉ được mang những tên do người quản trị đặt, nên số chuỗi có hạn (T-17). Trùng tên với một nguồn thật thì không được, vì "_" không có trong tên nguồn.
const sourceUnknown = "_unknown"

// Metrics là metric của Normalizer. Nhãn chỉ có tên nguồn trong bảng, tên parser, loại lỗi, topic, giai đoạn: số giá trị
// có hạn, không có định danh nào (quy-tac-code mục 10).
type Metrics struct {
	records          *prometheus.CounterVec // source; result: event, base_event, dlq
	splitEvents      *prometheus.CounterVec // source
	parseErrors      *prometheus.CounterVec // source, parser, kind
	dlq              *prometheus.CounterVec // topic, stage
	panics           *prometheus.CounterVec // stage
	reservedStripped *prometheus.CounterVec // parser
	compileErrors    *prometheus.CounterVec // parser
	unknownSource    prometheus.Counter
}

// NewMetrics tạo metric và đăng ký vào reg (bỏ qua khi reg nil, cho test hàm thuần).
// siem_dlq_records_total và siem_record_panics_total dùng chung với Event Sink, Matcher: khi
// -target=all, target đăng ký sau dùng lại collector đã có thay vì trùng tên (quy-tac-code mục 10).
func NewMetrics(reg prometheus.Registerer) (*Metrics, error) {
	m := &Metrics{
		records: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "siem_normalize_records_total",
			Help: "Records read from ingest.raw by source and outcome (event, base_event, dlq, dropped, sampled).",
		}, []string{"source", "result"}),
		splitEvents: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "siem_normalize_split_events_total",
			Help: "Events produced by parsers that split one record into many (split_array), by source.",
		}, []string{"source"}),
		parseErrors: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "siem_normalize_parse_errors_total",
			Help: "Records turned into Base Event because parsing failed, by source, parser and kind.",
		}, []string{"source", "parser", "kind"}),
		dlq: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "siem_dlq_records_total",
			Help: "Records written to a dead letter topic, by topic and stage.",
		}, []string{"topic", "stage"}),
		panics: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "siem_record_panics_total",
			Help: "Panics recovered while processing a single record, by stage. Each one is a bug to fix.",
		}, []string{"stage"}),
		reservedStripped: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "siem_normalize_reserved_stripped_total",
			Help: "Reserved siem.* keys removed from parser output (T-19), by parser.",
		}, []string{"parser"}),
		compileErrors: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "siem_parser_compile_errors_total",
			Help: "User parser files that failed to compile when the table was reloaded, by parser.",
		}, []string{"parser"}),
		unknownSource: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "siem_normalizer_unknown_source_total",
			Help: "Records turned into Base Event because no source with their id was found.",
		}),
	}
	if reg == nil {
		return m, nil
	}
	var errs []error
	for _, c := range []**prometheus.CounterVec{
		&m.records, &m.parseErrors, &m.dlq, &m.panics, &m.reservedStripped, &m.compileErrors, &m.splitEvents,
	} {
		var err error
		*c, err = register(reg, *c)
		errs = append(errs, err)
	}
	errs = append(errs, reg.Register(m.unknownSource))
	return m, errors.Join(errs...)
}

// register đăng ký c, hoặc trả collector cùng tên đã có. Trùng tên mà khác nhãn hay khác kiểu
// là hai target khai báo một metric khác nhau: lỗi khởi động, không chạy tiếp.
func register(reg prometheus.Registerer, c *prometheus.CounterVec) (*prometheus.CounterVec, error) {
	err := reg.Register(c)
	if err == nil {
		return c, nil
	}
	if dup, ok := errors.AsType[prometheus.AlreadyRegisteredError](err); ok {
		if existing, ok := dup.ExistingCollector.(*prometheus.CounterVec); ok {
			return existing, nil
		}
	}
	return nil, fmt.Errorf("register metric: %w", err)
}
