package ingest

import (
	"crypto/rand"
	"errors"
	"net/http"
	"strings"

	ingestv1 "github.com/duongbui234/siem-go/gen/siem/ingest/v1"
	"github.com/duongbui234/siem-go/internal/ingest/envelope"
	"github.com/duongbui234/siem-go/internal/ingest/publish"
)

// protocol là phần riêng của một giao thức trên cửa HTTP (LLD 10 mục 3.8). Lõi (httpDoor) giữ thứ tự các bước và mọi
// trần, nên "200 chỉ sau khi Kafka xác nhận" (INV-01) được viết đúng một lần; giao thức chỉ nói token nằm đâu, đường
// nào được nhận, thân thành bản ghi thế nào, và câu trả lời trông ra sao. Hiện thực không có trạng thái nên dùng chung
// giữa các goroutine được.
type protocol interface {
	// name là nhãn protocol của metric và log.
	name() string
	// channel là kênh ghi vào bản ghi.
	channel() ingestv1.Channel
	// token trả mã băm token trong header Authorization; refusal khác nil là thiếu hay sai dạng. Cửa chưa tra gì.
	token(r *http.Request) ([32]byte, *refusal)
	// check kiểm đường, phương thức và kiểu nội dung. Chạy SAU khi token được nhận, nên người không có token không
	// biết được đường nào tồn tại.
	check(r *http.Request) *refusal
	// split tách thân đã đọc (và đã giải nén) thành bản ghi. hold là chỗ đã giữ cho lô: giao thức nào cấp phát thêm
	// ngoài thân (bản sao, thuộc tính vỏ) thì giữ chỗ cho chúng bằng Grow. Không trả bản ghi nào cùng với một
	// refusal: lô được nhận hết hoặc không nhận gì (ADR-0029). Trả không bản ghi nào và không refusal nghĩa là giao
	// thức coi lô rỗng là hợp lệ.
	split(r *http.Request, body []byte, hold *publish.Batch) (records, *refusal)
	// answer dựng câu trả lời của out. Hàm thuần: không ghi gì ra mạng.
	answer(r *http.Request, out outcome) answer
}

// healthProtocol là giao thức có đường hỏi sức khoẻ không cần token. Lõi trả lời đường đó trước khi xác thực.
type healthProtocol interface {
	protocol
	// isHealthCheck báo yêu cầu là một lần hỏi sức khoẻ.
	isHealthCheck(r *http.Request) bool
}

// records là các bản ghi của một lô đã tách: số lượng và cách lấy bản thứ i (0 tới n-1). Là hàm chứ không phải slice
// để POST /ingest dựng thẳng từ các dòng đã tách, không cấp thêm một slice 104 byte mỗi dòng (đo bằng
// BenchmarkIngest: B/op tăng 6,7% ở lô 1.000 dòng).
type records struct {
	n  int
	at func(i int) envelope.Item
}

// protocolFor chọn giao thức theo đường dẫn. Mọi đường không thuộc giao thức khác rơi vào POST /ingest, nơi đường lạ
// được trả 404 sau khi xác thực.
func protocolFor(path string) protocol {
	switch {
	case path == hecRoot || strings.HasPrefix(path, hecRoot+"/"):
		return hecProtocol{}
	case path == otlpPath:
		return otlpProtocol{}
	default:
		return linesProtocol{}
	}
}

// refusalKind là loại của câu trả lời, chưa mang hình dạng của giao thức nào. Mỗi giao thức đổi nó ra mã HTTP và thân
// của riêng mình.
type refusalKind uint8

const (
	// kindUnavailable là giá trị zero: lỗi phía siem-go (503). Quên đặt loại thì thành "thử lại", không bao giờ thành
	// "đã nhận" (INV-01) hay "bạn sai" (ca nano số 4).
	kindUnavailable refusalKind = iota
	// kindAccepted: cả lô đã bền trong Kafka.
	kindAccepted
	// kindSourceBusy: nguồn này giữ quá phần của nó.
	kindSourceBusy
	// kindOverQuota: nguồn gửi quá hạn mức byte mỗi giây của nó (ADR-0068). Khác kindSourceBusy: ở đây lỗi thuộc về
	// nguồn, nên mọi giao thức trả 429, còn kindSourceBusy là Kafka chưa xác nhận kịp.
	kindOverQuota
	// kindNoToken, kindBadAuth, kindRejectedToken: thiếu header Authorization, header sai dạng, token lạ hay đã bị thu
	// hồi (bản chụp còn mới).
	kindNoToken
	kindBadAuth
	kindRejectedToken
	kindNotFound
	kindMethodNotAllowed
	kindUnsupportedEncoding
	kindBadBatchID
	kindBodyTooLarge
	kindTooManyRecords
	kindEmptyBody
	// kindBadArray: thân application/json mở bằng "[" mà không phải một mảng đúng.
	kindBadArray
	// kindCorruptGzip: thân khai gzip mà hỏng, cụt hay sai CRC.
	kindCorruptGzip
	// kindTimeout: thân tới quá chậm.
	kindTimeout
	// kindUnreadable: không đọc được hết thân.
	kindUnreadable
	// kindUnsupportedType: Content-Type mà giao thức không đọc được.
	kindUnsupportedType
	// kindTooManyValues: thân nở ra quá nhiều giá trị lồng nhau (OTLP).
	kindTooManyValues
	// kindBadFormat: một sự kiện của thân không đúng dạng của giao thức.
	kindBadFormat
	// kindNoAck: hỏi ack của HEC, thứ siem-go không làm vì 200 đã là bền.
	kindNoAck
	// kindHealthy, kindUnhealthy: câu trả lời của một lần hỏi sức khoẻ.
	kindHealthy
	kindUnhealthy
)

// refusal là lý do cửa không nhận một yêu cầu.
type refusal struct {
	kind refusalKind
	// detail là câu thêm cho người gửi; không bao giờ chép nội dung log hay token.
	detail string
	// cause chỉ đi vào log.
	cause error
	// record là số (đếm từ 0) của bản ghi làm hỏng cả lô, khi giao thức nói được cho người gửi; nil là không.
	record *int
}

// refuse dựng refusal loại kind, không kèm câu thêm.
func refuse(kind refusalKind) *refusal { return &refusal{kind: kind} }

// holdRefusal đổi lỗi giữ chỗ của publish thành refusal: phần của nguồn đầy là việc của nguồn (429), còn lại là của
// siem-go (503).
func holdRefusal(err error) *refusal {
	if errors.Is(err, publish.ErrSourceBusy) {
		return &refusal{kind: kindSourceBusy, cause: err}
	}
	return &refusal{kind: kindUnavailable, cause: err}
}

// outcome là kết cục của một yêu cầu cùng những gì log, metric và câu trả lời cần. Giá trị zero là "không nhận được,
// lỗi phía siem-go".
type outcome struct {
	kind   refusalKind
	detail string
	retry  int   // giây của Retry-After; 0 là không gửi
	cause  error // chỉ đi vào log
	// gone là client đã đi trước khi Kafka trả lời; chỉ đổi mã ghi vào log và metric.
	gone bool
	// keyless là nguồn không gửi Idempotency-Key, nên mã lô do siem-go sinh.
	keyless bool

	source    string
	batch     string
	lines     int // số bản ghi của lô, khi đã tách được
	truncated int
	record    *int // bản ghi làm hỏng cả lô
}

// refused đặt câu trả lời từ chối lên out, giữ phần đã biết về lô, và chọn Retry-After cho loại cần nó. Loại
// kindOverQuota do người gọi đặt: chỉ thùng hạn mức biết còn phải chờ bao lâu.
func (out outcome) refused(ref *refusal) outcome {
	out.kind, out.detail, out.cause, out.record = ref.kind, ref.detail, ref.cause, ref.record
	switch ref.kind {
	case kindSourceBusy:
		out.retry = 1
	case kindUnavailable:
		// Chờ ngẫu nhiên 1 tới 5 giây để mọi nguồn không cùng quay lại một lúc. Một byte là đủ cho 5 giá trị; lệch 1/256
		// không đáng kể với một độ trễ rải. Dùng crypto/rand vì mã sản phẩm không được import math/rand (depguard).
		var b [1]byte
		_, _ = rand.Read(b[:]) // crypto/rand.Read không bao giờ trả lỗi (Go 1.24)
		out.retry = int(b[0])%5 + 1
	case kindAccepted, kindOverQuota, kindNoToken, kindBadAuth, kindRejectedToken, kindNotFound, kindMethodNotAllowed,
		kindUnsupportedEncoding, kindBadBatchID, kindBodyTooLarge, kindTooManyRecords, kindEmptyBody, kindBadArray,
		kindCorruptGzip, kindTimeout, kindUnreadable, kindUnsupportedType, kindTooManyValues, kindBadFormat, kindNoAck,
		kindHealthy, kindUnhealthy:
	}
	return out
}

// unavailable là 503 vì cause: lỗi phía siem-go, nguồn gửi lại sau.
func (out outcome) unavailable(cause error) outcome {
	return out.refused(&refusal{kind: kindUnavailable, cause: cause})
}

// maybeWritten là 503 của một lô đã giao cho Kafka: một phần, hay cả lô, có thể đã bền. Nguồn gửi lại cùng mã lô thì
// các dòng giữ nguyên event_id nên không bị đếm hai lần.
func (out outcome) maybeWritten(cause error) outcome {
	out = out.unavailable(cause)
	out.detail = "The batch may or may not have been written. Send it again with the same Idempotency-Key."
	return out
}

// recorded là mã ghi vào log và metric: 499 khi client đã đi, dù câu trả lời trên dây là status.
func (out outcome) recorded(status int) int {
	if out.gone {
		return statusClientClosed
	}
	return status
}

// authFailed báo yêu cầu bị từ chối vì danh tính.
func (out outcome) authFailed() bool {
	return out.kind == kindNoToken || out.kind == kindBadAuth || out.kind == kindRejectedToken
}

// answer là câu trả lời đã mang hình dạng của giao thức, để lõi ghi ra.
type answer struct {
	status      int
	contentType string
	body        []byte
	// header là các header riêng của giao thức, như Allow hay WWW-Authenticate.
	header map[string]string
}
