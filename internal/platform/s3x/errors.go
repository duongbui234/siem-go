package s3x

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"regexp"

	"github.com/minio/minio-go/v7"

	"github.com/duongbui234/siem-go/internal/platform/errclass"
)

// Error là một yêu cầu mà kho đối tượng từ chối, hay không tới được kho, hay kho trả lời không đọc nổi. Từ một
// phản hồi S3 nó chỉ giữ mã lỗi và mã HTTP, không giữ câu chữ của máy chủ: phản hồi là dữ liệu từ ngoài (biên
// B8), và câu trả lời "sai chữ ký" của S3 chép lại cả mã khoá (T-11).
type Error struct {
	Op     string // việc đang làm, có tên tệp hay tên bucket
	Status int    // mã HTTP; 0 khi không có phản hồi lỗi
	Code   string // mã lỗi của S3, ví dụ AccessDenied; rỗng khi không có hay không đúng dạng
	class  errclass.Class
	err    error // nguyên nhân khi không có phản hồi lỗi
}

// codeRe là dạng của mọi mã lỗi S3. Trường này do máy chủ điền, nên không đúng dạng thì bỏ.
var codeRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]{0,63}$`)

// requestTimeout là mã S3 trả khi thân yêu cầu tới quá chậm. Nó đi kèm HTTP 400 chứ không phải 408.
const requestTimeout = "RequestTimeout"

// newError gói err của minio-go cho việc op và xếp nhóm ngay lúc đó, khi còn biết lỗi đến từ đâu.
//
// Không có phản hồi thì minio-go trả *url.Error. Bỏ lớp đó, vì nó chép cả URL vào câu lỗi, và vì hỏi nó
// "thử lại được không" thì chứng chỉ sai CA cũng được trả lời là có. Bên trong nó mà không phải lỗi cấu hình TLS
// thì là đường mạng: thử lại được. Không dựa vào errclass.Of ở đây được: gặp kết nối bị đóng, minio-go thay
// io.EOF bằng một lỗi chỉ có câu chữ.
//
// Không có lớp *url.Error thì lỗi là của phía ta (ctx, tệp nguồn, đường đứt lúc đang đọc thân), hoặc kho nói 200 mà thân
// không phải thứ S3 trả. Lỗi loại sau chép tên thẻ hay giá trị của máy chủ vào câu chữ, nên chỉ giữ lại kiểu của nó.
func newError(op string, err error) *Error {
	if r, ok := errors.AsType[minio.ErrorResponse](err); ok {
		e := &Error{Op: op, Status: r.StatusCode, class: responseClass(r)}
		if codeRe.MatchString(r.Code) {
			e.Code = r.Code
		}
		return e
	}
	if u, ok := errors.AsType[*url.Error](err); ok {
		if untrusted(u.Err) {
			return &Error{Op: op, err: u.Err, class: errclass.Bug}
		}
		return &Error{Op: op, err: u.Err, class: errclass.Transient}
	}
	_, badFile := errors.AsType[*fs.PathError](err)
	switch {
	case errors.Is(err, context.Canceled): // cùng nhóm dù huỷ rơi vào giữa một yêu cầu hay giữa hai lần thử
		return &Error{Op: op, err: err, class: errclass.Transient}
	case badFile, errclass.Of(err) == errclass.Transient:
		return &Error{Op: op, err: err, class: errclass.Of(err)}
	default:
		return &Error{Op: op, err: fmt.Errorf("invalid request or unreadable answer (%T)", err), class: errclass.Bug}
	}
}

// untrusted cho biết ta bỏ kết nối vì không tin máy chủ: chứng chỉ sai, hay nó không nói TLS (nói HTTP trần, hay
// một giao thức khác vì gõ nhầm cổng). Chờ không làm lỗi nào ở đây hết.
func untrusted(err error) bool {
	_, badCert := errors.AsType[*tls.CertificateVerificationError](err)
	_, notTLS := errors.AsType[tls.RecordHeaderError](err)
	return badCert || notTLS || errors.Is(err, http.ErrSchemeMismatch)
}

// responseClass xếp nhóm một phản hồi lỗi: kho quá tải hay đang hỏng thì thử lại ở lượt sau, còn khoá sai, thiếu
// quyền, thiếu bucket hay thiếu tệp là Bug. minio-go đã tự thử lại nhóm đầu vài giây trước khi lỗi ra tới đây.
func responseClass(r minio.ErrorResponse) errclass.Class {
	switch {
	case r.StatusCode == http.StatusNotImplemented: // kho không có lệnh này: chờ không làm nó có
		return errclass.Bug
	case r.StatusCode >= http.StatusInternalServerError,
		r.StatusCode == http.StatusTooManyRequests,
		r.StatusCode == http.StatusRequestTimeout,
		r.Code == requestTimeout:
		return errclass.Transient
	default:
		return errclass.Bug
	}
}

// Error trả câu lỗi: việc đang làm, rồi mã của S3 và mã HTTP, hoặc nguyên nhân khi không có phản hồi lỗi.
func (e *Error) Error() string {
	switch {
	case e.err != nil:
		return fmt.Sprintf("object store: %s: %v", e.Op, e.err)
	case e.Code == "":
		return fmt.Sprintf("object store: %s: HTTP %d", e.Op, e.Status)
	default:
		return fmt.Sprintf("object store: %s: %s (HTTP %d)", e.Op, e.Code, e.Status)
	}
}

// Unwrap cho errors.Is và errors.As nhìn vào nguyên nhân khi không có phản hồi lỗi, ví dụ ctx hết hạn.
func (e *Error) Unwrap() error { return e.err }

// Class trả nhóm lỗi cho errclass.Of.
func (e *Error) Class() errclass.Class { return e.class }
