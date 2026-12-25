// Package lease giữ quyền chạy có hạn: phần mà bộ chạy luật (detect) và mọi việc nền khác của jobs
// dùng chung. Quyền nằm ở PostgreSQL, sống 30 giây, và mang một số thế hệ tăng mỗi lần được cấp.
// Gói này lo phía tiến trình: tên người giữ, nhịp gia hạn, lúc nào phải dừng, và lùi bao lâu sau khi
// sập. Câu SQL nhận quyền là của từng bên, vì mỗi bên kèm trạng thái riêng.
package lease

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"time"
)

// Nhịp giữ quyền (LLD 04 mục 3.8). Quyền ở kho sống 30 giây; gia hạn mỗi 10 giây nên hỏng một lần
// vẫn còn kịp lần sau; tự dừng sau 25 giây không gia hạn được, tức là 5 giây trước khi bản khác có
// thể nhận, để hai bản không bao giờ cùng làm.
const (
	renewEvery   = 10 * time.Second
	validFor     = 25 * time.Second
	renewTimeout = 5 * time.Second
)

// Lý do quyền không còn, đọc bằng Lost.
var (
	// ErrLost: quyền đã sang bản khác.
	ErrLost = errors.New("lease lost to another owner")
	// ErrExpired: quá lâu không gia hạn được, nên không còn chắc mình giữ quyền.
	ErrExpired = errors.New("lease could not be renewed in time")
)

// Owner trả tên của tiến trình này trong cột lease_owner. instance (khoá cấu hình cùng tên) khác
// rỗng thì dùng đúng nó, để bản bật lại nhận ra quyền của lần chạy trước. Rỗng thì ghép tên máy, số
// tiến trình và 8 ký tự ngẫu nhiên: hai bản không bao giờ trùng, và người vận hành vẫn đọc ra được
// máy nào. Tên ngẫu nhiên đổi mỗi lần gọi, nên gọi một lần rồi giữ lại.
func Owner(instance string) string {
	if instance != "" {
		return instance
	}
	host, err := os.Hostname()
	if err != nil {
		host = "unknown"
	}
	var b [4]byte
	_, _ = rand.Read(b[:]) // từ Go 1.24 rand.Read không trả lỗi
	return fmt.Sprintf("%s-%d-%x", host, os.Getpid(), b)
}

// Backoff là thời gian chờ trước khi chạy lại một việc đã dừng giữa chừng crashes lần liên tiếp
// (ADR-0041). Lần đầu chạy lại ngay: tiến trình có thể chết vì lý do khác. Sau đó lùi xa dần nhưng
// không ngắt hẳn, vì nguyên nhân có thể nằm ở dữ liệu rồi sẽ hết.
func Backoff(crashes int) time.Duration {
	switch {
	case crashes <= 1:
		return 0
	case crashes == 2:
		return 5 * time.Minute
	case crashes == 3:
		return 30 * time.Minute
	default:
		return 6 * time.Hour
	}
}

// Keep giữ quyền trong lúc việc đang chạy: gọi renew mỗi 10 giây trên một goroutine riêng. acquired
// là lúc sớm nhất quyền có thể đã được cấp, tức là giờ lấy TRƯỚC khi gửi câu nhận quyền.
//
// held là context để làm việc. Nó bị huỷ khi renew báo quyền đã sang bản khác, hay khi 25 giây
// không gia hạn được; Lost(held) nói lý do nào. Hạn 25 giây là một timer riêng, không chờ renew:
// PostgreSQL treo thì renew treo theo, mà việc vẫn phải dừng đúng hạn.
//
// renew trả held = false khi quyền không còn là của mình, và lỗi khi không hỏi được. Lỗi không bị
// trả đi đâu (lần sau thử lại), nên renew tự log nếu cần. Nó nhận context có hạn 5 giây.
//
// stop dừng gia hạn, chờ goroutine thoát rồi huỷ held; gọi nhiều lần được, và phải gọi ít nhất một
// lần. Câu ghi cuối cùng của việc chạy SAU stop, bằng ctx gốc: câu đó tự nhả quyền, nên một lần gia
// hạn chen vào sau nó sẽ tưởng quyền đã mất. Từ đó số thế hệ trong WHERE là thứ canh (INV-14).
func Keep(ctx context.Context, acquired time.Time, renew func(context.Context) (held bool, err error)) (held context.Context, stop func()) {
	held, cancel := context.WithCancelCause(ctx)
	expiry := time.AfterFunc(validFor-time.Since(acquired), func() { cancel(ErrExpired) })
	renewCtx, stopRenew := context.WithCancel(held)
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		ticker := time.NewTicker(renewEvery)
		defer ticker.Stop()
		for {
			select {
			case <-renewCtx.Done():
				return
			case <-ticker.C:
			}
			sent := time.Now() // trước khi hỏi: hạn mới tính từ lúc sớm nhất kho có thể đã gia hạn
			rctx, done := context.WithTimeout(renewCtx, renewTimeout)
			ok, err := renew(rctx)
			done()
			switch {
			case err != nil: // chưa biết gì: giữ hạn cũ và hỏi lại ở nhịp sau
			case !ok:
				cancel(ErrLost)
				return
			default:
				expiry.Reset(validFor - time.Since(sent))
			}
		}
	}()
	return held, func() {
		stopRenew()
		<-exited
		expiry.Stop()
		cancel(nil) // lý do đầu tiên thắng, nên không xoá được ErrLost hay ErrExpired đã ghi
	}
}

// Lost trả ErrLost hay ErrExpired khi held (context mà Keep trả) bị huỷ vì mất quyền; nil khi quyền
// còn, hay khi held bị huỷ vì lý do khác (tiến trình tắt, stop). Hỏi được cả sau stop.
func Lost(held context.Context) error {
	if cause := context.Cause(held); errors.Is(cause, ErrLost) || errors.Is(cause, ErrExpired) {
		return cause
	}
	return nil
}
