// Package audit là bản ghi kiểm toán chỉ thêm của siem-go, móc chuỗi băm (LLD 07 mục 3.6, ADR-0046). Đây là
// nơi duy nhất viết SQL lên siem.audit_log. Mọi thao tác đổi dữ liệu ghi một dòng trong CÙNG giao dịch với
// thay đổi đó (Do), nên không có chuyện đổi mà không có dấu, hay có dấu mà không đổi. Lần bị từ chối không đổi gì
// và người lạ gây ra được tuỳ thích, nên đi qua Folder, có trần.
//
// Mỗi dòng mang mã băm của dòng trước, nên sửa, xoá hay đổi chỗ một dòng ở giữa thì Verify thấy. Nó KHÔNG thấy
// được hai việc, vì phần còn lại vẫn liền: xoá vài dòng cuối cùng, và tính lại cả chuỗi. Cả hai cần tài khoản quản
// trị PostgreSQL, và chỉ một bản sao ở ngoài mới bắt được. ExportJob chép từng dòng ra đó và nhớ mốc; Comparison so
// hai bên; Restored ghi lời khai của người vừa khôi phục từ bản sao lưu, việc làm nhật ký lùi lại một cách ngay thẳng
// (LLD 10 mục 3.13, ADR-0049).
package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/platform/pgdb"
)

// Result là thao tác được làm hay bị từ chối.
type Result string

// Hai kết quả mà bảng nhận. Giá trị rỗng bị bảng từ chối, để quên đặt là thấy ngay.
const (
	OK     Result = "ok"
	Denied Result = "denied"
)

// Entry là điều người gọi muốn ghi. Số thứ tự, giờ và mã băm do Append điền.
type Entry struct {
	Actor  string // "truc-1", "cli:root", "key:truc-1/script-1"; không được rỗng
	Action string // "alert.close", "token.create": chữ thường, ngăn bằng dấu chấm
	Object string // tên hay mã của thứ bị đụng; rỗng khi là cả bản cài
	Result Result

	ClientIP  netip.Addr // zero khi là siemctl
	RequestID string

	// Detail được đổi thành JSON dạng chữ, tối đa 64 KiB (một câu tìm dài nguyên văn phải lọt). KHÔNG BAO GIỜ mật khẩu,
	// token, khoá hay địa chỉ webhook: bảng này không ai xoá được, và người đọc kiểm toán không phải người được cầm bí mật.
	Detail any
}

// lockKey là khoá advisory theo giao dịch mà mọi bên ghi kiểm toán xếp hàng ở đó, trên mọi tiến trình.
const lockKey = 7381239

// ErrNoChange được change trả về khi thao tác không đổi gì (bấm "Đóng" hai lần, thu hồi một token đã thu hồi).
// Do huỷ giao dịch, không ghi dòng nào, và trả nil.
var ErrNoChange = errors.New("nothing changed")

// Do mở một giao dịch trên db, chạy change trong đó, ghi dòng kiểm toán mà change trả về, rồi COMMIT. change
// trả lỗi thì không có gì được ghi, cả thay đổi lẫn dòng kiểm toán. Lỗi pgdb.ErrCommitUnknown: không biết đã
// ghi hay chưa. Đây là cửa mà mọi thao tác đổi dữ liệu đi qua, ở siemctl lẫn api.
//
// change chạy một lần, không được tự COMMIT, và không được giữ tx sau khi trả về. Chặn tới khi xong hay ctx huỷ.
func Do(ctx context.Context, db pgdb.Beginner, change func(tx pgx.Tx) (Entry, error)) error {
	err := pgdb.Transact(ctx, db, func(tx pgx.Tx) error {
		entry, err := change(tx)
		if err != nil {
			return err
		}
		return Append(ctx, tx, entry)
	})
	if errors.Is(err, ErrNoChange) {
		return nil
	}
	return err
}

// selectHead đọc giờ hiện tại của PostgreSQL và dòng cuối, nếu có. LEFT JOIN để bảng trống vẫn ra một dòng.
const selectHead = `SELECT coalesce(l.seq, 0), l.hash, clock_timestamp()
FROM (SELECT 1) AS one LEFT JOIN LATERAL (SELECT seq, hash FROM siem.audit_log ORDER BY seq DESC LIMIT 1) AS l ON true`

const insertRow = `INSERT INTO siem.audit_log
    (seq, at, actor, action, object, result, client_ip, request_id, detail, prev_hash, hash)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`

// appendSeconds đo mỗi lần Append, kể cả lần hỏng. Một biến cấp gói chứ không phải trường của một đối tượng: Append
// là hàm được api, auth và siemctl gọi thẳng, và luồn một bộ đo qua mọi đường đó chỉ để đo một khoá chung thì không
// đáng. Chỉ tiến trình nào đăng ký Collector mới phơi nó ra.
var appendSeconds = prometheus.NewHistogram(prometheus.HistogramOpts{
	Name:    "siem_audit_append_seconds",
	Help:    "Time from asking for the audit lock to the row being inserted or the attempt failing.",
	Buckets: prometheus.ExponentialBuckets(0.001, 2, 14), // 1 ms tới 8 s: quá hạn 5 giây của yêu cầu vẫn còn ô
})

// Collector trả số đo siem_audit_append_seconds để tiến trình chạy lâu đăng ký. Mọi lần gọi trả cùng một đối tượng,
// nên mỗi registry chỉ đăng ký một lần.
func Collector() prometheus.Collector { return appendSeconds }

// Append ghi một dòng vào giao dịch đang mở. Gọi CUỐI CÙNG, ngay trước COMMIT: từ đây tới COMMIT, mọi giao
// dịch kiểm toán khác trong cả cụm phải đứng chờ. tx phải ở READ COMMITTED (mặc định), để câu đọc dòng cuối
// thấy dòng mà người giữ khoá trước vừa ghi.
//
// Ba câu đầu đi chung một lượt nhưng KHÔNG gộp thành một câu: ở READ COMMITTED mỗi câu thấy dữ liệu tại lúc
// nó bắt đầu, nên gộp khoá với đọc thì phần đọc thấy ảnh chụp trước khi chờ, tức dòng cuối cũ. Hạn
// idle_in_transaction để một tiến trình bị treo đúng lúc đang giữ khoá không chặn mọi lần đăng nhập và đóng
// cảnh báo mãi: PostgreSQL cắt phiên của nó sau 10 giây và nhả khoá. Giờ lấy từ PostgreSQL sau khi có khoá, nên
// không lùi theo số thứ tự dù các máy lệch giờ.
func Append(ctx context.Context, tx pgx.Tx, e Entry) error {
	row := Row{Actor: e.Actor, Action: e.Action, Object: e.Object, Result: e.Result, RequestID: e.RequestID, Detail: "{}"}
	// Bỏ vỏ IPv4-trong-IPv6 và vùng của link-local: inet không giữ vùng, và băm phải đúng thứ đọc lại được.
	var ip *netip.Addr
	if a := e.ClientIP.Unmap().WithZone(""); a.IsValid() {
		ip, row.ClientIP = &a, a.String()
	}
	if e.Detail != nil {
		detail, err := json.Marshal(e.Detail)
		if err != nil {
			return fmt.Errorf("encode audit detail of %s: %w", e.Action, err)
		}
		row.Detail = string(detail)
	}

	var prev []byte
	// Đo từ lúc xin khoá: thời gian chờ người khác nhả khoá là thứ người vận hành cần thấy.
	defer func(start time.Time) { appendSeconds.Observe(time.Since(start).Seconds()) }(time.Now())
	var batch pgx.Batch
	batch.Queue("SET LOCAL idle_in_transaction_session_timeout = '10s'")
	batch.Queue("SELECT pg_advisory_xact_lock($1)", int64(lockKey))
	batch.Queue(selectHead).QueryRow(func(r pgx.Row) error { return r.Scan(&row.Seq, &prev, &row.At) })
	if err := tx.SendBatch(ctx, &batch).Close(); err != nil {
		return fmt.Errorf("lock the audit log: %w", err)
	}
	row.Seq++
	if prev == nil {
		prev = make([]byte, hashSize) // dòng đầu của chuỗi
	}

	hash := rowHash(row, prev)
	_, err := tx.Exec(ctx, insertRow, row.Seq, row.At, row.Actor, row.Action, row.Object, string(row.Result), ip,
		row.RequestID, row.Detail, prev, hash[:])
	if err != nil {
		return fmt.Errorf("append %s to the audit log: %w", e.Action, err)
	}
	return nil
}
