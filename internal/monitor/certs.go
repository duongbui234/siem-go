package monitor

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/platform/tlsconf"
)

// Hạn và tình trạng chứng chỉ của các cổng (LLD 10 mục 3.4). Mỗi tiến trình ingest và api ghi chứng chỉ nó đang đưa vào
// siem.cert_status; việc certs đọc bảng đó và mở sự cố. jobs không đọc tệp chứng chỉ nào: nó không được cầm khoá, và thứ
// đáng canh là chứng chỉ đang được đưa ra chứ không phải tệp nằm trên đĩa. Mọi câu SQL lên bảng đó nằm ở đây.

// CertsJobName là tên việc trong siem.job_state.
const CertsJobName = "certs"

const (
	certsEvery = time.Minute
	// certsFresh: dòng ghi trong quãng này nói về bây giờ. Tiến trình ghi mỗi phút.
	certsFresh = 10 * time.Minute
	// certsKept: dòng không được ghi lại lâu hơn thế thì xoá.
	certsKept = day
	// certsBroken là quãng tệp được phép không khớp trước khi thành sự cố: người vừa chép chứng chỉ, chưa chép khoá, không
	// phải là chuyện.
	certsBroken = 5 * time.Minute
	// certsSoon, certsUrgent: còn dưới ba tuần là lúc cấp lại; dưới ba ngày là gấp.
	certsSoon   = 21 * day
	certsUrgent = 3 * day
	// maxCertProblem trùng CHECK của cột problem.
	maxCertProblem = 512
	// maxNamed là số nguồn nhiều nhất nêu tên trong một câu báo.
	maxNamed = 10
)

const (
	// saveCert tính problem_since bằng đồng hồ PostgreSQL từ quãng mà tiến trình đã đo: đồng hồ hai máy lệch nhau thì
	// "hỏng quá 5 phút" vẫn đúng.
	saveCert = `INSERT INTO siem.cert_status (instance, port, not_after, problem, problem_since, seen_at)
VALUES ($1, $2, $3, $4, CASE WHEN $5 THEN now() - $6::interval END, now())
ON CONFLICT (instance, port) DO UPDATE SET not_after = excluded.not_after, problem = excluded.problem,
    problem_since = excluded.problem_since, seen_at = excluded.seen_at`

	// readCerts: mọi dòng còn mới, và với cổng không còn ai ghi thì dòng mới nhất của nó. Thiếu vế sau thì sự cố "đã
	// hết hạn" tự đóng đúng lúc tiến trình mang chứng chỉ đó chết (INV-06).
	readCerts = `SELECT now(), instance, port, not_after, problem, problem_since, seen_at FROM siem.cert_status AS c
WHERE seen_at > now() - $1::interval OR seen_at = (SELECT max(seen_at) FROM siem.cert_status AS l WHERE l.port = c.port)
ORDER BY port, instance`

	dropCerts = `DELETE FROM siem.cert_status WHERE seen_at < now() - $1::interval`
)

// portNames đổi mã cổng thành chữ cho câu báo.
var portNames = map[tlsconf.Port]string{
	tlsconf.PortWeb: "web và REST", tlsconf.PortIngestHTTP: "cửa nhận HTTP", tlsconf.PortSyslogTLS: "cửa syslog TLS",
}

// ReportCerts ghi vào siem.cert_status chứng chỉ mà tiến trình instance đang đưa trên từng cổng. ingest và api gọi mỗi
// phút. Mỗi cổng một câu lệnh, không chung giao dịch: lượt sau ghi lại hết. Lỗi giữa chừng thì trả ngay.
func ReportCerts(ctx context.Context, db lease.DB, instance string, ports []tlsconf.PortStatus) error {
	for _, p := range ports {
		var broken time.Duration
		if p.Problem != "" {
			broken = max(time.Since(p.ProblemSince), 0)
		}
		// Cắt theo byte rồi bỏ chữ bị cắt dở, vì cột chỉ nhận UTF-8 đúng.
		problem := strings.ToValidUTF8(p.Problem[:min(len(p.Problem), maxCertProblem)], "")
		if _, err := db.Exec(ctx, saveCert, instance, string(p.Port), p.NotAfter, problem, problem != "", broken); err != nil {
			return fmt.Errorf("record the certificate of port %s: %w", p.Port, err)
		}
	}
	return nil
}

// CertState là một dòng của siem.cert_status, với các quãng tính theo đồng hồ PostgreSQL lúc đọc.
type CertState struct {
	Instance string
	Port     tlsconf.Port
	NotAfter time.Time
	// Left là còn bao lâu tới hạn; 0 hay âm là đã hết.
	Left    time.Duration
	Problem string // vì sao tệp trên đĩa không dùng được; rỗng khi đang khớp
	// BrokenFor là tệp đã hỏng bao lâu; 0 khi Problem rỗng.
	BrokenFor time.Duration
	Age       time.Duration // từ lúc tiến trình ghi dòng này
}

// ReadCerts trả tình trạng chứng chỉ theo cổng rồi theo tiến trình: mọi dòng còn mới, cùng dòng mới nhất của cổng không
// còn ai ghi. Việc certs và trang sức khoẻ cùng đọc qua đây, nên hai nơi không nói khác nhau.
func ReadCerts(ctx context.Context, db lease.DB) ([]CertState, error) {
	rows, err := db.Query(ctx, readCerts, certsFresh)
	if err != nil {
		return nil, fmt.Errorf("read certificate status: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (c CertState, err error) {
		var now, seen time.Time
		var port string
		var since *time.Time // NULL khi không có chỗ hỏng
		if err := r.Scan(&now, &c.Instance, &port, &c.NotAfter, &c.Problem, &since, &seen); err != nil {
			return c, err
		}
		c.Port, c.Left, c.Age = tlsconf.Port(port), c.NotAfter.Sub(now), now.Sub(seen)
		if since != nil {
			c.BrokenFor = now.Sub(*since)
		}
		return c, nil
	})
	if err != nil {
		return nil, fmt.Errorf("read certificate status: %w", err)
	}
	return out, nil
}

// CertsConfig là những gì việc certs cần; mọi trường bắt buộc.
type CertsConfig struct {
	DB lease.DB
	// Senders trả tên các nguồn gửi qua một cổng, để sự cố hết hạn nói ai đang bị từ chối. Cổng không phải của nguồn
	// nào thì trả rỗng.
	Senders func(ctx context.Context, port tlsconf.Port) ([]string, error)
}

// CertsJob là việc nền canh chứng chỉ, một phút một lần: dọn dòng cũ, rồi trả một sự cố cho mỗi cổng sắp hết hạn hay
// đã hết, và cho mỗi cổng mà tệp mới không dùng được đã quá 5 phút.
func CertsJob(cfg CertsConfig) lease.Job {
	return lease.Job{Name: CertsJobName, Period: certsEvery, Retry: certsEvery, Run: func(ctx context.Context, h *lease.Held) (lease.Outcome, error) {
		if err := h.Tx(ctx, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, dropCerts, certsKept)
			return err
		}); err != nil {
			return lease.Outcome{}, fmt.Errorf("drop old certificate status: %w", err)
		}
		rows, err := ReadCerts(ctx, cfg.DB)
		if err != nil {
			return lease.Outcome{}, err
		}
		var out lease.Outcome
		for len(rows) > 0 {
			// Các dòng đã xếp theo cổng: cắt ra đoạn của một cổng.
			n := 1
			for n < len(rows) && rows[n].Port == rows[0].Port {
				n++
			}
			problems, err := cfg.problems(ctx, rows[:n])
			if err != nil {
				return lease.Outcome{}, err
			}
			out.Problems, rows = append(out.Problems, problems...), rows[n:]
		}
		return out, nil
	}}
}

// problems xét các dòng của một cổng, rows không rỗng. Hạn tính theo chứng chỉ sắp hết nhất trong các tiến trình; câu
// về tệp hỏng nêu từng tiến trình đang hỏng.
func (cfg CertsConfig) problems(ctx context.Context, rows []CertState) ([]lease.Problem, error) {
	port := rows[0].Port
	name := portNames[port]
	soonest := slices.MinFunc(rows, func(a, b CertState) int { return a.NotAfter.Compare(b.NotAfter) })
	at := soonest.NotAfter.UTC().Format("2006-01-02 15:04 UTC")
	var out []lease.Problem
	switch {
	case soonest.Left <= 0:
		senders, err := cfg.Senders(ctx, port)
		if err != nil {
			return nil, fmt.Errorf("list senders of port %s: %w", port, err)
		}
		text := fmt.Sprintf("chứng chỉ của %s đã hết hạn từ %s: kết nối mới bị từ chối", name, at)
		if len(senders) > 0 {
			text += "; nguồn đang gửi qua cổng này: " + naming(senders)
		}
		out = append(out, lease.Problem{Key: "cert-expiry:" + string(port), Urgent: true, Text: text + renewHint})
	case soonest.Left < certsSoon:
		left := "chưa đầy một ngày"
		if soonest.Left >= day {
			left = fmt.Sprintf("%d ngày", int(soonest.Left/day))
		}
		out = append(out, lease.Problem{
			Key: "cert-expiry:" + string(port), Urgent: soonest.Left < certsUrgent,
			Text: fmt.Sprintf("chứng chỉ của %s hết hạn lúc %s, còn %s", name, at, left) + renewHint,
		})
	}
	var broken []string
	for _, r := range rows {
		if r.Problem != "" && r.BrokenFor > certsBroken {
			broken = append(broken, fmt.Sprintf("%s: %s", r.Instance, r.Problem))
		}
	}
	if len(broken) > 0 {
		out = append(out, lease.Problem{Key: "cert-file:" + string(port), Text: fmt.Sprintf(
			"tệp chứng chỉ mới của %s không dùng được quá %d phút, cổng vẫn đưa bản cũ (%s)", name, int(certsBroken/time.Minute), strings.Join(broken, "; "))})
	}
	return out, nil
}

// renewHint đứng cuối mọi câu về hạn. Nhắc cả CA, vì certs.sh không cấp chứng chỉ sống lâu hơn CA: CA sắp hết hạn thì
// cấp lại chứng chỉ mấy cũng vẫn còn ít ngày.
const renewHint = ". Cấp lại chứng chỉ máy chủ (docs/van-hanh/cai-ca.md mục 6); cấp xong mà vẫn còn ít ngày thì CA sắp hết hạn"

// naming ghép tên các nguồn, nêu nhiều nhất maxNamed cái rồi đếm phần còn lại. senders được coi là đã xếp.
func naming(senders []string) string {
	if len(senders) <= maxNamed {
		return strings.Join(senders, ", ")
	}
	return fmt.Sprintf("%s và %d nguồn khác", strings.Join(senders[:maxNamed], ", "), len(senders)-maxNamed)
}
