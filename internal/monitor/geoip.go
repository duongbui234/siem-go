package monitor

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/lease"
)

// Tình trạng tệp GeoIP (LLD 11d mục 6.3). Mỗi normalizer ghi hai dòng vào siem.geoip_status mỗi phút; việc geoip đọc bảng
// đó và mở sự cố, trang sức khoẻ hiện chúng. jobs không đọc tệp nào: thứ đáng canh là bản normalizer đang dùng, và
// normalizer có thể ở máy khác. Mọi câu SQL lên bảng đó nằm ở đây.

// GeoIPJobName là tên việc trong siem.job_state.
const GeoIPJobName = "geoip"

const (
	geoipEvery = time.Minute
	// geoipFresh: dòng ghi trong quãng này nói về bây giờ. normalizer ghi mỗi phút.
	geoipFresh = 10 * time.Minute
	// geoipKept: dòng không được ghi lại lâu hơn thế thì xoá.
	geoipKept = day
	// geoipMissingAfter là quãng được phép thiếu tệp trước khi thành sự cố: đủ cho lần tải đầu của một bản cài mới.
	geoipMissingAfter = 10 * time.Minute
	// geoipOld là tuổi mà bản dữ liệu bị coi là cũ. DB-IP ra mỗi tháng, nên quá 60 ngày là đã lỡ ít nhất một lần.
	geoipOld = 60 * day
	// maxGeoIPPath trùng CHECK của cột path.
	maxGeoIPPath = 1024
)

const (
	// saveGeoIP tính since bằng đồng hồ PostgreSQL từ quãng mà tiến trình đã đo, như saveCert.
	saveGeoIP = `INSERT INTO siem.geoip_status (instance, db, path, problem, since, built, seen_at)
VALUES ($1, $2, $3, $4, CASE WHEN $5 THEN now() - $6::interval END, $7, now())
ON CONFLICT (instance, db) DO UPDATE SET path = excluded.path, problem = excluded.problem,
    since = excluded.since, built = excluded.built, seen_at = excluded.seen_at`

	// readGeoIP: mọi dòng còn mới, và với loại không còn ai ghi thì dòng mới nhất của nó, để sự cố không tự đóng đúng lúc
	// normalizer chết (INV-06).
	readGeoIP = `SELECT now(), instance, db, path, problem, since, built FROM siem.geoip_status AS g
WHERE seen_at > now() - $1::interval OR seen_at = (SELECT max(seen_at) FROM siem.geoip_status AS l WHERE l.db = g.db)
ORDER BY db, instance`

	dropGeoIP = `DELETE FROM siem.geoip_status WHERE seen_at < now() - $1::interval`
)

// geoipNames đổi mã loại tệp thành chữ cho câu báo.
var geoipNames = map[string]string{"city": "thành phố", "asn": "nhà mạng"}

// GeoIPFile là tình trạng một tệp GeoIP của một normalizer. app đổi enrich.Status sang kiểu này, vì monitor không import
// enrich (F-01).
type GeoIPFile struct {
	DB      string // "city" hay "asn"
	Path    string
	Problem string    // "", "missing", "broken" hay "shrunk"
	Since   time.Time // lúc vấn đề bắt đầu, theo đồng hồ của tiến trình; zero khi không có
	Built   time.Time // giờ dựng của bản đang dùng; zero khi chưa dùng bản nào
}

// ReportGeoIP ghi vào siem.geoip_status các tệp mà tiến trình instance đang dùng. normalizer gọi mỗi phút. Mỗi tệp một câu
// lệnh, không chung giao dịch: lượt sau ghi lại hết. Lỗi giữa chừng thì trả ngay.
func ReportGeoIP(ctx context.Context, db lease.DB, instance string, files []GeoIPFile) error {
	for _, f := range files {
		var lasted time.Duration
		if f.Problem != "" {
			lasted = max(time.Since(f.Since), 0)
		}
		var built *time.Time
		if !f.Built.IsZero() {
			built = &f.Built
		}
		// Cắt theo byte rồi bỏ chữ bị cắt dở, vì cột chỉ nhận UTF-8 đúng; đường dẫn trên Linux là byte bất kỳ.
		path := strings.ToValidUTF8(f.Path[:min(len(f.Path), maxGeoIPPath)], "")
		if _, err := db.Exec(ctx, saveGeoIP, instance, f.DB, path, f.Problem, f.Problem != "", lasted, built); err != nil {
			return fmt.Errorf("record the %s geoip database: %w", f.DB, err)
		}
	}
	return nil
}

// geoipState là một dòng của siem.geoip_status, với các quãng tính theo đồng hồ PostgreSQL lúc đọc.
type geoipState struct {
	instance, db, path, problem string
	lasted                      time.Duration // vấn đề đã kéo dài bao lâu; 0 khi không có
	built                       *time.Time    // nil khi chưa dùng bản nào
	age                         time.Duration // tuổi của bản đang dùng
}

// GeoIPJob là việc nền canh tệp GeoIP, một phút một lần: dọn dòng cũ rồi trả sự cố cho tệp hỏng, tệp thiếu quá 10 phút
// và bản dữ liệu quá 60 ngày, mỗi loại tệp một khoá riêng.
func GeoIPJob(db lease.DB) lease.Job {
	return lease.Job{Name: GeoIPJobName, Period: geoipEvery, Retry: geoipEvery, Run: func(ctx context.Context, h *lease.Held) (lease.Outcome, error) {
		if err := h.Tx(ctx, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, dropGeoIP, geoipKept)
			return err
		}); err != nil {
			return lease.Outcome{}, fmt.Errorf("drop old geoip status: %w", err)
		}
		rows, err := db.Query(ctx, readGeoIP, geoipFresh)
		if err != nil {
			return lease.Outcome{}, fmt.Errorf("read geoip status: %w", err)
		}
		states, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (s geoipState, err error) {
			var now time.Time
			var since *time.Time
			if err := r.Scan(&now, &s.instance, &s.db, &s.path, &s.problem, &since, &s.built); err != nil {
				return s, err
			}
			if since != nil {
				s.lasted = now.Sub(*since)
			}
			if s.built != nil {
				s.age = now.Sub(*s.built)
			}
			return s, nil
		})
		if err != nil {
			return lease.Outcome{}, fmt.Errorf("read geoip status: %w", err)
		}
		var out lease.Outcome
		for _, db := range []string{"city", "asn"} {
			out.Problems = append(out.Problems, geoipProblems(db, slices.DeleteFunc(slices.Clone(states),
				func(s geoipState) bool { return s.db != db }))...)
		}
		return out, nil
	}}
}

// geoipProblems xét các dòng của một loại tệp. Mỗi khoá gộp mọi tiến trình đang gặp nó.
func geoipProblems(db string, states []geoipState) []lease.Problem {
	var broken, missing, old []string
	for _, s := range states {
		switch {
		case s.problem == "broken":
			broken = append(broken, fmt.Sprintf("%s: %s hỏng hay sai loại", s.instance, s.path))
		case s.problem == "shrunk":
			broken = append(broken, fmt.Sprintf("%s: %s nhỏ hơn một nửa bản đang dùng", s.instance, s.path))
		case s.problem == "missing" && s.lasted > geoipMissingAfter:
			missing = append(missing, fmt.Sprintf("%s: %s", s.instance, s.path))
		}
		if s.built != nil && s.age > geoipOld {
			old = append(old, fmt.Sprintf("%s: dựng ngày %s", s.instance, s.built.UTC().Format("2006-01-02")))
		}
	}
	name := geoipNames[db]
	var out []lease.Problem
	if len(broken) > 0 {
		out = append(out, lease.Problem{Key: "geoip-broken:" + db, Urgent: true, Text: fmt.Sprintf(
			"tệp GeoIP %s trên đĩa không dùng được, normalizer giữ bản cũ nếu còn (%s). Xem log của normalizer, rồi chạy siemctl content update geoip -force hay đặt lại tệp của bạn",
			name, strings.Join(broken, "; "))})
	}
	if len(missing) > 0 {
		out = append(out, lease.Problem{Key: "geoip-missing:" + db, Text: fmt.Sprintf(
			"không có tệp GeoIP %s quá %d phút (%s): sự kiện mới không có dữ liệu từ nó. Đặt enrich.geoip.download: true hay chạy siemctl content update geoip",
			name, int(geoipMissingAfter/time.Minute), strings.Join(missing, "; "))})
	}
	if len(old) > 0 {
		out = append(out, lease.Problem{Key: "geoip-old:" + db, Text: fmt.Sprintf(
			"dữ liệu GeoIP %s đã quá %d ngày (%s). Xem việc tải trong log của normalizer, hay chạy siemctl content update geoip",
			name, int(geoipOld/day), strings.Join(old, "; "))})
	}
	return out
}
