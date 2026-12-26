package monitor

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/lease"
)

// Sự cố nào đáng một tin, và lúc nào (LLD 06 mục 3.1).
//
// Tin được suy từ trạng thái của bảng ở mỗi lượt, không phải từ "vừa có gì đổi": Tell bỏ qua tin đã có, nên kể lại là vô hại, còn một tin bị hoãn hay một kênh vừa khai thì tự được bù ở lượt sau.

// Notice là một sự cố đáng một tin, cùng lý do.
type Notice struct {
	ID     uuid.UUID
	Key    string
	Urgent bool
	Text   string
	Opened time.Time
	Why    string // WhyOpen, WhyUrgent hay WhyRemind
}

// Ba lý do có tin về một sự cố.
const (
	WhyOpen   = "open"   // mới mở
	WhyUrgent = "urgent" // mở từ trước, vừa thành gấp
	WhyRemind = "remind" // vẫn mở sau 24 giờ
)

// Tell đưa các tin vào hộp thư chờ, trong giao dịch tx vừa ghi sự cố. Phải bỏ qua tin đã có: cùng một sự cố và lý do được đưa vào ở mọi lượt. Gói này không biết có những kênh nào; app nối notify vào.
type Tell func(ctx context.Context, tx pgx.Tx, notices []Notice) error

const (
	// waitForCause là quãng một sự cố có thể chỉ là hệ quả phải đợi trước khi được báo. Nguyên nhân thường lộ ra sau hệ quả một hai phút, vì mỗi việc canh có nhịp riêng.
	waitForCause = 3 * time.Minute
	// afterCause là quãng mà nguyên nhân đã hết vẫn còn che hệ quả: kho sống lại thì luật và việc nền cần vài phút để đuổi kịp, và báo chúng lúc đó là báo một chuyện đã xong.
	afterCause = 10 * time.Minute
)

// untold trả các sự cố đang mở của việc $1 đáng một tin, cùng lý do gần đây nhất: mới mở, vừa thành gấp, hay đã qua 24 giờ. Mỗi lúc một lý do, nên kênh vừa khai nhận một tin về một sự cố cũ, không phải ba.
//
// $2 và $3 là hai mảng song song nguyên nhân và hệ quả. Hệ quả thì đợi $4 từ lúc mở, và im khi nguyên nhân của nó đang mở hay vừa đóng chưa quá $5. Lời nhắc 24 giờ không bị che: một nguyên nhân mở cả ngày không được giấu mãi một chuyện khác. Giờ mở ở tương lai
// là đồng hồ vừa bị chỉnh lùi, và khi đó không đợi.
const untold = `SELECT i.id, i.issue_key, i.urgent, i.summary, i.opened_at, w.why
FROM siem.health_issues AS i CROSS JOIN LATERAL (SELECT CASE
    WHEN i.opened_at <= now() - interval '24 hours' AND coalesce(i.urgent_at, i.opened_at) <= i.opened_at + interval '24 hours' THEN '` + WhyRemind + `'
    WHEN i.urgent_at > i.opened_at THEN '` + WhyUrgent + `'
    ELSE '` + WhyOpen + `' END AS why) AS w
WHERE i.origin = $1 AND i.closed_at IS NULL AND (w.why = '` + WhyRemind + `' OR NOT EXISTS (
    SELECT FROM unnest($2::text[], $3::text[]) AS link(cause, effect) WHERE starts_with(i.issue_key, link.effect) AND (
        i.opened_at > now() - $4::interval AND i.opened_at <= now()
        OR EXISTS (SELECT FROM siem.health_issues AS c WHERE c.issue_key = link.cause AND (c.closed_at IS NULL OR c.closed_at > now() - $5::interval)))))
ORDER BY i.opened_at, i.issue_key`

// tell đưa vào hộp thư chờ tin về các sự cố đang mở của việc origin, trong giao dịch tx.
func (m *Monitor) tell(ctx context.Context, tx pgx.Tx, origin string) error {
	rows, err := tx.Query(ctx, untold, origin, m.links.causes, m.links.effects, waitForCause, afterCause)
	if err != nil {
		return fmt.Errorf("find issues to tell about: %w", err)
	}
	notices, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Notice])
	if err != nil {
		return fmt.Errorf("find issues to tell about: %w", err)
	}
	if len(notices) == 0 {
		return nil
	}
	return m.cfg.Tell(ctx, tx, notices)
}

// links là các cặp nguyên nhân và hệ quả, dưới dạng hai mảng song song. Phần tử của effects là phần đầu của khoá.
type links struct{ causes, effects []string }

// causesFirst trả tên các việc, việc nào đang thấy một nguyên nhân thì đứng trước. Mỗi việc một giao dịch, và tin về hệ quả được xét ngay trong giao dịch của nó: nguyên nhân mở cùng lượt mà ghi sau thì chưa ai thấy, và hệ quả lọt ra thành một tin thừa.
func (m *Monitor) causesFirst(jobs map[string]lease.Status) []string {
	rank := func(name string) int {
		for _, p := range jobs[name].Problems {
			if slices.Contains(m.links.causes, p.Key) {
				return 0
			}
		}
		return 1
	}
	return slices.SortedStableFunc(slices.Values(m.cfg.Jobs), func(a, b string) int { return rank(a) - rank(b) })
}

// add thêm một nguyên nhân cùng các hệ quả của nó.
func (l *links) add(cause string, effects ...string) {
	for _, e := range effects {
		l.causes, l.effects = append(l.causes, cause), append(l.effects, e)
	}
}

// linksOf trả bảng nguyên nhân và hệ quả của một bản cài. Chỉ những cặp mà hệ quả không nói thêm được gì cho người đọc: ClickHouse chết thì tin "log chưa vào kho" đã đủ, còn "luật X chạy trễ" và "việc Y chưa chạy" là cùng một chuyện kể lại hai lần.
// ingest-failing không bao giờ là hệ quả: log đang bị từ chối là chuyện nặng nhất ở đây.
func linksOf(cfg Config) links {
	late := func(jobs []string) (keys []string) {
		for _, j := range jobs {
			keys = append(keys, jobLate+j)
		}
		return keys
	}
	var l links
	l.add(storeLateKey, append(late(cfg.OnStore), searchLate, "rule-late:")...)
	l.add(searchLate, "rule-late:")
	l.add(ingestFailing, append(late(cfg.OnKafka), queueUnmeasured)...)
	l.add(queueUnmeasured, late(cfg.OnKafka)...)
	return l
}

// Khoá của những sự cố có mặt trong linksOf.
const (
	jobLate         = "job-late:"
	storeLateKey    = "store-late"
	searchLate      = "search-late"
	ingestFailing   = "ingest-failing"
	queueUnmeasured = "queue-unmeasured"
)
