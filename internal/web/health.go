package web

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/localtime"
)

// Trang sức khoẻ (LLD 09 mục 3.10): /health trả lời "siem-go có đang mù chỗ nào không". Số nào cũng là thứ jobs đã ghi
// vào PostgreSQL, nên trang lên được khi kho hay Kafka chết, và phải nói số của mình cũ từ lúc nào. Chỗ chưa có số thì
// ghi noData, không bao giờ ghi khoẻ (INV-06).

// noData là chữ của một ô chưa có số.
const noData = "chưa có dữ liệu"

// Health là việc đọc sức khoẻ mà trang /health và /todo cần. *api.HealthDesk cài nó. Mọi lỗi trả về là *api.Refused.
type Health interface {
	Read(ctx context.Context, by api.Caller) (api.HealthView, error)
	// Todo trả những việc còn lại của bản cài, rỗng khi không còn việc nào.
	Todo(ctx context.Context) ([]api.TodoItem, error)
}

// healthData là dữ liệu của trang /health. Mọi trường đã là chữ: mẫu không tính gì.
type healthData struct {
	At      string // giờ đọc PostgreSQL
	Install string // kiểu cài
	Fragile bool   // bản cài không chịu được mất máy
	Backup  string // khác rỗng: còn thiếu nơi chép sao lưu ra ngoài máy. Không có nút tắt (LLD 13 mục 3.10)

	Watch      string // khác rỗng: danh sách sự cố không nói về bây giờ, và vì sao
	IssueCount string
	Issues     []healthIssueRow

	Depends []healthDependencyRow
	Through string

	QueuesAt string
	Queues   []healthQueueRow

	ReconcileAt string
	Reconcile   []factRow

	RetroAt string
	Retro   []factRow // rỗng thì không có mục

	FirstSeenAt string
	FirstSeen   []factRow // rỗng là việc gom chưa chạy xong lượt nào

	DiskAt string
	Disk   []factRow

	Sources []healthSourceRow

	RuleSummary string
	RuleRows    []healthRuleRow

	Jobs []healthJobRow

	Certs []healthCertRow // rỗng là chưa tiến trình nào ghi

	AuditCopyAt   string
	AuditCopy     []factRow // rỗng là chưa chép lượt nào
	AuditCopyNote string    // vì sao bản sao đang không giữ được việc của nó; rỗng khi nó ổn

	UnlinkedKeys []healthKeyRow // rỗng thì không có mục; api đã bỏ với người không được xem
}

// healthKeyRow là một khoá API của người chưa nối với nhà cung cấp.
type healthKeyRow struct {
	Owner, Name, Expires string
}

// healthCertRow là chứng chỉ của một cổng.
type healthCertRow struct {
	Name, NotAfter, Note string
	Bad                  bool
}

// healthIssueRow là một sự cố đang mở.
type healthIssueRow struct {
	Level, Key, Since, Summary string
	Urgent                     bool
}

// healthDependencyRow là một thứ siem-go dựa vào.
type healthDependencyRow struct {
	Name, State string
	Bad         bool
}

// healthQueueRow là một hàng đợi Kafka.
type healthQueueRow struct {
	Name, Fill, Note string
	Bad              bool
}

// healthSourceRow là một nguồn người xem được thấy.
type healthSourceRow struct {
	ID, LastSeen, Longest, Threshold, Note string
}

// healthRuleRow là một luật đang mù hay có khoảng hở.
type healthRuleRow struct {
	ID, State, Error string
	Gaps             []string
}

// healthJobRow là một việc nền.
type healthJobRow struct {
	Name, LastOK, Note string
	Bad                bool
}

// health trả trang /health cho người đang đăng nhập.
func (s *Site) health(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	got, err := s.healthDesk.Read(r.Context(), actor(w, r, who))
	if err != nil {
		s.ruleFailed(w, r, who, err)
		return
	}
	data := healthPage(got, localtime.Zone(who.TimeZone))
	s.render(w, r, http.StatusOK, s.pages.health, view{Title: "Sức khoẻ", Who: who, Data: data})
}

// healthPage đổi v thành chữ cho trang, giờ theo múi zone.
func healthPage(v api.HealthView, zone *time.Location) healthData {
	at := func(t time.Time) string {
		if t.IsZero() {
			return noData
		}
		return localtime.Format(t, zone)
	}
	// asOf nói số của việc j là của lúc nào, và thêm chữ cũ khi việc đó không còn chạy kịp.
	asOf := func(j api.HealthJob) string {
		switch {
		case j.LastOK.IsZero():
			return ""
		case j.Stale() || j.LastError != "":
			return "Số cũ, của lúc " + localtime.Format(j.LastOK, zone) + "."
		}
		return "Số của lúc " + localtime.Format(j.LastOK, zone) + "."
	}
	data := healthData{At: at(v.At), Fragile: v.Profile != install.Cluster, Install: installNames[v.Profile], Backup: v.Backup.Warning(), Through: noData}
	if !v.Through.IsZero() {
		data.Through = "Log nhận trước " + localtime.Format(v.Through, zone) + " đã vào kho."
	}
	data.issues(v, at)
	data.Depends = []healthDependencyRow{
		dependencyRow("Kho sự kiện", v.Warehouse, at), dependencyRow("Kafka", v.Kafka, at),
	}

	data.QueuesAt = asOf(v.Queue)
	for _, q := range v.Queues {
		row := healthQueueRow{Name: q.Name, Fill: noData}
		if q.Measured {
			row.Fill = fmt.Sprintf("%.0f%%", 100*q.Ratio)
		}
		switch {
		case q.Measured && q.Stopped:
			row.Note, row.Bad = "đã đầy, đang ngừng nhận", true
		case q.Measured && q.StopIn > 0:
			row.Note, row.Bad = "đầy sau khoảng "+durationInput(q.StopIn.Round(time.Minute)), true
		}
		data.Queues = append(data.Queues, row)
	}

	if r := v.Reconciled; r != nil {
		data.ReconcileAt = asOf(v.Reconcile)
		checked := "còn dồn, chưa đuổi kịp"
		if !r.CheckedTo.IsZero() {
			checked = localtime.Format(r.CheckedTo, zone)
		}
		data.Reconcile = []factRow{
			{"Lượt cuối xét mọi thứ chốt trước", checked},
			{"Đã khớp mọi thứ chốt trước", at(r.Verified)},
			{"Thiếu không lý do", fmt.Sprint(r.Missing)},
			{"Thiếu có lý do", fmt.Sprint(r.Excused)},
		}
	}

	if len(v.Retro) > 0 {
		data.RetroAt = asOf(v.RetroJob)
		for _, r := range v.Retro {
			data.Retro = append(data.Retro, factRow{r.Table, retroProgress(r)})
		}
	}

	if s := v.FirstSeen; s != nil {
		data.FirstSeenAt = asOf(v.FirstSeenJob)
		history := "đang gom bù, đã tới sự kiện nhận từ " + at(s.BackfillBefore)
		if s.BackfillDone {
			history = "đủ, gồm cả sự kiện nhận từ " + at(s.BackfillBefore)
		}
		data.FirstSeen = []factRow{
			{"Đã gom sự kiện vào kho trước", at(s.Mark)},
			{"Lịch sử trước khi bắt đầu gom", history},
		}
		if len(s.Full) > 0 {
			data.FirstSeen = append(data.FirstSeen, factRow{"Loại đã đầy, không ghi thêm", strings.Join(s.Full, ", ")})
		}
	}

	if d := v.Disk; d != nil {
		data.DiskAt = asOf(v.Store)
		grow, kafka := noData, noData
		if d.PerDay != nil {
			grow = gigabytes(int64(*d.PerDay)) + " mỗi ngày"
		}
		if d.KafkaFree != nil {
			kafka = gigabytes(*d.KafkaFree)
		}
		data.Disk = []factRow{
			{"Còn trống ở ổ của kho", gigabytes(d.Free)},
			{"Kho sự kiện đang chiếm", gigabytes(d.Size)},
			{"Lớn thêm", grow},
			{"Giữ lâu nhất", fmt.Sprintf("%d ngày", d.Days)},
			{"Còn trống ở ổ của Kafka", kafka},
		}
	}

	for _, src := range v.Sources {
		row := healthSourceRow{ID: src.ID, LastSeen: "chưa gửi lần nào", Longest: noData, Threshold: "không canh"}
		if src.SilentAfter > 0 {
			row.Threshold = durationInput(src.SilentAfter)
		}
		if src.Longest > 0 {
			row.Longest = durationInput(src.Longest.Truncate(time.Minute))
			if src.Longest < time.Minute {
				row.Longest = "dưới một phút"
			}
		}
		if src.LastSeen != nil {
			quiet := v.At.Sub(*src.LastSeen)
			row.LastSeen = ago(quiet)
			if src.SilentAfter > 0 && quiet > src.SilentAfter {
				row.Note = "log cuối cũ quá ngưỡng"
			}
		}
		data.Sources = append(data.Sources, row)
	}

	data.rules(v, zone)
	data.certificates(v.Certs, at)
	data.auditCopy(v, asOf(v.AuditExport), at)
	for _, k := range v.UnlinkedKeys {
		data.UnlinkedKeys = append(data.UnlinkedKeys, healthKeyRow{Owner: k.Owner, Name: k.Name, Expires: at(k.Expires)})
	}

	for _, j := range v.Jobs {
		row := healthJobRow{Name: j.Name, LastOK: at(j.LastOK)}
		var notes []string
		if j.LastError != "" {
			notes, row.Bad = append(notes, "lượt cuối lỗi: "+j.LastError), true
		}
		switch {
		case j.LastOK.IsZero():
			notes, row.Bad = append(notes, "chưa chạy xong lượt nào"), true
		case j.Stale():
			notes, row.Bad = append(notes, "quá lâu chưa chạy xong lượt nào"), true
		}
		if j.Crashes > 0 {
			notes, row.Bad = append(notes, fmt.Sprintf("sập %d lần liền", j.Crashes)), true
		}
		if j.Running {
			notes = append(notes, "đang chạy")
		}
		row.Note = strings.Join(notes, "; ")
		data.Jobs = append(data.Jobs, row)
	}
	return data
}

// certPorts là ba cổng có chứng chỉ, theo thứ tự trên trang.
var certPorts = []struct{ port, name string }{
	{"web", "Web và REST"}, {"ingest_http", "Cửa nhận HTTP"}, {"syslog_tls", "Cửa syslog TLS"},
}

// Ngưỡng của ô chứng chỉ, cùng số với việc certs của jobs: còn dưới certSoon là sắp hết hạn, và quá certStale không ai
// ghi thì số là số cũ.
const (
	certSoon  = 21 * 24 * time.Hour
	certStale = 10 * time.Minute
)

// certificates đưa hạn chứng chỉ của ba cổng vào trang. Chưa cổng nào ghi thì để trống cả phần; một cổng chưa ghi thì
// ghi noData ở dòng của nó, vì cổng không chạy TLS và cổng không ai canh trông giống nhau (INV-06).
func (d *healthData) certificates(certs []api.HealthCert, at func(time.Time) string) {
	if len(certs) == 0 {
		return
	}
	for _, p := range certPorts {
		i := slices.IndexFunc(certs, func(c api.HealthCert) bool { return c.Port == p.port })
		if i < 0 {
			d.Certs = append(d.Certs, healthCertRow{Name: p.name, NotAfter: noData})
			continue
		}
		c := certs[i]
		row := healthCertRow{Name: p.name}
		var notes []string
		switch {
		case c.Left <= 0:
			row.NotAfter, row.Bad = at(c.NotAfter), true
			notes = append(notes, "ĐÃ HẾT HẠN, kết nối mới bị từ chối")
		case c.Left < 24*time.Hour:
			row.NotAfter, row.Bad = at(c.NotAfter)+", còn chưa đầy một ngày", true
			notes = append(notes, "sắp hết hạn")
		default:
			row.NotAfter = fmt.Sprintf("%s, còn %d ngày", at(c.NotAfter), int(c.Left/(24*time.Hour)))
			if c.Left < certSoon {
				row.Bad = true
				notes = append(notes, "sắp hết hạn")
			}
		}
		if c.Problem != "" {
			notes, row.Bad = append(notes, "tệp mới không dùng được, cổng vẫn đưa bản cũ ("+c.Problem+")"), true
		}
		if c.Age > certStale {
			notes, row.Bad = append(notes, "số cũ: không ai ghi đã "+durationInput(c.Age.Truncate(time.Minute))), true
		}
		row.Note = strings.Join(notes, "; ")
		d.Certs = append(d.Certs, row)
	}
}

// auditPlaces đổi nơi bản sao kiểm toán nằm thành chữ.
var auditPlaces = map[string]string{
	"none":      "chưa có bản sao ngoài máy: chưa khai kho đối tượng (archive)",
	"same-host": "bản sao đang ở cùng máy: ai có quyền root ở máy này sửa được cả hai",
	"elsewhere": "kho đối tượng ngoài máy này; một dòng mới mất khoảng 2 giờ để tới đó",
}

// auditCopy đưa trạng thái của bản sao kiểm toán vào trang; when nói số của lúc nào. Chưa chép lượt nào thì để trống cả
// phần, và nơi không nhận ra được thì ghi noData: "không biết ở đâu" không được đọc thành "ở ngoài" (INV-06).
func (d *healthData) auditCopy(v api.HealthView, when string, at func(time.Time) string) {
	c := v.AuditCopy
	if c == nil {
		return
	}
	d.AuditCopyAt = when
	place := auditPlaces[c.Place]
	if place == "" {
		place = noData
	}
	d.AuditCopy = []factRow{
		{"Đã chép tới dòng", fmt.Sprint(c.Seq)}, {"Đang chờ chép", fmt.Sprint(c.Waiting)}, {"Nơi giữ", place},
	}
	switch {
	case c.Stopped:
		d.AuditCopyNote = "ĐÃ DỪNG CHÉP: nhật ký trong PostgreSQL gãy, hay không còn như lúc đã chép. Chạy siemctl audit verify."
	case !c.Oldest.IsZero():
		d.AuditCopyNote = "Bản sao trễ: Kafka không nhận, dòng cũ nhất chưa chép là của lúc " + at(c.Oldest) + "."
	}
}

// installNames đổi kiểu cài thành chữ. Kiểu lab là ba bản trên một máy, nên cũng không chịu được mất máy.
var installNames = map[install.Profile]string{
	install.Single: "một máy", install.Lab: "thử nghiệm, ba bản trên một máy", install.Cluster: "ba máy",
}

// issues đưa danh sách sự cố vào trang. Việc canh không chạy thì danh sách trống nghĩa là "không biết".
func (d *healthData) issues(v api.HealthView, at func(time.Time) string) {
	switch {
	case v.Watch.LastOK.IsZero():
		d.Watch = "CHƯA BIẾT có gì hỏng không: việc canh sự cố chưa chạy lần nào. Target jobs có đang chạy không?"
	case !v.Watching:
		d.Watch = "CHƯA BIẾT gì từ " + at(v.Watch.LastOK) +
			": việc canh sự cố đã dừng. Dưới đây là những gì nó thấy lần cuối."
	}
	urgent := 0
	for _, i := range v.Issues {
		row := healthIssueRow{Level: "nhẹ", Key: i.Key, Since: at(i.OpenedAt), Summary: i.Summary, Urgent: i.Urgent}
		if i.Urgent {
			row.Level = "GẤP"
			urgent++
		}
		if i.Redacted {
			row.Summary = "Nhắc một nguồn bạn không được xem; chi tiết chỉ người xem được mọi nguồn thấy."
		}
		d.Issues = append(d.Issues, row)
	}
	switch {
	case len(v.Issues) > 0:
		d.IssueCount = fmt.Sprintf("Đang mở %d sự cố, %d gấp.", len(v.Issues), urgent)
	case v.Watching:
		d.IssueCount = "Không có sự cố nào đang mở."
	}
}

// rules đưa phần luật vào trang: số luật đang mù cho mọi người, và từng luật cho người được xem luật.
func (d *healthData) rules(v api.HealthView, zone *time.Location) {
	if v.RuleCount == 0 {
		d.RuleSummary = noData
		return
	}
	d.RuleSummary = fmt.Sprintf("%d luật đang mù, %d chưa chạy lần nào, trên %d luật.", v.BlindRules, v.NeverRanRules, v.RuleCount)
	if v.EmptyTableRules > 0 {
		d.RuleSummary += fmt.Sprintf(" %d luật đang bật tra một bảng chưa có dòng nào.", v.EmptyTableRules)
	}
	if !v.Watching {
		d.RuleSummary += " Việc nền đã dừng, nên đây là trạng thái lúc cuối."
	}
	for _, id := range slices.Sorted(maps.Keys(v.RuleHealth)) {
		h := v.RuleHealth[id]
		if !h.State.NeedsAttention() && len(h.Gaps) == 0 && len(h.EmptyTables) == 0 {
			continue
		}
		row := healthRuleRow{ID: id, State: named(healthNames, string(h.State))}
		if len(h.EmptyTables) > 0 {
			// Luật chạy được mà chưa có gì để so thì không được đọc thành "ổn" (INV-06).
			empty := noData + ": bảng " + strings.Join(h.EmptyTables, ", ") + " chưa có dòng nào"
			if h.State == "ok" {
				row.State = empty
			} else {
				row.State += "; " + empty
			}
		}
		if h.Error != "" {
			row.Error = named(errorNames, h.Error)
		}
		for _, g := range h.Gaps {
			why := named(gapNames, g.Kind)
			if g.Reason != "" {
				why += ": " + named(gapReasons, g.Reason)
			}
			row.Gaps = append(row.Gaps, fmt.Sprintf("%s, từ %s tới %s", why,
				localtime.Format(g.From, zone), localtime.Format(g.To, zone)))
		}
		d.RuleRows = append(d.RuleRows, row)
	}
}

// dependencyRow viết trạng thái của một thứ siem-go dựa vào.
func dependencyRow(name string, d api.HealthDependency, at func(time.Time) string) healthDependencyRow {
	row := healthDependencyRow{Name: name}
	switch d.State {
	case api.DependencyUp:
		row.State = "Đang trả lời, lượt hỏi cuối lúc " + at(d.LastOK) + "."
	case api.DependencyDown:
		row.State, row.Bad = "KHÔNG TRẢ LỜI (lỗi: "+named(errorNames, d.Error)+").", true
		if !d.LastOK.IsZero() {
			row.State += " Số trên trang là của lượt hỏi tốt cuối, lúc " + at(d.LastOK) + "."
		}
	default:
		row.State = noData
		if !d.LastOK.IsZero() {
			row.State, row.Bad = "chưa rõ: không ai hỏi nó từ "+at(d.LastOK)+".", true
		}
	}
	return row
}

// gigabytes viết n byte theo GB thập phân, cùng đơn vị với sự cố đĩa.
func gigabytes(n int64) string { return fmt.Sprintf("%.1f GB", float64(n)/1e9) }

// retroWaiting nói vì sao một lượt dò lùi đang đứng, theo api.HealthRetro.Waiting.
var retroWaiting = map[string]string{
	"version": "chờ matcher dùng bản mới",
	"rule":    "chưa luật tức thời nào đang bật tra bảng này",
	"lane":    "đang nhường luật theo lịch bị trễ",
}

// retroProgress viết tiến độ một lượt dò lùi thành một câu: "ngày 3/30, luật 1/2", kèm lý do khi đang đứng.
func retroProgress(r api.HealthRetro) string {
	var parts []string
	if r.Rules > 0 {
		parts = append(parts, fmt.Sprintf("ngày %d/%d, luật %d/%d", r.Day, r.Days, r.Rule, r.Rules))
	}
	if why := retroWaiting[r.Waiting]; why != "" {
		parts = append(parts, why)
	}
	if len(parts) == 0 {
		return "đang làm nốt" // đã hết bước, chờ lượt sau đóng
	}
	return strings.Join(parts, "; ")
}
