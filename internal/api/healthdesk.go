package api

import (
	"context"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/platform/install"
)

// Bàn đọc sức khoẻ (LLD 09 mục 3.10): trang /health hỏi qua đây. Mọi số đều lấy từ PostgreSQL, nơi jobs ghi lại cái nó
// thấy: trang chẩn đoán mà phải hỏi ClickHouse hay Kafka thì chết đúng lúc người ta cần nó. Đổi lại, số chậm một nhịp
// của việc nền, nên mỗi số đi kèm giờ của nó.
//
// Gói này không import lease, monitor hay reconcile: nó khai HealthStore bằng kiểu của mình, app cài.

const (
	// staleFloor là tuổi tối thiểu trước khi một việc bị coi là thôi nói về hiện tại. Việc chạy 30 giây một lần thì ba
	// nhịp chỉ 90 giây, một lần PostgreSQL chậm là trang đã kêu.
	staleFloor = 2 * time.Minute
	// staleBeats là số chu kỳ lỡ liên tiếp thì coi là thôi chạy, cùng số monitor dùng để không tin danh sách sự cố cũ.
	staleBeats = 3
	// smokeSourceID là nguồn thử của chính siem-go. Tên nó không nói gì về tổ chức nên không cần che.
	smokeSourceID = "smoke"
	// silentIssue là đầu khoá sự cố của một nguồn im, phần sau là mã nguồn (gói monitor).
	silentIssue = "source-silent:"
)

// HealthJob là trạng thái một việc nền như PostgreSQL ghi.
type HealthJob struct {
	Name      string
	Period    time.Duration
	Age       time.Duration // từ lượt tốt cuối, theo đồng hồ PostgreSQL; chưa lần nào thì từ lúc đăng ký
	LastOK    time.Time     // zero: chưa chạy xong lần nào
	LastError string        // loại lỗi của lượt cuối, chữ trong danh sách đóng; rỗng khi lượt cuối tốt
	Running   bool
	Crashes   int
}

// Stale cho biết số của việc này có còn nói về bây giờ không: chưa chạy xong lần nào, lỡ quá ba nhịp, hay đồng hồ vừa
// bị chỉnh lùi.
func (j HealthJob) Stale() bool {
	return j.LastOK.IsZero() || j.Age < 0 || j.Age > max(staleBeats*j.Period, staleFloor)
}

// HealthIssue là một sự cố đang mở.
type HealthIssue struct {
	Key, Summary string
	Urgent       bool
	OpenedAt     time.Time
	// Redacted: sự cố nhắc một nguồn người xem không được thấy, nên Key chỉ còn loại và Summary rỗng.
	Redacted bool
}

// HealthQueue là số đo một hàng đợi Kafka ở lượt đo gần nhất.
type HealthQueue struct {
	Name     string
	Measured bool // false: không đo được, mọi số còn lại vô nghĩa
	Ratio    float64
	Stopped  bool // đã đầy, đang ngừng nhận
	StopIn   time.Duration
}

// HealthDisk là chỗ trống của ổ kho sự kiện ở lượt đo gần nhất.
type HealthDisk struct {
	Size, Free int64
	Days       int      // số ngày giữ dài nhất đang khai
	PerDay     *float64 // byte thêm mỗi ngày; nil là chưa đủ một ngày số đo
	KafkaFree  *int64   // nil là chưa đo được lần nào
}

// HealthReconcile là kết quả đối soát gần nhất.
type HealthReconcile struct {
	Missing, Excused int64     // thiếu không lý do và thiếu có lý do, trong phần lượt đó xét
	CheckedTo        time.Time // mọi thứ đã chốt trước giờ này đều đã xét; zero là còn dồn
	// Verified: mọi thứ đã chốt trước giờ này đều có trong kho hay có lý do thiếu, ở mọi partition; zero là có partition
	// chưa đuổi kịp lần nào.
	Verified time.Time
}

// HealthRetro là lượt dò lùi đang làm trên một bảng danh sách tải (ADR-0062). Không mang khoá hay địa chỉ nào.
type HealthRetro struct {
	Table string
	// Rule trên Rules, ngày Day trên Days là bước đang làm, đánh số từ 1; cả bốn là 0 khi lượt chưa bắt đầu.
	Rule, Rules, Day, Days int
	Waiting                string // "version", "rule" hay "lane" khi đang đứng, rỗng khi đang chạy
}

// HealthFirstSeen là tiến độ của việc gom "lần đầu thấy" (ADR-0061, LLD 14 mục 7). Không mang khoá, địa chỉ, tên miền
// hay tên người dùng nào.
type HealthFirstSeen struct {
	Mark           time.Time // đã gom mọi sự kiện vào kho trước giờ này
	Started        time.Time // lúc bắt đầu gom
	BackfillBefore time.Time // gom bù đã xong sự kiện nhận từ giờ này tới Started
	BackfillDone   bool
	Full           []string // loại đang đầy
}

// HealthSource là một nguồn, theo những gì jobs đã ghi về việc nó gửi.
type HealthSource struct {
	ID          string
	LastSeen    *time.Time    // nil là chưa gửi lần nào
	Longest     time.Duration // quãng im dài nhất trong bảy ngày, chỉ tính lúc siem-go chạy
	SilentAfter time.Duration // 0 là không canh im lặng
}

// HealthCert là chứng chỉ mà một cổng đang đưa ra, theo lượt ghi gần nhất của các tiến trình.
type HealthCert struct {
	Port     string        // "web", "ingest_http" hay "syslog_tls"
	NotAfter time.Time     // hạn sớm nhất trong các tiến trình
	Left     time.Duration // còn lại lúc đọc; 0 hay âm là đã hết
	Problem  string        // vì sao tệp trên đĩa không dùng được, kèm tên tiến trình; rỗng khi đang khớp
	Age      time.Duration // từ lượt ghi mới nhất
}

// HealthAuditCopy là bản sao của nhật ký kiểm toán ngoài PostgreSQL, theo lượt chép gần nhất.
type HealthAuditCopy struct {
	Seq     int64     // đã chép tới dòng này
	Waiting int64     // số dòng chưa chép
	Oldest  time.Time // khác zero: Kafka không nhận, và đây là giờ của dòng cũ nhất còn kẹt
	Stopped bool      // dừng vì nhật ký gãy hay bị viết lại
	Place   string    // "none", "same-host" hay "elsewhere"; rỗng là chưa biết
}

// HealthSnapshot là những gì PostgreSQL đang ghi về sức khoẻ, đọc trong một lượt.
type HealthSnapshot struct {
	At time.Time // giờ đọc
	// Watch là việc canh sự cố, Store là việc hỏi kho sự kiện, Broker là việc hỏi Kafka, Queue là việc đo hàng đợi.
	// AuditExport là việc chép nhật ký kiểm toán ra khỏi PostgreSQL.
	Watch, Store, Broker, Queue, Reconcile, AuditExport HealthJob
	// RetroJob là việc dò lùi, Retro là những lượt nó đang làm; rỗng khi không có gì để dò.
	RetroJob HealthJob
	Retro    []HealthRetro
	// FirstSeenJob là việc gom "lần đầu thấy", FirstSeen là chỗ nó đang đứng; nil là chưa chạy xong lượt nào.
	FirstSeenJob HealthJob
	FirstSeen    *HealthFirstSeen

	Issues     []HealthIssue // đang mở, gấp trước
	Queues     []HealthQueue
	Through    time.Time        // log nhận trước giờ này đã vào kho; zero là chưa biết
	Disk       *HealthDisk      // nil là chưa đo
	Reconciled *HealthReconcile // nil là chưa đối soát
	Sources    []HealthSource   // mọi nguồn, theo tên
	Rules      map[string]detect.Health
	Certs      []HealthCert     // cổng chưa tiến trình nào ghi thì vắng
	AuditCopy  *HealthAuditCopy // nil là chưa chép lượt nào
	Jobs       []HealthJob      // mọi việc nền từng đăng ký, theo tên
	// UnlinkedKeys là khoá còn sống của người chưa nối với nhà cung cấp danh tính, khi bản cài đăng nhập qua nó: những
	// khoá không tự chết khi người đó nghỉ (TD-63).
	UnlinkedKeys []HealthKey
	Backup       install.BackupPlaces // nơi chép ra ngoài máy đã khai
}

// HealthKey là một khoá API trên trang sức khoẻ: ai, tên gì, tới bao giờ. Không mang chuỗi khoá.
type HealthKey struct {
	Owner, Name string
	Expires     time.Time
}

// HealthStore đọc HealthSnapshot và TodoFacts từ PostgreSQL. Chỉ đọc. Dùng đồng thời được.
type HealthStore interface {
	Health(ctx context.Context) (HealthSnapshot, error)
	Todo(ctx context.Context) (TodoFacts, error)
}

// Trạng thái của một thứ siem-go dựa vào.
const (
	DependencyUp      = "up"
	DependencyDown    = "down"
	DependencyUnknown = "unknown" // không có số đủ mới: không được gọi là khoẻ (INV-06)
)

// HealthDependency là trạng thái của kho sự kiện hay của Kafka, suy từ việc nền hỏi nó.
type HealthDependency struct {
	State  string
	LastOK time.Time // lượt hỏi tốt cuối; zero là chưa lần nào
	Error  string    // loại lỗi khi State là down
}

// HealthView là HealthSnapshot đã lọc theo người xem, cùng những kết luận rút ra từ nó.
type HealthView struct {
	HealthSnapshot
	Profile       install.Profile
	Warehouse     HealthDependency // kho sự kiện
	Kafka         HealthDependency
	Watching      bool // việc canh sự cố còn chạy, tức danh sách sự cố trống nghĩa là không có
	BlindRules    int  // số luật đang hỏng, bị ngắt hay chạy thiếu
	NeverRanRules int  // số luật đang canh mà chưa chạy lần nào
	// EmptyTableRules là số luật đang bật tra một bảng chưa có dòng nào.
	EmptyTableRules int
	RuleCount       int // số luật, kể cả nháp; 0 là chưa có gì để nói
	// RuleHealth là sức khoẻ từng luật cho người được xem luật, cùng kiểu với trang luật; nil với người khác. Rules của
	// HealthSnapshot luôn nil ở đây.
	RuleHealth map[string]*HealthInfo
}

// HealthDesk dựng HealthView cho từng người xem. Không giữ trạng thái nên dùng đồng thời được.
type HealthDesk struct {
	store   HealthStore
	profile install.Profile
}

// NewHealthDesk trả bàn đọc trên store cho một bản cài kiểu profile.
func NewHealthDesk(store HealthStore, profile install.Profile) *HealthDesk {
	return &HealthDesk{store: store, profile: profile}
}

// Read trả sức khoẻ như by được thấy. Kết luận (kho sống hay chết, số luật mù) tính trên toàn bộ trước khi lọc, nên
// người bị giới hạn nguồn vẫn biết hệ đang mù; chỉ tên nguồn ngoài phạm vi là bị che. Lỗi là *Refused: PostgreSQL
// không đọc được thì không có trang nào để dựng.
func (d *HealthDesk) Read(ctx context.Context, by Caller) (HealthView, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	snapshot, err := d.store.Health(ctx)
	if err != nil {
		return HealthView{}, refused(storeFailure(err))
	}
	view := HealthView{
		HealthSnapshot: snapshot, Profile: d.profile,
		Warehouse: warehouse(snapshot), Kafka: dependency(snapshot.Broker),
		Watching: !snapshot.Watch.Stale() && snapshot.Watch.LastError == "",
	}
	view.RuleCount = len(snapshot.Rules)
	for _, h := range snapshot.Rules {
		if len(h.EmptyTables) > 0 {
			view.EmptyTableRules++
		}
		switch h.State {
		case detect.HealthBroken, detect.HealthDisabled, detect.HealthPartial:
			view.BlindRules++
		case detect.HealthNeverRan:
			view.NeverRanRules++
		case detect.HealthOK, detect.HealthDraft, detect.HealthPaused, detect.HealthSilent:
		}
	}
	view.Rules = nil
	if !by.Allows(auth.UsersWrite) {
		view.UnlinkedKeys = nil // tên người và khoá của họ chỉ người quản người mới cần
	}
	if by.Allows(auth.RulesRead) {
		view.RuleHealth = make(map[string]*HealthInfo, len(snapshot.Rules))
		for id, h := range snapshot.Rules {
			view.RuleHealth[id] = describeHealth(h)
		}
	}
	hidden := map[string]bool{}
	view.Sources = slices.DeleteFunc(slices.Clone(snapshot.Sources), func(s HealthSource) bool {
		if by.Scope.Covers([]string{s.ID}) {
			return false
		}
		hidden[s.ID] = s.ID != smokeSourceID
		return true
	})
	view.Issues = redact(snapshot.Issues, hidden)
	return view, nil
}

// warehouse xét kho sự kiện. Việc đo đĩa hỏi kho 5 phút một lần; luật chạy dày hơn, nên một luật vừa báo không tới được
// kho sau lượt đo tốt cuối là tin mới hơn.
func warehouse(s HealthSnapshot) HealthDependency {
	out := dependency(s.Store)
	for _, h := range s.Rules {
		if h.State != detect.HealthPaused && h.State != detect.HealthDraft && h.Error == detect.KindStoreUnavailable &&
			h.ErrorSince.After(s.Store.LastOK) {
			return HealthDependency{State: DependencyDown, LastOK: s.Store.LastOK, Error: detect.KindStoreUnavailable}
		}
	}
	return out
}

// dependency suy trạng thái từ việc nền hỏi một hệ: lượt cuối hỏng là down, số quá cũ là unknown.
func dependency(j HealthJob) HealthDependency {
	switch {
	case j.LastError != "":
		return HealthDependency{State: DependencyDown, LastOK: j.LastOK, Error: j.LastError}
	case j.Stale():
		return HealthDependency{State: DependencyUnknown, LastOK: j.LastOK}
	}
	return HealthDependency{State: DependencyUp, LastOK: j.LastOK}
}

// redact bỏ sự cố im lặng của nguồn bị che và che mọi sự cố khác có nhắc tên một nguồn bị che. So theo nội dung chứ
// không theo loại sự cố: một loại sự cố mới nhắc tên nguồn cũng được che mà không ai phải nhớ thêm nó vào danh sách.
// Tên nguồn trùng một chữ thường thì che thừa, là phía an toàn.
func redact(issues []HealthIssue, hidden map[string]bool) []HealthIssue {
	out := make([]HealthIssue, 0, len(issues))
	for _, i := range issues {
		if id, ok := strings.CutPrefix(i.Key, silentIssue); ok && hidden[id] {
			continue
		}
		if mentions(i.Key, hidden) || mentions(i.Summary, hidden) {
			i.Key, _, _ = strings.Cut(i.Key, ":")
			i.Summary, i.Redacted = "", true
		}
		out = append(out, i)
	}
	return out
}

// mentions cho biết text có một từ trùng một tên trong names không. Từ gồm chữ, số và gạch nối, đúng bảng chữ của mã
// nguồn, nên "bastion," khớp "bastion" còn "bastion-cu" thì không.
func mentions(text string, names map[string]bool) bool {
	words := strings.FieldsFunc(text, func(r rune) bool { return r != '-' && !unicode.IsLetter(r) && !unicode.IsDigit(r) })
	return slices.ContainsFunc(words, func(w string) bool { return names[strings.ToLower(w)] })
}
