package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/contract"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/platform/errclass"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/search"
)

// Bàn làm việc với luật (LLD 09 mục 3.9). REST (rules.go, backtest.go) và trang luật của gói web cùng đi qua đây, nên
// hai cửa không thể lệch nhau về quyền, kiểm toán, lời nhắc hay lời từ chối. Kiểu trả về là kiểu của gói này chứ không
// của detect, vì gói web không được import detect.

// MaxRuleBytes là cỡ lớn nhất của một tệp luật.
const MaxRuleBytes = detect.MaxFileBytes

// newRuleDays là tuổi của chế độ "chỉ ghi nhận" mà dưới đó người thử được nhắc đợi thêm.
const newRuleDays = 7

// Hai lời nhắc đi cùng một lần lưu hay thử (LLD 09 mục 3.3 và 3.7). Nhắc chứ không chặn. Trang đổi chúng sang tiếng
// Việt, nên chúng là hằng có tên.
const (
	// WarnAbsence là lời nhắc của luật "ít hơn N": "stats by" không có dòng nào cho thứ không gửi gì.
	WarnAbsence = "This rule waits for each window to close and only counts what sent at least one matching event in it: " +
		"a machine or user that sends nothing is not noticed."
	// WarnNewRule là lời nhắc luật mới ghi nhận được ít ngày.
	WarnNewRule = "This rule has been recording for less than 7 days: compare this with its real findings before it alerts."
)

// RuleDesk làm các việc trên luật. Quyền theo đường (rules.read, rules.draft, rules.publish) do bảng Route kiểm; ở đây
// còn lại phần quyền phụ thuộc nội dung. Không giữ trạng thái nên dùng đồng thời được khi ba phụ thuộc dùng đồng thời
// được. Mọi lỗi trả về là *Refused.
type RuleDesk struct {
	rules    Rules
	searches Searches // nil: tiến trình này không thử luật được
	denials  Denials
	shipped  map[string]bool // mã luật đi kèm binary; chỉ đọc sau khi tạo
	samples  detect.Runner   // rỗng: lưu luật không chạy mẫu dòng thô và mẫu tra bảng, chỉ kiểm dạng
	library  Library         // nil: không có kho luật đi kèm
}

// RuleDeskOption chỉnh một RuleDesk lúc tạo.
type RuleDeskOption func(*RuleDesk)

// ShippedRules khai mã của các luật đi kèm: nội dung của chúng không sửa tại chỗ, người sửa lưu thành bản sao (ADR-0032).
// api.New khai luật nhúng trong binary; bài thử dựng RuleDesk trực tiếp thì không có luật đi kèm nào.
func ShippedRules(ids []string) RuleDeskOption {
	return func(d *RuleDesk) {
		for _, id := range ids {
			d.shipped[id] = true
		}
	}
}

// SampleRunner đưa vào bộ chạy mẫu, để lưu một luật có mẫu dòng thô hay mẫu tra bảng cũng chạy chúng qua parser thật và
// các bảng của test_tables.
func SampleRunner(run detect.Runner) RuleDeskOption {
	return func(d *RuleDesk) { d.samples = run }
}

// checkSamples chạy các mẫu của rule mà detect.Parse không chạy được (dòng thô, và mọi mẫu của luật tra bảng); nil khi
// mọi mẫu đạt hay không có bộ chạy. Mẫu bảng trường của luật thường đã được Parse chạy rồi, nên chạy lại ở đây không
// thêm lỗi nào cho chúng.
func (d *RuleDesk) checkSamples(file string, rule detect.Rule) error {
	if d.samples.Raw == nil && d.samples.Table == nil {
		return nil
	}
	if err := detect.SampleErrors(file, rule, d.samples); err != nil {
		return refused(ruleProblem(&detect.InvalidError{Err: err}))
	}
	return nil
}

// NewRuleDesk trả bàn làm việc trên kho luật rules. searches nil thì Test trả lỗi.
func NewRuleDesk(rules Rules, searches Searches, denials Denials, opts ...RuleDeskOption) *RuleDesk {
	d := &RuleDesk{rules: rules, searches: searches, denials: denials, shipped: map[string]bool{}}
	for _, opt := range opts {
		opt(d)
	}
	return d
}

// Refused là lời từ chối của RuleDesk: mã HTTP, câu giải thích và chỗ sai của tệp luật. REST ghi nó thành problem, trang
// nói lại bằng tiếng Việt.
type Refused struct{ problem *apiError }

// Error trả tiêu đề, chi tiết, và nguyên nhân nội bộ nếu có: chỉ để ghi log. Người dùng được thấy Detail.
func (r *Refused) Error() string {
	text := r.problem.title
	if r.problem.detail != "" {
		text += ": " + r.problem.detail
	}
	if r.problem.cause != nil {
		text += ": " + r.problem.cause.Error()
	}
	return text
}

// Unwrap trả nguyên nhân nội bộ của lời từ chối 5xx, chỉ để ghi log; nil ở các lời từ chối khác.
func (r *Refused) Unwrap() error { return r.problem.cause }

// Status là mã HTTP của lời từ chối.
func (r *Refused) Status() int { return r.problem.status }

// Detail là câu giải thích bằng tiếng Anh, hay tiêu đề khi không có câu nào.
func (r *Refused) Detail() string {
	if r.problem.detail == "" {
		return r.problem.title
	}
	return r.problem.detail
}

// Fields là từng chỗ sai của tệp luật; rỗng khi lời từ chối không về một dòng cụ thể.
func (r *Refused) Fields() []FieldProblem { return r.problem.fields }

// refused bọc e thành lỗi của RuleDesk.
func refused(e *apiError) error { return &Refused{problem: e} }

// RuleInfo là một luật trong phản hồi và trên trang. Thêm trường JSON được, đổi hay bỏ trường thì sang /v2.
type RuleInfo struct {
	RuleID    string    `json:"rule_id"`
	Version   int32     `json:"version"`
	Name      string    `json:"name"`
	Severity  string    `json:"severity"`
	Mode      string    `json:"mode"`
	Every     string    `json:"every"`
	Window    string    `json:"window"`
	Entity    []string  `json:"entity"`
	ModeSince time.Time `json:"mode_since"`
	UpdatedAt time.Time `json:"updated_at"`
	UpdatedBy string    `json:"updated_by"`
	// Shipped: luật đi kèm siem-go, sửa thì thành bản sao. Managed: luật do Git quản, chỉ xem. Vắng khi không phải.
	Shipped bool `json:"shipped,omitempty"`
	Managed bool `json:"managed,omitempty"`
	// Realtime: luật tức thời (kind: realtime), every rỗng và window là khoảng gộp cảnh báo. Vắng khi luật chạy theo lịch.
	Realtime bool `json:"realtime,omitempty"`
	// Broken nói vì sao bản đang chạy không biên dịch được; vắng khi luật chạy được.
	Broken string `json:"broken,omitempty"`
	// Health nói luật có đang canh được không; vắng khi luật vừa được thêm giữa hai lần đọc.
	Health *HealthInfo `json:"health,omitempty"`

	// Phần dưới chỉ trang dùng.

	// IgnoreWhen và SuspiciousWhen là hai câu người viết luật dặn người trực: khi nào đóng được, khi nào phải lo. Rỗng khi
	// luật không khai hay hỏng. Không nằm trong JSON của REST: ai cần thì đọc trong Source.
	IgnoreWhen, SuspiciousWhen string `json:"-"`
	// Level là mức độ dạng số; zero với luật hỏng.
	Level alert.Severity `json:"-"`
	// Period, Span, Step, Wait là chu kỳ chạy, độ rộng cửa sổ, bước giữa hai cửa sổ và thời gian chờ sau khi đóng.
	Period, Span, Step, Wait time.Duration `json:"-"`
	// Guarantee là độ dài mà một đợt đạt ngưỡng không quá nó thì chắc chắn nằm trọn trong một cửa sổ; 0 là không hứa.
	Guarantee time.Duration `json:"-"`
	// Instant: khớp từng sự kiện. Absence: luật "ít hơn N", chờ cửa sổ đóng.
	Instant, Absence bool `json:"-"`
	// Next là các chế độ luật đổi sang được.
	Next []string `json:"-"`
}

// HealthInfo là sức khoẻ của một luật (LLD 09 mục 3.8).
type HealthInfo struct {
	State     detect.HealthState `json:"state"`
	LastRun   time.Time          `json:"last_run_at,omitzero"`
	LastOK    time.Time          `json:"last_ok_at,omitzero"`
	LastMatch time.Time          `json:"last_match_at,omitzero"`
	// Error là loại lỗi trong danh sách đóng của detect, không bao giờ thông điệp.
	Error      string    `json:"error,omitempty"`
	ErrorSince time.Time `json:"error_since,omitzero"`
	DisabledAt time.Time `json:"disabled_at,omitzero"`
	PartialAt  time.Time `json:"partial_at,omitzero"`
	Matches    int64     `json:"matches"`
	// EmptyEntity vắng khi chưa có tín hiệu nào: tỉ lệ luôn đi cùng cỡ mẫu của nó.
	EmptyEntity *Ratio    `json:"empty_entity,omitempty"`
	Gaps        []GapInfo `json:"gaps"`
	// EmptyTables là detect.Health.EmptyTables, cho trang sức khoẻ. Không vào JSON: thêm trường vào phản hồi REST là đổi
	// hợp đồng, cần ADR.
	EmptyTables []string `json:"-"`
}

// Ratio là một tỉ lệ cùng số mẫu nó được tính trên.
type Ratio struct {
	Ratio  float64 `json:"ratio"`
	Sample int64   `json:"sample"`
}

// GapInfo là một quãng luật đã không xét. From, To là giờ sự kiện, trừ khi lý do là catch_up_limit hay của luật tức thời
// (matcher_panic, matcher_cpu, rate_limit, events_lost, alert_lost): khi đó là giờ kho nhận.
type GapInfo struct {
	Kind   string    `json:"kind"` // paused, broken, late hay cut
	Reason string    `json:"reason,omitempty"`
	From   time.Time `json:"from"`
	To     time.Time `json:"to"`
}

// RuleDetail là một luật cùng nội dung tệp và mọi phiên bản, mới nhất trước.
type RuleDetail struct {
	RuleInfo
	Source   string        `json:"source"`
	Versions []VersionInfo `json:"versions"`
	// NextSource là Source với version đã cộng một, cho ô sửa của trang; bằng Source khi không sửa tại chỗ được.
	NextSource string `json:"-"`
	// Upstream khác nil khi luật lấy từ kho và câu của kho đã khác câu lúc thêm. Chỉ trang dùng.
	Upstream *UpstreamChange `json:"-"`
}

// VersionInfo là một phiên bản đã lưu.
type VersionInfo struct {
	Version   int32     `json:"version"`
	Author    string    `json:"author"`
	CreatedAt time.Time `json:"created_at"`
	Source    string    `json:"source"`
}

// RuleChange là kết quả một lần ghi luật. Luật mới tạo không có bản trước nên vắng previous_version.
type RuleChange struct {
	RuleID          string `json:"rule_id"`
	Version         int32  `json:"version"`
	PreviousVersion int32  `json:"previous_version,omitempty"`
	// Warnings là điều người lưu cần biết dù luật đúng; vắng khi không có gì.
	Warnings []string `json:"warnings,omitempty"`
}

// RuleModeChange là kết quả một lần đổi chế độ.
type RuleModeChange struct {
	RuleChange
	Mode         detect.Mode `json:"mode"`
	PreviousMode detect.Mode `json:"previous_mode"`
}

// FieldProblem là một chỗ sai của tệp luật.
type FieldProblem struct {
	Line    int    `json:"line"`
	Key     string `json:"key"`
	Message string `json:"message"`
}

// CanEdit cho biết who sửa được một luật đang ở chế độ mode: luật nháp cần rules.draft, luật đang chạy hay tạm dừng
// cần rules.publish vì sửa là có hiệu lực ngay. REST và trang dùng cùng hàm này.
func CanEdit(mode string, who auth.Principal) bool {
	if mode == string(detect.ModeDraft) {
		return who.Allows(auth.RulesDraft)
	}
	return who.Allows(auth.RulesPublish)
}

// List trả mọi luật theo mã, kèm sức khoẻ.
func (d *RuleDesk) List(ctx context.Context) ([]RuleInfo, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	rules, err := d.rules.List(ctx)
	if err != nil {
		return nil, refused(storeFailure(err))
	}
	health, err := d.rules.Health(ctx)
	if err != nil {
		return nil, refused(storeFailure(err))
	}
	out := make([]RuleInfo, len(rules))
	for i, s := range rules {
		out[i] = d.describe(s, health)
	}
	return out, nil
}

// Get trả luật id cùng nội dung và mọi phiên bản.
func (d *RuleDesk) Get(ctx context.Context, id string) (RuleDetail, error) {
	if !detect.ValidID(id) {
		return RuleDetail{}, refused(noRule())
	}
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	rule, versions, err := d.rules.Get(ctx, id)
	if err != nil {
		return RuleDetail{}, refused(ruleProblem(err))
	}
	health, err := d.rules.Health(ctx)
	if err != nil {
		return RuleDetail{}, refused(storeFailure(err))
	}
	out := RuleDetail{
		RuleInfo: d.describe(rule, health), Source: rule.Source, Versions: make([]VersionInfo, len(versions)),
		NextSource: detect.NextVersion(rule.Source, rule.Version+1),
		Upstream:   d.upstreamChange(id, versions),
	}
	for i, v := range versions {
		out.Versions[i] = VersionInfo{Version: v.Version, Author: v.Author, CreatedAt: v.CreatedAt.UTC(), Source: v.Source}
	}
	return out, nil
}

// Create lưu source làm luật mới. Đọc luật một lần ở đây để biết chế độ trước khi ghi: detect.Create đọc lại và kiểm
// đủ, nên tệp sai thì để nó nói chỗ sai.
func (d *RuleDesk) Create(ctx context.Context, by Caller, source []byte) (RuleChange, error) {
	if apiErr := checkSource(source); apiErr != nil {
		return RuleChange{}, refused(apiErr)
	}
	if rule, err := detect.Parse("rule.yaml", source); err == nil {
		if rule.Mode != detect.ModeDraft && !by.Allows(auth.RulesPublish) {
			return RuleChange{}, d.forbid(ctx, by, ActionRuleCreate, rule.ID, "A rule that starts by recording needs rules.publish")
		}
		if no := d.checkSamples("rule.yaml", rule); no != nil {
			return RuleChange{}, no
		}
		// Luật mới ở chế độ ghi nhận là rời nháp ngay từ đầu, nên qua cùng cổng với đổi chế độ.
		if rule.Mode != detect.ModeDraft && d.unprovenSigma("rule.yaml", rule) {
			return RuleChange{}, refused(unproven("The rule was not created"))
		}
	}
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	id, err := d.rules.Create(ctx, by, source)
	if err != nil {
		return RuleChange{}, refused(ruleProblem(err))
	}
	return RuleChange{RuleID: id, Version: 1, Warnings: ruleWarnings(source)}, nil
}

// Copy lưu source, bản người dùng sửa từ luật đi kèm id, thành một luật mới (ADR-0032): xem detect.CopyOf. Bản sao bắt
// đầu ở chế độ ghi nhận, hay nháp với người chỉ có rules.draft, và đi qua đúng đường tạo luật. Luật gốc không đổi: tự tạm
// dừng nó là mở một quãng không ai canh cho tới khi bản sao được bật.
func (d *RuleDesk) Copy(ctx context.Context, by Caller, id string, source []byte) (RuleChange, error) {
	if !detect.ValidID(id) {
		return RuleChange{}, refused(noRule())
	}
	if apiErr := checkSource(source); apiErr != nil {
		return RuleChange{}, refused(apiErr)
	}
	mode := detect.ModeDraft
	if by.Allows(auth.RulesPublish) {
		mode = detect.ModeRecord
	}
	copied, err := detect.CopyOf(string(source), id, mode)
	if err != nil {
		return RuleChange{}, refused(ruleProblem(err))
	}
	return d.Create(ctx, by, []byte(copied))
}

// Update lưu source làm phiên bản kế của luật id.
//
// Luật đang canh đòi rules.publish. Chế độ đọc trước khi ghi có thể đã đổi lúc ghi, nhưng đổi chế độ cũng là một phiên
// bản mới, nên lần ghi đó ra 409 chứ không lọt qua bằng quyền cũ.
//
// Ở đây không có cổng rời nháp của luật Sigma: một lần sửa không đổi được chế độ (detect.Save từ chối).
func (d *RuleDesk) Update(ctx context.Context, by Caller, id string, source []byte) (RuleChange, error) {
	if !detect.ValidID(id) {
		return RuleChange{}, refused(noRule())
	}
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	current, _, err := d.rules.Get(ctx, id)
	if err != nil {
		return RuleChange{}, refused(ruleProblem(err))
	}
	if !CanEdit(current.Mode, by.Principal) {
		return RuleChange{}, d.forbid(ctx, by, ActionRuleUpdate, id, "Editing a rule that is not a draft needs rules.publish")
	}
	if current.Managed {
		return RuleChange{}, refused(ruleProblem(detect.ErrManaged))
	}
	if d.shipped[id] {
		return RuleChange{}, refused(shippedRule())
	}
	if apiErr := checkSource(source); apiErr != nil {
		return RuleChange{}, refused(apiErr)
	}
	// Tệp sai thì để kho nói chỗ sai; ở đây chỉ chạy mẫu của tệp đã đọc được.
	if rule, err := detect.Parse(id+".yaml", source); err == nil {
		if no := d.checkSamples(id+".yaml", rule); no != nil {
			return RuleChange{}, no
		}
	}
	change, err := d.rules.Update(ctx, by, id, source)
	if err != nil {
		return RuleChange{}, refused(ruleProblem(err))
	}
	return RuleChange{RuleID: id, Version: change.To, PreviousVersion: change.From, Warnings: ruleWarnings(source)}, nil
}

// modeWanted là câu nói khi chế độ gửi lên không phải một trong bốn.
const modeWanted = `The body must be JSON {"mode":"draft"|"record"|"alert"|"paused"}`

// SetMode đổi chế độ của luật id sang to. expect khác 0 là phiên bản người gọi đang nhìn: luật đã sang bản khác thì từ
// chối 409 thay vì đổi chế độ của thứ họ chưa thấy. Người gọi đã kiểm rules.publish.
func (d *RuleDesk) SetMode(ctx context.Context, by Caller, id, to string, expect int32) (RuleModeChange, error) {
	if !detect.ValidID(id) {
		return RuleModeChange{}, refused(noRule())
	}
	mode, ok := detect.ParseMode(to)
	if !ok {
		return RuleModeChange{}, refused(badParameter(modeWanted))
	}
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	if strings.HasPrefix(id, SigmaPrefix) && detect.ModeDraft.CanBecome(mode) {
		current, _, err := d.rules.Get(ctx, id)
		if err != nil {
			return RuleModeChange{}, refused(ruleProblem(err))
		}
		if detect.Mode(current.Mode) == detect.ModeDraft {
			if expect != 0 && expect != current.Version {
				return RuleModeChange{}, refused(ruleProblem(&detect.VersionError{Current: current.Version}))
			}
			if d.unprovenSigma(id+".yaml", current.Rule()) {
				return RuleModeChange{}, refused(unproven("The mode was not changed"))
			}
			// Đổi đúng bản vừa xét: ai đó sửa luật giữa chừng thì ra 409 thay vì bật một tệp chưa qua cổng.
			expect = current.Version
		}
	}
	sw, err := d.rules.SetMode(ctx, by, id, mode, expect)
	if err != nil {
		return RuleModeChange{}, refused(ruleProblem(err))
	}
	return RuleModeChange{
		RuleID: id, Version: sw.Change.To, PreviousVersion: sw.Change.From,
		Mode: mode, PreviousMode: sw.From,
	}, nil
}

// Test đặt một lần thử luật id trên log của days ngày trước, thành một câu tìm loại backtest của by (LLD 09 mục 3.7).
// source rỗng thì thử bản đang lưu, có thì thử tệp đó mà không lưu. Tệp chưa lưu được kiểm đúng như lúc lưu, nên chỗ
// sai được nói ngay chứ không thành một câu tìm hỏng.
func (d *RuleDesk) Test(ctx context.Context, by Caller, id string, days int, source string) (search.Search, error) {
	if !detect.ValidID(id) {
		return search.Search{}, refused(noRule())
	}
	if !by.Allows(auth.EventsSearch) {
		return search.Search{}, d.forbid(ctx, by, search.Action, id, "Testing a rule on past events needs events.search")
	}
	if d.searches == nil {
		return search.Search{}, refused(internalError(errors.New("api: this process runs no searches")))
	}
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	stored, _, err := d.rules.Get(ctx, id)
	found := err == nil
	// Bản nháp của một luật chưa lưu vẫn thử được.
	if err != nil && (source == "" || !errors.Is(err, detect.ErrNoRule)) {
		return search.Search{}, refused(ruleProblem(err))
	}
	rule, tried, apiErr := triedRule(id, stored, source)
	if apiErr != nil {
		return search.Search{}, refused(apiErr)
	}
	// Lần thử đọc đúng những nguồn người đặt được đọc, mà lịch sử lần đầu thấy gom từ mọi nguồn (T-89): người không đọc được
	// mọi nguồn thì từ chối ngay, thay vì đặt một câu chắc chắn hỏng.
	if rule.Plan.ReadsSeen() && !search.SourcesOf(by.Principal).CoversEverySource() {
		return search.Search{}, d.forbid(ctx, by, search.Action, id, query.ErrNeedAllSources.Error())
	}
	var warnings []string
	if rule.WaitsForClose() {
		warnings = append(warnings, WarnAbsence)
	}
	if found && stored.Mode == string(detect.ModeRecord) && time.Since(stored.ModeSince) < newRuleDays*24*time.Hour {
		warnings = append(warnings, WarnNewRule)
	}
	job, err := json.Marshal(detect.BacktestJob{RuleID: id, Source: tried})
	if err != nil {
		return search.Search{}, refused(internalError(err))
	}
	s, err := d.searches.CreateBacktest(ctx, by.Principal, search.Backtest{Query: rule.Query, Rule: id, Days: days, Job: job, Warnings: warnings},
		search.Origin{ClientIP: by.ClientIP, RequestID: by.RequestID})
	if err != nil {
		return search.Search{}, refused(searchProblem(err))
	}
	return s, nil
}

// triedRule trả luật sẽ được thử và tệp của nó: source khi người gọi gửi, không thì bản đang lưu. Bản đang lưu được đọc
// như jobs đọc (không chạy lại tests), tệp gửi lên được đọc như lúc lưu.
func triedRule(id string, stored detect.Stored, source string) (detect.Rule, string, *apiError) {
	if source == "" {
		rule := stored.Rule()
		if rule.Broken != nil {
			return detect.Rule{}, "", ruleProblem(&detect.InvalidError{Err: rule.Broken})
		}
		return rule, stored.Source, nil
	}
	if apiErr := checkSource([]byte(source)); apiErr != nil {
		return detect.Rule{}, "", apiErr
	}
	rule, err := detect.Parse(id+".yaml", []byte(source))
	if err == nil && rule.ID != id {
		err = errors.New("the id in the file is not the rule in the path")
	}
	if err != nil {
		return detect.Rule{}, "", ruleProblem(&detect.InvalidError{Err: err})
	}
	return rule, source, nil
}

// checkSource chặn tệp mà kho không nhận được: quá cỡ, hay có byte NUL (text và jsonb của PostgreSQL không cất được).
func checkSource(source []byte) *apiError {
	if len(source) <= MaxRuleBytes && !strings.ContainsRune(string(source), 0) {
		return nil
	}
	return ruleProblem(&detect.InvalidError{Err: errors.New("the rule must be at most 64 KiB of text")})
}

// forbid ghi một dòng "bị từ chối" và trả lỗi 403: người gọi qua được quyền của đường nhưng việc này đòi thêm điều kiện.
func (d *RuleDesk) forbid(ctx context.Context, by Caller, action, id, detail string) error {
	d.denials.Denied(ctx, by.Actor, audit.Entry{
		Actor: by.Actor, Action: action, Object: id, ClientIP: by.ClientIP, RequestID: by.RequestID,
	})
	return refused(notAllowed(detail))
}

// notAllowed là phản hồi 403 của một việc đòi thêm điều kiện so với quyền của đường.
func notAllowed(detail string) *apiError {
	return &apiError{status: http.StatusForbidden, kind: contract.ProblemForbidden, title: "Not allowed", detail: detail}
}

// noRule là 404 của một luật không có.
func noRule() *apiError {
	return &apiError{status: http.StatusNotFound, kind: contract.ProblemNotFound, title: "No such rule"}
}

// storeFailure đổi lỗi của PostgreSQL thành phản hồi: tạm thời thì 503 để gọi lại, còn lại 500.
func storeFailure(err error) *apiError {
	if errclass.Of(err) != errclass.Transient {
		return internalError(err)
	}
	return unavailable(err)
}

// shippedRule là 409 của một lần sửa tại chỗ luật đi kèm.
func shippedRule() *apiError {
	return &apiError{
		status: http.StatusConflict, kind: contract.ProblemConflict, title: "The rule was not saved",
		detail: "This rule ships with siem-go and is not edited in place: POST your version as a new rule with another id. " +
			"Its mode can still be changed.",
	}
}

// ruleProblem đổi lỗi của kho luật thành phản hồi.
func ruleProblem(err error) *apiError {
	var (
		invalid *detect.InvalidError
		version *detect.VersionError
		mode    *detect.ModeError
	)
	switch {
	case errors.As(err, &invalid):
		return &apiError{
			status: http.StatusBadRequest, kind: contract.ProblemInvalidRule, title: "Invalid rule",
			detail: invalid.Error(), fields: fieldProblems(invalid.Err),
		}
	case errors.As(err, &version):
		return &apiError{status: http.StatusConflict, kind: contract.ProblemConflict, title: "The rule was not saved", detail: version.Error()}
	case errors.As(err, &mode):
		return &apiError{status: http.StatusConflict, kind: contract.ProblemConflict, title: "The mode was not changed", detail: mode.Error()}
	case errors.Is(err, detect.ErrManaged):
		return &apiError{status: http.StatusConflict, kind: contract.ProblemConflict, title: "The rule was not changed", detail: err.Error()}
	case errors.Is(err, detect.ErrRuleExists), errors.Is(err, detect.ErrRuleRemoved):
		return &apiError{status: http.StatusConflict, kind: contract.ProblemConflict, title: "The rule was not created", detail: err.Error()}
	case errors.Is(err, detect.ErrTooManyRules): // tạo, bật, hay đổi loại: câu nói trần nào
		return &apiError{status: http.StatusConflict, kind: contract.ProblemConflict, title: "The rule limit is reached", detail: err.Error()}
	case errors.Is(err, detect.ErrNoRule):
		return noRule()
	case errors.Is(err, pgdb.ErrCommitUnknown):
		// Có thể đã ghi. Gửi lại thì nhận 409 nêu bản đang chạy, không ghi hai lần.
		return unavailable(err)
	}
	return storeFailure(err)
}

// fieldProblems gom mọi *detect.FieldError trong err, theo thứ tự chúng được tìm thấy. Phải tự đi cây lỗi: errors.As chỉ
// trả cái đầu, mà người viết luật cần thấy mọi chỗ sai trong một lần gửi.
func fieldProblems(err error) []FieldProblem {
	if joined, ok := err.(interface{ Unwrap() []error }); ok { //nolint:errorlint // cần đúng nút này, không phải nút con đầu
		var out []FieldProblem
		for _, inner := range joined.Unwrap() {
			out = append(out, fieldProblems(inner)...)
		}
		return out
	}
	if field, ok := errors.AsType[*detect.FieldError](err); ok {
		return []FieldProblem{{Line: field.Line, Key: field.Key, Message: field.Err.Error()}}
	}
	return nil
}

// ruleWarnings trả lời nhắc cho tệp luật data đã được lưu. Tệp không đọc được thì không nhắc gì: lần lưu đã qua nên
// không xảy ra.
func ruleWarnings(data []byte) []string {
	if rule, err := detect.Parse("rule.yaml", data); err == nil && rule.WaitsForClose() {
		return []string{WarnAbsence}
	}
	return nil
}

// describe đổi một dòng của bảng luật thành RuleInfo, kèm sức khoẻ của nó nếu health có.
func (d *RuleDesk) describe(s detect.Stored, health map[string]detect.Health) RuleInfo {
	r := s.Rule()
	out := RuleInfo{
		RuleID: s.ID, Version: s.Version, Mode: s.Mode, Name: r.Name, Entity: []string{},
		Shipped: d.shipped[s.ID], Managed: s.Managed,
		ModeSince: s.ModeSince.UTC(), UpdatedAt: s.UpdatedAt.UTC(), UpdatedBy: s.Author,
	}
	for _, to := range []detect.Mode{detect.ModeDraft, detect.ModeRecord, detect.ModeAlert, detect.ModePaused} {
		if detect.Mode(s.Mode).CanBecome(to) {
			out.Next = append(out.Next, string(to))
		}
	}
	if h, ok := health[s.ID]; ok {
		out.Health = describeHealth(h)
	}
	if r.Broken != nil {
		out.Broken = r.Broken.Error()
		return out
	}
	out.Level, out.Severity, out.Every, out.Window, out.Entity = r.Severity, r.Severity.String(), r.Every.String(), r.Window.String(), r.EntityNames()
	if r.Realtime {
		out.Every, out.Realtime = "", true
	}
	out.Period, out.Span, out.Step, out.Wait = r.Every, r.Window, r.Step, r.Wait
	out.IgnoreWhen, out.SuspiciousWhen = r.IgnoreWhen, r.SuspiciousWhen
	out.Instant, out.Absence = r.Instant(), r.WaitsForClose()
	if !out.Instant && !out.Absence {
		out.Guarantee = r.Window - r.Step
	}
	return out
}

// describeHealth đổi sức khoẻ thành HealthInfo.
func describeHealth(h detect.Health) *HealthInfo {
	out := &HealthInfo{
		State: h.State, LastRun: h.LastRun.UTC(), LastOK: h.LastOK.UTC(), LastMatch: h.LastMatch.UTC(), Error: h.Error,
		ErrorSince: h.ErrorSince.UTC(), DisabledAt: h.DisabledAt.UTC(), PartialAt: h.PartialAt.UTC(), Matches: h.Matches,
		Gaps: make([]GapInfo, len(h.Gaps)), EmptyTables: h.EmptyTables,
	}
	if h.Matches > 0 {
		out.EmptyEntity = &Ratio{Ratio: float64(h.EmptyEntities) / float64(h.Matches), Sample: h.Matches}
	}
	for i, g := range h.Gaps {
		out.Gaps[i] = GapInfo{Kind: g.Cause, Reason: g.Reason, From: g.From.UTC(), To: g.To.UTC()}
	}
	return out
}
