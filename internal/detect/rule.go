// Package detect là luật chạy theo lịch (ADR-0027). Hiện có bộ đọc tệp luật (LLD 04 mục 3.7): một
// tệp YAML một luật, đọc nghiêm ngặt, vì một khoá bị lờ đi hay một luật bị bỏ qua là một điểm mù mà
// người viết tưởng đang được canh.
package detect

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/query"
)

// Các trần của tệp luật (LLD 04 mục 3.7 và 5).
const (
	maxRules = 200
	// MaxFileBytes là cỡ lớn nhất của một tệp luật, cả trên đĩa lẫn gửi qua REST.
	MaxFileBytes = 64 << 10
	maxNameRunes = 200
	maxEntity    = 2
	maxTechnique = 10
	maxSamples   = 20
	maxRequires  = 10
	maxNoteRunes = 500
	// MaxReferenceRunes là trần của khoá reference, bằng cột siem.alerts.rule_reference (ADR-0058).
	MaxReferenceRunes = 500
	minCooldown       = time.Minute
	maxCooldown       = 24 * time.Hour
	// defaultCooldown là thời gian nguội khi tệp không khai cooldown (ADR-0034).
	defaultCooldown = time.Hour
	// defaultWait là thời gian chờ sau khi cửa sổ đóng, cho luật "ít hơn N" không khai wait; maxWait là trần của nó.
	defaultWait = 5 * time.Minute
	maxWait     = time.Hour
	minEvery    = 10 * time.Second
	maxEvery    = 24 * time.Hour
	minWindow   = time.Minute
	maxWindow   = 24 * time.Hour
	// defaultRealtimeWindow là khoảng gộp cảnh báo của luật tức thời không khai window (LLD 12 mục 3.2).
	defaultRealtimeWindow = 5 * time.Minute
)

// idRe là dạng của id luật. id đi vào khoá cảnh báo và nhãn metric, nên chỉ có ký tự an toàn.
var idRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

// licenseRe là dạng của một mã giấy phép SPDX, như MIT hay DRL-1.1. Chỉ kiểm dạng: giấy phép nào được phép đi kèm
// siem-go là việc của TestContent_License_F22, còn luật của người dùng mang giấy phép nào là việc của họ.
var licenseRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+-]{0,63}$`)

// techniqueRe là dạng của mã kỹ thuật hay kỹ thuật con của MITRE ATT&CK. Chỉ kiểm dạng: siem-go không mang theo danh
// sách kỹ thuật, nên một mã đúng dạng mà không tồn tại vẫn qua.
var techniqueRe = regexp.MustCompile(`^T[0-9]{4}(\.[0-9]{3})?$`)

// ValidID báo id đúng dạng mã luật. Cổng REST dùng nó trước khi chép mã từ đường dẫn vào câu hỏi hay kiểm toán.
func ValidID(id string) bool { return idRe.MatchString(id) }

// Rule là một luật đã đọc và kiểm. Chỉ đọc sau khi tạo, nên nhiều goroutine dùng chung được.
type Rule struct {
	ID       string // cố định: đổi id là luật mới
	Version  int32  // tăng khi sửa câu truy vấn
	Name     string
	Severity alert.Severity
	Mode     Mode // khoá mode, bắt buộc trong tệp; luật đọc từ bảng lấy cột siem.rules.mode
	// Realtime là "kind: realtime": matcher thử luật trên từng sự kiện lúc nó tới, thay vì jobs chạy theo lịch trên kho.
	// Luật như vậy không có Every, Step, Wait; Window là khoảng gộp cảnh báo, canh theo epoch.
	Realtime bool
	Every    time.Duration // cách bao lâu chạy một lần; 0 với luật tức thời
	Window   time.Duration // độ rộng cửa sổ đếm, số giây chẵn
	// Step là khoảng giữa đầu hai cửa sổ liền nhau, ước của Window và từ Window/10 tới Window; mặc định Window/2. Nhỏ hơn Window thì các cửa
	// sổ gối nhau và mọi đợt dài không quá Window−Step nằm trọn trong một cửa sổ (TD-15), giá là mỗi sự kiện được tính
	// Window/Step lần.
	Step  time.Duration
	Query string // nguyên văn trong tệp; đi vào cảnh báo
	// Plan là Query đã biên dịch. Có Stats thì một hay hai trường By là thực thể; không có Stats thì luật khớp từng sự
	// kiện (Instant) và thực thể nằm ở entity.
	Plan   *query.Plan
	entity []query.Field // thực thể của luật khớp từng sự kiện, theo khoá entity
	Author string        // khoá author; rỗng khi không khai. Người thật của mỗi phiên bản nằm trong bảng
	// License là mã SPDX của khoá license; rỗng khi không khai. Luật đi kèm repo bắt buộc có (F-22).
	License string
	// Reference là khoá reference: liên kết https tới bản gốc của luật, rỗng khi không khai. Luật lấy từ kho Sigma mang nó
	// và Author để cảnh báo ghi công được (ADR-0058, DRL 1.1).
	Reference string
	// Cooldown là thời gian nguội sau một cảnh báo của cùng thực thể; 0 là tắt, mặc định 60 phút.
	Cooldown time.Duration
	// Wait chỉ có nghĩa khi WaitsForClose: cửa sổ đóng xong còn chờ chừng này rồi mới tính, để log tới muộn kịp vào kho.
	Wait      time.Duration
	Technique []string // mã ATT&CK; nil khi không khai
	// Requires là khoá requires: các trường luật cần mà câu truy vấn không tự nói ra, như địa chỉ để người trực chặn.
	// Mẫu "match" dạng dòng thô phải cho ra chúng.
	Requires []string
	// IgnoreWhen và SuspiciousWhen là khoá ignore_when, suspicious_when: một câu cho người đang xem cảnh báo, khi nào bỏ qua
	// được và khi nào càng đáng ngờ (ADR-0034). Rỗng khi không khai; không ảnh hưởng gì tới việc khớp.
	IgnoreWhen, SuspiciousWhen string
	Source                     string // nguyên văn YAML, thứ bảng luật giữ
	File                       string // tên tệp đã đọc; rỗng với luật đọc từ bảng
	// Broken khác nil là bản trong bảng không còn biên dịch được bằng phần mềm này: chỉ ID, Version, Mode, hai mốc và
	// Every dùng được, lần chạy của nó báo lỗi thay vì tính.
	Broken error

	// ModeSince là lúc luật vào chế độ đang có, ResumedAt là lần gần nhất nó chạy lại sau nháp hay tạm dừng. Cả hai chỉ
	// có ở luật đọc từ bảng; luật đọc từ tệp để zero.
	ModeSince, ResumedAt time.Time

	// except là ngoại lệ đang bật, vòng lập lịch đặt trên bản chép của luật khớp từng sự kiện trước mỗi lần chạy.
	except []compiledException

	lines map[string]int // khoá → dòng trong Source, cho chỗ sai phát hiện sau khi đọc
}

// Instant báo luật khớp từng sự kiện: câu chỉ có bộ lọc, mỗi sự kiện khớp là một tín hiệu.
func (r Rule) Instant() bool { return r.Plan != nil && r.Plan.Stats == nil }

// EntityNames trả tên các trường làm thực thể của cảnh báo, theo thứ tự khai; nil với luật hỏng.
func (r Rule) EntityNames() []string {
	if r.Plan == nil {
		return nil
	}
	by := r.entity
	if r.Plan.Stats != nil {
		by = r.Plan.Stats.By
	}
	names := make([]string, len(by))
	for i, f := range by {
		names[i] = f.String()
	}
	return names
}

// fieldError chỉ chỗ sai ở khoá key của tệp đã đọc thành r.
func (r Rule) fieldError(file, key string, err error) *FieldError {
	return &FieldError{File: file, Line: r.lines[key], Key: key, Err: err}
}

// step là bước thật giữa đầu hai cửa sổ liền nhau. Step bằng 0 (luật dựng bằng tay, không qua đọc tệp) hay ngoài (0, Window]
// nghĩa là các cửa sổ nằm sát nhau, không gối. Chặn ở đây chứ không tin người dựng Rule, vì vòng đi lùi trong touched nhảy
// theo bước: bước 0 là thêm cửa sổ mãi cho tới khi máy hết bộ nhớ.
func (r Rule) step() time.Duration {
	if r.Step <= 0 || r.Step > r.Window {
		return r.Window
	}
	return r.Step
}

// WaitsForClose báo luật chỉ được tính trên cửa sổ đã đóng và đã chờ thêm Wait: điều kiện sau stats của nó có thể thôi
// đúng khi có thêm sự kiện ("ít hơn N"), nên kêu trên cửa sổ đang mở là báo động giả (TD-16).
func (r Rule) WaitsForClose() bool { return r.Plan != nil && !r.Plan.OnlyGrows() }

// FieldError là một chỗ sai của tệp luật: khoá nào, ở dòng nào. REST và trang luật dùng nó để chỉ đúng dòng.
type FieldError struct {
	File string
	Line int // đếm từ 1; khoá thiếu lấy dòng đầu của đối tượng
	Key  string
	Err  error
}

// Error viết một dòng "tệp:dòng: khoá: sai gì".
func (e *FieldError) Error() string {
	return fmt.Sprintf("%s:%d: %s: %v", e.File, e.Line, e.Key, e.Err)
}

// Unwrap trả lỗi của giá trị, chẳng hạn *query.SyntaxError của khoá query.
func (e *FieldError) Unwrap() error { return e.Err }

// ruleKeys là các khoá của tệp luật, theo thứ tự báo thiếu. Mỗi khoá đều bắt buộc: không có giá trị
// ngầm nào để người đọc tệp phải đoán. Luật tức thời (kind: realtime) không có every, và window được bỏ.
var ruleKeys = []string{"id", "version", "name", "severity", "mode", "every", "window", "entity", "query"}

// scheduleKeys là các khoá chỉ có nghĩa với luật chạy theo lịch; luật tức thời khai chúng là lỗi.
var scheduleKeys = []string{"every", "step", "wait"}

// optionalKeys là các khoá được bỏ.
var optionalKeys = []string{
	"author", "cooldown", "ignore_when", "kind", "license", "reference", "requires", "step", "suspicious_when", "technique",
	testTablesKey, "tests", "wait",
}

// laterKeys là khoá mà ADR-0034 có nói nhưng chưa chạy. Báo riêng để người viết biết nó chưa có tác
// dụng, chứ không phải gõ sai tên.
var laterKeys = map[string]bool{"dataset": true}

// FileResult là kết quả đọc một tệp của thư mục luật. Err nil thì Rule dùng được.
type FileResult struct {
	File string
	Rule Rule
	Err  error // mọi chỗ sai của riêng tệp này, mỗi chỗ một dòng
}

// ScanDir đọc từng tệp *.yaml của thư mục dir bằng phép kiểm check (Parse, Check hay ParseUntested) và trả kết quả của
// từng tệp, để lệnh kiểm nói được có bao nhiêu tệp và tệp nào sai. Lỗi trả về là lỗi của cả thư mục: không có, không
// đọc được, không có tệp luật nào, hay quá MaxRuleRows tệp.
func ScanDir(dir string, check func(file string, data []byte) (Rule, error)) ([]FileResult, error) {
	// Hỏi trước để thư mục gõ sai ra lỗi nêu đúng đường dẫn, không phải "open .".
	if _, err := os.Stat(dir); err != nil {
		return nil, fmt.Errorf("rules directory: %w", err)
	}
	results, err := scan(os.DirFS(dir), check)
	if err != nil {
		return nil, fmt.Errorf("rules in %s:\n%w", dir, err)
	}
	return results, nil
}

// LoadDir đọc mọi luật trong thư mục dir trên đĩa. Đây là hàm mà siemctl migrate up dùng để gieo bảng luật; phép kiểm
// của "siemctl rule validate" chặt hơn nó, nên tệp qua được lệnh kiểm thì gieo được.
func LoadDir(dir string) ([]Rule, error) {
	results, err := ScanDir(dir, Parse)
	if err != nil {
		return nil, err
	}
	rules, err := Collect(results)
	if err != nil {
		return nil, fmt.Errorf("rules in %s:\n%w", dir, err)
	}
	return rules, nil
}

// Load đọc mọi *.yaml ở gốc fsys theo thứ tự tên tệp. Một tệp sai là cả bộ sai: trả mọi chỗ sai của
// mọi tệp (mỗi chỗ một dòng) và không trả luật nào. Thư mục không có luật, tệp .yml và thư mục con
// cũng là lỗi, vì cả ba đều là luật người viết tưởng đang chạy. Tên mở đầu bằng "." bị bỏ qua (tệp
// tạm của trình soạn thảo, thư mục ..data khi Kubernetes gắn ConfigMap).
func Load(fsys fs.FS) ([]Rule, error) {
	results, err := scan(fsys, Parse)
	if err != nil {
		return nil, err
	}
	return Collect(results)
}

// Collect gom luật của các kết quả đọc tệp: có một tệp sai là trả mọi chỗ sai, không trả luật nào. Bộ luật vượt một trần
// số luật cũng bị từ chối ở đây, để thư mục qua được lệnh kiểm thì gieo và sync được.
func Collect(results []FileResult) ([]Rule, error) {
	rules := make([]Rule, 0, len(results))
	var errs []error
	for _, r := range results {
		if r.Err != nil {
			errs = append(errs, r.Err)
			continue
		}
		rules = append(rules, r.Rule)
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	var counts ruleCounts
	for _, r := range rules {
		counts.add(r.Realtime, r.Mode, 1)
	}
	if err := counts.exceeds(ruleCounts{}); err != nil {
		return nil, err
	}
	return rules, nil
}

// scan là thân chung của Load và ScanDir: quy tắc "thư mục luật gồm những gì" chỉ nằm ở đây.
func scan(fsys fs.FS, check func(file string, data []byte) (Rule, error)) ([]FileResult, error) {
	entries, err := fs.ReadDir(fsys, ".") // đã sắp theo tên
	if err != nil {
		return nil, fmt.Errorf("read rules directory: %w", err)
	}
	var (
		results []FileResult
		files   int
		seen    = map[string]string{} // id → tệp đã dùng nó
	)
	// fail ghi một tệp không dùng được.
	fail := func(name string, err error) { results = append(results, FileResult{File: name, Err: err}) }
	for _, e := range entries {
		name := e.Name()
		switch {
		case strings.HasPrefix(name, "."):
			continue
		case e.IsDir():
			fail(name, fmt.Errorf("%s: subdirectories are not read, move its rules up", name))
			continue
		case path.Ext(name) == ".yml":
			fail(name, fmt.Errorf("%s: only *.yaml is read, rename it to .yaml", name))
			continue
		case path.Ext(name) != ".yaml":
			continue
		}
		if files++; files > MaxRuleRows {
			return nil, fmt.Errorf("more than %d rule files", MaxRuleRows)
		}
		data, err := readFile(fsys, name)
		if err != nil {
			fail(name, fmt.Errorf("%s: %w", name, err))
			continue
		}
		r, err := check(name, data)
		if err != nil {
			fail(name, err)
			continue
		}
		if other, ok := seen[r.ID]; ok {
			fail(name, fmt.Errorf("%s: id: %q is already used by %s", name, r.ID, other))
			continue
		}
		seen[r.ID] = name
		r.File = name
		results = append(results, FileResult{File: name, Rule: r})
	}
	if len(results) == 0 {
		return nil, errors.New("no rule files (*.yaml): jobs would watch nothing")
	}
	return results, nil
}

// readFile đọc tệp name, không quá MaxFileBytes byte: một tệp lạ cỡ lớn trong thư mục không được
// làm tiến trình hết bộ nhớ lúc khởi động.
func readFile(fsys fs.FS, name string) ([]byte, error) {
	f, err := fsys.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }() // chỉ đọc: lỗi đóng không làm sai dữ liệu đã đọc
	data, err := io.ReadAll(io.LimitReader(f, MaxFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxFileBytes {
		return nil, fmt.Errorf("larger than %d bytes", MaxFileBytes)
	}
	return data, nil
}

// Parse đọc một tệp luật; file là tên dùng trong lỗi. Mọi chỗ sai được gom lại, mỗi chỗ một dòng
// dạng "tệp:dòng: khoá: sai gì" (*FieldError), để người viết sửa một lượt. Các sự kiện giả của khoá
// tests được chạy thử, nhưng không đòi có: đây là cách đọc của lúc lưu trên web và lúc gieo. Lệnh làm việc
// với tệp trong Git dùng Check, chặt hơn. Không I/O, gọi được đồng thời.
func Parse(file string, data []byte) (Rule, error) { return parse(file, data, true) }

// ParseUntested đọc tệp như Parse nhưng không chạy khoá tests, cho "siemctl rule test": lệnh đó chạy từng mẫu bằng
// RunSamples và in cả mẫu đạt lẫn mẫu trượt, thay vì coi một mẫu trượt là tệp hỏng.
func ParseUntested(file string, data []byte) (Rule, error) { return parse(file, data, false) }

// parse là Parse với việc chạy tests chọn được. jobs đọc luật từ bảng mà không chạy tests (LLD 09 mục 3.1): một sự
// kiện giả hết đúng sau khi đổi phiên bản phần mềm không được làm tắt một luật đang canh.
func parse(file string, data []byte, samples bool) (Rule, error) {
	root, err := document(data)
	if err != nil {
		return Rule{}, fmt.Errorf("%s: %w", file, err)
	}
	var (
		r       = Rule{Cooldown: defaultCooldown, Source: string(data)}
		entity  []string
		tests   *yaml.Node // chạy sau cùng, khi đã có bộ lọc
		tables  *yaml.Node // khoá test_tables, kiểm cùng tests
		errs    []error
		seen    = map[string]int{} // khoá → dòng
		queryAt int                // chỗ trong errs dành cho lỗi của khoá query
	)
	// fail ghi một chỗ sai ở dòng line của khoá key.
	fail := func(line int, key string, err error) {
		errs = append(errs, &FieldError{File: file, Line: line, Key: key, Err: err})
	}
	for i := 0; i+1 < len(root.Content); i += 2 {
		k, v := root.Content[i], root.Content[i+1]
		key := k.Value
		if _, dup := seen[key]; dup {
			fail(k.Line, key, errors.New("duplicate key"))
			continue
		}
		seen[key] = k.Line
		if key == "query" {
			queryAt = len(errs)
		}
		switch {
		case laterKeys[key]:
			fail(k.Line, key, errors.New("not supported yet"))
		case !slices.Contains(ruleKeys, key) && !slices.Contains(optionalKeys, key):
			fail(k.Line, key, errors.New("unknown key"))
		case key == "tests":
			tests = v
		case key == testTablesKey:
			tables = v
		case key == "entity":
			if entity, err = entityNames(v); err != nil {
				fail(k.Line, key, err)
			}
		default:
			if err := r.set(key, v); err != nil {
				fail(k.Line, key, err)
			}
		}
	}
	for _, key := range ruleKeys {
		if r.Realtime && (key == "every" || key == "window") {
			continue
		}
		if _, ok := seen[key]; !ok {
			fail(root.Line, key, errors.New("missing"))
		}
	}
	if r.Realtime {
		for _, key := range scheduleKeys {
			if seen[key] != 0 {
				fail(seen[key], key, errors.New(`only for a scheduled rule: a "realtime" rule runs on each event as it arrives`))
			}
		}
		// Chỉ đặt mặc định khi tệp không khai: window sai đã được báo ở trên và để nguyên 0.
		if seen["window"] == 0 {
			r.Window = defaultRealtimeWindow
		}
		r.Every, r.Step, r.Wait = 0, 0, 0
	}
	// Câu được dùng lệnh nào tuỳ loại luật, mà khoá kind có thể đứng sau khoá query, nên kiểm ở đây. Lỗi được chèn vào
	// đúng chỗ của khoá query để người sửa tệp vẫn đọc các chỗ sai theo thứ tự dòng.
	if r.Plan != nil {
		if err := checkShape(r.Plan, r.Realtime); err != nil {
			errs = slices.Insert(errs, queryAt, error(&FieldError{File: file, Line: seen["query"], Key: "query", Err: err}))
			r.Plan, r.Query = nil, ""
		}
	}
	// Luật có stats: thực thể phải đúng danh sách "by", mỗi nhóm đếm được là một thực thể của cảnh báo. Luật chỉ có bộ
	// lọc: thực thể là chính các trường khai ở đây.
	switch {
	case r.Plan == nil || entity == nil: // đã báo ở khoá query hay entity
	case r.Instant():
		if r.entity, err = eventFields(entity); err != nil {
			fail(seen["entity"], "entity", err)
		}
	default:
		if by := r.EntityNames(); !slices.Equal(entity, by) {
			fail(seen["entity"], "entity", fmt.Errorf(`must be the same list as "by" of stats, which is [%s]`, strings.Join(by, ", ")))
		}
	}
	// Bước so với cửa sổ nên chỉ kiểm được sau khi đọc cả hai, bất kể khoá nào đứng trước.
	switch {
	case r.Window == 0: // cửa sổ sai hay thiếu đã được báo
	case r.Realtime: // step đã bị từ chối ở trên
	case r.Instant():
		// Không đếm ngưỡng thì không có đợt nào vắt ranh giới: cửa sổ nằm sát nhau.
		if seen["step"] != 0 {
			fail(seen["step"], "step", errors.New(`only for a rule with "stats": a rule that matches each event has no windows to overlap`))
		}
	case seen["step"] == 0:
		r.Step = r.Window / 2
	case r.Step != 0 && (r.Step < r.Window/10 || r.Step > r.Window || r.Window%r.Step != 0):
		fail(seen["step"], "step", fmt.Errorf("must divide window (%s) evenly and be at least a tenth of it (%s)", r.Window, r.Window/10))
	}
	// wait so với câu truy vấn nên cũng kiểm sau khi đọc cả hai. Câu không biên dịch được thì đã báo.
	switch {
	case r.Plan == nil || r.Realtime: // wait của luật tức thời đã bị từ chối ở trên
	case r.WaitsForClose():
		if seen["wait"] == 0 {
			r.Wait = defaultWait
		}
	case seen["wait"] != 0:
		fail(seen["wait"], "wait", errors.New(`only for a rule whose condition can stop being true as events arrive `+
			`(<, <=, =, !=, NOT, sum, avg, percentiles): this one never stops matching, so it fires as soon as it matches`))
	}
	if (tests != nil || tables != nil) && samples {
		results, problems, err := samplesOf(tests, tables, seen[testTablesKey], r, nil)
		if err != nil {
			fail(tests.Line, "tests", err)
		}
		for _, p := range problems {
			fail(p.Line, p.Key, p.Err)
		}
		for _, s := range results {
			if s.Err != nil {
				fail(s.Line, "tests", s.Err)
			}
		}
	}
	if len(errs) > 0 {
		return Rule{}, errors.Join(errs...)
	}
	r.lines = seen
	return r, nil
}

// document trả đối tượng YAML duy nhất của tệp. Tài liệu thứ hai sau "---" là lỗi chứ không bị bỏ
// qua: người viết nó tưởng có luật thứ hai đang chạy.
func document(data []byte) (*yaml.Node, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("file is empty")
		}
		return nil, err
	}
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return nil, errors.New("file must hold one YAML document")
	}
	if len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, errors.New("file must be a mapping of keys to values")
	}
	return doc.Content[0], nil
}

// set kiểm giá trị của một khoá vô hướng và đặt trường tương ứng của r. Kiểu YAML phải đúng: "1" là
// chữ chứ không phải số, và bí danh (*a) không được nhận, nên đọc tệp thấy gì là đúng thế.
func (r *Rule) set(key string, v *yaml.Node) error {
	if key == "version" {
		n, err := strconv.ParseInt(v.Value, 10, 32)
		if v.Kind != yaml.ScalarNode || v.ShortTag() != "!!int" || err != nil || n < 1 {
			return errors.New("must be a whole number from 1 to 2147483647")
		}
		r.Version = int32(n)
		return nil
	}
	if key == "technique" {
		return r.setTechnique(v)
	}
	if key == "requires" {
		return r.setRequires(v)
	}
	// "cooldown: 0" và "wait: 0" là số trong YAML; các giá trị khác của chúng là chữ như "10m". 0 là giá trị zero của
	// trường, nên không phải gán.
	if (key == "cooldown" || key == "wait") && v.Kind == yaml.ScalarNode && v.ShortTag() == "!!int" && v.Value == "0" {
		if key == "cooldown" {
			r.Cooldown = 0
		}
		return nil
	}
	s, err := str(v)
	if err != nil {
		return err
	}
	switch key {
	case "id":
		if !idRe.MatchString(s) {
			return fmt.Errorf("must match %s", idRe)
		}
		r.ID = s
	case "name":
		if strings.TrimSpace(s) == "" || utf8.RuneCountInString(s) > maxNameRunes || strings.ContainsFunc(s, unicode.IsControl) {
			return fmt.Errorf("must be 1 to %d characters without control characters", maxNameRunes)
		}
		r.Name = s
	case "severity":
		for sev := alert.SeverityInfo; sev <= alert.SeverityCritical; sev++ {
			if s == sev.String() {
				r.Severity = sev
				return nil
			}
		}
		return errors.New("must be info, low, medium, high or critical")
	case "mode":
		mode, ok := ParseMode(s)
		if !ok {
			return errors.New("must be draft, record, alert or paused")
		}
		r.Mode = mode
	case "every":
		d, err := time.ParseDuration(s)
		if err != nil || d < minEvery || d > maxEvery {
			return errors.New(`must be a duration from 10s to 24h, such as "1m"`)
		}
		r.Every = d
	case "window":
		d, err := time.ParseDuration(s)
		if err != nil || d < minWindow || d > maxWindow || d%(2*time.Second) != 0 {
			return errors.New(`must be a duration from 1m to 24h with an even number of seconds, such as "5m"`)
		}
		r.Window = d
	case "step":
		d, err := time.ParseDuration(s)
		if err != nil || d < time.Second || d%time.Second != 0 {
			return errors.New(`must be a duration in whole seconds that divides window, at least a tenth of it, such as "1m"`)
		}
		r.Step = d
	case "wait":
		d, err := time.ParseDuration(s)
		if err != nil || d < 0 || d > maxWait || d%time.Second != 0 {
			return errors.New(`must be 0 or a duration in whole seconds up to 1h, such as "5m"`)
		}
		r.Wait = d
	case "cooldown":
		d, err := time.ParseDuration(s)
		if err != nil || d != 0 && (d < minCooldown || d > maxCooldown) {
			return errors.New(`must be 0 or a duration from 1m to 24h, such as "60m"`)
		}
		r.Cooldown = d
	case "kind":
		switch s {
		case "scheduled":
		case "realtime":
			r.Realtime = true
		default:
			return errors.New("must be scheduled or realtime")
		}
	case "license":
		if !licenseRe.MatchString(s) {
			return errors.New("must be an SPDX license identifier, such as MIT")
		}
		r.License = s
	case "ignore_when", "suspicious_when":
		if utf8.RuneCountInString(s) > maxNoteRunes || strings.ContainsFunc(s, unicode.IsControl) {
			return fmt.Errorf("must be one line of at most %d characters", maxNoteRunes)
		}
		if key == "ignore_when" {
			r.IgnoreWhen = s
		} else {
			r.SuspiciousWhen = s
		}
	case "author":
		if utf8.RuneCountInString(s) > maxNameRunes || strings.ContainsFunc(s, unicode.IsControl) {
			return fmt.Errorf("must be at most %d characters without control characters", maxNameRunes)
		}
		r.Author = s
	case "reference":
		if !validReference(s) {
			return fmt.Errorf("must be an https URL of at most %d characters", MaxReferenceRunes)
		}
		r.Reference = s
	case "query":
		return r.setQuery(s)
	}
	return nil
}

// validReference báo s là một URL https có tên máy, không dài quá trần, không khoảng trắng hay ký tự điều khiển. Chỉ https:
// liên kết này đi vào trang cảnh báo và tin báo, nơi người trực bấm vào, nên lược đồ như javascript: phải bị từ chối ngay
// ở tệp luật.
func validReference(s string) bool {
	if utf8.RuneCountInString(s) > MaxReferenceRunes || strings.ContainsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
		return false
	}
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil
}

// setRequires đặt khoá requires: danh sách tên trường của sự kiện, không lặp.
func (r *Rule) setRequires(v *yaml.Node) error {
	bad := fmt.Errorf("must be a list of at most %d event field names, such as [src_endpoint.ip]", maxRequires)
	if v.Kind != yaml.SequenceNode || len(v.Content) > maxRequires {
		return bad
	}
	for _, item := range v.Content {
		s, err := str(item)
		if err != nil || !query.KnownField(s) || slices.Contains(r.Requires, s) {
			return bad
		}
		r.Requires = append(r.Requires, s)
	}
	return nil
}

// setTechnique đặt danh sách mã ATT&CK của khoá technique.
func (r *Rule) setTechnique(v *yaml.Node) error {
	bad := fmt.Errorf(`must be a list of at most %d ATT&CK technique ids, such as [T1110, T1110.001]`, maxTechnique)
	if v.Kind != yaml.SequenceNode || len(v.Content) > maxTechnique {
		return bad
	}
	for _, item := range v.Content {
		s, err := str(item)
		if err != nil || !techniqueRe.MatchString(s) {
			return bad
		}
		r.Technique = append(r.Technique, s)
	}
	return nil
}

// setQuery biên dịch câu truy vấn và kiểm điều chung cho mọi loại luật. Lệnh nào được dùng thì checkShape kiểm sau,
// khi đã biết loại luật.
func (r *Rule) setQuery(s string) error {
	plan, err := query.Compile(s)
	if err != nil {
		return err
	}
	if plan.Earliest != nil || plan.Latest != nil {
		return errors.New("earliest and latest are not allowed in a rule: the window comes from the rule")
	}
	if plan.UsesClock() {
		return errors.New("now, hour, weekday and strftime are not available in a rule yet")
	}
	r.Query, r.Plan = s, plan
	return nil
}

// checkShape kiểm câu của một luật chỉ dùng lệnh mà loại luật đó chạy được.
//
// Luật tức thời chạy trên từng sự kiện một, nên chỉ có bộ lọc, "where" và "eval": lệnh cần nhiều dòng không có gì để
// làm ở đó. Luật theo lịch hoặc chỉ có bộ lọc (khớp từng sự kiện), hoặc bộ lọc rồi stats theo nhóm, kèm where nếu muốn;
// bộ chạy theo lịch tính cửa sổ từ bộ lọc và số đếm nên chưa hiểu lệnh trên từng dòng (LLD 09), và chạy ra kết quả lạ
// thì tệ hơn là từ chối lúc nạp.
func checkShape(plan *query.Plan, realtime bool) error {
	// "inputlookup" đọc dòng của một bảng tra, không phải sự kiện: không có gì để cảnh báo.
	if plan.Input != nil {
		return errors.New(`a rule reads events: "inputlookup" reads a lookup table instead`)
	}
	if realtime {
		if plan.ReadsSeen() {
			return errors.New(`a "realtime" rule cannot use "lookup first_seen_…": it needs history; write kind: scheduled`)
		}
		if !plan.PerRow() {
			return errors.New(`a "realtime" rule runs on each event: it supports only filters, "where", "eval" and ` +
				`"lookup"; write kind: scheduled to use "stats" or another command`)
		}
		return nil
	}
	if !seenOnly(plan.Pre) || len(plan.Post) > 0 {
		return errors.New(`a rule supports only filters, "where" and "stats": other commands are not available in rules yet` +
			` (a "realtime" rule also supports "eval" and "lookup"; a scheduled rule also supports "lookup first_seen_…")`)
	}
	if plan.Stats == nil { // luật khớp từng sự kiện: thực thể lấy từ khoá entity
		return nil
	}
	// Cảnh báo dựng từ số sự kiện của nhóm và các trường by, nên phép gộp nào cũng được; top, rare, timechart và chart
	// ra bảng khác hình. Cột unmapped chưa có chỗ trong cảnh báo.
	if plan.Stats.Cmd != query.GatherStats {
		return errors.New(`a rule supports only "stats": top, rare, timechart and chart are not available in rules`)
	}
	if slices.ContainsFunc(plan.Stats.By, func(f query.Field) bool { return f >= query.FieldExtra }) {
		return errors.New("a rule cannot group by unmapped fields yet")
	}
	return nil
}

// seenOnly báo các lệnh trước stats của một luật theo lịch chỉ gồm "lookup first_seen_…" và các "where" đứng sau nó: thứ
// duy nhất trong đó mà kho trả lời được. "where" đứng đầu chuỗi đã gộp vào bộ lọc, nên "where" ở đây luôn đọc một cột
// seen.
func seenOnly(stages []query.Stage) bool {
	return !slices.ContainsFunc(stages, func(s query.Stage) bool {
		switch s := s.(type) {
		case *query.Lookup:
			return s.Seen == 0
		case *query.Where:
			return false
		}
		return true
	})
}

// str trả chữ của một giá trị YAML kiểu chuỗi.
func str(v *yaml.Node) (string, error) {
	if v.Kind != yaml.ScalarNode || v.ShortTag() != "!!str" {
		return "", errors.New("must be a string")
	}
	return v.Value, nil
}

// eventFields đổi các tên ở khoá entity của luật khớp từng sự kiện thành trường: một hay hai trường của sự kiện, không
// lặp. event_id (mỗi sự kiện một cảnh báo) đứng một mình, vì ghép thêm gì cũng không đổi kết quả.
func eventFields(names []string) ([]query.Field, error) {
	out := make([]query.Field, len(names))
	for i, name := range names {
		f, ok := query.FieldByName(name)
		switch {
		case !ok:
			return nil, errors.New("must name fields of an event, such as [src_endpoint.ip]; unmapped fields cannot be an entity yet")
		case slices.Contains(out[:i], f):
			return nil, errors.New("must not name a field twice")
		case f == query.FieldEventID && len(names) > 1:
			return nil, errors.New("event_id must be the only field: it already makes one alert per event")
		}
		out[i] = f
	}
	return out, nil
}

// entityNames trả danh sách một hay hai tên trường của khoá entity.
func entityNames(v *yaml.Node) ([]string, error) {
	if v.Kind != yaml.SequenceNode || len(v.Content) < 1 || len(v.Content) > maxEntity {
		return nil, errors.New("must be a list of one or two field names, such as [src_endpoint.ip]")
	}
	names := make([]string, len(v.Content))
	for i, item := range v.Content {
		s, err := str(item)
		if err != nil {
			return nil, err
		}
		names[i] = s
	}
	return names, nil
}
