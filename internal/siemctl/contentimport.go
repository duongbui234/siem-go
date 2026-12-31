package siemctl

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	shipped "github.com/duongbui234/siem-go/content"
	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/content"
	"github.com/duongbui234/siem-go/internal/dashboard"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/lookup"
	"github.com/duongbui234/siem-go/internal/normalize"
	"github.com/duongbui234/siem-go/internal/normalize/gate"
	"github.com/duongbui234/siem-go/internal/rulesample"
)

// `siemctl content import <thư mục>` (LLD 13 mục 3.5) nhập luật, parser, bảng tra và trang dashboard của chính người dùng:
//
//	<thư mục>/rules/*.yaml
//	<thư mục>/parsers/<id>.yaml và parsers/samples/<id>.ndjson
//	<thư mục>/lookups/<bảng>.csv hay <bảng>.<loại>.csv (loại cần khi bảng chưa có)
//	<thư mục>/dashboards/*.yaml (trang chia sẻ không chủ, nhận theo khoá "id"; LLD 14 mục 3.10, ADR-0063)
//
// Kiểm hết rồi mới ghi: một tệp sai là không ghi gì. Luật, parser và trang vào trong một giao dịch, rồi từng bảng tra.
// Mỗi mục đổi để lại một dòng kiểm toán mang SHA-256 (T-13). Thư mục là dữ liệu của người khác gửi tới cũng được: nó được
// đọc qua os.Root nên liên kết không đi ra ngoài, và mỗi tệp, mỗi loại có trần (T-85).

// Trần của một lần nhập (LLD 13 mục 5). Vượt là từ chối cả lần, không cắt: nhập thiếu trong im lặng là mất luật.
const (
	maxImportFiles = 200      // tệp mỗi loại
	maxImportFile  = 64 << 10 // byte một tệp
)

// Bốn thư mục con được nhận. Thứ khác ở gốc được báo là bỏ qua.
const (
	importRules      = "rules"
	importParsers    = "parsers"
	importSamples    = "parsers/samples"
	importLookups    = "lookups"
	importDashboards = "dashboards"
)

// importFile là một tệp đã đọc, path tính từ thư mục nhập.
type importFile struct {
	path string
	data []byte
}

// importParser là tệp của một parser cùng tệp mẫu của nó (rỗng khi không có: cổng sẽ từ chối).
type importParser struct {
	src     importFile
	samples []byte
}

// importLookup là một tệp bảng tra; kind rỗng khi tên tệp không nói loại.
type importLookup struct {
	file importFile
	name string
	kind lookup.Kind
}

// importSet là mọi thứ đọc được từ thư mục nhập, chưa kiểm nội dung.
type importSet struct {
	rules      []importFile
	parsers    []importParser
	lookups    []importLookup
	dashboards []importFile
	skipped    []string // mục ở gốc không được nhập, để nói ra thay vì lặng lẽ bỏ
}

// readImportDir đọc thư mục dir theo bố cục của content import. Mọi tệp được mở qua os.Root, nên liên kết tượng trưng
// trỏ ra ngoài dir là lỗi chứ không đọc được tệp của máy. Tên mở đầu bằng "." bị bỏ qua, như thư mục luật. Lỗi gom mọi
// chỗ sai của bố cục (tệp lạ trong bốn thư mục, quá trần, không đọc được), mỗi chỗ một dòng.
func readImportDir(dir string) (importSet, error) {
	var set importSet
	root, err := os.OpenRoot(dir)
	if err != nil {
		return set, fmt.Errorf("content directory: %w", err)
	}
	defer func() { _ = root.Close() }()
	fsys := root.FS()

	top, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return set, fmt.Errorf("read content directory %s: %w", dir, err)
	}
	for _, e := range top {
		switch name := e.Name(); {
		case strings.HasPrefix(name, "."), name == importRules, name == importParsers, name == importLookups, name == importDashboards:
		default:
			set.skipped = append(set.skipped, name)
		}
	}

	var errs []error
	// list trả tên những mục của thư mục con sub, không kể mục ẩn; không có thư mục đó thì rỗng.
	list := func(sub string) []string {
		entries, err := fs.ReadDir(fsys, sub)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", sub, err))
			return nil
		}
		var names []string
		for _, e := range entries {
			if !strings.HasPrefix(e.Name(), ".") {
				names = append(names, e.Name())
			}
		}
		return names
	}
	// read đọc một tệp thường không quá trần. Hỏi loại tệp trước khi mở: mở một FIFO là đứng chờ người ghi.
	read := func(name string) (importFile, bool) {
		f := importFile{path: name}
		info, err := fs.Stat(fsys, name)
		if err == nil && !info.Mode().IsRegular() {
			err = errors.New("not a regular file")
		}
		if err == nil {
			f.data, err = readCapped(fsys, name, maxImportFile)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
			return f, false
		}
		return f, true
	}
	// tooMany ghi lỗi khi một loại có quá nhiều tệp.
	tooMany := func(sub string, n int) bool {
		if n > maxImportFiles {
			errs = append(errs, fmt.Errorf("%s: %d files, at most %d per import", sub, n, maxImportFiles))
		}
		return n > maxImportFiles
	}

	// yamlFiles đọc mọi tệp *.yaml ngay dưới sub; tệp khác là lỗi.
	yamlFiles := func(sub string) []importFile {
		names := list(sub)
		if tooMany(sub, len(names)) {
			return nil
		}
		var files []importFile
		for _, name := range names {
			if path.Ext(name) != ".yaml" {
				errs = append(errs, fmt.Errorf("%s/%s: only *.yaml is read here", sub, name))
				continue
			}
			if f, ok := read(path.Join(sub, name)); ok {
				files = append(files, f)
			}
		}
		return files
	}
	set.rules = yamlFiles(importRules)
	set.dashboards = yamlFiles(importDashboards)

	parsers := list(importParsers)
	samples := map[string]bool{}
	for _, name := range list(importSamples) {
		samples[name] = true
	}
	if !tooMany(importParsers, len(parsers)) {
		for _, name := range parsers {
			if name == path.Base(importSamples) {
				continue
			}
			id, isYAML := strings.CutSuffix(name, ".yaml")
			if !isYAML {
				errs = append(errs, fmt.Errorf("%s/%s: only <id>.yaml and samples/<id>.ndjson are read here", importParsers, name))
				continue
			}
			f, ok := read(path.Join(importParsers, name))
			if !ok {
				continue
			}
			p := importParser{src: f}
			if samples[id+".ndjson"] {
				delete(samples, id+".ndjson")
				s, ok := read(path.Join(importSamples, id+".ndjson"))
				if !ok {
					continue
				}
				p.samples = s.data
			}
			set.parsers = append(set.parsers, p)
		}
	}
	// Mẫu không đi với tệp parser nào gần như chắc là gõ lệch tên.
	for name := range samples {
		errs = append(errs, fmt.Errorf("%s/%s: no parser file has this name", importSamples, name))
	}

	lookups := list(importLookups)
	seen := map[string]string{} // bảng → tệp đã khai nó
	if !tooMany(importLookups, len(lookups)) {
		for _, name := range lookups {
			l, err := lookupFileName(name)
			if err == nil {
				if other, ok := seen[l.name]; ok {
					err = fmt.Errorf("table %q is already given by %s", l.name, other)
				}
			}
			if err != nil {
				errs = append(errs, fmt.Errorf("%s/%s: %w", importLookups, name, err))
				continue
			}
			seen[l.name] = name
			if f, ok := read(path.Join(importLookups, name)); ok {
				l.file = f
				set.lookups = append(set.lookups, l)
			}
		}
	}
	// errors.Join trả nil khi không có gì; xếp để hai lần chạy in cùng một thứ tự (vòng qua map ở trên thì không).
	slices.SortFunc(errs, func(a, b error) int { return strings.Compare(a.Error(), b.Error()) })
	return set, errors.Join(errs...)
}

// lookupFileName đọc "<bảng>.csv" hay "<bảng>.<loại>.csv". Tên bảng chỉ gồm a-z, 0-9 và _, nên phần sau dấu chấm không
// thể là một phần của tên.
func lookupFileName(file string) (importLookup, error) {
	var l importLookup
	base, ok := strings.CutSuffix(file, ".csv")
	if !ok {
		return l, errors.New("only <table>.csv and <table>.<kind>.csv are read here")
	}
	name, kind, hasKind := strings.Cut(base, ".")
	if !lookup.ValidName(name) {
		return l, fmt.Errorf("table name %q: start with a-z and use only a-z, 0-9 and _", name)
	}
	if lookup.ReservedName(name) {
		return l, fmt.Errorf("table name %q: %w", name, lookup.ErrReservedName)
	}
	l.name = name
	if hasKind {
		k, err := lookup.ParseKind(kind)
		if err != nil {
			return l, err
		}
		l.kind = k
	}
	return l, nil
}

// readCapped đọc tệp name của fsys, lỗi khi dài hơn limit byte.
func readCapped(fsys fs.FS, name string, limit int64) ([]byte, error) {
	f, err := fsys.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("larger than %d bytes", limit)
	}
	return data, nil
}

// checkImportRules kiểm mọi tệp luật bằng đúng phép của `rule sync` (kể cả chạy mẫu) rồi trả bộ luật; lỗi nêu mọi tệp
// sai. Hai tệp cùng id là lỗi.
func checkImportRules(files []importFile) ([]detect.Rule, error) {
	check := detect.Check(rulesample.Runner())
	results := make([]detect.FileResult, 0, len(files))
	seen := map[string]string{}
	for _, f := range files {
		r, err := check(f.path, f.data)
		if err == nil {
			if other, ok := seen[r.ID]; ok {
				err = fmt.Errorf("%s: id: %q is already used by %s", f.path, r.ID, other)
			}
			seen[r.ID], r.File = f.path, f.path
		}
		results = append(results, detect.FileResult{File: f.path, Rule: r, Err: err})
	}
	return detect.Collect(results)
}

// checkImportParsers chạy sáu cổng cho mọi parser mà không cần bản cài (cổng 6 chạy lại lúc ghi, khi có bản trước) và
// trả id của từng parser theo thứ tự. Id của parser đi kèm bị từ chối: sửa nội dung đi kèm là chép ra dưới id khác, để
// nâng cấp không đè lên.
func checkImportParsers(ctx context.Context, parsers []importParser) ([]string, error) {
	ids := make([]string, len(parsers))
	seen := map[string]string{}
	var errs []error
	for i, p := range parsers {
		r := gate.Run(ctx, p.src.data, p.samples, nil)
		ids[i] = r.Name
		switch {
		case slices.Contains(normalize.ParserNames(), r.Name):
			errs = append(errs, fmt.Errorf("%s: %w: %q", p.src.path, content.ErrShipped, r.Name))
		case r.Passed() != len(r.Results):
			for _, g := range r.Results {
				if !g.Passed() {
					errs = append(errs, fmt.Errorf("%s: gate %d (%s): %s", p.src.path, g.Number, g.Title,
						strings.Join(g.Problems, "; ")))
				}
			}
		case seen[r.Name] != "":
			errs = append(errs, fmt.Errorf("%s: parser id %q is already used by %s", p.src.path, r.Name, seen[r.Name]))
		}
		seen[r.Name] = p.src.path
	}
	return ids, errors.Join(errs...)
}

// readImportTables dựng bảng tra của mọi tệp bằng đúng phép của `lookup load`, hỏi bản cài loại của bảng đã có. Bảng do
// danh sách tải giữ, tệp rỗng và cột khoá sai của bảng đi kèm bị từ chối ở đây, trước khi ghi gì.
func readImportTables(ctx context.Context, conn *pgx.Conn, definitions []lookup.Definition, files []importLookup,
) ([]*lookup.Table, error) {
	feeds, err := lookup.Feeds(shipped.Feeds)
	if err != nil {
		return nil, err
	}
	store := lookup.NewStore(conn, definitions)
	var tables []*lookup.Table
	var errs []error
	for _, l := range files {
		kind, key, known, err := store.Shape(ctx, l.name)
		if err != nil {
			return nil, err // không đọc được bản cài, không phải tệp sai
		}
		fail := func(format string, args ...any) {
			errs = append(errs, fmt.Errorf("%s: "+format, append([]any{l.file.path}, args...)...))
		}
		switch {
		case slices.ContainsFunc(feeds, func(f lookup.Feed) bool { return f.Table == l.name }):
			fail("table %q is filled by the download lists; put your own entries in a table of your own", l.name)
			continue
		case !known && l.kind == "":
			fail("there is no table %q; to create it, name the file %s.<ip|domain|hash|text>.csv", l.name, l.name)
			continue
		case !known:
			kind = l.kind
		case l.kind != "" && l.kind != kind:
			fail("table %q holds %s keys, not %s", l.name, kind, l.kind)
			continue
		}
		table, err := lookup.ReadCSV(strings.NewReader(string(l.file.data)), l.name, kind)
		switch {
		case err != nil:
			fail("%w", err)
		case table.Len() == 0:
			fail("the file has no rows; to empty a table use siemctl lookup load -allow-empty")
		case key != "" && table.Columns()[0] != key:
			fail("table %q needs its key column named %q", l.name, key)
		default:
			tables = append(tables, table)
		}
	}
	return tables, errors.Join(errs...)
}

// checkPage là content.PageCheck: đúng phép kiểm của trang tự tạo trên web và của tệp nhập (dashboard.Describe).
func checkPage(source []byte) (content.PageMeta, error) {
	id, name, summary, err := dashboard.Describe(source)
	if err != nil {
		return content.PageMeta{}, err
	}
	return content.PageMeta{ID: id, Name: name, Summary: summary}, nil
}

// checkImportDashboards kiểm mọi tệp trang rồi trả khoá "id" của từng tệp theo thứ tự; lỗi nêu mọi tệp sai. Hai tệp
// cùng "id" là lỗi: tệp sau sẽ đè tệp trước mà người viết không biết.
func checkImportDashboards(files []importFile) ([]string, error) {
	ids := make([]string, len(files))
	seen := map[string]string{}
	var errs []error
	for i, f := range files {
		meta, err := checkPage(f.data)
		if err == nil {
			if other, ok := seen[meta.ID]; ok {
				err = fmt.Errorf("id: %q is already used by %s", meta.ID, other)
			}
			ids[i], seen[meta.ID] = meta.ID, f.path
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", f.path, err))
		}
	}
	return ids, errors.Join(errs...)
}

// importContent chạy `siemctl content import <dir>`; args là phần đứng sau "import". Cần tài khoản quản trị
// PostgreSQL. Lỗi của tệp là *UsageError và không ghi gì. Lỗi giữa lúc nạp bảng tra thì luật, parser, trang và những
// bảng trước đó đã vào: lời báo nói rõ bảng nào chưa; chạy lại cùng lệnh thì phần đã vào không đổi gì.
func importContent(ctx context.Context, args, env []string, out, errOut io.Writer) error {
	if len(args) != 1 || args[0] == "" || args[0][0] == '-' {
		return &UsageError{Err: fmt.Errorf("content import needs a directory; %s", usage)}
	}
	dir := args[0]
	set, err := readImportDir(dir)
	if err != nil {
		return refuseImport(err)
	}
	for _, name := range set.skipped {
		_, _ = fmt.Fprintf(errOut, "skipped %s: only rules/, parsers/, lookups/ and dashboards/ are imported\n", visible(name))
	}
	if len(set.rules)+len(set.parsers)+len(set.lookups)+len(set.dashboards) == 0 {
		return &UsageError{Err: fmt.Errorf("%s has nothing to import: no files in rules/, parsers/, lookups/ or dashboards/", dir)}
	}

	var rules []detect.Rule
	var rulesErr error
	if len(set.rules) > 0 {
		rules, rulesErr = checkImportRules(set.rules)
	}
	ids, parsersErr := checkImportParsers(ctx, set.parsers)
	pageIDs, pagesErr := checkImportDashboards(set.dashboards)
	conn, closeConn, err := adminConn(ctx, env, errOut)
	if err != nil {
		return err
	}
	defer closeConn()
	definitions, err := lookup.Shipped(shipped.Lookups)
	if err != nil {
		return err
	}
	tables, tablesErr := readImportTables(ctx, conn, definitions, set.lookups)
	// Gom lỗi của cả bốn loại: người viết sửa một lượt.
	if err := errors.Join(rulesErr, parsersErr, pagesErr, tablesErr); err != nil {
		return refuseImport(err)
	}

	batch := importBatch{rules: rules, parsers: set.parsers, parserIDs: ids, pages: set.dashboards, pageIDs: pageIDs}
	if err := importInOneTransaction(ctx, conn, env, batch, out); err != nil {
		return err
	}
	for i, table := range tables {
		if err := publishLookup(ctx, conn, env, definitions, table, 0, errOut); err != nil {
			var left []string
			for _, t := range tables[i:] {
				left = append(left, t.Name())
			}
			return fmt.Errorf("rules, parsers, dashboards and %d lookup tables are in; not loaded: %s: %w", i, strings.Join(left, ", "), err)
		}
	}
	return nil
}

// refuseImport bọc lỗi của tệp thành *UsageError nói rằng chưa ghi gì. Ký tự điều khiển từ tên tệp và nội dung được
// thoát (T-42).
func refuseImport(err error) error {
	return &UsageError{Err: fmt.Errorf("nothing was written:\n%s", visibleLines(err.Error()))}
}

// importBatch là thứ đã kiểm xong, ghi chung một giao dịch. parserIDs[i] là id của parsers[i], pageIDs[i] là khoá "id"
// của pages[i].
type importBatch struct {
	rules     []detect.Rule
	parsers   []importParser
	parserIDs []string
	pages     []importFile
	pageIDs   []string
}

// importInOneTransaction ghi luật (như `rule sync` không -prune), parser (như `parser add`/`update`) và trang (chia sẻ,
// không chủ) trong một giao dịch, mỗi mục đổi một dòng kiểm toán trong chính giao dịch đó. Không gì đổi thì không có
// dòng nào. Kết quả chỉ in sau COMMIT.
func importInOneTransaction(ctx context.Context, conn *pgx.Conn, env []string, batch importBatch, out io.Writer) error {
	opts := detect.SyncOptions{}
	var err error
	if opts.Shipped, err = detect.Shipped(shipped.Rules, "rules"); err != nil {
		return err
	}
	actor := operator(env)
	var plan detect.SyncPlan
	var report []string
	err = audit.Do(ctx, conn, func(tx pgx.Tx) (audit.Entry, error) {
		var entries []audit.Entry
		report = nil // audit.Do có thể chạy lại hàm này
		if len(batch.rules) > 0 {
			var err error
			if plan, err = detect.Sync(ctx, tx, batch.rules, actor, opts); err != nil {
				return audit.Entry{}, err
			}
			for _, c := range plan.Changes {
				entries = append(entries, syncEntry(actor, c))
			}
			// Không -prune: luật do Git quản không có trong thư mục được giữ, và nhập một phần là chuyện thường.
			plan.Kept = nil
		}
		store := parserStore(tx)
		for i, p := range batch.parsers {
			action, write := actionParserUpdate, store.Update
			if _, err := store.Source(ctx, batch.parserIDs[i]); errors.Is(err, content.ErrUnknown) {
				action, write = actionParserAdd, store.Add
			} else if err != nil {
				return audit.Entry{}, err
			}
			saved, err := write(ctx, p.src.data, p.samples)
			if errors.Is(err, content.ErrUnchanged) {
				continue
			}
			if err != nil {
				return audit.Entry{}, fmt.Errorf("%s: %w", p.src.path, err)
			}
			sum, samplesSum := sha256.Sum256(p.src.data), sha256.Sum256(p.samples)
			entries = append(entries, audit.Entry{
				Actor: actor, Action: action, Object: saved.Name, Result: audit.OK,
				Detail: map[string]any{
					"version": saved.Version, "revision": saved.Revision,
					"sha256": hex.EncodeToString(sum[:]), "samples_sha256": hex.EncodeToString(samplesSum[:]),
				},
			})
			report = append(report, fmt.Sprintf("parser %s %s is revision %d", saved.Name, saved.Version, saved.Revision))
		}
		pages := content.NewDashboardStore(tx, checkPage)
		for i, f := range batch.pages {
			page, created, err := pages.Import(ctx, content.Dashboard{Key: dashboard.NewKey(), Source: string(f.data)})
			if errors.Is(err, content.ErrDashboardUnchanged) {
				continue
			}
			if err != nil {
				return audit.Entry{}, fmt.Errorf("%s: %w", f.path, err)
			}
			action, verb := dashboard.ActionUpdate, "updated"
			if created {
				action, verb = dashboard.ActionCreate, "added"
			}
			entries = append(entries, dashboard.ChangeEntry(actor, action, dashboard.Origin{},
				dashboard.Stored{Key: page.Key, Name: page.Name, Shared: true, Source: page.Source},
				map[string]string{"file_id": batch.pageIDs[i]}))
			report = append(report, fmt.Sprintf("dashboard %s %s as %s", batch.pageIDs[i], verb, page.Key))
		}
		if len(entries) == 0 {
			return audit.Entry{}, audit.ErrNoChange
		}
		for _, e := range entries[:len(entries)-1] {
			if err := audit.Append(ctx, tx, e); err != nil {
				return audit.Entry{}, err
			}
		}
		return entries[len(entries)-1], nil
	})
	if refused, ok := errors.AsType[*detect.RefusedError](err); ok {
		return refuseImport(refused)
	}
	for _, rejected := range []error{content.ErrInvalid, content.ErrShipped, content.ErrExists, content.ErrTooMany, content.ErrInstallFull} {
		if errors.Is(err, rejected) {
			return refuseImport(err)
		}
	}
	if err != nil {
		return err
	}
	if err := printSyncPlan(out, plan, false); err != nil {
		return err
	}
	for _, line := range report {
		if _, err := fmt.Fprintln(out, cell(line)); err != nil {
			return err
		}
	}
	return nil
}
