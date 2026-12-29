package siemctl

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/jackc/pgx/v5"

	shipped "github.com/duongbui234/siem-go/content"
	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/content"
	"github.com/duongbui234/siem-go/internal/normalize"
	"github.com/duongbui234/siem-go/internal/normalize/gate"
)

// Tên việc trong nhật ký kiểm toán (LLD 11 mục 3.4, T-13).
const (
	actionParserAdd    = "parser.add"
	actionParserUpdate = "parser.update"
)

// maxParserFile là số byte đọc nhiều nhất: trần tệp của decl cộng một, để tệp quá cỡ bị từ chối thay vì bị cắt lặng lẽ.
const maxParserFile = 64<<10 + 1

// runParser chạy `siemctl parser list|show|samples|test|add|update`. test, add và update nhận tệp parser và tệp mẫu từ
// đối số, hay từ stdin: siemctl của bản cài chạy trong container, không thấy tệp trên máy chủ. test không cần PostgreSQL.
// add và update ghi bằng tài khoản quản trị và để lại một dòng kiểm toán trong cùng giao dịch. Dữ liệu ra out, lời báo
// ra errOut.
func runParser(ctx context.Context, args, env []string, in Stdin, out, errOut io.Writer) error {
	if len(args) == 0 {
		return &UsageError{Err: errors.New(usage)}
	}
	verb, rest := args[0], args[1:]
	switch {
	case verb == "list" && len(rest) == 0:
		return listParsers(ctx, env, out, errOut)
	case verb == "show" && len(rest) == 1:
		return showParser(ctx, env, "source", rest[0], out, errOut)
	case verb == "samples" && len(rest) == 1:
		return showParser(ctx, env, "samples", rest[0], out, errOut)
	case (verb == "test" || verb == "add" || verb == "update") && len(rest) <= 2:
		src, samples, err := readParserFiles(rest, in)
		if err != nil {
			return &UsageError{Err: err}
		}
		if verb == "test" {
			return testParser(ctx, src, samples, out)
		}
		return writeParser(ctx, env, verb, src, samples, errOut)
	default:
		return &UsageError{Err: errors.New(usage)}
	}
}

// readParserFiles đọc tệp parser và tệp mẫu. Có đường dẫn thì đọc từ đĩa, tệp mẫu mặc định là tệp cùng tên đuôi
// ".ndjson" nếu có. Không có thì đọc stdin: tệp parser, một byte NUL, rồi tệp mẫu, là dạng siemctl.sh gửi vào container;
// YAML và JSON đều không chứa được NUL. Gõ tay ở terminal thì từ chối, để lệnh không đứng chờ một người không biết phải
// dán gì. Thiếu mẫu không phải lỗi ở đây: cổng sẽ nói.
func readParserFiles(args []string, in Stdin) (src, samples []byte, err error) {
	var path, samplesPath string
	if len(args) > 0 {
		path = args[0]
		samplesPath = strings.TrimSuffix(path, filepath.Ext(path)) + ".ndjson"
	}
	named := len(args) > 1 // người gọi nêu tệp mẫu thì thiếu nó là lỗi
	if named {
		samplesPath = args[1]
	}
	if len(args) == 0 || path == "-" {
		if named || in.Reader == nil || in.Terminal {
			return nil, nil, errors.New("give the parser file and its samples: siemctl parser add <file> [<samples>]")
		}
		all, err := io.ReadAll(io.LimitReader(in.Reader, maxParserFile+1+gate.MaxSamplesSize+1))
		if err != nil {
			return nil, nil, fmt.Errorf("read parser file: %w", err)
		}
		src, samples, _ = bytes.Cut(all, []byte{0})
		return src, samples, nil
	}
	if src, err = readFileCapped(path, maxParserFile); err != nil {
		return nil, nil, fmt.Errorf("read parser file: %w", err)
	}
	samples, err = readFileCapped(samplesPath, gate.MaxSamplesSize+1)
	if errors.Is(err, os.ErrNotExist) && !named {
		return src, nil, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("read samples file: %w", err)
	}
	return src, samples, nil
}

// readFileCapped đọc nhiều nhất limit byte của tệp path. limit lớn hơn trần một byte, để tệp quá cỡ bị từ chối thay vì
// bị cắt lặng lẽ.
func readFileCapped(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // G304: đường dẫn do người vận hành gõ, lệnh chạy bằng quyền của họ
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(io.LimitReader(f, limit))
}

// testParser chạy sáu cổng và in kết quả từng cổng, không đụng tới bản cài. Không có bản trước để so, nên cổng 6 chỉ
// chạy thật ở `parser update`. Trả *UsageError khi có cổng hỏng, để script thấy mã thoát khác 0.
func testParser(ctx context.Context, src, samples []byte, out io.Writer) error {
	r := gate.Run(ctx, src, samples, nil)
	if r.Name != "" {
		_, _ = fmt.Fprintf(out, "parser %s %s\n", r.Name, r.Version)
	}
	for _, g := range r.Results {
		result := "pass"
		if !g.Passed() {
			result = "FAIL"
		}
		_, _ = fmt.Fprintf(out, "gate %d  %s  %s", g.Number, result, g.Title)
		if g.Note != "" {
			_, _ = fmt.Fprintf(out, " (%s)", g.Note)
		}
		_, _ = fmt.Fprintln(out)
		for _, problem := range g.Problems {
			_, _ = fmt.Fprintf(out, "        %s\n", strings.ReplaceAll(problem, "\n", "\n        "))
		}
		if g.Dropped() > 0 {
			_, _ = fmt.Fprintf(out, "        and %d more\n", g.Dropped())
		}
	}
	if slices.Contains(normalize.ParserNames(), r.Name) {
		_, _ = fmt.Fprintf(out, "note: %q is the id of a shipped parser; give the copy another id before adding it\n", r.Name)
	}
	if r.Passed() != len(r.Results) {
		return &UsageError{Err: fmt.Errorf("%d of %d gates passed", r.Passed(), len(r.Results))}
	}
	return nil
}

// writeParser thêm hay sửa một parser cùng dòng kiểm toán. Kiểm toán ghi băm của tệp parser và tệp mẫu, để sau này đối
// được tệp đang chạy với tệp đã duyệt (T-13).
func writeParser(ctx context.Context, env []string, verb string, src, samples []byte, errOut io.Writer) error {
	conn, closeConn, err := adminConn(ctx, env, errOut)
	if err != nil {
		return err
	}
	defer closeConn()

	action := actionParserAdd
	if verb == "update" {
		action = actionParserUpdate
	}
	var p content.Parser
	unchanged := false
	sum, samplesSum := sha256.Sum256(src), sha256.Sum256(samples)
	err = audited(ctx, conn, env, action, "", func(tx pgx.Tx, e *audit.Entry) error {
		store := parserStore(tx)
		var err error
		if verb == "add" {
			p, err = store.Add(ctx, src, samples)
		} else {
			p, err = store.Update(ctx, src, samples)
		}
		if errors.Is(err, content.ErrUnchanged) {
			unchanged = true
			return audit.ErrNoChange // chạy lại cùng một lệnh không để lại dòng thứ hai
		}
		e.Object = p.Name
		e.Detail = map[string]any{
			"version": p.Version, "revision": p.Revision,
			"sha256": hex.EncodeToString(sum[:]), "samples_sha256": hex.EncodeToString(samplesSum[:]),
		}
		return err
	})
	if err != nil {
		for _, rejected := range []error{content.ErrInvalid, content.ErrShipped, content.ErrExists, content.ErrUnknown, content.ErrTooMany} {
			if errors.Is(err, rejected) {
				return &UsageError{Err: err}
			}
		}
		return err
	}
	if unchanged {
		_, _ = fmt.Fprintln(errOut, "parser unchanged")
		return nil
	}
	_, _ = fmt.Fprintf(errOut, "parser %s %s is revision %d; normalizers use it within 10 seconds\n", p.Name, p.Version, p.Revision)
	return nil
}

// parserStore trả kho parser trên db, chạy sáu cổng ở mỗi lần ghi.
func parserStore(db content.DB) *content.ParserStore {
	return content.NewParserStore(db, normalize.ParserNames(), gate.Check)
}

// listParsers in mọi parser: của binary và của người vận hành, kèm số cổng mà bản đang chạy đạt với mẫu của nó.
func listParsers(ctx context.Context, env []string, out, errOut io.Writer) error {
	conn, closeConn, err := adminConn(ctx, env, errOut)
	if err != nil {
		return err
	}
	defer closeConn()
	store := parserStore(conn)
	added, err := store.List(ctx)
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "PARSER\tVERSION\tREVISION\tUPDATED\tGATES")
	for _, p := range normalize.Shipped() {
		if !slices.ContainsFunc(added, func(a content.Parser) bool { return a.Name == p.Name }) {
			// Parser header syslog viết bằng Go không có tệp, nên không có gì để chạy.
			src, _ := shipped.Parsers.ReadFile("parsers/" + p.Name + ".yaml")
			samples, _ := shipped.Parsers.ReadFile("parsers/samples/" + p.Name + ".ndjson")
			gates := "-"
			if len(src) > 0 {
				gates = gateSummary(ctx, src, samples)
			}
			_, _ = fmt.Fprintf(w, "%s\t%s\tshipped\t-\t%s\n", p.Name, p.Version, gates)
		}
	}
	for _, p := range added {
		src, err := store.Source(ctx, p.Name)
		if err != nil {
			return err
		}
		samples, err := store.Samples(ctx, p.Name)
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintf(w, "%s\t%s\t%d\t%s\t%s\n", p.Name, p.Version, p.Revision, p.UpdatedAt.UTC().Format(time.RFC3339),
			gateSummary(ctx, []byte(src), []byte(samples)))
	}
	return w.Flush()
}

// gateSummary chạy các cổng cho một dòng của bảng liệt kê. Bản ghi trước khi có sáu cổng thì không có mẫu.
func gateSummary(ctx context.Context, src, samples []byte) string {
	if len(samples) == 0 {
		return "no samples"
	}
	return gate.Run(ctx, src, samples, nil).Summary()
}

// showParser in tệp parser ("source") hay tệp mẫu ("samples") của một parser ra out: bản của người vận hành, hay tệp đi
// kèm để chép ra sửa.
func showParser(ctx context.Context, env []string, what, name string, out, errOut io.Writer) error {
	conn, closeConn, err := adminConn(ctx, env, errOut)
	if err != nil {
		return err
	}
	defer closeConn()
	store := parserStore(conn)
	read, path := store.Source, "parsers/"+name+".yaml"
	if what == "samples" {
		read, path = store.Samples, "parsers/samples/"+name+".ndjson"
	}
	text, err := read(ctx, name)
	switch {
	case errors.Is(err, content.ErrUnknown) && slices.Contains(normalize.ParserNames(), name):
		file, readErr := shipped.Parsers.ReadFile(path)
		if readErr != nil {
			return &UsageError{Err: fmt.Errorf("parser %s is built into the binary and has no file", name)}
		}
		text = string(file)
	case errors.Is(err, content.ErrUnknown):
		return &UsageError{Err: err}
	case err != nil:
		return err
	}
	_, err = io.WriteString(out, text)
	return err
}
