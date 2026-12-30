package normalize

import (
	"context"
	"maps"

	"github.com/duongbui234/siem-go/internal/normalize/decl"
	"github.com/duongbui234/siem-go/internal/normalize/parsers"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// UserParsers là bảng parser do người vận hành thêm (LLD 11 mục 3.4). app nối bản chụp PostgreSQL vào; Normalizer
// không biết dữ liệu tới từ đâu.
type UserParsers interface {
	// Files trả các tệp đang có hiệu lực. Con trỏ đổi khi bảng được đọc lại, nil khi chưa có bản nào; người gọi không
	// được sửa. Gọi ở đầu mỗi lô nên không được chặn.
	Files() *[]parsers.File
	// Loaded đóng khi có bản đầu tiên.
	Loaded() <-chan struct{}
}

// CheckParser biên dịch src đúng như normalizer sẽ làm và trả id cùng phiên bản khai trong tệp. Lệnh thêm, sửa parser
// gọi nó trước khi ghi, và việc canh của jobs gọi nó trên tệp đã lưu, nên ba nơi không thể hiểu một tệp ba kiểu. Lỗi
// nêu dòng sai; nó nói về tệp cấu hình, không mang nội dung log. Dùng đồng thời được.
func CheckParser(src []byte) (name, version string, err error) {
	p, err := decl.Compile(src)
	if err != nil {
		return "", "", err
	}
	return p.Name(), p.Version(), nil
}

// CoreFields trả các trường mà tệp parser src khai là cốt lõi, rỗng khi không khai. Việc báo đổi định dạng của jobs cần
// nó cho parser người dùng; lỗi và cách dùng đồng thời như CheckParser.
func CoreFields(src []byte) ([]string, error) {
	p, err := decl.Compile(src)
	if err != nil {
		return nil, err
	}
	return p.Core(), nil
}

// parserSet là tập parser có hiệu lực cho một lô bản ghi. Bất biến sau khi dựng, nên đổi bảng giữa chừng một lô không
// đổi được parser của lô đó.
type parserSet struct {
	files    *[]parsers.File           // bản chụp đã dựng nên tập này
	byName   map[string]parsers.Parser // đi kèm, rồi người dùng, rồi ghi đè của test
	compiled map[string]compiledFile   // bản đang dùng của từng tệp người dùng, để lần dựng sau khỏi biên dịch lại
}

// compiledFile là một tệp người dùng cùng chương trình đã biên dịch từ nó.
type compiledFile struct {
	source  string
	program *decl.Program
}

// current trả tập parser cho lô sắp xử lý, dựng lại khi bảng người dùng đã được đọc lại. Không có bảng người dùng thì
// luôn là tập cố định. Dùng đồng thời được.
func (n *Normalizer) current(ctx context.Context) *parserSet {
	if n.user == nil {
		return n.static
	}
	files := n.user.Files()
	if s := n.set.Load(); s != nil && s.files == files {
		return s
	}
	n.building.Lock()
	defer n.building.Unlock()
	prev := n.set.Load()
	if prev != nil && prev.files == files { // goroutine khác vừa dựng xong
		return prev
	}
	next := n.compileSet(ctx, files, prev)
	n.set.Store(next)
	return next
}

// compileSet dựng tập mới từ files. Tệp không đổi so với prev dùng lại chương trình cũ. Tệp không biên dịch được thì
// parser đó giữ bản đang chạy, hay vắng mặt nếu chưa từng chạy (nguồn của nó ra Base Event no_parser): một tệp hỏng
// không được làm hỏng parser khác. Lỗi biên dịch nói về tệp cấu hình, không mang nội dung log, nên ghi log được.
func (n *Normalizer) compileSet(ctx context.Context, files *[]parsers.File, prev *parserSet) *parserSet {
	next := &parserSet{files: files, byName: maps.Clone(n.base), compiled: map[string]compiledFile{}}
	if files != nil {
		for _, f := range *files {
			var old compiledFile
			if prev != nil {
				old = prev.compiled[f.Name]
			}
			use := old
			if use.program == nil || use.source != f.Source {
				p, err := decl.Compile([]byte(f.Source))
				switch {
				case err != nil:
					n.m.compileErrors.WithLabelValues(f.Name).Inc()
					n.log.ErrorContext(ctx, "user parser does not compile, keeping the revision already running",
						logging.KeyParser, f.Name, logging.KeyError, err)
				case p.Name() != f.Name:
					n.m.compileErrors.WithLabelValues(f.Name).Inc()
					n.log.ErrorContext(ctx, "user parser declares another id, keeping the revision already running",
						logging.KeyParser, f.Name)
				default:
					use = compiledFile{source: f.Source, program: p}
				}
			}
			if use.program == nil {
				continue
			}
			if _, shipped := n.base[f.Name]; shipped && (old.program == nil) {
				n.log.WarnContext(ctx, "a user parser has the id of a shipped one and takes its place", logging.KeyParser, f.Name)
			}
			next.compiled[f.Name] = use
			next.byName[f.Name] = use.program
		}
	}
	maps.Copy(next.byName, n.overrides)
	return next
}
