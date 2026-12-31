package dashboard

// Tệp của trang người dùng (LLD 14 mục 3.9, ADR-0063): cùng định dạng YAML với trang đi kèm, chỉ hẹp hơn. Gói này đọc
// và ghi tệp đó; việc cất nó vào PostgreSQL là của UserPages, do app nối vào.

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

// keyPattern là dạng mã trang người dùng, đúng CHECK của cột page_key.
var keyPattern = regexp.MustCompile(`^u-[0-9a-f]{16}$`)

// IsKey cho biết id có dạng mã trang người dùng không, tức đáng hỏi PostgreSQL.
func IsKey(id string) bool { return keyPattern.MatchString(id) }

// Reserved cho biết id có phải mã mà trang đi kèm không được mang: "u-…" là của trang người dùng, còn "new" và "import"
// là đường của web (/dashboards/new, /dashboards/import) nên trang đi kèm mang chúng sẽ không bao giờ mở được.
func Reserved(id string) bool {
	return strings.HasPrefix(id, "u-") || id == "new" || id == "import"
}

// NewKey sinh mã cho một trang mới: "u-" và 16 chữ hex ngẫu nhiên. Máy chủ đặt mã chứ không lấy "id" trong tệp, nên
// tệp người khác gửi tới không chọn được đường dẫn của mình hay đè trang có sẵn. 64 bit ngẫu nhiên thì không trùng.
func NewKey() string {
	var b [8]byte
	_, _ = rand.Read(b[:]) // crypto/rand.Read không trả lỗi: nguồn ngẫu nhiên hỏng thì Go dừng tiến trình
	return "u-" + hex.EncodeToString(b[:])
}

// userViz cho biết trang người dùng được dùng cách vẽ v không. Danh sách cho phép chứ không phải danh sách cấm, để một
// cách vẽ mới của trang đi kèm không tự mở cho người dùng.
func userViz(v Viz) bool {
	switch v {
	case VizNumber, VizLine, VizBar, VizTable, VizMap:
		return true
	case VizAttack:
		return false
	}
	return false
}

// ParseUser đọc và kiểm một tệp trang người dùng sắp được ghi (form, nhập tệp, chép, content import). Như Parse, cộng
// hai điều trang người dùng không được có (LLD 14 mục 3.9): ô ngoài năm cách vẽ của userViz (lưới ATT&CK lấy số theo
// quyền riêng của bàn độ phủ) và biến "required" (chỉ trang hồ sơ dùng). Lỗi nói được ô hay biến nào (*PanelError,
// *VarError). Tệp còn phải là UTF-8 không có byte 0, vì cột text của PostgreSQL không nhận hai thứ đó.
func ParseUser(data []byte) (Page, error) {
	if !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return Page{}, errors.New("the file must be UTF-8 text without NUL bytes")
	}
	p, err := Parse(data)
	if err != nil {
		return Page{}, err
	}
	for i, v := range p.Vars {
		if v.Required {
			return Page{}, &VarError{Index: i, Err: fmt.Errorf("variable %q: only the profile pages may use required", v.Name)}
		}
	}
	for i, panel := range p.Panels {
		if !userViz(panel.Viz) {
			return Page{}, &PanelError{Index: i, Field: "viz", Err: fmt.Errorf("viz %q is only for the pages that ship with siem-go", panel.Viz)}
		}
	}
	return p, nil
}

// Describe là phép kiểm mà mọi đường ghi vào kho phải qua: ParseUser, rồi trả ba thứ kho cất cạnh tệp: khoá "id",
// "name" và Summary dạng JSON. app và siemctl bọc nó thành content.PageCheck (gói này không import content). Lỗi là lỗi
// của ParseUser. Dùng đồng thời được.
func Describe(source []byte) (fileID, name string, summary []byte, err error) {
	p, err := ParseUser(source)
	if err != nil {
		return "", "", nil, err
	}
	if summary, err = json.Marshal(SummaryOf(p)); err != nil {
		return "", "", nil, fmt.Errorf("summarise the page: %w", err)
	}
	return p.FileID, p.Name, summary, nil
}

// Draft là một trang như form sửa trên web thấy nó: chữ của từng ô, chưa kiểm. Cỡ là chữ chứ không là số, để thứ người
// dùng gõ sai còn nguyên khi form được dựng lại kèm câu báo lỗi.
type Draft struct {
	Name, Refresh string
	Vars          []DraftVar
	Panels        []DraftPanel
}

// DraftVar là một biến của form.
type DraftVar struct{ Name, Label, Field string }

// DraftPanel là một ô của form.
type DraftPanel struct{ Title, Viz, Query, Of, Width, Height string }

// draftOf đổi một tệp đã đọc thành Draft cho form. Số 0 (tệp không khai cỡ) thành ô trống.
func draftOf(f pageFile) Draft {
	d := Draft{Name: f.Name, Refresh: f.Refresh}
	for _, v := range f.Vars {
		d.Vars = append(d.Vars, DraftVar{Name: v.Name, Label: v.Label, Field: v.Field})
	}
	for _, p := range f.Panels {
		d.Panels = append(d.Panels, DraftPanel{
			Title: p.Title, Viz: p.Viz, Query: p.Query, Of: p.Of, Width: sizeText(p.Size.W), Height: sizeText(p.Size.H),
		})
	}
	return d
}

// sizeText viết một cỡ ô ra chữ, rỗng khi chưa khai.
func sizeText(n int) string {
	if n == 0 {
		return ""
	}
	return strconv.Itoa(n)
}

// cleanText bỏ khoảng trắng hai đầu và đổi "\r\n" (trình duyệt gửi vậy) thành "\n", để một tệp lưu từ form không mang
// ký tự người viết không thấy.
func cleanText(s string) string { return strings.TrimSpace(strings.ReplaceAll(s, "\r\n", "\n")) }

// file dựng tệp của d: id, author và license là của người gọi vì form không có ô cho chúng. Chữ không phải UTF-8 bị từ
// chối ở đây, vì yaml.Marshal sẽ lặng lẽ viết nó thành !!binary và trang lưu được mang chữ người dùng không đọc được.
func (d Draft) file(id, author, license string) (pageFile, error) {
	f := pageFile{ID: id, Name: cleanText(d.Name), Author: author, License: license, Refresh: cleanText(d.Refresh)}
	texts := []string{d.Name, d.Refresh}
	for _, v := range d.Vars {
		texts = append(texts, v.Name, v.Label, v.Field)
		f.Vars = append(f.Vars, varFile{Name: cleanText(v.Name), Label: cleanText(v.Label), Field: cleanText(v.Field)})
	}
	for _, p := range d.Panels {
		texts = append(texts, p.Title, p.Viz, p.Query, p.Of)
		// Chữ không phải số thành 0, và Parse nói đúng câu "size needs…" cho nó.
		w, _ := strconv.Atoi(cleanText(p.Width))
		h, _ := strconv.Atoi(cleanText(p.Height))
		f.Panels = append(f.Panels, panelFile{
			Title: cleanText(p.Title), Viz: cleanText(p.Viz), Query: cleanText(p.Query), Of: cleanText(p.Of), Size: sizeFile{W: w, H: h},
		})
	}
	for _, s := range texts {
		if !utf8.ValidString(s) {
			return pageFile{}, errors.New("the form text must be UTF-8")
		}
	}
	return f, nil
}

// encodePage viết f thành YAML với thụt lề hai dấu cách, như tệp đi kèm. Câu nhiều dòng ra khối "|-".
func encodePage(f pageFile) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(f); err != nil {
		return nil, fmt.Errorf("write the page file: %w", err)
	}
	if err := enc.Close(); err != nil {
		return nil, fmt.Errorf("write the page file: %w", err)
	}
	return buf.Bytes(), nil
}
