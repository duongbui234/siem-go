package dashboard

// Quyền và việc trên trang người dùng (LLD 14 mục 3.9, 3.10; ADR-0063). Đây là chỗ duy nhất quyết ai làm được gì với
// một trang, cho cả web lẫn REST. Một trang là câu truy vấn do một người viết chạy bằng quyền người khác (T-90), nên
// luật là: trang riêng của người khác trông như không tồn tại, và ô của mọi trang vẫn là câu tìm thường theo quyền người
// xem.

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/query"
)

// Tên các việc trên trang trong kiểm toán.
const (
	ActionCreate = "dashboard.create"
	ActionUpdate = "dashboard.update"
	ActionDelete = "dashboard.delete"
	// ActionShare và ActionUnshare là hai việc đổi người xem được một trang, nên có tên riêng để lọc nhật ký.
	ActionShare   = "dashboard.share"
	ActionUnshare = "dashboard.unshare"
)

// copySuffix nối vào tên của bản chép để nó khác bản gốc trong danh sách.
const copySuffix = " (bản chép)"

var (
	// ErrNotOwner là việc chỉ chủ trang (hay, với xoá, người quản trị) được làm.
	ErrNotOwner = errors.New("only the owner of the page may do this")
	// ErrStale là trang đã được sửa hay xoá ở chỗ khác kể từ lúc người này mở nó: không ghi đè.
	ErrStale = errors.New("the page was changed since it was opened")
	// ErrOwnerless là bỏ chia sẻ một trang không chủ: không ai còn mở được nó, nên chỉ xoá được.
	ErrOwnerless = errors.New("a page without an owner is always shared; delete it instead")
	// ErrNotCopyable là trang dùng thứ trang người dùng không được có (lưới ATT&CK, biến bắt buộc).
	ErrNotCopyable = errors.New("this page uses features that only the pages shipped with siem-go may use")
)

// InvalidError là một trang bị từ chối vì nội dung; Err mang *PanelError hay *VarError khi lỗi ở một ô hay một biến.
type InvalidError struct{ Err error }

// Error trả lý do.
func (e *InvalidError) Error() string { return e.Err.Error() }

// Unwrap trả lý do, cho errors.As.
func (e *InvalidError) Unwrap() error { return e.Err }

// LimitError là đã đủ số trang cho phép. PerOwner: trần của một người; không thì trần của cả bản cài. Kho đếm và trả.
type LimitError struct {
	Max      int
	PerOwner bool
}

// Error nói trần nào.
func (e *LimitError) Error() string {
	if e.PerOwner {
		return fmt.Sprintf("you already have %d pages; delete one first", e.Max)
	}
	return fmt.Sprintf("this installation already has %d pages; delete one first", e.Max)
}

// Summary là phần của một trang mà danh sách cần: số ô và các biến. Kho cất nó cạnh tệp, nên liệt kê trang không phải
// đọc và giải mã tệp nào.
type Summary struct {
	Panels int          `json:"panels"`
	Vars   []SummaryVar `json:"vars,omitempty"`
}

// SummaryVar là một biến trong Summary.
type SummaryVar struct {
	Name  string `json:"name"`
	Label string `json:"label"`
	Field string `json:"field"`
}

// SummaryOf tóm tắt một trang đã đọc.
func SummaryOf(p Page) Summary {
	out := Summary{Panels: len(p.Panels)}
	for _, v := range p.Vars {
		out.Vars = append(out.Vars, SummaryVar{Name: v.Name, Label: v.Label, Field: v.Field.String()})
	}
	return out
}

// vars đổi biến của tóm tắt về Var; trường mà bản này không biết thì bỏ biến đó, như cách đọc trang đã lưu.
func (s Summary) vars() []Var {
	var out []Var
	for _, v := range s.Vars {
		if field, ok := query.FieldByName(v.Field); ok {
			out = append(out, Var{Name: v.Name, Label: v.Label, Field: field})
		}
	}
	return out
}

// Stored là một dòng của siem.dashboards như dịch vụ cần.
type Stored struct {
	Key       string
	OwnerID   uuid.UUID // zero: trang không chủ, do siemctl content import tạo
	Owner     string    // tên đăng nhập của chủ, rỗng khi không chủ
	Shared    bool
	Revision  int
	Name      string
	Source    string  // tệp YAML; rỗng ở UserPages.List
	Summary   Summary // rỗng ở trang riêng của người khác trong UserPages.List
	UpdatedAt time.Time
}

// Note dựng dòng kiểm toán từ trang sau khi đổi (xoá thì trang vừa bị xoá), để kho ghi nó trong CÙNG giao dịch với thay
// đổi: không ghi được dòng kiểm toán thì không đổi gì.
type Note func(Stored) audit.Entry

// UserPages là kho trang người dùng; app cài nó trên content.DashboardStore và kiểm toán. Dùng được đồng thời. Lỗi
// người dùng gây ra là ErrNoPage, ErrStale hay *LimitError; mọi thứ khác là lỗi kho.
type UserPages interface {
	// List trả trang chia sẻ và trang của viewer, kèm Summary; khi all thì thêm cả trang riêng của người khác, chỉ có tên,
	// để nội dung của chúng không rời PostgreSQL. Không trang nào kèm tệp.
	List(ctx context.Context, viewer uuid.UUID, all bool) ([]Stored, error)
	// Get trả một trang, kể cả trang riêng của người khác: người gọi phải xét quyền. Lỗi ErrNoPage.
	Get(ctx context.Context, key string) (Stored, error)
	// Add thêm trang p (Key, OwnerID, Shared, Source). Lỗi *LimitError.
	Add(ctx context.Context, p Stored, note Note) error
	// Update đổi tệp của trang p.Key khi chủ còn là p.OwnerID và bản còn là p.Revision. Lỗi ErrStale, ErrNoPage.
	Update(ctx context.Context, p Stored, note Note) error
	// SetShared bật hay tắt chia sẻ mà không đổi nội dung. Trang đã đúng vậy thì không ghi gì, kể cả dòng kiểm toán, và
	// trả nil. Lỗi ErrNoPage.
	SetShared(ctx context.Context, key string, shared bool, note Note) error
	// Delete xoá trang. Lỗi ErrNoPage.
	Delete(ctx context.Context, key string, note Note) error
}

// Access nói người xem làm được gì với một trang, để web hiện đúng nút. Không phải phép bảo vệ: mỗi việc tự xét lại.
type Access struct {
	Builtin   bool // đi kèm siem-go: chỉ xem, chép, xuất
	Shared    bool
	Mine      bool
	Owner     string    // tên chủ; rỗng khi đi kèm hay không chủ
	UpdatedAt time.Time // lần sửa gần nhất; zero khi đi kèm

	CanEdit, CanDelete, CanCopy, CanExport bool
	// CanShare: chủ của một trang đang riêng. CanUnshare: chủ hay người có users.write, trên một trang đang chia sẻ có chủ.
	CanShare, CanUnshare bool
}

// Listed là một dòng của danh sách trang.
type Listed struct {
	ID, Name string
	Builtin  bool
	Owner    string
	Shared   bool
	Mine     bool
	// Openable false là trang riêng của người khác mà người có users.write thấy tên để xoá; Vars và Panels của nó trống.
	Openable  bool
	CanDelete bool
	Vars      []Var
	Panels    int
}

// Editing là những gì form sửa cần.
type Editing struct {
	Draft    Draft
	Revision int
}

// File là tệp của một trang để xuất: ID là khoá "id" trong tệp, dùng làm tên tệp.
type File struct {
	ID   string
	Data []byte
}

// owns cho biết by là chủ của st. Trang không chủ không là của ai, kể cả người chưa biết là ai.
func owns(by auth.Principal, st Stored) bool {
	return st.OwnerID != uuid.Nil && st.OwnerID == by.UserID
}

// visible cho biết by được mở st không: trang chia sẻ, hay trang của chính mình. users.write không mở được trang riêng
// của người khác (ADR-0063).
func visible(by auth.Principal, st Stored) bool { return st.Shared || owns(by, st) }

// accessOf tính quyền của by trên trang người dùng st mà by đã được mở (visible).
func accessOf(by auth.Principal, st Stored, page Page) Access {
	mine, admin := owns(by, st), by.Allows(auth.UsersWrite)
	return Access{
		Shared: st.Shared, Mine: mine, Owner: st.Owner, UpdatedAt: st.UpdatedAt,
		CanEdit: mine, CanDelete: mine || admin, CanCopy: copyable(page), CanExport: true,
		CanShare: mine && !st.Shared, CanUnshare: st.Shared && st.OwnerID != uuid.Nil && (mine || admin),
	}
}

// builtinAccess là quyền trên một trang đi kèm: xem, chép, xuất, không sửa.
func builtinAccess(page Page) Access {
	return Access{Builtin: true, CanCopy: copyable(page), CanExport: true}
}

// copyable cho biết trang chép được thành trang người dùng: chỉ cách vẽ của userViz, không biến bắt buộc.
func copyable(p Page) bool {
	return !slices.ContainsFunc(p.Vars, func(v Var) bool { return v.Required }) &&
		!slices.ContainsFunc(p.Panels, func(s PanelSpec) bool { return !userViz(s.Viz) })
}

// storedPage đọc trang đã lưu theo kiểu khoan dung (build lenient): ô hỏng mang Broken. Tệp không đọc được thành YAML
// (không xảy ra với trang do siem-go ghi) thành một trang một ô hỏng, để nó vẫn mở ra và xoá được.
func storedPage(st Stored) Page {
	file, err := decode([]byte(st.Source), false)
	var p Page
	if err == nil {
		p, err = build(file, true, false)
	}
	if err != nil {
		p = Page{Panels: []PanelSpec{{Title: st.Name, Viz: VizTable, Width: gridWidth, Height: 2, Broken: err.Error()}}}
	}
	p.ID, p.Name, p.Source = st.Key, st.Name, st.Source
	return p
}

// List trả trang đi kèm (xếp theo mã) rồi trang người dùng mà by thấy (xếp theo tên rồi mã). Người có users.write thấy
// thêm tên trang riêng của người khác. Lỗi: ErrForbidden, hay lỗi kho.
func (s *Service) List(ctx context.Context, by auth.Principal) ([]Listed, error) {
	if !by.Allows(auth.EventsSearch) {
		return nil, ErrForbidden
	}
	var out []Listed
	for _, p := range s.builtins() {
		out = append(out, Listed{ID: p.ID, Name: p.Name, Builtin: true, Openable: true, Vars: p.Vars, Panels: len(p.Panels)})
	}
	if s.cfg.Users == nil {
		return out, nil
	}
	pages, err := s.cfg.Users.List(ctx, by.UserID, by.Allows(auth.UsersWrite))
	if err != nil {
		return nil, fmt.Errorf("list the user pages: %w", err)
	}
	slices.SortFunc(pages, func(a, b Stored) int { return cmp.Or(strings.Compare(a.Name, b.Name), strings.Compare(a.Key, b.Key)) })
	for _, st := range pages {
		row := Listed{
			ID: st.Key, Name: st.Name, Owner: st.Owner, Shared: st.Shared, Mine: owns(by, st),
			Openable: visible(by, st), CanDelete: owns(by, st) || by.Allows(auth.UsersWrite),
		}
		if row.Openable {
			row.Panels, row.Vars = st.Summary.Panels, st.Summary.vars()
		}
		out = append(out, row)
	}
	return out, nil
}

// builtins trả trang đi kèm, sắp theo mã.
func (s *Service) builtins() []Page {
	out := make([]Page, 0, len(s.pages))
	for _, p := range s.pages {
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b Page) int { return strings.Compare(a.ID, b.ID) })
	return out
}

// open trả trang id mà by được mở, cùng dòng trong kho khi nó là trang người dùng (nil khi đi kèm). Lỗi: ErrForbidden,
// ErrNoPage (cả trang riêng của người khác, để không lộ việc nó tồn tại), hay lỗi kho.
func (s *Service) open(ctx context.Context, by auth.Principal, id string) (Page, *Stored, error) {
	if !by.Allows(auth.EventsSearch) {
		return Page{}, nil, ErrForbidden
	}
	if p, ok := s.pages[id]; ok {
		return p, nil, nil
	}
	if s.cfg.Users == nil || !IsKey(id) {
		return Page{}, nil, ErrNoPage
	}
	st, err := s.cfg.Users.Get(ctx, id)
	if err != nil {
		return Page{}, nil, err
	}
	if !visible(by, st) {
		return Page{}, nil, ErrNoPage
	}
	return storedPage(st), &st, nil
}

// Source trả tệp của trang id để xuất hay đọc qua REST. Trang đi kèm trả nguyên tệp trong binary.
func (s *Service) Source(ctx context.Context, by auth.Principal, id string) (File, error) {
	page, _, err := s.open(ctx, by, id)
	if err != nil {
		return File{}, err
	}
	name := page.FileID
	// Tên tệp đi vào header Content-Disposition: chỉ mã đúng dạng, không thì dùng mã trang (cũng đúng dạng).
	if !pageID.MatchString(name) {
		name = page.ID
	}
	return File{ID: name, Data: []byte(page.Source)}, nil
}

// Editing trả trang id dạng form cho chủ của nó, cùng số bản để Update phát hiện ai đó sửa trước. Trang của người khác
// (kể cả chia sẻ) là ErrNotOwner: chỉ chủ sửa nội dung.
func (s *Service) Editing(ctx context.Context, by auth.Principal, id string) (Editing, error) {
	st, err := s.owned(ctx, by, id)
	if err != nil {
		return Editing{}, err
	}
	file, err := decode([]byte(st.Source), false)
	if err != nil {
		return Editing{}, &InvalidError{Err: err}
	}
	return Editing{Draft: draftOf(file), Revision: st.Revision}, nil
}

// owned trả dòng kho của trang id khi by là chủ. Lỗi: ErrForbidden, ErrNoPage, ErrNotOwner, hay lỗi kho.
func (s *Service) owned(ctx context.Context, by auth.Principal, id string) (Stored, error) {
	_, st, err := s.open(ctx, by, id)
	switch {
	case err != nil:
		return Stored{}, err
	case st == nil || !owns(by, *st):
		return Stored{}, ErrNotOwner
	}
	return *st, nil
}

// writable cho biết by được tạo trang không: cần events.search, một người thật (UserID) và một kho.
func (s *Service) writable(by auth.Principal) error {
	if !by.Allows(auth.EventsSearch) || by.UserID == uuid.Nil || s.cfg.Users == nil {
		return ErrForbidden
	}
	return nil
}

// Create lưu d thành một trang mới, riêng, của by, rồi trả mã trang. Lỗi: ErrForbidden, *InvalidError, *LimitError, hay
// lỗi kho.
func (s *Service) Create(ctx context.Context, by auth.Principal, d Draft, from Origin) (string, error) {
	if err := s.writable(by); err != nil {
		return "", err
	}
	key := NewKey()
	file, err := d.file(key, "", "")
	if err != nil {
		return "", &InvalidError{Err: err}
	}
	source, err := checkFile(file)
	if err != nil {
		return "", err
	}
	err = s.cfg.Users.Add(ctx, Stored{Key: key, OwnerID: by.UserID, Source: source}, note(by, ActionCreate, from, nil))
	if err != nil {
		return "", err
	}
	return key, nil
}

// checkFile viết file thành YAML rồi kiểm đúng như một tệp người dùng, nên thứ được ghi là thứ sẽ đọc lại được.
func checkFile(file pageFile) (string, error) {
	source, err := encodePage(file)
	if err != nil {
		return "", &InvalidError{Err: err}
	}
	if _, err := ParseUser(source); err != nil {
		return "", &InvalidError{Err: err}
	}
	return string(source), nil
}

// Update lưu d đè trang id của by, khi trang còn ở bản revision mà người này đã mở. "id", author và license của tệp cũ
// được giữ: form không có ô cho chúng. Lỗi: ErrForbidden, ErrNoPage, ErrNotOwner, ErrStale, *InvalidError, hay lỗi kho.
func (s *Service) Update(ctx context.Context, by auth.Principal, id string, revision int, d Draft, from Origin) error {
	if err := s.writable(by); err != nil {
		return err
	}
	st, err := s.owned(ctx, by, id)
	if err != nil {
		return s.refused(ctx, by, ActionUpdate, id, from, err)
	}
	old, err := decode([]byte(st.Source), false)
	if err != nil {
		old = pageFile{ID: st.Key}
	}
	file, err := d.file(old.ID, old.Author, old.License)
	if err != nil {
		return &InvalidError{Err: err}
	}
	source, err := checkFile(file)
	if err != nil {
		return err
	}
	return s.cfg.Users.Update(ctx, Stored{Key: st.Key, OwnerID: by.UserID, Revision: revision, Source: source},
		note(by, ActionUpdate, from, nil))
}

// Copy chép trang id (đi kèm, chia sẻ, hay của mình) thành một trang riêng mới của by, tên thêm " (bản chép)". Chú thích
// YAML của tệp gốc mất (ADR-0063). Lỗi: ErrForbidden, ErrNoPage, ErrNotCopyable, *InvalidError (ô của trang gốc không
// còn biên dịch được), *LimitError, hay lỗi kho.
func (s *Service) Copy(ctx context.Context, by auth.Principal, id string, from Origin) (string, error) {
	if err := s.writable(by); err != nil {
		return "", err
	}
	page, _, err := s.open(ctx, by, id)
	if err != nil {
		return "", err
	}
	if !copyable(page) {
		return "", ErrNotCopyable
	}
	file, err := decode([]byte(page.Source), false)
	if err != nil {
		return "", &InvalidError{Err: err}
	}
	key := NewKey()
	file.ID = key
	file.Name = withSuffix(page.Name)
	source, err := checkFile(file)
	if err != nil {
		return "", err
	}
	err = s.cfg.Users.Add(ctx, Stored{Key: key, OwnerID: by.UserID, Source: source},
		note(by, ActionCreate, from, map[string]string{"copied_from": id}))
	if err != nil {
		return "", err
	}
	return key, nil
}

// withSuffix nối copySuffix vào name, cắt name ở ranh giới ký tự để cả chuỗi còn trong trần tên trang.
func withSuffix(name string) string {
	room := maxName - len(copySuffix)
	for len(name) > room {
		_, size := utf8.DecodeLastRuneInString(name)
		name = name[:len(name)-size]
	}
	return strings.TrimSpace(name) + copySuffix
}

// SetShared bật (shared) hay tắt việc chia sẻ trang id. Chia sẻ là cho mọi người có events.search; số trên trang vẫn
// tính theo quyền của người xem (T-90). Chỉ chủ bật được; chủ hay người có users.write tắt được. Trả visible: by còn mở
// được trang sau việc này không, để web biết đưa họ đi đâu. Trang đã đúng vậy thì không làm gì. Lỗi: ErrForbidden,
// ErrNoPage (cả trang riêng của người khác với người thường), ErrNotOwner, ErrOwnerless, hay lỗi kho.
func (s *Service) SetShared(ctx context.Context, by auth.Principal, id string, shared bool, from Origin) (bool, error) {
	if err := s.writable(by); err != nil {
		return false, err
	}
	st, err := s.stored(ctx, id)
	if err != nil {
		return false, err
	}
	action := ActionUnshare
	if shared {
		action = ActionShare
	}
	mine, admin := owns(by, st), by.Allows(auth.UsersWrite)
	switch {
	case mine:
	case !admin && !st.Shared:
		return false, ErrNoPage
	case !admin || shared:
		return false, s.refused(ctx, by, action, id, from, ErrNotOwner)
	}
	if !shared && st.OwnerID == uuid.Nil {
		return false, ErrOwnerless
	}
	visibleAfter := mine || shared
	if st.Shared == shared {
		return visibleAfter, nil
	}
	if err := s.cfg.Users.SetShared(ctx, id, shared, note(by, action, from, nil)); err != nil {
		return false, err
	}
	return visibleAfter, nil
}

// Import tạo một trang riêng mới của by từ tệp data và trả mã của nó. Luôn là trang mới, dù "id" trong tệp trùng trang
// nào: tệp của người khác không đè được gì. Chữ của tệp được giữ nguyên (cả chú thích YAML), nên xuất lại ra đúng tệp đã
// nhập. Lỗi: ErrForbidden, *InvalidError, *LimitError, hay lỗi kho.
func (s *Service) Import(ctx context.Context, by auth.Principal, data []byte, from Origin) (string, error) {
	if err := s.writable(by); err != nil {
		return "", err
	}
	page, err := ParseUser(data)
	if err != nil {
		return "", &InvalidError{Err: err}
	}
	key := NewKey()
	err = s.cfg.Users.Add(ctx, Stored{Key: key, OwnerID: by.UserID, Source: string(data)},
		note(by, ActionCreate, from, map[string]string{"imported": page.FileID}))
	if err != nil {
		return "", err
	}
	return key, nil
}

// Delete xoá trang id: chủ của nó, hay người có users.write (kể cả trang riêng mà họ không mở được). Người khác thấy
// trang chia sẻ thì ErrNotOwner, còn trang riêng của người khác trông như không tồn tại. Trang đi kèm không xoá được.
func (s *Service) Delete(ctx context.Context, by auth.Principal, id string, from Origin) error {
	if err := s.writable(by); err != nil {
		return err
	}
	st, err := s.stored(ctx, id)
	if err != nil {
		return s.refused(ctx, by, ActionDelete, id, from, err)
	}
	switch admin := by.Allows(auth.UsersWrite); {
	case !admin && !visible(by, st):
		return ErrNoPage
	case !admin && !owns(by, st):
		return s.refused(ctx, by, ActionDelete, id, from, ErrNotOwner)
	}
	return s.cfg.Users.Delete(ctx, id, note(by, ActionDelete, from, nil))
}

// refused trả err, và khi err là ErrNotOwner thì ghi trước một dòng "bị từ chối": người này qua được quyền của đường
// nhưng việc action đòi là chủ trang, như kho luật ghi khi một việc đòi hơn quyền của đường (T-90). ErrNoPage không ghi:
// với người đó trang không tồn tại.
func (s *Service) refused(ctx context.Context, by auth.Principal, action, id string, from Origin, err error) error {
	if errors.Is(err, ErrNotOwner) {
		s.cfg.Denials.Denied(ctx, by.Actor, audit.Entry{
			Actor: by.Actor, Action: action, Object: id, ClientIP: from.ClientIP, RequestID: from.RequestID,
		})
	}
	return err
}

// stored trả dòng kho của trang id mà chưa xét quyền. Trang đi kèm là ErrNotOwner: nó không có chủ nào sửa được.
func (s *Service) stored(ctx context.Context, id string) (Stored, error) {
	if _, builtin := s.pages[id]; builtin {
		return Stored{}, ErrNotOwner
	}
	if !IsKey(id) {
		return Stored{}, ErrNoPage
	}
	return s.cfg.Users.Get(ctx, id)
}

// changeDetail là chi tiết kiểm toán của một thay đổi trang: đủ để biết ai đổi trang nào thành câu gì. Câu quá dài cho
// một dòng kiểm toán thì thay bằng băm (maxAuditDetail).
type changeDetail struct {
	Name    string            `json:"name"`
	Owner   string            `json:"owner,omitempty"`
	Shared  bool              `json:"shared"`
	SHA256  string            `json:"sha256"`
	Queries []string          `json:"queries,omitempty"`
	Hashes  []string          `json:"queries_sha256,omitempty"`
	More    map[string]string `json:"more,omitempty"`
}

// note trả Note ghi việc action của by. more là chi tiết riêng của việc đó.
func note(by auth.Principal, action string, from Origin, more map[string]string) Note {
	return func(p Stored) audit.Entry {
		return ChangeEntry(by.Actor, action, from, p, more)
	}
}

// ChangeEntry dựng dòng kiểm toán của một thay đổi trang từ dòng kho p. Exported cho siemctl content import, để tệp đi
// qua dòng lệnh để lại cùng một chi tiết như trang đi qua web.
func ChangeEntry(actor, action string, from Origin, p Stored, more map[string]string) audit.Entry {
	sum := sha256.Sum256([]byte(p.Source))
	detail := changeDetail{Name: p.Name, Owner: p.Owner, Shared: p.Shared, SHA256: hex.EncodeToString(sum[:]), More: more}
	if f, err := decode([]byte(p.Source), false); err == nil {
		for _, panel := range f.Panels {
			detail.Queries = append(detail.Queries, strings.TrimSpace(panel.Query))
		}
	}
	if raw, err := json.Marshal(detail); err != nil || len(raw) > maxAuditDetail {
		detail.Queries, detail.Hashes = nil, hashes(detail.Queries)
	}
	return audit.Entry{
		Actor: actor, Action: action, Object: p.Key, Result: audit.OK, ClientIP: from.ClientIP, RequestID: from.RequestID,
		Detail: detail,
	}
}
