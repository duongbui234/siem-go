package api

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/duongbui234/siem-go/internal/auth"
)

// Bảng đường và một chỗ kiểm quyền (LLD 07 mục 3.2). Mux chỉ bị chạm trong Mount, nên không có Route thì không có
// đường, và đã có Route thì đã ghi nó cần quyền gì. TestRoutes_OnlyMountTouchesMux giữ điều này.

// Route là một đường của cổng api: REST ở đây, trang web do gói web khai cùng kiểu.
type Route struct {
	Pattern string          // "POST /v1/alerts/{id}/close"; bắt buộc có phương thức
	Perm    auth.Permission // một quyền, auth.SignedIn hay auth.Public
	Action  string          // tên trong kiểm toán; đường khác GET mà để rỗng thì Mount từ chối
	Handler func(http.ResponseWriter, *http.Request, auth.Principal)
}

// Gate là cách Mount hỏi ai đang gọi và trả lời khi họ không được vào. Mọi trường bắt buộc.
type Gate struct {
	// Identify trả người đứng sau r. Principal zero và lỗi nil là chưa đăng nhập; lỗi khác nil là không hỏi được.
	Identify func(r *http.Request) (auth.Principal, error)
	// Refuse trả lời thay cho handler: err khác nil là không hỏi được là ai, who chưa biết là chưa đăng nhập, còn lại
	// là thiếu quyền.
	Refuse func(w http.ResponseWriter, r *http.Request, who auth.Principal, err error)
	// NotFound trả lời đường không có; MethodNotAllowed trả lời đường có mà sai phương thức, allow là các phương thức
	// đúng. Cả hai chỉ chạy cho người đã đăng nhập, nên người lạ không dò được đường nào có thật.
	NotFound         func(w http.ResponseWriter, r *http.Request)
	MethodNotAllowed func(w http.ResponseWriter, r *http.Request, allow string)
}

// Mount đăng ký routes lên một mux mới và trả nó. Mỗi đường được bọc: hỏi Identify, kiểm Perm, rồi mới gọi Handler.
// Mỗi đường còn có một mẫu không kèm phương thức để phương thức lạ ra 405, và mẫu "/" bắt mọi đường còn lại; ServeMux
// chọn mẫu cụ thể nhất, nên mẫu có phương thức thắng.
//
// Lỗi khi bảng viết sai: mẫu không có phương thức, Perm trống hay lạ, đường đổi trạng thái không có Action, thiếu
// Handler, hay hai đường trùng mẫu. Tiến trình không khởi động thay vì mở một đường không ai kiểm.
func Mount(routes []Route, gate Gate) (*http.ServeMux, error) {
	if gate.Identify == nil || gate.Refuse == nil || gate.NotFound == nil || gate.MethodNotAllowed == nil {
		return nil, errors.New("mount: every field of the gate is required")
	}
	var (
		errs    []error
		paths   []string                // theo thứ tự khai, để mux dựng giống nhau mỗi lần
		methods = map[string][]string{} // đường → phương thức đã khai
	)
	for _, r := range routes {
		method, path, ok := strings.Cut(r.Pattern, " ")
		switch {
		case !ok || method == "" || method != strings.ToUpper(method) || !strings.HasPrefix(path, "/"):
			errs = append(errs, fmt.Errorf("route %q: want \"METHOD /path\"", r.Pattern))
			continue
		case !auth.ValidPermission(r.Perm):
			errs = append(errs, fmt.Errorf("route %q: unknown or empty permission %q", r.Pattern, r.Perm))
		case method != http.MethodGet && r.Action == "":
			errs = append(errs, fmt.Errorf("route %q: a route that changes state needs an Action for the audit log", r.Pattern))
		case r.Handler == nil:
			errs = append(errs, fmt.Errorf("route %q: no handler", r.Pattern))
		}
		if slices.Contains(methods[path], method) {
			errs = append(errs, fmt.Errorf("route %q: declared twice", r.Pattern))
			continue
		}
		if len(methods[path]) == 0 {
			paths = append(paths, path)
		}
		methods[path] = append(methods[path], method)
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}

	mux := http.NewServeMux()
	for _, r := range routes {
		mux.Handle(r.Pattern, guard(gate, r.Pattern, r.Perm, r.Handler))
	}
	for _, path := range paths {
		if path == "/" {
			continue // "/" là mẫu bắt mọi đường bên dưới; ServeMux không nhận nó hai lần
		}
		var allow []string
		for _, m := range methods[path] {
			allow = append(allow, m)
			if m == http.MethodGet {
				allow = append(allow, http.MethodHead) // ServeMux phục vụ HEAD bằng mẫu GET
			}
		}
		text := strings.Join(allow, ", ")
		mux.Handle(path, guard(gate, path, auth.SignedIn, func(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
			gate.MethodNotAllowed(w, r, text)
		}))
	}
	mux.Handle("/", guard(gate, "/", auth.SignedIn, func(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
		gate.NotFound(w, r)
	}))
	return mux, nil
}

// guard bọc handler bằng phần kiểm quyền. route là mẫu đã khớp, ghi lại cho log và số đo: giá trị của nhãn route chỉ
// đến từ đây, không từ chữ của người gọi. Đường Public không hỏi là ai: trang đăng nhập và tệp tĩnh phải hiện được
// cả khi PostgreSQL chết, và không tốn một câu truy vấn mỗi lần tải.
func guard(gate Gate, route string, perm auth.Permission, handler func(http.ResponseWriter, *http.Request, auth.Principal)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		res, _ := w.(*response)
		if res != nil {
			res.route = route
		}
		var (
			who auth.Principal
			err error
		)
		if perm != auth.Public {
			who, err = gate.Identify(r)
		}
		if res != nil {
			res.actor = who.Actor
		}
		if err != nil || !who.Allows(perm) {
			gate.Refuse(w, r, who, err)
			return
		}
		handler(w, r, who)
	})
}
