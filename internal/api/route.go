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
	// Passive: trang tự hỏi lại theo đồng hồ, không phải người đang dùng. Phiên không được kéo dài vì nó, nên một màn
	// hình bỏ quên vẫn hết hạn (LLD 07 mục 3.4). Chỉ cho đường GET.
	Passive bool
	// Setup: đường người chưa dựng xong tài khoản cũng mở được: còn giữ mật khẩu đầu tiên do người khác đặt, hay vai trò
	// đòi mã hai lớp mà chưa đăng ký. Mặc định là không, nên đường thêm sau bị chặn mà không ai phải nhớ; chỉ "/me",
	// đổi mật khẩu, đăng ký mã và đăng xuất bật nó (LLD 09 mục 3.10, LLD 10 mục 3.1).
	Setup   bool
	Handler func(http.ResponseWriter, *http.Request, auth.Principal)
}

// Gate là cách Mount hỏi ai đang gọi và trả lời khi họ không được vào. Mọi trường bắt buộc, trừ IdentifyPassive khi
// bảng không có đường Passive nào.
type Gate struct {
	// Identify trả người đứng sau r. Principal zero và lỗi nil là chưa đăng nhập; lỗi khác nil là không hỏi được.
	Identify func(r *http.Request) (auth.Principal, error)
	// IdentifyPassive như Identify nhưng không tính là người đang dùng. Một hàm riêng chứ không một tham số bool, để
	// người viết Gate không thể lỡ quên nó mà vẫn chạy.
	IdentifyPassive func(r *http.Request) (auth.Principal, error)
	// Refuse trả lời thay cho handler: err khác nil là không hỏi được là ai, who chưa biết là chưa đăng nhập, còn lại
	// là thiếu quyền.
	Refuse func(w http.ResponseWriter, r *http.Request, who auth.Principal, err error)
	// Denied được gọi trước Refuse khi người đã đăng nhập thiếu quyền của route, để chuyện đó có dấu trong kiểm toán.
	Denied func(w http.ResponseWriter, r *http.Request, who auth.Principal, route Route)
	// NotFound trả lời đường không có; MethodNotAllowed trả lời đường có mà sai phương thức, allow là các phương thức
	// đúng. Cả hai chỉ chạy cho người đã đăng nhập, nên người lạ không dò được đường nào có thật.
	NotFound         func(w http.ResponseWriter, r *http.Request)
	MethodNotAllowed func(w http.ResponseWriter, r *http.Request, allow string)
}

// Mount đăng ký routes lên một mux mới và trả nó. Mỗi đường được bọc: hỏi Identify, kiểm Perm, rồi mới gọi Handler.
// Đây là chỗ duy nhất kiểm quyền, nên cũng là chỗ duy nhất biết ai bị từ chối việc gì. Người còn phải đổi mật khẩu đầu
// tiên hay đăng ký mã hai lớp bị chặn ở mọi đường không khai Setup, kể cả đường chỉ cần đăng nhập.
// Mỗi đường còn có một mẫu không kèm phương thức để phương thức lạ ra 405, và mẫu "/" bắt mọi đường còn lại.
//
// Hai mẫu đó nằm ở một mux riêng (fallback), mux chính chỉ hỏi tới khi không mẫu có phương thức nào khớp. Chung một
// mux thì "/alerts/rows" (mọi phương thức) và "GET /alerts/{id}" không xếp được cái nào cụ thể hơn, và ServeMux dừng
// tiến trình.
//
// Lỗi khi bảng viết sai: mẫu không có phương thức, Perm trống hay lạ, đường đổi trạng thái không có Action, thiếu
// Handler, hay hai đường trùng mẫu. Tiến trình không khởi động thay vì mở một đường không ai kiểm.
func Mount(routes []Route, gate Gate) (*http.ServeMux, error) {
	if gate.Identify == nil || gate.Refuse == nil || gate.Denied == nil || gate.NotFound == nil || gate.MethodNotAllowed == nil {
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
		case r.Passive && method != http.MethodGet:
			errs = append(errs, fmt.Errorf("route %q: only a GET route can be Passive", r.Pattern))
		case r.Passive && gate.IdentifyPassive == nil:
			errs = append(errs, fmt.Errorf("route %q: a Passive route needs Gate.IdentifyPassive", r.Pattern))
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

	mux, fallback := http.NewServeMux(), http.NewServeMux()
	for _, r := range routes {
		g := gate
		if r.Passive {
			g.Identify = gate.IdentifyPassive
		}
		mux.Handle(r.Pattern, guard(g, r))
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
		fallback.Handle(path, guard(gate, Route{Pattern: path, Perm: auth.SignedIn, Handler: func(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
			gate.MethodNotAllowed(w, r, text)
		}}))
	}
	fallback.Handle("/", guard(gate, Route{Pattern: "/", Perm: auth.SignedIn, Handler: func(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
		gate.NotFound(w, r)
	}}))
	mux.Handle("/", fallback)
	return mux, nil
}

// guard bọc handler của route bằng phần kiểm quyền. Mẫu đã khớp được ghi lại cho log và số đo: giá trị của nhãn
// route chỉ đến từ đây, không từ chữ của người gọi. Đường Public không hỏi là ai: trang đăng nhập và tệp tĩnh phải
// hiện được cả khi PostgreSQL chết, và không tốn một câu truy vấn mỗi lần tải.
func guard(gate Gate, route Route) http.Handler {
	perm := route.Perm
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		res, _ := w.(*response)
		if res != nil {
			res.route = route.Pattern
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
		// Người chưa dựng xong tài khoản không có quyền nào, nhưng đường SignedIn thì quyền không chặn được họ. Không ghi
		// kiểm toán: đó là bước bình thường của người mới, và họ chưa làm được gì.
		unfinished := err == nil && perm != auth.Public && (who.MustChangePassword || who.MustEnroll) && !route.Setup
		if err != nil || unfinished || !who.Allows(perm) {
			if err == nil && !unfinished && who.Known() {
				gate.Denied(w, r, who, route)
			}
			gate.Refuse(w, r, who, err)
			return
		}
		route.Handler(w, r, who)
	})
}
