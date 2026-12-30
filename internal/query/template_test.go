package query_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/duongbui234/siem-go/internal/query"
)

// TestCompileWith đi qua các cách đặt biến được nhận và bị từ chối: điều kiện của biến trống bị bỏ, giá trị thành hằng
// của đúng kiểu trường, và "$" ở bất cứ chỗ nào khác là lỗi chứ không thành từ tìm.
func TestCompileWith(t *testing.T) {
	vars := map[string]string{"may": "web1", "ip": "10.0.0.0/8", "none": "", "n": "22", "bad": "abc"}
	cases := []struct {
		name, src, want, wantErr string
	}{
		{name: "một điều kiện", src: `device.hostname=$may`, want: `device.hostname=web1`},
		{name: "cùng điều kiện khác", src: `class_uid=3002 device.hostname=$may | stats count()`, want: `class_uid=3002 device.hostname=web1 | stats count() as count`},
		{name: "biến trống bỏ điều kiện", src: `class_uid=3002 user.name=$none`, want: `class_uid=3002`},
		{name: "chỉ còn biến trống thì thành mọi sự kiện", src: `user.name=$none | stats count()`, want: `* | stats count() as count`},
		{name: "where trước stats gộp vào bộ lọc", src: `* | where user.name=$may`, want: `user.name=web1`},
		{name: "dải CIDR cho trường IP", src: `src_endpoint.ip=$ip`, want: `src_endpoint.ip=10.0.0.0/8`},
		{name: "trường số", src: `dst_endpoint.port=$n`, want: `dst_endpoint.port=22`},
		{name: "hai biến", src: `user.name=$may device.hostname=$may`, want: `user.name=web1 device.hostname=web1`},
		{name: "dưới OR", src: `a OR user.name=$may`, wantErr: "its own condition"},
		{name: "biến trống dưới OR vẫn bị từ chối", src: `a OR user.name=$none`, wantErr: "its own condition"},
		{name: "dưới NOT", src: `NOT user.name=$may`, wantErr: "its own condition"},
		{name: "trong ngoặc OR", src: `class_uid=1 (user.name=$may OR a)`, wantErr: "its own condition"},
		{name: "sau eval", src: `* | eval x = 1 | where user.name=$may`, wantErr: "its own condition"},
		{name: "sau stats", src: `* | stats count() by user.name | where user.name=$may`, wantErr: "its own condition"},
		{name: "phép khác =", src: `user.name!=$may`, wantErr: "a variable takes ="},
		{name: "phép so thứ tự", src: `dst_endpoint.port>$n`, wantErr: "a variable takes ="},
		{name: "biến không khai", src: `user.name=$other`, wantErr: "unknown variable"},
		{name: "sai kiểu", src: `dst_endpoint.port=$bad`, wantErr: "number field"},
		{name: "đứng một mình như từ tìm", src: `$may`, wantErr: "expected a condition"},
		{name: "sau một điều kiện như từ tìm", src: `class_uid=1 $may`, wantErr: "expected | or end"},
		{name: "vế trái", src: `$may=1`, wantErr: "expected a condition"},
		{name: "từ tìm trong ngoặc", src: `class_uid=1 ($may)`, wantErr: "expected a condition"},
		{name: "trong IN", src: `user.name IN ($may)`, wantErr: "expected a value"},
		{name: "sau CONTAINS", src: `user.name CONTAINS $may`, wantErr: "expected a value"},
		{name: "trong ioc", src: `ioc=$may`, wantErr: "expected a value"},
		{name: "trong regex", src: `user.name=~$may`, wantErr: "regular expression"},
		{name: "trong eval", src: `* | eval x = $may`, wantErr: "character"},
		{name: "tên lệnh sau", src: `* | table $may`, wantErr: ""},
		{name: "tên viết hoa", src: `user.name=$May`, wantErr: "lowercase"},
		{name: "tên có chấm", src: `user.name=$may.x`, wantErr: "lowercase"},
		{name: "chỉ dấu đô la", src: `user.name=$`, wantErr: "lowercase"},
		{name: "trong chuỗi là chữ thường", src: `user.name="$may"`, want: `user.name="$may"`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			plan, err := query.CompileWith(c.src, vars)
			if c.wantErr != "" || c.want == "" {
				var se *query.SyntaxError
				if !errors.As(err, &se) {
					t.Fatalf("CompileWith(%q) = %v, muốn *SyntaxError", c.src, err)
				}
				if !strings.Contains(se.Error(), c.wantErr) {
					t.Errorf("CompileWith(%q) lỗi %q, muốn chứa %q", c.src, se.Error(), c.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("CompileWith(%q): %v", c.src, err)
			}
			if got := plan.String(); got != c.want {
				t.Errorf("CompileWith(%q) = %q, muốn %q", c.src, got, c.want)
			}
		})
	}
}

// TestCompileWith_Required giữ luật riêng của biến bắt buộc (trang hồ sơ, ADR-0059): đứng được dưới OR và NOT, không bao
// giờ bị bỏ khỏi câu, và chỉ biến được khai là bắt buộc mới được nới. Giá trị của nó vẫn là hằng, không thành cú pháp.
func TestCompileWith_Required(t *testing.T) {
	cases := []struct {
		name, src, value, want, wantErr string
	}{
		{name: "hai đầu", src: `src_endpoint.ip=$v OR dst_endpoint.ip=$v`, value: "10.0.0.5", want: `src_endpoint.ip=10.0.0.5 OR dst_endpoint.ip=10.0.0.5`},
		{name: "OR cùng điều kiện khác", src: `(src_endpoint.ip=$v OR dst_endpoint.ip=$v) user.name=*`, value: "10.0.0.5", want: `(src_endpoint.ip=10.0.0.5 OR dst_endpoint.ip=10.0.0.5) user.name=*`},
		{name: "dưới NOT", src: `NOT src_endpoint.ip=$v`, value: "10.0.0.5", want: `NOT src_endpoint.ip=10.0.0.5`},
		{name: "giá trị độc vẫn là một chuỗi", src: `user.name=$v OR device.hostname=$v`, value: `a" OR "1"="1`, want: `user.name="a\" OR \"1\"=\"1" OR device.hostname="a\" OR \"1\"=\"1"`},
		{name: "biến khác không được nới", src: `src_endpoint.ip=$v OR user.name=$may`, value: "10.0.0.5", wantErr: "its own condition"},
		{name: "sau stats vẫn bị từ chối", src: `* | stats count() by user.name | where user.name=$v`, value: "an", wantErr: ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			plan, err := query.CompileWith(c.src, map[string]string{"v": c.value, "may": "web1"}, "v")
			if c.want == "" {
				var se *query.SyntaxError
				if c.wantErr != "" && (!errors.As(err, &se) || !strings.Contains(se.Error(), c.wantErr)) {
					t.Fatalf("CompileWith(%q) = %v, muốn lỗi chứa %q", c.src, err, c.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("CompileWith(%q): %v", c.src, err)
			}
			if got := plan.String(); got != c.want {
				t.Errorf("CompileWith(%q) = %q, muốn %q", c.src, got, c.want)
			}
		})
	}
	t.Run("rỗng vẫn giữ điều kiện", func(t *testing.T) {
		plan, err := query.CompileWith(`class_uid=3002 user.name=$v`, map[string]string{"v": ""}, "v")
		if err != nil {
			t.Fatal(err)
		}
		if and, ok := plan.Filter.(*query.And); !ok || len(and.Args) != 2 {
			t.Errorf("bộ lọc = %q, điều kiện của biến bắt buộc đã bị bỏ", plan.String())
		}
	})
}

// TestCompile_NoVariables giữ cú pháp của người dùng không đổi: ô tìm kiếm, luật và siemctl gọi Compile, nên "$" vẫn là
// ký tự lạ như trước khi có biến.
func TestCompile_NoVariables(t *testing.T) {
	for _, src := range []string{`user.name=$may`, `$may`, `class_uid=1 $x`} {
		_, err := query.Compile(src)
		var se *query.SyntaxError
		if !errors.As(err, &se) || !strings.Contains(se.Msg, "unexpected character") {
			t.Errorf("Compile(%q) = %v, muốn lỗi ký tự lạ", src, err)
		}
	}
}

// TestDashboard_VarIsLiteral gửi những giá trị cố bẻ câu: câu phải giữ đúng một phép "user.name=<giá trị>" bên cạnh
// điều kiện của trang, in ra rồi đọc lại vẫn là cây đó.
func TestDashboard_VarIsLiteral(t *testing.T) {
	hostile := []string{
		`a OR 1=1`, `a" OR "1"="1`, `x\`, `x\"`, `| delete`, `a) OR (b`, `*`, `web?`, `$other`, `or`, `NOT`,
		"a\nb", `"`, `""`, `earliest=-10y`, `10.0.0.0/8`, `a b`, `/etc/passwd`,
	}
	for _, v := range hostile {
		t.Run(v, func(t *testing.T) {
			plan, err := query.CompileWith(`class_uid=3002 user.name=$ai | stats count()`, map[string]string{"ai": v})
			if err != nil {
				t.Fatalf("CompileWith với %q: %v", v, err)
			}
			and, ok := plan.Filter.(*query.And)
			if !ok || len(and.Args) != 2 {
				t.Fatalf("bộ lọc của %q = %#v, muốn AND hai toán hạng", v, plan.Filter)
			}
			got, ok := and.Args[1].(*query.Compare)
			if !ok || got.Field != query.FieldUserName || got.Op != query.OpEq || got.Value.Text != v {
				t.Fatalf("toán hạng của %q = %#v, muốn user.name = đúng chuỗi đó", v, and.Args[1])
			}
			again, err := query.Compile(plan.String())
			if err != nil {
				t.Fatalf("Compile(%q): %v", plan.String(), err)
			}
			if again.String() != plan.String() {
				t.Errorf("in lại đổi nghĩa: %q thành %q", plan.String(), again.String())
			}
		})
	}
}

// FuzzCompileWith_T70 giữ lời hứa của biến với mọi giá trị: hoặc bị từ chối bằng *SyntaxError, hoặc câu có đúng hai
// điều kiện, điều kiện của biến mang đúng chuỗi đã cho, và bản in đọc lại ra đúng câu đó.
func FuzzCompileWith_T70(f *testing.F) {
	for _, v := range []string{"web1", `a OR 1=1`, `"`, `\`, "a|b", "*", "$x", "é", "\x00", "\xff", "0x10", "-1", "10.0.0.0/8"} {
		f.Add(v)
	}
	f.Fuzz(func(t *testing.T, v string) {
		if v == "" || len(v) > 1024 {
			return
		}
		plan, err := query.CompileWith(`class_uid=3002 user.name=$ai`, map[string]string{"ai": v})
		if err != nil {
			if _, ok := errors.AsType[*query.SyntaxError](err); !ok {
				t.Fatalf("lỗi không phải *SyntaxError: %v", err)
			}
			return
		}
		and, ok := plan.Filter.(*query.And)
		if !ok || len(and.Args) != 2 {
			t.Fatalf("giá trị %q đổi hình câu: %q", v, plan.String())
		}
		got, ok := and.Args[1].(*query.Compare)
		if !ok || got.Field != query.FieldUserName || got.Value.Text != v {
			t.Fatalf("giá trị %q thành %#v", v, and.Args[1])
		}
		again, err := query.Compile(plan.String())
		if err != nil {
			t.Fatalf("bản in của giá trị %q không đọc lại được: %q: %v", v, plan.String(), err)
		}
		if again.String() != plan.String() {
			t.Fatalf("bản in của giá trị %q đổi nghĩa: %q thành %q", v, plan.String(), again.String())
		}
	})
}

// TestSources_Key giữ dấu quyền: hai tập khác nhau không bao giờ cùng dấu, kể cả khi ghép tên nguồn lại giống nhau, và
// thứ tự khai không đổi dấu.
func TestSources_Key(t *testing.T) {
	sets := map[string]query.Sources{
		"mọi nguồn":            query.AllSources(),
		"mọi nguồn trừ audit":  query.AllSources(query.AuditSource),
		"chỉ a":                query.OnlySources([]string{"a"}),
		"chỉ a và b":           query.OnlySources([]string{"a", "b"}),
		"chỉ ab":               query.OnlySources([]string{"ab"}),
		`chỉ a"b`:              query.OnlySources([]string{`a""b`}),
		"không nguồn nào":      query.OnlySources(nil),
		"a bỏ tín hiệu":        query.OnlySources([]string{"a"}).Without(query.FindingsSource),
		"mọi nguồn trừ a":      query.AllSources("a"),
		"mọi nguồn trừ a và b": query.AllSources("a", "b"),
	}
	seen := map[string]string{}
	for name, s := range sets {
		if other, dup := seen[s.Key()]; dup {
			t.Errorf("%q và %q cùng dấu %q", name, other, s.Key())
		}
		seen[s.Key()] = name
	}
	if a, b := query.OnlySources([]string{"b", "a", "a"}).Key(), query.OnlySources([]string{"a", "b"}).Key(); a != b {
		t.Errorf("thứ tự và lặp đổi dấu: %q khác %q", a, b)
	}
}
