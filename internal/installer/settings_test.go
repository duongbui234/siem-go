package installer

import (
	"slices"
	"strings"
	"testing"
)

// TestOptions_Validate: cờ sai bị chặn trước khi nhìn tới máy; một địa chỉ gõ vào -name không thành tên máy trong
// chứng chỉ, và một tên image có dấu xuống dòng không thêm được biến vào compose.env.
func TestOptions_Validate(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		edit func(*Options)
		want string // rỗng: hợp lệ
	}{
		{name: "mặc định", edit: func(*Options) {}},
		{name: "tên và địa chỉ đúng", edit: func(o *Options) { o.Names, o.IPs = []string{"siem.nha.lan"}, []string{"10.0.0.2", "fd00::2"} }},
		{name: "thư mục rỗng", edit: func(o *Options) { o.Dir = "" }, want: "-dir"},
		{name: "tên dự án có chữ hoa", edit: func(o *Options) { o.Project = "SIEM" }, want: "-project"},
		{name: "tên dự án giống cờ", edit: func(o *Options) { o.Project = "-rm" }, want: "-project"},
		{name: "cổng tràn", edit: func(o *Options) { o.PortOffset = new(50000) }, want: "-port-offset"},
		{name: "cổng âm", edit: func(o *Options) { o.PortOffset = new(-1) }, want: "-port-offset"},
		{name: "dải mạng công cộng", edit: func(o *Options) { o.Subnet = "8.8.8" }, want: "-subnet"},
		{name: "dải mạng thiếu số", edit: func(o *Options) { o.Subnet = "10.91" }, want: "-subnet"},
		{name: "địa chỉ làm tên", edit: func(o *Options) { o.Names = []string{"10.0.0.2"} }, want: "-name"},
		{name: "tên có dấu phẩy", edit: func(o *Options) { o.Names = []string{"a,permitted;DNS:b"} }, want: "-name"},
		{name: "tên làm địa chỉ", edit: func(o *Options) { o.IPs = []string{"may-siem"} }, want: "-ip"},
		{name: "địa chỉ có vùng", edit: func(o *Options) { o.IPs = []string{"fe80::1%eth0"} }, want: "-ip"},
		{name: "image có xuống dòng", edit: func(o *Options) { o.Image = "a\nSINGLE_PROJECT=x" }, want: "-image"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			o := testOptions("/x")
			tt.edit(&o)
			err := o.Validate()
			if tt.want == "" && err != nil || tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)) {
				t.Errorf("Validate = %v, muốn chứa %q", err, tt.want)
			}
		})
	}
}

// TestResolve: lựa chọn của lần đầu được giữ; gõ giá trị khác là lỗi, trừ image khi bản cài chưa xong.
func TestResolve(t *testing.T) {
	t.Parallel()
	first, err := resolve(Options{Version: testVersion, Project: "thu", Subnet: "10.5.6", PortOffset: new(100), Names: []string{"may-siem", "b.lan"}}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{"compose.env": string(first.record())})
	rec, err := readRecord(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name      string
		typed     Options
		completed bool
		want      string // rỗng: được, và kết quả bằng lần đầu trừ image
		image     string // image phải nhận được, rỗng là của lần đầu
	}{
		{name: "không gõ gì"},
		{name: "gõ lại đúng", typed: Options{Project: "thu", Subnet: "10.5.6", PortOffset: new(100), Names: []string{"B.lan", "may-siem"}}},
		{name: "bản siemctl mới, chưa gõ image", typed: Options{Version: "v9"}},
		{name: "đổi image khi chưa xong", typed: Options{Image: "siem-go:v9"}, image: "siem-go:v9"},
		{name: "đổi image khi đã xong", typed: Options{Image: "siem-go:v9"}, completed: true, want: "upgrade"},
		{name: "đổi dự án", typed: Options{Project: "khac"}, want: "-project"},
		{name: "đổi dải mạng", typed: Options{Subnet: "10.9.9"}, want: "-subnet"},
		{name: "đổi cổng", typed: Options{PortOffset: new(200)}, want: "-port-offset"},
		{name: "về cổng mặc định một cách tường minh", typed: Options{PortOffset: new(0)}, want: "-port-offset"},
		{name: "thêm tên", typed: Options{Names: []string{"may-siem", "b.lan", "c.lan"}}, want: "new CA"},
		{name: "khai địa chỉ về sau", typed: Options{IPs: []string{"10.0.0.2"}}, want: "new CA"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			o := tt.typed
			if o.Version == "" {
				o.Version = testVersion
			}
			got, err := resolve(o, rec, tt.completed)
			if tt.want != "" {
				if err == nil || !strings.Contains(err.Error(), tt.want) {
					t.Fatalf("lỗi = %v, muốn chứa %q", err, tt.want)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			image := first.image
			if tt.image != "" {
				image = tt.image
			}
			if got.project != first.project || got.subnet != first.subnet || got.offset != first.offset || got.image != image ||
				!slices.Equal(got.names, first.names) || !slices.Equal(got.ips, first.ips) {
				t.Errorf("resolve = %+v, muốn như %+v với image %s", got, first, image)
			}
		})
	}
}
