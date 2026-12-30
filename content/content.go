// Package content mang nội dung đi kèm bản phát hành (ADR-0032): parser, và sau này luật, trang và bảng tra. Nhúng vào
// binary nên chạy được khi không có mạng và đi cùng chữ ký của bản phát hành.
package content

import "embed"

// Parsers là các tệp parser đi kèm, dưới thư mục parsers/, mỗi tệp kèm dòng mẫu ở parsers/samples/<id>.ndjson. Dòng
// mẫu vào binary để `siemctl parser list` chạy được sáu cổng trên máy đã cài.
//
//go:embed parsers/*.yaml parsers/samples/*.ndjson
var Parsers embed.FS

// Dashboards là các trang đi kèm, dưới thư mục dashboards/; tệp README.md ở đó tả định dạng và không được đọc như trang.
//
//go:embed dashboards
var Dashboards embed.FS

// Profiles là ba trang hồ sơ (máy, người, IP), dưới thư mục profiles/: cùng định dạng trang, với một biến bắt buộc.
//
//go:embed profiles
var Profiles embed.FS

// Lookups là tệp khai các bảng tra đi kèm, dưới thư mục lookups/. Tệp chỉ khai tên, loại khoá và cột, không chứa dữ
// liệu; bảng trống cho tới khi được nạp.
//
//go:embed lookups/*.yaml
var Lookups embed.FS

// Feeds là tệp khai các danh sách tải, dưới thư mục feeds/ (LLD 12 mục 3.11). Tệp chỉ khai nguồn và điều khoản; dữ liệu
// của danh sách không đóng kèm (ADR-0032), và danh sách tắt cho tới khi người vận hành bật.
//
//go:embed feeds/*.yaml
var Feeds embed.FS

// Attack là bảng kỹ thuật MITRE ATT&CK rút gọn cho trang độ phủ, attack/enterprise.yaml, sinh bằng scripts/attack-trim.sh.
// Tệp mang giấy phép và dòng bản quyền của MITRE (ADR-0032).
//
//go:embed attack/enterprise.yaml
var Attack embed.FS
