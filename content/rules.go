package content

import "embed"

// Rules là tệp luật đi kèm binary, dưới thư mục "rules". "siemctl migrate up" gieo luật từ thư mục trên đĩa; phần nhúng
// trả lời câu "luật nào là đi kèm", để một bản nâng cấp và một lần "rule sync" không sửa chúng tại chỗ (ADR-0032). Tệp
// nhúng không đổi được lúc chạy, nên dùng đồng thời được.
//
//go:embed rules/*.yaml
var Rules embed.FS
