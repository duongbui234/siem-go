// Package deploy đưa vào binary đúng những tệp triển khai mà `siemctl install` chép ra thư mục cài (LLD 11b mục 3.1).
// Bộ cài và các script của deploy/single đọc CÙNG một tệp Compose, nên hai đường cài không lệch nhau.
//
// Chỉ là tệp nhúng, không import gói nào của siem-go. Nó nằm ở đây vì go:embed không đọc được thư mục cha.
package deploy

import "embed"

// Stack là tệp Compose của kiểu một máy cùng hai tệp cấu hình mà nó gắn bằng đường dẫn tương đối ("../kafka",
// "../clickhouse"). Đường dẫn trong FS giữ đúng hình cây của deploy/, nên chép nguyên cây ra là Compose chạy được.
//
//go:embed single/compose.yaml kafka/log4j2.yaml clickhouse/config.d/siem.xml
var Stack embed.FS
