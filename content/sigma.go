package content

import "embed"

// Sigma là bản SigmaHQ đã ghim (sigma/rules.zip, DRL-1.1), khai báo của nó (sigma/pin.yaml) và danh sách luật đã kêu
// trên mẫu thật (sigma/verified.yaml). sigma.Load đọc nó và dịch lúc chạy (LLD 13 mục 3.4), nên binary chỉ phụ thuộc vào
// commit và build được khi không có mạng.
//
//go:embed sigma/rules.zip sigma/pin.yaml sigma/verified.yaml
var Sigma embed.FS
