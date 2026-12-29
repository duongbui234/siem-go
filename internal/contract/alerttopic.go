package contract

// Hợp đồng của topic alert giữa matcher (ghi) và jobs (đọc), LLD 12 mục 3.4. Loại bản ghi nằm ở header chứ không
// phải trong thân, để bên đọc chọn kiểu protobuf trước khi giải. Thêm một loại mới thì bên đọc cũ đếm và bỏ qua nó.
const (
	// AlertKindHeader là tên header mang loại bản ghi.
	AlertKindHeader = "kind"
	// AlertKindSignal: khoá là signal_id (16 byte), thân là siem.alert.v1.Signal.
	AlertKindSignal = "signal"
	// AlertKindRuleHealth: khoá là mã luật, thân là siem.alert.v1.RuleHealth.
	AlertKindRuleHealth = "rule_health"
)
