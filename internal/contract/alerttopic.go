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

// Lý do trong RuleHealth.reason (trừ alert_lost), cũng là cột reason của rule_gaps và, với hai lý do đầu, giá trị last_error của luật.
// Nằm ở đây vì matcher ghi và jobs đọc mà hai gói không import nhau.
const (
	// ReasonMatcherPanic: matcher ngắt luật vì nó làm chương trình panic.
	ReasonMatcherPanic = "matcher_panic"
	// ReasonMatcherCPU: matcher ngắt luật vì nó tốn quá hạn mức CPU.
	ReasonMatcherCPU = "matcher_cpu"
	// ReasonRateLimit: luật chạm trần tín hiệu mỗi phút, phần dư bị bỏ.
	ReasonRateLimit = "rate_limit"
	// ReasonEventsLost: Kafka xoá events.norm trước khi matcher đọc.
	ReasonEventsLost = "events_lost"
	// ReasonAlertLost: Kafka xoá bản ghi của alert trước khi jobs đọc; jobs tự ghi, không đi trong bản tin nào.
	ReasonAlertLost = "alert_lost"
)
