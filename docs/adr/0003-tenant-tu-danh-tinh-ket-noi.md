# ADR-0003. Tenant lấy từ danh tính kết nối, không từ nội dung

- **Trạng thái:** Bị thay bởi ADR-0012 (ddevtk, 22/12/2026). Trước đó: Chấp nhận (ddevtk, 12/12/2026)
- **Ngày:** 12/12/2026
- **Người quyết định:** ddevtk

**Thay đổi 12/12/2026 (3):** dải IP đã đăng ký là danh tính yếu, chỉ dùng khi listener syslog UDP/TCP ở mạng riêng; 06-4 sửa theo. Sửa theo: grill Phase 0 vòng 2 (12/12/2026) Q2, gỡ mâu thuẫn với 06-4 mục 2.

**Thay đổi 12/12/2026 (2):** mở rộng phạm vi: danh tính kết nối quyết định cả **nguồn và tập parser được phép**, không chỉ tenant; trường hệ thống không đặt được qua nội dung hay parser (T-19); tenant của kết quả luật lấy từ việc phát hiện (T-20). ADR còn ở trạng thái Đề xuất nên sửa thẳng. Sửa theo: [báo cáo nano](../nghien-cuu/2026-12-12-nano-kien-truc-va-y-tuong.md) mục 3 và 4.6 (nano đi tới cùng nguyên tắc ở cấp nguồn sau lỗi thật: loại nguồn người gửi tự khai từng chọn được parser và giả được bản ghi kiểm toán).

## Bối cảnh và vấn đề

mini-siem nhận log của nhiều khách trên cùng cổng. Mỗi bản ghi phải được gán đúng một tenant trước khi vào bus, vì mọi lớp sau (kho, luật, tra cứu, cảnh báo) cách ly theo giá trị đó. Nếu tenant đọc từ nội dung log (một trường, một thẻ), một nguồn bị chiếm hay cấu hình sai có thể ghi dữ liệu vào tenant khác (T-01) và làm hỏng điều tra của khách đó.

## Yếu tố quyết định

- T-01 (giả tenant bằng nội dung log), T-02 (đọc chéo tenant).
- Thu hồi được một nguồn mà không ảnh hưởng nguồn khác.
- Hỗ trợ được thiết bị chỉ gửi syslog không cấu hình được nội dung.

## Phương án đã cân nhắc

1. Tenant từ danh tính kết nối: chứng chỉ client mTLS hoặc token ingest, mỗi chứng chỉ hay token thuộc đúng một nguồn của một tenant.
2. Tenant từ một trường trong nội dung log (thẻ, STRUCTURED-DATA, thuộc tính resource OTLP).
3. Tenant từ cổng hoặc tên miền nhận riêng cho mỗi tenant.

## Quyết định

Chọn **tenant từ danh tính kết nối**. Tenant và nguồn xác định từ chứng chỉ client (mTLS) hoặc token ingest, tra trong Registry. Nguyên tắc chung: **danh tính quyết định, nội dung chỉ là dữ liệu**. Hệ quả cụ thể:

- Parser của bản ghi do nguồn quyết định: nguồn khai một parser, hoặc `auto` trong tập `allowed_parsers`; định dạng tự khai (APP-NAME, tiền tố) không đưa được bản ghi sang parser ngoài tập đó (06-4 mục 5.3, 06-5 mục 2.2).
- Trường hệ thống (`tenant_id`, `source_id`, khoá `siem.*`, `metadata.tenant_uid`…) chỉ do Normalizer ghi từ envelope; parser và nội dung không đặt được (T-19, 06-5 mục 2.3).
- Tenant của tín hiệu và cảnh báo lấy từ việc phát hiện, không từ dòng kết quả của truy vấn luật (T-20, 06-6 mục 3.5).

 Giá trị tenant trong nội dung (nếu có) bị bỏ qua khi chọn tenant; lệch với danh tính thì đếm `siem_ingest_tenant_mismatch_total`. **Dải IP đã đăng ký là danh tính yếu**: chỉ được dùng khi listener syslog UDP/TCP nằm ở **mạng riêng** (bản tại chỗ, hoặc VPN site-to-site của tenant), nơi kẻ ngoài Internet không giả được IP nguồn. Listener nghe trên Internet chỉ nhận syslog TLS, RELP-TLS và HTTPS có mTLS hoặc token; thiết bị chỉ gửi được UDP từ xa phải đi qua collector hoặc relay ở mạng khách (06-11). Listener UDP/TCP chỉ bật được khi cấu hình đánh dấu `private_network: true`, và gateway từ chối khởi động nếu địa chỉ nghe của listener đó là IP công cộng (06-4 mục 2).

### Hệ quả

- Tốt: một nguồn bị chiếm chỉ ghi được vào đúng tenant của nó; thu hồi một chứng chỉ hay token cắt đúng một nguồn.
- Tốt: mọi lớp sau nhận tenant từ khoá Kafka do hệ thống ghi, không đọc lại từ nội dung.
- Xấu: mỗi nguồn cần chứng chỉ hoặc token; cần quy trình cấp, xoay, thu hồi (Registry, HLD mục 8.8).
- Xấu: thiết bị chỉ gửi được UDP qua Internet phải đi qua collector, thêm một thành phần ở mạng khách.
- Xấu: trên mạng riêng, ai chiếm được một máy trong dải IP của nguồn là gửi được log thay nguồn đó; chấp nhận vì phạm vi chỉ là một nguồn của một tenant, và đó là lý do dải IP bị gọi là danh tính yếu.
- Xấu: `loggen` hiện gắn tenant trong STRUCTURED-DATA (TD-02); phải đổi trước test cách ly tenant.

### Xác nhận

- F-03: đọc chéo tenant bị từ chối ở kho và API.
- Test T-01: bản ghi mang trường tenant khác danh tính vẫn vào tenant của danh tính, và `siem_ingest_tenant_mismatch_total` tăng.
- Analyzer `tenantconv`: cấm chuyển kiểu `tenant.ID(s)` ngoài `internal/tenant` (quy-tac-code.md mục 8).
- Test T-19: nguồn chỉ cho `nginx` gửi dòng APP-NAME `sshd` không sinh sự kiện lớp 3002; fuzz bản ghi chứa `siem.*` và `metadata.tenant_uid` không làm đổi trường hệ thống.
- Test cấu hình: listener UDP hoặc TCP không có `private_network: true`, hoặc có cờ mà địa chỉ nghe là IP công cộng, làm gateway từ chối khởi động.
- Test T-20: luật có alias `tenant_id` bị trình biên dịch từ chối; dòng kết quả lệch tenant bị bỏ.

## Ưu nhược của từng phương án

### Danh tính kết nối

- Ưu: không giả được bằng nội dung; khớp mô hình zero trust.
- Nhược: chi phí cấp và quản lý danh tính cho mỗi nguồn.

### Trường trong nội dung

- Ưu: đơn giản cho người gửi.
- Nhược: ai gửi được log là chọn được tenant (T-01); một cấu hình sai trộn dữ liệu hai khách.

### Cổng hoặc tên miền riêng mỗi tenant

- Ưu: không cần chứng chỉ mỗi nguồn.
- Nhược: không phân biệt được các nguồn trong cùng tenant; hàng trăm cổng khó vận hành; ai biết cổng là gửi được.

## Thông tin thêm

- HLD mục 8.1, 8.8, 12; [06-4](../06-thiet-ke-chi-tiet/06-4-nhan-log.md).
