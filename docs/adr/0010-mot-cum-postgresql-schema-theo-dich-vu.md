# ADR-0010. Một cụm PostgreSQL, mỗi dịch vụ một schema và một role

- **Trạng thái:** Bị thay bởi ADR-0016 (ddevtk, 22/12/2026). Trước đó: Chấp nhận (ddevtk, 12/12/2026)
- **Ngày:** 12/12/2026
- **Người quyết định:** ddevtk

## Bối cảnh và vấn đề

ADR-0004 chọn PostgreSQL làm kho điều khiển. Khoảng mười container giữ trạng thái ở đó (Registry, Detection, Alert & Case, IAM, kiểm toán, Event Search, Content, Integration, Archiver, Platform Monitor, sau 1.0 là Fleet Manager). Phase 1 đã dùng hai schema `detection` và `alertcase`. HLD mục 5 ghi "một cụm, schema riêng cho mỗi dịch vụ **(tạm)**", và mục 19.1 hẹn viết ADR khi duyệt HLD.

Câu hỏi là các dịch vụ dùng chung một cụm PostgreSQL hay mỗi dịch vụ một cụm, và ranh giới giữa chúng được giữ ở đâu.

## Yếu tố quyết định

- Khách tại chỗ vận hành ít thứ nhất có thể (NFR-16), giống lý do của ADR-0005.
- Ranh giới dữ liệu giữa các dịch vụ phải giữ được, để sau này tách cụm mà không phải gỡ join chéo.
- Kiểm toán chỉ ghi thêm: không dịch vụ nào sửa hay xoá được (CMP-09, T-24).
- Một bản sao lưu và một lần khôi phục nhất quán cho cả kho điều khiển (RPO/RTO ở D2).

## Phương án đã cân nhắc

1. Một cụm, một database `siem`, mỗi dịch vụ một schema và một role đăng nhập riêng.
2. Mỗi dịch vụ một database hoặc một cụm riêng.
3. Một schema chung cho mọi dịch vụ.

## Quyết định

Chọn **phương án 1**, chi tiết ở [06-1 mục 8](../06-thiet-ke-chi-tiet/06-1-luoc-do-su-kien.md#8-quy-ước-postgresql):

- Database `siem`, mỗi dịch vụ một schema (`registry`, `detection`, `alertcase`, `iam`, `audit`, `search`, `content`, `integration`, `archive`, `monitor`, sau 1.0 `fleet`).
- Mỗi dịch vụ một role `svc_<schema>` chỉ có quyền trên schema của mình, cộng `INSERT` trên `audit.audit_log`. Không role dịch vụ nào có `UPDATE`, `DELETE` trên `audit`. Migration chạy bằng role `siem_migrate`.
- Không truy vấn chéo schema: dịch vụ cần dữ liệu của dịch vụ khác thì gọi API của dịch vụ đó hoặc đọc sự kiện của nó trên Kafka (outbox).
- Migration của mỗi schema nằm trong thư mục riêng, chạy độc lập.

### Hệ quả

- Tốt: một cụm để vận hành, sao lưu và khôi phục cho bản tại chỗ; cùng image Patroni hoặc CloudNativePG cho SaaS.
- Tốt: tách một schema ra cụm riêng sau này chỉ là đổi chuỗi kết nối của một dịch vụ, vì không có join chéo.
- Xấu: các dịch vụ chia chung tài nguyên của cụm; một truy vấn nặng của Event Search có thể làm chậm Alert & Case. Giảm bằng `statement_timeout` và giới hạn kết nối theo role.
- Xấu: số kết nối cộng dồn của mọi dịch vụ; có thể cần PgBouncer khi nhiều bản chạy song song (Phase 7).

### Xác nhận

- Test tích hợp quyền: mỗi role `svc_<schema>` đọc bảng của schema khác thì bị từ chối; `UPDATE`, `DELETE` trên `audit.audit_log` bị từ chối với mọi role dịch vụ.
- Test quét `migrations/postgres/<schema>/`: tệp migration chỉ tham chiếu schema của chính thư mục đó (trừ `audit.audit_log` ở mệnh đề `GRANT`).
- `depguard` (F-01): gói lưu trữ của một dịch vụ không import gói lưu trữ của dịch vụ khác.

## Ưu nhược của từng phương án

### Một cụm, schema và role theo dịch vụ

- Ưu: vận hành đơn giản; ranh giới kiểm được bằng quyền của PostgreSQL.
- Nhược: chia tài nguyên; một điểm hỏng chung (giảm bằng primary và standby đồng bộ, HLD mục 17).

### Mỗi dịch vụ một database hoặc một cụm

- Ưu: cách ly tài nguyên và lỗi tốt nhất.
- Nhược: khách tại chỗ phải vận hành khoảng mười cụm; sao lưu không nhất quán giữa các dịch vụ.

### Một schema chung

- Ưu: đơn giản nhất lúc đầu.
- Nhược: không có ranh giới; join chéo mọc lên và chặn việc tách sau này; không phân quyền được theo dịch vụ.

## Thông tin thêm

- HLD mục 5, 17, 19.1; ADR-0004; [06-1 mục 8](../06-thiet-ke-chi-tiet/06-1-luoc-do-su-kien.md#8-quy-ước-postgresql). Duyệt theo câu Q6 của vòng hỏi ticket 05 và 12 (12/12/2026).
- Xét lại khi một schema cần nơi chạy khác (ví dụ `audit` sang kho chỉ ghi thêm) hoặc khi đo thấy tranh chấp tài nguyên vượt NFR.
