# 04. Mô hình tenant mini-siem

**Trạng thái:** Bản 1.0, Chấp nhận (ddevtk, 12/12/2026). Đây là D4 ở [plan.md mục 3](plan.md#3-tài-liệu-bắt-buộc). Mọi LLD dùng chung mô hình này; LLD nào khác trang này thì sửa LLD. Thuật ngữ theo [`GLOSSARY.md`](../GLOSSARY.md); cơ chế cách ly theo từng lớp ở [HLD mục 12](03-kien-truc-backend.md#12-đa-tenant-cách-ly-ở-từng-lớp).

**Thay đổi 12/12/2026:** bản đầu, từ grill Phase 0 vòng 3 (một đơn vị vận hành mỗi cụm, người dùng của tenant chỉ đọc và bình luận ở 1.0, vòng đời tenant ba trạng thái), [kiến trúc tổng thể mục 8](kien-truc-tong-the.md#8-tenant-và-dạng-triển-khai), HLD mục 12, 06-4 mục 5, 06-8 mục 2. Sửa theo: 06-8 mục 2.1 (người dùng của tenant có ở 1.0), 06-4 việc mở 6 (cột `status`), tong-quan mục 1 (câu "người dùng phụ"). Ticket: `.scratch/phase-0/issues/04-mo-hinh-tenant-va-stride.md`.

## 1. Các thực thể

```mermaid
flowchart TB
    DV["Đơn vị vận hành<br/>(đúng một mỗi cụm)"] --> T1["Tenant acme"]
    DV --> T2["Tenant globex"]
    DV --> TP["Tenant nền tảng<br/>(platform)"]
    T1 --> N1["Nguồn<br/>(danh tính nguồn)"]
    U["Người dùng"] -- "vai trò trên từng tenant" --> T1
    U -- "vai trò trên từng tenant" --> T2
    UT["Người dùng của tenant"] -- "vai trò trên đúng một tenant" --> T1
```

- **Đơn vị vận hành** sở hữu cụm. **Mỗi cụm có đúng một đơn vị vận hành**, không có cấp nào giữa đơn vị vận hành và tenant: không có "tổ chức cha", không có nhóm tenant mang quyền. Muốn phục vụ nhiều MSSP thì mỗi MSSP một cụm. Lý do: thêm một cấp ở giữa làm mọi truy vấn quyền thành truy vấn cây, và đọc chéo tenant khó định nghĩa đến mức không đo được (NFR-09).
- **Tenant** là ranh giới cách ly dữ liệu, hạn mức, khoá mã hoá, thời gian lưu, vùng dữ liệu (`data_region`). Mã tenant là slug bất biến (`^[a-z][a-z0-9-]{1,31}$`) và không bao giờ được cấp lại.
- **Tenant nền tảng** (`platform`) do mini-siem sở hữu: log của chính hệ thống, kiểm toán hành động cấp nền tảng, sự kiện canary. Nó được cách ly như mọi tenant khác, không tạm ngừng hay xoá được.
- **Nguồn** thuộc đúng một tenant. Danh tính nguồn (chứng chỉ, token ingest, hoặc dải IP ở mạng riêng) quyết định tenant và nguồn của mọi bản ghi; nội dung log không bao giờ quyết định tenant (ADR-0003).
- **Người dùng** không thuộc riêng tenant nào. Quyền luôn là **vai trò gán trên một tenant cụ thể**. Tập các tenant mà người dùng có vai trò là **tập tenant được cấp**.

## 2. Đọc chéo tenant

**Định nghĩa.** Đọc chéo tenant là đọc, đếm, thống kê, xuất hay sửa được dữ liệu của một tenant **nằm ngoài tập tenant được cấp** của chủ thể cho quyền đang dùng. Nó luôn là lỗi bảo mật. Tra cứu nhiều tenant cùng lúc **trong** tập được cấp không phải đọc chéo; kết quả trả từng dòng có nhãn tenant, và không gộp thống kê qua nhiều tenant trừ khi người dùng yêu cầu rõ (kiến trúc tổng thể mục 8).

Tập tenant được cấp tính ở một chỗ duy nhất, `internal/authz/scope` (06-8 mục 2.4), và đóng khi lỗi: không tính được thì coi là rỗng. NFR-09 đo bằng F-03: mọi ca trong ma trận dưới đây ghi "không", chạy bằng một chủ thể thật, phải trả rỗng hoặc 403.

### 2.1 Ma trận theo chủ thể

Ký hiệu: **Đ** đọc, **G** ghi (tạo, sửa), **B** chỉ bình luận, **—** không. "Trong tập" nghĩa là chỉ ở tenant trong tập tenant được cấp, và chỉ khi vai trò trên tenant đó chứa quyền tương ứng (06-8 mục 2.1).

| Chủ thể | Sự kiện | Tín hiệu, cảnh báo | Vụ việc | Báo cáo | Cấu hình phát hiện (bật luật, ghi đè, suppression) | Nguồn, hạn mức | Người dùng, vai trò | Kiểm toán |
|---|---|---|---|---|---|---|---|---|
| Analyst của đơn vị vận hành | Đ trong tập | Đ trong tập | Đ, G trong tập | Đ trong tập | — | — | — | — |
| Trưởng ca | Đ trong tập, xuất được | Đ trong tập | Đ, G trong tập | Đ trong tập | G (bật, tắt luật) trong tập | — | — | — |
| Người viết luật | Đ trong tập (chạy thử luật) | — | — | — | G trong tập | — | — | — |
| Quản trị nền tảng | — (cần thêm vai trò analyst) | — | — | — | — | G mọi tenant | G mọi tenant | Đ mọi tenant |
| **Người dùng của tenant** | — | Đ, chỉ tenant mình | Đ và B, chỉ tenant mình | Đ, chỉ tenant mình | — | — | — | — |
| Token API | Không bao giờ hơn chủ thể đã tạo nó: tập quyền con và tập tenant con, hạn ≤ 1 năm (06-8 mục 2.2) | | | | | | | |
| Tài khoản dịch vụ | Xem mục 2.2 | | | | | | | |

Ghi chú:

- Quản trị nền tảng quản lý tenant, nguồn và người dùng nhưng **không** tự có quyền đọc sự kiện hay cảnh báo của tenant. Muốn đọc thì tự gán vai trò analyst trên tenant đó, và việc gán này nằm trong kiểm toán.
- Người dùng của tenant đăng nhập cùng console, có đúng một tenant trong tập được cấp, và không bao giờ được gán vai trò trên tenant khác hay trên tenant nền tảng. Ở 1.0 họ không cấu hình nguồn, luật hay người dùng. **Cổng khách hàng tự phục vụ** (người dùng của tenant tự quản nguồn và người dùng) nằm ngoài 1.0 (ĐH#11).
- Gói nội dung của nhà cung cấp là dữ liệu dùng chung, không thuộc tenant nào. Ghi đè, ngoại lệ, suppression và danh sách của tenant luôn có `tenant_id` (HLD mục 12).

### 2.2 Tài khoản dịch vụ

Các target của binary (Ingest Gateway, Normalizer, Event Sink, Detection…) xử lý bản ghi của mọi tenant, nên không có "tập tenant được cấp" theo nghĩa của người dùng. Thay vào đó:

- Tenant của một bản ghi hay một việc luôn đi theo bản ghi hay việc đó, từ danh tính nguồn (ingest) hoặc từ việc phát hiện (`tenant.FromJob`, 06-6). Dịch vụ không bao giờ đọc tenant từ nội dung (T-01, T-19, T-20).
- Dịch vụ phục vụ một người dùng (Event Search, Alert & Case) dùng tập tenant được cấp của **principal gọi tới**, không dùng quyền của chính nó.
- Tài khoản kho tối thiểu quyền (HLD mục 12): `siem_sink` chỉ ghi; `siem_search` và `siem_detect` chỉ đọc, có row policy theo tenant của phiên; tài khoản chưa có policy đọc được 0 dòng (T-15).

## 3. Vòng đời tenant

```mermaid
stateDiagram-v2
    [*] --> HoatDong: tạo tenant
    HoatDong --> TamNgung: tạm ngừng
    TamNgung --> HoatDong: mở lại
    TamNgung --> DaXoa: xoá
    DaXoa --> [*]
    HoatDong: Hoạt động
    TamNgung: Tạm ngừng
    DaXoa: Đã xoá
```

Xoá chỉ đi từ Tạm ngừng (ddevtk duyệt 12/12/2026), để việc huỷ dữ liệu không xảy ra khi tenant còn đang nhận log. Tenant nền tảng không có chuyển trạng thái nào.

| Mặt | Hoạt động | Tenant tạm ngừng | Tenant đã xoá |
|---|---|---|---|
| Nhận log | Có | Gateway đóng kết nối, từ chối kết nối mới (`reason="tenant_suspended"`, 06-4 mục 6) | Danh tính nguồn đã bị thu hồi |
| Luật | Chạy | Dừng mọi việc phát hiện | Không còn |
| Tra cứu | Có | Có, dữ liệu cũ tra cứu được | Không, dữ liệu đã huỷ |
| Cảnh báo, vụ việc | Tạo mới và xử lý | Không có cảnh báo mới; cảnh báo, vụ việc đang mở vẫn xử lý được | Không còn |
| Người dùng của tenant | Đăng nhập được | Đăng nhập được, chỉ đọc và bình luận như thường | Vai trò bị thu hồi |
| Dữ liệu | Theo thời gian lưu | Theo thời gian lưu | Huỷ bằng huỷ khoá mã hoá của tenant, không khôi phục (CMP, kiến trúc tổng thể mục 11.2) |
| Mã tenant | | | Không bao giờ cấp lại |
| Kiểm toán | Mọi chuyển trạng thái ghi kiểm toán ở tenant nền tảng | | Dòng kiểm toán của việc xoá được giữ ở tenant nền tảng |

Lưu trạng thái: cột `status` (`active`, `suspended`, `deleted`) trong `registry.tenants` thay cột `suspended boolean` hiện có ở 06-4 mục 5.2. Việc đổi làm ở Phase 2 khi viết schema Registry (06-4 việc mở 6).

## 4. Việc còn mở

| # | Việc | Hạn |
|---|---|---|
| 1 | Người dùng của tenant có thấy sự kiện bằng chứng gắn với cảnh báo và vụ việc của tenant mình không (hiện là không có `search:run`) | Phase 4, khi viết 06-3 cho console |
| 2 | Quyền tạo tenant ngoài `data_region` của cụm bị từ chối: kiểm ở Registry (T-18) | Phase 2 |
| 3 | Thời gian chờ giữa Tạm ngừng và Đã xoá, và ai được xoá (một hay hai người duyệt) | Phase 7 |
| 4 | Khi có nhu cầu nhiều đơn vị vận hành chung hạ tầng: chỉ xét sau 1.0, bằng ADR mới | Sau 1.0 |
