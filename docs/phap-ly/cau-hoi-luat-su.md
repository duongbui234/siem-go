# Câu hỏi cho luật sư: CMP-04 và CMP-06

**Trạng thái:** Mở. Người phụ trách: ddevtk. Hạn có câu trả lời: **trước Phase 7** (trước tenant beta đầu tiên), theo [kiến trúc tổng thể mục 11.2](../kien-truc-tong-the.md#112-pháp-lý-và-tuân-thủ).

**Thay đổi 12/12/2026:** bản đầu (việc 0.15). Ticket: `.scratch/phase-0/issues/15-giay-phep-va-phap-ly.md`.

Phần pháp lý trong kiến trúc tổng thể mục 11.2 dựa một phần vào bản đăng lại của văn bản luật, chưa có luật sư xác nhận. Tài liệu này gom câu hỏi để một buổi làm việc với luật sư trả lời được hai mốc chặn bán hàng: CMP-04 (giấy phép kinh doanh sản phẩm, dịch vụ giám sát an ninh mạng) và CMP-06 (vai trò xử lý dữ liệu cá nhân, DPIA). Câu trả lời ghi ngay dưới câu hỏi, kèm ngày và người trả lời; câu nào làm đổi thiết kế thì mở việc trong tài liệu bị ảnh hưởng.

## Bối cảnh gửi kèm cho luật sư

- mini-siem là phần mềm SIEM: nhận log bảo mật của khách hàng, lưu, phát hiện tấn công và tạo cảnh báo cho analyst ([D1](../01-tam-nhin-prd.md)).
- Hai dạng: **SaaS đa tenant** do một đơn vị vận hành (MSSP) chạy cho nhiều khách, và **cài tại chỗ** cho một doanh nghiệp tự vận hành ([D4](../04-mo-hinh-tenant.md)).
- Log của khách có thể chứa dữ liệu cá nhân: tên đăng nhập, địa chỉ IP, tên máy, dòng lệnh, URL.
- Giấy phép mã nguồn hiện là độc quyền tạm (`LICENSE`), chưa phát hành.

## CMP-04: giấy phép kinh doanh

Nguồn đang dựa vào: Luật An ninh mạng 116/2025 Điều 28–29, Nghị định 332/2026.

1. Bán **phần mềm** mini-siem cài tại chỗ (khách tự vận hành) có phải là "kinh doanh sản phẩm an ninh mạng" cần giấy phép không? Nếu có, ai phải xin: chủ sở hữu phần mềm hay đại lý bán?
2. Vận hành mini-siem **dạng SaaS** cho khách (mini-siem chạy trên hạ tầng của đơn vị vận hành, analyst của đơn vị vận hành xem log của khách) là "sản phẩm" hay "dịch vụ giám sát an ninh mạng"? Hai trường hợp khác nhau ở điểm nào về giấy phép?
3. Khi một MSSP khác mua mini-siem để tự vận hành dịch vụ cho khách của họ: giấy phép dịch vụ thuộc MSSP đó, chủ phần mềm có nghĩa vụ gì thêm không?
4. Hồ sơ, điều kiện (nhân sự, kỹ thuật, vốn) và thời gian xin giấy phép là gì? Có cần chứng nhận hợp chuẩn, hợp quy cho sản phẩm trước khi bán không?
5. Cho khách dùng thử miễn phí (beta, không thu phí) trước khi có giấy phép có được không?
6. Tích hợp với ext_edr (sản phẩm EDR của cùng hệ sinh thái) có làm thay đổi loại giấy phép cần có không?

## CMP-06: xử lý dữ liệu cá nhân, DPIA

Nguồn đang dựa vào: Luật Bảo vệ dữ liệu cá nhân 91/2025, Nghị định 356/2025.

7. Trong dạng SaaS, đơn vị vận hành là **bên xử lý** dữ liệu cá nhân cho khách (bên kiểm soát) đúng không? Có trường hợp nào đơn vị vận hành thành bên kiểm soát (ví dụ dùng log để cải thiện luật phát hiện chung)?
8. Trong dạng cài tại chỗ, chủ phần mềm có vai trò gì với dữ liệu cá nhân không, khi không truy cập được dữ liệu của khách? Còn khi hỗ trợ kỹ thuật từ xa thì sao?
9. DPIA (đánh giá tác động xử lý dữ liệu cá nhân) do ai lập, nộp ở đâu (A05?), lập một lần cho sản phẩm hay mỗi khách một bản? Cần lập trước khi có tenant beta không?
10. Thoả thuận xử lý dữ liệu (DPA) giữa đơn vị vận hành và khách cần những điều khoản bắt buộc nào? Có mẫu khuyến nghị không?
11. Log bảo mật chứa IP, tên đăng nhập, dòng lệnh có được xem là dữ liệu cá nhân **nhạy cảm** không? Nếu có thì nghĩa vụ thêm là gì?
12. Xung đột thời hạn: khách yêu cầu xoá dữ liệu cá nhân trong 20–30 ngày (CMP-07) trong khi nhật ký phải giữ ≥ 12 tháng (CMP-02). Xử lý thế nào: giữ nhưng hạn chế truy cập, xoá chọn lọc, hay căn cứ miễn trừ nào?
13. Dữ liệu khách Việt Nam phải lưu tại Việt Nam (CMP-01): sao lưu ra nước ngoài, hay analyst ở nước ngoài truy cập từ xa, có được không và cần thủ tục gì (đánh giá chuyển dữ liệu ra nước ngoài)?
14. Khi có sự cố lộ dữ liệu cá nhân trong mini-siem (CMP-08): ai thông báo cho ai, trong bao lâu, và hồ sơ giữ bao lâu?

## Câu hỏi chung

15. `LICENSE` độc quyền tạm hiện tại ("All rights reserved") có đủ bảo vệ mã nguồn trong lúc chưa phát hành không? Khi phát hành, nên dùng giấy phép thương mại nào, và có giới hạn gì khi dùng thư viện mã nguồn mở (cấm GPL/AGPL trong binary phát hành là đề xuất tạm của quy trình kỹ thuật mục 7.4)?
16. Danh sách CMP-01..11 ở kiến trúc tổng thể mục 11.2 có thiếu nghĩa vụ nào cho một SIEM bán ở Việt Nam không?

## Câu trả lời

Chưa có.
