-- Phần của cả cụm PostgreSQL (ADR-0016, LLD 02 mục 4.2): role và schema. Chạy bằng tài khoản quản
-- trị (TD-11), không có phiên bản, mỗi lần `siemctl migrate up` chạy lại; mọi lệnh chạy lại được.
-- Mật khẩu của role ứng dụng đặt riêng bằng ALTER ROLE từ siemctl, không nằm ở đây.

-- Role tạo trong khối DO bắt duplicate_object: CREATE ROLE không có IF NOT EXISTS, và kiểm trước
-- rồi tạo vẫn đua khi hai lệnh chạy cùng lúc (test song song trên database khác nhau).
DO $$
BEGIN
    -- siem_migrate sở hữu schema và mọi bảng; không đăng nhập, người chạy migration SET ROLE vào nó.
    BEGIN CREATE ROLE siem_migrate NOLOGIN;
    EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END;
    -- siem_app là role của siem-go: đọc ghi dữ liệu, không đổi được lược đồ (T-12).
    BEGIN CREATE ROLE siem_app LOGIN;
    EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END;
    -- siem_api là role riêng của target api, chỗ duy nhất nhận yêu cầu của trình duyệt (ADR-0046).
    -- Nó chỉ có đúng quyền mà migration cấp từng cột: bị chiếm thì không ghi được vào dữ liệu của
    -- các target khác.
    BEGIN CREATE ROLE siem_api LOGIN;
    EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END;
END
$$;

-- Schema thuộc siem_migrate để migration (chạy dưới role đó) tạo được bảng và
-- ALTER DEFAULT PRIVILEGES áp cho bảng nó tạo. PUBLIC không có quyền gì trên schema mới.
CREATE SCHEMA IF NOT EXISTS siem AUTHORIZATION siem_migrate;
