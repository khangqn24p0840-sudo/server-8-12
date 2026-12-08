# Tích hợp VirusTotal URL Check vào server ScamShield

Gói server-8-12 hiện lưu mã server bên trong `12.zip`. Hai tệp Python trong PR này là phần bổ sung để chép vào thư mục server sau khi giải nén.

## Cách cài đặt

1. Sao lưu thư mục server đang chạy.
2. Giải nén `12.zip` vào thư mục server hiện tại.
3. Chép `virustotal_integration.py` và `apply_virustotal_patch.py` cạnh `server.py`.
4. Mở PowerShell trong thư mục đó và chạy:

   ```powershell
   python apply_virustotal_patch.py
   ```

5. Thêm khóa VirusTotal vào tệp `.env` **trên máy chủ בלבד**:

   ```dotenv
   VIRUSTOTAL_API_KEY=your_server_side_key
   ```

6. Khởi động lại server và kiểm tra `/health`, sau đó thử endpoint bằng tài khoản đăng nhập ScamShield.

## Endpoint

- `POST /api/security/url-check`
- Header: `Authorization: Bearer <ScamShield token>`
- JSON: `{"url":"https://example.com/path"}`

Các trạng thái có thể trả về: `malicious`, `suspicious`, `no_detection`, `unknown`, `pending`, `skipped_private`, `unavailable`, `rate_limited`.

`no_detection` chỉ có nghĩa là chưa có công cụ trong kết quả hiện tại đánh dấu URL; không phải bảo đảm an toàn. Public API có hạn mức 4 request/phút. VirusTotal có thể lưu và chia sẻ URL được gửi/tra cứu trong tập dữ liệu cộng đồng, vì vậy không gửi URL riêng tư, URL có query/fragment, mã mời, mã xác thực hoặc liên kết đặt lại mật khẩu.

Không đưa VirusTotal API key vào APK, GitHub, log hoặc tài liệu công khai. Public API chỉ phù hợp cho mục đích phi thương mại và không thay thế giải pháp antivirus.
