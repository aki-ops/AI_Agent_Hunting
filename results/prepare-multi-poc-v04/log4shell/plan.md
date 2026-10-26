# Kế hoạch săn: Kế hoạch săn CVE-2021-44228

- **Plan ID:** `hp-cve-2021-44228-b0355e2f` · vòng 1
- **Tạo lúc:** 2026-10-26T03:21:04Z · model `deepseek-flash` · PEAK Assistant: không
- **plan_digest:** `5163e4dd570dfdc8c69e7baa6d3784ca` · **core_digest:** `ab80eec67e447ac128e4e4453c0f4219` (core_digest không đổi dù dùng model nào; plan_digest phải được chép vào kết quả khi gửi lại)
- **Quy trình thực hiện từng bước:** xem `RUNBOOK.md`. Công cụ chỉ đề xuất; mọi cổng duyệt do người quyết định.
- **Phạm vi của bản kế hoạch này:** chỉ giai đoạn **Prepare**. Không truy cập hệ thống nội bộ, không chạy PoC; các truy vấn dưới đây do đội Execute chạy trên dữ liệu của họ.

## Giả thuyết

Giả sử PoC công khai của CVE-2021-44228 được dùng để tấn công hệ thống của chúng ta; kiểm tra xem hệ thống có dấu hiệu bị khai thác không.

## Tình báo đầu vào

- **CVE:** CVE-2021-44228 · mức CRITICAL (10.0) · **CISA KEV: đã bị khai thác ngoài thực tế**
- **Mô tả:** Apache Log4j2 2.0-beta9 through 2.15.0 (excluding security releases 2.12.2, 2.12.3, and 2.3.1) JNDI features used in configuration, log messages, and parameters do not protect against attacker controlled LDAP and other JNDI related endpoints. An attacker who can control log messages or log message parameters can execute arbitrary code loaded from LDAP servers when message lookup substitution is enabled. From log4j 2.15.0, this behavior has been disabled by default. From version 2.16.0 (along with 2.12.2, 2.12.3, and 2.3.1), this functionality has been completely removed. Note that this vulnera
- **PoC:** [fullhunt/log4j-scan](https://github.com/fullhunt/log4j-scan) · 3,424 sao
- **PoC:** [NCSC-NL/log4shell](https://github.com/NCSC-NL/log4shell) · 1,882 sao · đã lưu trữ (archived)
- **PoC:** [kozmer/log4j-shell-poc](https://github.com/kozmer/log4j-shell-poc) · 1,846 sao · đã lưu trữ (archived)
- ⚠ NCSC-NL/log4shell is archived
- ⚠ kozmer/log4j-shell-poc is archived

## Hệ thống nào có thể bị ảnh hưởng

- **Sản phẩm:** apache:log4j; siemens:6bk1602-0aa12-0tp0_firmware; siemens:6bk1602-0aa22-0tp0_firmware; siemens:6bk1602-0aa32-0tp0_firmware; siemens:6bk1602-0aa42-0tp0_firmware; siemens:6bk1602-0aa52-0tp0_firmware
- **Phiên bản:** siemens:6bk1602-0aa12-0tp0_firmware <2.7.0; siemens:6bk1602-0aa22-0tp0_firmware <2.7.0; siemens:6bk1602-0aa32-0tp0_firmware <2.7.0; siemens:6bk1602-0aa42-0tp0_firmware <2.7.0; siemens:6bk1602-0aa52-0tp0_firmware <2.7.0; apache:log4j >=2.0.1 <2.3.1; apache:log4j >=2.4.0 <2.12.2; apache:log4j >=2.13.0 <2.15.0
- **Điều kiện để khai thác được:** Hệ thống chạy sản phẩm và phiên bản bị ảnh hưởng nêu trên, và dịch vụ có thể được kẻ tấn công truy cập tới.
- **Không áp dụng nếu:** Sản phẩm không có trong hệ thống, đã vá lên phiên bản không bị ảnh hưởng, hoặc dịch vụ không thể truy cập từ nguồn tấn công.

## Các giai đoạn tấn công

### S1 — Thăm dò và quét trước khi khai thác

*Giai đoạn:* `reconnaissance` · ATT&CK: T1595 · *ý nghĩa:* ngữ cảnh (nhiễu mong đợi)

Kẻ tấn công hoặc công cụ quét tự động thử User-Agent và đường dẫn đặc trưng của PoC để biết dịch vụ có dính lỗ hổng không. Đây là nhiễu mong đợi trên dịch vụ lộ ra ngoài: một kết quả khớp chưa cho thấy hệ thống bị xâm nhập.

| Dấu vết | Giá trị | Nguồn gốc |
|---|---|---|
| user_agent | `log4j-scan (https://github.com/mazen160/log4j-scan)` | có trong PoC |
| http_path | `/ExecTemplateJDK` | có trong PoC |
| http_path | `/Exploit` | có trong PoC |
| http_path | `/poll` | có trong PoC |
| http_path | `/register` | có trong PoC |

**S1-Q1** — Yêu cầu web mang User-Agent của công cụ trong PoC (nguồn `web`, có chuỗi lấy từ PoC)

```spl
search index={{INDEX_WEB}} earliest={{EARLIEST}} latest={{LATEST}} http_user_agent="*log4j-scan (https://github.com/mazen160/log4j-scan)*" | stats count by src, dest, http_user_agent | head {{MAX_ROWS}}
```
Trường kỳ vọng: src, dest, http_user_agent, count
Hoạt động hợp lệ có thể khớp: Máy quét lỗ hổng hợp lệ của chính tổ chức hoặc của nhà cung cấp dịch vụ dùng cùng công cụ.

**S1-Q2** — Yêu cầu tới đường dẫn xuất hiện trong PoC (nguồn `web`, có chuỗi lấy từ PoC)

```spl
search index={{INDEX_WEB}} earliest={{EARLIEST}} latest={{LATEST}} (uri_path="*/ExecTemplateJDK*" OR uri_path="*/Exploit*" OR uri_path="*/poll*" OR uri_path="*/register*") | stats count by src, dest, uri_path | head {{MAX_ROWS}}
```
Trường kỳ vọng: src, dest, uri_path, count
Hoạt động hợp lệ có thể khớp: Đường dẫn lấy từ ứng dụng minh hoạ trong PoC: có thể không tồn tại ở hệ thống thật, hoặc trùng đường dẫn hợp lệ của ứng dụng khác.

**Điểm dừng:**
- khi nguồn không có dữ liệu → bổ sung telemetry — Nguồn dữ liệu không có sự kiện nào trong cửa sổ: dừng giai đoạn này; kết quả rỗng KHÔNG có nghĩa là sạch.
- khi kết quả bị cắt ở trần dòng → thu hẹp rồi chạy lại — Chạm trần 200 dòng: thu hẹp (cửa sổ, host, giá trị) rồi chạy lại, không nới rộng.
- khi lỗi/quá thời gian → dừng giai đoạn — Lỗi hoặc quá thời gian: báo cho người vận hành, không tự thử lại vô hạn.
- khi hết ngân sách → dừng toàn kế hoạch — Hết ngân sách truy vấn hoặc thời gian: dừng toàn kế hoạch và báo phần đã làm.
- khi có ≥ 1 kết quả → tiếp tục — Nhiễu mong đợi trên dịch vụ lộ ra ngoài: chỉ ghi nhận, không coi là xâm nhập.
- khi không có kết quả → tiếp tục

### S2 — Gửi payload khai thác

*Giai đoạn:* `initial_access` · ATT&CK: T1190 · *ý nghĩa:* dấu hiệu nỗ lực khai thác · chạy sau S1

Yêu cầu chứa chuỗi payload, tham số hoặc header đặc trưng của PoC. Chứng minh có nỗ lực khai thác, chưa chứng minh thành công.

| Dấu vết | Giá trị | Nguồn gốc |
|---|---|---|
| uri_pattern | `${sd:k5:-:}` | có trong PoC |
| uri_pattern | `${lower:d}` | có trong PoC |
| uri_pattern | `${lower:/}` | có trong PoC |
| uri_pattern | `${j${k8s:k5:-ND}` | có trong PoC |
| uri_pattern | `${lower:.}` | có trong PoC |
| uri_pattern | `${lower::}` | có trong PoC |

**S2-Q1** — Yêu cầu chứa chuỗi payload / tham số / header đặc trưng của PoC (nguồn `web`, có chuỗi lấy từ PoC)

```spl
search index={{INDEX_WEB}} earliest={{EARLIEST}} latest={{LATEST}} (_raw="*${sd:k5:-:}*" OR _raw="*${lower:d}*" OR _raw="*${lower:/}*" OR _raw="*${j${k8s:k5:-ND}*" OR _raw="*${lower:.}*" OR _raw="*${lower::}*") | stats count by src, dest, uri_path | head {{MAX_ROWS}}
```
Trường kỳ vọng: src, dest, uri_path, count
Hoạt động hợp lệ có thể khớp: Nhật ký truy cập web thường không ghi thân POST và hầu hết header: kết quả rỗng ở đây KHÔNG loại trừ khai thác qua các kênh đó. Công cụ quét an ninh hợp lệ của tổ chức cũng có thể gửi cùng chuỗi.

**Điểm dừng:**
- khi nguồn không có dữ liệu → bổ sung telemetry — Nguồn dữ liệu không có sự kiện nào trong cửa sổ: dừng giai đoạn này; kết quả rỗng KHÔNG có nghĩa là sạch.
- khi kết quả bị cắt ở trần dòng → thu hẹp rồi chạy lại — Chạm trần 200 dòng: thu hẹp (cửa sổ, host, giá trị) rồi chạy lại, không nới rộng.
- khi lỗi/quá thời gian → dừng giai đoạn — Lỗi hoặc quá thời gian: báo cho người vận hành, không tự thử lại vô hạn.
- khi hết ngân sách → dừng toàn kế hoạch — Hết ngân sách truy vấn hoặc thời gian: dừng toàn kế hoạch và báo phần đã làm.
- khi có ≥ 1 kết quả → tiếp tục — Có nỗ lực khớp PoC (chưa chứng minh thành công): ghi nhận, sang giai đoạn sau và pivot theo giá trị quan sát được.
- khi không có kết quả → tiếp tục — Không thấy nỗ lực khớp PoC trong cửa sổ.

### S3 — Dấu hiệu thành công và hậu khai thác

*Giai đoạn:* `execution` · ATT&CK: T1059, T1071, T1505.003 · *ý nghĩa:* dấu hiệu thành công / hậu khai thác · chạy sau S2

Dịch vụ bị khai thác kết nối ra ngoài (DNS/HTTP tới tên miền out-of-band), tạo tiến trình con bất thường hoặc có tệp thực thi mới (webshell). Mọi kết quả khớp cần người săn xem ngay.

| Dấu vết | Giá trị | Nguồn gốc |
|---|---|---|
| oast_domain | `interact.sh` | có trong PoC |
| oast_domain | `dnslog.cn` | có trong PoC |
| oast_domain | `canarytokens.org` | có trong PoC |
| file_name | `login.jsp` | có trong PoC |
| file_name | `3-SNAPSHOT-all.jar` | có trong PoC |
| file_name | `Get-Log4shellVuln.ps1` | có trong PoC |

**S3-Q1** — Truy vấn DNS tới tên miền out-of-band trong PoC (xác nhận khai thác) (nguồn `dns`, có chuỗi lấy từ PoC)

```spl
search index={{INDEX_DNS}} earliest={{EARLIEST}} latest={{LATEST}} (query="*interact.sh*" OR query="*dnslog.cn*" OR query="*canarytokens.org*") | stats count by src, query | head {{MAX_ROWS}}
```
Trường kỳ vọng: src, query, count
Hoạt động hợp lệ có thể khớp: Công cụ kiểm thử an ninh hợp lệ của tổ chức dùng cùng dịch vụ out-of-band.

**S3-Q2** — Kết nối HTTP(S) đi ra tới tên miền out-of-band trong PoC (nguồn `proxy`, có chuỗi lấy từ PoC)

```spl
search index={{INDEX_PROXY}} earliest={{EARLIEST}} latest={{LATEST}} (url="*interact.sh*" OR url="*dnslog.cn*" OR url="*canarytokens.org*") | stats count by src, dest, url | head {{MAX_ROWS}}
```
Trường kỳ vọng: src, dest, url, count
Hoạt động hợp lệ có thể khớp: Công cụ kiểm thử an ninh hợp lệ của tổ chức dùng cùng dịch vụ out-of-band.

**S3-Q3** — Truy cập tệp thực thi do PoC tạo (webshell) (nguồn `web`, có chuỗi lấy từ PoC)

```spl
search index={{INDEX_WEB}} earliest={{EARLIEST}} latest={{LATEST}} uri_path="*login.jsp*" | stats count by src, dest, uri_path, http_method | head {{MAX_ROWS}}
```
Trường kỳ vọng: src, dest, uri_path, http_method, count
Hoạt động hợp lệ có thể khớp: Tên tệp trùng một tệp hợp lệ của ứng dụng: so với nội dung tệp trên máy chủ.

**S3-Q4** — Tệp thực thi do PoC tạo xuất hiện trên máy chủ (nguồn `endpoint`, có chuỗi lấy từ PoC)

```spl
search index={{INDEX_ENDPOINT}} earliest={{EARLIEST}} latest={{LATEST}} (file_name="login.jsp" OR file_name="3-SNAPSHOT-all.jar" OR file_name="Get-Log4shellVuln.ps1") | stats count by dest, user, file_path, file_name | head {{MAX_ROWS}}
```
Trường kỳ vọng: dest, user, file_path, file_name, count
Hoạt động hợp lệ có thể khớp: Quản trị viên hoặc bản cài đặt hợp lệ tạo tệp trùng tên.

**S3-Q5** — Tiến trình con bất thường của dịch vụ bị tấn công (ứng dụng Java) (nguồn `endpoint`, có chuỗi lấy từ PoC)

```spl
search index={{INDEX_ENDPOINT}} earliest={{EARLIEST}} latest={{LATEST}} parent_process_name IN ("java","java.exe","javaw.exe","tomcat*") process_name IN ("sh","bash","dash","zsh","cmd.exe","powershell.exe","pwsh.exe","whoami","curl","wget","nc","ncat") | stats count min(_time) as first_seen max(_time) as last_seen by dest, user, parent_process_name, process_name, process | head {{MAX_ROWS}}
```
Trường kỳ vọng: dest, user, parent_process_name, process_name, process, count
Hoạt động hợp lệ có thể khớp: Quản trị viên hoặc tác vụ bảo trì mở shell từ dịch vụ; so với tiến trình cha và thời điểm. Họ tiến trình cha suy ra từ tên sản phẩm trong CVE: kiểm tra đúng tên tiến trình ở môi trường của bạn.

**Điểm dừng:**
- khi nguồn không có dữ liệu → bổ sung telemetry — Nguồn dữ liệu không có sự kiện nào trong cửa sổ: dừng giai đoạn này; kết quả rỗng KHÔNG có nghĩa là sạch.
- khi kết quả bị cắt ở trần dòng → thu hẹp rồi chạy lại — Chạm trần 200 dòng: thu hẹp (cửa sổ, host, giá trị) rồi chạy lại, không nới rộng.
- khi lỗi/quá thời gian → dừng giai đoạn — Lỗi hoặc quá thời gian: báo cho người vận hành, không tự thử lại vô hạn.
- khi hết ngân sách → dừng toàn kế hoạch — Hết ngân sách truy vấn hoặc thời gian: dừng toàn kế hoạch và báo phần đã làm.
- khi có ≥ 1 kết quả → chuyển IR — Có dấu hiệu khai thác thành công: dừng mở rộng, chuyển IR kèm bằng chứng.
- khi không có kết quả → tiếp tục — Không thấy trong dữ liệu đã quét; vẫn phải xét độ phủ nguồn.

### L1 — Payload JNDI xuất hiện trong log ứng dụng (Log4j ghi lại chuỗi lookup)  ⟵ GỢI Ý CỦA LLM (chỉ chạy nếu người duyệt chấp nhận)

*Giai đoạn:* `initial_access` · ATT&CK: T1190 · *ý nghĩa:* dấu hiệu nỗ lực khai thác

Khi tham số, header hoặc body chứa chuỗi lookup bị Log4j2 ghi log, chính thư viện Log4j sẽ ghi nguyên văn payload vào file log ứng dụng (catalina.out, application log, log ghi ra màn hình của ứng dụng). Đây là nơi duy nhất thấy được payload nằm trong POST body hoặc header mà access log của web server không ghi lại. Kẻ tấn công gửi các biến thể obfuscated như chuỗi jndi lồng nhau, dùng lower, dùng các khối j${k8s:k5:-ND} để vượt WAF, nên log ứng dụng thường chứa cả payload gốc lẫn payload đã biến đổi.

| Dấu vết | Giá trị | Nguồn gốc |
|---|---|---|
| log_message | `${jndi:` | có trong PoC |
| log_message | `${lower:` | có trong PoC |
| log_message | `JndiLookup` | có trong PoC |

**L1-Q1** — Tìm dấu hiệu lookup JNDI trong log ứng dụng để phát hiện cả các trường hợp payload chỉ nằm trong POST body hoặc header (nguồn `app`, có chuỗi lấy từ PoC)

```spl
search index={{INDEX_APP}} earliest={{EARLIEST}} latest={{LATEST}} _raw="*jndi:*" | stats count by host, source | head {{MAX_ROWS}}
```
Trường kỳ vọng: host, source, count
Hoạt động hợp lệ có thể khớp: Các bài kiểm tra bảo mật nội bộ, scanner của team security, hoặc log của chính ứng dụng in ra cấu hình/tài liệu có chứa chuỗi mẫu JNDI cũng khớp. Cần đối chiếu thời điểm và nguồn gửi nếu xác định được.

**L1-Q2** — Tìm stack trace hoặc thông báo lỗi liên quan JndiLookup - dấu hiệu ứng dụng đã cố xử lý lookup JNDI (kể cả khi đã vá hoặc bị chặn mạng) (nguồn `app`, có chuỗi lấy từ PoC)

```spl
search index={{INDEX_APP}} earliest={{EARLIEST}} latest={{LATEST}} _raw="*JndiLookup*" | stats count by host, source, sourcetype | head {{MAX_ROWS}}
```
Trường kỳ vọng: host, source, sourcetype, count
Hoạt động hợp lệ có thể khớp: Một số bản Log4j in cảnh báo JndiLookup khi khởi động hoặc khi tắt tính năng lookup; các lần nâng cấp, vá lỗi và khởi động lại hợp lệ cũng tạo ra các dòng này.

**Điểm dừng:**
- khi nguồn không có dữ liệu → bổ sung telemetry — Nguồn dữ liệu không có sự kiện nào trong cửa sổ: dừng giai đoạn này; kết quả rỗng KHÔNG có nghĩa là sạch.
- khi kết quả bị cắt ở trần dòng → thu hẹp rồi chạy lại — Chạm trần 200 dòng: thu hẹp (cửa sổ, host, giá trị) rồi chạy lại, không nới rộng.
- khi lỗi/quá thời gian → dừng giai đoạn — Lỗi hoặc quá thời gian: báo cho người vận hành, không tự thử lại vô hạn.
- khi hết ngân sách → dừng toàn kế hoạch — Hết ngân sách truy vấn hoặc thời gian: dừng toàn kế hoạch và báo phần đã làm.
- khi có ≥ 1 kết quả → tiếp tục — Có nỗ lực khớp PoC (chưa chứng minh thành công): ghi nhận, sang giai đoạn sau và pivot theo giá trị quan sát được.
- khi không có kết quả → tiếp tục — Không thấy nỗ lực khớp PoC trong cửa sổ.

### L2 — Kết nối đi ra ngoài tới LDAP/RMI và listener của kẻ tấn công  ⟵ GỢI Ý CỦA LLM (chỉ chạy nếu người duyệt chấp nhận)

*Giai đoạn:* `command_and_control` · ATT&CK: T1190, T1071, T1571 · *ý nghĩa:* dấu hiệu thành công / hậu khai thác

Sau khi payload được xử lý, tiến trình Java của ứng dụng bị khai thác mở kết nối ra ngoài tới server LDAP/RMI của kẻ tấn công (thường cổng 1389 hoặc 1099), tải class độc hại qua HTTP và sau đó mở kết nối reverse shell về listener (ví dụ cổng 9001). Log DNS và proxy không phủ hết các trường hợp này vì kẻ tấn công có thể dùng IP trực tiếp hoặc miền riêng; log flow/firewall của network là nơi thấy được luồng kết nối thực tế.

| Dấu vết | Giá trị | Nguồn gốc |
|---|---|---|
| network | `dest_port=1389` | suy luận (không thấy nguyên văn trong PoC) |
| network | `dest_port=1099` | suy luận (không thấy nguyên văn trong PoC) |
| network | `dest_port=9001` | suy luận (không thấy nguyên văn trong PoC) |
| url_scheme | `ldap://` | có trong PoC |

**L2-Q1** — Phát hiện máy chủ nội bộ mở kết nối ra ngoài tới cổng LDAP/RMI không phải domain controller của tổ chức - dấu hiệu tải payload từ server của kẻ tấn công (nguồn `network`, có chuỗi lấy từ PoC)

```spl
search index={{INDEX_NETWORK}} earliest={{EARLIEST}} latest={{LATEST}} dest_port=1389 OR dest_port=1099 OR dest_port=1388 action="allowed" | stats count by src, dest, dest_port | head {{MAX_ROWS}}
```
Trường kỳ vọng: src, dest, dest_port, count
Hoạt động hợp lệ có thể khớp: Các công cụ quản trị danh bạ, ứng dụng Java dùng LDAP tới dịch vụ thư mục nội bộ, hoặc kết nối kiểm thử tới phòng lab cũng dùng các cổng này. Cần kiểm tra dest có thuộc dải IP nội bộ và có phải domain controller đã biết hay không.

**L2-Q2** — Phát hiện kết nối đi ra ngoài tới cổng listener reverse shell từ máy chủ ứng dụng Java - dấu hiệu khai thác thành công (nguồn `network`, có chuỗi lấy từ PoC)

```spl
search index={{INDEX_NETWORK}} earliest={{EARLIEST}} latest={{LATEST}} dest_port=9001 action="allowed" | stats count by src, dest, dest_port, bytes_out, bytes_in | head {{MAX_ROWS}}
```
Trường kỳ vọng: src, dest, dest_port, bytes_out, bytes_in, count
Hoạt động hợp lệ có thể khớp: Một số ứng dụng nội bộ, dịch vụ sao lưu dữ liệu hoặc công cụ giám sát có thể dùng cổng cao 9001 hợp lệ; cần đối chiếu danh sách dịch vụ đã được phê duyệt và kiểm tra luồng dữ liệu hai chiều kéo dài bất thường.

**Điểm dừng:**
- khi nguồn không có dữ liệu → bổ sung telemetry — Nguồn dữ liệu không có sự kiện nào trong cửa sổ: dừng giai đoạn này; kết quả rỗng KHÔNG có nghĩa là sạch.
- khi kết quả bị cắt ở trần dòng → thu hẹp rồi chạy lại — Chạm trần 200 dòng: thu hẹp (cửa sổ, host, giá trị) rồi chạy lại, không nới rộng.
- khi lỗi/quá thời gian → dừng giai đoạn — Lỗi hoặc quá thời gian: báo cho người vận hành, không tự thử lại vô hạn.
- khi hết ngân sách → dừng toàn kế hoạch — Hết ngân sách truy vấn hoặc thời gian: dừng toàn kế hoạch và báo phần đã làm.
- khi có ≥ 1 kết quả → tiếp tục — Có nỗ lực khớp PoC (chưa chứng minh thành công): ghi nhận, sang giai đoạn sau và pivot theo giá trị quan sát được.
- khi không có kết quả → tiếp tục — Không thấy nỗ lực khớp PoC trong cửa sổ.

## Kiểm tra độ phủ nguồn (chạy trước)

Kết quả rỗng chỉ có ý nghĩa khi nguồn có dữ liệu trong cửa sổ.

**C-app** — Kiểm tra nguồn 'app' có dữ liệu trong cửa sổ (rỗng ≠ sạch)

```spl
| tstats count min(_time) as first_seen max(_time) as last_seen where index={{INDEX_APP}} earliest={{EARLIEST}} latest={{LATEST}} by sourcetype | head 20
```

**C-dns** — Kiểm tra nguồn 'dns' có dữ liệu trong cửa sổ (rỗng ≠ sạch)

```spl
| tstats count min(_time) as first_seen max(_time) as last_seen where index={{INDEX_DNS}} earliest={{EARLIEST}} latest={{LATEST}} by sourcetype | head 20
```

**C-endpoint** — Kiểm tra nguồn 'endpoint' có dữ liệu trong cửa sổ (rỗng ≠ sạch)

```spl
| tstats count min(_time) as first_seen max(_time) as last_seen where index={{INDEX_ENDPOINT}} earliest={{EARLIEST}} latest={{LATEST}} by sourcetype | head 20
```

**C-network** — Kiểm tra nguồn 'network' có dữ liệu trong cửa sổ (rỗng ≠ sạch)

```spl
| tstats count min(_time) as first_seen max(_time) as last_seen where index={{INDEX_NETWORK}} earliest={{EARLIEST}} latest={{LATEST}} by sourcetype | head 20
```

**C-proxy** — Kiểm tra nguồn 'proxy' có dữ liệu trong cửa sổ (rỗng ≠ sạch)

```spl
| tstats count min(_time) as first_seen max(_time) as last_seen where index={{INDEX_PROXY}} earliest={{EARLIEST}} latest={{LATEST}} by sourcetype | head 20
```

**C-web** — Kiểm tra nguồn 'web' có dữ liệu trong cửa sổ (rỗng ≠ sạch)

```spl
| tstats count min(_time) as first_seen max(_time) as last_seen where index={{INDEX_WEB}} earliest={{EARLIEST}} latest={{LATEST}} by sourcetype | head 20
```

## Giới hạn và điểm dừng toàn kế hoạch

- Cửa sổ: 14d gần nhất
- Tối đa 30 truy vấn · 200 dòng/truy vấn · 300s/truy vấn · 3600s tổng · 3 vòng · chỉ đọc
- Chỉ chạy truy vấn đọc (search); không ghi, không xoá, không gọi lệnh ngoài, không truy vấn con.
- Mọi truy vấn phải có chỉ mục cụ thể và cửa sổ thời gian rõ ràng; không bao giờ index=* và không bao giờ thiếu earliest/latest.
- Có sự kiện ở giai đoạn 'impact' (lõi): dừng mở rộng và báo người phụ trách IR ngay kèm bằng chứng; người quyết định có mở sự cố hay không.
- Kết quả rỗng chỉ có nghĩa là không thấy trong dữ liệu và cửa sổ đã quét; nguồn không có dữ liệu thì dừng giai đoạn và bổ sung telemetry.
- Gợi ý của LLM (origin llm) chỉ chạy nếu người duyệt chấp nhận, và không bao giờ dùng để leo thang.
- Dừng sau 3 vòng hoặc khi vòng mới không còn dấu vết mới để pivot.

## Cách xác minh kết quả

- **Chuyển IR** khi: một truy vấn của giai đoạn 'impact' trả về ít nhất một sự kiện.
- **Chấp nhận (không có bằng chứng)** khi: mọi truy vấn phát hiện đã chạy (status ok, không bị cắt), mọi truy vấn độ phủ đều có dữ liệu và không giai đoạn nào có sự kiện.
- **Chạy lại có pivot** khi: có sự kiện ở giai đoạn context/indicator hoặc kết quả bị cắt: pivot theo các giá trị quan sát được.
- **Bổ sung dữ liệu** khi: truy vấn độ phủ không có dữ liệu ở một nguồn mà kế hoạch cần.
- Gửi kết quả theo `result.schema.json`; chạy `verify` để nhận quyết định và (nếu cần) kế hoạch vòng kế tiếp.

## Đã loại bỏ / ghi chú của bộ kiểm tra

- note: bỏ user_agent 'Java/.*': giống biểu thức chính quy hoặc biến trong mã PoC, không phải giá trị thật
- note: bỏ user_agent 'Mozilla/5.0 (Windows NT 10.0; Win64; x64': quá ngắn hoặc có ký tự không an toàn để nhúng vào truy vấn

> Kế hoạch là gợi ý hỗ trợ quyết định; người săn mối đe dọa quyết định cuối cùng.
