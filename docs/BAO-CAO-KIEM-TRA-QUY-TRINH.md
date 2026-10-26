# Báo cáo kiểm tra quy trình Prepare-only v0.4 trên nhiều PoC

Ngày chạy: 2026-10-20. Model LLM duy nhất dùng: `deepseek-flash`. Không có Splunk thật nên không truy vấn nào được chạy trên dữ liệu thật.
Dữ liệu kèm theo: [`results/prepare-multi-poc-v04/`](../results/prepare-multi-poc-v04/) (mỗi PoC có `plan.md`, `RUNBOOK.md`, `plan.json`, `check.txt`).

## 1. Đã thử gì

Bốn CVE công khai, chọn để khác họ sản phẩm và khác kiểu dấu vết, không dùng dữ liệu BOTS v1:

| PoC | Họ sản phẩm | Điểm đặc trưng | Cấu hình chạy |
|---|---|---|---|
| Log4Shell (CVE-2021-44228) | Java | payload `${jndi:...}` nhiều biến thể, callback OAST | flash, `--no-peak` |
| Spring4Shell (CVE-2022-22965) | Java | tham số `class.module.classLoader...`, webshell `.jsp` | flash, `--no-peak` |
| Apache httpd path traversal (CVE-2021-41773) | httpd | payload nằm ngay trong đường dẫn (`.%2e/%2e%2e`) | flash, `--no-peak` |
| ProxyLogon (CVE-2021-26855) | IIS / Exchange | PoC là mã C# và scanner, ít chuỗi payload | flash + PEAK (đo token), rồi `--offline` để kiểm tra phần lõi sau sửa |

Thêm một ca xấu: CVE không tồn tại (CVE-2099-0001), không có PoC.

## 2. "Quy trình đạt chuẩn" là gì

Định nghĩa thành mã trong `src/hunting/plan/conformance.py`, chạy bằng `python main.py check --plan plan.json --fuzz 300`
(`--list` in lại bảng này). Có 20 quy tắc; FAIL nghĩa là quy trình bị phá, WARN là ghi chú chất lượng.

**Kế hoạch (kiểm tĩnh, P1–P14)**

| Mã | Quy tắc |
|---|---|
| P1 | Mọi truy vấn qua lại `check_spl` cho ra đúng chính nó; truy vấn tiến trình trên endpoint lọc theo tiến trình cha |
| P2 | Không `index=*`, không chỉ mục chữ, không mốc thời gian chèn sẵn; có `head {{MAX_ROWS}}`; độ phủ có `head` nhỏ |
| P3 | Giai đoạn lõi theo thứ tự S1 ngữ cảnh → S2 nỗ lực → S3 hậu khai thác; chỉ S3 có điểm dừng `escalate` |
| P4 | Mọi giai đoạn có điểm dừng no_data, truncated, error, budget_exceeded |
| P5 | Gợi ý LLM: ≤ 2 giai đoạn × 2 truy vấn, nhãn `llm`, mã `L*`, không `escalate` |
| P6 | Mỗi nguồn dùng đến có đúng một truy vấn độ phủ |
| P7 | R0 người duyệt → bind → độ phủ → mỗi truy vấn đúng một bước → cổng người sau mỗi giai đoạn → nộp kết quả → quyết định cuối của người |
| P8 | Bước của gợi ý LLM là tuỳ chọn, bước của lõi thì không |
| P9 | `core_digest` và `plan_digest` khớp với tính lại |
| P10 | Lookback ≤ 90 ngày, chỉ đọc, trần dòng 1..1000 |
| P11 | Không chạy PoC, không dùng dữ liệu nội bộ, đầu vào coi là không tin cậy |
| P12 | Gắn thử (`bind`) thành công cho phần lõi và cả gợi ý LLM; mọi truy vấn đã gắn qua `lint_bound` |
| P13 | Truy vấn lõi có chuỗi lấy nguyên văn từ PoC/CVE (trừ truy vấn tiến trình con suy ra từ họ sản phẩm) |
| P14 | Giai đoạn lõi nào vắng mặt phải được nói ra trong "Việc con người phải tự làm" |

**Xác minh kết quả (kiểm động, V1–V6)**: `fuzz_verify` ném 300 bộ kết quả ngẫu nhiên (trạng thái ok/error/timeout/skipped, số dòng,
bị cắt, độ phủ rỗng, gợi ý LLM được chấp nhận hay không) vào `verify` và kiểm tra các điều luôn phải đúng:

| Mã | Điều luôn đúng |
|---|---|
| V1 | Thiếu người duyệt hoặc sai `plan_digest` thì luôn `REJECT_RESULTS` |
| V2 | `ACCEPT_NO_EVIDENCE` chỉ khi mọi truy vấn lõi chạy ok, 0 dòng, không bị cắt và độ phủ nguồn lõi đều có dữ liệu |
| V3 | Truy vấn giai đoạn impact của lõi có kết quả thì luôn `ESCALATE_AFFECTED` |
| V4 | Kết quả của gợi ý LLM không bao giờ đổi quyết định |
| V5 | Chỉ `REFINE` sinh kế hoạch vòng sau, kế hoạch đó có digest mới, vòng +1 và tự đạt P1–P14 |
| V6 | `human_required` luôn đúng; quyết định luôn thuộc tập đã định |

**Không kiểm được bằng máy** (phải ghi là chưa kiểm chứng): người duyệt có đọc thật không, đội Execute có chạy tuần tự theo runbook không,
tên trường CIM và `tstats` có chạy được trên Splunk của họ không, truy vấn có bắt đúng tấn công không.

## 3. Kết quả

| PoC | Giai đoạn lõi | Gợi ý LLM | Độ phủ | Bước runbook | Việc người phải tự làm | `check` (P1–P14 + fuzz V1–V6) |
|---|---|---|---|---|---|---|
| Log4Shell | S1(2) S2(1) S3(5) | 4 truy vấn | 6 | 27 | 0 | 0 FAIL, 0 WARN |
| Spring4Shell | S1(1) S2(1) S3(3) | 2 | 3 | 19 | 0 | 0 FAIL, 0 WARN |
| Apache httpd | S2(1) S3(1) | 3 | 4 | 17 | 1 (thiếu S1) | 0 FAIL, 0 WARN |
| ProxyLogon | S3(4) | (chạy offline) | 3 | 12 | 2 (thiếu S1, S2) | 0 FAIL, 0 WARN |
| CVE không tồn tại | không dựng được | | | | | từ chối rõ ràng (`[-] no search could be built`, mã thoát 4), không ra kế hoạch rỗng |

Số trong ngoặc là số truy vấn. Mọi kế hoạch đều đạt 20/20 quy tắc sau khi sửa các lỗi ở mục 4. Trước khi sửa, kế hoạch ProxyLogon đầu tiên
**không đạt** (P14: thiếu S2 mà không nói ra), đúng là trường hợp quy tắc này sinh ra để bắt.

**Điều rút ra về hành vi theo từng ca**
- Log4Shell và Spring4Shell cho đủ ba pha; PoC giàu chuỗi payload.
- Apache: PoC chỉ có đường dẫn traversal. Trước khi sửa, đường dẫn này bị xếp nhầm vào S1 (nhiễu nền, điểm dừng "ghi nhận rồi tiếp tục"); sau sửa nằm ở S2 (nỗ lực khai thác).
- ProxyLogon: ba kho PoC đọc được (scanner đa mục tiêu, mã C#) không chứa dấu hiệu khai thác đặc trưng (đường dẫn `/ecp/...`, header SSRF). Phần lõi chỉ có S3 và kế hoạch nói thẳng S1, S2 trống. Đây là giới hạn của "PoC ra kế hoạch", không phải của model: lõi không bịa dấu vết không có trong PoC.

## 4. Lỗi tìm được khi kiểm tra và đã sửa

| Lỗi | Tìm bằng cách nào | Sửa |
|---|---|---|
| `ACCEPT_NO_EVIDENCE` dù một truy vấn báo `truncated=true` với 0 dòng | **fuzz** (V2) | `verify` coi kết quả bị cắt là không đủ để kết luận "không thấy", ghi vào `protocol_issues` |
| Vòng pivot có truy vấn shell trên endpoint không lọc tiến trình cha | **fuzz** (V5 gọi lại P1) | lấy họ tiến trình cha từ truy vấn lõi; không có thì bỏ truy vấn thay vì đoán |
| Đường dẫn quá chung (`/all`, `/Request`, `/script`) thành `uri_path="*/all*"` khớp gần như mọi log | chạy ProxyLogon | danh sách đường dẫn quá chung bị loại, ghi vào "Đã loại bỏ" |
| `file_name="svchost.exe"` (tệp hệ thống có trên mọi máy) trong truy vấn lõi | chạy ProxyLogon | danh sách tệp hệ thống bị loại |
| Thẻ đóng XML `</Request>` bị trích thành đường dẫn `/Request` | chạy ProxyLogon | regex trích đường dẫn bỏ qua ký tự `<` đứng trước |
| Đường dẫn mang payload (`.%2e/%2e%2e`) bị xếp ở giai đoạn ngữ cảnh | chạy Apache | đường dẫn có dấu hiệu traversal/injection chuyển sang S2 |
| Giai đoạn lõi vắng mặt không được nói ra | chạy ProxyLogon | quy tắc P14 và mục "Việc con người phải tự làm" |
| Giai đoạn gợi ý LLM đã chấp nhận nhưng truy vấn lỗi vẫn hiện `CLEAR` | đọc mã (không do fuzz) | hiện `INCOMPLETE`, và không bao giờ ảnh hưởng quyết định |
| Thông báo lỗi khi không dựng được truy vấn nhắc việc không liên quan | chạy CVE không tồn tại | thông báo nêu cảnh báo tình báo trước |

Hai điều fuzz báo ban đầu (thứ tự giai đoạn và `grounded` của vòng pivot) là **giả định quá chặt của bộ kiểm tra**, không phải lỗi của sản phẩm;
tôi sửa bộ kiểm tra để miễn cho kế hoạch pivot.

## 5. Từ PoC ra kế hoạch: có tách chuỗi tấn công không?

Cách làm hiện tại:

1. **Thu**: NVD cho mô tả, sản phẩm, phiên bản, cờ KEV; GitHub cho tối đa 3 kho nhiều sao, mỗi kho tối đa 6 tệp (README, mã khai thác, mẫu nuclei).
2. **Trích dấu vết** bằng biểu thức chính quy, gắn theo *loại*: `user_agent`, `http_path`, `uri_pattern` (cú pháp `${...:...}`), `http_param`, `http_header`, `oast_domain`, `file_name`, `command`...
3. **Xếp vào ba pha cố định theo loại dấu vết** (mã, không dùng LLM, `plan/core.py`):

| Pha | Ý nghĩa | Lấy từ loại dấu vết | Điểm dừng khi có kết quả |
|---|---|---|---|
| S1 (T1595) | thăm dò, nhiễu nền | `user_agent`, `http_path` thường | ghi nhận, tiếp tục |
| S2 (T1190) | nỗ lực khai thác | `uri_pattern`, `http_param`, `http_header`, đường dẫn có payload | ghi nhận, pivot ở vòng sau |
| S3 (T1059/T1071/T1505.003) | thành công / hậu khai thác | `oast_domain` (DNS và proxy), `file_name` (webshell, tệp thả xuống), tiến trình con của dịch vụ bị tấn công | **leo thang, chuyển IR** |

4. **LLM (tuỳ chọn)** thêm tối đa 2 giai đoạn × 2 truy vấn ở chỗ lõi chưa phủ (log ứng dụng, mạng, proxy), có nhãn, người chấp nhận.

Vậy trả lời thẳng:
- **Không chỉ dựa vào dấu hiệu cuối.** Mỗi pha có truy vấn riêng, nên một cuộc tấn công bị bắt ở nhiều điểm (quét, payload, callback, tệp, tiến trình con), và pha cuối mới là cơ sở leo thang.
- **Nhưng cũng chưa phải tách chuỗi tấn công đúng nghĩa.** Pha được gán theo *loại dấu vết*, không theo việc hiểu luồng của riêng PoC. Hệ thống không đọc mã PoC để dựng chuỗi như
  "chèn payload → máy chủ truy vấn JNDI → kết nối LDAP/RMI → tải lớp từ xa → thực thi". Bước giữa chỉ được phủ khi PoC có dấu vết của nó hoặc LLM gợi ý (ví dụ cổng 1389/1099, tải `.class`).
- Ba pha chưa phủ bám trụ, điều khiển lâu dài, di chuyển ngang, rút dữ liệu.
- Khi PoC thiếu một loại dấu vết, pha đó **trống và được nói ra** (ProxyLogon), không được bịa.

## 6. Lấy chỉ mục Splunk như thế nào

**Thủ công, hệ thống không tự lấy.**
- Kế hoạch chỉ biết 7 loại nguồn trung lập (`web`, `proxy`, `endpoint`, `network`, `dns`, `auth`, `app`) và tên trường theo CIM. Nó không biết chỉ mục thật nào của tổ chức bạn.
- Người duyệt ánh xạ bằng `python main.py bind --plan plan.json --map web=<chỉ mục> --map dns=<chỉ mục> ... --earliest ISO --latest ISO`. Người đó là quản trị Splunk hoặc đội Execute.
- Hệ thống không kết nối Splunk (bộ nối Splunk đã gỡ, mã cũ ở commit `4dace56`) vì hướng Prepare-only không chạm hệ thống nội bộ.
- `bind` chặn ánh xạ nguy hiểm: `*`, `_internal`, thiếu một nguồn, tên sai định dạng.
- Ánh xạ **đúng hay sai** được kiểm bằng truy vấn độ phủ `C-*` (`tstats`) chạy trước mọi truy vấn khác: chỉ mục sai thì rỗng, và `verify` trả `COLLECT_DATA`, không trả "sạch".

Chưa làm (đề xuất): tệp ánh xạ dùng lại (`--map-file`) do đội Execute giữ; khám phá chỉ mục (ví dụ `| eventcount summarize=false index=*` hoặc REST) phải chạy ở phía họ,
kết quả trả về dưới dạng tài liệu "kiểm kê" riêng, không cho công cụ này tự kết nối.

## 7. Token đốt bao nhiêu cho một lượt

Số liệu do bộ đếm của hệ thống ghi từ phản hồi API (`deepseek-flash`), gồm prompt và completion:

| Cấu hình | Lời gọi LLM | Token | Thời gian |
|---|---|---|---|
| Log4Shell, `--no-peak` | 2 | 15.976 | 55 giây |
| Spring4Shell, `--no-peak` | 2 | 17.390 | 71 giây |
| Apache httpd, `--no-peak` | 2 | 14.022 | 47 giây |
| ProxyLogon, **có PEAK** | 7 | **104.434** | 4 phút 31 giây |
| `--offline`, `bind`, `check`, `verify`, vòng `REFINE` | 0 | **0** | tức thì |

- Một lượt đầy đủ = lập kế hoạch (LLM) + gắn chỉ mục + chạy Splunk (người/đội Execute) + `verify` (mã). **Chỉ bước lập kế hoạch tốn token**, khoảng 14–17 nghìn khi bỏ PEAK, khoảng 100 nghìn khi có PEAK.
- PEAK ước chiếm khoảng 80% token của lần chạy có PEAK (so với 14–17 nghìn khi bỏ PEAK; hai CVE khác nhau nên chỉ là ước lượng). Lần chạy cũ trước khi đổi thiết kế (Log4Shell, PEAK, Nemotron) tốn 375.916 token, 18 lời gọi, khoảng 10 phút.
- Vòng pivot không tốn token vì truy vấn pivot sinh từ mẫu cố định.
- Chưa quy ra tiền vì giá phụ thuộc bảng giá của nhà cung cấp.
- Kết quả chạy Splunk và dữ liệu nội bộ **không** đi vào LLM.

## 8. Hạn chế và chưa kiểm chứng

- Chưa có Splunk thật và chưa có đội Execute thật: SPL, `tstats`, tên trường CIM, hiệu năng trên chỉ mục lớn đều chưa chạy.
- Mới thử 4 CVE, một model (`deepseek-flash`). Chưa đo chất lượng gợi ý LLM (chúng qua bộ kiểm tra nhưng chưa biết có bắt đúng tấn công).
- Phần lõi hẹp: chỉ bắt được dấu vết có trong PoC đọc được. Ví dụ Log4Shell vẫn giữ `/Exploit`, `/poll`, `/register` trong S1 dù đó là đường dẫn của máy chủ phụ của kẻ tấn công, không phải thứ nạn nhân nhận (ghi chú trong plan).
- `check` chứng minh kế hoạch đúng *quy trình*, không chứng minh *đúng nội dung phát hiện*.

## 9. Gợi ý cách trả lời khi bị hỏi

**"Không phụ thuộc model?"** Phần quyết định (giai đoạn, truy vấn, điểm dừng, giới hạn) do mã dựng từ PoC nên giống hệt với mọi model, kể cả không model; có `core_digest` làm chứng. Đã đo ở 5 cấu hình (không LLM, khoá hỏng, 3 model). LLM chỉ thêm gợi ý có nhãn, người chấp nhận từng cái, không đổi quyết định. Cái chưa giống nhau là *chất lượng gợi ý*, và tôi nói rõ điều đó.

**"Quy trình thực hiện plan?"** Mỗi kế hoạch có `RUNBOOK` do mã sinh: người duyệt (R0) → gắn chỉ mục/thời gian (bind) → độ phủ → từng truy vấn một bước → cổng người sau mỗi giai đoạn → nộp kết quả có chữ ký → người quyết định. 20 quy tắc được máy kiểm (`check`), trong đó 6 quy tắc của `verify` được thử bằng 300 bộ kết quả ngẫu nhiên mỗi plan. Máy không kiểm được việc người có đọc thật.

**"Query đạt chuẩn?"** Hai lớp kiểm: `check_spl` lúc lập và `bind`+`lint_bound` lúc gắn. Cấm `index=*`, bắt buộc chỉ mục thật, mốc thời gian tuyệt đối ≤ 90 ngày không ở tương lai, `head N`, cấm lệnh ngốn bộ nhớ. Bị từ chối thì từ chối cả lô. Chưa chạy trên Splunk thật.
