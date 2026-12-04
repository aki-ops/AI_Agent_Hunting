# Chương 4. Thiết kế hệ thống

## 4.1. Tổng quan kiến trúc

Hệ thống gồm ba nhóm thành phần ứng với ba pha PEAK, cộng một lớp hạ tầng LLM dùng chung. Hình 2 trình bày các mô-đun và luồng dữ liệu chính.

![Kiến trúc tổng thể của hệ thống](assets/fig-2-architecture.png)

- **Nhóm Prepare** (`prepare.py`, `llm.py`): gọi PEAK Assistant để sinh bảng ABLE và kế hoạch săn. Đây là nơi duy nhất mã của hệ thống gọi vào thư viện PEAK Assistant.
- **Nhóm Execute** (`poc/`, `adapters/`): nạp PoC, chạy các vị từ literal qua adapter, tinh chỉnh tối đa một lượt, ghi sổ cái (ledger). Không có LLM trong việc khớp bản ghi.
- **Nhóm Act** (`recommend.py`, `poc/judge.py`, `report.py`, `act/`): tính độ phủ nguồn, sinh khuyến nghị bằng luật tất định, hỏi judge và advisor (tuỳ chọn), xuất báo cáo, bản nháp SPL, backlog và ghi chú cho các bên liên quan.
- **Lớp LLM dùng chung** (`llm.py`): biến cấu hình trong `.env` thành cấu hình mô hình của PEAK, và cung cấp một bộ gọi đồng bộ cho judge và advisor, để mọi lần gọi đều đi qua cùng một đường và cùng một chính sách gọi lại.

## 4.2. Luồng xử lý một PoC

Hình 3 trình bày luồng tám bước khi chạy một PoC. Các bước 2 và 7 là các bước có LLM; khi không có LLM, chúng được bỏ qua và phần còn lại không đổi.

![Luồng xử lý một PoC](assets/fig-3-flow.png)

1. **Nạp PoC và kiểm tra cổng Prepare.** PoC phải có chủ đề, hành vi, vị trí, bằng chứng, phạm vi, thời lượng tối đa, kế hoạch và tài liệu nghiên cứu (trường actor được để trống). Thiếu một trường thì PoC bị từ chối trước khi chạm vào telemetry.
2. **PEAK Prepare.** Dựng đầu vào cho PEAK từ PoC và từ mô tả telemetry của adapter, gọi `able_table` rồi `plan_hunt`.
3. **Thực thi vị từ.** Mỗi bước của PoC được thực hiện qua adapter bằng phép tìm văn bản thô (quét tối đa 2.000 hàng), rồi bộ lọc đúng toán tử được áp dụng lên trường đích; tối đa 100 hàng được giữ làm bằng chứng và tổng số hàng khớp được ghi lại. Ngoài vị từ, truy vấn còn chịu phạm vi suy ra từ ABLE **của PoC** (host từ `able.location`, các chuỗi cụ thể từ `able.behavior` và `able.evidence`); phạm vi này được hiển thị trong báo cáo.
4. **Tinh chỉnh.** Tối đa một lượt: nếu mọi hit đến từ đúng một máy thì chạy lại các bước còn lại trên máy đó; nếu rỗng thì chạy lại đúng các vị từ gốc. Toán tử không bao giờ bị nới (EQUALS không thành CONTAINS).
5. **Độ phủ nguồn.** Với mỗi `source_kind` của các bước, đếm số bản ghi của nguồn đó trong cửa sổ và trong phạm vi host của PoC, đồng thời liệt kê các loại sự kiện thực có. Nếu nguồn có dữ liệu nhưng không có bản ghi nào trong phạm vi host, hệ thống chạy lại PoC một lần không lọc host (thư mục `unscoped_probe/`) để phân biệt "host này không ghi nguồn" với "không có hoạt động ở đâu cả".
6. **Luật khuyến nghị.** Tính `disposition` và `confidence` từ bằng chứng, độ phủ và nhận định judge.
7. **Judge và advisor.** Judge chỉ chạy khi có bản ghi khớp. Advisor luôn chạy nếu có LLM, nhận kế hoạch PEAK và tóm tắt bằng chứng, và trả về bước tiếp theo, câu hỏi và rủi ro.
8. **Báo cáo.** Ghi `recommendation.md`, `recommendation.json`, bản nháp SPL và các tệp phụ.

## 4.3. Mô hình dữ liệu

### 4.3.1. PoC

PoC là cấu trúc bất biến gồm hai phần. Phần Prepare: `topic`, `actor`, `behavior`, `location`, `evidence`, `research_refs`, `scope`, `max_duration`, `plan`. Phần thực thi: danh sách `steps` (mỗi bước có `step_id`, `description`, `target_field`, `op`, `value`, `source_kind`), danh sách `fallbacks`, `references` và `expected_chain`. Hệ thống bổ sung `time_window` làm cửa sổ mặc định.

Sáu toán tử được hỗ trợ: `EQUALS`, `CONTAINS`, `STARTS_WITH`, `ENDS_WITH`, `MATCHES` (biểu thức chính quy) và `EXISTS`. Bốn toán tử đầu so sánh không phân biệt hoa thường; `EQUALS` còn khớp theo tên tệp cuối đường dẫn (ví dụ `C:\Windows\...\powershell.exe` khớp `powershell.exe`) nhưng không khớp `splunk-powershell.exe`.

### 4.3.2. Kết quả thực thi và bằng chứng

`PocHuntResult` giữ danh sách `StepResult` (số hàng và các hàng của từng bước), danh sách bước đã khớp, nhận định judge (nếu có), nhật ký tinh chỉnh và đường dẫn sổ cái. `EvidenceSummary` là bản tóm tắt phục vụ khuyến nghị: với mỗi bước có số hàng khớp và số bản ghi nguồn trong cửa sổ; ngoài ra có thời điểm đầu và cuối của hit, các giá trị xoay trục hàng đầu (máy, người dùng, IP, tên miền), giá trị phổ biến của các trường đích và tối đa năm hàng mẫu. `EvidenceSummary` còn mang phạm vi truy vấn thực tế (`scope`), số bản ghi khớp tổng và cờ bị cắt của từng bước, cơ cấu loại sự kiện của nguồn, các host thực sự ghi nguồn khi phạm vi host rỗng, và kết quả chạy lại không lọc host (`unscoped_probe`).

### 4.3.3. Khuyến nghị

`Recommendation` là đầu ra cuối. Các trường chính và ý nghĩa:

Bảng: Các trường của Recommendation
| Trường | Ý nghĩa |
|---|---|
| `disposition` | Một trong năm giá trị: `ESCALATE_TO_IR`, `INVESTIGATE_FURTHER`, `TUNE_POC_OR_CLOSE`, `COLLECT_DATA_THEN_RERUN`, `CLOSE_WITH_CAVEAT` |
| `confidence` | `HIGH`, `MEDIUM` hoặc `LOW` |
| `reasons` | Các lý do tất định dẫn tới kết luận |
| `caveats` | Giới hạn của kết luận (độ phủ, biến thể, cửa sổ, thành công chưa chứng minh) |
| `options` | Các lựa chọn xếp hạng cho người quyết định, mỗi lựa chọn có việc cần làm |
| `judge` | Nhận định tham khảo của LLM (nếu có) |
| `next_steps`, `questions_for_hunter`, `risks` | Phần advisor tạo, tối đa năm mục mỗi loại |
| `decision_required` | Luôn bằng đúng |

## 4.4. Lớp cầu nối PEAK Assistant

PEAK Assistant cung cấp các hàm bất đồng bộ độc lập, nên lớp cầu nối chỉ cần dựng đúng đầu vào, gọi, kiểm tra đầu ra và xử lý lỗi. Đầu vào được dựng như sau:

- **Giả thuyết:** tên PoC ghép với phần tóm tắt.
- **Tài liệu nghiên cứu:** dựng từ chủ đề, tài liệu tham khảo, tham chiếu MITRE, chuỗi quan sát kỳ vọng và các vị từ do nhà phân tích viết. Với tuỳ chọn `--research`, tác tử `researcher` của PEAK được dùng thay thế (cần máy chủ MCP nghiên cứu).
- **Tài liệu dữ liệu cục bộ và khám phá dữ liệu:** mô tả do adapter sinh ra (`describe_data`): tên bảng, các cột, các loại sự kiện, số dòng và khoảng thời gian của từng loại. Trong cài đặt gốc của PEAK, tài liệu này đến từ bước khám phá dữ liệu qua máy chủ MCP của Splunk; đồ án thay bằng mô tả trực tiếp từ adapter.
- **Ngữ cảnh cục bộ:** một đoạn văn bản cố định nói rõ rằng hunt chạy bằng bộ thực thi tất định, mỗi bước là một vị từ literal, các toán tử và quy tắc phân biệt hoa thường, LLM không tạo bằng chứng, và kế hoạch phải nói rõ chỗ nào dữ liệu hiện có không trả lời được. Ngữ cảnh này làm cho kế hoạch do PEAK viết bám vào năng lực thật của hệ thống thay vì giả định một Splunk đầy đủ.

Hình 4 mô tả chính sách lỗi. Mỗi bước (ABLE, kế hoạch) được gọi lại tối đa ba lần với khoảng chờ 3, 10 và 25 giây. Nếu cả cuộc Prepare thất bại, thử lại một lần nữa toàn bộ. Nếu vẫn thất bại, hệ thống dùng bảng ABLE và kế hoạch dựng từ chính PoC, ghi nguyên nhân vào `peak.notes` và đánh dấu `used_peak = false`. Việc săn không bị gián đoạn.

![Xử lý lỗi của lớp LLM](assets/fig-5-errors.png)

## 4.5. Bộ thực thi và adapter

### 4.5.1. Khớp hai tầng

Adapter CDB thực hiện phép tìm văn bản thô: mỗi giá trị tìm kiếm được so khớp bằng `LIKE` trên các cột văn bản (`raw_ref`, `cmdline`, `image`, `file_path`, `domain`, `user`, `host`, `native_type`) với tham số hoá an toàn. Phép tìm này có chủ ý rộng để không bỏ sót. Sau đó bộ thực thi áp dụng toán tử thật của bước lên đúng trường đích. Thiết kế hai tầng này sinh ra từ một lỗi thực tế: khi chỉ dùng `LIKE`, vị từ `image EQUALS powershell.exe` khớp luôn cả `splunk-powershell.exe` và tạo 100 báo động giả trên 4,38 triệu dòng; bộ lọc chính xác ở tầng hai đưa tỷ lệ này về không.

**Giới hạn hàng và quét.** Nếu adapter chỉ trả 100 hàng rồi mới lọc, các hàng khớp đúng có thể nằm ngoài 100 hàng đầu và bị bỏ sót; một kiểm tra thực tế cho thấy bước `EQUALS` của PoC Joomla chỉ còn 99 hàng vì một hàng trong 100 hàng đầu bị bộ lọc loại, trong khi tổng số khớp thật lớn hơn nhiều. Vì vậy mỗi bước quét tối đa `SCAN_LIMIT = 2000` hàng, áp dụng toán tử, rồi giữ `ROW_CAP = 100` hàng đầu làm bằng chứng và lưu `matched_total`. Cờ `scan_truncated` cho biết lượt quét chạm giới hạn, nghĩa là tổng chỉ là cận dưới (báo cáo ghi `≥`).

**Hai toán tử cần xử lý riêng ở tầng truy xuất.** `MATCHES` không thể đưa nguyên biểu thức chính quy vào `LIKE` (dấu `.` hay `\d` sẽ không khớp gì); hệ thống chỉ dùng đoạn literal bắt buộc dài nhất của biểu thức (ví dụ `acunet` cho `acunet.x-\d+`) để thu hẹp, và bỏ thu hẹp nếu biểu thức có phép chọn `|`. `EXISTS` được đẩy xuống SQL thành điều kiện "trường khác rỗng" để giới hạn hàng không che mất kết quả.

### 4.5.2. Độ phủ nguồn

Mỗi bước khai báo `source_kind` (`process`, `web`, `dns`, `authentication`, `file`, `smb`). Adapter ánh xạ loại nguồn sang các giá trị `native_type` tương ứng và có ba truy vấn có tham số: đếm bản ghi trong cửa sổ (tuỳ chọn theo host), liệt kê loại sự kiện `native_type/event_id` kèm số lượng, và liệt kê các host thực sự ghi nguồn. Nếu adapter không có các phương thức này (như adapter Splunk hiện tại), độ phủ được ghi là "không kiểm tra được", và luật khuyến nghị hạ độ tin cậy tương ứng.

**Phạm vi host ngầm.** Hàm `able_drive` suy ra một host từ `able.location` (token đầu tiên trông giống tên máy, ví dụ `we1149srv`), một tài khoản từ `able.actor` và các literal cụ thể từ `able.behavior`/`able.evidence`; chúng được thêm vào mọi bước. Đây là hành vi có chủ ý của thiết kế Execute từ phiên bản trước nhưng không hiển thị trong predicate, nên đồ án bổ sung ba biện pháp: (i) báo cáo ghi rõ phạm vi thực tế; (ii) độ phủ được đếm cả trong phạm vi host; (iii) khi phạm vi host không có dữ liệu mà cửa sổ có, hệ thống chạy lại không lọc host. Lý do cần cả ba được nêu ở mục 7.2.2: trong dữ liệu thực nghiệm, máy được nêu trong `location` của cả ba PoC rỗng không ghi nguồn tương ứng, nên các PoC này chưa từng thực sự tìm kiếm trên dữ liệu nào.

### 4.5.3. Giới hạn cửa sổ và thời lượng

Trường `max_duration` làm hai việc: cắt cửa sổ telemetry dài hơn thời lượng này về phần cuối, và đặt hạn cho lượt tinh chỉnh. Cửa sổ cụ thể lấy từ `--window` hoặc từ `time_window` của PoC.

## 4.6. Bộ luật khuyến nghị

### 4.6.1. Các disposition

- `ESCALATE_TO_IR`: chuỗi khớp đủ và judge nhận định có dấu hiệu độc hại với độ tin cậy từ 0,7.
- `INVESTIGATE_FURTHER`: có bản ghi khớp nhưng chuỗi chưa đủ, hoặc ngữ cảnh chưa chứng minh.
- `TUNE_POC_OR_CLOSE`: chuỗi khớp đủ nhưng judge thấy hoạt động hợp lệ; nên thêm điều kiện loại trừ hoặc đóng.
- `COLLECT_DATA_THEN_RERUN`: không có hit và có nguồn cần thiết với 0 bản ghi trong cửa sổ (hoặc 0 bản ghi trong phạm vi host mà không có lần chạy lại không lọc host); không có dữ liệu thì không có kết luận.
- `CLOSE_WITH_CAVEAT`: không có hit trong khi nguồn có dữ liệu; có thể đóng nhưng phải ghi rõ giới hạn.

### 4.6.2. Cây quyết định

![Cây quyết định của luật khuyến nghị](assets/fig-4-decision.png)

Bảng: Luật xác định khuyến nghị và độ tin cậy
| Điều kiện | Khuyến nghị | Tin cậy |
|---|---|---|
| Mọi bước khớp, judge TRUE_POSITIVE ≥ 0,7 | `ESCALATE_TO_IR` | HIGH nếu judge ≥ 0,8 và PoC có bước kiểm tra kết quả; ngược lại MEDIUM |
| Mọi bước khớp, judge FALSE_POSITIVE ≥ 0,7 | `TUNE_POC_OR_CLOSE` | MEDIUM |
| Mọi bước khớp, judge không rõ hoặc không có | `INVESTIGATE_FURTHER` | MEDIUM |
| Chỉ khớp một phần | `INVESTIGATE_FURTHER` | LOW (không judge) hoặc MEDIUM |
| Không khớp, một nguồn cần thiết có 0 bản ghi | `COLLECT_DATA_THEN_RERUN` | HIGH |
| Không khớp, nguồn có dữ liệu nhưng 0 bản ghi của host PoC; chạy lại không lọc host vẫn 0 | `CLOSE_WITH_CAVEAT` | MEDIUM |
| Như trên nhưng chạy lại không lọc host có hit ở host khác | `INVESTIGATE_FURTHER` | LOW |
| Không khớp, nguồn có dữ liệu trong phạm vi tìm | `CLOSE_WITH_CAVEAT` | MEDIUM |
| Không khớp, không kiểm tra được độ phủ | `CLOSE_WITH_CAVEAT` | LOW |

### 4.6.3. Lý giải các quyết định thiết kế

**Chuỗi không đầy đủ không bao giờ lên escalate.** Nếu chỉ một phần các bước khớp, giả thuyết về một chuỗi tấn công hoàn chỉnh chưa được ủng hộ, bất kể judge nói gì. Quy tắc này giữ cho một nhận định LLM đơn lẻ không thể đẩy hệ thống tới hành động tốn kém.

**Trần độ tin cậy khi chưa chứng minh thành công.** Một PoC không có bước nào trên trường kết quả (`status`, `action`, `result`, `response`, `outcome`) chỉ chứng minh được có hoạt động tương ứng, không chứng minh được hoạt động đó thành công. Trường hợp này độ tin cậy của `ESCALATE_TO_IR` bị hạ về MEDIUM và lý do được ghi vào báo cáo. Quy tắc xuất hiện từ lần chạy thử đầu tiên: phiên bản đầu của luật cho PoC khai thác Joomla độ tin cậy HIGH dù dữ liệu chỉ có yêu cầu web không có mã trạng thái.

**Judge chỉ đẩy một bậc và chỉ khi tự tin.** Judge dưới 0,7 không thay đổi kết quả. Advisor không thay đổi `disposition` hay `confidence`.

**Thiếu nguồn là kết luận riêng.** Khi một nguồn cần thiết có 0 bản ghi, kết quả được gọi bằng tên riêng chứ không gộp vào "rỗng"; đây là hiện thực trực tiếp của nguyên tắc ở mục 2.5.

**Phạm vi rỗng khác với dữ liệu rỗng.** Nguồn có dữ liệu trong cửa sổ nhưng không có bản ghi của host mà PoC nhắm tới là trường hợp thứ ba, không phải "thiếu nguồn" và cũng không phải "không có hoạt động". Hệ thống không tự chọn một cách đọc: nó chạy lại không lọc host và để kết quả quyết định. Nếu vẫn không có hit, khuyến nghị là đóng kèm cảnh báo (và nói rõ PoC chưa từng được thử trên host đó); nếu có hit ở host khác, khuyến nghị là điều tra với độ tin cậy thấp vì bằng chứng nằm ngoài phạm vi mà PoC khai báo.

### 4.6.4. Lựa chọn xếp hạng

Mỗi khuyến nghị đi kèm danh sách lựa chọn khả dĩ, xếp theo ưu tiên với lựa chọn của luật ở đầu. Với kết quả có bản ghi, các lựa chọn thuộc tập {escalate, điều tra thêm, tinh chỉnh/đóng}; với kết quả rỗng thuộc tập {bổ sung telemetry, đóng kèm cảnh báo}. Văn bản cho lựa chọn escalate nhắc người dùng xác nhận vai trò thật của máy được nêu (nạn nhân, nguồn tấn công hay cảm biến ghi log) trước khi cô lập, vì trong dữ liệu thực nghiệm máy xuất hiện nhiều nhất chính là một máy thu log.

## 4.7. Thiết kế bảo mật và quyền riêng tư

- **Bí mật:** khoá API chỉ nằm trong `.env` và biến môi trường của tiến trình. Tệp `model_config.json` sinh ra chỉ chứa `${LLM_API_KEY}` và `${PEAK_LLM_BASE_URL}`. Đã kiểm tra rằng khoá không xuất hiện trong bất kỳ tệp kết quả nào.
- **Truy vấn:** mọi giá trị đưa vào SQL đều là tham số; tên cột và thao tác đi qua danh sách cho phép (`allowlist`); cửa sổ thời gian được kiểm tra định dạng.
- **Dữ liệu gửi cho LLM:** đây là rủi ro cần nêu rõ. Judge nhận tối đa mười hàng đã rút gọn, advisor nhận bản tóm tắt bằng chứng gồm tối đa năm hàng mẫu và các giá trị phổ biến, và PEAK nhận mô tả cấu trúc dữ liệu cùng kết quả đếm. Nếu endpoint LLM nằm ngoài tổ chức, các đoạn telemetry này rời khỏi môi trường. Có ba lớp giảm thiểu: cảnh báo khi endpoint không nằm trên máy cục bộ; cờ `--redact` thay tên máy, tên người dùng và mọi địa chỉ IPv4 bằng token ổn định (`<HOST_1>`, `<USER_2>`, `<IP_3>`) trong mọi lời nhắc gửi judge và advisor rồi khôi phục trong báo cáo; và với dữ liệu thật nên dùng mô hình cục bộ (Ollama, vLLM, chỉ cần đổi `.env`) hoặc `--offline`. `--redact` không che chuỗi tự do (dòng lệnh, URL, tên miền) và không che văn bản PoC cùng mô tả dữ liệu gửi cho PEAK, nên nó giảm rủi ro chứ không loại bỏ.

- **Vận hành LLM:** các cơ chế sau đều nằm ngoài đường bằng chứng. Bộ đếm `UsageMeter` bọc lời gọi `chat.completions.create` của SDK nên thấy mọi yêu cầu, kể cả của các tác tử PEAK, và ghi tên mô hình thực sự trả lời; `--token-budget` đặt trần token cho mỗi PoC (chạm trần thì lời gọi sau bị từ chối và không được gọi lại); `LLM_MODEL_FALLBACKS` chuyển sang mô hình dự phòng sau khi mô hình chính hỏng hẳn; judge chạy `--judge-votes` lần (mặc định 3) ở temperature 0 và lấy đa số, với độ tin cậy là mức thấp nhất trong nhóm đa số, còn không có đa số thì không đưa ra nhận định nào; kết quả Prepare được lưu theo khoá gồm nội dung PoC, mô tả dữ liệu, mô hình và phiên bản PEAK.
- **Thành phần ngoài:** PEAK Assistant tự công bố là chưa qua kiểm thử bảo mật; hệ thống chỉ nên chạy cục bộ và không mở cổng dịch vụ.

## 4.8. Cấu trúc đầu ra

Mỗi lần chạy tạo một thư mục theo thời gian (hoặc theo `--out`) chứa tệp `summary.md`/`summary.json` tổng hợp và một thư mục con cho mỗi PoC với các tệp sau.

Bảng: Các tệp đầu ra của một PoC
| Tệp | Nội dung |
|---|---|
| `recommendation.md` | Báo cáo cho người quyết định, tiếng Việt |
| `recommendation.json` | Cùng nội dung ở dạng máy đọc, kèm phần thực thi, PEAK và siêu dữ liệu |
| `peak_able.md` | Bảng ABLE do PEAK sinh (hoặc từ PoC khi không dùng PEAK) |
| `peak_hunt_plan.md` | Kế hoạch săn do PEAK sinh |
| `<poc_id>.json` | Sổ cái thực thi: từng bước, số hàng, hàng khớp, nhật ký tinh chỉnh |
| `act/` | Bản nháp SPL và kết quả kiểm tra tĩnh, backlog, ghi chú stakeholder |
| `ir/` | Gói bàn giao cho IR khi có hit |

## 4.9. Thiết kế luồng Prepare-only

### 4.9.1. Tổng quan

Hình 6 trình bày luồng theo năm vùng. Vùng đầu là nguồn công khai. Vùng Prepare (do dự án này làm) gồm bảy bước, trong đó chỉ một bước dùng LLM (PEAK tuỳ chọn và phần gợi ý bổ sung) còn sáu bước là mã tất định, kể cả bước dựng phần lõi của kế hoạch. Giữa Prepare và Execute có hai bước của con người và công cụ: người duyệt kế hoạch (R0) và lệnh `bind`, gắn chỉ mục thật và thời gian tuyệt đối rồi từ chối truy vấn không an toàn. Vùng Execute do đội khác thực hiện; ranh giới dữ liệu nằm ở đây: chỉ `ResultBundle` (kèm `plan_digest` và người duyệt) quay về. Vùng xác minh (`verify`) không dùng LLM. Vùng cuối là các quyết định, chỉ để hỗ trợ người săn.

![Quy trình Prepare-only: từ PoC công khai đến kế hoạch săn, đội Execute chạy, xác minh và vòng pivot](assets/fig-6-prepare-only.png)

Có hai quyết định thiết kế xuyên suốt. Thứ nhất, **mã quyết định, LLM chỉ gợi ý thêm**: phần lõi (giai đoạn, truy vấn, điểm dừng, giới hạn, độ phủ) do mã dựng từ dấu vết trong PoC/CVE; LLM chỉ đề xuất truy vấn bổ sung, mã kiểm tra từng thứ và đánh nhãn. Thứ hai, **dữ liệu đi một chiều**: văn bản công khai đi vào, kế hoạch đi ra, và chỉ kết quả đã được đội thực thi đồng ý trả mới quay lại.

### 4.9.2. Mô hình dữ liệu

Kế hoạch (`HuntPlan`) và kết quả (`ResultBundle`) đều là mô hình Pydantic có `schema_version` và được xuất thành JSON Schema (`plan.schema.json`, `result.schema.json`) để hai đội thống nhất hợp đồng.

Bảng: Các trường chính của `HuntPlan`
| Trường | Ý nghĩa |
|---|---|
| `hypothesis`, `applicability` | Giả thuyết "giả sử PoC này được dùng"; sản phẩm, phiên bản bị ảnh hưởng, điều kiện, khi nào không áp dụng |
| `stages[]` | Giai đoạn tấn công: `phase` (chiến thuật ATT&CK), `technique_ids`, `significance`, `observables[]`, `queries[]`, `stop_conditions[]` |
| `significance` | `context` (nhiễu mong đợi), `indicator` (nỗ lực khớp PoC), `impact` (thành công hoặc hậu khai thác); quyết định điểm dừng mặc định |
| `observables[].basis` | `from_poc` nếu chuỗi có nguyên văn trong văn bản PoC/CVE đã thu thập, ngược lại `inferred` |
| `queries[]` | SPL với placeholder `{{INDEX_*}}`, `{{EARLIEST}}`, `{{LATEST}}`, `{{MAX_ROWS}}`; `data_source`; `grounded`; `benign_notes` |
| `coverage_probes[]` | Truy vấn `tstats` kiểm tra mỗi nguồn có dữ liệu trong cửa sổ (do mã sinh từ mẫu) |
| `limits` | Cửa sổ, số truy vấn, số dòng và thời gian tối đa, số vòng, chỉ đọc |
| `provenance`, `dropped` | Nguồn gốc (không chạy PoC, không dùng dữ liệu nội bộ, mô hình, PEAK); truy vấn bị loại và ghi chú của bộ kiểm tra |

`ResultBundle` gồm `plan_id`, `iteration` và với mỗi truy vấn: `status` (`ok`, `error`, `timeout`, `skipped`), `row_count`, `truncated` và `sample` tối đa 25 dòng. "Kết quả" của một truy vấn là số dòng trả về, nên truy vấn `stats count by ...` trả vài dòng chứ không phải số sự kiện.

### 4.9.3. Kiểm tra truy vấn trước khi rời dự án

Hàm `check_spl` biến một truy vấn do LLM viết thành dạng chuẩn hoặc từ chối. Nguyên tắc là *từ chối trừ khi chắc chắn vô hại*: truy vấn phải bắt đầu bằng `search`, có đúng một `index={{INDEX_*}}` thuộc nhóm cho phép, chỉ dùng lệnh trong danh sách cho phép (không `delete`, `outputlookup`, `sendemail`, `rest`, `join`, `map`), không truy vấn con, không macro, không `$token$`, có bộ lọc ngoài chỉ mục, tối đa 1.500 ký tự và 10 công đoạn. Mã tự gỡ `earliest/latest` do LLM viết, chèn cửa sổ từ placeholder và thêm `head {{MAX_ROWS}}`. Trong Splunk `field="x"` là khớp chính xác, nên mảnh payload như `${jndi:ldap://` sẽ không bao giờ khớp; mã tự bọc `*...*` và ghi chú lại.

Hai quy tắc được thêm vào về sau, sau khi quan sát đầu ra thật.

- **Hậu khai thác phải gắn với dịch vụ bị tấn công.** `whoami` hay một shell do quản trị viên chạy trông y hệt khi chạy qua webshell; chỉ tiến trình cha mới phân biệt được. Do đó truy vấn trên nguồn `endpoint` phải *lọc* theo `parent_process_name` hoặc `parent_process` (nhắc tới trong `stats ... by` không tính). Truy vấn thiếu bị gửi lại để sửa kèm gợi ý (ví dụ `java` với ứng dụng Java, `w3wp.exe` với IIS); còn thiếu thì bị loại và ghi vào `dropped`. Truy vấn về file hay registry được miễn.
- **Chữ lẫn ngôn ngữ khác.** Mô hình miễn phí đôi khi chèn một từ ngoại ngữ vào câu tiếng Việt (`przeciwko`, `tentativa`, `explotación`, `ungewö`). Bộ lọc ký tự CJK/Cyrillic/Ả Rập không bắt được chữ Latin. Mô-đun `language.py` xét từng từ: chữ cái không có trong tiếng Việt lẫn tiếng Anh thì chắc chắn lạ; từ là một âm tiết tiếng Việt hợp lệ (phụ âm đầu, nguyên âm, phụ âm cuối, bỏ dấu thanh) thì tiếng Việt; còn lại phải nằm trong từ vựng tiếng Anh dùng trong kế hoạch, hoặc trong chính văn bản PoC/CVE, hoặc là mã định danh, từ viết tắt, tên riêng, nếu không thì bị gắn cờ. Việc gắn cờ chỉ yêu cầu viết lại một lần và liệt kê từ còn sót; không loại truy vấn.

Một giai đoạn mất hết truy vấn vì bị loại được in cảnh báo trong `plan.md`, và `verify` coi giai đoạn đó là `INCOMPLETE`, không bao giờ `CLEAR`.

### 4.9.4. Xác minh và vòng săn tiếp

`verify` nhận `HuntPlan` và `ResultBundle` và chạy tuần tự các bước sau, không có lời gọi LLM nào.

1. **Giao thức:** `plan_id` khác thì từ chối cả bộ (`REJECT_RESULTS`); truy vấn không có trong kế hoạch bị bỏ qua và ghi lại; mẫu quá 25 dòng bị cắt.
2. **Trạng thái truy vấn:** `HIT`, `ZERO`, `ERROR`, `NOT_RUN`; kết quả bị cắt khi `truncated` hoặc số dòng chạm trần.
3. **Độ phủ:** mỗi truy vấn `C-*` cho biết nguồn có dữ liệu (`present`), rỗng (`empty`) hay chưa biết (`unknown`).
4. **Trạng thái giai đoạn:** `HIT`, `INCOMPLETE`, `NO_DATA`, `CLEAR`.
5. **Quyết định theo thứ tự ưu tiên.**

Bảng: Thứ tự quyết định của `verify`
| # | Điều kiện | Quyết định |
|---|---|---|
| 1 | Giai đoạn `impact` có kết quả và có hành động `escalate` | `ESCALATE_AFFECTED` |
| 2 | Truy vấn của giai đoạn `impact` lỗi hoặc chưa chạy, và không có kết quả | `RERUN_INCOMPLETE` |
| 3 | Có kết quả ở giai đoạn khác | `REFINE`, hoặc `STOP_REVIEW` nếu hết số vòng, không còn giá trị an toàn để pivot |
| 4 | Có giai đoạn `INCOMPLETE` | `RERUN_INCOMPLETE` |
| 5 | Có giai đoạn `NO_DATA` | `COLLECT_DATA` |
| 6 | Còn lại | `ACCEPT_NO_EVIDENCE`, kèm câu "không phải kết luận sạch" |

Vòng `REFINE` lấy từ các truy vấn trúng các giá trị `src`, `dest`/`host`, `user` (mỗi loại tối đa ba giá trị phổ biến nhất, bỏ giá trị đã pivot) và thu cửa sổ về `[sớm nhất − 1 giờ, muộn nhất + 1 giờ]`. Giá trị lấy từ log có thể do kẻ tấn công kiểm soát nên chỉ được nhúng vào truy vấn nếu qua bộ lọc ký tự nghiêm ngặt (`spl_literal`; `9.9.9.9\" | delete` bị loại), và truy vấn pivot vẫn qua `check_spl`. Ba giai đoạn pivot cố định: yêu cầu web từ nguồn tấn công; tiến trình shell hoặc công cụ tải về trên host bị nhắm cùng DNS tới tên miền out-of-band; kết nối đi ra ngoài dải IP riêng cùng hoạt động xác thực. Vòng dừng khi chuyển IR, chấp nhận, hết số vòng tối đa (3) hoặc không còn giá trị mới để pivot.

### 4.9.5. Ranh giới tin cậy

Bảng: Ai tin ai trong luồng Prepare-only
| Dữ liệu | Nguồn | Cách đối xử |
|---|---|---|
| README, mã PoC, mô tả CVE | Internet | Không tin cậy: đặt trong hàng rào `<<< >>>` gắn nhãn "UNTRUSTED DATA"; system prompt yêu cầu bỏ qua mọi chỉ dẫn trong đó |
| Đầu ra của LLM | Mô hình | Không tin cậy: không bao giờ thực thi; qua `check_spl`, đối chiếu `grounded`, quy tắc tiến trình cha, bộ phát hiện ngôn ngữ |
| Điểm dừng, giới hạn, truy vấn độ phủ | Mã của dự án | Sinh từ mẫu, không do LLM quyết định |
| Kết quả thực thi | Đội Execute | Kiểm tra giao thức; giá trị trong mẫu có thể do kẻ tấn công kiểm soát nên chỉ nhúng qua `spl_literal` |
| Yêu cầu HTTP ra ngoài | Dự án | Chỉ GET, https, ba host cho phép; chuyển hướng cũng bị kiểm tra lại từng bước (tối đa ba lần); khoá API chỉ đi cùng yêu cầu tới host của nó |

### 4.9.6. Ba bảo đảm của phiên bản 0.4

![Ba bảo đảm của phiên bản 0.4: độc lập model, người quyết định từng bước, SPL kiểm tra hai lần](assets/fig-7-three-guarantees.png)

**Lõi tất định và gợi ý của LLM.** Mỗi giai đoạn và truy vấn của kế hoạch mang trường `origin`. Phần `core` do mô-đun `plan/core.py` dựng từ các dấu vết đã trích trong văn bản PoC/CVE: giai đoạn S1 (ngữ cảnh: User-Agent, đường dẫn), S2 (nỗ lực khai thác: chuỗi payload, tham số, header), S3 (hậu khai thác: tên miền out-of-band, tệp do PoC tạo, tiến trình con của dịch vụ bị tấn công khi suy ra được họ tiến trình cha từ tên sản phẩm trong CVE). Điểm dừng, giới hạn và truy vấn độ phủ cũng sinh từ mẫu. LLM chỉ được đề xuất tối đa hai giai đoạn bổ sung, mỗi giai đoạn tối đa hai truy vấn, mang `origin="llm"`, đi qua cùng bộ kiểm tra, và không bao giờ có điểm dừng `escalate`. Hình 7 tóm tắt ba bảo đảm và cách thực hiện từng bảo đảm. Hai bản băm tách bạch hai phần: `core_digest` chỉ phủ phần lõi (không đổi theo mô hình), `plan_digest` phủ toàn bộ nội dung người duyệt.

**Quy trình từng bước cho con người.** Từ kế hoạch, `plan/runbook.py` sinh `RUNBOOK.md` không dùng LLM: R0 duyệt kế hoạch, R1 gắn chỉ mục và thời gian, kiểm tra độ phủ, một bước cho mỗi truy vấn (kèm mục "ghi lại" và "dừng nếu"), một cổng quyết định của người sau mỗi giai đoạn, nộp kết quả, quyết định cuối. Kết quả trả về phải nhắc `plan_digest`, `approved_by`, `approved_at`; thiếu hoặc sai thì `verify` trả `REJECT_RESULTS`. Gợi ý của LLM chỉ được tính khi liệt kê trong `accepted_llm_stages`, và kể cả khi đó kết quả chỉ để tham khảo.

**Kiểm tra SPL hai lần.** `check_spl` chạy lúc lập kế hoạch; lệnh `bind` chạy `lint_bound` trên truy vấn sau khi gắn giá trị thật. `bind` chèn mốc thời gian tuyệt đối, từ chối `index=*`, chỉ mục nội bộ, cửa sổ rộng quá 90 ngày hoặc kết thúc trong tương lai, thiếu `head N`, lệnh giữ cả tập kết quả trong bộ nhớ (`eventstats`, `streamstats`, `mvexpand`, `makemv`), nhóm hoặc khử trùng theo `_raw`, `limit=0` và `sort 0`. Việc từ chối là toàn lô: có lỗi nào thì không ghi file nào.

## 4.10. Thiết kế harness nền cho tác tử

### 4.10.1. Vị trí trong kiến trúc

PEAK chia một cuộc săn thành Prepare, Execute và Act. Luồng Prepare-only ở mục 4.9 giao Execute cho một đội khác, nên dự án không thấy cách các truy vấn được chạy và không học được gì từ lần chạy đó. Harness nền lấp khoảng trống này ở quy mô phòng thí nghiệm: nó cho LLM tự dẫn dắt một cuộc tìm kiếm trên telemetry cục bộ (SQLite của BOTS v1) bằng các tool chỉ đọc. Harness **không** thay luồng Prepare-only và không chứa kiến thức săn; nó chỉ biết một vòng lặp, một hợp đồng bước và các tool do người gọi truyền vào. Nhờ vậy cùng một harness dùng được cho cả ba loại săn của PEAK khi bổ sung tool và bước.

### 4.10.2. Vòng lặp và các trần

Mỗi lượt chạy là một vòng `hỏi → kiểm → gọi tool → quan sát → hỏi lại`, dừng khi có `final`, hết số bước, hết ngân sách token, hết hạn toàn task, hoặc model lỗi. Có sáu trần độc lập: số bước (`max_steps`), số lần sửa một lời gọi hỏng (`attempts`), thời gian mỗi tool (`tool_timeout_s`, kèm hook `cancel` để dừng truy vấn SQLite đang chạy), thời gian cả task (`deadline_s`), ngân sách token của tầng LLM, và ngân sách prompt (24.000 ký tự, rút gọn quan sát cũ theo từng mức). Kết quả dài được nén theo cấu trúc thành `_count` + `_sample` kèm câu `n item(s) omitted`, để model biết mình đang không thấy gì thay vì đọc một khối JSON bị cắt trông như đầy đủ.

### 4.10.3. Hợp đồng một bước

Model trả đúng một object JSON, một trong ba dạng: gọi một tool, gọi nhiều tool độc lập trong cùng bước, hoặc kết luận `final` kèm danh sách bằng chứng. Tên tool và tham số được kiểm với đăng ký tool (tham số bắt buộc, tham số lạ, kết quả rỗng không hợp lệ); sai thì lời gọi được gửi lại kèm lý do cụ thể, quá số lần thì lượt chạy dừng với lỗi đọc được. Tool hỏng trả một quan sát `ERROR[mã]` thay vì làm sập vòng lặp, và một lời gọi trùng tool + tham số với bước ngay trước không được chạy lại. Cách này giữ cho lỗi của model và lỗi của tool là hai loại dữ liệu khác nhau trong trace.

### 4.10.4. Ba tầng chỉ đọc

Nhãn `read_only` trên một tool là khai báo, không phải bảo đảm. Với tool SQL, quyền chỉ đọc được ép ở ba tầng: kết nối mở bằng URI `mode=ro`; phiên đặt `PRAGMA query_only`; và một `authorizer` của SQLite chỉ cho `SELECT`, chỉ cho đọc bảng `events`, và chỉ cho các hàm vô hại. Thêm vào đó, câu lệnh được dựng trong mã (không nhận cả câu SQL), nên không chèn được câu lệnh thứ hai; các toán tử tập hợp `UNION`/`INTERSECT`/`EXCEPT` bị chặn để một dòng không thể tự bịa ra bản ghi; `LIMIT` bị kẹp; và tool đếm chỉ nhóm theo cột trong danh sách cho phép. Hệ quả là một prompt injection trong dữ liệu không thể sửa hay xoá telemetry, cùng lắm làm sai câu trả lời — mà câu trả lời thì còn bị kiểm bằng chứng ở mục sau.

### 4.10.5. Bằng chứng và kiểm grounding

Kết luận `final` phải kèm `evidence`: mỗi mục là một cặp `obs_id` (định danh của một quan sát đã ghi trong lượt chạy) và `quote` (đoạn trích phải xuất hiện trong chính quan sát đó). Một bộ kiểm tất định chạy ngay sau khi model trả lời: thiếu bằng chứng khi đã có quan sát, `obs_id` không tồn tại, hoặc `quote` không khớp đều bị coi là lời gọi hỏng và được gửi lại sửa. Các con số trong câu trả lời được đối chiếu với quan sát; số không tìm thấy chỉ bị ghi vào `numbers_unverified` và cảnh báo, không chặn, vì một số làm tròn hoặc tính ra vẫn có thể đúng. Nguyên tắc giống mục 3: máy kiểm cái kiểm được, người đọc phần còn lại.

### 4.10.6. Quan sát không tin cậy và che dữ liệu

Đầu ra của tool là dữ liệu do kẻ tấn công có thể kiểm soát, nên mỗi quan sát được bọc trong thẻ `<untrusted_observation>` với thẻ giả bên trong bị escape, và system prompt đi qua tham số `system=` riêng thay vì bị nối vào user prompt. Với LLM từ xa, `--redact` thay host, user, IP, email và MAC bằng token ổn định trước khi gửi rồi khôi phục trong báo cáo; `--redact-domains` che thêm cột `domain`. Giới hạn được nói rõ: chuỗi tự do như dòng lệnh hay đường dẫn chưa học vẫn có thể lọt.

### 4.10.7. Quy trình PEAK đặt trên harness

Một vòng lặp tự do chỉ trả lời câu hỏi; PEAK đòi một chuỗi bước có đầu ra kiểm được. Hai thứ được tách: `loop.py` là động cơ (một lượt hỏi–tool–trả lời), `peak.py` là quy trình. Mỗi bước PEAK là **một** lượt harness có trần riêng, nên một bước không thể ngốn cả cuộc săn; kết quả của bước là một **artifact** đúng schema (`StepSpec.fields`), không phải free text. Artifact sai hợp đồng được gửi lại sửa một lần; vẫn sai thì ghi vào `errors` và cuộc săn đi tiếp, để một bước hỏng không xoá sạch các bước còn lại.

Ba loại săn của PEAK có bộ bước khác nhau: giả thuyết (chọn chủ đề → giả thuyết → phạm vi → kế hoạch → lấy dữ liệu → phân tích → tinh chỉnh → escalate), đường cơ sở (chọn nguồn → từ điển dữ liệu → phân phối → ngoại lệ → lỗ hổng → quan hệ) và M-ATH (chọn bộ dữ liệu → thuật toán → mô hình → áp dụng → phân tích). Phần Act dùng chung: lưu vết, tài liệu săn, detection, backlog, thông báo. Kiến thức của PEAK không là pha thứ tư mà là thứ mỗi bước vừa đọc (artifact của các bước trước được đưa vào lời nhắc) vừa viết (artifact chính là biên bản cuộc săn).

Cổng duyệt nằm giữa các bước, không phải sau khi xong: bước có `gated=True` mang `_meta.review.required` trong artifact, và `--stop-after` cho phép dừng trước một pha hoặc một bước, ghi trạng thái, rồi `--resume` chạy tiếp từ đúng chỗ. Đây là điểm khác biệt so với bản trước, khi người duyệt chỉ ghi ý kiến **sau** khi agent đã kết luận.

### 4.10.8. Người trong vòng lặp và mức hoàn chỉnh

Mỗi lượt chạy ghi `run_id`, transcript và trace; người đọc ghi quyết định của mình vào `human_review` (`--reviewer`, `--decision`). Để tránh tuyên bố hoàn chỉnh theo cảm giác, báo cáo dùng năm mức kiểm được: L1 vòng lặp, L2 được dự án dùng, L3 vận hành được (chịu lỗi, có trần, tái lập, đo được, có người duyệt), L4 điều phối (nhiều task, nhiều tool, chạy hàng loạt), L5 tin cậy trên dữ liệu không tin cậy (ba tầng chỉ đọc, quan sát untrusted, grounding, deadline và `run_id`). Cả năm mức đạt ở mức cơ chế, có kiểm thử; phần đánh giá chất lượng săn còn là việc tiếp theo.
