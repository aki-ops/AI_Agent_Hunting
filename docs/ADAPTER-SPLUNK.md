# Adapter Splunk — hợp đồng và cách làm

Mục tiêu: một lớp `SplunkAdapter` implement `hunting.tools.RowSource` để harness chạy trên Splunk thật mà **không
sửa dòng nào** trong `harness/`. Xong khi `pytest tests/contract -q` xanh với adapter của bạn.

## 1. Interface phải có

`src/hunting/tools.py`:

```python
class RowSource(Protocol):
    def describe_data(self) -> str: ...
    def select_rows(self, where: str = "1=1", limit: int = 50,
                    earliest: str | None = None, latest: str | None = None) -> list[dict]: ...
    def count_events(self, where: str = "1=1", group_by: str = "", limit: int = 20,
                     earliest: str | None = None, latest: str | None = None) -> dict: ...
    def identity_values(self, *, include_domains: bool = False) -> dict[str, list[str]]: ...
    def interrupt(self) -> None: ...
```

Ngữ nghĩa:

| Hàm | Trả về | Ghi chú |
|---|---|---|
| `describe_data` | markdown, **bắt buộc có dòng `Columns: a, b, c.`** và bảng `native_type/event_id/rows/first/last` | đây là thứ model đọc để biết săn ở đâu |
| `select_rows` | `list[dict]`, mỗi dict **đúng các cột đã quảng cáo** | `limit` kẹp ≤ 200 |
| `count_events` | `{"where", "group_by", "rows"}` hoặc `{"where","group_by","groups":[{"value","rows"}],"truncated"}` | `limit` kẹp ≤ 50 |
| `identity_values` | `{"host": [...], "user": [...], "domain": [...]}` | dùng để che dữ liệu trước prompt đầu |
| `interrupt` | `None` | huỷ search đang chạy khi tool timeout |

Lỗi lọc **phải** là `ValueError` (tool biến nó thành `ERROR[bad_filter]` cho model sửa), không phải exception lạ.

## 2. Việc khó nhất: dịch `where`

Model viết **SQL WHERE** (`image = 'powershell.exe' AND host LIKE 'ws%'`). Splunk dùng SPL. Đừng viết trình dịch
SQL đầy đủ — nó là cái bẫy. Hãy hỗ trợ **đúng tập con** rồi từ chối phần còn lại bằng `ValueError`:

| SQL | SPL |
|---|---|
| `col = 'v'` | `col="v"` |
| `col != 'v'` | `NOT col="v"` |
| `col LIKE '%v%'` | `col="*v*"` |
| `col >= 'v'` / `<=` / `>` / `<` | `col>=v` (số/epoch) hoặc `col>="v"` |
| `a AND b`, `a OR b`, ngoặc | giữ nguyên |
| `col IN ('a','b')` | `(col="a" OR col="b")` |
| `1=1` | bỏ |
| `timestamp ...` | **bỏ** — cửa sổ đã do `earliest/latest` lo |

Bất cứ thứ gì khác (`subquery`, `EXISTS`, hàm, `BETWEEN`, `REGEX`) → `ValueError("unsupported filter: ...")`.
Model sẽ đọc lỗi và viết lại; đó là hành vi mong muốn, rẻ hơn một bộ dịch sai.

Vẫn giữ nguyên các guard hiện có: chặn `;`, `--`, `/*`, `UNION`/`INTERSECT`/`EXCEPT` (làm trước khi dịch).

## 3. Map cột CDB ↔ CIM

`select_rows` phải trả **đúng bộ cột** mà `describe_data` quảng cáo. Giữ tên cột CDB trong kết quả để prompt và
grounding không đổi; chỉ map khi dịch sang SPL:

| Cột trả về | Nguồn Splunk (CIM) |
|---|---|
| `timestamp` | `_time` (định dạng ISO khi trả về) |
| `native_type` | `sourcetype` hoặc `tag` của nguồn |
| `event_id` | `EventCode` / `signature_id` tuỳ nguồn |
| `host`, `user` | `host`, `user` |
| `pid`, `ppid` | `process_id`, `parent_process_id` |
| `image`, `cmdline` | `process_name`, `process` |
| `ip`, `port` | `src`/`dest`, `src_port`/`dest_port` (chọn theo ngữ cảnh, ghi rõ trong `describe_data`) |
| `domain` | `url`/`query`/`dest_host` |
| `file_path` | `file_path` |
| `action`, `status` | `action`, `status` |

Nếu một cột không tồn tại ở nguồn nào, **vẫn phải có key** trong row (giá trị `None`) để `set(row) == columns`.

## 4. Thời gian

- `earliest`/`latest` là ISO-8601 (`2016-08-10T21:36:00Z`). Kiểm bằng regex như CDB; sai → `ValueError("... ISO-8601 ...")`.
- Dịch sang epoch giây cho `earliest_time`/`latest_time` của job; **bao gồm hai đầu** (`>=`, `<=`).
- Trả `timestamp` trong row dưới dạng ISO để test so sánh chuỗi được.

## 5. `describe_data` — format bắt buộc

```markdown
# Local telemetry: Splunk (<index>)

Columns: timestamp, native_type, event_id, host, user, pid, ppid, image, cmdline, ip, port, domain, file_path, action, status.
Every row returned by `query_events` carries exactly these fields; filter on them with SQL WHERE syntax.
Field matching is literal (EQUALS / CONTAINS / STARTS_WITH / ENDS_WITH / MATCHES / EXISTS).
Web requests store the site in `domain` and the text `site=<host> uri=<path>` in `cmdline`; auth rows keep ...

| native_type | event_id | rows | first | last |
|---|---|---|---|---|
| web_request | - | 20000 | 2016-08-10T21:36:00Z | 2016-08-23T23:59:59Z |
```

Dòng `Columns:` phải khớp **chính xác** với key của row — contract test kiểm đúng điều này.

## 6. Chỉ đọc

Ba lớp, giống CDB:

1. Tài khoản/role Splunk chỉ có quyền `search` trên index được phép (không `edit_*`, không `delete`).
2. Adapter từ chối lệnh ghi trong SPL sinh ra: `delete`, `outputlookup`, `collect`, `sendemail`, `script`.
3. `index=*` và index nội bộ (`_internal`, `_audit`) bị từ chối; index lấy từ cấu hình, không lấy từ `where`.

`interrupt()` gọi `POST /services/search/jobs/<sid>/control` với `action=cancel`.

## 7. `count_events`

- Không `group_by`: `... | stats count` → `rows`.
- Có `group_by`: `... | stats count by <cột CIM> | sort - count | head <limit+1>`; trả `groups` và
  `truncated = len(found) > limit`.
- `group_by` chỉ nhận cột trong `CdbAdapter._GROUP_COLUMNS`
  (`timestamp, native_type, event_id, host, user, image, domain, ip, port, action, status`); ngoài danh sách → `ValueError`.

## 8. `identity_values`

`host`/`user` (và `domain` khi `include_domains=True`) phân biệt, giới hạn ~5.000 giá trị mỗi loại để không treo
prompt. Đây là thứ `--redact` học **trước prompt đầu tiên**; thiếu nó thì dữ liệu nhạy cảm đi ra ngoài.

## 9. Khung code

```python
class SplunkAdapter:
    def __init__(self, base_url: str, token: str, index: str, *, timeout: float = 60.0) -> None:
        self.base_url, self.token, self.index, self.timeout = base_url, token, index, timeout
        self._job: str | None = None  # để interrupt()

    def describe_data(self) -> str:
        # một search nhẹ: | tstats count min(_time) max(_time) where index=... by sourcetype
        ...

    def select_rows(self, where="1=1", limit=50, earliest=None, latest=None) -> list[dict]:
        clause = self._checked_where(where)          # guard + dịch sang SPL
        rows = max(1, min(int(limit or 50), 200))
        spl = (f"search index={self.index} {clause} "
               f"| eval timestamp=strftime(_time, \"%Y-%m-%dT%H:%M:%SZ\") "
               f"| table {', '.join(self._COLUMNS)} | sort 0 timestamp | head {rows}")
        return self._run(spl, earliest, latest)

    def count_events(self, where="1=1", group_by="", limit=20, earliest=None, latest=None) -> dict:
        ...

    def identity_values(self, *, include_domains: bool = False) -> dict[str, list[str]]:
        ...

    def interrupt(self) -> None:
        if self._job:
            self._post(f"/services/search/jobs/{self._job}/control", {"action": "cancel"})
```

`_run` tạo job (`exec_mode=blocking`, `max_count`), đọc `results` JSON, map sang tên cột CDB.

## 10. Đưa vào test

`tests/contract/test_row_source.py`:

```python
def _splunk() -> Target:
    adapter = SplunkAdapter(BASE_URL, TOKEN, INDEX)
    return Target(name="splunk", source=adapter,
                  earliest="2016-08-10T00:00:00Z", latest="2016-08-10T23:59:59Z",
                  host="ws01", native_type="process_creation", outside="2016-08-12T09:00:00Z")

@pytest.fixture(params=["cdb", "splunk"])   # thêm "splunk"
def target(request, tmp_path):
    if request.param == "splunk":
        return _splunk()
    ...
```

Index test cần đúng ba sự kiện mẫu trong `_seed_rows()` (hai dòng `process_creation` host `ws01` ngày 10/8, một dòng
`dns` host `ws02` ngày 12/8). Nếu index của bạn khác, sửa `Target` cho khớp dữ liệu thật, **đừng** sửa assertion.

## 11. Checklist trước khi mở PR

- [ ] `pytest tests/contract -q` xanh với nhánh `splunk`.
- [ ] `describe_data` có dòng `Columns:` và bảng markdown.
- [ ] `select_rows` trả đúng bộ cột, `timestamp` ISO, `limit` ≤ 200.
- [ ] `earliest/latest` bao gồm hai đầu; sai định dạng → `ValueError`.
- [ ] `where` lạ → `ValueError` có chữ "unsupported", không trả rỗng im lặng.
- [ ] `count_events` khớp `len(select_rows)` với cùng bộ lọc.
- [ ] `group_by` ngoài allowlist → `ValueError`.
- [ ] `interrupt()` huỷ được job đang chạy (thử bằng search `| head 1` trên index lớn).
- [ ] `identity_values()` trả host/user thật.
- [ ] Một hunt `hypothesis` thật chạy `complete=True`.
- [ ] Không log token; token đọc từ env, không ghi ra `result.json`.

## 12. Bẫy

- Splunk trả `_time` dạng epoch **và** chuỗi tuỳ `output_mode`; luôn ép về ISO UTC.
- `head` trước `sort` sẽ cắt sai — sort rồi mới head, hoặc dùng `| sort 0` khi cần toàn bộ.
- `tstats` nhanh nhưng chỉ có trường trong data model; `describe_data` dùng `tstats` thì phải nói rõ nguồn nào thiếu.
- Search mặc định chỉ trả 500 dòng; phải set `max_count` ≥ `limit`.
- Timeout của Splunk job khác timeout của harness: đặt job `ttl` ngắn hơn `--tool-timeout` để không treo job mồ côi.
- `interrupt` gọi từ thread khác — client HTTP phải thread-safe hoặc tạo session riêng cho lệnh cancel.
