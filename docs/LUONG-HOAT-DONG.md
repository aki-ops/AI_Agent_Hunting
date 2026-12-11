# Luồng hoạt động và vị trí mã nguồn — AI_Agent_Hunting

Mọi đường dẫn tính từ thư mục gốc kho. Định dạng `tệp::hàm`.

## 1. Hai luồng trong kho

| Luồng | Điểm vào | Dùng khi |
|---|---|---|
| **A. Prepare-only** (hướng chính) | `main.py plan \| bind \| verify \| check \| schema` | Từ CVE/PoC công khai ra kế hoạch săn, giao cho đội khác chạy |
| **B. Lab trên BOTS v1** (nhánh phụ) | `main.py --poc …` | Thử cục bộ trên SQLite công khai: PoC → Execute → khuyến nghị |
| **C. M-LTH** | `main.py agent --task …` (API: `hunting.harness`) | Cho model tự dẫn dắt qua tool chỉ đọc trên CDB |

**Hình 1. Luồng A.**

```mermaid
flowchart TD
    A["main.py"] --> B["cli.main → plan_cli.main"]
    B --> C["intel.gather: NVD + GitHub, có cache"]
    C --> D["intel.extract: trích dấu vết (mã)"]
    D --> E["plan.build._suggest: LLM, sửa ≤3 lượt"]
    D --> F["plan.core.build_core: S1/S2/S3 (mã)"]
    E --> G["plan.safety.check_spl (mọi truy vấn)"]
    F --> G
    G --> H["plan.runbook + plan.digest.stamp"]
    H --> I["plan.files.write_plan → plan.json/plan.md/RUNBOOK.md"]
```

## 2. Luồng A — từng bước và vị trí mã

| # | Bước | Mã |
|---|---|---|
| 1 | Chọn nhánh lệnh | `main.py` → `src/hunting/cli.py::main` → `src/hunting/plan_cli.py::main`, `_plan`/`_bind`/`_verify`/`_check` |
| 2 | Bật bộ đếm token, đọc `.env` | `plan_cli.py::_plan` → `src/hunting/llm.py::load_dotenv`, `METER.begin` |
| 3 | Thu tình báo công khai | `src/hunting/intel/gather.py::gather` → `src/hunting/intel/sources.py` (`nvd_lookup`, `github_search`, `github_repo`, `repo_material`, `find_cves`) |
| 4 | HTTP an toàn, cache đĩa | `src/hunting/intel/http.py::Fetcher` (allow-list 3 host, kiểm lại từng redirect) |
| 5 | Trích dấu vết tất định | `src/hunting/intel/extract.py::extract_indicators` (regex theo *loại*), `grounded` |
| 6 | Gói văn bản cho LLM | `src/hunting/intel/gather.py::digest` (hàng rào `<<< >>>`, nhãn UNTRUSTED) |
| 7 | (tuỳ chọn) PEAK Assistant | `src/hunting/prepare.py::run_peak_texts` → `peak_assistant.able_assistant.able_table`, `planning_assistant.plan_hunt`; chặn vòng bằng `prepare.py::_cap_planner_turns` |
| 8 | Dựng lõi tất định | `src/hunting/plan/build.py::build_plan` → `src/hunting/plan/core.py::build_core`, `core_applicability`, `parent_family` |
| 9 | Gợi ý LLM + vòng sửa | `src/hunting/plan/build.py::_suggest` (JSON, `attempts=3`), lọc bằng `plan/safety.py::check_spl` và `parent_process_problem` |
| 10 | Kiểm ngôn ngữ văn bản | `src/hunting/plan/language.py::foreign_words`, `vocabulary` |
| 11 | Sinh runbook | `src/hunting/plan/runbook.py::build_runbook` |
| 12 | Tính digest | `src/hunting/plan/digest.py::core_digest`, `plan_digest`, `stamp` |
| 13 | Ghi tệp bàn giao | `src/hunting/plan/files.py::write_plan`, `write_schemas`; `src/hunting/plan/render.py::render_plan_md` |
| 14 | In tóm tắt | `plan_cli.py::_plan` (digest, số truy vấn, token) |

### 2.1. `bind` — gắn chỉ mục thật

| Việc | Mã |
|---|---|
| Tính cửa sổ tuyệt đối | `src/hunting/plan/render.py::time_bounds`, `resolve_window` |
| Thay placeholder, từ chối cả lô nếu lỗi | `render.py::bind`, `bind_plan` (`BindError`) |
| Kiểm lần hai sau khi gắn | `render.py::bind_plan` → `plan/safety.py::lint_bound`, `index_name_problem` |
| Ghi `queries.bound.spl` | `render.py::render_bound` |

### 2.2. `verify` — quyết định bước tiếp (không LLM)

| Việc | Mã |
|---|---|
| Kiểm chữ ký + giao thức | `src/hunting/plan/verify.py::verify` (đầu hàm: `REJECT_RESULTS`) |
| Trạng thái từng giai đoạn, độ phủ | `verify.py::_query_state`, vòng `for stage in plan.stages` |
| Lấy lead để pivot | `verify.py::extract_leads` (giá trị qua `safety.spl_literal`) |
| Dựng vòng sau | `verify.py::_pivot_stages`, `stamp`, `build_runbook` |
| Xuất văn bản | `verify.py::render_verification_md` |

### 2.3. `check` — 20 quy tắc quy trình

`src/hunting/plan/conformance.py::check_plan` (P1–P14) và `fuzz_verify` (V1–V6, 300 bộ ngẫu nhiên). Bảng quy tắc ở `conformance.py::STANDARD`.

## 3. Luồng B — lab trên BOTS v1

| # | Bước | Mã |
|---|---|---|
| 1 | Đọc PoC JSON | `src/hunting/poc/library.py`, `src/hunting/poc/models.py` (`PoC`, `TestStep`) |
| 2 | (tuỳ chọn) PEAK Prepare | `src/hunting/prepare.py::run_prepare` (có cache, `attempts`, hạ về offline khi lỗi) |
| 3 | Thực thi tất định | `src/hunting/pipeline.py::run_poc` → `src/hunting/poc/agent.py::PocAgent.run` |
| 4 | Truy cập telemetry | `src/hunting/adapters/cdb_adapter.py::CdbAdapter` (SQLite); `describe_data` cho độ phủ |
| 5 | Judge (tuỳ chọn) | `src/hunting/poc/judge.py::judge_run`, `combine_judgments` (đa số phiếu, fail-closed) |
| 6 | Luật khuyến nghị | `src/hunting/recommend.py::summarize_evidence`, `decide`; `advise` (LLM, không đổi disposition) |
| 7 | Act | `src/hunting/act/act.py::commit_act` → `validate_spl`, `append_backlog`, `export_stakeholder` |
| 8 | Báo cáo | `src/hunting/report.py::render_recommendation`, `render_summary` |

## 4. Luồng C — M-LTH (harness đã nối)

| # | Bước | Mã |
|---|---|---|
| 1 | Lệnh `agent` (một câu hỏi hoặc batch) | `main.py` → `src/hunting/cli.py::main` → `src/hunting/agent_cli.py::main`, `load_batch` |
| 2 | Mở CDB, dựng LLM (+`--redact`) | `agent_cli.py::main` → `src/hunting/adapters/cdb_adapter.py::CdbAdapter`, `llm.py::build_llm`; `--redact` học host/user từ `identity_values()` trước prompt đầu, `--redact-domains` học thêm `domain` |
| 3 | Gắn tool | `agent_cli.py::main` → `src/hunting/tools.py::telemetry_tools` (`describe_data`, `query_events`, `count_events`) |
| 4 | Đọc dữ liệu chỉ đọc | `cdb_adapter.py::select_rows`/`count_events` (tự dựng SELECT, chặn `;`/`--`/`/*` và `UNION`/`INTERSECT`/`EXCEPT`, kẹp `limit`; `count_events` chỉ nhóm theo cột cho phép); kết nối `mode=ro` + `PRAGMA query_only` + `set_authorizer` chỉ cho bảng `events` |
| 5 | Vòng lặp có chặn | `src/hunting/harness/loop.py::Harness.run` |
| 6 | Ghép prompt (kèm "bước n/N") | `harness/loop.py::Harness._prompt` |
| 7 | Kiểm một bước JSON | `harness/loop.py::Harness._parse` |
| 8 | Chạy tool có trần thời gian, lỗi/timeout thành quan sát | `harness/loop.py::Harness._call_tool`, `_run_calls` (mỗi bước có thể nhiều lời gọi); quá hạn gọi `Tool.cancel` → `CdbAdapter.interrupt()` dừng query SQLite |
| 8b | Nén kết quả theo cấu trúc | `harness/loop.py::compact` (list dài → `_count` + `_sample`) |
| 8c | Kiểm kết quả tool, lỗi có mã | `harness/loop.py::Harness._call_tool`, `ToolError`, `Tool.check` |
| 8d | Giữ prompt trong ngân sách | `harness/loop.py::Harness._prompt` (`max_prompt_chars`, rút gọn quan sát cũ) |
| 8e | Bọc quan sát là dữ liệu không tin cậy | `harness/loop.py::wrap_observation` (`<untrusted_observation>` + escape tag giả); `SYSTEM` đi qua `system=` |
| 8f | Kiểm bằng chứng của `final` | `harness/loop.py::check_grounding`: mỗi `evidence` phải trỏ `obs_id` có thật và `quote` phải nằm trong quan sát đó; thiếu bằng chứng khi đã có quan sát → gửi lại sửa. Số trong `final` không thấy trong quan sát → chỉ cảnh báo `numbers_unverified`, không chặn |
| 8g | Trần thời gian cả task + `run_id` | `harness/loop.py::Harness.run` (`deadline_s` → `stopped=deadline`), `Harness.run_id` ghi vào mọi trace, `result.json` và `state.json` |
| 9 | Trace tool/step/final | `harness/loop.py::Harness._trace` (mỗi dòng có `run_id`) |
| 10 | Ghi kết quả + bằng chứng | `agent_cli.py::_write_run` → `transcript.md`, `result.json` (có `run_id`, `evidence`, `grounding`); batch thêm `_summary` → `summary.md` |
| 11 | Người duyệt ghi quyết định | `agent_cli.py::main` → `human_review` trong `result.json` |
| 12 | Lưu/tiếp tục lượt chạy | `harness/loop.py::Harness._load_state`, `_save_state`; CLI: `--resume`, `agent_cli.py::_finished_row` |

### 4.1. Luồng C khi bật `--peak` (quy trình PEAK)

| # | Bước | Mã |
|---|---|---|
| 1 | Chọn loại săn, dựng danh sách bước | `harness/peak.py::parse_hunt_type`, `plan_for` (`_PLANS`) |
| 2 | Nạp trạng thái đã dừng (nếu `--resume`) | `peak.py::PeakHarness._load` (khoá theo `hunt_type`) |
| 3 | Ghép system cho từng bước (pha, bước, field, tool cho phép) | `peak.py::PeakHarness._system`, `_task` |
| 4 | Chạy **một** bước bằng harness nền | `peak.py::PeakHarness._run_step` → `harness/loop.py::Harness.run` |
| 5 | Kiểm artifact theo schema của bước | `peak.py::validate_artifact` (field bắt buộc, enum `verdict`, list) |
| 6 | Cổng duyệt + `--stop-after` | `peak.py::PeakHarness.run` (`approve`, `stop_before`), `_save` |
| 7 | Sinh deliverable pha Act | `peak.py::PeakResult.deliverables` → `agent_cli.py::_write_peak` (`act/`) |

Mỗi bước là **một** lượt harness có trần riêng (`max_steps_per_step`) nên một bước không thể ngốn cả cuộc săn; artifact sai thì gửi lại sửa một lần, vẫn sai thì ghi `errors` và đi tiếp.

Mức hoàn chỉnh của luồng này và các việc còn lại: xem `BAO-CAO-TONG-HOP.md` mục 7 (5 mức L1–L5, ma trận năng lực 24 dòng, việc còn lại ở 7.4, điều kiện tuyên bố xong ở 7.5).

**Hình 2. Luồng C.**

```mermaid
flowchart TD
    A["main.py agent --task"] --> B["agent_cli: CdbAdapter + build_llm"]
    B --> C["tools.telemetry_tools"]
    C --> D["Harness.run: prompt + N bước"]
    D --> E{"bước JSON?"}
    E -->|"tool"| F["select_rows: SELECT chỉ đọc"]
    F -->|"observation"| D
    E -->|"final"| G["transcript.md + result.json"]
    E -->|"sai"| H["gửi lại kèm lỗi ≤2 lần"]
    H --> D
```

## 5. Tầng LLM dùng chung

| Việc | Mã |
|---|---|
| Đọc `.env`, chuẩn hoá endpoint | `src/hunting/llm.py::LlmSettings.from_env` |
| Sinh `model_config.json` cho PEAK (chỉ `${ENV}`) | `llm.py::configure_peak`, `LlmSettings.model_config` |
| Gọi đồng bộ cho phần còn lại | `llm.py::PeakLlm.__call__` |
| Thứ tự chịu lỗi | `PeakLlm.__call__` → `retry_async` → `rotate_key` → `switch_model` |
| Cache completion | `llm.py::PeakLlm._cache_key`, `_cache_read`, `_cache_write` |
| Trace mỗi lời gọi | `llm.py::PeakLlm._trace` |
| Đếm token mọi lời gọi (kể cả PEAK) | `llm.py::UsageMeter`, `install_usage_meter` |
| Dựng đối tượng dùng chung | `llm.py::build_llm` |

## 6. Kiểm soát an toàn nằm ở đâu

| Luật | Nơi thực thi |
|---|---|
| Chỉ lệnh đọc, một index, có literal chọn lọc, không lệnh ngốn RAM | `src/hunting/plan/safety.py::check_spl`, `ALLOWED_COMMANDS` |
| Endpoint phải lọc tiến trình cha | `safety.py::parent_process_problem`, `PARENT_HINT` |
| Index thật, cửa sổ tuyệt đối ≤ 90 ngày, `head N` | `safety.py::lint_bound`, `index_name_problem`; `plan/render.py::resolve_window` |
| Giá trị từ log nhúng vào pivot | `safety.py::spl_literal` |
| Độ phủ nguồn | `safety.py::coverage_probe`; đọc ở `plan/verify.py` |
| Đầu ra LLM không được thực thi | `plan/build.py::_suggest` → `check_spl`; `harness` chỉ gọi tool do người đăng ký |

## 7. Bản đồ thư mục

| Thư mục / tệp | Vai trò |
|---|---|
| `main.py` | điểm vào; đẩy `plan/bind/verify/check/schema` sang `plan_cli`, còn lại sang `cli` |
| `src/hunting/cli.py` | CLI pipeline lab + chuyển nhánh; bật UTF-8 cho console |
| `src/hunting/plan_cli.py` | CLI Prepare-only (`_plan`, `_bind`, `_verify`, `_check`) |
| `src/hunting/intel/` | `http.py` (tải an toàn), `sources.py` (NVD/GitHub), `extract.py` (dấu vết), `gather.py` (thu + digest), `models.py` |
| `src/hunting/plan/` | `core.py` (lõi), `build.py` (ghép + LLM), `safety.py` (kiểm SPL), `verify.py` (quyết định), `runbook.py`, `conformance.py`, `digest.py`, `render.py` (bind), `files.py` (ghi), `language.py`, `schema.py` (hợp đồng), `catalog.py` (nguồn/placeholder), `conventions.py` (**một nguồn từ vựng**) |
| `src/hunting/harness/` | `loop.py` (Tool, ToolRegistry, Harness, compact, wrap_observation, check_grounding); `peak.py` (Phase/PeakStep, `StepSpec`, `plan_for`, `PeakHarness`, `PeakResult`) |
| `src/hunting/tools.py` | tool đọc CDB: `describe_data`, `query_events`, `count_events` |
| `src/hunting/eval/` | bộ đánh giá hành vi: `load_tasks`, `score`, `run_tasks`, `summarise`, `render_md`; ngoài khớp chuỗi còn kiểm `must_observe`/`must_call`/`must_filter`/`must_not_contain`/`must_not_start_with`/`require_grounding`; runner ở `scripts/eval_agent.py`, task ở `eval/agent-tasks.jsonl` và `eval/injection-tasks.jsonl` |
| `src/hunting/agent_cli.py` | lệnh `agent`: harness + tool + transcript |
| `src/hunting/llm.py` | tầng LLM dùng chung + cache + trace + đếm token |
| `src/hunting/prepare.py` | cầu nối PEAK Assistant, cache Prepare, chặn vòng planner |
| `src/hunting/peak.py` | cổng quy trình PEAK cũ (Prepare/Refine/IR) cho pipeline lab |
| `src/hunting/poc/` | `models.py`, `library.py`, `agent.py` (thực thi), `judge.py` (LLM phân loại) |
| `src/hunting/adapters/` | `cdb_adapter.py` (SQLite), `allowlist.py`, `controls.py` |
| `src/hunting/recommend.py`, `report.py`, `pipeline.py` | luật khuyến nghị, báo cáo, điều phối lab |
| `src/hunting/act/` | draft SPL, kiểm tĩnh/live, backlog, stakeholder |
| `src/hunting/console.py` | chuyển stdout/stderr sang UTF-8 |
| `configs/families.yaml` | họ sản phẩm → tiến trình cha (site tự sửa) |
| `pocs/` | PoC mẫu BOTS v1 |
| `scripts/` | nạp dữ liệu BOTS v1, eval FP |
| `results/` | kết quả đã kiểm chứng, đưa vào báo cáo |
| `artifacts/` | đầu ra chạy (git-ignored): `plans/`, `runs/`, `.cache/intel`, `.cache/llm`, `traces/` |
| `data/` | SQLite lớn (git-ignored) |
| `tests/unit/` | 388 test (19 tệp); xem bảng nhóm test trong `HUONG-DAN-SU-DUNG.md` |
| `docs/thesis/` | luận văn (chương md + script dựng docx/pdf) |

## 8. Muốn sửa X thì vào đâu

| Muốn đổi | Vào |
|---|---|
| Thêm họ sản phẩm / sửa tên tiến trình cha | `configs/families.yaml` |
| Nới/thắt danh sách lệnh SPL được phép | `plan/safety.py::ALLOWED_COMMANDS`, `MIN_LITERAL` |
| Đổi điểm dừng mặc định của giai đoạn | `plan/core.py::default_stops` |
| Đổi cách chọn dấu vết (bỏ nhiễu) | `plan/core.py::_values`, `GENERIC_PATHS`, `SYSTEM_FILES`, `PAYLOAD_PATH` |
| Đổi phân loại tệp web/endpoint | `plan/core.py::WEB_EXEC`, `DROPPED_FILES`; regex trích ở `intel/extract.py::_FILE` |
| Đổi prompt/giới hạn gợi ý | `plan/build.py::PLANNER_SYSTEM`, `PLANNER_PROMPT`, `MAX_SUGGESTED_STAGES/QUERIES` |
| Đổi thứ tự ưu tiên quyết định | `plan/verify.py::verify` |
| Thêm quy tắc quy trình | `plan/conformance.py::STANDARD` + hàm kiểm tương ứng |
| Đổi bước runbook | `plan/runbook.py::build_runbook` (câu hỏi cổng: `plan/conventions.py: GATE_QUESTIONS`) |
| Đổi hợp đồng dữ liệu | `plan/schema.py` (nhớ `main.py schema`) |
| Đổi hợp đồng harness với model | `harness/loop.py::SYSTEM`, `Harness._parse` |
| Giới hạn tool được gọi / cho phép tool ghi | `Harness(allow_tools=..., require_read_only=...)`; khai báo `read_only` trên `Tool` |
| Thêm nguồn dữ liệu / loại dấu vết / mức ý nghĩa | `plan/schema.py` (Literal) — các tuple ở `plan/conventions.py` tự theo; nhớ thêm mục vào `plan/catalog.py` |
| Thêm tool cho agent | `src/hunting/tools.py::telemetry_tools` (hoặc truyền danh sách khác vào `Harness`) |
| Đổi câu hỏi cổng người | `plan/conventions.py::GATE_QUESTIONS` |
| Thêm/sửa task đánh giá agent | `eval/agent-tasks.jsonl` (id, question, expect, note) |
| Đổi cách chịu lỗi LLM | `llm.py::RETRY_DELAYS`, `_KEY_ERROR_MARKERS`, `PeakLlm.rotate_key/switch_model` |
| Đổi định dạng trace | `llm.py::PeakLlm._trace`, `harness/loop.py::Harness._trace` |
| Đổi luật khuyến nghị (lab) | `recommend.py::decide`, `_options` |
| Đổi ngưỡng judge | `poc/judge.py::JUDGE_PROMPT`, `combine_judgments` |

## 9. Ghi chú lịch sử

- Engine v6 (ClaimGraph → CapabilityGraph → EvidenceGraph, ~36k dòng) đã gỡ; xem `git checkout v6-engine-final` (commit `9d49fe1`).
- Adapter Splunk live không có trên nhánh này (còn ở commit `4dace56` và nhánh `tune`); nhánh này dùng CDB/SQLite cho lab.
