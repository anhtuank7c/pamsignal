# ADR-0001: Gửi webhook tin cậy

> [English](../../adr/0001-reliable-webhook-delivery.md) · **Tiếng Việt**

**Trạng thái:** Đã chấp nhận
**Ngày:** 2026-12-11
**Người quyết định:** Maintainer

## Nhật ký quyết định

Được chấp nhận ngày 2026-12-11, với các điểm maintainer đã chốt:

- Forwarder chạy trong unit thứ hai, `pamsignal-forward.service`, cùng binary và config, đóng gói ở trạng thái tắt.
- Ở chế độ journal, webhook nhận mọi sự kiện có cấu trúc; `enable_notification_type` và `alert_cooldown_sec` chỉ áp dụng cho kênh chat.
- Chấp nhận phụ thuộc journal persistent. `--check-config` cảnh báo khi journal là volatile; không xây spool riêng.

Chốt thêm trong lúc triển khai (2026-12-13):

- **Heartbeat không lấy sequence number.** Heartbeat mang `PAMSIGNAL_LAST_SEQUENCE`, tức `EVENT_SEQUENCE` cuối cùng đã cấp, thay vì một số của riêng nó. Nhờ vậy sequence chỉ đếm sự kiện, và receiver phát hiện được sự kiện bị mất ở cuối một stream, điều mà việc kiểm tra khoảng trống không thấy được cho tới khi sự kiện kế tiếp tới. Heartbeat đầu tiên được ghi ngay sau khi khởi động, nên một stream mới được báo ngay cả trên máy không có ai đăng nhập. ID của nó là `<stream>-hb-<count>`. `webhook_heartbeat_sec` đã có. Cho tới khi có forwarder, `webhook_heartbeat_post = 1` (mặc định tắt, để receiver hiện có không nhận thêm payload mới) cho daemon POST thêm mỗi heartbeat lên webhook, qua cùng đường fire-and-forget như sự kiện, nên receiver đã phân biệt được máy yên tĩnh với máy im lặng. Ở chế độ journal, forwarder sẽ chuyển heartbeat từ journal đi thay cho cách này.
- **Flush làm bản sao có cursor mới.** Khi journald flush `/run/log/journal` sang `/var/log/journal`, entry được chép giữ nguyên boot ID và timestamp nhưng không giữ cursor. Đo trên systemd 249, 252 và 257 thì sequence number ID đổi; trên 255 thì sequence number bị đánh số lại. `EVENT_ID` không bị ảnh hưởng, vì daemon tính nó một lần, lúc đọc entry. Bộ đọc của daemon nhận ra bản sao qua boot ID và timestamp, không bao giờ qua cursor (một lần flush hơn 256 entry auth từng lọt qua; đã sửa riêng, xem CHANGELOG). Forwarder phải chạy sau `systemd-journal-flush.service` và phải tính đến trường hợp cursor đã lưu không còn khớp entry nào; mục 6 thêm một case lab cho việc này.
- **Chế độ lưu journal mặc định** (mục 1, mới xong một phần). Debian 12 và 13, Ubuntu 22.04 và 24.04: persistent, vì gói `systemd` tạo `/var/log/journal` khi cài mới. AlmaLinux 9 (tức cả Rocky Linux 9 và RHEL 9): gói không tạo thư mục này, nên journal là volatile trừ khi trình cài đặt hoặc image tạo nó. Fedora 41 (systemd 256) và 42 (systemd 257), kiểm tra ngày 2026-12-14: persistent, vì gói `systemd` sở hữu `/var/log/journal` và scriptlet `%post` của nó tạo thư mục này khi cài lần đầu nếu `/var` ghi được, còn `Storage=auto` giữ mặc định. Còn phải kiểm tra: các bản rpm-ostree của Fedora, và cloud image của từng distro.
- **Câu trả lời nào khiến một sự kiện bị bỏ qua.** Chỉ `400`, `413`, `415` và `422` khiến entry bị bỏ qua, tức các status nói rằng chính payload này sai. Mọi status khác đều được gửi lại, kể cả `401`, `403` và `404`: chúng nghĩa là token hoặc URL sai, thứ operator sửa được, và bỏ qua thì sẽ vứt mọi sự kiện cho tới lúc sửa xong. Điều này thu hẹp điểm 3, vốn bỏ qua mọi 4xx khác 408 và 429.
- **Status và `Retry-After` lấy từ response header**, đọc bằng `curl -D -` qua một pipe, không phải từ `--write-out`: `%header{}` cần curl 7.84 trong khi Ubuntu 22.04 có 7.81. Chỉ `Retry-After` tính bằng giây được tôn trọng, tối đa một giờ; dạng HTTP date bị bỏ qua.
- **Lần khởi động đầu tiên.** Khi chưa lưu cursor nào, forwarder gửi các entry của boot hiện tại, để heartbeat đầu tiên của daemon sau khi boot không bị lỡ. Unit truyền boot ID qua `PAMSIGNAL_BOOT_ID`, vì `ProcSubset=pid` ẩn `/proc/sys/kernel/random/boot_id`. Sau `sd_journal_seek_monotonic_usec(boot, 0)`, libsystemd vẫn trả về các entry của những boot trước nằm trong các file journal khác, nên forwarder bước qua entry của boot khác để tới entry đầu tiên của boot hiện tại. Lab journal đã phát hiện điều này: nếu không có bước đó, lần khởi động đầu trên một host còn giữ các boot cũ trong journal sẽ gửi toàn bộ lịch sử của daemon.
- **Tiếp tục khi entry đã lưu không còn.** Khi không còn entry nào mang cursor đã lưu (bị vacuum, hoặc bị một lần flush chép dưới cursor mới), forwarder đi từ entry cũ nhất và bỏ qua những gì đã gửi: cùng boot và không muộn hơn theo thời gian monotonic, hoặc khác boot và không muộn hơn theo thời gian wall-clock. `delivery_gap` chỉ được gửi khi ngay cả entry cũ nhất cũng mới hơn entry đã lưu; một bản chép do flush không sinh ra gap. Đã đo trên systemd 252 và 255: sau một lần flush không có gì bị gửi hai lần.
- **Journal được chuyển sang persistent trong lúc forwarder đang chạy** (chốt ngày 2026-12-14). libsystemd chỉ theo dõi các thư mục journal đã có lúc gọi `sd_journal_open()`, và `journalctl --flush` xóa các file trong `/run`, nên một forwarder khởi động trên journal volatile sẽ không gửi thêm gì sau các bước trong [deployment](../deployment.md#journal-lưu-bền-vững) cho tới khi được khởi động lại. Phát hiện khi chạy e2e trên AlmaLinux 9, nơi journal mặc định là volatile. Giờ khi đã đuổi kịp, mỗi giây forwarder kiểm tra xem `/var/log/journal` đã xuất hiện chưa; nếu có, nó mở lại journal và tiếp tục từ cursor đã lưu, như khi khởi động lại. E2e trên AlmaLinux 9 (systemd 252, curl-minimal 7.76), Fedora 42 (systemd 257) và Ubuntu 24.04 qua mọi case, kể cả case này.
- **Ghi cursor** diễn ra sau mỗi lần gửi xong, tối đa mỗi giây một lần khi entry vẫn đang tới, và luôn ghi khi forwarder đã đuổi kịp hoặc khi dừng. Một lần crash chỉ có thể gửi lại tối đa giây cuối đó, và receiver sẽ chống trùng.
- **Không bao giờ có hai nơi gửi cùng lúc.** Reload forwarder với một config không còn đặt `webhook_delivery = journal` sẽ dừng nó (exit status 0, nên `Restart=on-failure` để nó dừng hẳn).
- **Backlog trong heartbeat** được đếm tới 10000 entry, và `oldest_age_sec` là tuổi của heartbeat đang được gửi, cũng chính là entry cũ nhất chưa gửi xong.
- **Thử lại trong chế độ `direct`** (việc 8, chốt ngày 2026-12-14). Mọi cảnh báo fire-and-forget, kể cả kênh chat, chạy curl với `--retry 3 --retry-connrefused --retry-max-time 60`: chỉ những lỗi curl coi là tạm thời mới được thử lại (timeout, kết nối bị từ chối, HTTP 408, 429, 500, 502, 503, 504), không bao giờ là 401 hay 403, nên token sai không bị gửi lặp. `--test-alert` và forwarder không dùng tùy chọn này. Dùng 60 giây thay cho 300 giây như đề xuất ban đầu để tiến trình con sống ngắn. curl 7.88 (Debian 12) và 8.5 (Ubuntu 24.04) bỏ cuộc khi `Retry-After` vượt quá `--retry-max-time`, nhưng đo thực tế thấy curl 7.68 (Ubuntu 20.04) ngủ theo `Retry-After: 3600`, nên tiến trình con còn được đặt `alarm(80)` trước `execv`, và alarm này vẫn còn sau exec: không tiến trình con cảnh báo nào sống quá 80 giây, bất kể curl hay receiver làm gì. Tin nhắn chat có thể đến hai lần khi câu trả lời 2xx bị mất; receiver webhook lọc trùng theo `event.id`.
- **Receiver ví dụ** (việc 7, chốt ngày 2026-12-14). Cả hai chỉ lưu mỗi cặp `(host.hostname, event.id)` một lần nhờ một partial unique index, và trả `200` cho bản trùng mà không động tới session. Các số bị thiếu không được lưu: chúng được tính từ các dòng đã lưu mỗi khi được hỏi (một window function trên sequence của từng stream, cộng với các số mà heartbeat báo vượt quá số cao nhất), nên một bản sao tới muộn tự lấp chỗ trống mà không cần sổ sách gì thêm, và việc prune sự kiện cũ không sinh ra khoảng trống giả vì các số nhỏ hơn số thấp nhất đã lưu không được tính. Chỉ stream mà host gửi tới gần nhất mới có thể bị `heartbeat_overdue`: đã quá hai khoảng kể từ lần nhận heartbeat cuối. `/api/streams` và `/api/gaps` chỉ là phần bổ sung, nên API chỉ đọc vẫn là phiên bản 1; schema SQLite lên phiên bản 2, và các file cũ được nâng cấp tại chỗ.

## Bối cảnh

PAMSignal gửi cảnh báo theo kiểu fire-and-forget. Với mỗi cảnh báo, daemon fork một tiến trình con `curl`, không chờ kết quả và đi tiếp ([Mô hình cô lập cảnh báo](../architecture.md#mô-hình-cô-lập-cảnh-báo)). Cách này hợp với các kênh chat: người đọc tin nhắn, và mất một tin chỉ là mất một thông báo, vì bản ghi journal luôn được ghi trước.

Webhook tùy chỉnh (`webhook_url`) có người đọc khác. Nó cấp dữ liệu cho chương trình: pipeline SIEM, hệ thống ticket, và các receiver giữ timeline theo từng host trên nhiều máy chủ. Với những người đọc này, mất một sự kiện tệ hơn nhận trễ. Hiện tại đường webhook có các lỗ hổng sau:

1. **Mất dữ liệu khi có lỗi tạm thời.** Nếu receiver đang tắt, đang khởi động lại, hoặc không kết nối được lâu hơn timeout 10 giây của curl, sự kiện mất luôn. Không có gì gửi lại.
2. **Mất mà không ai biết.** Receiver không phân biệt được "không có ai đăng nhập" với "sự kiện bị rơi" hay "host đã ngừng gửi".
3. **Không có định danh ổn định.** Payload webhook không có ID. Nếu một sự kiện bị gửi hai lần (ví dụ replay sau khi restart, xem issue #52), receiver không nhận ra bản trùng.
4. **Bộ lọc dành cho người cũng áp vào chương trình.** `alert_cooldown_sec` và `enable_notification_type` bỏ sự kiện webhook giống như bỏ tin chat, nên timeline dựng từ webhook có lỗ ngay từ thiết kế.

Các ràng buộc quyết định này phải tôn trọng:

- Tiến trình cha không làm I/O mạng, và mọi request ra ngoài đi qua đường fork+exec `curl` đã được hardening (CLAUDE.md, [threat model](../threat-model.md)).
- Một binary, một file config, `libsystemd` là thư viện duy nhất.
- Người dùng không bật tính năng thì không thấy thay đổi nào về hành vi, payload hay tài nguyên.
- Không có loại dữ liệu mới nào rời khỏi host.
- Hiện tại daemon không giữ trạng thái nào trên đĩa ([hạn chế thiết kế](../threat-model.md#hạn-chế-thiết-kế-đánh-đổi-có-chủ-đích)). Mọi trạng thái mới phải nhỏ, chỉ chủ sở hữu đọc được, và có lý do rõ ràng.

Threat model ghi rõ gửi bền vững là một non-goal có chủ đích ([NS6](../threat-model.md#ns6-độ-bền-gửi-cảnh-báo-khi-mạng-gặp-sự-cố)): hàng đợi cần trạng thái trên đĩa, trạng thái trên đĩa mở ra tấn công làm hỏng trạng thái và DoS làm đầy đĩa, nên operator được khuyên tự dựng hàng đợi phía sau một webhook receiver. ADR này đề xuất thu hẹp NS6. Vì vậy thiết kế được chọn phải trả lời được cả hai phản đối của NS6, chứ không chỉ thêm retry.

Phạm vi: ADR này chỉ áp dụng cho webhook tùy chỉnh. Các kênh chat vẫn fire-and-forget. Gửi lại một tin Telegram không đáng độ phức tạp, và API chat không có cách chống trùng.

## Quyết định

Thêm một **chế độ gửi dựa trên journal** cho webhook, phải bật mới có. Journal, nơi vốn đã chứa mọi sự kiện có cấu trúc trước khi gửi bất kỳ cảnh báo nào, trở thành hàng đợi. Một tiến trình forwarder riêng đọc các entry của chính PAMSignal từ journal, gửi chúng đi, và ghi lại đã gửi đến đâu.

1. **Journal là hàng đợi.** Với `webhook_delivery = journal`, daemon không còn POST trực tiếp tới `webhook_url`. Nó vẫn ghi entry có cấu trúc như hiện nay, thêm vài trường mới (bên dưới).
2. **Forwarder.** Một chế độ mới của cùng binary, `pamsignal --forward`, chạy trong unit riêng `pamsignal-forward.service`. Unit được đóng gói ở trạng thái tắt và có cùng mức hardening với unit chính, thêm `StateDirectory=pamsignal`. Forwarder:
   - chỉ đọc entry do daemon ghi, so khớp theo các trường tin cậy của journald (`_SYSTEMD_UNIT=pamsignal.service` và `_UID` của user `pamsignal`), không theo `SYSLOG_IDENTIFIER` vì user local nào cũng đặt được;
   - dựng lại JSON ECS từ các trường có cấu trúc (không bao giờ từ `MESSAGE`), dùng cùng `json_escape` và giới hạn kích thước như daemon hiện nay;
   - gửi từng sự kiện qua đường `curl` dùng memfd sẵn có, và chờ kết quả như `--test-alert` đang làm;
   - chỉ lưu cursor journal vào `/var/lib/pamsignal/forward.cursor` sau khi nhận phản hồi 2xx (ghi ra file tạm, `fsync`, `rename`; mode 0600; `O_NOFOLLOW`).
3. **Chính sách gửi lại.** Khi gặp lỗi mạng, HTTP 408, 429 hoặc 5xx, cursor giữ nguyên và forwarder thử lại với exponential backoff có jitter (1 giây, nhân đôi, tối đa 5 phút). Nó tôn trọng `Retry-After` nếu receiver gửi. Mọi mã 4xx khác nghĩa là receiver từ chối payload: thử lại sẽ chặn hàng đợi mãi mãi, nên forwarder ghi cảnh báo, đếm sự kiện là bị từ chối, rồi đi tiếp.
4. **Bảo đảm gửi: ít nhất một lần.** Nếu crash giữa lúc nhận 2xx và lúc ghi cursor, sự kiện được gửi lại. Receiver chống trùng bằng `(host.hostname, event.id)`.
5. **ID sự kiện ổn định.** Mỗi entry có cấu trúc có thêm `EVENT_ID`, gửi đi dưới dạng ECS `event.id`. ID được tạo từ số thứ tự journal của entry PAM gốc (`<seqnum_id>-<seqnum>`, đọc từ cursor của nó), thêm hậu tố cho các phát hiện (ví dụ `-bf` cho brute force). Cùng một entry gốc luôn cho ra cùng một ID, nên entry bị replay cũng được chống trùng. ID không chứa dữ liệu cá nhân. ID là duy nhất trong một host chứ không phải giữa các host (máy chủ clone từ một image đã có sẵn file journal sẽ tiếp tục cùng chuỗi sequence của journal), nên receiver chống trùng theo `(host.hostname, event.id)`.
6. **Số thứ tự.** Mỗi lần daemon khởi động, nó chọn một stream ID ngẫu nhiên (`sd_id128_randomize`), và mỗi entry có cấu trúc nhận số tiếp theo trong stream đó: `PAMSIGNAL_STREAM` và `EVENT_SEQUENCE`, gửi đi dưới dạng `pamsignal.stream` và ECS `event.sequence`. Receiver thấy số 41 rồi 44 trong cùng một stream thì biết thiếu hai sự kiện. Stream mới đánh dấu daemon vừa restart, bản thân thông tin này cũng có ích. Không có bộ đếm nào được lưu, nên daemon vẫn không ghi gì xuống đĩa.
7. **Heartbeat.** Cứ mỗi `webhook_heartbeat_sec` (mặc định 300, 0 là tắt), daemon ghi một entry `heartbeat` (`event.kind: state`) gồm phiên bản, stream ID và số thứ tự cuối. Heartbeat đi cùng đường với sự kiện: daemon, journal, forwarder, receiver. Vì vậy một heartbeat đến nơi chứng minh cả chuỗi hoạt động, không chỉ riêng forwarder. Khi gửi heartbeat, forwarder thêm thông tin backlog: số entry đang chờ và tuổi của entry cũ nhất.
8. **Khoảng trống forwarder không lấp được.** Nếu journald đã rotate hoặc vacuum mất entry mà cursor trỏ tới (mất kết nối lâu hơn thời gian lưu journal), forwarder tiếp tục từ entry cũ nhất còn lại và gửi một sự kiện `delivery_gap`. Receiver vốn đã thấy dải số thứ tự bị thiếu. Sự kiện này cho biết lý do.
9. **Bộ lọc.** Ở chế độ journal, webhook nhận mọi sự kiện có cấu trúc. `enable_notification_type` và `alert_cooldown_sec` vẫn áp dụng cho kênh chat. Lọc là việc của receiver, vì một timeline có lỗ cố ý thì không thể chỉ ra lỗ thật.
10. **Định dạng truyền.** Vẫn một object JSON cho mỗi POST, các trường hiện có giữ nguyên. `event.id`, `event.sequence`, `pamsignal.stream` và hai action `heartbeat` / `delivery_gap` là phần thêm. Receiver bỏ qua trường lạ vẫn chạy bình thường.

Config key mới (daemon và forwarder cùng đọc từ một `pamsignal.conf`):

| Key | Giá trị | Mặc định |
|-----|---------|----------|
| `webhook_delivery` | `direct`, `journal` | `direct` |
| `webhook_heartbeat_sec` | `0` đến `86400` | `300` |

`pamsignal --check-config` cảnh báo khi `webhook_delivery = journal` mà journal là volatile (chỉ có `/run/log/journal`), vì khi đó sự kiện đang chờ sẽ mất khi reboot.

## Các phương án đã cân nhắc

### Phương án A: Giữ fire-and-forget, thêm `curl --retry`

Tiến trình con nhận thêm `--retry 5 --retry-all-errors --retry-max-time 300`.

| Tiêu chí | Đánh giá |
|----------|----------|
| Độ phức tạp | Thấp: vài phần tử `argv` |
| Độ bền | Chịu được gián đoạn vài phút. Mất khi daemon restart, reboot, hoặc mất kết nối lâu hơn |
| Phát hiện khoảng trống | Không có |
| Tài nguyên | Tiến trình con sống tới 5 phút. Một đợt dồn dập trong lúc mất kết nối có thể chạm giới hạn `RLIMIT_NPROC` 64, và khi đó cảnh báo mới bị bỏ |
| Thay đổi tài nguyên | Không |

**Ưu:** rất đơn giản; không thêm tiến trình, unit hay trạng thái.
**Nhược:** chỉ giải quyết gián đoạn ngắn nhất; mất dữ liệu vẫn im lặng; đẩy giới hạn fork vào cuộc đúng lúc receiver đang tắt.

### Phương án B: Thư mục spool riêng

Daemon ghi mỗi payload webhook vào `/var/lib/pamsignal/spool/` (file tạm rồi rename), và một sender xả dần.

| Tiêu chí | Đánh giá |
|----------|----------|
| Độ phức tạp | Cao: định dạng file, quota, dọn dẹp, xử lý file hỏng |
| Độ bền | Tốt, không phụ thuộc cấu hình journal |
| Phát hiện khoảng trống | Có thể, dùng cùng cơ chế số thứ tự |
| Tài nguyên | Bản sao thứ hai của mọi sự kiện trên đĩa; cần giới hạn dung lượng và chính sách khi spool đầy |
| Thay đổi tài nguyên | Daemon chính ghi đĩa cho mỗi sự kiện; `ProtectSystem=strict` phải mở thêm một đường dẫn ghi được |

**Ưu:** vẫn chạy được khi journal là volatile.
**Nhược:** lặp lại thứ journal đã lưu; thêm ghi đĩa và chính sách quota vào tiến trình quan trọng nhất về bảo mật; thêm code trong tiến trình cha.

### Phương án C: Journal làm hàng đợi, forwarder riêng (được chọn)

| Tiêu chí | Đánh giá |
|----------|----------|
| Độ phức tạp | Trung bình: một chế độ mới, một unit, một file cursor |
| Độ bền | Bằng journal: qua được restart và reboot nếu journal persistent, và mất kết nối trong thời gian lưu của journal |
| Phát hiện khoảng trống | Có: số thứ tự, heartbeat, `delivery_gap` |
| Tài nguyên | Forwarder chạy một `curl` tại một thời điểm; backlog nằm trong journal, vốn đã có giới hạn dung lượng |
| Thay đổi tài nguyên | Không có nếu không bật. Khi bật: thêm một tiến trình và một file cursor khoảng 100 byte, thuộc unit forwarder chứ không thuộc daemon |

**Ưu:** không có bản sao dữ liệu thứ hai; daemon chính chỉ thêm vài trường journal và heartbeat; forwarder có crash, treo hay bị dừng cũng không ảnh hưởng việc phát hiện; journald lo việc lưu giữ và rotate.
**Nhược:** phụ thuộc journal persistent; thêm unit thứ hai, đi ngược dòng "không có tiến trình relay riêng" trong [kiến trúc](../architecture.md#quyết-định-thiết-kế); đọc journal theo cursor là vùng mà issue #52 đã lộ ra các trường hợp biên.

### Phương án D: Hướng dẫn dùng shipper có sẵn (Vector, Fluent Bit, `systemd-journal-upload`)

Giữ nguyên PAMSignal. Chỉ người dùng tới một log shipper có nguồn journald, checkpoint và sink HTTP.

| Tiêu chí | Đánh giá |
|----------|----------|
| Độ phức tạp | Không có trong PAMSignal; vừa phải với người dùng |
| Độ bền | Tốt, các công cụ này có checkpoint và retry |
| Phát hiện khoảng trống | Một phần: có retry, nhưng không có gì đánh dấu host đã im lặng |
| Tài nguyên | Thêm một agent trên mỗi host, thường lớn hơn chính PAMSignal |
| Thay đổi tài nguyên | Dependency mới do người dùng chọn và tự duy trì |

**Ưu:** không thêm code; đội đã chạy shipper giữ được một pipeline duy nhất.
**Nhược:** quá nặng cho các fleet nhỏ mà PAMSignal nhắm tới; mỗi người dùng phải tự dựng lại mapping ECS; `systemd-journal-upload` gửi định dạng journal export tới `systemd-journal-remote`, không gửi JSON tới endpoint tùy ý.

## Phân tích đánh đổi

Lựa chọn thật sự nằm giữa B và C. Cả hai đều bền và đều hỗ trợ phát hiện khoảng trống. Khác biệt là hàng đợi nằm ở đâu. B thêm code lưu trữ, quota và dọn dẹp vào bên trong tiến trình không được phép hỏng. C dùng lại nơi lưu trữ đã có sẵn, đã có giới hạn, và vốn là nguồn sự thật cho sự kiện PAMSignal. C giữ daemon chính gần như nguyên vẹn, và dồn mọi thứ có thể chặn hoặc hỏng (mạng, backoff, backlog tăng dần) vào một tiến trình mà nếu nó hỏng thì việc phát hiện vẫn không bị ảnh hưởng.

Cái giá của C là phụ thuộc journal persistent. Lưu trữ persistent phổ biến trên các distro hiện nay (action item 1 sẽ xác nhận distro nào), `--check-config` cảnh báo khi thiếu, và heartbeat cùng số thứ tự khiến mọi mất mát phát sinh đều hiện ra với receiver thay vì im lặng. Spool có thể bảo vệ trước journal volatile, nhưng một host có journal volatile vốn đã mất lịch sử xác thực local sau mỗi lần reboot. Sửa điều đó là việc của cấu hình journald, không phải của PAMSignal.

C cũng bẻ cong nguyên tắc "không có tiến trình relay riêng". Nguyên tắc đó tồn tại để tránh thêm một thứ phải cài và cấu hình. Ở đây forwarder là cùng binary, đọc cùng file config, nằm trong cùng package, và chỉ chạy với người dùng bật nó. Các lý do cô lập mà nguyên tắc đó được viết ra để bảo vệ còn mạnh hơn, không yếu đi.

Phương án A đáng giữ như một thay đổi riêng, nhỏ hơn, cho chế độ `direct`, với `--retry-max-time` ngắn để tiến trình con không dồn lại. Phương án D vẫn được giữ trong tài liệu cho các đội đã chạy shipper. Hai trường journal mới `EVENT_ID` và `EVENT_SEQUENCE` cũng có ích cho họ.

## Bảo mật và quyền riêng tư

- **Không có loại dữ liệu mới.** Payload giữ các trường hiện có. Các trường mới là định danh và bộ đếm. Heartbeat chứa phiên bản, hostname, stream ID, số thứ tự và kích thước backlog.
- **Entry giả mạo.** User local nào cũng ghi được `SYSLOG_IDENTIFIER=pamsignal`. Forwarder so khớp theo `_SYSTEMD_UNIT` và `_UID`, do journald đặt từ credential của kernel, nên chỉ user `pamsignal` (hoặc root, vốn nằm ngoài threat model) mới chèn được sự kiện vào luồng webhook.
- **Ranh giới mạng không đổi.** Daemon vẫn không làm I/O mạng. Forwarder chỉ gửi request qua đường `curl` sẵn có: secret trong memfd, environment đã xóa, `--proto =https`, dọn fd, `RLIMIT_NPROC`.
- **Hai phản đối của NS6.** *Làm hỏng trạng thái:* trạng thái mới duy nhất là một file cursor, mode 0600, trong `StateDirectory=` thuộc unit forwarder. File chứa vị trí trong journal, không chứa nội dung sự kiện. Cursor hỏng hoặc bị sửa chỉ có thể khiến forwarder gửi lại hoặc bỏ qua sự kiện, và số thứ tự làm lộ cả hai trường hợp với receiver. *DoS làm đầy đĩa:* hàng đợi không thêm dung lượng lưu trữ. Backlog là các entry journald vốn đã giữ, trong giới hạn `SystemMaxUse=` / `MaxRetentionSec=` của chính journald. Bản thân daemon vẫn không ghi gì xuống đĩa, nên hạn chế "không có trạng thái persistent" vẫn đúng với daemon và chỉ cần thu hẹp cho forwarder.
- **Tài nguyên có giới hạn.** Một request tại một thời điểm; backoff có trần; backlog bị giới hạn bởi thời gian lưu của journal; kích thước payload bị giới hạn bởi các buffer hiện có.
- **Thu hồi.** Xóa `webhook_url` hoặc dừng unit là dừng toàn bộ lưu lượng ra ngoài. Không có gì được cache ngoài journal.

## Hệ quả

**Dễ hơn:**
- Receiver dựng được timeline đầy đủ cho từng host và biết khi nào nó không đầy đủ (lỗ trong số thứ tự, host im lặng, `delivery_gap`).
- Bảo trì receiver (deploy, restart) không còn làm mất sự kiện.
- Các replay kiểu issue #52 trở nên vô hại với receiver có chống trùng theo `event.id`.

**Khó hơn:**
- Hai unit phải viết tài liệu, đóng gói và test trên mọi distro.
- Receiver phải chống trùng, theo dõi số thứ tự và heartbeat thì mới hưởng lợi. Các receiver ví dụ phải minh họa cách làm.
- Lưu lượng webhook nhiều hơn ở chế độ journal vì không còn bộ lọc. Một host SSH công khai có thể gửi hàng nghìn sự kiện `login_failure` mỗi ngày.

**Cần xem lại:**
- Gửi theo lô (NDJSON hoặc một mảng JSON mỗi POST) nếu request theo từng sự kiện tỏ ra quá chậm trong các đợt brute force. Việc này cần receiver chủ động bật.
- Có nên giữ `direct` làm mặc định sau khi chế độ journal đã chạy thực tế.
- Ký payload (HMAC trên body), vẫn nằm ngoài phạm vi theo [NS8](../threat-model.md#ns8-alert-payload-được-ký-hmac) vì cần thư viện mật mã. Dù vậy `event.id` thay khóa chống trùng mà NS8 gợi ý `(host, @timestamp, event.action)` bằng một khóa chính xác.

## Việc cần làm

1. [ ] (Mới xong một phần, xem nhật ký quyết định.) Kiểm tra chế độ lưu journal mặc định trên mọi distro được hỗ trợ (Debian 12, Ubuntu 22.04/24.04, Fedora, AlmaLinux/Rocky 9) và ghi vào [deployment](../deployment.md).
2. [x] Daemon: thêm `EVENT_ID`, `PAMSIGNAL_STREAM`, `EVENT_SEQUENCE` vào mọi entry có cấu trúc; thêm các trường JSON webhook cần mà journal hiện chưa có (`PAMSIGNAL_AUTH_METHOD`, `PROCESS_USER_ID`); ghi entry `heartbeat`.
3. [x] Daemon: config key `webhook_delivery` và `webhook_heartbeat_sec`, reload được bằng SIGHUP; bỏ POST webhook trực tiếp ở chế độ journal; cảnh báo journal volatile trong `--check-config`.
4. [x] Forwarder: chế độ `--forward` (so khớp theo trường tin cậy, dựng lại JSON, file cursor, phân loại HTTP status từ response header, backoff, `delivery_gap`, backlog trong heartbeat).
5. [x] `pamsignal-forward.service.in` với hardening của unit chính cộng `StateDirectory=pamsignal`; đóng gói deb và rpm, unit tắt mặc định.
6. [x] Test CMocka cho đọc ghi file cursor, phân tích entry, phân loại status, lịch backoff và JSON được forward nằm trong `tests/test_forward.c`. `tests/forward_e2e.sh` tự động hóa lần chạy e2e thủ công (làm lần đầu trên Debian 12, systemd 252, và Ubuntu 24.04, systemd 255): receiver trả 503 kèm `Retry-After`, receiver sập trong lúc forwarder restart, một lần bị từ chối 400, các sự kiện được ghi trong lúc forwarder dừng, một cursor bị vacuum và một cursor không đọc được, và một journal volatile được chuyển sang persistent trong lúc forwarder đang chạy. Mọi sự kiện phải đến đúng một lần và không hụt sequence. `pamsignal --diagnose-forward` diễn tập một lần khởi động forwarder ở chế độ chỉ đọc, và `tests/journal_lab/forward.sh` dùng nó để chạy lại các journal được sinh ra: một boot trước đó ở lần khởi động đầu, cursor ở cuối và ở giữa một boot, cursor bị vacuum, các entry được một lần flush chép sang dưới cursor mới, một cursor không đọc được. CI chạy cả hai trên mọi pull request.
7. [x] Tài liệu (EN và VI): [configuration](../configuration.md), [alerts](../alerts.md) (hợp đồng với receiver: chống trùng, số thứ tự, heartbeat), [architecture](../architecture.md), [deployment](../deployment.md), [threat model](../threat-model.md) (NS6, khóa chống trùng của NS8, hạn chế thiết kế), man page. Các receiver ví dụ đã chống trùng và báo sự kiện bị thiếu; xem nhật ký quyết định.
8. [x] Thay đổi nhỏ riêng: `curl --retry` có giới hạn cho chế độ `direct` (Phương án A). Xem nhật ký quyết định.
