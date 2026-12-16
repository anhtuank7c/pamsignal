# Architecture

> [English](../architecture.md) · **Tiếng Việt**

PAMSignal được thiết kế xung quanh một nguyên tắc cốt lõi: **làm tốt một việc với ít thành phần chuyển động nhất có thể.**

Nó đăng ký theo dõi systemd journal, lọc các thông báo liên quan đến PAM từ sshd, sudo, su và login, phân tích từng thông báo để trích xuất dữ liệu có cấu trúc (tên người dùng, địa chỉ IP nguồn, cổng, dịch vụ, phương thức xác thực), rồi ghi lại các sự kiện có cấu trúc trở lại journal với các trường tùy chỉnh. Nó theo dõi các lần đăng nhập thất bại theo IP và phát hiện các mẫu brute-force. Tuỳ chọn, nó gửi các cảnh báo best-effort đến các nền tảng nhắn tin mà không gây rủi ro cho việc giám sát cốt lõi.

Single binary. Single config file. Single dependency (`libsystemd`). Không database, không web server, không relay process riêng biệt.

## Sơ đồ

Các sơ đồ dưới đây là file SVG có thể chỉnh sửa: GitHub hiển thị chúng như ảnh, còn mở cùng file đó bằng [draw.io](https://www.drawio.com/) thì có thể sửa trực tiếp (xem [Chỉnh sửa sơ đồ](development.md#chỉnh-sửa-sơ-đồ)). Bấm vào sơ đồ để xem kích thước đầy đủ.

### Kiến trúc

[![PAMSignal architecture: PAM services write to journald; the pamsignal daemon reads, parses and re-journals each event, then forks curl to send alerts](../diagrams/architecture.drawio.svg)](../diagrams/architecture.drawio.svg)

Các con số đi theo một sự kiện xác thực:

1. Một SSH client, hoặc một user cục bộ chạy `sudo` / `su` / `login`, thực hiện xác thực.
2. PAM service ghi một dòng log vào journald, journald gắn thêm metadata đáng tin cậy (`_EXE`, `_PID`, `_UID`, `_HOSTNAME`).
3. Daemon thức dậy khi có sự kiện inotify và đọc entry từ chính file journal mà nó được ghi vào, chỉ giữ các syslog identifier sshd, sshd-session, sudo, su và login, cộng với mọi entry từ `ssh.service` / `sshd.service` và các entry của [action Fail2Ban](configuration.md#fail2ban) (`pamsignal-fail2ban`).
4. `utils.c` phân tích message thành một sự kiện có cấu trúc.
5. `journal_watch.c` ghi sự kiện có cấu trúc trở lại journal (xem [Các trường journal có cấu trúc](#các-trường-journal-có-cấu-trúc)).
6. `notify.c` quyết định sự kiện có cần cảnh báo hay không và định dạng nó.
7. Daemon fork một tiến trình con `curl` ngắn hạn và không chờ nó.
8. curl gửi cảnh báo qua HTTPS.
9. Quản trị viên nhận được tin nhắn chat.

| Module | Trách nhiệm |
|--------|-------------|
| `main.c` | Phân tích CLI (`--check-config`, `--test-alert`, ...), từ chối chạy bằng root, kiểm tra quyền đọc journal, thứ tự khởi động, `PR_SET_NO_NEW_PRIVS`, giới hạn `RLIMIT_NPROC` cho các tiến trình con curl |
| `init.c` | Signal handler (cờ atomic), tự động thu hồi các tiến trình con curl, PID file |
| `config.c` | Bộ phân tích INI, kiểm tra hợp lệ, `trusted_sources`, reload bằng SIGHUP vào một struct tạm |
| `journal_watch.c` | Đọc journal (mỗi file journal đang ghi một reader riêng), cổng kiểm tra lúc khởi động, vòng lặp sự kiện, kiểm tra giả mạo `_EXE`, ghi journal có cấu trúc, theo dõi brute-force, login-after-failures và IP đã bị ban |
| `utils.c` | Các bộ phân tích PAM message neo theo tiền tố, kiểm tra IP (`inet_pton`), làm sạch log |
| `sudo_cmd.c` | Dòng lệnh của chính sudo: bộ phân tích, kiểm tra dòng giả mạo, ghép các dòng sudo đã cắt, quy tắc bí mật, các mức chi tiết |
| `fail2ban.c` | Các entry của action Fail2Ban: bộ phân tích, kiểm tra jail và IP, bảng các lần ban gần đây làm nền cho `login_from_banned_ip` |
| `notify.c` | Lọc theo loại thông báo và cooldown, văn bản chat (compact / pretty), ECS JSON, config curl qua memfd, gửi bằng fork+exec |

### Luồng sự kiện

[![Sequence diagram: one failed SSH password from log line to chat alert, including the brute-force and login-after-failures trackers](../diagrams/event-flow.drawio.svg)](../diagrams/event-flow.drawio.svg)

Bản ghi journal luôn được ghi trước khi thử gửi bất kỳ cảnh báo nào. Entry không khớp mẫu PAM nào, hoặc có `_EXE` bị thiếu hay không phải binary đáng tin cậy, sẽ bị bỏ qua. Đáng tin cậy nghĩa là đường dẫn nằm dưới `/usr/`, `/bin/`, `/sbin/`, `/lib/`, `/lib64/` hoặc `/opt/` và có basename là `sshd`, `sshd-session`, `sudo`, `su`, `login` hoặc `systemd-logind`. Cảnh báo chat theo từng sự kiện không được gửi cho các lần sudo/su thất bại (những trường hợp này chỉ cảnh báo dưới dạng brute force) và cho các nguồn nằm trong `trusted_sources`; bộ theo dõi brute-force và login-after-failures vẫn thấy mọi sự kiện.

Dòng lệnh của chính sudo (`alice : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=...`) đi theo một đường riêng qua `sudo_cmd.c`, trước các bộ phân tích PAM. sudo cắt một dòng dài hơn khoảng 960 byte thành nhiều entry, các entry sau bắt đầu bằng `(command continued)`, và riêng mảnh đầu có thể trông như một dòng hoàn chỉnh, vô hại. Vì vậy các mảnh được ghép theo từng tiến trình sudo (bốn dòng cùng lúc, mỗi dòng tối đa 16 KB), và một dòng chỉ được phân tích khi đã đủ: khi cùng tiến trình đó ghi bất cứ thứ gì khác, thường là dòng session của pam_unix, hoặc sau một giây không có mảnh nào nữa. Một mảnh đến sau khi dòng của nó đã được xử lý mà có chứa trường sẽ bị báo là `sudo_log_forged`. Lệnh bị từ chối không có dòng session, nên được báo khi một giây đó trôi qua. Một entry sudo phải đến từ một binary `sudo` tin cậy, hoặc, vì sudo thường thoát trước khi journald đọc được executable của nó, không có `_EXE` và có `_COMM` là `sudo`. Cả hai đều được đọc từ `/proc` sau khi dòng đến, nên một chương trình có thể gửi một dòng rồi exec sudo để mượn chúng; vì vậy dòng đó còn phải nêu đúng tên tài khoản của `_UID` mà kernel gắn vào, trừ khi đó là root (xem [Configuration → Lệnh sudo](configuration.md#lệnh-sudo)). sudo ghi `TTY=`, `CHROOT=` (với `-R`) và `PWD=` trước `USER=`; một dòng nêu một user và một lệnh nhưng các trường sai thứ tự đó sẽ bị báo là `sudo_log_forged`. Giới hạn tốc độ (rate limit) của journald có thể làm rơi các mảnh của một dòng bị cắt khi log dồn dập; dòng đó khi ấy được đọc từ những mảnh đã đến, nên một đợt flood canh đúng lúc với một lệnh sudo dài có thể chỉ để lại mảnh đầu trông vô hại.

[Action Fail2Ban](configuration.md#fail2ban) ghi các entry của nó bằng `logger --journald`, lệnh này thường thoát trước khi journald đọc được entry `/proc` của nó, nên không có `_EXE` để kiểm tra. Fail2Ban chạy các action của nó bằng root, và chỉ các entry có `_UID=0` mới được đọc; mọi bên ghi khác dùng identifier `pamsignal-fail2ban` đều bị bỏ qua. Jail phải gồm 1 đến 63 chữ cái, chữ số, `-`, `_` hoặc `.`, và IP phải phân tích được bằng `inet_pton`; IP được lưu ở dạng chuẩn tắc, nên `2001:DB8::1` và `2001:db8::1` là cùng một địa chỉ, và địa chỉ IPv4-mapped `::ffff:192.0.2.1` được coi là `192.0.2.1`. Mỗi lần ban và unban được ghi vào một bảng 4096 IP, giữ riêng lần ban cuối và lần unban cuối, nên các entry đọc sai thứ tự vẫn cho cùng một kết quả; khi bảng đầy, IP có lần ban kết thúc sớm nhất bị loại bỏ (lần ban vĩnh viễn bị loại sau cùng), kèm một cảnh báo nếu lần ban đó vẫn còn tính trong `banned_ip_window_sec`. Lúc khởi động, daemon đọc lại từ journal các entry của action trong 30 ngày gần nhất, cộng thêm `banned_ip_window_sec`, vào bảng đó, từ mới nhất trở về trước, cho tới 16384 entry hoặc 4096 IP. Ở chế độ direct, webhook `ip_banned` và `ip_unbanned` bị giới hạn 30 cái mỗi phút: mỗi cái là một tiến trình con curl, và một lần Fail2Ban khởi động lại sẽ ban lại mọi IP cùng lúc.

### Vòng đời

[![Sequence diagram: startup under systemd, the watchdog loop, SIGHUP reload and shutdown](../diagrams/lifecycle.drawio.svg)](../diagrams/lifecycle.drawio.svg)

## Mô hình cô lập cảnh báo

Các cảnh báo là **best-effort và không thể làm gián đoạn việc giám sát cốt lõi**. Đây là cách hoạt động:

Sơ đồ [luồng sự kiện](#luồng-sự-kiện) thể hiện điều này ngay sau bước ② (`ps_notify_event`): tiến trình cha fork, tiến trình con chạy curl, còn tiến trình cha quay lại vòng lặp sự kiện mà không chờ.

**Tại sao thiết kế này an toàn:**

1. Tiến trình cha **luôn ghi vào journal trước**: bản ghi cốt lõi được lưu trữ trước khi có bất kỳ nỗ lực cảnh báo nào
2. `fork()` tạo ra một tiến trình con copy-on-write: nhẹ trên Linux, không có trạng thái chia sẻ
3. Tiến trình cha **không chờ** tiến trình con; nó tiếp tục vòng lặp sự kiện ngay lập tức
4. Nếu tiến trình con bị crash, segfault hoặc treo, tiến trình cha hoàn toàn không bị ảnh hưởng
5. Nếu Telegram/Slack/Discord bị sập, tiến trình con timeout và thoát, pamsignal tiếp tục giám sát
6. `SIGCHLD` bị bỏ qua (`SA_NOCLDWAIT`) nên các zombie process được tự động thu dọn
7. Tiến trình con `exec` `/usr/bin/curl` với môi trường đã được xóa sạch (chỉ còn `PATH=/usr/bin:/bin`); không có HTTP library nào được link vào tiến trình cha
8. `RLIMIT_NPROC` được giới hạn ở 64 cho user của daemon, nên một cơn lũ cảnh báo không thể fork vô hạn: các lời gọi `fork()` vượt mức sẽ thất bại và những cảnh báo đó bị bỏ kèm một warning trong journal

### Cách gọi curl (config dùng memfd)

Mỗi sender theo kênh (Telegram, Slack/Discord, Teams, WhatsApp, custom webhook) đều đi qua một điểm vào nội bộ duy nhất (`post_alert` trong `src/notify.c`). Điểm này ghi cấu hình per-request vào một file được tạo bởi `memfd_create()` trong bộ nhớ và truyền cho curl dưới dạng `-K /dev/fd/9`. Memfd có bit CLOEXEC được xóa bằng `dup2`; mọi file descriptor kế thừa khác đều được đóng trong tiến trình con trước khi `execv`.

Nội dung trong memfd config:

- `url = "<endpoint>"`: luôn có mặt.
- `header = "<full Name: value>"`: có khi kênh cần auth header. WhatsApp dùng nội bộ cho Meta Cloud API Bearer; kênh custom-webhook dùng cho `webhook_auth_header`.
- `cert = "<path>"`, `key = "<path>"`, `cacert = "<path>"`: có khi kênh custom-webhook được cấu hình mTLS. Bản thân các đường dẫn không phải bí mật (nội dung file mới là bí mật, và nằm trên đĩa trong ranh giới tin cậy của daemon), nhưng việc định tuyến chúng qua cùng memfd config giúp `argv` của tiến trình con curl tối giản và nhất quán bất kể có bao nhiêu tùy chọn xác thực được cấu hình.

Hiệu ứng trên `/proc/<pid>/cmdline` của tiến trình con curl: mỗi lần gửi cảnh báo đều tạo ra một `argv` là `curl -s -S -o /dev/null --retry 3 --retry-connrefused --retry-max-time 60 --max-time 10 --proto =https --proto-redir =https -H "Content-Type: application/json" -K /dev/fd/9 -d <body>`, giống hệt nhau ngoại trừ JSON body, dù là kênh nào hay chế độ xác thực nào đang được dùng. `-o /dev/null` giữ response body ngoài journal, nơi systemd ghi stdout của daemon. (`pamsignal --test-alert` dùng `-f` thay cho các tùy chọn retry, để một HTTP status lỗi trở thành exit code khác 0; nó chờ từng tiến trình con để báo kết quả theo từng kênh.) Một người dùng không có đặc quyền đọc `/proc/*/cmdline` không thể biết từ command line liệu có token, client cert, hay cả hai được cấu hình, chứ chưa nói đến việc thu thập các giá trị đó.

Các flag `--proto =https` / `--proto-redir =https` vẫn ở trên `argv` (không nằm trong file config) để có thể kiểm tra từ bên ngoài như một đảm bảo hardening: bất kỳ ai xem xét tiến trình đang chạy đều có thể xác nhận rằng các scheme cleartext / non-HTTPS bị từ chối ngay cả trước cổng validator.

## Forwarder đọc journal

Với `webhook_delivery = journal` (xem [Configuration → Cách gửi webhook](configuration.md#cách-gửi-webhook)), daemon không POST lên `webhook_url` nữa, và một tiến trình thứ hai từ cùng binary, `pamsignal --forward` (unit `pamsignal-forward.service`), đảm nhận việc gửi webhook. Thiết kế được ghi lại trong [ADR-0001](adr/0001-reliable-webhook-delivery.md).

- **Journal chính là hàng đợi.** Daemon ghi mọi sự kiện thành một entry journal có cấu trúc trước mọi việc khác, như trước nay. Forwarder đọc lại các entry đó, so khớp theo các trường mà chính journald đặt từ credential của bên gửi (`_SYSTEMD_UNIT=pamsignal.service` và uid của `pamsignal`), nên một user cục bộ ghi `SYSLOG_IDENTIFIER=pamsignal` không thể chèn sự kiện vào webhook.
- **Payload được dựng lại từ các trường có cấu trúc**, không bao giờ từ `MESSAGE`, bằng cùng các formatter, `json_escape` và giới hạn kích thước như chế độ direct, cộng thêm `event.sequence` và `pamsignal.stream`. IP nguồn được kiểm tra lại bằng `inet_pton`.
- **Mỗi lần một request, chờ câu trả lời.** Forwarder fork cùng tiến trình con `curl` đã hardening như daemon (secret qua memfd, environment đã xóa, `--proto =https`), thêm `-D -` để đọc status line và `Retry-After` từ một pipe. `2xx` thì đi tiếp; `400`, `413`, `415` và `422` thì bỏ qua entry; mọi trường hợp khác được gửi lại với backoff hàm mũ có giới hạn.
- **State duy nhất là một cursor.** Sau mỗi lần gửi xong, forwarder lưu cursor journal của entry đó vào `/var/lib/pamsignal/forward.cursor` (file tạm, `fsync`, `rename`, mode `0600`, `O_NOFOLLOW`), tối đa mỗi giây một lần khi entry vẫn đang tới, và luôn lưu khi đã đuổi kịp hoặc khi dừng. Khi khởi động lại, nó seek tới cursor đó. Nếu không còn entry nào mang cursor đó, vì journald đã vacuum nó hoặc vì một lần flush từ `/run` sang `/var` đã chép nó dưới một cursor mới, forwarder đi từ entry cũ nhất và bỏ qua những gì đã gửi, so boot ID và thời gian monotonic trong cùng một boot, và thời gian wall-clock giữa các boot khác nhau. Một khoảng trống được báo bằng sự kiện `delivery_gap`. Khi journal đang volatile lúc forwarder khởi động và `/var/log/journal` xuất hiện sau đó (journal được chuyển sang persistent rồi flush), forwarder mở lại journal và tiếp tục theo đúng cách đó: một journal đang mở không theo dõi thư mục chưa tồn tại lúc mở, và lần flush xóa các file trong `/run` mà nó đang đọc.
- **Tách biệt khỏi việc phát hiện.** Forwarder có thể dừng, treo hay crash mà không ảnh hưởng tới daemon, vì daemon không bao giờ chờ nó. Nó chạy dưới user `pamsignal` với cùng sandbox như unit của daemon, và chỉ `StateDirectory=` là ghi được.

## Các trường journal có cấu trúc

PAMSignal ghi sự kiện bằng `sd_journal_send()` với tên trường được căn chỉnh theo [Elastic Common Schema (ECS)] để các công cụ SIEM hiện có có thể ingest journal trực tiếp qua tên trường ECS chuẩn thay vì một từ điển riêng của nhà cung cấp. (Từ series v0.2.x, PAMSignal cũng phát ra song song bộ trường `PAMSIGNAL_*`; các trường legacy đó đã bị loại bỏ trong v0.3.0, vì vậy hãy cập nhật mọi query `journalctl PAMSIGNAL_EVENT=…` sang các dạng ECS bên dưới. `PAMSIGNAL_ACTOR` là một trường mới, riêng biệt, không thuộc nhóm đã bị loại bỏ.)

Mọi entry đều được ghi với `SYSLOG_IDENTIFIER=pamsignal` và một `MESSAGE` dễ đọc (ví dụ `pamsignal: LOGIN_FAILED user=root from=203.0.113.45 port=51234 service=sshd auth=password at <ts>`). Cho các sự kiện login / session:

| Trường | Ví dụ | Mô tả |
|-------|---------|-------------|
| `EVENT_ACTION` | `login_failure` | Một trong: `session_opened`, `session_closed`, `login_success`, `login_failure`, `brute_force_detected`, `login_after_failures` |
| `EVENT_CATEGORY` | `authentication` | Danh sách phân cách bằng dấu phẩy; session thêm `session`, brute-force và login-after-failures thêm `intrusion_detection` |
| `EVENT_KIND` | `event` | `event` cho quan sát, `alert` cho brute-force và login-after-failures |
| `EVENT_OUTCOME` | `failure` | `success`, `failure`, hoặc `unknown` |
| `EVENT_SEVERITY` | `5` | 3=info, 4=notice, 5=warning, 8=alert, 9=critical |
| `EVENT_MODULE` | `pamsignal` | Luôn là `pamsignal` |
| `USER_NAME` | `root` | Với sshd và session là tài khoản được đăng nhập vào (hoặc bị tấn công); với một lần sudo/su thất bại là actor cục bộ (`ruser`) |
| `SOURCE_IP` | `203.0.113.45` | Chỉ với sự kiện login. IP từ xa (đã được xác thực); để trống khi dòng log không có IP (ví dụ sudo/su cục bộ hoặc `login` trên console thất bại) |
| `SOURCE_PORT` | `51234` | Chỉ với sự kiện login. Cổng từ xa (`0` khi không rõ) |
| `SERVICE_NAME` | `sshd` | PAM service: `sshd`, `sudo`, `su`, `login`, `other` |
| `HOST_HOSTNAME` | `web-01` | Hostname của máy chủ |
| `PROCESS_PID` | `12345` | PID của sshd / sudo / su liên quan đến sự kiện |
| `PAMSIGNAL_ACTOR` | `alice` | Chỉ với sự kiện session: tài khoản đã đăng nhập vào phiên mà `sudo`/`su` chạy từ đó. Để trống khi trùng với `USER_NAME` (một lần đăng nhập SSH), với đăng nhập console (`LOGIN`), với `session_closed`, hoặc khi pam_unix không ghi tên |
| `PROCESS_USER_ID` | `0` | UID của tiến trình đã ghi dòng PAM |
| `PAMSIGNAL_AUTH_METHOD` | `password` | Chỉ với sự kiện login: `password`, `publickey`, `keyboard-interactive`, hoặc `unknown` |
| `PAMSIGNAL_SSH_KEY_TYPE` | `ED25519` | Chỉ với sự kiện login: loại key của lần đăng nhập bằng public key, theo cách sshd gọi. Rỗng với các kiểu đăng nhập khác và khi sshd không ghi key |
| `PAMSIGNAL_SSH_KEY_FINGERPRINT` | `SHA256:Xh2V3x7Q8m0cJ9pQnTq3o4mY0c1x6l8aZr5KQyB2wGk` | Chỉ với sự kiện login: fingerprint của key đó (cũng có trong `MESSAGE` dưới dạng `key=`). Rỗng khi `PAMSIGNAL_SSH_KEY_TYPE` rỗng |

Entry login và session dùng `PRIORITY=5` (notice). Các phát hiện do chính pamsignal ghi có bộ trường khác:

| Phát hiện | `PRIORITY` | Giá trị `EVENT_*` | Các trường khác |
|-----------|-----------|------------------|--------------|
| Brute force từ xa (theo IP) | 4 (warning) | `brute_force_detected`, `authentication,intrusion_detection`, `alert`, `unknown`, `8` | `USER_NAME` (username thử gần nhất), `SOURCE_IP`, `HOST_HOSTNAME`, `PROCESS_PID`, `PAMSIGNAL_ATTEMPTS`, `PAMSIGNAL_WINDOW_SEC` |
| Brute force cục bộ sudo/su (theo actor) | 4 (warning) | giống như trên | `USER_NAME` (actor), `USER_TARGET_NAME` (người dùng mà actor cố leo thang đến, ví dụ `root`), `SERVICE_NAME`, `HOST_HOSTNAME`, `PROCESS_PID`, `PAMSIGNAL_ATTEMPTS`, `PAMSIGNAL_WINDOW_SEC` |
| Đăng nhập sau nhiều lần thất bại | 2 (crit) | `login_after_failures`, `authentication,intrusion_detection`, `alert`, `success`, `9` | `USER_NAME`, `SOURCE_IP`, `SOURCE_PORT`, `SERVICE_NAME`, `HOST_HOSTNAME`, `PROCESS_PID`, `PAMSIGNAL_AUTH_METHOD`, `PAMSIGNAL_FAILURES`, `PAMSIGNAL_WINDOW_SEC` |
| Lệnh sudo | 6 (info) | `sudo_command`, `process`, `event`, `success`, `3` | các trường sudo bên dưới |
| sudo từ chối | 4 (warning) | `sudo_denied`, `authentication,intrusion_detection`, `alert`, `failure`, `8` | các trường sudo bên dưới |
| Bí mật trên dòng lệnh sudo | 4 (warning) | `secret_on_command_line`, `process`, `alert`, `unknown`, `5` | các trường sudo bên dưới |
| Dòng sudo giả mạo | 4 (warning) | `sudo_log_forged`, `process,intrusion_detection`, `alert`, `unknown`, `8` | các trường sudo bên dưới, tất cả đều rỗng trừ `USER_NAME`, `PROCESS_PID`, `PROCESS_USER_ID` và `PAMSIGNAL_SUDO_DETAIL` |
| Ban / unban của Fail2Ban | 5 (notice) | `ip_banned` hoặc `ip_unbanned`, `network,intrusion_detection`, `event`, `unknown`, `3` | `SOURCE_IP`, `HOST_HOSTNAME`, `PAMSIGNAL_FAIL2BAN_JAIL`, `PAMSIGNAL_FAIL2BAN_FAILURES` và `PAMSIGNAL_FAIL2BAN_BANTIME_SEC` (rỗng khi không được báo; `-1` = vĩnh viễn), `PAMSIGNAL_FAIL2BAN_RESTORED` |
| Đăng nhập từ IP đã bị ban | 2 (crit) | `login_from_banned_ip`, `authentication,intrusion_detection`, `alert`, `success`, `9` | `USER_NAME`, `SOURCE_IP`, `SOURCE_PORT`, `SERVICE_NAME`, `HOST_HOSTNAME`, `PROCESS_PID`, `PAMSIGNAL_AUTH_METHOD`, `PAMSIGNAL_SSH_KEY_TYPE`, `PAMSIGNAL_SSH_KEY_FINGERPRINT`, `PAMSIGNAL_FAIL2BAN_JAIL`, `PAMSIGNAL_FAIL2BAN_BANNED_USEC` (0 khi không rõ), `PAMSIGNAL_FAIL2BAN_STILL_BANNED` (`0` hoặc `1`), `PAMSIGNAL_FAIL2BAN_ENDED_USEC` (0 khi vẫn đang bị ban), `PAMSIGNAL_BANNED_IP_WINDOW_SEC` |

Trong một phát hiện, `PROCESS_PID` là PID của lần thử đã vượt ngưỡng (hoặc của lần đăng nhập thành công), `PAMSIGNAL_ATTEMPTS` là số lần thất bại đã vượt ngưỡng, `PAMSIGNAL_FAILURES` là độ dài chuỗi thất bại trước lần đăng nhập thành công, và `PAMSIGNAL_WINDOW_SEC` là giá trị `fail_window_sec` đã cấu hình.

Một entry phát hiện được ghi mỗi lần vượt ngưỡng; `alert_cooldown_sec` chỉ giãn cách các cảnh báo chat và webhook.

Các sự kiện sudo mang lệnh ở mức `sudo_command_detail`, nên entry chỉ chứa những gì được phép rời khỏi host (dòng của chính sudo, với đầy đủ mọi thứ, nằm ngay cạnh trong journal). Mọi trường đều có mặt; những trường mà mức chi tiết hoặc loại sự kiện không dùng thì để rỗng:

| Trường | Ví dụ | Mô tả |
|--------|-------|-------|
| `USER_NAME` | `alice` | Tài khoản đã gõ `sudo` |
| `USER_TARGET_NAME` | `root` | Tài khoản dùng để chạy lệnh (`USER=`) |
| `SERVICE_NAME` | `sudo` | Luôn là `sudo` |
| `PROCESS_PID`, `PROCESS_USER_ID` | `12375`, `1001` | Tiến trình sudo và user đã chạy nó |
| `PROCESS_EXECUTABLE` | `/usr/bin/mysql` | Chương trình |
| `PAMSIGNAL_SUDO_DETAIL` | `program` | Mức chi tiết lúc ghi entry |
| `PAMSIGNAL_SUDO_TTY` | `pts/0` | Terminal, rỗng nếu không có |
| `PAMSIGNAL_SUDO_ARGS`, `PAMSIGNAL_SUDO_CWD`, `PAMSIGNAL_SUDO_ENV` | `-u root -p[REDACTED] shop` | Tham số, thư mục làm việc và biến; chỉ có ở mức `redacted` (đã thay bí mật) và `full` |
| `PAMSIGNAL_SUDO_TRUNCATED` | `0` | `1` khi một trường hoặc cả dòng bị cắt |
| `PAMSIGNAL_SUDO_REASON` | `not_in_sudoers` | Chỉ với `sudo_denied` |
| `PAMSIGNAL_SECRET_RULES` | `secret_option` | Tên các quy tắc bí mật đã khớp, cách nhau bằng dấu phẩy |

`EVENT_ID` là ID của chính entry sudo (mảnh đầu, với dòng bị cắt); entry `secret_on_command_line` thêm `-sec`. Mọi sự kiện sudo đều được ghi vào journal; `alert_cooldown_sec` giãn cách cảnh báo chat theo từng loại sự kiện, actor và chương trình.

Mọi entry, dù là login, session hay phát hiện, đều có thêm các trường định danh để bên tiêu thụ bỏ được bản trùng và nhận ra entry bị mất ([ADR-0001](adr/0001-reliable-webhook-delivery.md)):

| Trường | Ví dụ | Mô tả |
|-------|---------|-------------|
| `EVENT_ID` | `0102...0f10-0000000000001f3b` | ID ổn định của sự kiện, gửi đi dưới dạng ECS `event.id`. Được tạo từ sequence number ID và sequence number trong journal của entry PAM gốc, nên cùng một entry đọc hai lần cho ra cùng một ID. Các phát hiện thêm `-bf` (brute force), `-laf` (đăng nhập sau nhiều lần thất bại) hoặc `-ban` (đăng nhập từ IP đã bị ban) vào ID của entry đã kích hoạt chúng; một lần ban hoặc unban của Fail2Ban lấy ID của entry do action ghi. Nếu không đọc được vị trí của entry gốc thì ID là ngẫu nhiên |
| `PAMSIGNAL_STREAM` | `5f0c...9a21` | 32 chữ số hex, chọn ngẫu nhiên mỗi lần daemon khởi động (dùng invocation ID của systemd nếu không lấy được byte ngẫu nhiên) |
| `EVENT_SEQUENCE` | `42` | 1, 2, 3, ... trong stream. Thiếu một số nghĩa là mất một entry; stream mới nghĩa là daemon vừa restart |
| `PAMSIGNAL_TIMESTAMP_USEC` | `1774794181000000` | Thời điểm entry PAM gốc được ghi, tính bằng micro giây từ epoch (là `@timestamp` của webhook). `__REALTIME_TIMESTAMP` của chính entry này muộn hơn một chút |

`-t pamsignal` khớp theo `SYSLOG_IDENTIFIER`, trường mà bất kỳ user local nào cũng đặt được bằng `logger -t pamsignal`. Để bỏ trùng hoặc phát hiện mất entry bằng `EVENT_ID` và `EVENT_SEQUENCE`, chỉ lấy những entry do chính daemon ghi, dựa trên các trường do journald đặt mà user không giả mạo được: `_SYSTEMD_UNIT=pamsignal.service` và `_UID` của user `pamsignal`. Nếu không, một entry giả có thể chiếm ID của một sự kiện thật chưa được ghi và che mất nó. Webhook không bị ảnh hưởng: chỉ daemon mới tạo JSON của nó.

Daemon cũng ghi một entry heartbeat (`PRIORITY=6`, info) ngay sau khi khởi động, rồi cứ mỗi `webhook_heartbeat_sec` giây (mặc định 300, 0 = tắt; xem [cấu hình](configuration.md#heartbeat)). Heartbeat chứng minh daemon và journal vẫn hoạt động, kể cả khi không có ai đăng nhập:

| Trường | Ví dụ | Mô tả |
|-------|---------|-------------|
| `EVENT_ACTION`, `EVENT_CATEGORY`, `EVENT_KIND`, `EVENT_MODULE` | `heartbeat`, `process`, `state`, `pamsignal` | Giá trị cố định |
| `HOST_HOSTNAME` | `web-01` | Tên máy lúc ghi heartbeat |
| `PAMSIGNAL_VERSION` | `0.10.0` | Version của daemon |
| `PAMSIGNAL_STREAM` | `5f0c...9a21` | Cùng stream ID với các sự kiện của lần khởi động này |
| `PAMSIGNAL_LAST_SEQUENCE` | `42` | `EVENT_SEQUENCE` cuối cùng đã cấp trong stream, 0 khi chưa có sự kiện nào. Bên tiêu thụ nhận được ít sự kiện hơn số này là đã mất phần còn lại, kể cả ở cuối stream, nơi không còn sự kiện nào sau đó để lộ ra khoảng trống |
| `PAMSIGNAL_HEARTBEAT_SEC` | `300` | Khoảng thời gian đang áp dụng, để bên tiêu thụ biết khi nào chờ heartbeat tiếp theo |
| `EVENT_ID` | `5f0c...9a21-hb-000000000000001a` | Stream ID, `-hb-` và số thứ tự heartbeat trong stream (16 chữ số hex) |
| `PAMSIGNAL_TIMESTAMP_USEC` | `1774794181000000` | Thời điểm ghi heartbeat |

Heartbeat không lấy số `EVENT_SEQUENCE`, nên sequence chỉ đếm sự kiện.

Ví dụ query:

```bash
# All pamsignal events
journalctl -t pamsignal

# Only failed logins
journalctl -t pamsignal EVENT_ACTION=login_failure

# Only brute-force alerts (both IP-keyed and local-actor-keyed)
journalctl -t pamsignal EVENT_ACTION=brute_force_detected

# Logins that succeeded right after a run of failures
journalctl -t pamsignal EVENT_ACTION=login_after_failures

# Fail2Ban bans, and logins from banned IPs
journalctl -t pamsignal EVENT_ACTION=ip_banned
journalctl -t pamsignal EVENT_ACTION=login_from_banned_ip

# Commands alice ran with sudo, and the ones sudo refused
journalctl -t pamsignal EVENT_ACTION=sudo_command USER_NAME=alice
journalctl -t pamsignal EVENT_ACTION=sudo_denied

# Events from a specific IP
journalctl -t pamsignal SOURCE_IP=203.0.113.45

# One event by its ID (as sent in the webhook's event.id), only from the daemon
journalctl _SYSTEMD_UNIT=pamsignal.service _UID=$(id -u pamsignal) \
  EVENT_ID=0102030405060708090a0b0c0d0e0f10-0000000000001f3b

# JSON output (for scripting)
journalctl -t pamsignal -o json
```

[Elastic Common Schema (ECS)]: https://www.elastic.co/guide/en/ecs/current/index.html

## Quyết định thiết kế

**Tại sao dùng systemd journal làm đầu ra chính?**
Journal đã có sẵn ở đó. Nó cung cấp các trường có cấu trúc, kiểm soát truy cập, persistence và rotation. Quản trị viên có thể query bằng filter `journalctl`. Script có thể tiêu thụ đầu ra JSON. Không có định dạng log tùy chỉnh nào cần duy trì.

**Tại sao dùng fork+exec curl cho cảnh báo (không dùng libcurl, không dùng relay riêng)?**
Ba mối quan tâm được cân bằng:
- **Khả năng sử dụng:** Một binary, một config file. Không Python, không pip, không service thứ hai để quản lý.
- **Cô lập:** Crash của tiến trình con không ảnh hưởng đến tiến trình cha. Không có HTTP library nào trong không gian địa chỉ của tiến trình cha.
- **Đơn giản:** `curl` có sẵn trên hầu hết mọi máy chủ Linux (và các package đều khai báo phụ thuộc vào nó). Không có thư viện mới nào để biên dịch hay link.

Một relay riêng (journal subscriber bằng Python) là cách tiếp cận kiến trúc thuần khiết nhất nhưng làm đôi độ phức tạp vận hành. Fork+exec đạt được sự cô lập lỗi tương tự với zero độ phức tạp phía người dùng. Relay duy nhất PAMSignal có, [forwarder đọc journal](#forwarder-đọc-journal), là tùy chọn và chính là cùng binary đọc cùng file config; nó tồn tại vì gửi lại cho tới khi thành công cần một tiến trình được phép chờ, còn daemon thì không bao giờ được chờ.

**Tại sao mỗi file journal một reader (thay vì một handle cho cả journal)?**
Một handle `sd_journal` duy nhất gộp mọi file journal thành một dòng bằng cách so sánh entry: theo sequence number nếu cùng một chuỗi file, còn không thì theo thời gian monotonic khi boot ID trùng nhau. Một số nền tảng container (OpenVZ) giữ nguyên boot ID khi container khởi động lại trong khi monotonic clock chạy lại từ đầu, nên thời gian monotonic của hai lần chạy không so sánh được với nhau. Khi đó thứ tự gộp tự mâu thuẫn: một lần restart có thể gửi lại alert cho các lần đăng nhập cũ, và entry mới có thể bị bỏ qua nhiều ngày vì bị coi là cũ hơn vị trí đọc ([#52](https://github.com/anhtuank7c/pamsignal/issues/52)). Các bản systemd mới hơn vẫn so sánh theo cách này. Vì vậy daemon chỉ mở các file mà journald đang ghi (`system.journal`, `user-<uid>.journal`), mỗi file qua một handle riêng không bao giờ so sánh entry giữa các file. File có sẵn lúc khởi động được đọc từ cuối, file xuất hiện sau đó (rotate, phiên đầu tiên của một user) được đọc từ đầu, còn file bị rotate đi thì được đọc hết rồi mới đóng. inotify trên các thư mục journal đánh thức vòng lặp, và cứ 10 giây daemon quét lại một lần để bù cho sự kiện bị lỡ. journald tạo file mới trước rồi mới ghi header, nên file nào chưa mở được lúc tên của nó vừa xuất hiện sẽ được thử lại mỗi 200 ms trong 10 giây tiếp theo. File đã archive không bao giờ được mở, nhờ vậy dung lượng journal cũng không còn tính vào bộ nhớ của service. Daemon mở tối đa 64 file cùng lúc; user journal chỉ được dùng 60 chỗ, nên `system.journal`, nơi chứa sự kiện của sshd và login, luôn có chỗ, và các user journal bị từ chối được ghi log kèm số lượng. Vì lần flush từ `/run` sang `/var` của journald ghi cùng một entry vào file thứ hai, entry đã đọc từ một file khác sẽ bị bỏ qua; chỉ entry từ binary tin cậy mới được đưa vào bước kiểm tra này, còn entry sudo không có `_EXE` thì đi qua phần so timestamp của bước đó, phần mà không ai ghi log chọn được.

Cổng kiểm tra lúc khởi động loại mọi thứ được ghi trước khi daemon chạy, như một lớp phòng thủ thêm: entry của boot khác, entry có dấu thời gian monotonic trước điểm khởi động, và entry của một lần chạy trước cùng boot ID (thời gian wall-clock trừ thời gian monotonic của nó khác với lần chạy hiện tại).

**Tại sao không chạy bằng root?**
Daemon chỉ cần đọc journal. Chạy bằng root sẽ mở rộng bề mặt tấn công mà không mang lại lợi ích gì. Group `systemd-journal` cấp quyền đọc.

**Tại sao dùng bảng fail tĩnh (không phải hash map)?**
Bảng bị giới hạn ở `max_tracked_ips` mục (mặc định 256). Một mảng phẳng với linear scan đơn giản hơn, không có overhead từ allocator, và đủ nhanh cho quy mô này. Nếu bạn theo dõi 100.000 IP, bạn cần một công cụ khác.

**Tại sao dùng INI config (không phải YAML/JSON)?**
Không cần dependency. Config là một danh sách phẳng gồm 26 thiết lập `key = value`, và thư viện phân tích YAML/JSON thêm độ phức tạp mà không mang lại lợi ích gì. Quản trị viên có thể chỉnh sửa nó bằng `vi` trong 10 giây.

**Tại sao không có network code trong tiến trình cha?**
Mọi dependency mạng (libcurl, socket, TLS) đều là bề mặt tấn công. Một công cụ giám sát bảo mật nên tối thiểu hóa bề mặt tấn công của chính nó. Tiến trình cha đọc từ journal, ghi vào journal, và fork các tiến trình con cho cảnh báo. Các tiến trình con exec `curl` và thoát. Tiến trình cha không bao giờ thực hiện cuộc gọi mạng.
