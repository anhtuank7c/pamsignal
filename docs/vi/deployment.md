# Deployment

> [English](../deployment.md) · **Tiếng Việt**

## Cài đặt

Con đường được khuyến nghị là dùng file `.deb` hoặc `.rpm` đã phát hành từ project repo (cùng các lệnh một dòng trong [README quick start](README.md#1-cài-đặt)). Các package này tạo system user `pamsignal`, thêm user này vào group `systemd-journal`, và đặt quyền file config thành `root:pamsignal 0640`. Riêng `.deb` còn enable và start unit; trên Fedora / RHEL, unit tuân theo preset policy của distro, nên hãy chạy các lệnh ở mục [Khởi động service](#khởi-động-service). Khi cài qua `apt` hoặc `dnf` bạn có thể bỏ qua thẳng đến [Cấu hình](#cấu-hình).

Nếu build từ source, bạn tự thực hiện các bước đó; xem phần "Source build" bên dưới.

### Debian / Ubuntu (apt)

```bash
sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://anhtuank7c.github.io/pamsignal/key.asc \
  | sudo gpg --dearmor -o /etc/apt/keyrings/pamsignal.gpg
echo "deb [signed-by=/etc/apt/keyrings/pamsignal.gpg] https://anhtuank7c.github.io/pamsignal stable main" \
  | sudo tee /etc/apt/sources.list.d/pamsignal.list
# Chỉ refresh repo PamSignal, để một repo bên thứ ba bị lỗi không chặn được quá trình cài đặt
sudo apt update -o Dir::Etc::sourcelist="sources.list.d/pamsignal.list" \
  -o Dir::Etc::sourceparts="-" -o APT::Get::List-Cleanup="0"
sudo apt install pamsignal
```

Lệnh `apt update` được giới hạn ở đây chỉ refresh `pamsignal.list`. Nếu một repo bên thứ ba khác trên máy bị lỗi (ví dụ `NO_PUBKEY` hết hạn), lệnh `apt update && apt install` thông thường sẽ thoát với mã lỗi khác 0 và không bao giờ chạy tới bước cài đặt; các cờ `-o Dir::Etc::*` né vấn đề này bằng cách chỉ đọc đúng source của PamSignal. Bỏ các cờ này nếu bạn muốn chạy `apt update` đầy đủ.

`/etc/apt/keyrings` là vị trí tiêu chuẩn cho các APT signing key được cài bởi system administrator (theo `sources.list(5)`); dòng `install -d` là idempotent và an toàn để chạy lại trên các hệ thống đã có thư mục này.

Package cài đặt `/usr/bin/pamsignal`, `/usr/lib/systemd/system/pamsignal.service`, `/etc/pamsignal/pamsignal.conf`, `/usr/share/man/man8/pamsignal.8.gz` và `/usr/share/man/man5/pamsignal.conf.5.gz`. User `pamsignal` và membership trong group `systemd-journal` được tạo trong `postinst`. Tiếp tục tại [Cấu hình](#cấu-hình).

### Ubuntu 20.04 (Focal)

Focal không có apt repository. Mỗi bản release đính kèm một bản build Focal đã ký (`pamsignal_<version>-1_focal_amd64.deb` cùng chữ ký detached `.asc`) trên [GitHub release](https://github.com/anhtuank7c/pamsignal/releases):

```bash
VERSION=0.11.0
curl -fLO "https://github.com/anhtuank7c/pamsignal/releases/download/v${VERSION}/pamsignal_${VERSION}-1_focal_amd64.deb"
sudo apt install "./pamsignal_${VERSION}-1_focal_amd64.deb"
```

Xem [Các distro được hỗ trợ](./distros.md) để biết các lưu ý riêng cho Focal.

### Fedora / RHEL / AlmaLinux / Rocky (dnf)

```bash
# Fedora
sudo dnf config-manager addrepo \
  --from-repofile=https://anhtuank7c.github.io/pamsignal/rpm/fedora/pamsignal.repo

# RHEL 9 / AlmaLinux 9 / Rocky Linux 9
sudo dnf config-manager --add-repo \
  https://anhtuank7c.github.io/pamsignal/rpm/el9/pamsignal.repo

sudo dnf install pamsignal
```

Bố cục giống với deb (`/usr/bin`, `/usr/lib/systemd/system`, `/etc/pamsignal`, các man page `pamsignal(8)` và `pamsignal.conf(5)`); bản thân `/etc/pamsignal` có quyền `root:pamsignal 0750`. User và group `pamsignal` được tạo trong block `%pre` của spec. Tiếp tục tại [Cấu hình](#cấu-hình).

### Source build (`meson install`)

```bash
# Build
meson setup build
meson compile -C build

# Cài đặt binary, service file, example config và các man page
sudo meson install -C build
```

Với `--prefix=/usr/local` mặc định bạn sẽ có:

- `/usr/local/bin/pamsignal`: binary (quy ước hiện đại của systemd: các daemon định hướng admin chia sẻ `/usr/bin` với mọi thứ khác, giống như `journalctl`, `systemctl`, `podman`, `containerd`)
- `/usr/local/lib/systemd/system/pamsignal.service`: systemd unit (đường dẫn tìm kiếm vendor unit)
- `/usr/local/etc/pamsignal/pamsignal.conf`: example config (từ `pamsignal.conf.example`)
- `/usr/local/share/man/man8/pamsignal.8` và `/usr/local/share/man/man5/pamsignal.conf.5`: các man page

Để cài toàn hệ thống theo bố cục giống package (`/usr/bin`, `/usr/lib/systemd/system`, `/etc/pamsignal`), cấu hình lại với `meson setup build --prefix=/usr --sysconfdir=/etc`.

Source build **không** tạo system user `pamsignal` hay khóa quyền file config. Hãy tự thực hiện các bước đó trước khi khởi động service:

```bash
sudo useradd -r -s /usr/sbin/nologin pamsignal
sudo usermod -aG systemd-journal pamsignal

# Khóa example config để thông tin xác thực chỉ đọc được bởi
# daemon (group=pamsignal) nhưng không public. Các script postinst
# của deb/rpm thực hiện điều này tự động khi cài package.
sudo chown root:pamsignal /usr/local/etc/pamsignal/pamsignal.conf
sudo chmod 0640 /usr/local/etc/pamsignal/pamsignal.conf
```

## Cấu hình

Chỉnh sửa file config. Đường dẫn tùy thuộc vào cách bạn đã cài đặt:

- Cài package (deb/rpm) hoặc source build với `--prefix=/usr --sysconfdir=/etc`: `/etc/pamsignal/pamsignal.conf`
- Source build với `--prefix=/usr/local` mặc định: `/usr/local/etc/pamsignal/pamsignal.conf`

```bash
sudo editor /etc/pamsignal/pamsignal.conf
```

Tất cả các giá trị đều tùy chọn; mặc định đã hợp lý. Để bật cảnh báo, thêm thông tin xác thực kênh của bạn (ví dụ: Telegram, Slack):

```ini
telegram_bot_token = <bot_token>
telegram_chat_id = <chat_id>
```

Xem [Configuration](./configuration.md) để biết tất cả các tùy chọn.

Kiểm tra file và gửi thử một tin nhắn trước khi áp dụng. Cả hai lệnh đều từ chối chạy với quyền root; hãy chạy bằng service user để việc kiểm tra quyền sở hữu file khớp với những gì daemon thấy:

```bash
sudo -u pamsignal pamsignal --check-config   # validate, list enabled channels, exit 0 if OK
sudo -u pamsignal pamsignal --test-alert     # send a test message to every configured channel
```

### Xác thực custom webhook

Nếu bạn trỏ `webhook_url` đến SIEM hoặc receiver của riêng mình, hãy cấu hình xác thực với `webhook_auth_header` (Bearer token, API key, v.v.) hoặc, với môi trường đã có PKI, `webhook_client_cert` + `webhook_client_key` cho mTLS:

```bash
# Đặt client cert + key trong thư mục config của daemon.
sudo install -d -o root -g pamsignal -m 0750 /etc/pamsignal
sudo install -o root -g pamsignal -m 0644 webhook-client.crt /etc/pamsignal/
sudo install -o pamsignal -g pamsignal -m 0600 webhook-client.key /etc/pamsignal/
```

Daemon từ chối config nếu `webhook_client_key` có quyền đọc cho group hoặc other, nên một key `0640` (bố cục mà chính `pamsignal.conf` dùng) sẽ bị từ chối. Key phải thuộc sở hữu của root hoặc daemon user; vì chỉ owner được đọc, hãy dùng `pamsignal:pamsignal 0600`. Certificate và CA bundle không phải bí mật nên có thể để `0644`. Nếu cert manager của bạn (cert-manager, certbot, `systemd-creds`) triển khai key ở nơi khác, hãy trỏ `webhook_client_key` đến đường dẫn đó; pamsignal mở file với `O_NOFOLLOW` và xác thực quyền sở hữu cùng mode khi mỗi lần load config. Xem [Configuration → Xác thực custom webhook](./configuration.md#xác-thực-custom-webhook) để biết tham chiếu đầy đủ.

## Khởi động service

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now pamsignal
```

## Kiểm tra

```bash
# Kiểm tra trạng thái
sudo systemctl status pamsignal

# Xem log
journalctl -u pamsignal -f

# Chỉ xem các sự kiện pamsignal
journalctl -t pamsignal -f
```

## Reload config

Sau khi chỉnh sửa `/etc/pamsignal/pamsignal.conf`:

```bash
sudo systemctl reload pamsignal
```

Lệnh này gửi SIGHUP: không có downtime, không cần restart. Daemon nạp file vào một bản tạm và chỉ thay thế khi file hợp lệ; nếu không, nó ghi log `pamsignal: config reload failed, keeping current config` và tiếp tục chạy với cấu hình cũ. Một lần reload thành công vẫn giữ các bộ đếm login thất bại và cooldown của brute-force tracker (bảng chỉ bị cắt bớt khi `max_tracked_ips` nhỏ đi). Hãy chạy `--check-config` trước để xem lý do file bị từ chối.

## Gửi webhook tin cậy

Mặc định daemon POST lên `webhook_url` theo kiểu fire-and-forget: curl chỉ thử lại trong tối đa 60 giây, nên một sự kiện sẽ mất khi receiver không truy cập được lâu hơn thế. Với `webhook_delivery = journal`, một unit thứ hai, `pamsignal-forward.service`, đọc lại các sự kiện của daemon từ journal và gửi lại từng sự kiện cho đến khi receiver nhận ([Configuration → Cách gửi webhook](configuration.md#cách-gửi-webhook)). Các gói cài unit này ở trạng thái tắt. Để bật:

```bash
# 1. Trong /etc/pamsignal/pamsignal.conf, cạnh webhook_url:
#      webhook_delivery = journal
sudo -u pamsignal pamsignal --check-config
sudo systemctl reload pamsignal
sudo systemctl enable --now pamsignal-forward

# Trạng thái và log của forwarder
sudo systemctl status pamsignal-forward
journalctl -u pamsignal-forward -f
```

Forwarder ghi một cảnh báo cho mỗi lần gửi thất bại (`webhook delivery failed (HTTP 503), retrying event ... in 8 s`), một thông báo khi receiver truy cập được trở lại, và một cảnh báo cho mỗi payload bị receiver từ chối. Vị trí của nó trong journal là file cursor `/var/lib/pamsignal/forward.cursor` (mode `0600`, thuộc `pamsignal`). Xóa file này thì lần khởi động sau sẽ gửi lại các sự kiện của boot hiện tại; receiver chống trùng theo `event.id` sẽ bỏ các bản sao.

Muốn biết lần khởi động sau sẽ làm gì mà không gửi gì cả, hãy chạy bản diễn tập dưới user dịch vụ:

```bash
sudo -u pamsignal pamsignal --diagnose-forward
```

Lệnh in ra cursor đã lưu, vị trí forwarder sẽ tiếp tục (`after_cursor`; `walk_from_oldest` khi entry đó không còn trong journal; `current_boot` khi không có cursor dùng được), sự kiện `delivery_gap` sẽ gửi trước tiên nếu có, và số entry đang chờ (`would_send`). Lệnh thoát với mã `0`, hoặc `3` khi sẽ báo một khoảng trống. Nó chỉ đọc journal và file cursor.

### Journal lưu bền vững

Ở chế độ này journal chính là hàng đợi, nên nó phải còn sau khi reboot: journald phải lưu nó trong `/var/log/journal`, không chỉ trong `/run/log/journal`. `--check-config` cảnh báo khi `/var/log/journal/<machine-id>` không tồn tại.

| Bản phân phối | Cách lưu journal mặc định |
|---|---|
| Debian 12, 13; Ubuntu 22.04, 24.04 | Persistent (gói `systemd` tạo `/var/log/journal`) |
| AlmaLinux 9, Rocky Linux 9, RHEL 9 | Volatile, trừ khi image hoặc trình cài đặt đã tạo `/var/log/journal` |
| Fedora 41, 42 | Persistent (gói `systemd` tạo `/var/log/journal` khi cài lần đầu). Chưa kiểm tra trên các bản rpm-ostree (CoreOS, Silverblue), nơi gói không ghi được vào `/var` |

Để chuyển journal volatile sang persistent:

```bash
sudo mkdir -p /var/log/journal
sudo systemd-tmpfiles --create --prefix /var/log/journal
sudo journalctl --flush
```

Daemon và forwarder đang chạy tự nhận thư mục mới; không cần khởi động lại cái nào.

Hàng đợi chịu được một lần gián đoạn dài bao lâu tùy vào thời gian lưu giữ của journald (`SystemMaxUse=`, `MaxRetentionSec=`, xem [Giới hạn dung lượng journal](#giới-hạn-dung-lượng-journal)). Khi entry mà forwarder dừng lại đã bị rotate mất, nó tiếp tục từ entry cũ nhất còn lại và gửi trước một sự kiện `delivery_gap` ([Alerts → Gửi tin cậy](alerts.md#gửi-tin-cậy-chế-độ-journal)).

## Dừng

```bash
sudo systemctl stop pamsignal
```

## Nâng cấp

```bash
# Debian / Ubuntu
sudo apt update && sudo apt install --only-upgrade pamsignal

# Fedora / RHEL / AlmaLinux / Rocky
sudo dnf upgrade pamsignal
```

Cả hai loại package đều restart service đang chạy sau khi nâng cấp. File `/etc/pamsignal/pamsignal.conf` bạn đã sửa được giữ lại: nếu bản mặc định trong package cũng thay đổi, `dpkg` sẽ hỏi trước khi thay conffile bạn đã sửa, còn `rpm` (`%config(noreplace)`) giữ file của bạn và ghi bản mặc định mới bên cạnh dưới tên `pamsignal.conf.rpmnew`. Trên Focal, tải `.deb` của bản release mới và chạy lại `sudo apt install ./<file>.deb`. Với source build, build lại, chạy `sudo meson install -C build`, rồi `sudo systemctl daemon-reload && sudo systemctl restart pamsignal`.

## Gỡ cài đặt

Lệnh phù hợp phụ thuộc vào cách bạn đã cài đặt pamsignal. Nếu bạn dùng `.deb` hoặc `.rpm` đã phát hành (con đường trong README của project), package manager sẽ xử lý mọi thứ cho bạn. Hướng dẫn thủ công chỉ dành cho các cài đặt thực hiện từ source qua `meson install`.

### Cài package (Debian / Ubuntu, qua `apt`)

`dpkg` phân biệt hai giai đoạn gỡ cài đặt:

```bash
# Gỡ mềm: dừng service, xóa binary / unit / man page,
# nhưng GIỮ LẠI /etc/pamsignal/pamsignal.conf để lần cài lại sau
# vẫn có thông tin xác thực và cài đặt điều chỉnh của bạn.
sudo apt remove pamsignal

# Gỡ cứng: dừng service VÀ xóa /etc/pamsignal/. Dùng khi
# bạn thực sự muốn loại bỏ hoàn toàn pamsignal khỏi host.
sudo apt purge pamsignal
```

Các đoạn script do debhelper sinh ra trong maintainer script của package sẽ stop unit khi gỡ, chạy `daemon-reload`, và xóa trạng thái enable của unit khi `purge`; cũng khi `purge`, `debian/pamsignal.postrm` còn xóa `/etc/pamsignal/`, kể cả các file bạn tự thêm vào đó. System user `pamsignal` **được cố ý giữ lại** qua cả `remove` và `purge`. Nếu có bất kỳ file nào trên hệ thống được tạo với UID đó (artifact runtime, file sót lại bất ngờ) mà user bị xóa, file sẽ bị orphan với UID số mà kernel có thể sau này tái sử dụng cho một user khác. Chỉ xóa user thủ công sau khi bạn đã xác nhận không có gì trên hệ thống thuộc sở hữu của nó:

```bash
sudo find / -user pamsignal 2>/dev/null
sudo userdel pamsignal     # chỉ khi lệnh find trên không trả về gì
```

### Cài package (Fedora / RHEL / AlmaLinux / Rocky, qua `dnf`)

rpm chỉ có một lệnh gỡ cài đặt:

```bash
sudo dnf remove pamsignal
```

Không có tương đương với `apt purge`: `dnf remove` đã xóa mọi thứ package đặt trên đĩa. Một điểm tinh tế: nếu bạn đã chỉnh sửa `/etc/pamsignal/pamsignal.conf` sau khi cài đặt, `rpm` sẽ lưu bản sửa đổi của bạn dưới tên `/etc/pamsignal/pamsignal.conf.rpmsave` thay vì xóa nó (chỉ thị `%config(noreplace)` trong `pamsignal.spec`). Xóa file `.rpmsave` bằng tay nếu bạn không còn cần cấu hình cũ.

Các block `%preun` / `%postun` trong spec xử lý vòng đời systemd. User `pamsignal` được giữ lại khi gỡ cài đặt vì lý do tương tự giải thích ở trên.

### Source build (`meson install`)

Nếu bạn đã chạy `sudo meson install -C build` thay vì cài package, không có cơ sở dữ liệu package manager nào theo dõi những gì đã được đặt ở đâu, nên bạn phải hoàn tác thủ công:

```bash
sudo systemctl stop pamsignal
sudo systemctl disable pamsignal
sudo rm /usr/local/bin/pamsignal
sudo rm /usr/local/lib/systemd/system/pamsignal.service
sudo rm -f /usr/local/share/man/man8/pamsignal.8
sudo rm -f /usr/local/share/man/man5/pamsignal.conf.5
sudo rm -rf /usr/local/etc/pamsignal
# Chỉ thị ConfigurationDirectory=pamsignal của systemd tự động tạo
# /etc/pamsignal/ khi unit khởi động lần đầu bất kể --prefix; với
# dev install dùng --prefix=/usr/local thư mục này rỗng và
# không được dùng nhưng vẫn bị để lại trừ khi xóa thủ công.
sudo rm -rf /etc/pamsignal
sudo userdel pamsignal
sudo systemctl daemon-reload
```

`/run/pamsignal/` không cần dọn dẹp thủ công: `RuntimeDirectory=pamsignal` tự xóa nó khi service dừng.

Nếu bạn đã cấu hình lại build với `--prefix=/usr --sysconfdir=/etc` để phản chiếu bố cục package, hãy thay `/usr/local/bin`, `/usr/local/lib/systemd/system`, `/usr/local/share/man/man8`, `/usr/local/share/man/man5` và `/usr/local/etc/pamsignal` bằng các đường dẫn `/usr/...` và `/etc/...` tương ứng.

## Alert cũ sau khi restart

Nếu sau một lần restart, daemon gửi alert cho những lần đăng nhập đã xảy ra từ lâu, nếu đăng nhập mới không được alert, hoặc journal có dòng `pamsignal: skipped N journal entries recorded before startup` với `N` lớn ở mỗi lần restart, thì nguyên nhân thường nằm ở bố cục của journal trên host (có những file nào, những boot nào, đồng hồ đã thay đổi ra sao), không nằm ở config alert. Đến bản 0.8.1, daemon đọc cả journal qua một handle libsystemd duy nhất, và trên các host giữ nguyên boot ID qua lần khởi động lại (container OpenVZ) handle đó có thể đọc lại entry cũ hoặc bỏ qua entry mới. Giờ daemon đọc riêng từng file journal đang ghi (xem [Kiến trúc](architecture.md#quyết-định-thiết-kế)).

`--diagnose-journal` diễn tập lại quá trình khởi động mà không gửi hay ghi log gì, rồi in ra daemon sẽ đọc những file journal nào và lần đọc đầu tiên trả về gì. Với `--follow SECONDS`, nó tiếp tục đọc trong khoảng thời gian đó và đếm các entry mới, nên bạn có thể đăng nhập từ một terminal khác và thấy lần đăng nhập đó được đọc:

```bash
sudo -u pamsignal pamsignal --diagnose-journal --follow 60 > pamsignal-journal.txt
tail -n 1 pamsignal-journal.txt
```

| Verdict | Ý nghĩa | Exit status |
|---------|---------|-------------|
| `CLEAN` | Lần đọc đầu tiên không trả về entry nào được ghi trước lúc khởi động | `0` |
| `WALK` | Lần đọc đầu tiên trả về entry cũ; bước kiểm tra lúc khởi động loại bỏ hết | `3` |
| `REPLAY` | Có entry được ghi trước lúc khởi động lọt qua bước kiểm tra và sẽ bị alert lại | `3` |

Với `--follow`, hai dòng `follow.passed_gate` và `follow.events` đếm số entry mới đã được đọc và bao nhiêu trong số đó là sự kiện xác thực. Nếu `files.not_read_limit` khác 0 thì host có nhiều user journal hơn số daemon đọc cùng lúc (60, còn lại dành chỗ cho `system.journal`); sự kiện su và sudo trong các file còn lại sẽ bị bỏ lỡ.

Báo cáo chỉ chứa metadata: tên file journal (đã che machine ID, kể cả trong đường dẫn `--journal-dir`), journal cursor (sequence ID, boot ID, timestamp; bỏ phần hash nội dung), PID, tên identifier trong bộ lọc của chính daemon và loại sự kiện đã parse. Nó không bao giờ in nội dung message, tên user, địa chỉ hay hostname, nên có thể đính kèm nguyên vẹn vào bug report. Hai lệnh nữa sẽ hoàn thiện bức tranh. Lệnh đầu liệt kê mọi file journal kèm boot ID, sequence number ID và khoảng thời gian, với machine ID đã được che:

```bash
sudo journalctl --header \
  | grep -E '^(File path|Boot ID|Sequential number ID|State|Head sequential number|Tail sequential number|Head realtime timestamp|Tail realtime timestamp|Tail monotonic timestamp|Entry objects):' \
  | sed -E 's#/[0-9a-f]{32}/#/MACHINE-ID/#' > pamsignal-journal-files.txt
{ systemd-detect-virt; cat /proc/uptime; journalctl --list-boots | tail -n 5; } > pamsignal-host.txt 2>&1
```

Hãy đính kèm ba file này vào issue. Từ chúng, bố cục journal có thể được dựng lại và chạy lại offline (xem [lab bố cục journal](development.md#lab-bố-cục-journal)), nên bản sửa được kiểm chứng trên đúng bố cục của bạn trước khi bạn được nhờ thử.

## Mức dùng bộ nhớ và dung lượng journal

Bản thân PAMSignal rất nhẹ: bộ nhớ riêng (anonymous) dưới 1 MiB, phần lớn RSS là thư viện dùng chung. Có hai thứ khác cũng được tính vào các con số bộ nhớ của service (`MemoryCurrent`, dòng `Memory:` trong `systemctl status pamsignal`):

- **Page cache của journal.** Daemon đọc journal qua sd-journal, vốn map các file journal vào bộ nhớ. Kernel tính một trang page cache cho cgroup đọc nó đầu tiên, nên khi file journal chưa có sẵn trong cache, các trang PAMSignal đọc sẽ được tính cho `pamsignal.service` và xuất hiện trong RSS dưới dạng trang ánh xạ từ file (`RssFile` trong `/proc/<pid>/status`). Đây là cache, không phải rò rỉ bộ nhớ: kernel sẽ thu hồi khi thiếu bộ nhớ. Daemon chỉ mở các file journald đang ghi, nên các file journal đã archive không bị tính vào. Đến bản 0.8.1 daemon mở mọi file, và con số này tăng theo dung lượng journal trên đĩa.
- **Gửi cảnh báo.** Mỗi cảnh báo chạy `curl` như một process con của service, nên curl và các thư viện TLS nó nạp cũng được tính cho service trong lúc chạy.

Số đo với bản 0.8.1 trên Debian 12 (systemd 252), page cache trống:

| Tình huống | `MemoryCurrent` |
|-----------|-----------------|
| Sau khi khởi động, journal 91 MB | 12.7 MiB |
| Cùng máy sau `journalctl --vacuum-size=8M` (còn 24 MB) | 1.3 MiB |
| Đỉnh khi gửi cảnh báo qua TLS (tối đa 20 cảnh báo cùng lúc) | 7 đến 14 MiB |

Một người dùng có khoảng 950 MB journal ghi nhận 53 MiB, giảm còn 0.5 MiB sau khi vacuum.

### Giới hạn dung lượng journal

Để giới hạn journal persistent, thêm một drop-in cho journald rồi vacuum phần đã có trên đĩa:

```bash
sudo mkdir -p /etc/systemd/journald.conf.d
sudo tee /etc/systemd/journald.conf.d/50-size.conf >/dev/null <<'EOF'
[Journal]
SystemMaxUse=200M
EOF
sudo systemctl restart systemd-journald
sudo journalctl --vacuum-size=200M
journalctl --disk-usage
```

`SystemMaxUse=` giới hạn journal persistent trong `/var/log/journal`; `RuntimeMaxUse=` làm điều tương tự với journal tạm trong `/run/log/journal`. PAMSignal chỉ đọc các entry được ghi sau khi nó khởi động nên không cần lịch sử cũ, nhưng journal cũng là bản ghi các lần đăng nhập trước đây của bạn: hãy chọn dung lượng (hoặc `MaxRetentionSec=`) đủ giữ lịch sử cho việc điều tra, đừng chọn mức nhỏ nhất chỉ để con số bộ nhớ giảm xuống.

### Giới hạn bộ nhớ

Unit đi kèm không đặt `MemoryMax=`. Nếu bạn thêm, hãy chừa chỗ cho page cache của journal và các process curl con, nếu không curl của một cảnh báo có thể bị OOM killer dừng và cảnh báo đó bị mất. Đừng đặt thấp hơn 64M, và nên đặt cao hơn trên máy có journal lớn:

```bash
sudo systemctl edit pamsignal
```

```ini
[Service]
MemoryMax=64M
```

## Hardening bảo mật

Unit đi kèm (`pamsignal.service.in`) đặt các chỉ thị service và bảo mật sau. `systemd-analyze security pamsignal.service` cho biết điểm exposure tương ứng; release workflow sẽ fail nếu điểm này vượt quá 2.0 (ngưỡng nội bộ 20).

| Chỉ thị | Tác dụng |
|-----------|--------|
| `Type=notify`, `NotifyAccess=main` | Unit chỉ được coi là đã start sau khi daemon gửi `READY=1`, tức là khi journal watch đã sẵn sàng |
| `WatchdogSec=30s` | Vòng lặp chính ping watchdog; nếu bị treo 30 giây, systemd kill và khởi động lại daemon |
| `ExecStart=/usr/bin/pamsignal --foreground` | Chạy ở foreground dưới systemd (đường dẫn theo install prefix) |
| `Restart=on-failure`, `RestartSec=5` | Khởi động lại sau 5 giây nếu crash |
| `ExecReload=/bin/kill -HUP $MAINPID` | `systemctl reload` gửi SIGHUP |
| `User=pamsignal`, `Group=pamsignal` | Chạy với user không có quyền đặc biệt |
| `SupplementaryGroups=systemd-journal` | Quyền đọc system journal |
| `Environment=PATH=/usr/bin:/bin` | `PATH` tối thiểu (curl vẫn được gọi bằng đường dẫn tuyệt đối) |
| `RuntimeDirectory=pamsignal` | Tạo `/run/pamsignal/` (PID file), xóa khi dừng |
| `ConfigurationDirectory=pamsignal` | Tạo `/etc/pamsignal/` |
| `NoNewPrivileges=yes` | Không thể nhận thêm quyền mới |
| `ProtectSystem=strict` | Filesystem ở chế độ chỉ đọc |
| `ProtectHome=yes` | Ẩn các thư mục home |
| `PrivateTmp=yes` | Mount `/tmp` riêng tư |
| `ProtectKernelTunables=yes` | `/proc/sys` và `/sys` ở chế độ chỉ đọc |
| `ProtectKernelModules=yes` | Không thể nạp kernel module |
| `ProtectKernelLogs=yes` | Không thể đọc kernel log buffer |
| `ProtectControlGroups=yes` | Cây cgroup ở chế độ chỉ đọc |
| `MemoryDenyWriteExecute=yes` | Không có vùng nhớ vừa ghi được vừa thực thi được (W^X) |
| `RestrictNamespaces=yes` | Không thể tạo namespace |
| `RestrictRealtime=yes` | Không thể dùng realtime scheduling |
| `RestrictSUIDSGID=yes` | Không thể đặt bit SUID/SGID |
| `LockPersonality=yes` | Không thể thay đổi execution domain |
| `PrivateDevices=yes` | Không có quyền truy cập vào thiết bị vật lý |
| `DevicePolicy=closed` | Chỉ các pseudo-device chuẩn (`null`, `zero`, `random`, ...) |
| `CapabilityBoundingSet=` | Tất cả capability bị bỏ |
| `SystemCallFilter=@system-service` và `~@privileged @resources` | Chỉ các syscall thuộc system-service, trừ nhóm privileged và resource-control |
| `SystemCallArchitectures=native` | Chỉ ABI syscall gốc (không có entry point compat 32-bit) |
| `ProtectClock=yes` | Không thể đổi đồng hồ hệ thống |
| `ProtectHostname=yes` | Không thể đổi hostname |
| `ProtectProc=invisible`, `ProcSubset=pid` | Ẩn process của user khác và các mục `/proc` không thuộc process |
| `RemoveIPC=yes` | Xóa các đối tượng SysV IPC của service user khi dừng |
| `RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6` | Chỉ local socket, netlink và IPv4/IPv6 (cho tiến trình con curl) |
| `UMask=0077` | File do daemon tạo ra chỉ owner mới truy cập được |

`ProcSubset=pid` cũng ẩn `/proc/sys/kernel/random/boot_id`, file mà daemon dùng để bỏ qua các entry journal từ những lần boot trước khi khởi động lại. Vì vậy unit truyền cùng giá trị đó qua `Environment=PAMSIGNAL_BOOT_ID=%b` (systemd thay `%b` bằng boot ID hiện tại). Nếu bạn chạy pamsignal bằng unit file riêng có `ProcSubset=pid`, hãy thêm dòng này; nếu thiếu, daemon sẽ ghi một cảnh báo khi khởi động và, với journal lớn chứa nhiều lần boot, có thể gửi lại các lần đăng nhập cũ như cảnh báo mới sau khi restart.
