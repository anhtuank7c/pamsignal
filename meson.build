project('pamsignal', 'c',
  version: '0.11.0',
  default_options: [
    'c_std=gnu17',
    'warning_level=2',
    'buildtype=release',
    'b_pie=true',
  ]
)

cc = meson.get_compiler('c')

# Always-on flags: portable across gcc/clang and broadly supported on the
# project's target distros (Debian/Ubuntu/Fedora/RHEL).
add_project_arguments(
  '-Wshadow',
  '-Wformat=2',
  '-Werror=format-security',
  '-fstack-protector-strong',
  '-D_GNU_SOURCE',
  '-DPAMSIGNAL_VERSION="' + meson.project_version() + '"',
  language: 'c'
)

# _FORTIFY_SOURCE=3 strengthens runtime overflow checks (glibc >=2.34, gcc >=12).
# Undefine first so we don't conflict with dpkg-buildflags / rpm hardening flags
# that pre-define =2.
fortify_args = cc.get_supported_arguments(
  '-U_FORTIFY_SOURCE',
  '-D_FORTIFY_SOURCE=3',
)
if fortify_args.length() == 2
  add_project_arguments(fortify_args, language: 'c')
else
  add_project_arguments('-D_FORTIFY_SOURCE=2', language: 'c')
endif

# Best-effort hardening flags: enabled only if the toolchain supports them.
add_project_arguments(
  cc.get_supported_arguments(
    '-fstack-clash-protection',  # block large-frame stack-clash attacks
    '-fcf-protection=full',      # Intel CET (IBT + shadow stack)
    '-Wnull-dereference',
    '-Wstrict-overflow=3',
  ),
  language: 'c',
)

# Linker hardening
add_project_link_arguments(
  '-Wl,-z,relro',
  '-Wl,-z,now',
  '-Wl,-z,noexecstack',
  language: 'c'
)
add_project_link_arguments(
  cc.get_supported_link_arguments(
    '-Wl,-z,separate-code',  # disjoint RX / RW segments
  ),
  language: 'c',
)

libsystemd_dep = dependency('libsystemd')

# Generate paths.h with PS_DEFAULT_CONFIG_PATH derived from sysconfdir so the
# compiled-in default tracks the configured prefix. Packaged builds (sysconfdir
# = /etc) get /etc/pamsignal/pamsignal.conf; a dev `meson install` with the
# default prefix (/usr/local) gets /usr/local/etc/pamsignal/pamsignal.conf
# matching where install_data actually drops the file.
paths_conf = configuration_data()
paths_conf.set('sysconfdir', get_option('prefix') / get_option('sysconfdir'))
paths_conf.set('localstatedir', get_option('prefix') / get_option('localstatedir'))

configure_file(
  input: 'include/paths.h.in',
  output: 'paths.h',
  configuration: paths_conf,
)

# include_directories('include', '.') exposes both the source `include/` dir
# and the build root (where configure_file emits paths.h) to consumers.
inc = include_directories('include', '.')

srcs = [
  'src/config.c',
  'src/fail2ban.c',
  'src/forward.c',
  'src/init.c',
  'src/journal_watch.c',
  'src/main.c',
  'src/notify.c',
  'src/sudo_cmd.c',
  'src/utils.c'
]

executable('pamsignal',
  srcs,
  include_directories: inc,
  dependencies: libsystemd_dep,
  install: true,
  # No install_dir override: meson defaults executable installs to
  # bindir, which matches modern systemd-era convention. Other
  # admin-oriented systemd-stack tools (journalctl, systemctl, podman,
  # containerd) all live in /usr/bin even though they're administrator
  # commands; FHS §4.10's bin/sbin distinction is V7 Unix baggage that
  # Fedora 42+ has formally retired (sbin merged into bin).
)

# Systemd unit: resolve the install dir from systemd's pkg-config so the unit
# lands in the vendor path (/usr/lib/systemd/system on Debian/Ubuntu/Fedora),
# not the admin override path. ExecStart is templated with @bindir@ so packaged
# builds (prefix=/usr) get /usr/bin/pamsignal and dev installs (prefix=/usr/local
# by default) get /usr/local/bin/pamsignal, with no post-install sed required.
systemd_dep = dependency('systemd', required: false)
if systemd_dep.found()
  systemd_unitdir = systemd_dep.get_variable(pkgconfig: 'systemdsystemunitdir')
else
  systemd_unitdir = get_option('prefix') / 'lib/systemd/system'
endif

unit_conf = configuration_data()
unit_conf.set('bindir', get_option('prefix') / get_option('bindir'))

configure_file(
  input: 'pamsignal.service.in',
  output: 'pamsignal.service',
  configuration: unit_conf,
  install: true,
  install_dir: systemd_unitdir,
)

# The journal forwarder (webhook_delivery = journal). Installed with the
# daemon, enabled only by the operator; packages ship it disabled.
configure_file(
  input: 'pamsignal-forward.service.in',
  output: 'pamsignal-forward.service',
  configuration: unit_conf,
  install: true,
  install_dir: systemd_unitdir,
)

install_data('pamsignal.conf.example',
  install_dir: get_option('sysconfdir') / 'pamsignal',
  rename: 'pamsignal.conf'
)

# Fail2Ban action that records bans and unbans in the journal for the
# daemon to read. Fail2Ban only uses it once a jail names it in its action
# list, so installing it changes nothing on its own.
install_data('fail2ban/action.d/pamsignal.conf',
  install_dir: get_option('sysconfdir') / 'fail2ban' / 'action.d',
)

# Section-8 man page: substitute the project version into the .TH line so
# `man pamsignal` shows the same version as `pamsignal --version` would. The
# debhelper compress hook (deb) and brp-compress (rpm) gzip the installed
# file at packaging time; meson lays it down uncompressed.
man_conf = configuration_data()
man_conf.set('VERSION', meson.project_version())

configure_file(
  input: 'pamsignal.8.in',
  output: 'pamsignal.8',
  configuration: man_conf,
  install: true,
  install_dir: get_option('mandir') / 'man8',
)

# Section-5 man page for the configuration file (FHS / packaging expectation).
configure_file(
  input: 'pamsignal.conf.5.in',
  output: 'pamsignal.conf.5',
  configuration: man_conf,
  install: true,
  install_dir: get_option('mandir') / 'man5',
)

# --- Tests ---
cmocka_dep = dependency('cmocka', required: false)

if cmocka_dep.found()
  test('test_utils',
    executable('test_utils',
      'tests/test_utils.c',
      'src/sudo_cmd.c',
      'src/utils.c',
      include_directories: inc,
      dependencies: [cmocka_dep, libsystemd_dep],
    ),
    protocol: 'exitcode',
  )

  test('test_sudo_cmd',
    executable('test_sudo_cmd',
      'tests/test_sudo_cmd.c',
      'src/sudo_cmd.c',
      include_directories: inc,
      dependencies: [cmocka_dep],
    ),
    protocol: 'exitcode',
  )

  test('test_fail2ban',
    executable('test_fail2ban',
      'tests/test_fail2ban.c',
      'src/fail2ban.c',
      include_directories: inc,
      dependencies: [cmocka_dep],
    ),
    protocol: 'exitcode',
  )

  test('test_config',
    executable('test_config',
      'tests/test_config.c',
      'src/config.c',
      'src/sudo_cmd.c',
      include_directories: inc,
      dependencies: [cmocka_dep, libsystemd_dep],
    ),
    protocol: 'exitcode',
  )

  # test_notify #includes ../src/notify.c so it can drive file-static
  # formatting helpers (format_event_json, format_brute_json, json_escape).
  # Do NOT also list src/notify.c here; that would produce duplicate symbols.
  test('test_notify',
    executable('test_notify',
      'tests/test_notify.c',
      'src/fail2ban.c',
      'src/sudo_cmd.c',
      'src/utils.c',
      'src/config.c',
      include_directories: inc,
      dependencies: [cmocka_dep, libsystemd_dep],
    ),
    protocol: 'exitcode',
  )

  # test_journal_watch #includes ../src/journal_watch.c so it can drive the
  # file-static fail_table state and ps_track_failed_login. Do NOT also list
  # src/journal_watch.c here; that would produce duplicate symbols.
  test('test_journal_watch',
    executable('test_journal_watch',
      'tests/test_journal_watch.c',
      'src/notify.c',
      'src/fail2ban.c',
      'src/sudo_cmd.c',
      'src/utils.c',
      'src/config.c',
      include_directories: inc,
      dependencies: [cmocka_dep, libsystemd_dep],
    ),
    protocol: 'exitcode',
  )

  test('test_forward',
    executable('test_forward',
      'tests/test_forward.c',
      'src/forward.c',
      'src/notify.c',
      'src/init.c',
      'src/fail2ban.c',
      'src/sudo_cmd.c',
      'src/utils.c',
      'src/config.c',
      include_directories: inc,
      dependencies: [cmocka_dep, libsystemd_dep],
    ),
    protocol: 'exitcode',
  )

  # test_integration #includes BOTH ../src/journal_watch.c and ../src/notify.c
  # so it can drive the parse → track → format pipeline and assert on the
  # alert payload using file-static formatters. Do NOT also list those two
  # sources here; that would yield duplicate symbols.
  test('test_integration',
    executable('test_integration',
      'tests/test_integration.c',
      'src/fail2ban.c',
      'src/sudo_cmd.c',
      'src/utils.c',
      'src/config.c',
      include_directories: inc,
      dependencies: [cmocka_dep, libsystemd_dep],
    ),
    protocol: 'exitcode',
  )
endif

# --- Fuzzing ---
#
# Opt-in libFuzzer harness for ps_parse_message. Requires clang because
# -fsanitize=fuzzer is a clang-only feature. Configure with:
#   CC=clang-21 meson setup -Dfuzz=enabled build-fuzz
#   meson compile -C build-fuzz fuzz_parse_message
#   ./build-fuzz/fuzz_parse_message tests/fuzz/parse_message_corpus -max_total_time=60
#
# The harness binary is intentionally NOT registered with `test()`: fuzzing
# runs for as long as you let it; CI should call it with -max_total_time.

fuzz_opt = get_option('fuzz')
# `not fuzz_opt.disabled()` is the pre-meson-0.59 equivalent of
# `fuzz_opt.allowed()`. We kept this form so the build still works on Ubuntu
# 20.04 LTS (Focal), which ships meson 0.53. Both expressions are true
# when the feature option is `auto` or `enabled`.
if not fuzz_opt.disabled()
  if cc.get_id() == 'clang'
    fuzz_args = [
      '-fsanitize=fuzzer,address,undefined',
      '-fno-sanitize-recover=undefined',
      '-O1',
      '-g',
    ]
    executable('fuzz_parse_message',
      'tests/fuzz_parse_message.c',
      'src/sudo_cmd.c',
      'src/utils.c',
      include_directories: inc,
      c_args: fuzz_args,
      link_args: fuzz_args,
      build_by_default: false,
    )
  elif fuzz_opt.enabled()
    error(
      '-Dfuzz=enabled requires clang (got @0@). Reconfigure with CC=clang.'
      .format(cc.get_id())
    )
  endif
endif
