"""Offline contract tests for the Void Linux appliance assets."""

import configparser
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VOID = ROOT / "void"


def _read(name: str) -> str:
    return (VOID / name).read_text(encoding="utf-8")


class TestVoidAssets(unittest.TestCase):
    def test_required_assets_exist(self):
        expected = {
            "Vagrantfile", "provision.sh", "void-watcher", "voidctl",
            "void-watcher.service", "void-trivy-db.service",
            "void-trivy-db.timer", "watcher.env.example",
        }
        for name in expected:
            with self.subTest(name=name):
                self.assertTrue((VOID / name).is_file())

    def test_vagrant_pins_ubuntu_box_and_localhost_ssh(self):
        text = _read("Vagrantfile")
        self.assertIn('config.vm.box = "bento/ubuntu-24.04"', text)
        self.assertIn('config.vm.box_version = "202510.26.0"', text)
        self.assertIn('host_ip: "127.0.0.1"', text)
        self.assertIn("guest: 22, host: 2222", text)
        self.assertNotIn('config.vm.network "private_network"', text)
        self.assertNotIn("config.ssh.password", text)

    def test_vagrant_disables_shared_folders_and_clipboard(self):
        text = _read("Vagrantfile")
        self.assertIn('config.vm.synced_folder ".", "/vagrant", disabled: true', text)
        self.assertIn('"--clipboard-mode", "disabled"', text)
        self.assertIn('"--draganddrop", "disabled"', text)
        self.assertIn("vb.memory = 4096", text)
        self.assertIn("vb.cpus = 2", text)

    def test_provision_uses_signed_trivy_repository(self):
        text = _read("provision.sh")
        self.assertIn("/usr/share/keyrings/trivy.gpg", text)
        self.assertIn("[signed-by=/usr/share/keyrings/trivy.gpg]", text)
        self.assertIn("apt-get", text)
        self.assertNotRegex(text, r"curl[^\n]*\|\s*(?:sudo\s+)?(?:ba)?sh")

    def test_provision_uses_non_root_accounts_and_key_only_new_users(self):
        text = _read("provision.sh")
        self.assertIn("useradd --system --gid voidwatch", text)
        self.assertIn("--shell /usr/sbin/nologin voidwatch", text)
        self.assertIn("VOID_DEV_AUTHORIZED_KEYS", text)
        self.assertIn("passwd --lock", text)
        self.assertIn('[[ "$DEV_UID" -ge 1000 ]]', text)
        self.assertIn('install -d -m 0700 -o "$VOID_DEV_USER"', text)
        self.assertIn('[[ "$VOID_WATCH_ROOT" == /srv/void', text)
        self.assertIn("build-essential acl", text)
        self.assertIn("setfacl -m d:u:voidwatch:rX", text)
        self.assertIn('realpath -m -- "$VOID_WATCH_ROOT"', text)
        self.assertIn("policy file must not be a symlink", text)
        self.assertIn("developer .ssh must not be a symlink", text)

    def test_provision_hardens_ssh_before_reload(self):
        text = _read("provision.sh")
        for directive in (
            "PasswordAuthentication no", "KbdInteractiveAuthentication no",
            "PermitRootLogin no", "AuthenticationMethods publickey",
            "AllowUsers $VOID_DEV_USER", "AllowAgentForwarding no",
        ):
            self.assertIn(directive, text)
        self.assertLess(text.index("/usr/sbin/sshd -t"), text.index("systemctl reload ssh"))

    def test_provision_enables_firewall_and_security_updates(self):
        text = _read("provision.sh")
        self.assertIn("ufw default deny incoming", text)
        self.assertIn("ufw limit OpenSSH", text)
        self.assertIn('ufw limit "$VOID_SSH_PORT/tcp"', text)
        self.assertLess(text.index("ufw limit OpenSSH"), text.index("ufw --force enable"))
        self.assertIn('APT::Periodic::Unattended-Upgrade "1"', text)
        self.assertIn("apt-daily-upgrade.timer", text)

    def test_provision_installs_root_owned_code_and_runs_offline_tests(self):
        text = _read("provision.sh")
        self.assertIn('rsync -a --delete', text)
        self.assertIn('chown -R root:root "$INSTALL_DIR"', text)
        self.assertIn('chgrp -R "$DEV_GROUP" "$INSTALL_DIR/data"', text)
        self.assertIn('if [[ "$VOID_RUN_TESTS" == 1 ]]', text)
        self.assertIn("-m unittest discover", text)
        self.assertIn("systemd-analyze verify", text)

    def test_vagrant_state_is_ignored(self):
        self.assertIn(".vagrant/", (ROOT / ".gitignore").read_text(encoding="utf-8"))


class TestVoidSystemd(unittest.TestCase):
    def test_unit_files_have_valid_section_structure(self):
        for name in ("void-watcher.service", "void-trivy-db.service", "void-trivy-db.timer"):
            parser = configparser.RawConfigParser(strict=False)
            parser.optionxform = str
            parser.read_string(_read(name))
            with self.subTest(name=name):
                self.assertIn("Unit", parser)
                if name.endswith(".timer"):
                    self.assertIn("Timer", parser)
                    self.assertIn("Install", parser)
                else:
                    self.assertIn("Service", parser)

    def test_watcher_is_unprivileged_and_enabled_at_boot(self):
        text = _read("void-watcher.service")
        self.assertIn("User=voidwatch", text)
        self.assertIn("ExecStart=/usr/local/bin/void-watcher", text)
        self.assertIn("WantedBy=multi-user.target", text)
        self.assertIn("Restart=on-failure", text)
        self.assertIn("EnvironmentFile=-/etc/void-watcher.env", text)

    def test_watcher_has_filesystem_and_privilege_hardening(self):
        text = _read("void-watcher.service")
        required = {
            "NoNewPrivileges=true", "PrivateTmp=true", "PrivateDevices=true",
            "ProtectSystem=strict", "ProtectHome=true",
            "ProtectKernelTunables=true", "ProtectKernelModules=true",
            "ProtectControlGroups=true", "RestrictSUIDSGID=true",
            "RestrictNamespaces=true", "SystemCallFilter=@system-service",
            "CapabilityBoundingSet=", "AmbientCapabilities=",
        }
        for directive in required:
            with self.subTest(directive=directive):
                self.assertIn(directive, text)
        writable = [
            line.split("=", 1)[1]
            for line in text.splitlines()
            if line.startswith("ReadWritePaths=")
        ]
        self.assertEqual(writable, ["/opt/devsecops-chain/data"])
        self.assertNotIn("User=root", text)

    def test_watcher_has_isolated_state_cache_and_resource_limits(self):
        text = _read("void-watcher.service")
        self.assertIn("StateDirectory=void-watcher", text)
        self.assertIn("CacheDirectory=void-watcher/trivy", text)
        self.assertIn("ReadWritePaths=/opt/devsecops-chain/data", text)
        self.assertIn("StateDirectoryMode=0750", text)
        self.assertIn("CacheDirectoryMode=0750", text)
        self.assertIn("CPUQuota=75%", text)
        self.assertIn("MemoryMax=2G", text)
        self.assertIn("TasksMax=256", text)
        self.assertIn("TimeoutStopSec=45", text)

    def test_database_refresh_is_daily_persistent_and_hardened(self):
        service = _read("void-trivy-db.service")
        timer = _read("void-trivy-db.timer")
        self.assertIn("Type=oneshot", service)
        self.assertIn("trivy image --download-db-only", service)
        self.assertIn("ghcr.io/aquasecurity/trivy-db:2", service)
        self.assertIn("NoNewPrivileges=true", service)
        self.assertIn("OnCalendar=*-*-* 06:00:00", timer)
        self.assertIn("Persistent=true", timer)
        self.assertIn("WantedBy=timers.target", timer)


class TestVoidRuntime(unittest.TestCase):
    def test_watch_defaults_are_conservative(self):
        text = _read("watcher.env.example")
        self.assertIn("VOID_WATCH_ROOT=/srv/void/projects", text)
        self.assertIn("VOID_WATCH_POLICY=/srv/void/policy.json", text)
        self.assertIn("VOID_WATCH_INTERVAL=120", text)
        self.assertIn("VOID_WATCH_NOTIFY=console", text)
        self.assertIn("VOID_WATCH_ONLINE=0", text)
        self.assertIn("VOID_WATCH_SYMBOL_LEVEL=0", text)
        self.assertIn("VOID_WATCH_MAX_FILES=100000", text)
        self.assertNotIn("API_KEY", text)
        self.assertNotIn("PASSWORD", text)

    def test_wrapper_uses_fixed_state_and_quoted_arguments(self):
        text = _read("void-watcher")
        self.assertIn('case "$root" in', text)
        self.assertIn('--state /var/lib/void-watcher/state.json', text)
        self.assertIn('--history /var/lib/void-watcher/history.db', text)
        self.assertIn('--interval "$interval"', text)
        self.assertIn('--policy "$policy"', text)
        self.assertNotIn("eval ", text)

    def test_voidctl_exposes_status_live_logs_and_service_control(self):
        text = _read("voidctl")
        for command in ("status", "logs", "scan", "start", "stop", "restart", "config"):
            self.assertIn(command, text)
        self.assertIn("journalctl -u void-watcher.service", text)
        self.assertIn("/var/lib/void-watcher/state.json", text)
        self.assertIn("sudo /usr/bin/systemctl", text)

    def test_shell_scripts_parse(self):
        for shell, name in (
            ("bash", "provision.sh"), ("sh", "void-watcher"), ("sh", "voidctl"),
        ):
            executable = shutil.which(shell)
            if executable is None:
                self.skipTest(f"{shell} is not installed")
            with self.subTest(name=name):
                result = subprocess.run(
                    [executable, "-n", str(VOID / name)],
                    capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_voidctl_embedded_python_parses(self):
        text = _read("voidctl")
        source = text.split("<<'PY'\n", 1)[1].split("\nPY\n", 1)[0]
        compile(source, "voidctl-status", "exec")

    def test_vagrantfile_parses_when_ruby_is_available(self):
        ruby = shutil.which("ruby")
        if ruby is None:
            self.skipTest("Ruby is not installed")
        result = subprocess.run(
            [ruby, "-c", str(VOID / "Vagrantfile")],
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
