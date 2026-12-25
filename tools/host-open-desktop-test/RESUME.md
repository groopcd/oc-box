# Paused: real-desktop and WSL 2 test of host file opening (candidate 4a56420, released as v2.1.508.dev0)

Status: no file has been opened yet on either system; no oc-box defect found so far.

Desktop VM (Fedora 45 cloud image, q35+KVM, virtio-vga, usb-tablet, usb-kbd, user-data here):
- oc-box installed and both workspaces (demo, demo-args) prepared; host opening on.
- Fixes for next build: add libglvnd-gles libglvnd-egl libglvnd-glx mesa-libEGL mesa-libGL; put
  [Autologin] User=tester Session=plasma Relogin=true in /etc/sddm.conf; reboot once after that;
  use -machine q35,accel=kvm,vmport=off.
- Open problem: QMP input reached the guest kernel but Konsole did not react (not diagnosed).

WSL 2 (.github/workflows/wsl2-host-open-probe.yml on this branch):
- windows-2025 runners have WSLg, Windows Terminal and an interactive desktop.
- Run 51809858136: probe passed. Run 51810499891: the test killed its own runner console (fixed).
- Run 51812544973: see its host-open-evidence artifact (kept 7 days).
