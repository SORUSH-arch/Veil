# Prevent rpmbuild from stripping appended PyInstaller CArchive/PKG payloads
%global debug_package %{nil}
%global __strip /bin/true

Name:           veil
Version:        2.2.0
Release:        1%{?dist}
Summary:        Veil — Cross-Platform System Privacy Shield
License:        MIT
URL:            https://github.com/veil-privacy/veil
AutoReqProv:    no

Requires:       nftables
Requires:       systemd
Requires:       mesa-libEGL
Requires:       mesa-libGL
Requires:       libxkbcommon
Requires:       dbus-libs
Requires:       xcb-util-cursor

%description
Veil provides crash-safe nftables kill switch, IPv6 egress guard,
systemd-resolved tunnel DNS routing, atomic /etc/hosts tracker blocking,
managed browser privacy policies, and timezone synchronization.

%install
rm -rf %{buildroot}
mkdir -p %{buildroot}/opt/veil
mkdir -p %{buildroot}%{_unitdir}
mkdir -p %{buildroot}%{_datadir}/applications
mkdir -p %{buildroot}%{_datadir}/pixmaps
mkdir -p %{buildroot}%{_datadir}/icons/hicolor/256x256/apps
cp -a %{_sourcedir}/VeilLinux/. %{buildroot}/opt/veil/
chmod -R go-w,a+rX %{buildroot}/opt/veil
chmod 0755 %{buildroot}/opt/veil/veil-tray %{buildroot}/opt/veil/veil-daemon
install -m 0644 %{_sourcedir}/veil-daemon.service %{buildroot}%{_unitdir}/veil-daemon.service
install -m 0644 %{_sourcedir}/veil-tray.desktop %{buildroot}%{_datadir}/applications/veil-tray.desktop
if [ -f %{_sourcedir}/veil.png ]; then
    install -m 0644 %{_sourcedir}/veil.png %{buildroot}%{_datadir}/pixmaps/veil.png
    install -m 0644 %{_sourcedir}/veil.png %{buildroot}%{_datadir}/icons/hicolor/256x256/apps/veil.png
elif [ -f %{_sourcedir}/veil.ico ]; then
    install -m 0644 %{_sourcedir}/veil.ico %{buildroot}%{_datadir}/pixmaps/veil.ico
fi

%files
%defattr(-,root,root,-)
/opt/veil
%{_unitdir}/veil-daemon.service
%{_datadir}/applications/veil-tray.desktop
%{_datadir}/pixmaps/veil.*
%{_datadir}/icons/hicolor/256x256/apps/veil.png

%post
if [ -L /var/lib/veil ]; then
    echo "Error: Refusing symlinked /var/lib/veil" >&2
    exit 1
fi
mkdir -p /var/lib/veil
chown root:root /var/lib/veil
chmod 0700 /var/lib/veil
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl daemon-reload || true
    if [ "$1" -eq 1 ]; then
        systemctl enable --now veil-daemon.service || true
    fi
fi

%preun
if [ "$1" -eq 0 ]; then
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        systemctl stop veil-daemon.service || true
        systemctl disable veil-daemon.service || true
    fi
    if [ -x /opt/veil/veil-daemon ]; then
        /opt/veil/veil-daemon --emergency-restore || true
    fi
fi

%postun
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl daemon-reload || true
    if [ "$1" -ge 1 ]; then
        systemctl try-restart veil-daemon.service || true
    fi
fi
