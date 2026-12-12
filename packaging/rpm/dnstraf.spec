Name:           dnstraf
Version:        0.5.2
Release:        1%{?dist}
Summary:        Live DNS traffic monitor in the style of iptraf-ng

License:        MIT
URL:            https://dnstraf.org
Source0:        https://github.com/KevinABauer/dnstraf/releases/download/v%{version}/%{name}-%{version}.tar.gz

BuildArch:      noarch
BuildRequires:  python3 >= 3.8
Requires:       python3 >= 3.8
%if 0%{?suse_version}
Requires:       python3-curses
%endif

%description
dnstraf shows DNS traffic on a full-screen terminal display in the style of
iptraf-ng: a live list of queries and responses, query types by protocol
(UDP and TCP over IPv4 and IPv6), response codes, response times, bandwidth
overall and per query type, the busiest clients, names and zones, and signs
of abuse such as amplification, query floods and random-subdomain attacks.
Any page can be saved to a text file with one key.

It captures with a raw packet socket and an in-kernel BPF filter, and can
also replay pcap files or print packets as text or JSON. It is a single
Python 3 script with no dependencies beyond the standard library.

%prep
%autosetup

%build
# A single Python script: nothing to build.

%install
install -D -m 0755 dnstraf %{buildroot}%{_bindir}/dnstraf
install -D -m 0644 docs/dnstraf.1 %{buildroot}%{_mandir}/man1/dnstraf.1
sed -i '1s|^#!.*|#!/usr/bin/python3|' %{buildroot}%{_bindir}/dnstraf

%check
/usr/bin/python3 -I tests/dnstraf-test.py

%files
%license LICENSE
%doc README.md CHANGELOG.md
%{_bindir}/dnstraf
%{_mandir}/man1/dnstraf.1*

%changelog
* Sun Dec 13 2026 Kevin Bauer <kevin@bauer.jp> - 0.5.2-1
- Update to 0.5.2: tarball without debian/, man page in section 1,
  program in /usr/bin
- Make the spec portable to openSUSE, Mageia and openEuler
- Require python3-curses on openSUSE

* Sun Dec 13 2026 Kevin Bauer <kevin@bauer.jp> - 0.5.1-1
- Update to 0.5.1: TCP reassembly, Prometheus metrics, abuse notifications

* Fri Dec 11 2026 Kevin Bauer <kevin@bauer.jp> - 0.4.0-1
- Initial package
