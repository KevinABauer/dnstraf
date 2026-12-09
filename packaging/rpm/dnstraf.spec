Name:           dnstraf
Version:        0.3.0
Release:        1%{?dist}
Summary:        Live DNS traffic monitor in the style of iptraf-ng

License:        MIT
URL:            https://github.com/KevinABauer/dnstraf
Source0:        %{url}/releases/download/v%{version}/%{name}-%{version}.tar.gz

BuildArch:      noarch
BuildRequires:  python3-devel

%description
dnstraf shows DNS traffic on a full-screen terminal display in the style of
iptraf-ng: a live list of queries and responses, query types by protocol
(UDP and TCP over IPv4 and IPv6), response codes, response times, bandwidth,
the busiest clients, names and zones, and signs of abuse such as
amplification, query floods and random-subdomain attacks.

It captures with a raw packet socket and an in-kernel BPF filter, and can
also replay pcap files or print packets as text or JSON. It is a single
Python 3 script with no dependencies beyond the standard library.

%prep
%autosetup

%build
# A single Python script: nothing to build.

%install
install -D -m 0755 dnstraf %{buildroot}%{_sbindir}/dnstraf
install -D -m 0644 docs/dnstraf.8 %{buildroot}%{_mandir}/man8/dnstraf.8
%py3_shebang_fix %{buildroot}%{_sbindir}/dnstraf

%check
%{python3} -I tests/dnstraf-test.py

%files
%license LICENSE
%doc README.md CHANGELOG.md
%{_sbindir}/dnstraf
%{_mandir}/man8/dnstraf.8*

%changelog
* Thu Dec 10 2026 Kevin Bauer <kev8888@gmail.com> - 0.3.0-1
- Initial package
