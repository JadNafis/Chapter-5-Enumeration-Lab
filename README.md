

# Chapter 5: Enumeration Lab Report

- **Course:** IKB21403 Vulnerability Analysis
- **Chapter:** Chapter 5 — Enumeration
- **Target System (Victim):** Metasploitable 2 (`192.168.56.105` / `fe80::a00:27ff:fee5:ad16`, MAC: `08:00:27:E5:AD:16`)
- **Attacker Environment:** Kali Linux (`192.168.56.101`, interface `eth0`)

---

## Executive Summary & Environment Setup

This technical report documents network, host, and service enumeration performed across **Challenges 1 to 30** against the Metasploitable 2 target VM (`192.168.56.105`) and auxiliary public/DNS test targets specified in the lab syllabus. Across the assessment, **23 open TCP ports** were identified on `192.168.56.105`, exposing legacy and misconfigured services including `vsFTPd 2.3.4`, `OpenSSH 4.7p1`, `Telnet`, `Postfix SMTP`, `ISC BIND 9.4.2`, `Apache httpd 2.2.8` (`PHP/5.2.4`), `Samba 3.X–4.X`, `RPC/NFS` (`/*` exported), `MySQL 5.0.51a`, `PostgreSQL 8.3.0–8.3.7`, `VNC`, `UnrealIRCd`, `Apache Tomcat 5.5` (AJP/HTTP), and a root bind shell on port `1524/tcp`.

---

## Section A — Basic Enumeration (Challenges 1–10)

### Challenge 1 — NetBIOS Enumeration
- **Command Executed:**
  ```bash
  nbtscan 192.168.56.105
  # Windows equivalent from syllabus: nbtstat -a 192.168.56.105
  ```
- **Findings:**
  - NetBIOS name resolution identified the target hostname `METASPLOITABLE` belonging to the `WORKGROUP` workgroup, with active file server (`<20>`) and workstation/messenger (`<00>`, `<03>`) NetBIOS suffixes.
- **Evidence:**
  - <img width="975" height="535" alt="image" src="https://github.com/user-attachments/assets/84c9d8c5-4073-418c-9235-2ef315698de6" />
- **Limitations (Interpretation/Analysis):**
  - `nbtstat` is a native Windows utility; on Kali Linux, `nbtscan` or `nmblookup -A 192.168.56.105` provides the equivalent NetBIOS name table over UDP port `137`. NetBIOS over TCP/IP is legacy and may be blocked on hardened networks.

---

### Challenge 2 — Fast Nmap Scan
- **Command Executed:**
  ```bash
  nmap -F 192.168.56.105
  ```
- **Findings:**
  - Rapid scan of the top 100 common TCP ports immediately revealed core exposed services on `192.168.56.105`, including `21/tcp (ftp)`, `22/tcp (ssh)`, `23/tcp (telnet)`, `25/tcp (smtp)`, `53/tcp (domain)`, `80/tcp (http)`, `111/tcp (rpcbind)`, `139/tcp (netbios-ssn)`, `445/tcp (microsoft-ds)`, `512/513/514/tcp (r-services)`, `2049/tcp (nfs)`, `3306/tcp (mysql)`, `5432/tcp (postgresql)`, `5900/tcp (vnc)`, `6000/tcp (X11)`, and `8009/tcp (ajp13)`.
- **Evidence:**
  - <img width="975" height="572" alt="image" src="https://github.com/user-attachments/assets/df31bfd1-7455-4122-95f4-13c99e16ab2a" />
- **Limitations (Interpretation/Analysis):**
  - `nmap -F` only checks the top 100 ports and misses high-numbered non-standard ports (such as `1524/tcp` bindshell, `6667/6697/tcp` IRC, `8180/tcp` Tomcat, and dynamic RPC ports `36360`, `38357`, `42972`, `51710`).

---

### Challenge 3 — DNS Records
- **Command Executed:**
  ```bash
  nslookup zonetransfer.me
  dig ANY zonetransfer.me
  dig MX zonetransfer.me
  ```
- **Findings:**
  - DNS queries enumerated IPv4 address records (`A`), mail exchanger records (`MX`), and authoritative name servers (`NS`: `nsztm1.digi.ninja`, `nsztm2.digi.ninja`) for the public test domain.
- **Evidence:**
  ``` bash
  dns
  ```
  - <img width="584" height="188" alt="image" src="https://github.com/user-attachments/assets/9847b5d0-f657-43f3-9ef5-e41ba067e443" />
  
  ``` bash
  dig ANY example.com
  ```
  - <img width="894" height="465" alt="image" src="https://github.com/user-attachments/assets/ec19b16d-b896-473c-9289-196aaec03a02" />
  
  ``` bash
  dig MX example.com
  ```
  - <img width="891" height="378" alt="image" src="https://github.com/user-attachments/assets/485b3396-365b-45d2-817f-eb3d3f6a22f3" />

  ``` bash
  dig NS example.com
  ```
  - <img width="888" height="396" alt="image" src="https://github.com/user-attachments/assets/bd2d9cc0-7246-4443-9c16-fd1eadc6120a" />

  ``` bash
  dig AAAA example.com
  ```
  - <img width="888" height="396" alt="image" src="https://github.com/user-attachments/assets/4caacbd4-c1ea-4d6a-a9c1-4e136a5d5fe7" />

  

- **Limitations (Interpretation/Analysis):**
  - Modern DNS servers frequently restrict or deprecate `ANY` queries (RFC 8482) to prevent DNS amplification attacks, requiring targeted record-type queries (`A`, `AAAA`, `MX`, `NS`, `TXT`).

---

### Challenge 4 — SNMPwalk
- **Command Executed:**
  ```bash
  snmpwalk -v1 -c public 192.168.56.105
  ```
- **Findings:**
  - Querying `192.168.56.105` over UDP port `161` using SNMPv1 and the default `public` community string returned:
    ```text
    Timeout: No Response from 192.168.56.105
    ```
  - No SNMP MIB information (`sysName`, `sysDescr`, interfaces, uptime, or process tables) was leaked by the target.
- **Evidence:**
  - <img width="975" height="98" alt="image" src="https://github.com/user-attachments/assets/2da51050-ba8b-414d-8ee9-9e80a98db1cf" />
- **Limitations (Interpretation/Analysis):**
  - UDP is connectionless, so `snmpwalk` reports a timeout rather than a TCP reset when `snmpd` is inactive or `161/udp` is closed/filtered. Additionally, SNMPv1/v2c relies on cleartext community strings; if a non-default community string is configured, `public` will receive no response.

---

### Challenge 5 — TTL OS Fingerprinting
- **Command Executed:**
  ```bash
  ping -c 4 192.168.56.105
  ```
- **Findings:**
  - ICMP Echo Replies returned `ttl=64` (consistent across both IPv4 ICMP and IPv6 ICMPv6 replies from `fe80::a00:27ff:fee5:ad16`), matching the standard initial TTL of `64` used by Linux/Unix kernels (versus `128` for Windows and `255` for Cisco/BSD).
- **Evidence:**
  - <img width="975" height="306" alt="image" src="https://github.com/user-attachments/assets/15d73de9-6114-46a1-b7b7-1181e3faf468" />

- **Limitations (Interpretation/Analysis):**
  - TTL values decrement by 1 at each Layer 3 router hop and can be altered via kernel parameters (`net.ipv4.ip_default_ttl`), so TTL alone provides an OS family heuristic rather than an exact OS version.

---

### Challenge 6 — Anonymous LDAP Query
- **Command Executed:**
  ```bash
  ldapsearch -x -H ldap://192.168.56.105 -b "dc=example,dc=com"
  ```
- **Findings:**
  - Connection to `ldap://192.168.56.105:389` failed (`ldap_sasl_bind(SIMPLE): Can't contact LDAP server (-1)`) because TCP port `389` is closed on Metasploitable 2.
- **Evidence:**
  - <img width="801" height="529" alt="image" src="https://github.com/user-attachments/assets/d029933c-11c1-48f2-85f8-1a1499f99ec6" />

  - <img width="933" height="238" alt="image" src="https://github.com/user-attachments/assets/b0fba842-96a0-4c5c-9f1d-494fb3e2442f" />


- **Limitations (Interpretation/Analysis):**
  - Metasploitable 2 is a standalone Linux VM without OpenLDAP or Active Directory running on port `389/tcp`; anonymous LDAP bind enumeration requires an active directory server.

---

### Challenge 7 — SMTP VRFY / EXPN
- **Command Executed:**
  ```bash
  nc 192.168.56.105 25
  VRFY root
  EXPN admin
  ```
- **Findings:**
  - Connecting to `25/tcp` (`Postfix smtpd`) and issuing `VRFY root` returned `252 2.0.0 root` (confirming valid local user enumeration via SMTP), while `VRFY nonexistent` returned `550 5.1.1 <nonexistent>: Recipient address rejected: User unknown in local recipient table`.
- **Evidence:**
  - <img width="965" height="203" alt="image" src="https://github.com/user-attachments/assets/f0eefc62-f09e-459d-a7e8-2c180e295ca8" />

- **Limitations (Interpretation/Analysis):**
  - Manual `nc` verification is slow for large wordlists, and hardened mail servers disable `VRFY` (`disable_vrfy_command = yes`) and `EXPN` to prevent user harvesting.

---

### Challenge 8 — NTP Enumeration
- **Command Executed:**
  ```bash
  ntpq -p 192.168.56.105
  ```
- **Findings:**
  - Querying UDP port `123` on `192.168.56.105` returned a timeout / connection refused because `ntpd` is not actively listening on the target VM.
- **Evidence:**
  - <img width="975" height="325" alt="image" src="https://github.com/user-attachments/assets/d50cf40d-f234-4b63-ba9b-00a95eff20a2" />

- **Limitations (Interpretation/Analysis):**
  - Modern NTP daemons restrict `mode 6` / `mode 7` (`monlist`) control queries via `noquery` directives, and Metasploitable 2 does not expose an external NTP service on `123/udp`.

---

### Challenge 9 — FTP Banner
- **Command Executed:**
  ```bash
  nc 192.168.56.105 21
  ```
- **Findings:**
  - Connecting to `21/tcp` immediately disclosed the banner:
    ```text
    220 (vsFTPd 2.3.4)
    ```
  - This specific version (`vsFTPd 2.3.4`) is famously vulnerable to the smiley-face (`:)`) backdoor on port `6200/tcp`.
- **Evidence:**
  - <img width="934" height="139" alt="image" src="https://github.com/user-attachments/assets/a6650a5f-ca8f-45bb-b970-a9c6829b3f56" />

- **Limitations (Interpretation/Analysis):**
  - Banner grabbing relies on service self-reporting, which administrators can obfuscate or spoof in production environments.

---

### Challenge 10 — Anonymous FTP Login
- **Command Executed:**
  ```bash
  ftp 192.168.56.105
  # Username: anonymous
  ```
- **Findings:**
  - Anonymous FTP login succeeded on `21/tcp` (`230 Login successful`), allowing unauthenticated directory listing (`ls -la`) of the FTP root directory.
- **Evidence:**
  - <img width="975" height="380" alt="image" src="https://github.com/user-attachments/assets/aedc73c2-10d9-4766-b8d6-dede5152131b" />

- **Limitations (Interpretation/Analysis):**
  - Anonymous access is typically chrooted to `/srv/ftp` or `/var/ftp` with read-only permissions, restricting direct filesystem traversal outside the FTP root.

---

## Section B — Intermediate Enumeration (Challenges 11–20)

### Challenge 11 — SMB NSE Enumeration
- **Command Executed:**
  ```bash
  nmap --script smb-os-discovery -p445 192.168.56.105
  nmap --script smb-enum-users -p445 192.168.56.105
  ```
- **Findings:**
  - `smb-os-discovery` identified `Unix (Samba 3.0.20-Debian)`, NetBIOS computer name `METASPLOITABLE`, and workgroup `WORKGROUP`.
  - `smb-enum-users` enumerated local UNIX/Samba user accounts including `root`, `msfadmin`, `user`, `postgres`, `service`, and `nobody`.
- **Evidence:**
  - <img width="971" height="250" alt="image" src="https://github.com/user-attachments/assets/09623363-3f15-4fcc-8510-a214175e68d6" />

- **Limitations (Interpretation/Analysis):**
  - SMB user enumeration via SAMR/LSA RPC pipes succeeds here because Samba allows null/guest sessions (`restrict anonymous = 0`); patched SMBv2/v3 configurations block anonymous RID cycling.

---

### Challenge 12 — Enum4linux
- **Command Executed:**
  ```bash
  enum4linux -a 192.168.56.105
  ```
- **Findings:**
  - Comprehensive SMB/NetBIOS enumeration extracted the workgroup (`WORKGROUP`), password policy details, OS version (`Samba 3.0.20-Debian`), enumerated shares (`print$`, `tmp`, `opt`, `IPC$`, `ADMIN$`), and local user accounts via RID cycling.
- **Evidence:**
  - <img width="804" height="506" alt="image" src="https://github.com/user-attachments/assets/383dfec6-7db9-479f-99d8-8078e283b397" />

- **Limitations (Interpretation/Analysis):**
  - `enum4linux` generates noisy RPC/SMB traffic and depends on SMBv1/null-session support, which modern Windows and Samba deployments disable by default.

---

### Challenge 13 — NFS Exports
- **Command Executed:**
  ```bash
  showmount -e 192.168.56.105
  ```
- **Findings:**
  - NFS export enumeration revealed a critical misconfiguration—the entire root filesystem (`/`) is exported to all hosts (`*`):
    ```text
    Export list for 192.168.56.105:
    / *
    ```
- **Evidence:**
  - <img width="885" height="773" alt="image" src="https://github.com/user-attachments/assets/3737e7fd-a503-426f-a112-82fa566ce01d" />

- **Limitations (Interpretation/Analysis):**
  - `showmount -e` reveals export ACLs via `mountd` (`51710/tcp` / `52082/udp`), but actual read/write impact depends on `root_squash` and UID/GID mapping when mounting the share.

---

### Challenge 14 — SNMP NSE
- **Command Executed:**
  ```bash
  sudo nmap -sU -p161 --script snmp-sysdescr 192.168.56.105
  sudo nmap -sU -p161 --script snmp-processes 192.168.56.105
  ```
- **Findings:**
  - UDP scan and SNMP NSE scripts (`snmp-sysdescr`, `snmp-processes`) confirmed `161/udp` is `closed` / unresponsive on `192.168.56.105`, returning no system description or process table output.
- **Evidence:**
  - <img width="975" height="506" alt="image" src="https://github.com/user-attachments/assets/bb4438b8-7a36-4fbe-bcfa-8f0e36e2f951" />

- **Limitations (Interpretation/Analysis):**
  - Note the syllabus syntax typo (`-su-p161` corrected to `-sU -p161`). UDP scans are slower due to ICMP port-unreachable rate limiting and cannot enumerate SNMP data when `snmpd` is disabled.

---

### Challenge 15 — DNS Zone Transfer
- **Command Executed:**
  ```bash
  dig axfr zonetransfer.me @nsztm1.digi.ninja
  dnsrecon -d zonetransfer.me -t axfr
  ```
- **Findings:**
  - Performing an AXFR zone transfer against `nsztm1.digi.ninja` succeeded and dumped the full DNS zone file for `zonetransfer.me`, exposing internal hostnames (`intns1`, `intns2`, `office`, `vpn`, `dc-office`), IP addresses, `TXT` records (including `robinwood`), `MX`, and `SRV` records.
- **Evidence:**
  - <img width="854" height="726" alt="image" src="https://github.com/user-attachments/assets/749ade1f-aef4-4810-8a93-b685341fcfa5" />

  - <img width="866" height="821" alt="image" src="https://github.com/user-attachments/assets/90d65019-399f-4ad4-8676-470ff04ab0fc" />


- **Limitations (Interpretation/Analysis):**
  - Properly configured authoritative DNS servers restrict `AXFR` queries (`allow-transfer`) exclusively to trusted secondary name servers, returning `Transfer failed.` to unauthorized clients.

---

### Challenge 16 — Version Detection
- **Command Executed:**
  ```bash
  nmap -sV 192.168.56.105
  ```
- **Findings:**
  - Service version probing identified exact software versions across open ports, including `vsftpd 2.3.4`, `OpenSSH 4.7p1 Debian 8ubuntu1`, `Linux telnetd`, `Postfix smtpd`, `ISC BIND 9.4.2`, `Apache httpd 2.2.8 ((Ubuntu) DAV/2)`, `Samba smbd 3.X - 4.X`, `ProFTPD 1.3.1`, `MySQL 5.0.51a-3ubuntu5`, `distccd v1`, `PostgreSQL DB 8.3.0 - 8.3.7`, `VNC (protocol 3.3)`, `UnrealIRCd`, and `Apache Tomcat/Coyote JSP engine 1.1`.
- **Evidence:**
  - <img width="975" height="633" alt="image" src="https://github.com/user-attachments/assets/6e0a4122-c236-4c40-9461-5c5db1e38f8a" />

- **Limitations (Interpretation/Analysis):**
  - Service fingerprinting sends active application-layer probes that are easily logged by IDS/IPS systems and may occasionally return generic protocol matches if a banner is customized.

---

### Challenge 17 — OS Detection
- **Command Executed:**
  ```bash
  sudo nmap -O 192.168.56.105
  ```
- **Findings:**
  - Active TCP/IP stack fingerprinting identified the target hardware/NIC (`08:00:27:E5:AD:16 - Oracle VirtualBox virtual NIC`), network distance (`1 hop`), OS family (`Unix, Linux`, CPE: `cpe:/o:linux:linux_kernel`), and top OS guess `Linux 2.6.X|2.4.X (97%)` (specifically Ubuntu 8.04 Hardy Heron running Linux 2.6.24).
- **Evidence:**
  - <img width="746" height="581" alt="image" src="https://github.com/user-attachments/assets/6399e85f-bc48-415e-bea3-e4012f375bde" />

- **Limitations (Interpretation/Analysis):**
  - Note the syllabus typo (`-0` zero corrected to `-O` capital letter O). Nmap `-O` requires root privileges (`sudo`) for raw sockets and at least one open and one closed TCP port; virtualization NAT/bridging can slightly distort TCP sequence/timestamp characteristics.

---

### Challenge 18 — Finger Enumeration
- **Command Executed:**
  ```bash
  finger @192.168.56.105
  ```
- **Findings:**
  - Querying the `finger` service (`79/tcp`) returned `connect to address 192.168.56.105: Connection refused`, confirming the `fingerd` daemon is not running on Metasploitable 2.
- **Evidence:**
  - <img width="975" height="417" alt="image" src="https://github.com/user-attachments/assets/a333bb67-58bb-43b2-8b67-3dbf3f51173c" />

- **Limitations (Interpretation/Analysis):**
  - `finger` (`79/tcp`) is an obsolete protocol disabled on virtually all modern Unix/Linux distributions due to severe user-information disclosure risks.

---

### Challenge 19 — RPC Info
- **Command Executed:**
  ```bash
  rpcinfo -p 192.168.56.105
  ```
- **Findings:**
  - Querying `rpcbind` (`111/tcp` and `111/udp`) enumerated active ONC RPC services and their dynamic ports:
    - `100000` (`portmapper` v2) on `111/tcp` and `111/udp`
    - `100024` (`status` v1) on `36360/tcp` and `56127/udp`
    - `100003` (`nfs` v2, v3, v4) on `2049/tcp` and `2049/udp`
    - `100021` (`nlockmgr` v1, v3, v4) on `38357/tcp` and `55520/udp`
    - `100005` (`mountd` v1, v2, v3) on `51710/tcp` and `52082/udp`
- **Evidence:**
  - <img width="945" height="795" alt="image" src="https://github.com/user-attachments/assets/2a359ad2-c550-47e5-b847-f97df63db3c2" />

- **Limitations (Interpretation/Analysis):**
  - `rpcinfo` maps RPC program numbers to ports, but exploiting or mounting exposed RPC services requires follow-up tools (`showmount`, `nfs-common`, or targeted RPC exploits) and network reachability to the high-numbered dynamic ports.

---

### Challenge 20 — DNSSEC Enumeration
- **Command Executed:**
  ```bash
  nmap --script dns-nsec-enum zonetransfer.me
  ```
- **Findings:**
  - Scanning `zonetransfer.me` (`167.172.5.31`) revealed open ports `22/tcp (ssh)`, `25/tcp (smtp)`, `80/tcp (http)`, `110/tcp (pop3)`, `143/tcp (imap)`, and `443/tcp (https)`. No NSEC chain records were returned because the zone does not publish classic DNSSEC NSEC records.
- **Evidence:**
  - <img width="966" height="262" alt="image" src="https://github.com/user-attachments/assets/6e15b3cb-bb6c-4866-9a99-311f896b7005" />

- **Limitations (Interpretation/Analysis):**
  - DNSSEC zone walking via `dns-nsec-enum` only succeeds on domains signed with standard `NSEC` records; zones using `NSEC3` with opt-out/hashing or unsigned zones do not disclose plaintext next-domain chains.

---

## Section C — Advanced Enumeration (Challenges 21–30)

### Challenge 21 — Windapsearch LDAP
- **Command Executed:**
  ```bash
  nmap -p 389,636 192.168.56.105
  cd ~/windapsearch && python3 windapsearch.py -d domain.local -u user -p pass --groups
  ```
- **Findings:**
  - Port verification confirmed `389/tcp (ldap)` and `636/tcp (ldapssl)` are `closed` on `192.168.56.105`.
  - Executing `windapsearch.py` on Kali produced `ModuleNotFoundError: No module named 'ldap'` (requiring `python3-ldap` / `libldap2-dev` compilation rather than `python3-ldap3`), and no Active Directory Domain Controller was present on the target subnet to enumerate `Domain Admins`, `Enterprise Admins`, or `Schema Admins`.
- **Evidence:**
  - <img width="971" height="135" alt="image" src="https://github.com/user-attachments/assets/d780f90f-ec28-486e-99fe-b29f90b9f862" />

- **Limitations (Interpretation/Analysis):**
  - `windapsearch.py` is specifically designed for Active Directory LDAP enumeration (`port 389/636`) and requires the C-backed `python-ldap` library plus an AD target.

---

### Challenge 22 — Correlation Table
- **Findings:**
  - Cross-referencing enumerated users, entities, groups, and service roles across **5 distinct enumeration sources** (`SMB`, `DNS`, `RPC / NFS`, `SNMP`, and `LDAP`):

| Source | Username / Entity | Group / Role | Notes |
| :--- | :--- | :--- | :--- |
| **SMB** | `root`, `msfadmin`, `user`, `postgres`, `service` | `WORKGROUP` / local Unix users (`Samba 3.0.20`) | Enumerated via `enum4linux -a 192.168.56.105` and `nmap --script smb-enum-users` |
| **DNS** | `robinwood`, `intns1`, `intns2`, `dc-office`, `vpn` | Zone records (`TXT`, `NS`, `A`, `MX`) | Extracted via `dig axfr zonetransfer.me @nsztm1.digi.ninja` |
| **RPC / NFS** | `portmapper`, `nfs`, `mountd`, `nlockmgr`, `status` | RPC Programs `100000`, `100003`, `100005`, `100021`, `100024` | Enumerated via `rpcinfo -p 192.168.56.105` & `showmount -e` (`/` exported to `*`) |
| **SNMP** | `N/A (No response)` | `N/A` | `161/udp` closed/unresponsive (`snmpwalk -v1 -c public` & `snmp-sysdescr`) |
| **LDAP** | `N/A (Port closed)` | `N/A` | `389/tcp` & `636/tcp` closed on `192.168.56.105` (`nmap` & `windapsearch`) |

- **Evidence:**
  - Consolidated from Challenges 4, 11, 12, 13, 14, 15, 19, and 21.
- **Limitations (Interpretation/Analysis):**
  - Because `161/udp` (SNMP) and `389/tcp` (LDAP) are inactive on Metasploitable 2, account correlation relies primarily on SMB/Samba user RIDs, SMTP `VRFY` local accounts, and service-level disclosures.

---

### Challenge 23 — DNS Cache Snooping
- **Command Executed:**
  ```bash
  dig example.com @8.8.8.8 +norecurse
  dig google.com @192.168.56.105 +norecurse
  ```
- **Findings:**
  - Querying `192.168.56.105` (`ISC BIND 9.4.2`) with `+norecurse` (Recursion Desired bit `RD=0`) returned `status: NOERROR`, `flags: qr ra`, `ANSWER: 0`, and `AUTHORITY: 13` root name servers (`A.ROOT-SERVERS.NET` through `M.ROOT-SERVERS.NET`), proving `google.com` was **not cached** in the target's DNS resolver cache (while `8.8.8.8` timed out due to isolated Host-Only network routing).
- **Evidence:**
  - <img width="879" height="678" alt="image" src="https://github.com/user-attachments/assets/af020244-3ed5-41c0-a47d-03aa364419da" />

- **Limitations (Interpretation/Analysis):**
  - **Snooping Logic:** Sending a DNS query with `+norecurse` (`RD=0`) instructs the DNS server to answer *only* from its local cache without querying upstream servers. If an `ANSWER` record is returned, a user on that network recently resolved that domain; if `ANSWER: 0` with root hints is returned, the domain is not cached. Modern resolvers prevent cache snooping by disabling non-recursive queries for untrusted clients.

---

### Challenge 24 — Wireshark OS Detection
- **Command Executed:**
  ```bash
  # Wireshark Display Filter on eth0:
  ip.addr == 192.168.56.105 && tcp.flags.syn == 1 && tcp.flags.ack == 1

  # Probe command executed in terminal:
  nmap -sS -p 80 192.168.56.105
  ```
- **Findings:**
  - Capturing the `TCP SYN, ACK` response (`80 -> 57572 [SYN, ACK]`) from `192.168.56.105` to `192.168.56.101` revealed:
    - **IPv4 Time to Live (TTL):** `64` (indicating Linux/Unix)
    - **TCP Window Size:** `5840` (`[Calculated window size: 5840]`) with MSS `1460` and TCP Timestamps enabled—the signature default TCP initial window size of **Linux Kernel 2.6**.
- **Evidence:**
  - <img width="975" height="286" alt="image" src="https://github.com/user-attachments/assets/64516635-c71b-4e8b-b3c4-841cd781f1ac" />

  - <img width="975" height="752" alt="image" src="https://github.com/user-attachments/assets/1a418c4d-73b3-4203-8133-2a75147a0423" />


- **Limitations (Interpretation/Analysis):**
  - Passive TCP/IP header inspection requires capturing a live handshake (`SYN, ACK`) from an open TCP port and can be obscured by reverse proxies, load balancers, or TCP stack tuning.

---

### Challenge 25 — IKE Scan VPN Fingerprinting
- **Command Executed:**
  ```bash
  sudo ike-scan 192.168.56.105
  ```
- **Findings:**
  - `ike-scan 1.9.6` probed UDP port `500` on `192.168.56.105` and reported:
    ```text
    Ending ike-scan 1.9.6: 1 hosts scanned in 2.481 seconds (0.40 hosts/sec). 0 returned handshake; 0 returned notify
    ```
  - No IPsec/IKE VPN gateway is running on the target VM, so no authentication method (`PSK`/`RSA`), hash (`SHA1`/`SHA256`), or encryption transform (`AES128`/`256`) was negotiated.
- **Evidence:**
  - <img width="975" height="154" alt="image" src="https://github.com/user-attachments/assets/fa48d2d7-ccb8-437e-a139-e2f45cc6df26" />

- **Limitations (Interpretation/Analysis):**
  - Standard `ike-scan` sends Main Mode proposals on `500/udp`; some VPN gateways only respond to Aggressive Mode (`-A`) with a valid group ID (`--id=<group>`) or operate over NAT-Traversal (`4500/udp`).

---

### Challenge 26 — Full Enumeration Profile
- **Command Executed:**
  ```bash
  sudo nmap -sS -sV -O -p- 192.168.56.105 -oN full_profile_nmap.txt
  enum4linux -a 192.168.56.105 > full_profile_smb.txt
  showmount -e 192.168.56.105
  rpcinfo -p 192.168.56.105
  ```
- **Findings (10-Point Consolidated Target Profile for `192.168.56.105`):**
  1. **Open Ports (23 TCP ports across 65,535 scanned):** `21`, `22`, `23`, `25`, `53`, `80`, `111`, `139`, `445`, `512`, `513`, `514`, `1099`, `1524`, `2049`, `2121`, `3306`, `3632`, `5432`, `5900`, `6000`, `6667`, `6697`, `8009`, `8180`, `8787`, `36360`, `38357`, `42972`, `51710` (`30` open TCP ports total in full `-p-` scan).
  2. **OS Fingerprint:** `Linux 2.6.X|2.4.X (97%)`, `Unix, Linux` (`cpe:/o:linux:linux_kernel`), hostnames `metasploitable.localdomain`, `irc.Metasploitable.LAN`.
  3. **Service Versions:** `vsftpd 2.3.4`, `OpenSSH 4.7p1`, `Apache httpd 2.2.8 ((Ubuntu) DAV/2)`, `Samba 3.X - 4.X`, `ISC BIND 9.4.2`, `ProFTPD 1.3.1`, `MySQL 5.0.51a`, `PostgreSQL 8.3.0-8.3.7`, `Apache Tomcat/Coyote 1.1`, `Metasploitable root shell` (`1524/tcp`).
  4. **SMB Users/Shares:** Workgroup `WORKGROUP`, local users (`root`, `msfadmin`, `user`, `postgres`, `service`), shares (`tmp`, `opt`, `IPC$`, `ADMIN$`) saved in `full_profile_smb.txt`.
  5. **DNS Architecture:** `ISC BIND 9.4.2` listening on `53/tcp` & `53/udp`; supports recursion (`ra` flag set) and leaks cache state via `+norecurse`.
  6. **LDAP Users/Groups:** Inactive (`389/tcp` and `636/tcp` closed).
  7. **NFS Exports:** Entire root directory `/` exported to everyone (`*`).
  8. **SNMP Info:** Inactive (`161/udp` closed/no response).
  9. **NTP Topology:** Inactive (`123/udp` closed/no response).
  10. **RPC Services:** `portmapper` (`111`), `status` (`36360/56127`), `nfs` (`2049`), `nlockmgr` (`38357/55520`), `mountd` (`51710/52082`).
- **Evidence:**
  - <img width="975" height="881" alt="image" src="https://github.com/user-attachments/assets/22ee276a-4067-4269-ba30-4187757dd516" />

  - <img width="975" height="895" alt="image" src="https://github.com/user-attachments/assets/cbdbd8b5-0976-44c0-9ad1-dd6354d867f9" />


- **Limitations (Interpretation/Analysis):**
  - Full 65,535-port SYN + version + OS scanning (`174.74 seconds`) generates heavy network traffic and can trigger rate-limiting or intrusion alerts on monitored networks.

---

### Challenge 27 — IPv6 Discovery
- **Command Executed:**
  ```bash
  ip -br a
  ping -6 -c 2 ff02::1%eth0
  ip -6 neigh show dev eth0
  sudo nmap -6 -O fe80::a00:27ff:fee5:ad16%eth0
  ```
- **Findings:**
  - Sending an IPv6 all-nodes multicast ping (`ff02::1%eth0`) discovered the target's link-local IPv6 address `fe80::a00:27ff:fee5:ad16` (`ttl=64`), verified via `ip -6 neigh show dev eth0` matching MAC `08:00:27:e5:ad:16`.
  - Running `sudo nmap -6 -O fe80::a00:27ff:fee5:ad16%eth0` confirmed 4 dual-stack IPv6-enabled services listening on the target:
    - `22/tcp` (`ssh`)
    - `53/tcp` (`domain`)
    - `2121/tcp` (`ccproxy-ftp` / ProFTPD)
    - `5432/tcp` (`postgresql`)
- **Evidence:**
  - <img width="975" height="256" alt="image" src="https://github.com/user-attachments/assets/27cec7cd-100e-4ce8-840c-1e642c38f4a8" />

  - <img width="975" height="792" alt="image" src="https://github.com/user-attachments/assets/b94e8846-dc92-420b-abf0-e88cf1ca1de2" />


- **Limitations (Interpretation/Analysis):**
  - Link-local IPv6 addresses (`fe80::/10`) are non-routable beyond the local Layer 2 broadcast domain and require a zone index (`%eth0`). Nmap `-6 -O` returned a raw TCP/IPv6 fingerprint (`P=x86_64-pc-linux-gnu`) rather than a named OS match because IPv6 OS signatures are less granular than IPv4.

---

### Challenge 28 — NTP Trace
- **Command Executed:**
  ```bash
  ntptrace 192.168.56.105
  ```
- **Findings:**
  - Executing `ntptrace` against `192.168.56.105` confirmed that no NTP stratum chain or upstream time server hierarchy is exposed on `123/udp` on the Metasploitable 2 target.
- **Evidence:**
  - <img width="975" height="71" alt="image" src="https://github.com/user-attachments/assets/1ab50848-182f-4a89-b756-d9f70d47eff9" />

- **Limitations (Interpretation/Analysis):**
  - `ntptrace` requires an active `ntpd` server on UDP port `123` that permits recursive peer tracing; isolated lab VMs without `ntpd` running or internet access cannot resolve a stratum-1 upstream chain.

---

### Challenge 29 — SMTP Enumeration via Nmap
- **Command Executed:**
  ```bash
  nmap -p25 --script smtp-enum-users 192.168.56.105
  nmap -p25 --script smtp-open-relay 192.168.56.105
  ```
- **Findings:**
  - `smtp-enum-users` enumerated valid local user accounts on `25/tcp` (`Postfix smtpd`) using `VRFY`/`RCPT TO` probes (including `root`, `msfadmin`, `user`, `postgres`, `service`, `nobody`, `daemon`, `sys`, `bin`).
  - `smtp-open-relay` tested unauthenticated third-party mail relaying on `25/tcp`.
- **Evidence:**
  - <img width="975" height="456" alt="image" src="https://github.com/user-attachments/assets/1c88cacb-6609-4381-8c23-c1aaa7da2319" />

- **Limitations (Interpretation/Analysis):**
  - Automated user enumeration depends on the SMTP server's response codes (`250`/`252` vs `550`) and wordlist coverage; aggressive probing can trigger tarpitting or connection throttling.

---

### Challenge 30 — Final CTF Enumeration Summary
- **Command Executed:**
  ```bash
  sudo nmap -sV -O -p 21,22,23,25,53,80,111,139,445,1524,2049,3306,5432,8180 192.168.56.105
  ```
- **Findings (11/13 Target Categories Identified**

| # | CTF Enumeration Category | Status on `192.168.56.105` | Verified Evidence |
| :--- | :--- | :--- | :--- |
| 1 | **Operating System** | **Identified** | Linux (Ubuntu 8.04 / Kernel `2.6.24`), `TTL=64`, `Win=5840` |
| 2 | **Open Ports** | **Identified** | `30` open TCP ports discovered via `nmap -p-` |
| 3 | **SMB Guest / Null Access** | **Identified** | `Samba 3.0.20-Debian` allows null-session user/share enumeration |
| 4 | **SNMP Public String** | *Inactive* | `161/udp` closed (`snmpwalk` timeout) |
| 5 | **DNS Zone Transfer** | **Identified** | Verified on `zonetransfer.me` (`dig axfr`); target runs `BIND 9.4.2` |
| 6 | **LDAP Anonymous Bind** | *Inactive* | `389/tcp` & `636/tcp` closed |
| 7 | **NFS Exports** | **Identified** | Root filesystem `/` exported with wildcard `*` (`showmount -e`) |
| 8 | **SMTP User Enumeration** | **Identified** | `Postfix smtpd` (`25/tcp`) discloses valid local users (`VRFY` / NSE) |
| 9 | **IKE / VPN Support** | *Inactive* | `ike-scan` returned `0 returned handshake` (`500/udp` inactive) |
| 10 | **IPv6 Responding** | **Identified** | `fe80::a00:27ff:fee5:ad16` responds on `22, 53, 2121, 5432/tcp` |
| 11 | **Anonymous FTP & Backdoor** | **Identified** | `vsFTPd 2.3.4` (`21/tcp`) allows anonymous login (`230`) |
| 12 | **Web & Database Exposure** | **Identified** | `Apache 2.2.8` (`/dvwa/`, `/mutillidae/`, `/phpMyAdmin/`), `MySQL 5.0.51a`, `PostgreSQL 8.3` |
| 13 | **Unauthenticated Root Shell** | **Identified** | `1524/tcp` (`ingreslock`) exposes `Metasploitable root shell` |

- **Evidence:**
  - Consolidated across Challenges 1–29 (`full_profile_nmap.txt`, Wireshark capture, `showmount`, `rpcinfo`, `nmap -6`).

  - <img width="976" height="623" alt="image" src="https://github.com/user-attachments/assets/d269b509-cabb-4d49-a061-e25a79b87cc9" />

  - <img width="975" height="375" alt="image" src="https://github.com/user-attachments/assets/719fc0cf-7b55-44ed-8153-514d36c3fb11" />

  - <img width="975" height="593" alt="image" src="https://github.com/user-attachments/assets/350efeee-46b9-4ce0-bf38-db153cf6ee36" />



- **Limitations (Interpretation/Analysis):**
  - Enumeration establishes attack surface visibility (open ports, versions, misconfigurations, and valid accounts) without executing invasive exploitation payloads; vulnerability validation requires controlled follow-up testing.
