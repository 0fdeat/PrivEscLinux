# Linux Privilege Escalation Notes

A practical, operator-style Linux privilege escalation knowledge base for **authorized** environments: CTFs, labs, and penetration tests.

This repository focuses on **methodology + real misconfiguration patterns** (not script-kiddie copy/paste). Each topic includes enumeration commands, decision logic, real-world/lab patterns, and payload examples.

> **Legal / Ethical notice**: Use these techniques only on systems you own or have explicit written permission to test (CTF platforms, labs, contracted pentests). Unauthorized access is illegal.

---

## Repository structure

| File | Topic |
|---|---|
| [`linux-privesc-course.md`](./linux-privesc-course.md) | Full course / overview: methodology, decision tree, platform map, lab plan |
| [`Sudo permissions.md`](./Sudo%20permissions.md) | `sudo -l` abuse: GTFOBins, writable scripts, wildcards, env (`LD_PRELOAD`/`SETENV`), sudo CVEs |
| [`SUID.md`](./SUID.md) | SUID binaries: GTFOBins, custom binary analysis, PATH hijack, shared object hijack |
| [`SGID.md`](./SGID.md) | SGID binaries: group-privilege abuse and pivoting patterns |
| [`Linux capabilities.md`](./Linux%20capabilities.md) | `getcap` findings: `cap_setuid`, `cap_dac_read_search`, `cap_dac_override`, etc. |
| [`Cron jobs.md`](./Cron%20jobs.md) | Cron/systemd timers: writable scripts, wildcard injection, PATH hijack, `pspy` |
| [`Services.md`](./Services.md) | Services/processes: writable units/scripts, local services, MySQL UDF (legacy), docker socket |
| [`Writable files.md`](./Writable%20files.md) | Writable files/dirs: `/etc/passwd`, sudoers, cron files, NFS `no_root_squash`, symlinks |
| [`Kernel vulnerabilities.md`](./Kernel%20vulnerabilities.md) | Kernel/local CVEs (last resort): PwnKit, Dirty Pipe, Dirty COW, Baron Samedit, risk notes |
| [`Tools.md`](./Tools.md) | Tooling reference: enum, monitoring, transfer, shells/TTY, cracking, tunneling, usage examples |

---

## Methodology (quick)

```text
Foothold (low-priv shell)
   -> Enumerate (sudo, SUID, caps, cron, services, writable files, creds, kernel)
   -> Identify the weakest reliable vector
   -> Exploit with minimal noise
   -> Prove access (id / proof file)
   -> Loot + document + clean up
```

### First 5 minutes (triage)
```bash
id; whoami; hostname; uname -a; cat /etc/os-release
sudo -l
find / -perm -4000 -type f 2>/dev/null
getcap -r / 2>/dev/null
cat /etc/crontab; ls -la /etc/cron* 2>/dev/null
ss -tunlp 2>/dev/null || netstat -tunlp 2>/dev/null
```

---

## How to use

1. Start with [`linux-privesc-course.md`](./linux-privesc-course.md) for the global workflow.
2. Run manual triage commands.
3. When you find a signal (e.g., `sudo -l` entry, SUID binary, capability), open the matching topic file.
4. Confirm the vector manually before running any exploit.
5. Use [`Tools.md`](./Tools.md) for command syntax and tool options.

---

## Practice platforms (for legal training)

- **Hack The Box** (retired/active machines, labs)
- **TryHackMe** (Linux PrivEsc rooms)
- **OverTheWire** (Bandit/Narnia fundamentals)
- **OffSec Proving Grounds / VulnHub** (practice boxes)
- **OffSec labs** (OSCP-style methodology)

> Machine names mentioned in these notes are used as training references/patterns, not as full write-up reproductions.

---

## Recommended tooling baseline

- Manual built-ins: `find`, `getcap`, `ps`, `ss`, `sudo`, `strings`, `strace`, `ltrace`
- Enum: `linpeas.sh`, `lse.sh`, `LinEnum.sh`
- Process/cron monitoring: `pspy`
- References: GTFOBins, GTFOArgs, HackTricks, Exploit-DB/searchsploit

See [`Tools.md`](./Tools.md) for full usage.

---

## Notes for GitHub readers

- Commands and payloads are examples; adapt to target OS/version/architecture.
- Prefer misconfiguration abuse over kernel exploits when possible.
- Kernel exploits can crash systems: validate versions and risk first.
- Keep notes and evidence for every step (`id`, command output, proof).

---

## References

- GTFOBins: https://gtfobins.github.io/
- GTFOArgs: https://gtfoargs.github.io/
- HackTricks (Linux PrivEsc): https://book.hacktricks.wiki/en/linux-hardening/privilege-escalation/index.html
- PayloadsAllTheThings: https://github.com/swisskyrepo/PayloadsAllTheThings
- PEASS-ng: https://github.com/peass-ng/PEASS-ng
- pspy: https://github.com/DominicBreuker/pspy
- Exploit-DB: https://www.exploit-db.com/

---

## Disclaimer

This project is for educational and defensive security purposes. The author/contributors are not responsible for misuse. Test only with authorization.
