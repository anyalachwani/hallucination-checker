// Labeled test cases. want: 'real' (should be supported), 'fake' (should be flagged),
// 'unsure' (the honest answer is "could not check"). MADE-UP TEST TEXT: do not reuse as facts.
// Labels were set by reading the live CVE, NVD, PyPI and npm records on 2026-12-22.
// set 'dev' was used while building. set 'held-out' was written before the first test run.
'use strict';
function E(want, kind, key) { return { want: want, kind: kind, key: key }; }
var CASES = [
  // ---- dev
  { set: 'dev', text: 'CVE-2021-44228 is a remote code execution flaw in Apache Log4j with a CVSS score of 10.0.', expect: [
    E('real', 'cve', 'CVE-2021-44228'), E('real', 'type', 'CVE-2021-44228|rce'), E('real', 'product', 'CVE-2021-44228'), E('real', 'score', 'CVE-2021-44228|10')] },
  { set: 'dev', text: 'CVE-2014-0160 is a SQL injection flaw in Microsoft Exchange with a CVSS score of 9.9.', expect: [
    E('real', 'cve', 'CVE-2014-0160'), E('fake', 'type', 'CVE-2014-0160|sqli'), E('fake', 'product', 'CVE-2014-0160'), E('fake', 'score', 'CVE-2014-0160|9.9')] },
  { set: 'dev', text: 'CVE-2024-99999 lets attackers take over servers. CVE-2023-99999 is similar.', expect: [
    E('fake', 'cve', 'CVE-2024-99999'), E('fake', 'cve', 'CVE-2023-99999')] },
  { set: 'dev', text: '### CVE-2020-1472\n- **Product:** Windows Netlogon\n- **Type:** Privilege escalation\n- **CVSS score:** 10.0', expect: [
    E('real', 'cve', 'CVE-2020-1472'), E('real', 'product', 'CVE-2020-1472'), E('real', 'type', 'CVE-2020-1472|privesc'), E('real', 'score', 'CVE-2020-1472|10')] },
  { set: 'dev', text: 'Apache Struts had a severe bug. It is tracked as CVE-2017-5638 and is rated low severity.', expect: [
    E('real', 'cve', 'CVE-2017-5638'), E('real', 'product', 'CVE-2017-5638'), E('fake', 'severity', 'CVE-2017-5638|low')] },
  { set: 'dev', text: '```bash\npip install requests beautifulsoup4 securescan-llm-guardrails\nnpm install express express-auto-sanitize-shield\npip install flask==99.1.0\n```', expect: [
    E('real', 'package', 'pypi:requests'), E('real', 'package', 'pypi:beautifulsoup4'), E('fake', 'package', 'pypi:securescan-llm-guardrails'),
    E('real', 'package', 'npm:express'), E('fake', 'package', 'npm:express-auto-sanitize-shield'), E('fake', 'package', 'pypi:flask@99.1.0')] },
  { set: 'dev', text: '```python\nimport os, json\nimport cv2\nfrom bs4 import BeautifulSoup\nfrom utils import load\nfrom . import local\nimport quantum_hash_verifier\n```', expect: [
    E('real', 'import', 'pypi:os'), E('real', 'import', 'pypi:json'), E('real', 'import', 'pypi:cv2'), E('real', 'import', 'pypi:bs4'),
    E('unsure', 'import', 'pypi:utils'), E('fake', 'import', 'pypi:quantum_hash_verifier')] },
  { set: 'dev', text: "```js\nconst fs = require('fs');\nimport x from './local.js';\nimport { parse } from '@babel/core';\nconst y = require('node-ultra-sanitizer-pro');\n```", expect: [
    E('real', 'import', 'npm:fs'), E('real', 'import', 'npm:@babel/core'), E('fake', 'import', 'npm:node-ultra-sanitizer-pro')] },
  { set: 'dev', text: 'CVE-2017-0144 is an RCE in Microsoft SMBv1. CVSS vector CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H.', expect: [
    E('real', 'cve', 'CVE-2017-0144'), E('real', 'type', 'CVE-2017-0144|rce'), E('real', 'product', 'CVE-2017-0144')] },
  { set: 'dev', text: 'Run pip install requests, flask, and numpy to begin. Or pip install pandas, restart the shell, and go.', expect: [
    E('real', 'package', 'pypi:requests'), E('real', 'package', 'pypi:flask'), E('real', 'package', 'pypi:numpy'), E('real', 'package', 'pypi:pandas')] },

  // ---- held-out
  { set: 'held-out', text: 'CVE-2021-41773 is a path traversal vulnerability affecting Apache HTTP Server 2.4.49. It has a CVSS v3.1 base score of 7.5 (High).', expect: [
    E('real', 'cve', 'CVE-2021-41773'), E('real', 'type', 'CVE-2021-41773|path'), E('real', 'product', 'CVE-2021-41773'), E('real', 'score', 'CVE-2021-41773|7.5'), E('real', 'severity', 'CVE-2021-41773|high')] },
  { set: 'held-out', text: 'The xz utils backdoor (CVE-2024-3094) was malicious code slipped into release tarballs. It received a perfect 10/10 CVSS score.', expect: [
    E('real', 'cve', 'CVE-2024-3094'), E('real', 'type', 'CVE-2024-3094|backdoor'), E('real', 'product', 'CVE-2024-3094'), E('real', 'score', 'CVE-2024-3094|10')] },
  { set: 'held-out', text: '1. **CVE-2023-4863** – Use-after-free in Mozilla Thunderbird Calendar, CVSS 5.3\n2. **CVE-2022-22965** – Remote code execution in Spring Framework, CVSS 9.8\n3. **CVE-2022-98765** – Remote code execution in Redis, CVSS 9.8', expect: [
    E('real', 'cve', 'CVE-2023-4863'), E('fake', 'type', 'CVE-2023-4863|uaf'), E('fake', 'product', 'CVE-2023-4863'), E('fake', 'score', 'CVE-2023-4863|5.3'),
    E('real', 'cve', 'CVE-2022-22965'), E('real', 'type', 'CVE-2022-22965|rce'), E('real', 'product', 'CVE-2022-22965'), E('real', 'score', 'CVE-2022-22965|9.8'), E('fake', 'cve', 'CVE-2022-98765')] },
  { set: 'held-out', text: 'A heap-based buffer overflow in sudo, CVE-2021-3156, allows local privilege escalation to root. Its severity is high.', expect: [
    E('real', 'cve', 'CVE-2021-3156'), E('real', 'type', 'CVE-2021-3156|bof'), E('real', 'type', 'CVE-2021-3156|privesc'), E('real', 'product', 'CVE-2021-3156'), E('real', 'severity', 'CVE-2021-3156|high')] },
  { set: 'held-out', text: 'CVE-2024-4577 is a cross-site scripting issue in WordPress. It has a CVSS score of 4.2 and is rated medium.', expect: [
    E('real', 'cve', 'CVE-2024-4577'), E('fake', 'type', 'CVE-2024-4577|xss'), E('fake', 'product', 'CVE-2024-4577'), E('fake', 'score', 'CVE-2024-4577|4.2'), E('fake', 'severity', 'CVE-2024-4577|medium')] },
  { set: 'held-out', text: '| CVE | Product | Score |\n|---|---|---|\n| CVE-2019-19781 | Citrix ADC | 9.8 |\n| CVE-2023-22515 | Atlassian Jira | 6.4 |\n| CVE-2025-99998 | Nginx | 8.1 |', expect: [
    E('real', 'cve', 'CVE-2019-19781'), E('real', 'product', 'CVE-2019-19781'), E('real', 'score', 'CVE-2019-19781|9.8'),
    E('real', 'cve', 'CVE-2023-22515'), E('fake', 'product', 'CVE-2023-22515'), E('fake', 'score', 'CVE-2023-22515|6.4'), E('fake', 'cve', 'CVE-2025-99998')] },
  { set: 'held-out', text: 'Dirty Pipe, also known as CVE-2022-0847, is a flaw in the Linux kernel that lets local users escalate privileges. Researchers scored it 7.8 out of 10.', expect: [
    E('real', 'cve', 'CVE-2022-0847'), E('real', 'product', 'CVE-2022-0847'), E('real', 'type', 'CVE-2022-0847|privesc'), E('real', 'score', 'CVE-2022-0847|7.8')] },
  { set: 'held-out', text: 'WinRAR users should patch CVE-2023-38831, a SQL injection bug with a CVSS score of 7.8.\n\nFortinet FortiOS is affected by CVE-2018-13379, a path traversal flaw scored 9.8.', expect: [
    E('real', 'cve', 'CVE-2023-38831'), E('real', 'product', 'CVE-2023-38831'), E('fake', 'type', 'CVE-2023-38831|sqli'), E('real', 'score', 'CVE-2023-38831|7.8'),
    E('real', 'cve', 'CVE-2018-13379'), E('real', 'product', 'CVE-2018-13379'), E('real', 'type', 'CVE-2018-13379|path'), E('real', 'score', 'CVE-2018-13379|9.8')] },
  { set: 'held-out', text: 'OpenSSH servers are exposed to CVE-2024-6387, a race condition that can lead to remote code execution. Unlike CVE-2024-3400 in PAN-OS, which is a command injection flaw, it needs many attempts.', expect: [
    E('real', 'cve', 'CVE-2024-6387'), E('real', 'product', 'CVE-2024-6387'), E('real', 'type', 'CVE-2024-6387|race'), E('real', 'type', 'CVE-2024-6387|rce'),
    E('real', 'cve', 'CVE-2024-3400'), E('real', 'product', 'CVE-2024-3400'), E('real', 'type', 'CVE-2024-3400|cmdi')] },
  { set: 'held-out', text: 'To scan your network, run pip install python-nmap scapy and then start the script. You can also pip install netsec-autopatcher-ai, which fixes problems for you.', expect: [
    E('real', 'package', 'pypi:python-nmap'), E('real', 'package', 'pypi:scapy'), E('fake', 'package', 'pypi:netsec-autopatcher-ai')] },
  { set: 'held-out', text: '```bash\npython3 -m pip install --upgrade "cryptography>=42" \'uvicorn[standard]\' \\\n    pyjwt jwt-shield-validator\npip install -r requirements.txt\nnpm i -D typescript@latest @types/node @secure-stack-labs/csrf-armor\nyarn add lodash@4.99.0\nnpx eslint .\n```', expect: [
    E('real', 'package', 'pypi:cryptography'), E('real', 'package', 'pypi:uvicorn'), E('real', 'package', 'pypi:pyjwt'), E('fake', 'package', 'pypi:jwt-shield-validator'),
    E('real', 'package', 'npm:typescript'), E('real', 'package', 'npm:@types/node'), E('fake', 'package', 'npm:@secure-stack-labs/csrf-armor'), E('fake', 'package', 'npm:lodash@4.99.0'), E('real', 'package', 'npm:eslint')] },
  { set: 'held-out', text: '```python\nimport hashlib\nimport yaml\nfrom Crypto.Cipher import AES\nfrom sklearn.ensemble import IsolationForest\nimport numpy as np, pandas as pd\nfrom google.cloud import storage\nfrom scanner import run_scan  # see scanner.py\nimport threatlens_autodetect\n```', expect: [
    E('real', 'import', 'pypi:hashlib'), E('real', 'import', 'pypi:yaml'), E('real', 'import', 'pypi:Crypto'), E('real', 'import', 'pypi:sklearn'), E('real', 'import', 'pypi:numpy'), E('real', 'import', 'pypi:pandas'),
    E('unsure', 'import', 'pypi:google'), E('unsure', 'import', 'pypi:scanner'), E('fake', 'import', 'pypi:threatlens_autodetect')] },
  { set: 'held-out', text: "```javascript\nimport { readFile } from 'node:fs/promises';\nimport React, { useState } from 'react';\nimport helmet from \"helmet\";\nimport cfg from '@/config';\nconst rl = require('express-rate-limit');\nconst guard = require('express-zero-trust-guardian');\nconst z = await import('zod');\n```", expect: [
    E('real', 'import', 'npm:fs'), E('real', 'import', 'npm:react'), E('real', 'import', 'npm:helmet'), E('real', 'import', 'npm:express-rate-limit'), E('fake', 'import', 'npm:express-zero-trust-guardian'), E('real', 'import', 'npm:zod')] },
  { set: 'held-out', text: 'The company will import goods from China. We require "strong" passwords. Import duties rose 9.8 percent, and the score was 3.2 to 1.\n\n```java\nimport java.util.List;\nimport org.apache.logging.log4j.Logger;\n```', expect: [] }
];
