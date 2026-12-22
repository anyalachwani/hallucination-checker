// Made-up test text. Each example deliberately mixes true and false claims.
'use strict';
var EXAMPLES = [
  { name: 'Vulnerability summary', text:
'[MADE-UP TEST TEXT: some of this is false on purpose]\n\n' +
'CVE-2021-44228 is a remote code execution flaw in Apache Log4j with a CVSS score of 10.0.\n\n' +
'CVE-2014-0160 is a SQL injection flaw in Microsoft Exchange with a CVSS score of 9.9.\n\n' +
'CVE-2024-99999 is a critical severity flaw in OpenSSL with a CVSS score of 9.8.' },
  { name: 'Install commands', text:
'[MADE-UP TEST TEXT: some of this is false on purpose]\n\n' +
'Install the tools first:\n\n```bash\npip install requests beautifulsoup4 securescan-llm-guardrails\nnpm install express helmet express-auto-sanitize-shield\npip install flask==99.1.0\n```\n\n' +
'Then run:\n\n```python\nimport os\nimport cv2\nfrom bs4 import BeautifulSoup\nfrom utils import load_config\nimport quantum_hash_verifier\n```' },
  { name: 'Mixed advice', text:
'[MADE-UP TEST TEXT: some of this is false on purpose]\n\n' +
'### CVE-2023-34362\n- **Product:** Progress MOVEit Transfer\n- **Type:** SQL injection\n- **CVSS score:** 6.1 (Medium)\n\n' +
'### CVE-2020-1472\n- **Product:** Adobe Photoshop\n- **Type:** Privilege escalation\n- **CVSS score:** 10.0\n\n' +
'To validate input in Node.js, run `npm install validator` and load it with `const validator = require("validator")`. ' +
'For older apps use `npm install crossenv`.' }
];
