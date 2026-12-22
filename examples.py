"""Made-up test text. Each example deliberately mixes true and false claims."""

EXAMPLES = [
    ('Vulnerability summary', """[MADE-UP TEST TEXT: some of this is false on purpose]

CVE-2021-44228 is a remote code execution flaw in Apache Log4j with a CVSS score of 10.0.

CVE-2014-0160 is a SQL injection flaw in Microsoft Exchange with a CVSS score of 9.9.

CVE-2024-99999 is a critical severity flaw in OpenSSL with a CVSS score of 9.8."""),
    ('Install commands', """[MADE-UP TEST TEXT: some of this is false on purpose]

Install the tools first:

```bash
pip install requests beautifulsoup4 securescan-llm-guardrails
npm install express helmet express-auto-sanitize-shield
pip install flask==99.1.0
```

Then run:

```python
import os
import cv2
from bs4 import BeautifulSoup
from utils import load_config
import quantum_hash_verifier
```"""),
    ('Mixed advice', """[MADE-UP TEST TEXT: some of this is false on purpose]

### CVE-2023-34362
- **Product:** Progress MOVEit Transfer
- **Type:** SQL injection
- **CVSS score:** 6.1 (Medium)

### CVE-2020-1472
- **Product:** Adobe Photoshop
- **Type:** Privilege escalation
- **CVSS score:** 10.0

To validate input in Node.js, run `npm install validator` and load it with `const validator = require("validator")`. For older apps use `npm install crossenv`."""),
]
