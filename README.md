# Did the AI make that up?

A reinforcement learning project about AI hallucinations in security.

AI chatbots can "hallucinate": state false things confidently. In security that is risky. A made-up package name is the clearest case. An attacker can register the invented name with harmful code inside and wait for people to install it. This is called **slopsquatting**.

It is a full-stack app: web pages, a Python server with a JSON API, and a SQLite database. There are three parts:

1. **Learning agent**: learns by trial and error which AI claims are worth checking when there isn't time to check them all.
2. **Checker**: paste in AI-written text and it looks up every CVE ID and package name it finds. It uses fixed rules and no learning.
3. **Saved checks and stats**: keeps your results in a database, so you can search them, rate them and see totals.

It is written entirely in Python and uses only the standard library, so there is nothing to `pip install`.

## How to run it

```bash
python3 app.py
```

This opens the pages in your browser. Press Control+C in the terminal to stop. You need Python 3.8 or newer. The checker also needs `curl`, which macOS and Windows 10 or later already include, and an internet connection.

## Part 1: the learning agent

Press **Train the agent**. It takes about 10 seconds and works offline. The code is in `agent.py`.

In each round the agent gets 10 claims but only 3 lookups. A claim is either "this npm package exists" or "this CVE has this score".

| RL part | Here |
|---|---|
| State | One simple clue about the claim, lookups left, claims left |
| Actions | Trust, flag as fake, or look up |
| Reward | +1 for a right call, +0.75 for a lookup, −2 for flagging a real claim, −5 for trusting a fake |
| Method | Tabular Q-learning, 200,000 practice rounds |

The clue is the number of words in a package name, or a CVE's flaw type and claimed score. The agent never sees the answer while deciding.

### Data

- **Real claims**: 1,537 package names from npm's search and 2,500 CVE scores from NVD.
- **Fake claims**: made by a script. Fake package names join words from different real names, and each was checked to be missing from npm (780 kept, 60 thrown out because they turned out to be real). Fake scores are swapped in from another CVE.
- Training and test claims never overlap. The test CVEs were published in a later month (May 2025) than any training CVE.

### Results on test claims

Average of 10 trained agents over 10,000 rounds, with 30% of claims fake. The highest possible score is 10.

| Strategy | Points per round | Fakes trusted | Real ones flagged |
|---|---|---|---|
| Plan calculated from the training odds | −0.02 | 36% | 13% |
| **Q-learning agent** | **−0.24** | **31%** | **19%** |
| Look up the first 3, then guess from clues | −0.93 | 36% | 17% |
| Look up the first 3, trust the rest | −3.33 | 70% | 0% |
| Random choices | −5.28 | 38% | 37% |
| Trust everything (same as before training) | −8.02 | 100% | 0% |

What this shows:

- The agent learned a real strategy. It beats every simple one here and gets close to a plan that was told the odds in advance.
- It is **not a reliable detector**. It still trusts about a third of the fakes, because the clues are weak.
- It depends on how common fakes are. With only 10% fakes, "look up the first 3, trust the rest" wins (5.03 against 2.64), because the agent was trained to be more suspicious.
- The fakes come from a script, not a chatbot. Results on real AI mistakes are unknown.

An earlier version trained on one month of CVEs did worse on new data, so training now uses four months and a new test month.

To repeat the test, run `python3 train.py`. To collect fresh data, run `python3 collect_data.py`, which takes about a minute.

## Part 2: the checker

### What it checks

| In the text | Checked against |
|---|---|
| CVE IDs (public IDs for known security flaws) | CVE Program |
| Severity score and rating for a CVE | CVE record, then NVD |
| Product and type of flaw named for a CVE | CVE record |
| Packages in `pip install`, `npm install` and similar commands | PyPI, npm |
| Python `import`, JavaScript `import` and `require` | PyPI, npm, plus lists of built-in modules |

Each claim gets one of four results, with a reason and a link:

- **Supported**: the source agrees.
- **Contradicted**: the source says something different.
- **Not found**: the source clearly says there is no such record.
- **Could not check**: the lookup failed, or the source doesn't settle it. A network problem always lands here, never under "not found".

### Privacy and safety

- Your text stays on your computer, including anything saved. Only the CVE IDs and package names found in it are sent out. That includes the names of any private packages in the text.
- The app only accepts connections from your own computer, and refuses requests sent by other websites.
- The pages contain no JavaScript, and the browser is told not to run any.
- Pasted text and answers from the sources are shown as plain text. Nothing in them is run or installed.

### Test results

The test set is made-up text with labeled true and false claims. The labels were set by reading the live records, not from memory. The "held-out" cases were written before the first run, and the checker was not adjusted to fit them.

Results on 22 December 2026:

| Set | True claims supported | False claims caught | False alarms |
|---|---|---|---|
| Held-out | 60 of 61 | 15 of 18 | 0 |
| Used while building | 27 of 27 | 11 of 11 | 0 |

All 3 claims that should come out as "could not check" did. The offline tests also pass: seven kinds of failed lookup, NVD being down on its own, and only IDs and names being sent.

The misses in the held-out set:

- **Product names in tables**: a wrong product (Jira instead of Confluence) was not picked up. The one undecided true claim has the same cause.
- **Wrong type of flaw, twice**: the checker said "could not check" instead of "contradicted", because the record didn't clearly rule the claim out.

The test set is small, and the same author wrote it and the checker. Expect worse results on real chatbot text. While trying messier text I found and fixed one false alarm (it read the version in a `CVSS:3.1/...` code as a score) and one miss (package lists written as "a, b, and c"). There are probably more.

To run the tests, use `python3 tests/test_checker.py`. It can take up to a minute because NVD limits how fast you can ask.

### Limits

- **"Supported" does not mean safe.** A harmful package can exist on PyPI or npm. Check its author, age and source code.
- It only checks what it highlights. It does not check dates, affected or fixed versions, who was attacked, or whether the advice is good.
- Loose wording such as "a critical flaw" is ignored. Only clear ratings such as "critical severity" are checked.
- A score counts as supported if any organization in the CVE record or NVD published it, even if the text credits the wrong one.
- Product and flaw-type checks compare words, so unusual phrasing or a sentence covering several CVEs can confuse them.
- An import that is "not found" may be your own file, or part of a package with a different name.
- It only covers public PyPI and npm packages, not other languages or private registries.

## Part 3: saved checks and the database

```
Browser  <-->  app.py (server)  <-->  database.py (SQLite)
                    |
                    +-->  CVE Program, NVD, PyPI, npm
```

- **Saved checks**: every check is saved unless you untick "Save this check". You can search, open and delete them.
- **Ratings**: on a saved check, mark each result "Right" or "Wrong".
- **Stats**: totals for each result, how often you agreed with the checker, which names were not found most often, and past training runs.

The database has three tables: `checks`, `claims` (each belongs to a check) and `training_runs`. It is one file, `data/history.db`, made the first time you run the app. It stays on your computer: `.gitignore` keeps it off GitHub. The text in it is not encrypted, so untick the box for anything private.

### JSON API

Other programs on your computer can use the app while it is running:

| Request | What it does |
|---|---|
| `POST /api/checks` with `{"text": "..."}` | Check a text, save it, return the result |
| `GET /api/checks?q=word&page=1` | List or search saved checks |
| `GET /api/checks/1` | One saved check with its claims |
| `DELETE /api/checks/1` | Delete a saved check |
| `GET /api/stats` | The totals |

```bash
curl -X POST http://localhost:8000/api/checks -d '{"text": "pip install requests"}'
```

To test the database, server and API, run `python3 tests/test_app.py`. It works offline and doesn't touch your saved checks.

## Files

- `app.py`: the pages, server and API, start here to run it
- `database.py`: saves and reads everything in the database
- `agent.py`: the game, the Q-learning agent and the other strategies
- `train.py`: trains 10 agents and prints the results
- `checker.py`: finds claims and looks them up
- `lists.py`: built-in modules, and import names that differ from package names
- `examples.py`: the example texts
- `collect_data.py`: collects real claims and makes fake ones
- `data/claims.json`: the claims (the fakes are false on purpose)
- `tests/`: tests for the checker (with labeled cases) and for the app

## Data sources and credit

- **NVD**: This product uses the NVD API but is not endorsed or certified by the NVD. ([terms](https://nvd.nist.gov/developers/terms-of-use))
- **CVE Program**: CVE records are used under the [CVE terms of use](https://www.cve.org/Legal/TermsOfUse). CVE is a trademark of The MITRE Corporation. Copies of CVE content must keep MITRE's copyright designation and license.
- **npm**: public package names, read through npm's public API as its [terms](https://docs.npmjs.com/policies/open-source-terms) allow.
- **PyPI**: used only for live lookups of single package names.
- The fake claims were made by `collect_data.py`. They do not come from any of these sources and must not be presented as their data.
