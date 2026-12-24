# Dry test reports

Each test feeds log lines to the detector and checks what it says. Nothing was attacked to produce these results.

**11 of 11 tests passed** on 2026-12-22.

| Test | What it proves | Result | Checks passed |
|---|---|---|---|
| [T01](T01.md) | Normal logins stay quiet | PASS | 2 of 2 |
| [T02](T02.md) | Honest mistakes stay quiet | PASS | 3 of 3 |
| [T03](T03.md) | A burst from one address raises a High alert | PASS | 4 of 4 |
| [T04](T04.md) | Trying many usernames raises an alert | PASS | 3 of 3 |
| [T05](T05.md) | A login after many failures raises a Critical alert | PASS | 5 of 5 |
| [T06](T06.md) | Repeated lines are counted in full | PASS | 3 of 3 |
| [T07](T07.md) | A misleading username cannot frame another address | PASS | 3 of 3 |
| [T08](T08.md) | New Year does not break the timeline | PASS | 4 of 4 |
| [T09](T09.md) | The evidence is intact and the totals are right | PASS | 8 of 8 |
| [T10](T10.md) | Choosing the limit: how many failures before blocking? | PASS | 4 of 4 |
| [T11](T11.md) | The same tool is recognised behind different addresses | PASS | 6 of 6 |

Run them again with `python3 tests/run_tests.py`. T09, T10 and T11 need the full log, which is linked in the [chain of custody](../../evidence/CHAIN_OF_CUSTODY.md).
