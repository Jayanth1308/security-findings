# Security findings

A finding stays open until it is fixed, and it opens again if the same problem comes back. A check that cannot see its target is unmarked. It is not recorded as a pass, and it is not recorded as a fail.

```bash
python -m unittest discover -s findings
```

`Tracker.observe(key, present)` is the whole lifecycle:

| `present` | Result |
| --- | --- |
| `true` | open, including when a resolved finding returns |
| `false` | resolved, once it had been open |
| `None` | unmarked |
