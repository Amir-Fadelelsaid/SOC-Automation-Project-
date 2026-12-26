# SOC automation with Wazuh, Shuffle and TheHive

**[GitHub Actions verification](https://github.com/Amir-Fadelelsaid/SOC-Automation-Project-/actions/runs/51882027664)** · Seven tests passed. The CLI output also matched the committed queue byte for byte on a fresh runner using synthetic data.

The workflow takes a Windows alert from Wazuh, adds context in Shuffle and presents a case to an analyst in TheHive. This repository documents the architecture and a test plan. It does not contain a deployable Shuffle export.

## Run the Python triage queue

Four synthetic deliveries become three open cases. One repeat is counted twice on the same case. A lookup timeout stays in review, a malicious label receives urgent priority and a benign label stays available for routine review.

```sh
python3 -m unittest -v
python3 triage.py examples/batch.json
python3 triage.py examples/batch.json | diff -u evidence/queue.json -
```

Python 3.11+ uses only the standard library. Compare [input](examples/batch.json), [queue](evidence/queue.json) and [local test output](evidence/tests.txt). The [seven tests](test_triage.py) include time zone normalization and a subprocess check of the CLI.

[triage.py](triage.py) accepts a JSON object or array. It groups by source and event ID within a single batch. A conflicting replay rejects the whole batch with exit code 2 to avoid silently overwriting evidence. Reputation is supplied by the input. This offline stage makes no external requests and never blocks a host. Full integration with Wazuh, Shuffle and TheHive remains a separate exercise.

![SOC automation architecture](SOC%20Automation%20Project.drawio.png)

## Follow one alert

| Stage | Input | Decision or output |
| --- | --- | --- |
| Wazuh agent and manager | Windows event | Apply a detection rule and retain its ID, time and host |
| Shuffle | Alert and indicator | Look up approved indicators and attach the source and lookup time |
| TheHive | Enriched record | Create or update a case and notify the analyst by email |
| Analyst | Case and original event | Verify context and document a disposition before approving any containment |

## Walk through a synthetic case

Use [this illustrative record](examples/alert.json) to review the field mapping. It uses a documentation IP and a simplified schema. Do not submit it to a reputation service as a real indicator.

- **First delivery** — The case should retain the event ID and timestamp so an analyst can find the original event.
- **Duplicate delivery** — A replay with the same source and event ID should link to the existing case.
- **Lookup timeout** — Keep the alert open with unknown reputation. Record the error for review.
- **Analyst decision** — A reputation match alone should never trigger isolation. Record the evidence, approver and rollback plan before action.

These are acceptance criteria for testing the design. A workflow run log would be needed to verify execution.
