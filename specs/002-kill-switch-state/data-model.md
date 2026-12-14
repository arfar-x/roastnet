# Data Model: Baseline and Kill-Switch State

## Persisted state (JSON file, `daemon.state_file`)

| Field | Type | Default | Meaning |
|---|---|---|---|
| `version` | integer | 1 | File format version |
| `baseline` | IP address or null | null | User-confirmed baseline exit IP (never a pinned one) |
| `kill_active` | boolean | false | Wanted kill-switch state |

## Runtime state

| Field | Meaning |
|---|---|
| `baseline` | Pinned `expected_ip`, else persisted baseline |
| `baseline_pinned` | True when `expected_ip` is set |
| `kill_active` | Wanted state |
| `observed` | Last valid observed IP, null after a failed check |
| `verification` | `OK`, `UNVERIFIED`, `NO_BASELINE`, `MISMATCH` |
| `last_error` | Text of the last failure, or null |

## Verification transitions (on check result)

| Check result | Baseline | Verification | Side effect |
|---|---|---|---|
| failure | any | UNVERIFIED | observed cleared |
| IP | none | NO_BASELINE | none |
| IP = baseline | set | OK | none |
| IP != baseline | set | MISMATCH | activate if inactive |

## Kill-switch transitions

- inactive -> active: confirmed mismatch, manual activation, adoption of a present kill table, damaged state file at start.
- active -> inactive: only through deactivate (see spec User Story 4).
