# ADR-0004 · Capability selection

**Accepted.** An update must leave existing installations in control of their
behavior. Optional capabilities start disabled. For future changes apply this
decision to every requested capability before any action.

| Available implementation | Enabled | Selected | Outcome |
| --- | --- | --- | --- |
| Any | Any | No | No action |
| No or unknown | Any | Yes | Reject |
| Yes | No or absent | Yes | Reject |
| Yes | Yes | Yes | Eligible after prerequisite and safety checks |

Implicitly activating dependencies could change systems outside the operator's
intent. Report missing prerequisites and reject the request as a whole. Keep
read-only validation, preflight and verification independently callable.
Reserve additional acknowledgement for disruptive actions. Support never
obliges an installation to enable a feature.

The `baseline` selection expands to the explicitly enabled host capabilities
in the reviewed role order. Application and backup operations still require
individual selection. The baseline does not implicitly opt into disabled
capabilities or approve disruptive one-time migrations.
