# VEX: which findings actually apply

[← back to README](../README.md)  ·  [docs index](README.md)

A scan says your product contains a vulnerable library. VEX is the machine-readable way to say whether that makes you exploitable.

---

A scan says "your product contains log4j 2.14.1, which has Log4Shell." That is
not the same as "your product is exploitable." **VEX** (Vulnerability
Exploitability eXchange) is the machine-readable way to state the difference —
for answering a supplier's questionnaire, or telling your own customers.

```bash
python coldlight.py vex init bom.json --out triage.json \
    --product-name vendor-appliance --product-version 4.2.1 \
    --product-purl pkg:oci/vendor-appliance@4.2.1 --config campaign.toml
# ... record your decisions in triage.json ...
python coldlight.py vex validate triage.json
python coldlight.py vex emit triage.json --format openvex --out vex.json
```

**It is deliberately two-step, because VEX assertions are human judgements.**
No scanner can know whether vulnerable code is reachable in your build, or
whether a mitigating control already covers it. So `init` produces a triage
file with every finding `under_investigation` — an honest, conformant starting
state — sorted **KEV first** so the actively-exploited ones get triaged first.
`--from-json report.json` reuses a saved scan instead of re-querying OSV.

Then you record decisions, one of four statuses:

| Status | Requires | Means |
|--------|----------|-------|
| `under_investigation` | — | Triage in progress (the default) |
| `not_affected` | a **justification** or impact statement | Present but not exploitable here |
| `affected` | an **action_statement** | Exploitable; here's what to do |
| `fixed` | fix versions | Already remediated |

`not_affected` takes one of the five standard VEX justifications:
`component_not_present`, `vulnerable_code_not_present`,
`vulnerable_code_not_in_execute_path`,
`vulnerable_code_cannot_be_controlled_by_adversary`,
`inline_mitigations_already_exist`.

**The emitters refuse to produce non-conformant VEX.** A bare `not_affected`
with no justification, or `affected` with no action statement, is an error
naming the statement — consumers reject such documents, and a VEX nobody can
consume is worse than no VEX at all.

## Three formats, one decision

`--format openvex | cyclonedx | csaf`. OpenVEX and CSAF share the VEX core
vocabulary; CycloneDX has its own. ColdLight keeps one canonical model and maps
outward, so a decision recorded once comes out correct everywhere:

| Your decision | OpenVEX | CycloneDX | CSAF 2.0 |
|---|---|---|---|
| `not_affected` + `vulnerable_code_not_in_execute_path` | same, verbatim | `state: not_affected`, `justification: code_not_reachable` | `known_not_affected` + `flags[].label` |
| `affected` | `status: affected` + action statement | `state: exploitable`, `response: [update]` | `known_affected` + `remediations[]` |
| `fixed` | `status: fixed` | `state: resolved` | `fixed` |

Details that matter for real consumers: CycloneDX output includes the
referenced components with matching `bom-ref`s, so no `affects[].ref`
dangles; CSAF models each component via a `default_component_of`
relationship and points statements at the **relationship** product id, which
is the correct granularity for "this library as shipped inside this product."

