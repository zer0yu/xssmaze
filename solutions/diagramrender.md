# diagramrender

### diagramrender-level1

`[GET] /diagramrender/level1/`

- payload: ``Alice<img src="x" onerror="fetch(`/beacon/diagramrender-level1`)">$$\\text{Alice}$$``
- query parameter: `label`
- context: real vendored Mermaid 11.9.0 parses the label as sequence-diagram text; KaTeX delimiters invoke the hidden dimension-measurement helper, which assigns the unsanitized label to `innerHTML`. The backtick form is required because quote-bearing event attributes are mangled by the diagram parser before the sink.

### diagramrender-level2

`[GET] /diagramrender/level2/`

- payload: `no payload — control`
- query parameter: `label` may contain the same markup as level1
- context: real vendored Mermaid 11.10.0 applies the upstream fix for GHSA-7rqq-prvp-x9jh; the same hidden measurement workflow no longer executes the injected event attribute
