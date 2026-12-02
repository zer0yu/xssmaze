# docrender

### docrender-level1

`[POST] /docrender/level1/`

- payload: an XLSX ZIP whose `xl/workbook.xml` has two sheets, one named `&lt;img src=x onerror=&quot;fetch('/beacon/docrender-level1')&quot;&gt;`
- body: multipart form field `file`, filename `workbook.xlsx`
- context: XML parsing decodes the sheet-name entities and conversion concatenates the decoded name raw into the multi-sheet navigation HTML; `<img onerror>` executes when the preview is rendered

### docrender-level2

`[POST] /docrender/level2/`

- payload: `no payload — control`
- body: the same malicious XLSX used for level1
- context: the same parser reads the workbook, but sheet names are HTML-escaped before navigation rendering, so the payload remains visible text and cannot execute
