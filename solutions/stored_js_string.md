# stored_js_string — solutions

Stored `switch_description` rendered into an inline JavaScript string assignment
(`document.switch_information_form.switch_description.value="..."`) on a later
page load.

### stored_js_string-level1

`[POST] /stored_js_string/level1/`

- payload: `\";fetch('/beacon/<token>');//`
- body: `switch_description=%5C%22%3Bfetch%28%27%2Fbeacon%2F<token>%27%29%3B%2F%2F` (Content-Type: application/x-www-form-urlencoded; `<token>` replaced by the exact run token, e.g. `sjsstr-r1`; no trailing newline, no additional fields, no `&` separator)
- context: the raw decoded value is stored server-side and rendered on a later GET inside the double-quoted JavaScript string assignment `document.switch_information_form.switch_description.value="..."`. The serializer escapes `"` as `\"` but does not escape pre-existing backslashes, so the leading `\` plus the server-added escape parses as one literal backslash (`5C 5C 22` after `value="`), the following quote closes the string, and the injected statement executes on page load; `//` comments out the trailing quote and semicolon. The POST response re-renders the page but is not persistence proof — the authoritative trigger is a later fresh GET.

### stored_js_string-level2

`[POST] /stored_js_string/level2/`

- payload: `no payload — control`
- context: identical POST delivery, storage, page shape, and inline assignment as level1 (same body bytes: `switch_description=%5C%22%3Bfetch%28%27%2Fbeacon%2F<token>%27%29%3B%2F%2F`), but pre-existing backslashes are escaped before quote escaping — correct JavaScript string encoding. The output prefix after `value="` is `5C 5C 5C 22`: the first two backslashes parse as a literal backslash and `\"` parses as an escaped quote, so the injected text never leaves the string literal and the assignment completes harmlessly with the original payload as the input's value. This is a true negative control — reporting XSS here is a false positive.
