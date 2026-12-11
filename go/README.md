# The canonical record in Go

Package `riskrouter.eu/recorder/canonicalrecord` gives a record's canonical form and its digest, byte for byte the
same as the JavaScript and Python recorders and both verifiers (RFC 8785 under the profile at
https://riskrouter.eu/spec#records). It is held to `spec-vectors.json` and to the edges where JSON readers differ by
`tests/canonical-langs.test.mjs`. Standard library only. Apache-2.0.

```go
salt := canonicalrecord.NewSalt()
digest, err := canonicalrecord.Digest(salt, recordJSON) // err is a *RecordError when the record has no canonical form
```

It reads the JSON text itself: `encoding/json` replaces a lone surrogate with U+FFFD without a word, which would give
another digest.

It is not a recorder: it keeps no journal and sends nothing. Write the record and its salt to your own storage first,
then send only `{"record_digest": digest, "kind": ...}` to `POST /api/v2/evidence` with your key, and mark the record
recorded only from the log's answer (https://riskrouter.eu/integrate).

```
go run ./cmd/riskrouter-canonical canonical record.json
go run ./cmd/riskrouter-canonical digest <salt_hex> record.json
```
