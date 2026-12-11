# The canonical record in Java

`src/eu/riskrouter/record/CanonicalRecord.java` gives a record's canonical form and its digest, byte for byte the
same as the JavaScript and Python recorders and both verifiers (RFC 8785 under the profile at
https://riskrouter.eu/spec#records). It is held to `spec-vectors.json` and to the edges where JSON readers differ by
`tests/canonical-langs.test.mjs`. One file, no dependencies, Java 11 or later. Apache-2.0.

```java
String salt = CanonicalRecord.newSalt();
String digest = CanonicalRecord.digest(salt, recordJson);   // throws RecordException when the record has no canonical form
```

It reads the JSON text itself: a parser that rounds a number or repairs a lone surrogate would give another digest.

It is not a recorder: it keeps no journal and sends nothing. Write the record and its salt to your own storage first,
then send only `{"record_digest": digest, "kind": ...}` to `POST /api/v2/evidence` with your key, and mark the record
recorded only from the log's answer (https://riskrouter.eu/integrate).

```
java CanonicalRecord.java canonical record.json
java CanonicalRecord.java digest <salt_hex> record.json
```
