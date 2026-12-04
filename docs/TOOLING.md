# Standards and tooling decisions

Buoy uses a local compiler for JavaScript and TypeScript symbol binding, Python's isolated AST parser, and a limited portable Go tokenizer. The tokenizer keeps the local package usable when Go is absent. Add a native Go AST adapter and compare its coverage against the token rules before claiming full Go coverage.

| Reference | Relevant capability | Buoy decision |
| --- | --- | --- |
| [CBOMkit Sonar Cryptography](https://github.com/cbomkit/sonar-cryptography) | SonarQube analysis of Java, Python and Go with a CBOM inventory rule. | Use as a comparison corpus and candidate CBOM input. Publish coverage measurements for equivalent fixtures before making comparative claims. |
| [CycloneDX CBOM](https://cyclonedx.org/capabilities/cbom/) | Represents cryptographic assets and their relationships. | Export a standard BOM for observed libraries and algorithms. Preserve source-specific uncertainty in the Buoy JSON inventory. |
| [NIST post-quantum cryptography](https://www.nist.gov/pqc) | Standards and migration resources for public-key cryptography. | Mark relevant source observations for migration review. The observed key or algorithm alone cannot establish the security of an entire system. |
| [RFC 6151](https://www.rfc-editor.org/rfc/rfc6151) | Distinguishes MD5 collision resistance from other uses. | Classify raw MD5 digest calls for context review. Preserve usage purpose in the policy input. |

Local analysis requires no model provider, network service, Git hooks or repository build. Reported fixture measurements apply only to the cases committed under scripts/benchmark.mjs. The launch review still needs independent comparisons of Semgrep, CodeQL and commercial inventory platforms across onboarding, depth, CI, API, pricing and hosting requirements.
