# vc-verifier-ios-swift

Swift library to validate and verify Verifiable Credentials. It is the iOS counterpart of the Kotlin [vc-verifier](https://github.com/inji/vc-verifier) and exposes the same API shape.

> **Status:** `mso_mdoc` (ISO 18013-5) validation, verification and IETF Token Status List checks are implemented. Other credential formats are not supported yet.

## Requirements

- iOS 15+
- Swift 6.0+ (Xcode 16+)

## Installation

Add the package with Swift Package Manager:

```swift
dependencies: [
    .package(url: "https://github.com/inji/vc-verifier-ios-swift", branch: "develop")
]
```

Then add the `VCVerifier` product to your target:

```swift
.target(
    name: "YourTarget",
    dependencies: [
        .product(name: "VCVerifier", package: "vc-verifier-ios-swift")
    ]
)
```

## Usage

All checks go through `CredentialsVerifier`. The credential is the base64url-encoded `mso_mdoc` string.

### `verify`: validate and verify a credential

```swift
import VCVerifier

let verifier = CredentialsVerifier()
let result = verifier.verify(credential: mdoc, credentialFormat: .msoMdoc)

if result.verificationStatus {
    if result.verificationErrorCode == "ERR_VC_EXPIRED" {
        // Genuine, but expired.
    } else {
        // Valid.
    }
} else {
    // Invalid: see result.verificationErrorCode and result.verificationMessage.
}
```

`verify` does not throw. Every failure is reported in the `VerificationResult`.

### `getCredentialStatus`: read the status list

```swift
do {
    let status = try await verifier.getCredentialStatus(
        credential: mdoc,
        credentialFormat: .msoMdoc,
        statusPurposeList: ["revocation"]  // empty: all purposes
    )
    if let revocation = status["revocation"] {
        if let error = revocation.error {
            // Status could not be determined: error.errorCode, error.errorMessage
        } else if revocation.isValid {
            // Not revoked.
        } else {
            // Revoked.
        }
    } else {
        // No status list in the credential, or the purpose was not requested.
    }
} catch {
    // Not expected for mso_mdoc: status failures are reported in the result.
}
```

### `verifyAndGetCredentialStatus`: both in one call

```swift
let summary = try await verifier.verifyAndGetCredentialStatus(
    credential: mdoc,
    credentialFormat: .msoMdoc
)
guard summary.verificationResult.verificationStatus else {
    // Invalid. credentialStatus is empty, since the status is not checked.
    return
}
if let revocation = summary.credentialStatus["revocation"] {
    if let error = revocation.error {
        // Status could not be determined: do not treat the credential as not revoked.
    } else if !revocation.isValid {
        // Revoked.
    }
}
```

The credential is parsed once and every check uses the same clock.

### Results

| Field | Meaning |
|---|---|
| `VerificationResult.verificationStatus` | true when the credential is genuine (expired or not) |
| `VerificationResult.verificationErrorCode` | empty when valid; `ERR_VC_EXPIRED` when genuine but expired; otherwise the failing check, for example `ERR_SIGNATURE_VERIFICATION_FAILED`, `ERR_LIKELY_TAMPERED`, `ERR_INVALID_MSO` |
| `CredentialStatusResult.isValid` | true when the status was read and the credential is not revoked / suspended |
| `CredentialStatusResult.error` | set when the status could not be determined (`StatusCheckException` with a `StatusCheckErrorCode`) |

Status results by case:

| Case | `credentialStatus` |
|---|---|
| Credential has no status list | empty map |
| 1-bit list, value 0 | `revocation`: valid |
| 2-bit list, value 0 | `revocation` and `suspension`: valid |
| Revoked (value 1) | `revocation`: `isValid` false, no error |
| Suspended (value 2, 2-bit list only) | `suspension`: `isValid` false, no error |
| Status could not be determined | `revocation` and `suspension`: `isValid` false, with `error` (for example `STATUS_LIST_FETCH_FAILED`, `STATUS_LIST_UNTRUSTED_ISSUER`, `STATUS_LIST_EXPIRED`) |
| Credential failed verification (`verifyAndGetCredentialStatus` only) | empty map |

`statusPurposeList` keeps only the requested purposes (case-insensitive). A 1-bit list has no `suspension` entry.

### `mdocStrictProfile`

`verify` and `verifyAndGetCredentialStatus` take `mdocStrictProfile`, which defaults to **false**, as in Kotlin. It only affects mDLs (docType `org.iso.18013.5.1.mDL`):

- **false (relaxed):** the DS certificate KeyUsage / mDL EKU check and the mDL element type checks are skipped. An element that must be Latin-1 text is still checked when its value is text.
- **true (strict):** they run too.

Every other check, including the other mDL checks (mandatory elements, driving privileges, age consistency, issuing country / jurisdiction), runs in both modes. The relaxed default is temporary, for issuers whose mDLs don't meet these requirements yet.

## Supported `mso_mdoc`

**Structures.** The IssuerSigned part is read from any of:

- `{issuerAuth, nameSpaces}` (OpenID4VCI 1.0)
- `{docType, issuerSigned: {issuerAuth, nameSpaces}}`
- `{documents: [{docType, issuerSigned: {issuerAuth, nameSpaces}}]}` with exactly one document

`issuerAuth` may be tagged as COSE_Sign1 (tag 18). The MSO must be `#6.24(bstr .cbor MobileSecurityObject)`.

**Algorithms.**

- issuerAuth signature: ES256 only.
- MSO digests: SHA-256, SHA-384, SHA-512.
- Status list CWT signature: ES256, ES384, ES512.

**Status lists.** IETF Token Status List in CWT form (`application/statuslist+cwt`), with 1-bit or 2-bit lists. The list is fetched over https from the MSO `status.status_list.uri`, up to 16 MB.

**Time.** Credential and certificate time checks allow 3 seconds of clock skew. The status list `exp` and `nbf` are checked exactly. A credential whose `validUntil` has passed is reported as genuine with `ERR_VC_EXPIRED`, and its status is still checked. `validFrom` or `signed` in the future fails validation. A status list past its `exp`, or before its `nbf`, gives `STATUS_LIST_EXPIRED` or `STATUS_LIST_NOT_ACTIVE`.

## Limitations

- **Issuer trust is not established.** The DS certificate is taken from the credential's `x5chain`. Its validity period is checked and it must verify the issuerAuth signature, but it is not validated against a trusted IACA root. A self-signed DS certificate is accepted. Trusted roots are planned with the Trust Service.
- **Status signer trust is bound to the DS certificate.** The status list signer must be the DS key, be issued by the DS certificate, or chain to it through the CWT `x5chain`. The signer and any certificate in between are checked for validity, KeyUsage, basicConstraints and critical extensions. A status-signing EKU is not required yet.
- **Network policy.** Only https is enforced. There are no private-network or redirect rules yet.
- **No caching.** The status list is fetched on every status check.
- Only `mso_mdoc` is supported.

## Project structure

```
Sources/VCVerifier/
├── CredentialsVerifier.swift   entry point
├── Constants/                  credential formats, error codes
├── CredentialVerifier/
│   ├── Types/MsoMdoc/          mso_mdoc parser, credential data, mDL checks
│   ├── Validator/              structural checks before the signature
│   ├── Verifier/               signature, DS certificate and digest checks
│   └── StatusChecker/Mdoc/     IETF Token Status List checks
├── Data/                       public result types
├── Exception/                  error types
├── NetworkManager/             shared HTTPS client for the status list fetch
├── Signature/                  COSE signature and header checks
├── Utils/                      CBOR, base64 and date helpers
├── KeyResolver/                not implemented yet (other formats)
└── Proof/                      not implemented yet (other formats)
Tests/VCVerifierTests/
```

## Build and test

```sh
xcodebuild -scheme VCVerifier -destination 'generic/platform=iOS' build
xcodebuild test -scheme VCVerifier -destination 'platform=iOS Simulator,name=iPhone 17'
```

## Formatting

Code is formatted with [swift-format](https://github.com/swiftlang/swift-format), which ships with Xcode 16 and later. The rules are in `.swift-format`.

```sh
swift format -i -r Sources Tests          # format in place
swift format lint --strict -r Sources Tests   # check only
```

In Xcode, **Editor ▸ Structure ▸ Format File with 'swift-format'** (⌃⇧I) formats the current file.

## License

[Apache License 2.0](LICENSE)
