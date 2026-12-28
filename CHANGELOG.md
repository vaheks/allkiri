# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Fixed

- An answer from a service with a header named only with a number, such as `123`,
  is read like any other. It ended in a `TypeError`.

## [1.1.0] - 2026-12-28

A security release. A container could be built that allkiri reports as valid
while other software shows a different file in it
([GHSA-2g79-v36f-rq24](https://github.com/vaheks/allkiri/security/advisories/GHSA-2g79-v36f-rq24)).
It also makes containers whose file names have letters such as õäöü acceptable to
SiVa again. Upgrade from `1.0.0`, which needs no change.

`FindingCodes` and `StructuralFinding` gain `FILE_NAME_NOT_MARKED_UTF8`, which is
why this is a minor release. Nothing is removed or renamed.

### Security

- A container that shows another file in other software is refused, as
  `NOT_A_CONTAINER`. allkiri read what the central directory of the ZIP lists and
  did not look for anything it leaves out. An entry in no list, or behind the end
  of a compressed stream, went unmentioned, and a reader that streams the archive,
  such as Java's `ZipInputStream`, returned it. An extra field could also give a
  stray entry the name of the signed file, and `unzip` extracted that one instead.
  allkiri said `TOTAL-PASSED` each time: the signature was genuine, and so was the
  file allkiri read. Making such a container takes one somebody has signed, and no
  key. An application is exposed if it shows allkiri's verdict beside files it
  takes from the container with something else, or passes the container on.
  Affects every release up to and including 1.0.0.

  Every byte of the archive must now belong to an entry, and an entry that readers
  could take differently is refused. `docs/validation.md` lists the cases. They
  are those SiVa refuses since 3.11.3, and every container of digidoc4j and
  libdigidocpp in the test fixtures still reads.

- A container with tens of thousands of entries no longer ties up the process
  that reads it. Each entry added up the sizes of all those before it, so 32,000
  empty ones, a container of 2.8 MB, took 17 seconds. They take under a second.
  No signature was needed. Affects 0.6.0-alpha.1 up to and including 1.0.0.

- A container with a file named only with a number, such as `2026`, gets a report.
  Reading it ended in a `TypeError`, which an application has no reason to catch,
  so an upload could break the request that validated it. allkiri also signed such
  a file and then could not read its own container. `2026.pdf` was never affected.
  Affects every release up to and including 1.0.0.

### Fixed

- A file name with letters beyond ASCII is marked as UTF-8 in the ZIP. Without the
  mark SiVa 3.11.3 answers HTTP 400 instead of a report, and the next version of
  libdigidocpp, which DigiDoc4 uses, refuses the container too. A container written
  by an earlier release stays valid here, with the new warning
  `FILE_NAME_NOT_MARKED_UTF8`. Reading it and writing it again with this release
  repairs it, and the signatures stay valid; `docs/validation.md` shows how.

### Documentation

- Validation never fetches an address named in a certificate or a signature, so
  there is no setting to limit it as there is in digidoc4j and SiVa (#89).

## [1.0.0] - 2026-12-25

The first stable release. From here semantic versioning covers the API written
down in `tests/fixtures/public-api.txt` and the JSON an application stores: a 1.x
release reads what an earlier one wrote.

What stood between the candidates and this release was manual, and is recorded in
`docs/manual-testing.md`. Mobile-ID, Smart-ID and an IDEMIA ID card have each
signed in production, and allkiri, SiVa production and DigiDoc4 accept the
signatures.

**Not tried yet:** a Thales ID card, issued since November 2025, and the ID card
and Mobile-ID in Safari. Nothing is known to be wrong with them.

Upgrade from `1.0.0-rc.4`, which needs no change; `@RC` can leave the version
constraint. Coming from an alpha, read `1.0.0-rc.1` below for what moved.

### Added

- The demo's pages name the version that is running, in the heading and the
  title, so that whoever updates a deployed copy can see whether it took.

### Fixed

- A Smart-ID configuration at the level `QSCD` can sign people in. Smart-ID
  takes that level for a signature and refuses it for a sign-in, so an
  application that used one configuration for both had every sign-in answered
  with "QSCD certificate level not supported for authentication". Sign-ins now
  ask for `QUALIFIED` there, which is what the service reports for either level.
  Until you upgrade, leave the level at its default for signing in and raise it
  for signing only: `$configuration->withCertificateLevel(CertificateLevel::Qscd)`.

## [1.0.0-rc.4] - 2026-12-25

The fourth release candidate, for one fix found while trying out `1.0.0-rc.3`:
sound signatures with a certain kind of older RSA timestamp were not accepted.
They validate now. Nothing in the API changes; upgrade from `1.0.0-rc.3`.

### Fixed

- A timestamp that names its signature algorithm `rsaEncryption` is read. That
  name leaves the digest to the field beside it, and RFC 3370 requires CMS
  implementations to accept it, but allkiri refused it as unsupported. Such a
  signature was INDETERMINATE with `TIMESTAMP_INVALID` where SiVa says
  TOTAL-PASSED. SK's demo timestamps of 2016 and 2018 are written this way, so
  containers of those years may validate now that did not before. SHA-1 is still
  refused.

## [1.0.0-rc.3] - 2026-12-25

The third release candidate, for one security fix: a container with an
oversized RSA key could hold a process for many seconds, because allkiri
accepted a phpseclib that puts no limit on it. Nothing in the API changes;
upgrade from `1.0.0-rc.2`.

It needs PHP 8.3. On PHP 8.2 Composer stays on `1.0.0-rc.2`, where
`composer update phpseclib/phpseclib` brings the same fix.

### Security

- Validating a container can no longer be slowed by an oversized RSA key.
  phpseclib before 3.0.60 put no limit on a public key's size
  ([GHSA-xhwq-rw23-wrqv](https://github.com/phpseclib/phpseclib/security/advisories/GHSA-xhwq-rw23-wrqv)),
  and a container brings its own certificate: one of 15 KB with a 16384-bit key
  held a process for 13 seconds, once per signature. Any application that
  validates containers it receives was exposed. `phpseclib/phpseclib` now
  requires `^3.0.60`, which refuses such a key. Affects every release up to and
  including 1.0.0-rc.2 when installed with an older phpseclib; there,
  `composer update phpseclib/phpseclib` closes it without a new allkiri.
- `guzzlehttp/psr7` requires `^2.13.4`, because older releases can misread the
  host of a crafted address
  ([GHSA-jwvc-hj95-82hh](https://github.com/guzzle/psr7/security/advisories/GHSA-jwvc-hj95-82hh)).
  allkiri itself gives it only the site's own configured origin.

### Changed

- allkiri requires PHP 8.3 or newer. PHP 8.2 reaches end of life on
  2026-12-31 and gets no security fixes from php.net after that. CI runs
  PHP 8.3 to 8.6, and the lowest-dependencies and nightly integration jobs run
  on 8.3.
- The newer `phpseclib/phpseclib` also limits the PBKDF iteration count of an
  encrypted key, with which a crafted key could tie up the CPU
  (GHSA-w3p9-g4p2-h3rr, fixed in 3.0.58). In allkiri this is reachable only
  through `PrivateKey::fromPem()` with a password, which reads the
  integrator's own key.
- The demo and `docs/browser.md` use web-eid.js 2.2.0, which accepts an answer
  only from the page's own window and origin. The error codes are the same. If
  your page serves its own copy, replace it and its `integrity` hash together.

### Fixed

- `SmartIdPoller` and `MobileIdPoller` no longer abandon a session after a
  single status request that could not reach the service, such as a connect
  or DNS timeout. A person who had already approved on their phone lost the
  signing to it. Such a request is now asked again, up to three failures in a
  row, within the session timeout. The third failure in a row is thrown as
  before, with `REASON_TRANSPORT`. So is a session timeout that runs out right
  after a failed request, which used to look like the person not answering.
  Errors the service answers with, such as HTTP 401 or 5xx, are still thrown
  at once.
- A Cloudflare block page in front of SiVa is reported as `SIVA_CHALLENGED`,
  without its HTML. It used to arrive as `SIVA_HTTP_STATUS` with the first 500
  characters of the page in the message, because unlike a challenge page it
  carries no `cf-mitigated` header. It is recognised as an HTTP 403 in HTML
  with Cloudflare's `Server` header; SiVa's own refusals are JSON and keep
  `SIVA_HTTP_STATUS`.

## [1.0.0-rc.2] - 2026-10-02

The second release candidate, for one fix the manual checklist found:
signatures made by DigiDoc4 were reported invalid, because libdigidocpp signs
with C14N 1.1. They validate now. Nothing in the API changes; upgrade from
`1.0.0-rc.1`.

### Fixed

- Signatures made by DigiDoc4 validate. libdigidocpp, the library inside
  DigiDoc4, signs with C14N 1.1, which allkiri did not read, so every signature
  DigiDoc4 4.11 makes was reported TOTAL-FAILED with `UNSUPPORTED_CANONICALIZATION`
  and `SIGNED_PROPERTIES_DIGEST_MISMATCH`. C14N 1.1 is now read as inclusive
  C14N 1.0, which gives the same bytes wherever no element above carries
  `xml:id` or `xml:base`, and is still refused where one does. Two DigiDoc4
  4.11 containers validate TOTAL-PASSED against production trust, and two of
  libdigidocpp's own test containers are now fixtures.

## [1.0.0-rc.1] - 2026-10-02

The first release candidate. The API is the one 1.0 will have: from here,
nothing in `tests/fixtures/public-api.txt` changes except to fix what is wrong,
and no stored format changes, so what an application writes against it keeps
working on 1.0.0. What separates it from 1.0.0 is manual: the rest of the
DigiDoc4 checklist and the production smoke test (see `docs/releasing.md`). A
Thales ID card, issued since November 2025, has not been tried, and 1.0.0 will
say so.

Upgrade from `0.9.0-alpha.1`. A few things moved to make the API safe to
freeze. Members that take or return a phpseclib type, and the constructors of
the objects the library returns, are no longer covered (`@internal`).
`TstInfo::$nonce` is a string, and `SmartIdAuthenticator`'s optional
`$verifier` moved to the end of its constructor. A Smart-ID 404 meaning "no
suitable account" is `REASON_NO_SUITABLE_ACCOUNT` again under SK's RP API 3.2
(#51). Mobile-ID and Smart-ID sign-in refuse a certificate that is not for
authentication. A stored Web eID challenge lasts no longer than the configured
lifetime.

### Added

- `tests/fixtures/public-api.txt` records the whole supported API, and a test
  fails on any difference from it, so a change to what the version number
  covers is a line in a review rather than something to notice.
- `ValidationReport`'s JSON carries `"version": 1`.
- `tests/fixtures/stored` holds the JSON 0.8.0-alpha.1 wrote for every stored
  session, the prepared signature, an identity and a report, and a test
  restores each with today's code, so the promise that a minor release reads
  what an earlier one wrote is checked rather than assumed.
- `OcspException` and `TimestampException` name the reasons their clients
  give: `REASON_TRANSPORT`, `REASON_HTTP_STATUS`, `REASON_MALFORMED_RESPONSE`,
  and `REASON_NO_RESPONDER_URL` or `REASON_REJECTED`. The values are the ones
  already sent.
- The README says what the phone shows with Mobile-ID and Smart-ID, and how to
  build that sentence per request so it names the document or the person.

### Changed

- CI runs PHP 8.5 beside 8.2 to 8.4, and a deprecation that the library's own
  code raises fails the tests. `CurlHttpClient` no longer calls `curl_close()`,
  which PHP 8.5 deprecates and which has done nothing since 8.0.
- The Composer archive no longer carries `.env.example`, which configures the
  demo and the test suites rather than the library.
- The constructors of what the library builds and returns are `@internal`:
  `ValidationReport`, `SignatureReport`, `SignatureInfo`, `SigningResult`,
  `DataToBeSigned`, `SmartIdSession`, `SmartIdSessionStatus`, `DeviceLink`,
  `MobileIdSessionStatus`, `OcspVerificationResult`, `SingleResponse`,
  `TimestampVerificationResult`, `SivaReport` and `SivaSignature`. Their
  properties stay covered, so a minor release may add one.
- No supported member takes or returns a phpseclib type any more, so 1.x is not
  tied to phpseclib 3. `PublicKeyVerifier` and `EcdsaSignature` are
  `@internal`, as are `Certificate::publicKey()`, `PrivateKey::publicKey()`,
  `SignatureAlgorithm::forKey()`, `KeyType::of()` and
  `AlgorithmConstraints::violation()`. `TstInfo::$nonce` is a decimal string,
  as its serial number already was, rather than a phpseclib `BigInteger`.
  `SmartIdAuthenticator`'s optional `$verifier` moved after
  `$brokeredRelyingPartyName`.
- The demo application calls its first step "Authenticate" rather than "Sign
  in", so it no longer reads like the second, "Sign a file".
- The demo's phone texts are two settings, `ALLKIRI_AUTH_TEXT` and
  `ALLKIRI_SIGN_TEXT`, each shown by Mobile-ID and Smart-ID alike and in either
  mode, and checked against both services' limits at start-up. Mobile-ID now
  shows a sentence for authenticating and another for signing.
  `ALLKIRI_MID_DISPLAY_TEXT` is gone; the demo refuses to start while it is set.
- Validating at a past moment no longer takes a signature timestamp made after
  that moment as proof the signature existed then; it is `TIMESTAMP_INVALID`.
- A signing time the signer claims later than the signature timestamp is a
  warning, the new `SIGNING_TIME_AFTER_TIMESTAMP`.
- A signature timestamp that names no canonicalisation method is read with
  inclusive canonicalisation, XML-DSig's default, as archive timestamps already
  were. Every Estonian signature names exclusive.
- A time an XML document states without a zone is read as UTC, not in the
  server's `date.timezone`.

### Fixed

- `Interactions::fromEncoded()` refuses an unknown interaction type with
  `InvalidArgumentException` rather than letting the enum's `ValueError`
  through. `SmartIdSigner::chooseCertificate()`'s documentation names the
  methods that really follow it, and `SmartIdClient::startNotificationSignature()`,
  which returns a bare array, is `@internal`: `SmartIdSigner` is the supported
  way.
- `Psr18HttpClient` and `docs/frameworks.md` say to give it a client that does
  not follow redirects, and how with Symfony's, which follows twenty by default.
  A redirect it follows is invisible to allkiri, so an HTTPS-only service URL
  would be only as HTTPS as wherever it pointed.
- Mobile-ID and Smart-ID sign-in refuse a certificate that is not for
  authentication, `digitalSignature` without `nonRepudiation`, as Web eID
  already did. Every authentication certificate SK's demo services issued on
  2026-10-01 is shaped so, and the signing ones carry `nonRepudiation`.
  `Certificate::isForAuthentication()` says which a certificate is.
- `SmartIdSigner::certificate()`, and so `startNotification()` and
  `startDeviceLink()`, refuse a certificate of a lower level than was
  requested, as `completeCertificateChoice()` already did. The service is asked
  for the level and was trusted to keep to it.
- A Web eID challenge lasts no longer than the configured lifetime from when it
  was issued, whatever deadline the stored challenge gives, and one that says it
  was issued in the future is refused. The challenge comes back from wherever
  the application kept it.
- `DataToBeSigned` and `docs/signing.md` no longer suggest it can be kept
  anywhere because it holds nothing secret: it decides what is signed and at
  what level, and must stay on the server.
- Exception messages no longer carry identity codes or document numbers. A
  Smart-ID or Mobile-ID answer from another account or person names both by
  type and country only, `PNOEE-[redacted]`, and a malformed phone number or
  identity code is no longer repeated in the message refusing it. The demo
  writes those messages to its log and an application may well do the same.
- Smart-ID's RP API 3.2 answers 404 where it answered 471, with the reason in an
  RFC 9457 body. A 404 whose body says `NO_SUITABLE_ACCOUNT_FOUND` is
  `SmartIdApiException::REASON_NO_SUITABLE_ACCOUNT` again, rather than
  `REASON_ACCOUNT_NOT_FOUND`. The exception carries the body's codes in
  `problemCodes`, its message gives the body's title, detail and errors rather
  than its raw JSON, and requests accept `application/problem+json` (#51).
- A trusted list older, by its sequence number, than one the same address has
  already served is refused with `TrustedListException::REASON_ROLLED_BACK`.
  It is genuinely signed, but may still grant a service withdrawn since. The
  highest number seen is kept in the PSR-16 cache.
- A service whose current status gives no starting time is not a trust anchor.
  It used to be dated at 1970, so a withdrawal without a time sorted before
  every grant in the history and the service read as granted. A past status
  without a time, or recorded for another kind of service, is ignored.
- A signed-properties reference carrying the enveloped-signature transform
  digested the document around the signature instead of the properties, so
  they could be changed under a signature that still verified. It is now a
  `SIGNED_PROPERTIES_DIGEST_MISMATCH`. A signer has to have made it so; no XAdES
  producer does.

## [0.9.0-alpha.1] - 2026-10-01

A security release, from a fourth review of the library. It closes four ways
to make an application that validates containers it receives spend minutes to
hours on one small upload, or throw where it promised a report, and one way a
container could be read differently by allkiri than by a ZIP reader that
streams it. All of them are reachable by anyone who can send such an
application a container, and are described together in
[GHSA-wp7r-h56v-f8p4](https://github.com/vaheks/allkiri/security/advisories/GHSA-wp7r-h56v-f8p4).
Upgrade from `0.8.0-alpha.1`; there is no configuration that mitigates them in
an older version, though limiting upload size and request time bounds the
damage.

`ValidationPolicy` gains `maxSignatures` and `FindingCodes` gains
`TOO_MANY_SIGNATURES`; `ChainBuildingException` gains `REASON_SEARCH_LIMIT`.
Nothing is removed or renamed.

### Security

- Validating a container can no longer be made to run for hours. The
  certificates a chain is built from are the ones the document carries, and CA
  certificates sharing one name and one key each verify as the issuer of every
  other, so the search walked every ordering of them: eight took nearly two
  minutes, ten would take hours, and the validator ran the search twice. Any
  application that validates containers it receives was exposed, as was
  anything that builds a chain from certificates someone else supplied. The
  search now gives up after 32 different candidates, 256 steps or 128 signature
  checks, with `ChainBuildingException::REASON_SEARCH_LIMIT`; a real chain needs
  a handful of each. Affects every release up to and including 0.8.0-alpha.1.
- Validating a container can no longer be slowed by a signature with
  thousands of references. Each reference into the signature document cost a
  search and a canonicalisation of the whole document, so the work grew with
  the square of its size: 4000 such references in an 11 KB container took half
  a minute, and the same file referenced over and over was digested each time.
  A signature with more than 8 references into its own document, two
  references to one target, or more references than the container has files
  plus those 8 is now `TOTAL-FAILED` with `SIGNATURE_MALFORMED`, before any of
  them is followed. Affects every release up to and including 0.8.0-alpha.1.
- A container may hold at most 64 signatures, `ValidationPolicy::$maxSignatures`,
  before none of them is validated and the report carries the new finding
  `TOO_MANY_SIGNATURES`. Each signature costs tens of milliseconds of signature
  checks, and one signature file can hold hundreds of them in a few kilobytes:
  fifty copies of one signature took two seconds to validate. The signatures
  are counted before any is checked. Raise the limit if your documents gather
  more signers.
- Validating a container no longer throws instead of returning a report when
  something embedded in it is malformed in one of several ways nobody had
  tried: a timestamp whose content-type attribute is not an identifier, or
  whose signing-certificate attribute does not parse, both read before any
  signature was checked; a certificate in a timestamp or revocation answer
  whose key names an unknown curve or a point not on it; and a structure that
  makes phpseclib warn, which escaped as an `ErrorException` wherever the
  application turns warnings into exceptions, as Laravel and Symfony do. Each is
  now a finding against the timestamp, the revocation answer or the
  certificate. An application that validated what it was sent answered such a
  container with an error page rather than a verdict. Affects every release up
  to and including 0.8.0-alpha.1.
- A container whose ZIP structure lets a streaming reader see different
  content from the one allkiri checked is refused. Only an entry's name was
  compared between its local header and the central directory, so a local
  header could say deflated over bytes the directory says are stored, and an
  application or tool that streams the archive would extract a different file
  from the one whose signature allkiri reported on. The method, the flags, the
  CRC-32 and the sizes must now agree, in a data descriptor too where there is
  one; entries may not share bytes; and the end of central directory record
  must end the archive and describe the directory that precedes it. Every
  container digidoc4j and libdigidocpp wrote in the test fixtures still reads.
  Affects every release up to and including 0.8.0-alpha.1.

## [0.8.0-alpha.1] - 2026-09-18

A security release. It closes an unauthenticated server-side request forgery in
the ID card sign-in, reachable by anyone who can post a token to a sign-in
endpoint, and two ways a container could be read differently by allkiri than by
DigiDoc4 and digidoc4j. Upgrade from `0.7.0-alpha.1`; there is no configuration
that mitigates the first one in an older version.

### Changed

- The dependency floors moved past published advisories in the code paths this
  library feeds untrusted bytes to: `phpseclib/phpseclib` to `^3.0.57`
  (CVE-2026-55599, outbound requests while validating a certificate, is fixed in
  3.0.54; 3.0.54 to 3.0.56 emit "Undefined array key" from their own ASN.1
  decoder, so the floor is the first release with neither),
  `guzzlehttp/psr7` to `^2.12.3` (CVE-2026-59882, host confusion in a URI,
  which is what the Web eID origin is), and
  `web-eid/web-eid-authtoken-validation-php` to `^1.3.1`. No lock file is
  committed, so these constraints are what a consumer resolves against.
- The Composer archive no longer carries `examples/`. The demo is a web
  application with a front controller, read from a clone rather than installed,
  and `docs/browser.md` and `docs/frameworks.md` now say to copy or alias the
  two browser helpers rather than serving `vendor/` itself.

### Security

- Signing in with an ID card no longer makes this server fetch an address the
  certificate names. The vendor validator checks trust with phpseclib, which
  offers to fetch the issuer named in a certificate's authority information
  access extension when it cannot find one; that certificate is whatever the
  browser sent, and the fetch happened before it was refused for not being
  trusted. Anyone able to reach a sign-in endpoint could therefore have the
  server request an address of their choosing, on the private network or
  otherwise. Certificate fetching is switched off for the process.
- A container entry named `META-INF/signatures.xml` with a trailing newline is
  no longer read as a signature file. PHP's `$` matches before a trailing
  newline, so allkiri saw a signature where libdigidocpp and digidoc4j see an
  unexpected entry. A control character anywhere in a data file name is refused
  outright, and the seventeen patterns that validate a value are anchored with
  `\z`.
- A data file whose name is not valid UTF-8 is refused rather than written into
  the manifest as `full-path=""`, which the signature then covered and reading
  the container back reported as a file missing from the manifest.
- Only the date format a document may state is read from `SigningTime` and from
  a trusted list's times. `new DateTimeImmutable()` also reads `now`,
  `tomorrow` and the rest of PHP's relative formats, so a document could have
  set the clock it was being judged against. A day that is not a day, which PHP
  carries forward, is refused too.
- A pivot list is followed only over https on the host the list of trusted
  lists itself lives on, and no more of them than could plausibly exist. Their
  addresses are read before anything has verified the list that names them.
- The device link address Smart-ID returns is checked to be https. Every link a
  device-link session mints starts with it, and an application puts the
  finished link in a QR code, an anchor and `location.href`.

## [0.7.0-alpha.1] - 2026-09-17

The release the repository went public with. It fixes what a second review
found before the switch: a forged trusted list around a signed one, an ID
card's signing certificate accepted for sign-in, withdrawn OCSP responders,
and untrusted timestamp authorities. Upgrade from 0.6.0-alpha.1. Production
trust now follows the Commission's pivot lists, Smart-ID checks the whole
same-device callback, and `docs/going-live.md` says what production needs.
Every means has been used against the production services through the demo
application.

### Added

- `docs/going-live.md`: which services, contracts and registrations
  production needs for each use case, what SK's services cost, what the server
  needs, and what to check before the first real person signs. The README
  leads with a sign-in, a signature and a validation, and says the same in
  short.
- Production trust follows the pivot lists by which the Commission changes the
  certificates that sign the EU list of trusted lists. The shipped certificates
  come from Official Journal publication C/2026/1944
  (`Environment::EU_OFFICIAL_JOURNAL_URL`, `ListOfListsSource::$officialJournalUrl`).
  Each pivot newer than that publication is verified, oldest first, against the
  set before it, and the list is verified against the set that results. A new
  set of signing certificates therefore needs no release until the Commission
  publishes it in the Journal and ends the transition that follows. A pivot
  that cannot be fetched or verified is skipped with a warning. `TrustedList`
  keeps its `SchemeInformationURI` values (#37).
- The demo application puts several files in one container: the upload field
  takes any number of files and they are signed together. A second file of
  the same name is refused (#33).
- `SmartIdCallback`, which carries what the Smart-ID app brings back to a
  callback URL, and `SmartIdSession::verifyCallback()`. The authenticator and the
  signer now check everything in a Web2App or App2App callback that SK's rules
  require and the library can know: the parameters of the session's callback
  URL, its random value included, came back unchanged, `sessionSecretDigest` is
  the SHA-256 of the session secret, and for an authentication the user
  challenge verifier matches. `SmartIdCallback::initialUrl()` adds the random
  value to a callback URL (#40).
- The demo application's Smart-ID sign-in without an identity code is one
  "Sign in with Smart-ID" button. On a phone or a tablet it opens the Smart-ID
  app on that device, as SK's guidance recommends; on a computer it shows the
  QR code. A link under it offers the other way for the same session. The app
  brings the person back to `/smart-id/callback`, which checks the callback
  with `SmartIdCallback`, signs them in and forgets the session, and the tab
  they started in shows the result (#41, #42).
- The demo application signs in with a Smart-ID QR code, beside the sign-in
  by identity code. The server starts an anonymous device-link session and
  keeps its secret, and the page draws a freshly signed link every second with
  `allkiri.deviceLinkQr()`. A call the demo refuses for its token no longer
  sets a session cookie. Such a call can carry an id that signing in has just
  replaced, and its empty session used to overwrite the signed-in one (#30).
- `SivaException` says why SiVa gave no verdict, in `reason`: the request was
  invalid, SiVa could not be reached, bot protection answered instead, SiVa
  answered with an error status, or its answer was not a report. A Cloudflare
  challenge page, which RIA's SiVa now sometimes sends a server, is recognised
  by its `cf-mitigated` header and reported as `SIVA_CHALLENGED` without the
  page's HTML (#34).
- `docs/mobile-id.md` and `docs/smart-id.md` say how to pin SK's TLS key when
  a contract requires it. The pinned client goes to the Mobile-ID or Smart-ID
  client only, because on `Allkiri` it would also refuse the trusted lists and
  SiVa. The pins have to follow SK's certificate changes (#39).

### Changed

- `SmartIdAuthenticator::poll()` and `complete()` take a `SmartIdCallback`
  where they took the user challenge verifier as a string, so a same-device
  answer cannot be accepted on the verifier alone.
  `SmartIdSigner::poll()` and `complete()` take one too, and refuse a Web2App
  or App2App signature without it (#40).
- `LtaExtender` takes a `ChainBuilder` as its second argument, to decide
  whether an archive timestamp's authority is trusted (#47).
- `SivaException`'s constructor takes the reason first:
  `new SivaException($reason, $message, $previous)` (#34).
- The demo page's "Sign a file" section has a block for each means, as "Sign
  in" does, each with its own fields, verification code and status line, and
  a block for archiving and downloading the container. Mobile-ID signing takes
  its own phone number and identity code instead of reading the sign-in fields.

### Fixed

- Documentation that did not match the services: production needs no OCSP
  contract, because the responders certificates name are free; SK's Mobile-ID
  documentation requires pinning rather than leaving it to the contract; the
  Estonian trusted list has named Zetes' `ESTEID2025` since October 2025, so
  production needs no extra anchor for Thales cards; and the link to SK's
  timestamping technical information had moved.
- Signing in with an ID card never worked. `allkiri.cardLogin()` gave web-eid.js
  the challenge as `{challengeNonce: …}`, where `authenticate()` takes the nonce
  itself. The native application read the object as an empty nonce and showed
  "Operation failed" before asking for PIN 1. `docs/web-eid.md` showed the same
  call. Signing with the card was not affected (#32).
- The demo application could sign with Smart-ID only if you typed in a document
  number. The document number names one Smart-ID account, and hardly anyone
  knows their own, so in live mode a real person could not sign with Smart-ID.
  Signing now takes an identity code in a field of its own. It first asks the
  phone which account will sign, with `SmartIdSigner::chooseCertificate()`, then
  asks that account for the signature. Nothing from signing in is used, so
  someone signed in with Mobile-ID or an ID card signs with Smart-ID the same
  way. The document-number field is gone (#31).

### Security

Five flaws a second review found before the repository was made public.
Every one of them is fixed in this release and present in `0.6.0-alpha.1`
and every alpha before it, none of which is supported. Upgrade rather than
patching an older tag.

- A trusted list is accepted only when its signature covers the whole list.
  The verifier took the first signature anywhere in the document, while the
  parser reads the root, so a list that signs its root by `Id`, as the EU test
  list of lists does, could be nested inside a forged one and still verify.
  The forged root then decided which lists were followed and which
  authorities were trusted, from the network or from the cache. The signature
  must now be the only one directly under the root, and its one content
  reference must be `URI=""` or the root's own `Id`, with the
  enveloped-signature transform, as DSS requires. The production EU list, its
  pivot lists and the Estonian list sign the whole document and verify as
  before (#44).
- An ID card's signing certificate can no longer sign someone in through
  Web eID. The purpose check was left to
  `web-eid/web-eid-authtoken-validation-php`, which in 1.3.1 reads the first
  key usage listed instead of `digitalSignature`, so any key usage passed, and
  a certificate without extended key usage counted as one for authentication.
  A site that has someone sign a document with Web eID chooses the hash the
  card signs, and could have them sign, with PIN 2, a sign-in token for
  another site. `WebEidAuthenticator` now requires `digitalSignature`, refuses
  `nonRepudiation`, and requires client authentication in an extended key
  usage where there is one (#45).
- An OCSP responder a trusted list names is trusted only while the list says
  its service stands. Every listed responder used to count for any
  certificate, whatever its status history, so one withdrawn years before
  could still vouch for a revoked certificate when signing and when
  validating. Its answer now counts only if the service was in good standing
  when the answer was produced; otherwise the responder has to be one the
  certificate's CA delegated to (#46).
- Signing refuses a timestamp whose authority is not a trusted timestamping
  service. The token's signature and imprint were checked, but its authority
  was not, and the timestamp service is reached over plain HTTP. Someone on the
  way could have made an application record as finished a signature that
  every validator refuses, with a time of their choosing. The signature
  timestamp and archive timestamps are now held to the trust the validator
  applies. An untrusted archive timestamp is reported with the new reason
  `TimestampVerificationException::REASON_AUTHORITY_NOT_TRUSTED` (#47).
- The demo application no longer lets another site cancel a Smart-ID sign-in
  waiting for the app. `/smart-id/callback` is a plain link, and it forgot the
  waiting session before checking the callback, so any page the visitor opened
  could send them there and the tab they started in showed an error. A
  callback that is not the session's own is now refused without touching it
  (#48).

## [0.6.0-alpha.1] - 2026-09-15

The first release with a section of its own, covering everything from the start
of the project. The five alpha tags before it, [0.1.0-alpha.1] on 2026-09-11
and [0.2.0-alpha.1], [0.3.0-alpha.1], [0.4.0-alpha.1] and [0.5.0-alpha.1] on
2026-09-12, were cut while entries were still gathering here, so what they
contained is described below together with everything since.

### Added

The signing core: everything needed to create and validate Estonian qualified
signatures with a local key, and the API the eID means will plug into.

- **Signing.** ASiC-E containers with XAdES-LT signatures, at level B, T or
  LT, with ECDSA (P-256, P-384) or RSA (PKCS#1 and PSS). The timestamp is
  taken before the revocation answer, as Estonian practice requires.
- **A two-step API.** `prepare()` returns a serialisable `DataToBeSigned`;
  `finalize()` takes the signature value back and verifies the whole signature
  against the container before spending anything on a timestamp or an OCSP
  request. Remote signers plug in without touching the container layer.
- **Containers.** Read, create and append. Appending copies the original ZIP
  entries byte for byte, so existing signatures stay valid.
- **Validation.** Verdicts in the ETSI vocabulary SiVa and DigiDoc4 report,
  with stable finding codes and a JSON-serialisable report. Optional second
  opinion from RIA's SiVa service.
- **Trust.** ETSI TS 119 612 trusted lists, verified against pinned signing
  certificates, with each service's status history so a signature made while a
  service was granted stays valid afterwards.
- **Crypto.** ASN.1, X.509, OCSP (RFC 6960), CMS SignedData and RFC 3161
  timestamps, all keeping the original DER so nothing is verified against a
  re-encoding of itself.
- **Configuration.** `Environment::demo()` works out of the box against the
  free Estonian test services; `Environment::production()` trusts the European
  list of trusted lists, verified against the certificates the Official Journal
  publishes, and lists you pin can be trusted beside it or instead of it.
- **Mobile-ID.** Authentication and signing through SK's REST service, in the
  same two halves, with the four-digit verification code, long polling, and a
  typed result for every outcome SK publishes. Authentication signs a random
  challenge and the identity is believed only once that signature verifies
  against a valid, trusted certificate belonging to the person the session was
  started for. Display text is checked against what the chosen encoding can
  actually carry, because the service replaces anything else with spaces
  rather than refusing it.

- **Smart-ID v3.** Authentication and signing in both flow families:
  notifications pushed to a registered device, and device links for QR codes and
  taps, including an anonymous one that lets whoever scans identify themselves.
  Authentication verifies the ACSP_V2 payload, which binds an answer to one
  session on one service rather than merely to a challenge. Signing is
  RSASSA-PSS, which SK now requires, so the container declares an RFC 6931 PSS
  signature method and the parameters the service reports are checked against
  what that method describes rather than trusted. Device links carry an HMAC
  over the whole session, keyed with a secret that never leaves the server.

- **The ID card, through Web eID.** Authentication and signing. The card signs
  the site's origin together with the challenge and the token carries neither,
  so both are supplied from the server's own storage, which is what stops a
  token being relayed from another site or replayed against another session.
  The card chooses its own padding and only reports it afterwards, so the
  algorithm is negotiated from the list the card publishes and the answer is
  refused if it differs from what the signature was prepared for. The official
  validation library checks the token; trust and revocation use the same trust
  store, chain builder and OCSP client as everything else here.
- **Production trust from the European list of trusted lists.** The list of
  lists is verified against the certificates the Official Journal publishes,
  which are the only trust material shipped; it then says where a national list
  lives and which certificates may sign it. A national list can rotate its
  signing certificate without a release of this library.

- **Archive timestamps (XAdES-LTA).** An LT signature is only as good as the
  algorithms and certificates it rests on; an archive timestamp re-stamps the
  whole assembly so a fresh proof carries the old one, and can be laid over
  itself indefinitely. Made at signing time or, more usually, long afterwards
  through `SigningService::archive()`. The validator verifies them rather than
  noting their presence: what each covers, its own signature, its authority's
  trust, and its order relative to everything beneath it.
- **Report helpers.** `ReportRenderer` turns a validation report into lines a
  person can read, and `SivaComparison` names the differences between allkiri's
  verdict and SiVa's. Neither is part of any verdict.

- **The browser half.** `assets/allkiri.js` drives the Web eID extension,
  shows verification codes, and polls your own endpoints; it decides nothing,
  because a page cannot check a signature and must not pretend to.
  `assets/allkiri-qr.js` is a QR encoder, needed because a Smart-ID device link
  expires about once a second and only the server can mint the next one. Both
  are dependency-free and have no build step. The encoder is tested by pinning
  six known matrices and by encoding 1208 strings and reading every one of them
  back with an independent decoder.
- **A demo application.** `examples/demo-app`: sign in with all three eID means,
  turn an upload into a container, sign it with any of them, archive it, and
  validate anything. Plain PHP, no framework, one file of server code, written
  to be read rather than deployed.
- **Guides for the two halves nobody else documents.** `docs/browser.md` for
  the page, `docs/frameworks.md` for wiring it into Laravel or Symfony,
  including the session-lock trap that makes polling endpoints queue behind each
  other.

- **Two modes, and no way to confuse them.** `ALLKIRI_MODE` is one explicit word,
  `demo` or `live`. Live mode refuses to start unless all five credentials are
  present, names every missing one at once, and never falls back to the test
  services, because a signature made against those looks valid and is worth
  nothing. It also refuses the identifiers SK publishes, and demo mode refuses
  real ones. The demo page carries a banner saying which mode it is in, and
  prefills the published test numbers only in demo mode.
- **A production smoke test**, `composer test:live`: one real signature by
  Mobile-ID and one by Smart-ID, each validated by this library and by SiVa
  production. It lives in its own test suite, needs `ALLKIRI_LIVE_SMOKE=1` on
  top of live mode, and nothing scheduled sets either, because it signs with a
  real person's phone on services that bill per timestamp.

- **Logging, in two layers.** `LoggingHttpClient` wraps the client you give the
  library and records every remote call it makes, which is all four means plus
  timestamps, revocation checks and trusted lists. Credentials are never logged
  at any setting: the relying-party identifiers are shared secrets and a
  Smart-ID session secret mints device links for a whole session. Personal data
  is logged only when asked for, so by default no bodies are recorded and
  identity codes are removed from the URLs that carry them. The audit trail of
  who signed what stays the application's to write, because only it knows the
  business meaning, and `examples/demo-app` shows the ten lines that does it.
  See docs/logging.md.

- **A guard against containers that expand out of all proportion.** A few
  hundred kilobytes can declare hundreds of megabytes, which a validator taking
  uploads from strangers would dutifully hold. Reading now refuses that, with
  digidoc4j's own rule and defaults so the two libraries refuse the same
  archives: unquestioned up to a megabyte, and beyond it at most a hundred times
  the container's own size. Both numbers are configurable, the refusal has its
  own exception type, and a container that lies about its sizes is stopped part
  way through decompressing rather than after.
- **The ZIP writer refuses what the format cannot record**: more than 65535
  files, or any file or container of four gigabytes or more. Those go into
  32-bit and 16-bit fields, so previously they wrapped and produced a quietly
  corrupt archive. The reader already said so; now the writer does too.

- **RSASSA-PSS beneath a signature.** Certificates, OCSP responses and
  timestamps signed with RSASSA-PSS are verified, where they used to be refused
  as an unsupported algorithm. The parameters are read from the algorithm
  identifier (`PssParameters`, `SignatureAlgorithmIdentifier::$pss`) and
  accepted in the one profile in use: SHA-256, SHA-384 or SHA-512, MGF1 with
  the same hash, a salt as long as the digest.
- **Web eID errors a person can act on.** `allkiri.describeWebEidError()` takes
  the error `cardLogin()` or `cardSign()` rejected with and says who can act on
  it, the person, the site's operator or its developers, with a sentence for
  them, for each of web-eid.js 2.x's thirteen codes. The demo page shows it.
- **`Interactions::forText()`.** The three Smart-ID dialogues for one sentence,
  strongest first: the verification-code choice, the confirmation message and
  the PIN dialogue. The PIN dialogue holds 60 characters, so a longer sentence
  needs a shorter PIN text of its own; nothing is cut to fit.

### Changed

- `MobileIdAuthenticator` and `SmartIdAuthenticator` require a `ChainBuilder` as
  their second argument. It was optional, and without one the trust check was
  skipped. The `Allkiri` factory always passed one, so only code that constructs
  the authenticators directly has to change.
- `AuthenticatedIdentity` has a required `identifierType`, and its constructor
  refuses an empty identity code or a country that is not two letters.
  `semanticsIdentifier()` keeps the identifier's own type and country: a
  passport is `PASEE-…` or `PASFI-…`, never `PNOEE-…`. The JSON form is now
  version 2, with an `identifierType` field.
- A stored `SmartIdSession` is version 2 and keeps `initialCallbackUrl`.
  Version 1 sessions are still read, so a deploy does not end sessions in
  flight. `SmartIdSession::deviceLink()` no longer takes the callback URL; it
  uses the stored one for Web2App and App2App links and none for QR links. A
  Web2App or App2App answer now needs the callback's `userChallengeVerifier`
  in `poll()`.
- A stored `SmartIdSession` also keeps the certificate level it asked for and
  the person it was started for, as `certificateLevel` and
  `semanticsIdentifier`.
- `SmartIdAuthenticator` takes an `OcspClient` as its third argument, and
  `SmartIdConfiguration` has a `checkRevocation` flag with
  `withoutRevocationCheck()`.
- `WebEidConfiguration::MOBILE_ID_POLICY_PREFIX` is replaced by
  `MOBILE_ID_POLICIES`, the exact certificate policy OIDs refused by default.
- `LoggingHttpClient::withoutIdentities()` is now
  `HttpRequest::withoutIdentities()`, beside the new
  `HttpRequest::redactedUrl()`.
- `CertificateNotFoundException` no longer names the phone number and identity
  code in its message. They are on its new `identity` property, and what the
  service answered is on `result`.
- `Psr18HttpClient` no longer chains the PSR-18 client's exception as
  `previous`, because Guzzle and Symfony put the whole URL into its message.
  The message names that exception's class instead.
- The library's own log lines name nobody. Mobile-ID's "has no certificate"
  line gives only the service's answer, Web eID logs "authenticated
  PNOEE-[redacted]", and Smart-ID's debug line logs the URL without identity
  codes.
- `CurlHttpClient` gives connecting ten seconds by default, or the whole
  timeout when that is shorter; it used to give connecting the whole timeout.
  It takes `connectTimeoutSeconds` and `maxResponseBytes` as new arguments
  after the existing ones.
- `CurlHttpClient` and `Psr18HttpClient` refuse an answer larger than
  `HttpClient::DEFAULT_MAX_RESPONSE_BYTES`, 16 MiB, with a `TransportException`
  that names the limit. `Psr18HttpClient` takes the limit as its fourth
  argument, and a body that fails partway through is now a
  `TransportException` too.
- `MobileIdConfiguration`, `SmartIdConfiguration` and `SivaClient` refuse a URL
  that is not HTTPS, except plain HTTP to `localhost`, `127.0.0.1` or `[::1]`.
  Timestamp and OCSP URLs are not checked, because those services are plain
  HTTP.
- The signatures a signature rests on are held to algorithm constraints: on
  its certificate chain, its OCSP response and its timestamps. SHA-1 is
  refused, and so is an RSA key below 2048 bits, or below
  `ValidationPolicy::$minimumRsaKeyBits` where the `Allkiri` facade builds the
  clients. New: `AlgorithmConstraints`, `SignatureAlgorithmIdentifier`,
  `ValidationPolicy::algorithmConstraints()`, and a trailing constraints
  argument on `ChainBuilder`, `TspClient`, `TimestampTokenVerifier::verify()`
  and `OcspVerificationOptions`.
- New finding codes `CHAIN_WEAK_ALGORITHM`, `REVOCATION_WEAK_ALGORITHM`,
  `TIMESTAMP_WEAK_ALGORITHM` and `ARCHIVE_TIMESTAMP_WEAK_ALGORITHM`, reported
  as INDETERMINATE with the new sub-indication
  `CRYPTO_CONSTRAINTS_FAILURE_NO_POE`. New reasons: `REASON_ALGORITHM_NOT_ACCEPTED`
  on `ChainBuildingException`, `OcspVerificationException` and
  `TimestampVerificationException`, and `REASON_UNSUPPORTED_ALGORITHM` on
  `ChainBuildingException`.
- A certificate signed with an algorithm allkiri cannot verify now leaves a
  chain `CHAIN_NOT_FOUND` (INDETERMINATE) instead of `CHAIN_INVALID`
  (TOTAL-FAILED). When no chain can be built, the reason given is the failure
  that got furthest along a path rather than the last one tried.
- A signing certificate must have nonRepudiation in its key usage.
  `SigningService::prepare()` refuses one without it with the new
  `CertificateNotForSigningException`, and validation reports it as
  `SIGNING_CERTIFICATE_KEY_USAGE`, INDETERMINATE with the new sub-indication
  `CHAIN_CONSTRAINTS_FAILURE`.
- Certificate chains keep to each CA's constraints. New reasons
  `REASON_PATH_LENGTH` and `REASON_CA_KEY_USAGE` on `ChainBuildingException`,
  reported for the signer's chain as `CHAIN_CONSTRAINT_VIOLATED`. `Certificate`
  gains `pathLenConstraint()`, `isSelfIssued()` and `isExtensionCritical()`.
- A signature without a signature timestamp is INDETERMINATE with NO_POE and
  `TIMESTAMP_MISSING`, under the new `ValidationPolicy::$requireSignatureTimestamp`,
  which is true by default. With it off, a B-level signature is judged on its
  claimed signing time and carries `NO_POE_CLAIMED_TIME_USED`. New finding code
  `REVOCATION_NOT_BOUND_TO_SIGNING_TIME`.
- A trusted list past its next update, or naming none, is reported on each
  signature that rests on it as a `TRUSTED_LIST_EXPIRED` warning. The new
  `ValidationPolicy::$trustedListGraceSeconds`, null by default, refuses such
  anchors once the next update plus the grace period has passed. `TrustAnchor`
  gains a trailing `trustedList` argument and `withTrustedList()`; new
  `TrustedListStatus` and `WithoutExpiredListsTrustStore`.
  `TrustedList::isExpiredAt()` now counts a list with no next update as expired.
- `TrustedListLoader` writes a list to the cache only when it fetched it, not
  again when it read it from the cache.
- New finding code `TRUST_ANCHORS_UNAVAILABLE`, INDETERMINATE with
  NO_CERTIFICATE_CHAIN_FOUND, for a signature validated while the trust anchors
  cannot be loaded.
- `MobileIdPoller` and `SmartIdPoller` run on one internal polling loop. What
  each returns or throws is unchanged: Mobile-ID's `wait()` throws on a refusal
  or a timeout, Smart-ID's returns the status.
- `ContainerValidator::validateFile()`, `SmartIdSigner::startNotification()` and
  `SmartIdSigner::startDeviceLink()` default their options to a new
  `ValidationOptions` or `SigningOptions`, as every other method does, and no
  longer accept `null` for them. Leave the argument out instead.
- `Allkiri::httpClient()` builds the default `CurlHttpClient` once and returns
  the same one after that; it built a new one on every call. Mobile-ID and
  Smart-ID still get a client of their own, with a timeout long enough for
  their long polls.
- `AllkiriException` is an interface that every library exception implements,
  so `catch (AllkiriException)` still catches everything. The library's
  `InvalidArgumentException`, thrown for programmer and configuration errors,
  now extends SPL's `\InvalidArgumentException`: `catch (\InvalidArgumentException)`
  and `catch (\LogicException)` catch it, and `catch (\RuntimeException)` no
  longer does. Every other library exception extends `\RuntimeException`.
- Every restore of stored data, `fromJson()` and `fromArray()` on
  `DataToBeSigned`, `WebEidChallenge` and the sessions, throws the new
  `Allkiri\Exception\SessionDataException` when what was stored cannot be read
  back. What an object refuses after reading, and PHP's `ValueError`, arrive as
  its `previous`. The restores threw `InvalidArgumentException`, or let
  `ValueError`, `CertificateException` and `WebEidException` through.
- `SigningService` wraps a timestamp that cannot be had or trusted, and trusted
  lists that cannot be loaded, as `SigningException` with the original as
  `previous`, as it already did for chains and OCSP. A key of a type allkiri
  cannot sign with is refused in `prepare()` with
  `CertificateNotForSigningException`, and a prepared signature whose XML cannot
  be read is refused in `finalize()` with `SessionMismatchException`.
  `LtExtender` gains `requireTrustedSigner()`.
- `Allkiri::VERSION` and `Allkiri::USER_AGENT` are removed. The new
  `Http\UserAgent` builds the User-Agent, and its `version()` reads the installed
  version from Composer. `CurlHttpClient`'s `$userAgent` defaults to `null`,
  meaning `UserAgent::default()`. allkiri now requires `composer-runtime-api`
  ^2.0.
- `LtExtender`, `LtaExtender` and their result classes moved from
  `Allkiri\Xades` to `Allkiri\Signing`.
- The ASiC-E media type and the ASiC and manifest namespaces moved out of
  `Xades\Ns` into the classes they describe: `AsicContainer::MIME_TYPE`,
  `SignatureFile::NS_ASIC` and `Manifest::NS_MANIFEST`. `Xml::xpath()` no longer
  registers the `asic` prefix, which no query used.
- XML-DSig and the hardened XML loader moved out of `Allkiri\Xades` into
  `Allkiri\Xml`. `Xades\Dsig\Xml` is now `Xml\Xml`, which gains `load()`;
  `XmlDsigVerifier`, `Canonicalizer`, `ReferenceResolver`,
  `ArrayReferenceResolver`, `ReferenceResult`, `DsigVerificationResult` and
  `CanonicalizationException` are in `Xml\Dsig`. The XML-DSig namespace and
  algorithm URIs moved from `Xades\Ns` to `Xml\Dsig\DsigNs`. `Xml::xpath()`
  takes the prefixes to register, and `Ns::PREFIXES` holds the XAdES ones.
- Bytes that are empty, not well-formed or carry a DOCTYPE throw the new
  `Xml\InvalidXmlException` instead of `SignatureStructureException`.
  `XadesException`, `InvalidXmlException` and `CanonicalizationException` extend
  the new `Xml\XmlException`. So `archive()` on a signature file that is not XML
  no longer throws a `XadesException`, and `CanonicalizationException` is no
  longer one.
- `ZipBombException` and `UnsupportedZipException` moved from
  `Allkiri\Container\Zip` to `Allkiri\Container`, beside the
  `InvalidContainerException` they extend, and `AsicReader` and `AsicWriter`
  declare the ones they throw.
- Constructors take their internal collaborators last, after everything a
  caller configures. `SigningService` takes `logger` and
  `preparedSignatureTtlSeconds` before `builder`, `completer` and
  `dsigVerifier`; `TrustedListLoader` takes `clock` and `logger` before `parser`
  and `verifier`; `LtaExtender` takes `logger` before `data`; `OcspClient` and
  `TspClient` take `verifier` last.
- The library's machinery is marked `@internal` and can change in any release:
  the ASN.1, ZIP and XML readers and writers, XML-DSig verification, the XAdES
  build and parse classes, building and verifying OCSP and timestamp requests,
  the trusted-list parser and verifier, and the Smart-ID payload and status
  parser, together with the members of public classes that take or return them.
  `AsicContainer::$originalEntries` is private.
- `composer.json` suggests `ext-intl`, which a Web eID site whose domain name
  is not ASCII needs unless its origin is configured in Punycode, and a PSR-16
  cache implementation, without which each `Allkiri` instance fetches the
  trusted lists again.

### Fixed

- The demo application's scripts did not load on PHP 8.2 and 8.3. Run as its
  README said, PHP's built-in server answered 404 for `/allkiri.js` and
  `/allkiri-qr.js`, which exist only as routes in `index.php`: before 8.4 it
  does not pass a missing path that looks like a file on to `index.php`. The
  README now starts the server with `index.php` as its router, which leaves the
  real files in `public/` to the server.
- `allkiri.deviceLinkQr()` asked for a new link every interval whether or not
  the last request had answered, so a slow server got overlapping requests, and
  `stop()` could not cancel any of them. A `signal` passed in stopped nothing.
  Now one link request is in flight at a time, one unanswered for three
  intervals is replaced, `stop()` cancels the one in flight, and an aborted
  `signal` stops the redrawing and the polling as `stop()` does.
- `allkiri.poll()`, and so `notificationFlow()` and `deviceLinkQr()`, gave up on
  the first failure, including a dropped connection or a gateway's 502 while SK
  was still waiting for the person. A poll that got no answer from your server,
  or a 502, 503 or 504, is now asked again with a growing wait, within the same
  timeout; anything your server said still ends it at once. A finished wait no
  longer leaves an abort listener behind on the caller's signal for every round.
- The demo page and `docs/browser.md` loaded web-eid.js from a jsDelivr address
  that answers 404, because the package is not on npm's public registry, so the
  ID card could not work there. The demo now serves a pinned copy of web-eid.js
  2.1.0 from its GitHub release, checked by an `integrity` hash, and
  `docs/browser.md` tells applications to do the same.
- A poll in the demo application held the browser's session lock while SK kept
  the status request open, up to ten seconds, so every other call from that
  browser queued behind it. The lock is now released while SK is asked, and taken
  again only to finish a session that is still the one read, so two tabs cannot
  both finish a signature and buy two timestamps. A finished answer is given
  again for a minute to a poll that finds nothing in progress.
- The demo application kept the same session id after someone signed in, gave
  its session cookie no `HttpOnly`, `SameSite` or `Secure` flag, and accepted an
  id it had never issued. The id now changes at sign-in. The cookie is `HttpOnly`
  and `SameSite=Lax`, and `Secure` over HTTPS and always in live mode. PHP
  refuses ids it did not make. Scripts are served before the session starts, so
  they no longer wait behind a poll or set a cookie.
- The demo application kept uploads in a folder in the system's temporary
  directory, used that folder without checking who had created it, and named
  each file after the session id, which is a credential. Another account on a
  shared machine could read or replace them. Containers now live in the
  gitignored `examples/demo-app/var/`, created 0700, under a random name the
  session remembers.
- The demo application answered any request, by any method and from any site:
  a form elsewhere could start a Mobile-ID or Smart-ID request to a phone,
  replace the card challenge, consume a finished session, or buy a timestamp in
  live mode. Every call that changes something is now a POST carrying a token
  the page holds, which `allkiri.configure()` and the page's two uploads send;
  the download is the one GET. No page of the demo can be framed, and a download
  before any upload is a JSON error rather than a crash.
- `LtExtender`, asked for LTA, said archive timestamps were not implemented,
  although `LtaExtender` and `SigningService` add them. It now says that, and
  `docs/signing.md` lists LTA among the levels.
- The User-Agent sent to SK, RIA and Zetes said `allkiri/0.1.0-dev` whatever was
  installed. It now names the installed release, or the branch and commit of a
  branch install.

- Text that is not UTF-8 is refused where it enters, instead of escaping later
  as PHP's `\JsonException` when a request is encoded. Smart-ID interaction text,
  the Mobile-ID and Smart-ID relying-party names, Mobile-ID display text and a
  Smart-ID callback URL are refused with `InvalidArgumentException`, and a file
  name sent to SiVa with `SivaException`. `SmartIdClient` now applies the
  callback URL check the authenticator and signer already applied.
- A certificate that names its OCSP responder at an address that is not http(s)
  no longer makes `OcspClient::fetch()` throw `InvalidArgumentException`. The
  address is skipped; without an http(s) one the default responder is asked, or
  `OcspException` reports that none is known. A list of trusted lists that
  places a national list at such a location is refused with
  `TrustedListException`. `HttpRequest::isHttpUrl()` is new.
- A container with an entry whose name an unzip tool would place outside its
  folder, such as an absolute path, a `..` segment, a backslash or a NUL byte,
  is reported as `NOT_A_CONTAINER`. A data file named that way made
  `ContainerValidator::validate()` throw `InvalidArgumentException`, and such
  an entry under `META-INF/`, or a directory entry, was not refused at all.
- A prepared signature no longer lasts for ever. `finalize()` refuses one
  prepared more than ten minutes earlier, by the signing time the signature
  carries, with the new `PreparedSignatureExpiredException`, and one dated more
  than five minutes ahead of the server's clock, before a timestamp is bought.
  The limit is the new trailing `preparedSignatureTtlSeconds` argument of
  `Allkiri` and `SigningService`.
- The signer's certificate chain is checked in `prepare()`, at level T and
  above, and again in `finalize()` before a timestamp is bought. It was first
  checked after the timestamp had been bought, and at level T not at all, so an
  untrusted signer cost a timestamp and at T was given one.

- A bundled resource that cannot be read throws `InvalidArgumentException`
  instead of an anonymous exception class that could not be caught by name, and
  a node outside any document handed to the signature parser throws it instead
  of PHP's `\LogicException`.

- Stored sessions, prepared signatures and Web eID challenges are read back by
  one reader, so they all refuse malformed data the same way. Before, a stored
  Mobile-ID session whose challenge was not base64 was restored with an empty
  challenge, an unknown algorithm or level in a stored `DataToBeSigned` threw
  PHP's `ValueError`, and dates were parsed loosely, so "now" was accepted. Each
  is now refused with `SessionDataException`, with a message naming the field
  and never its value.
- A stored Smart-ID session with a missing field no longer puts the whole stored
  array, session secret included, into the exception's stack trace. Every
  `fromArray()` and `fromJson()` now keeps its input out of stack traces.

- Validation no longer throws when the trust anchors cannot be loaded. A
  trusted list that could not be fetched, verified or parsed escaped from
  `SignatureValidator` and `ContainerValidator` as a `TrustedListException`.
  Each signature now reports it as `TRUST_ANCHORS_UNAVAILABLE`, and what was
  found before stands.

- A signature resting on a trusted list past its next update is no longer
  reported as if the list were current. It validated TOTAL-PASSED with no
  finding, and the only trace was a log line when the loader had a clock. A
  cached list was also written back on every read, which kept renewing the
  entry, so it was never fetched again.

- Without a verified timestamp, a revocation answer is held to the claimed
  signing time. An embedded OCSP response was compared only with itself: a
  signature whose timestamp had been removed validated TOTAL-PASSED with an
  answer from years before or after, and one whose timestamp failed said nothing
  about how far its answer lay from the claimed time. The answer must now have
  been produced after the claimed signing time, within the policy's OCSP window
  of it, and not after the validation time. A signature with neither a timestamp
  nor a signing time no longer skips its chain check silently.

- A revoked OCSP response is no longer outweighed by a good one embedded before
  it. When a signature carried several responses, the first that verified was
  used, whatever it said. A revoked answer now decides. Otherwise the newest
  answer produced within the policy's OCSP window after the signature time is
  used, and the newest overall only when none falls inside the window.

- Certificates and tokens that do not parse are reported rather than thrown.
  `SignatureValidator` promises never to throw on bad input, but three kinds of
  input escaped it as exceptions, and the OCSP and timestamp clients too:
  - a malformed certificate inside an OCSP response or a timestamp token;
  - a timestamp token with more than one signer;
  - a certificate whose public key cannot be loaded.

  Each is now an ordinary finding, or a reason on the clients' own exceptions.

- A certificate is now judged for the job it does. Three checks were missing.
  A certificate without nonRepudiation, such as an authentication certificate
  from a trusted CA, made signatures that validated as TOTAL-PASSED, and
  allkiri would make them. A CA's path length constraint was ignored, and so was
  an intermediate whose key usage does not allow it to issue certificates. And
  a timestamp authority certificate that does not mark its timestamping purpose
  critical, as RFC 3161 requires, was accepted.

- SHA-1 and small RSA keys are no longer accepted beneath a signature. The
  validation policy's algorithm floor reached only the XAdES signature method
  and references. Certificates, OCSP responses and timestamps were verified
  with SHA-1 allowed and no key-size floor, so a chain link, a revocation
  answer or a timestamp signed with SHA-1 passed validation with no finding,
  and signing and sign-in accepted them too. They are now refused wherever
  allkiri signs or signs someone in. Validation reports them as INDETERMINATE:
  the signature was not forged, but what it rests on can no longer be relied
  on, and nothing shows it was made while SHA-1 still counted. A certificate
  whose two signature algorithm fields differ, which RFC 5280 forbids, is no
  longer treated as signed by anyone.

- A server can no longer make the library hold an answer of any size. Both
  HTTP clients read the whole body into memory with no limit, from every
  service they call, including OCSP responders named inside the certificates
  being validated, so a single oversized answer could exhaust a PHP worker. An
  unreachable host also held a worker for the full timeout, because connecting
  was given all of it. And a Mobile-ID, Smart-ID or SiVa URL mistyped as
  `http://` was accepted, sending the relying-party identifier, identity codes
  or whole containers in clear text.

- Identity codes no longer reach logs through failed calls.
  `LoggingHttpClient` removed them from the URL it logged, but logged the
  failure's message and exception beside it, and the cURL and PSR-18
  transports put the whole URL into that message. A refused connection to
  `/v3/signature/certificate/PNOEE-…` therefore carried the code into any log
  that printed the error, and the Mobile-ID and Smart-ID status errors repeated
  the URL in messages applications log themselves. The library's own logger
  named people outright: the phone number and identity code of someone without
  Mobile-ID, everyone Web eID signed in, and every Smart-ID request path at
  debug level. Every message the library builds around a URL now shows it
  without identity codes, and its log lines name nobody. `docs/logging.md`
  lists the exception messages that still name a person, because naming the
  certificate is the diagnosis.

- Passwords, private key material, Smart-ID session secrets and relying-party
  identifiers are marked `#[\SensitiveParameter]`. A stack trace in an error log
  now shows them as `SensitiveParameterValue` instead of the value. This
  protects trace arguments only: the objects that hold these values still show
  them to `print_r()`, and a serialised Smart-ID session still carries its
  secret, which is why it must stay on the server.

- Web eID sign-in refuses Mobile-ID certificates issued under the policy SK has
  used since 2022, `1.3.6.1.4.1.10015.18.1`. allkiri named
  `1.3.6.1.4.1.10015.1.3` as a prefix, but the Web eID library compares
  policies exactly, so the prefix added nothing and neither refused the newer
  policy. The default is now the exact list. The documentation says that an
  empty list does not admit the Mobile-ID policies the library refuses on its
  own.

- Smart-ID sign-in now checks that the authentication certificate has not been
  revoked. SK's response verification guidance asks relying parties to, and
  allkiri did not, so a revoked certificate still signed in. The certificate's
  OCSP responder is asked, and sign-in is refused when the answer is revoked,
  unknown or cannot be had. The check can be turned off for a test
  environment, as the ID card's can. SK's Mobile-ID checklist does not ask for
  revocation, and the Mobile-ID guide now says so.

- Smart-ID sign-in now holds the answer to what the session asked for. Three
  things were wrong.
  - The certificate level came from the unsigned part of the answer and was
    compared with the configuration's level, not the call's. A call asking
    for QUALIFIED under an ADVANCED configuration accepted an ADVANCED answer,
    and a level nothing in the certificate bore out was believed.
  - A missing level was not refused.
  - The account that answered was never compared with the one asked for.

  The level a session asks for is now stored and enforced, and a missing level
  is refused. The certificate must carry the certificate policies of the level
  reported, as SK's own client requires. The document number, the person asked
  for and the certificate must all agree.

- Smart-ID sign-in through Web2App or App2App with a callback URL can succeed.
  The signed payload's tenth field is the callback URL for those flows, but
  allkiri always left it empty, and the session did not even keep the URL to
  put there. Every such sign-in completed on the phone and was then refused as
  "does not match this session". The unit tests agreed with the bug because the
  mock service built its payload with the same class. The payload is now checked
  against the worked example in SK's specification, digest included. A callback
  URL containing "|", which would shift the signed fields, is refused before
  Smart-ID is asked.

- The Mobile-ID and Smart-ID authenticators can no longer be built without a
  trust check. Constructed without a chain builder, as a dependency injection
  container easily does, they believed any certificate whose key had signed the
  challenge, including one from a test PKI or one the caller had issued, and
  said nothing. The class documentation and the Smart-ID guide promised the check
  unconditionally.

- A certificate that names no person no longer signs anyone in. An e-seal, or
  any certificate without a personal code, came back from Web eID sign-in with
  the identity code "" and the account key "PNOEE-", which every such
  certificate shared, and Smart-ID did not refuse it either. Organisation
  identifiers such as "NTREE-…" were read as personal codes, and a passport or
  identity card number was reported as a personal code, so "PASEE-123" and
  "PNOEE-123" became the same account. All three means now refuse a certificate
  that does not name a person by personal code, passport or identity card
  number. Mobile-ID, which is asked for by personal code, accepts only a
  personal code.

- A signature's signed properties can no longer be altered while the signature
  still verifies. A same-document reference was resolved to the first element
  carrying its `Id`, while the properties were read from inside the signature by
  position. An untouched copy placed beside the signature was therefore
  digested, and the altered original was reported: signing time, claimed roles,
  production place, media types and whether a policy identifier is present.
  Renaming the original worked just as well, with every `Id` unique. The
  properties are now read only from the element the reference resolves to. A
  reference whose `Id` more than one element carries fails with the new finding
  code `DUPLICATE_ID`, and one that resolves anywhere else fails with
  `SIGNED_PROPERTIES_REFERENCE_MISSING`. The signer's identity and the signed
  files were never at risk: the copy still commits to the real certificate, and
  data files are resolved by name.

- A DTD in a UTF-16 document is now refused. XML was checked for `<!DOCTYPE` by
  searching its bytes, and UTF-16 puts a zero byte between the characters, so
  such a document passed and libxml expanded its internal entities: a few bytes
  became a thousand in the reproduction, and a billion-laughs document would
  have grown as far as libxml2's own limits allow. Every signature file,
  manifest and trusted list is loaded this way. The parsed document is now
  checked as well. The entities are still expanded once, within those limits,
  before the document is refused. External entities were never loaded.

- A container holding two entries with one name is now refused. The reader kept
  the last one, so a tool that takes the first would show a different document
  under a signature reported as valid, and appending a signature carried both
  copies forward. libdigidocpp refuses the same archives. Also refused now:
  - an entry whose local header names it differently from the central
    directory, since a streaming reader sees that name instead;
  - an entry whose content does not match its CRC-32, which goes further than
    libdigidocpp or digidoc4j check.

  A manifest that lists one file twice is a failing finding, and the writer no
  longer produces two entries with one name.

- DER nested thousands of levels deep no longer takes a PHP process down.
  phpseclib's decoder copies each level's content, so its memory grows with the
  square of the depth. About 80 KB of nested SEQUENCEs exhausted a 128 MB limit,
  which is a fatal error rather than an exception. Such DER reached it from
  three places:
  - uploaded containers: embedded certificates, OCSP responses and timestamp
    tokens;
  - responses from the network;
  - anyone attempting an ID-card sign-in, whose certificate the Web eID
    validation library decodes before allkiri sees it.

  Nesting deeper than 64 levels is now refused before phpseclib is given the
  bytes. That includes certificate extension values and public keys, which
  phpseclib decodes a second time, so a certificate that looks shallow is
  refused too. The check follows phpseclib's own decoder step for step, so
  nothing it accepted before is refused for any other reason, except crafted
  input too intricate to walk within a budget proportional to its size. A test
  holds the check and phpseclib's decoder to agreement on known quirks and on
  three thousand generated inputs.

- Worked around a defect in the official Web eID validation library that
  refused roughly one ID-card authentication in 256. A card pads each half of an
  ECDSA signature to the width of the curve, so a half beginning with a zero
  byte is ordinary, and the library's conversion to DER keeps that zero even
  when it is superfluous, which OpenSSL then refuses. The signature is now
  re-encoded here before the validator sees it. Reported upstream as issue #71
  and fixed in pull request #74, neither released; remove the workaround when
  one is. The regression test stays green with or without it.

- The browser helper no longer reads an answer it cannot parse as an empty one.
  A 200 whose body is not JSON is now an error naming the status and quoting
  what came back, and a polling loop refuses anything that is not an object.
  Previously a PHP notice ahead of the JSON, or a proxy's error page, was taken
  for "not finished yet": the loop kept asking until the session it was waiting
  for had been finished and consumed, and then reported that no session was in
  progress. The authentication had succeeded.

- Replacing a signature file in a container that was read from bytes now
  actually changes those bytes. The writer re-emits original ZIP entries
  verbatim, which is what keeps other signatures valid when one is appended; it
  also silently discarded an archive timestamp at the moment of writing. Every
  test had archived a container built in memory, where there are no original
  entries to win, so the demo application found it first.

### Verified against

- Containers made by digidoc4j, including one that validates TOTAL-PASSED end
  to end once its PKI is trusted.
- The live Estonian test trusted list, SK's demo timestamp and OCSP services,
  and SiVa.
- Every Mobile-ID demo number SK publishes: each documented failure arrives as
  its own typed result, and containers signed by the ECC and the RSA demo
  number are TOTAL-PASSED in both our validator and SiVa.
- SK's Smart-ID demo accounts: authentication by account and by person, every
  documented refusal, a certificate choice, and RSA-PSS containers at SHA-256
  and SHA-512 that are TOTAL-PASSED in both our validator and SiVa.
- The live European list of trusted lists: its signature verifies against the
  certificates the Official Journal publishes, and the Estonian authorities
  behind every eID mean here are reached through it; Latvian and Lithuanian
  lists are reachable the same way.
- An archive timestamp digidoc4j made: our computation of what it covers
  digests to exactly the imprint its timestamp authority was asked to stamp.
  SiVa reads a container we archive as XAdES_BASELINE_LTA and passes it.

### Not yet

The ID card against real hardware, which needs a card, a reader and a person;
Smart-ID device-link flows against a live service, which needs someone to scan
a code; the manual DigiDoc4 checklist in `docs/manual-testing.md`, which is
written but unperformed; a smoke test against the production services, which
needs contracts with SK. Those four are what 1.0 waits for. BDOC-TM (time-mark)
signatures are not coming: SK stopped supporting them on 2023-11-01 and this
library reports them as unsupported rather than validating them.

[Unreleased]: https://github.com/vaheks/allkiri/compare/1.1.0...HEAD
[1.1.0]: https://github.com/vaheks/allkiri/compare/1.0.0...1.1.0
[1.0.0]: https://github.com/vaheks/allkiri/compare/1.0.0-rc.4...1.0.0
[1.0.0-rc.4]: https://github.com/vaheks/allkiri/compare/1.0.0-rc.3...1.0.0-rc.4
[1.0.0-rc.3]: https://github.com/vaheks/allkiri/compare/1.0.0-rc.2...1.0.0-rc.3
[1.0.0-rc.2]: https://github.com/vaheks/allkiri/compare/1.0.0-rc.1...1.0.0-rc.2
[1.0.0-rc.1]: https://github.com/vaheks/allkiri/compare/0.9.0-alpha.1...1.0.0-rc.1
[0.9.0-alpha.1]: https://github.com/vaheks/allkiri/compare/0.8.0-alpha.1...0.9.0-alpha.1
[0.8.0-alpha.1]: https://github.com/vaheks/allkiri/compare/0.7.0-alpha.1...0.8.0-alpha.1
[0.7.0-alpha.1]: https://github.com/vaheks/allkiri/compare/0.6.0-alpha.1...0.7.0-alpha.1
[0.6.0-alpha.1]: https://github.com/vaheks/allkiri/compare/0.5.0-alpha.1...0.6.0-alpha.1
[0.5.0-alpha.1]: https://github.com/vaheks/allkiri/compare/0.4.0-alpha.1...0.5.0-alpha.1
[0.4.0-alpha.1]: https://github.com/vaheks/allkiri/compare/0.3.0-alpha.1...0.4.0-alpha.1
[0.3.0-alpha.1]: https://github.com/vaheks/allkiri/compare/0.2.0-alpha.1...0.3.0-alpha.1
[0.2.0-alpha.1]: https://github.com/vaheks/allkiri/compare/0.1.0-alpha.1...0.2.0-alpha.1
[0.1.0-alpha.1]: https://github.com/vaheks/allkiri/commits/0.1.0-alpha.1
