# Releasing

## What 1.0 waits for

Everything in the library is written and tested against the free Estonian test
services. Four gates stand before 1.0, none of which software can pass by itself.
On 2026-10-01 it was decided that the production round of 2026-09-18, recorded
in [manual-testing.md](manual-testing.md#the-round-of-2026-09-18), answers the
first two: a real card and a real Smart-ID app against the production services
prove more than test material would, and no test ID card is available here.

| # | Gate | What it needs | Status |
|---|---|---|---|
| 1 | The ID card on real hardware | a card, a reader and a person, through `examples/demo-app` over HTTPS, which [its README](../examples/demo-app/README.md#running-it) shows how to set up. Items 12 to 15 of [manual-testing.md](manual-testing.md) | **Met** on 2026-09-18 with a live IDEMIA card in production, in Chrome, and on 2026-10-02 in Firefox too. Safari has done Smart-ID only so far (item 15). **A Thales card is untested** and is named as a known gap in the 1.0 release notes rather than waited for |
| 2 | A Smart-ID device link scanned | the Smart-ID app scanning the code that "Smart-ID without an identity code" draws in `examples/demo-app`. SK's mock scan already completes that sign-in (see [smart-id.md](smart-id.md#testing)); the gate is a real app reading the code off a screen | **Met** on 2026-09-18 in production: the QR code scanned with the Smart-ID app, and the app opened on the same phone |
| 3 | The DigiDoc4 checklist | DigiDoc4 beta, pointed at the test trusted list, and the items of [manual-testing.md](manual-testing.md) | Still to do: 14's SiVa check, and the card and Mobile-ID in Safari (15). Items 1, 6 to 9, 11 with SHA-512 and 16 were done on 2026-10-02, 6 to 8 in production because the DigiDoc4 beta can no longer sign; 7 and 8 found the C14N 1.1 bug that 1.0.0-rc.2 fixes |
| 4 | A production smoke test | contracts with SK for Mobile-ID, Smart-ID and the timestamp service, and a machine whose public address SK has registered for them; revocation needs no contract ([going-live.md](going-live.md)). `composer test:live`, then open what it writes in DigiDoc4's default mode | **Met** on 2026-12-25 with 1.0.0-rc.4: Mobile-ID and Smart-ID both, and both containers valid in DigiDoc4 ([the round](manual-testing.md#the-round-of-2026-12-25)). SK has restricted the TLS cipher suites in production since 2 November 2026, so the same run proves those too (#50) |

Gate 4 is the only one that costs money, and it is the one that matters most:
production uses different endpoints, different relying-party credentials, a
different trusted list and a timestamp service on a paid monthly plan. Nothing
in the test environment proves any of that works.

Run it like this, from a machine whose address SK has registered:

```bash
cp .env.example .env      # fill in the five live values, plus your own phone and codes
ALLKIRI_LIVE_SMOKE=1 ALLKIRI_ARTEFACTS=/some/directory composer test:live
```

The directory has to exist. A server that runs the application without its
development dependencies needs a checkout of its own for this. If nothing
follows PHPUnit's "Configuration:" line, look for New Relic in `php -m`: with
its extension loaded, PHPUnit was seen to loop before the first test. With the
same variables, `php -d newrelic.enabled=0 vendor/bin/phpunit --testsuite LiveSmoke`
gets past that.

It signs once with Mobile-ID and once with Smart-ID, prints each verification
code, writes both containers out for DigiDoc4, and validates them with our own
validator and with SiVa production. They are written before they are validated,
so when SiVa's bot protection refuses every attempt and the test fails, what was
paid for is still there. Two phone interactions are needed for Smart-ID:
signing addresses a device rather than a person, and learning which device costs
an authentication.

Nothing scheduled can reach it. It lives in its own test suite, which neither
`composer test` nor `composer test:integration` loads, and it refuses to run
unless `ALLKIRI_LIVE_SMOKE=1` and `ALLKIRI_MODE=live` are both set.

Until all four are recorded as done, the version stays below 1.0: an alpha, or
from `1.0.0-rc.1` a release candidate.

## Releasing, once the gates are met

```bash
# 1. The checklist is filled in, with dates and results.
$EDITOR docs/manual-testing.md

# 2. Unreleased becomes the version, with today's date, under a new empty
#    Unreleased. Point the Unreleased link at the new tag, and add a compare
#    link for the version.
$EDITOR CHANGELOG.md

# 3. The status paragraph no longer says release candidate, and the install
#    line loses its @RC.
$EDITOR README.md

# 4. Everything is green.
composer check && composer test:js
gh workflow run integration.yml

# 5. Tag it. Tags carry no "v", like the ones before.
git commit -am "release: 1.0.0" && git push
git tag -s 1.0.0 -m "1.0.0" && git push origin 1.0.0
```

Sign the tag. Packagist resolves a version to whatever the tag points at, so
the tag is what stands between this repository and everyone's `composer
install`. `git tag -s` needs a signing key GitHub knows about; with an SSH key,
`git config --global gpg.format ssh` and `git config --global user.signingkey
~/.ssh/id_ed25519.pub`, and the same public key added to GitHub under Settings,
SSH and GPG keys, as a **signing** key rather than an authentication one.
GitHub then shows the tag as Verified.

Nothing in the code is bumped. The User-Agent sent to SK, RIA and Zetes reads
the version from Composer, which takes it from the tag an application installs.

Packagist publishes the tag through the GitHub hook, which has been in place
since the repository went public.

## Before 1.0

Releases before 1.0 were alphas up to `0.9.0-alpha.1`, and are release
candidates from `1.0.0-rc.1` on. An application installs one with
`composer require vaheks/allkiri:^1.0@RC`, as the README says. The package has
been on [Packagist](https://packagist.org/packages/vaheks/allkiri) since the
repository went public on 2026-09-17, and the GitHub hook publishes every tag,
candidate or not.

`1.0.0-rc.1` is the API 1.0 will have. From it on nothing in
`tests/fixtures/public-api.txt` changes except to fix what is wrong, and a
stored format does not change at all. What an application writes against a
candidate keeps working on 1.0.0. Further candidates follow as fixes need them,
until the gates above are met and 1.0.0 is tagged.

A candidate waits for no gates, only for the same care:

1. Unreleased becomes the version in `CHANGELOG.md`, as in step 2 above.
2. `composer check && composer test:js` pass, and CI is green on the commit.
3. `git tag -s <version> -m "…"` with a title line, what the release brings and
   what 1.0 still waits for, like the tags before it. Then push the tag.

## When something is found

The repository is public, so filing an issue is publishing. Anything that could
be used against an application running this library goes in a **draft security
advisory** instead (Security, Advisories, New draft), which comes with a private
fork to fix it in. Publish the advisory with the release that carries the fix,
and put the entry under `### Security` in the changelog, naming the versions it
affects. Hardening with no way to exploit it is an ordinary issue.

Reports from outside arrive the same way; `SECURITY.md` is what tells people so.

## What runs on a schedule

`integration.yml` runs nightly and is the watch on the outside world: it
notices when the Commission rotates the certificates that sign the European
list of trusted lists, and when a demo service changes under us.

`ci.yml` runs daily, besides on every push and pull request, and is the watch
on what this library is built from. No lock file is committed, so CI installs
whatever is newest: a new advisory, or a new release of a dependency or a tool,
can break main without a commit. In December 2026 main was broken for eleven
days before a Dependabot pull request showed it. When the audit of the oldest
versions fails, the answer is a higher floor in `composer.json`.

Two things to know about both.

They are scheduled, and **GitHub disables a scheduled workflow after 60 days
with no activity in the repository**, without much of a notice. A quiet period
is exactly when nobody is watching, so check that they still run after one.

They have no failure handling of their own: a failed run is an email to whoever
last touched the cron, and nothing else. If that stops being enough, give them a
step that opens an issue — but keep the response bodies of the integration run
out of it, since they carry identity codes from the demo accounts. A download
that GitHub refused with HTTP 429 says nothing about the library; run the failed
job again.

## Versioning

Semantic versioning, with one clarification worth stating because this library
sits in front of other people's legal obligations:

**A validation verdict changing is not a breaking change.** Trusted lists
change, certificates expire, algorithms weaken, and a container that validated
last year may not this year. That is the system working.

## What the version number covers

`tests/fixtures/public-api.txt` writes the covered API down, class by class
and member by member, and `PublicApiSnapshotTest` fails on any difference from
it. A change to it is therefore a line in a review: removing or changing one is
a major release, adding one a minor release. Write it again with
`ALLKIRI_UPDATE_API=1 vendor/bin/phpunit tests/Unit/PublicApiSnapshotTest.php`
and commit it with the change.

**Everything in `Allkiri\` that is not marked `@internal`:** every class,
interface, enum, constant, method and property a caller can reach. Removing
one, changing its signature or changing what it does needs a major release;
adding one needs a minor release. The entry points, by area:

| Area | Entry points |
|---|---|
| Facade | `Allkiri` |
| Configuration | `Config\Environment`, `Config\ArrayCache` |
| Containers | `Container\AsicReader`, `AsicWriter`, `AsicContainer`, `DataFile`, `SignatureFile`, `Manifest` |
| Signing | `Signing\SigningService`, `SigningOptions`, `SignatureLevel`, `DataToBeSigned`, `SigningResult`, `Signer`, `LocalKeySigner`, `LtExtender`, `LtaExtender`, and `Xades\SignatureProfile` |
| Validation | `Validation\ContainerValidator`, `SignatureValidator`, `ValidationOptions`, `ValidationPolicy`, `FindingCodes`, the classes in `Report`, and the SiVa client in `Siva` |
| Trust | `Trust\ChainBuilder`, `CertificateChain`, the `TrustStore` implementations, `TrustAnchor`, `ServiceType`, `ServiceStatus`, and in `TrustedList` the loader, the sources and what they load |
| Mobile-ID, Smart-ID, Web eID | `Auth\AuthenticatedIdentity`; in `MobileId`, `SmartId` and `WebEid` the authenticators, signers, clients, configurations, sessions and the values they take and return |
| Crypto | `Crypto\Certificate`, `PrivateKey`, `KeyPair`, the algorithm and key types, `AlgorithmConstraints`, the OCSP and timestamp clients, and the parsed OCSP responses, timestamp tokens and CMS structures they return |
| HTTP | `Http\HttpClient`, `CurlHttpClient`, `Psr18HttpClient`, `LoggingHttpClient`, `HttpRequest`, `HttpResponse`, `UserAgent` |
| Time | `Clock\SystemClock`, `Sleeper`, `SystemSleeper` |
| Exceptions | every one; all of them implement `Exception\AllkiriException` |

**Stored JSON.** An application keeps these between two requests, or longer,
so a later minor release reads what an earlier one wrote:

- the seven sessions and prepared signatures an application restores:
  `DataToBeSigned`, `WebEidChallenge`, `WebEidSigningSession`,
  `MobileIdSession`, `MobileIdSigningSession`, `SmartIdSession` and
  `SmartIdSigningSession`. Each carries a `version`. A new shape takes a new
  version, and `fromJson()` keeps reading the older ones until the next major
  release, as `SmartIdSession` reads version 1;
- the JSON of a `ValidationReport`, which carries a `version` and leaves out
  an empty list or an unknown value rather than writing `[]` or `null`;
- the JSON of an `AuthenticatedIdentity`, which carries a `version` of its own.

A key may be added to the report or the identity in a minor release; removing
or renaming one, or changing what its value means, is major.

**Finding codes.** The codes in `FindingCodes` are covered so that an
application can branch on them. Adding one is a minor release; changing what an
existing one means is major.

**Not covered:**

- anything marked `@internal`: the ASN.1, ZIP and XML machinery, XML-DSig
  verification, the XAdES build and parse classes, building and verifying OCSP
  and timestamp requests, the trusted-list parser and verifier, the Smart-ID
  payload and status parser, and the members of covered classes that take or
  return them. `tests/Unit/PublicApiTest.php` lists the classes;
- any member that takes or returns a phpseclib type, such as
  `Certificate::publicKey()`. Each is marked `@internal`, and
  `PublicApiTest` fails if a supported one appears. allkiri 1.x runs on
  phpseclib 3 for as long as `web-eid/web-eid-authtoken-validation-php`
  requires it, and keeping phpseclib out of the covered API is what leaves it
  free to move to phpseclib 4 in a minor release after that;
- the constructors of what the library builds and hands back: the reports,
  the signing result, the parsed session statuses, the sessions and the
  prepared signature, the OCSP and timestamp results and the SiVa ones. Their
  properties are covered and may gain more in a minor release, which is why
  their constructors' parameters are not. A stored session or prepared
  signature comes back through `fromJson()`, which is covered;
- an optional constructor parameter that takes an internal class. Those exist
  so that tests can swap a collaborator, and come after every covered
  parameter;
- the wording of exception messages, finding messages and log lines. Branch on
  the exception class, its reason where it has one, and the finding code;
- validation verdicts, for the reason above.

## Adding a constructor parameter

After 1.0, a covered parameter cannot be added in the middle of a constructor,
however much it belongs there. `SigningService` gained `$ltaExtender` next to
`$ltExtender` during Phase 5 and every positional caller silently passed the
wrong argument; PHPStan caught it only because the types differed. Add it after
the last covered parameter, before any internal collaborators, or introduce a
new named constructor.
