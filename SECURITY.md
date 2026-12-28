# Security policy

This library handles authentication tokens, certificates, revocation data and
signature creation. Bugs here can let a forged login through or produce a
signature that validators reject or, worse, accept when they should not.

## Reporting a vulnerability

Please do **not** open a public issue for a security problem. Use GitHub's
private vulnerability reporting on this repository ("Security" tab, "Report a
vulnerability"). You will get an acknowledgement within a few days.

Please include a minimal reproduction: the container or token, the
configuration used, and what you expected. Test-environment material only;
never send a container signed with a real person's certificate.

## Scope

In scope: anything in `src/` and `assets/`, and the demo application under
`examples/` insofar as it demonstrates unsafe use of the library.

Out of scope: the SK ID Solutions, RIA and Zetes services themselves, the
Web eID browser components, and the `web-eid/web-eid-authtoken-validation-php`
dependency. Report those to their maintainers.

## Supported versions

The latest minor release of 1.x is supported: a fix comes as a new release of it.
No alpha and no release candidate is supported any more.

Every alpha before `0.7.0-alpha.1` carries five known flaws in how trust,
signing certificates, revocation responders and timestamp authorities are
checked. They are listed under Security in the changelog entry for
`0.7.0-alpha.1`. Every alpha before `0.8.0-alpha.1` also lets anyone who can
reach an ID card sign-in make the server request an address of their choosing
([GHSA-g8p9-743j-jg7r](https://github.com/vaheks/allkiri/security/advisories/GHSA-g8p9-743j-jg7r)),
and every alpha before `0.9.0-alpha.1` can be made to spend minutes on one
small container sent for validation, to throw where it promised a report, or
to read a ZIP differently from a streaming reader
([GHSA-wp7r-h56v-f8p4](https://github.com/vaheks/allkiri/security/advisories/GHSA-wp7r-h56v-f8p4)).
None of them will be fixed on an older tag, because none of those tags is
supported: upgrade instead.

Every release up to and including `1.0.0-rc.2` also accepts a phpseclib older
than 3.0.60, which lets one small container with an oversized RSA key hold a
process for many seconds
([GHSA-xhwq-rw23-wrqv](https://github.com/phpseclib/phpseclib/security/advisories/GHSA-xhwq-rw23-wrqv)).
Run `composer update phpseclib/phpseclib`, and check that `composer show
phpseclib/phpseclib` says 3.0.60 or newer.

Every release up to and including `1.0.0` can report a container as valid while
other software shows a different file in it
([GHSA-2g79-v36f-rq24](https://github.com/vaheks/allkiri/security/advisories/GHSA-2g79-v36f-rq24)).
Upgrade to `1.1.0` or newer.

Tags are not removed once published, so an old one stays installable. Take the
newest release rather than pinning to an exact one.
