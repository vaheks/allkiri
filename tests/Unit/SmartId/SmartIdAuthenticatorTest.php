<?php

declare(strict_types=1);

namespace Allkiri\Tests\Unit\SmartId;

use Allkiri\Crypto\HashAlgorithm;
use Allkiri\SmartId\AcspV2Payload;
use Allkiri\SmartId\CertificateLevel;
use Allkiri\SmartId\DeviceLink;
use Allkiri\SmartId\DocumentNumber;
use Allkiri\SmartId\FlowType;
use Allkiri\SmartId\Interaction;
use Allkiri\SmartId\Interactions;
use Allkiri\SmartId\InteractionType;
use Allkiri\SmartId\SemanticsIdentifier;
use Allkiri\SmartId\SmartIdAuthenticator;
use Allkiri\SmartId\SmartIdCallback;
use Allkiri\SmartId\SmartIdClient;
use Allkiri\SmartId\SmartIdEndResult;
use Allkiri\SmartId\SmartIdException;
use Allkiri\SmartId\SmartIdPoller;
use Allkiri\SmartId\SmartIdSession;
use Allkiri\SmartId\SmartIdSessionException;
use Allkiri\SmartId\SmartIdSessionStatus;
use Allkiri\SmartId\VerificationCode;
use Allkiri\Tests\Support\Clock\FrozenClock;
use Allkiri\Tests\Support\Http\MockHttpClient;
use Allkiri\Tests\Support\MobileId\NullSleeper;
use Allkiri\Tests\Support\Pki\TestPki;
use Allkiri\Tests\Support\SmartId\MockSmartIdService;
use Allkiri\Trust\ChainBuilder;
use Allkiri\Trust\InMemoryTrustStore;
use Allkiri\Trust\ServiceType;
use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

#[CoversNothing]
final class SmartIdAuthenticatorTest extends TestCase
{
    /** The identity in the test PKI's personal RSA certificate. */
    private const IDENTITY_CODE = '40504040001';

    /** Where a same-device flow returns, with the random value SK's rules ask for. */
    private const CALLBACK_URL = 'https://rp.example.test/back?value=RrKjjT4aggzu27YBddX1bQ';

    private FrozenClock $clock;

    private MockHttpClient $http;

    private MockSmartIdService $service;

    private SmartIdClient $client;

    private \Allkiri\Tests\Support\Pki\MockOcspResponder $ocsp;

    protected function setUp(): void
    {
        $this->clock = new FrozenClock('2026-03-01T10:00:00Z');
        $this->answerWith(self::signer());
    }

    /**
     * A fresh mock service that answers with this signer, and the responder
     * that its certificate names.
     *
     * The mock HTTP client keeps the first route registered for a URL, so a
     * test that wants another signer needs a client of its own.
     */
    private function answerWith(\Allkiri\Crypto\KeyPair $signer): void
    {
        $this->http = new MockHttpClient();
        $this->service = MockSmartIdService::register($this->http, $signer);
        $this->ocsp = \Allkiri\Tests\Support\Pki\MockOcspResponder::register($this->http, $this->clock);
        $this->client = new SmartIdClient($this->service->configuration(), $this->http);
    }

    private function ocspClient(): \Allkiri\Crypto\Ocsp\OcspClient
    {
        return new \Allkiri\Crypto\Ocsp\OcspClient(
            $this->http,
            $this->clock,
            nonces: new \Allkiri\Tests\Support\Crypto\FixedNonceGenerator('ocsp'),
            options: \Allkiri\Crypto\Ocsp\OcspVerificationOptions::forSigning(),
        );
    }

    /** @var array<string, \Allkiri\Crypto\KeyPair> */
    private static array $signers = [];

    /**
     * The test PKI's Smart-ID person, with the certificate policies SK puts in
     * an authentication certificate of this level.
     */
    private static function signer(CertificateLevel $level = CertificateLevel::Qualified): \Allkiri\Crypto\KeyPair
    {
        return self::$signers[$level->value] ??= \Allkiri\Tests\Support\Pki\TestCertificates::issue(TestPki::signerRsaPerson(), [
            'id-at-countryName' => 'EE',
            'id-at-commonName' => 'MARY ANN,OCONNEZ-SUSLIK TESTNUMBER',
            'id-at-givenName' => 'MARY ANN',
            'id-at-surname' => 'OCONNEZ-SUSLIK TESTNUMBER',
            'id-at-serialNumber' => 'PNOEE-' . self::IDENTITY_CODE,
        ], self::policies($level));
    }

    /**
     * @return array<string, array{mixed, bool}>
     */
    private static function policies(CertificateLevel $level): array
    {
        return ['id-ce-certificatePolicies' => [array_map(static fn(string $oid): array => ['policyIdentifier' => $oid], $level->authenticationPolicies()), false]];
    }

    /**
     * What the app would open: the session's callback URL with the secret's
     * digest and, for the mock, the verifier its user challenge is made from.
     */
    private static function callbackFor(SmartIdSession $session): SmartIdCallback
    {
        return SmartIdCallback::fromUrl(
            (string) $session->initialCallbackUrl
            . '&sessionSecretDigest=' . DeviceLink::base64Url(hash('sha256', (string) base64_decode((string) $session->sessionSecret, true), true))
            . '&userChallengeVerifier=' . rawurlencode('user-challenge-' . $session->challenge),
        );
    }

    private function authenticator(?ChainBuilder $chainBuilder = null): SmartIdAuthenticator
    {
        return new SmartIdAuthenticator($this->client, $chainBuilder ?? $this->trustedChainBuilder(), $this->ocspClient(), clock: $this->clock);
    }

    private function trustedChainBuilder(): ChainBuilder
    {
        return new ChainBuilder(InMemoryTrustStore::fromCertificates([TestPki::ca()->certificate], ServiceType::CaQc, 'test PKI'));
    }

    private static function identity(): SemanticsIdentifier
    {
        return SemanticsIdentifier::estonian(self::IDENTITY_CODE);
    }

    private static function interactions(): Interactions
    {
        return Interactions::of(Interaction::displayTextAndPin('Log in to allkiri'));
    }

    // --- notification flow --------------------------------------------------

    public function testANotificationSessionCarriesTheCodeTheServiceReturned(): void
    {
        $session = $this->authenticator()->startNotification(self::identity(), self::interactions());

        self::assertSame(SmartIdSession::TYPE_AUTHENTICATION, $session->type);
        self::assertMatchesRegularExpression('/^\d{4}$/', (string) $session->verificationCode);
        // The service derives it from the challenge, so it must agree.
        self::assertSame(VerificationCode::forData($session->challenge), $session->verificationCode);
        self::assertFalse($session->isDeviceLink());
    }

    public function testTheChallengeIsSixtyFourRandomBytesAndIsSentBase64(): void
    {
        $authenticator = $this->authenticator();
        $first = $authenticator->startNotification(self::identity(), self::interactions());
        $second = $authenticator->startNotification(self::identity(), self::interactions());

        self::assertSame(64, \strlen($first->challenge));
        self::assertNotSame($first->challenge, $second->challenge);

        $body = $this->service->lastRequestTo('/authentication/notification');
        $parameters = $body['signatureProtocolParameters'];
        self::assertIsArray($parameters);
        self::assertSame(base64_encode($second->challenge), $parameters['rpChallenge']);
        self::assertSame('rsassa-pss', $parameters['signatureAlgorithm']);
    }

    /**
     * @return iterable<string, array{\Closure(SmartIdAuthenticator, ?CertificateLevel): SmartIdSession}>
     */
    public static function waysToSignIn(): iterable
    {
        yield 'a notification' => [static fn(SmartIdAuthenticator $authenticator, ?CertificateLevel $level): SmartIdSession => $authenticator->startNotification(self::identity(), self::interactions(), $level)];
        yield 'a device link for a known person' => [static fn(SmartIdAuthenticator $authenticator, ?CertificateLevel $level): SmartIdSession => $authenticator->startDeviceLink(self::identity(), self::interactions(), $level)];
        yield 'a device link for anyone' => [static fn(SmartIdAuthenticator $authenticator, ?CertificateLevel $level): SmartIdSession => $authenticator->startAnonymous(self::interactions(), $level)];
    }

    /**
     * Smart-ID takes QSCD for a signature and refuses it for a sign-in, so an
     * application with one configuration for both could sign nobody in.
     *
     * @param \Closure(SmartIdAuthenticator, ?CertificateLevel): SmartIdSession $start
     */
    #[DataProvider('waysToSignIn')]
    public function testASignInAsksForQualifiedWhereQscdIsWanted(\Closure $start): void
    {
        $configured = new SmartIdAuthenticator(
            new SmartIdClient($this->service->configuration()->withCertificateLevel(CertificateLevel::Qscd), $this->http),
            $this->trustedChainBuilder(),
            $this->ocspClient(),
            clock: $this->clock,
        );

        foreach ([[$configured, null], [$this->authenticator(), CertificateLevel::Qscd]] as [$authenticator, $level]) {
            $session = $start($authenticator, $level);
            self::assertSame('QUALIFIED', $this->service->lastRequestTo('/authentication/')['certificateLevel']);

            $this->service->flowType = $session->isDeviceLink() ? FlowType::Qr : FlowType::Notification;
            self::assertSame(self::IDENTITY_CODE, $authenticator->poll($session)?->identityCode);
        }
    }

    public function testASuccessfulAuthenticationNamesThePerson(): void
    {
        $authenticator = $this->authenticator($this->trustedChainBuilder());
        $session = $authenticator->startNotification(self::identity(), self::interactions());

        $identity = $authenticator->poll($session);

        self::assertNotNull($identity);
        self::assertSame(self::IDENTITY_CODE, $identity->identityCode);
        self::assertSame('EE', $identity->country);
        self::assertSame('PNOEE-' . self::IDENTITY_CODE, $identity->semanticsIdentifier());
        // The new certificate profile puts the given name first in the common
        // name, so these must come from the SN and GN attributes.
        self::assertSame('MARY ANN', $identity->givenName);
        self::assertSame('OCONNEZ-SUSLIK TESTNUMBER', $identity->surname);
    }

    public function testPollingReturnsNullWhileThePersonIsStillDeciding(): void
    {
        $this->service->runningPolls = 1;
        $authenticator = $this->authenticator();
        $session = $authenticator->startNotification(self::identity(), self::interactions());

        self::assertNull($authenticator->poll($session));
        self::assertNotNull($authenticator->poll($session));
    }

    public function testBlockingAuthenticationWaitsForThePerson(): void
    {
        $this->service->runningPolls = 3;
        $authenticator = $this->authenticator($this->trustedChainBuilder());
        $session = $authenticator->startNotification(self::identity(), self::interactions());

        $identity = $authenticator->authenticate($session, new SmartIdPoller($this->client, new NullSleeper()));

        self::assertSame(self::IDENTITY_CODE, $identity->identityCode);
    }

    public function testADocumentNumberMayBeUsedInsteadOfAPerson(): void
    {
        $authenticator = $this->authenticator();
        $documentNumber = new DocumentNumber(MockSmartIdService::DOCUMENT_NUMBER);

        $session = $authenticator->startNotification($documentNumber, self::interactions());

        self::assertSame(MockSmartIdService::DOCUMENT_NUMBER, $session->documentNumber);
        self::assertStringContainsString('/document/', $this->service->received[0]['path']);
    }

    // --- device-link flow ---------------------------------------------------

    public function testAnAnonymousSessionYieldsALinkAndItsOwnCode(): void
    {
        $this->service->flowType = FlowType::Qr;
        $authenticator = $this->authenticator($this->trustedChainBuilder());

        $session = $authenticator->startAnonymous(self::interactions());

        self::assertTrue($session->isDeviceLink());
        self::assertNotNull($session->sessionSecret);
        // Nothing was pushed, so the code comes from the challenge.
        self::assertSame(VerificationCode::forData($session->challenge), $session->verificationCode);

        $configuration = $this->service->configuration();
        $link = $session->deviceLink($configuration->scheme, $configuration->relyingPartyNameBase64());
        $url = $link->url($session->sessionSecret, 0);

        self::assertStringContainsString('deviceLinkType=QR', $url);
        self::assertStringContainsString('sessionType=auth', $url);
        self::assertStringContainsString('authCode=', $url);
    }

    public function testADeviceLinkAuthenticationVerifiesWithTheCallback(): void
    {
        $this->service->flowType = FlowType::Web2App;
        $authenticator = $this->authenticator($this->trustedChainBuilder());
        $session = $authenticator->startDeviceLink(self::identity(), self::interactions(), initialCallbackUrl: self::CALLBACK_URL);

        $identity = $authenticator->poll($session, self::callbackFor($session));

        self::assertNotNull($identity);
        self::assertSame(self::IDENTITY_CODE, $identity->identityCode);
    }

    /**
     * The app signs the callback URL of a same-device flow, so the session has
     * to remember it across the two requests. It used to be sent and then
     * forgotten, and every Web2App or App2App sign-in with one was refused.
     */
    public function testAWeb2AppSignInWithACallbackUrlVerifiesAfterARestore(): void
    {
        $this->service->flowType = FlowType::Web2App;
        $authenticator = $this->authenticator();
        $session = $authenticator->startDeviceLink(self::identity(), self::interactions(), initialCallbackUrl: self::CALLBACK_URL);

        $restored = SmartIdSession::fromJson(json_encode($session, JSON_THROW_ON_ERROR));
        $identity = $authenticator->poll($restored, self::callbackFor($restored));

        self::assertSame(self::CALLBACK_URL, $restored->initialCallbackUrl);
        self::assertNotNull($identity);
        self::assertSame(self::IDENTITY_CODE, $identity->identityCode);
    }

    public function testASameDeviceAnswerWithoutTheCallbackIsRefused(): void
    {
        $this->service->flowType = FlowType::App2App;
        $authenticator = $this->authenticator();
        $session = $authenticator->startDeviceLink(self::identity(), self::interactions(), initialCallbackUrl: self::CALLBACK_URL);

        $this->expectExceptionMessage('Smart-ID answered through App2App, which needs the callback the app opened');

        $authenticator->poll($session);
    }

    /**
     * SK's callback rules, one at a time: each of these is a callback that
     * must not sign anyone in.
     *
     * @return iterable<string, array{array<string, string>, list<string>, string}> parameters to change, parameters to leave out, and the complaint
     */
    public static function refusedCallbacks(): iterable
    {
        yield 'another session\'s value' => [['value' => 'somebody-elses'], [], 'does not carry this session\'s "value" parameter'];
        yield 'no value at all' => [[], ['value'], 'does not carry this session\'s "value" parameter'];
        yield 'no session secret digest' => [[], ['sessionSecretDigest'], 'carries no sessionSecretDigest'];
        yield 'the digest of another secret' => [
            ['sessionSecretDigest' => DeviceLink::base64Url(hash('sha256', 'another secret', true))],
            [],
            'sessionSecretDigest does not match',
        ];
        yield 'the digest of the secret\'s base64 text rather than its bytes' => [
            ['sessionSecretDigest' => DeviceLink::base64Url(hash('sha256', base64_encode(str_repeat("\x2a", 32)), true))],
            [],
            'sessionSecretDigest does not match',
        ];
        yield 'no user challenge verifier' => [[], ['userChallengeVerifier'], 'carries no userChallengeVerifier'];
        yield 'another session\'s verifier' => [['userChallengeVerifier' => 'user-challenge-from-somewhere-else'], [], 'verifier from the callback does not match'];
    }

    /**
     * @param array<string, string> $changed
     * @param list<string>          $left
     */
    #[DataProvider('refusedCallbacks')]
    public function testACallbackThatDoesNotBelongToTheSessionIsRefused(array $changed, array $left, string $message): void
    {
        $this->service->flowType = FlowType::Web2App;
        $authenticator = $this->authenticator();
        $session = $authenticator->startDeviceLink(self::identity(), self::interactions(), initialCallbackUrl: self::CALLBACK_URL);
        $parameters = array_diff_key($changed + self::callbackFor($session)->parameters, array_flip($left));

        $this->expectException(SmartIdException::class);
        $this->expectExceptionMessage($message);

        $authenticator->poll($session, new SmartIdCallback($parameters));
    }

    /**
     * The digest is taken over the secret's bytes, as SK's clients take it.
     * Pinned against a value computed with OpenSSL, not with this library.
     */
    public function testTheSessionSecretDigestIsTheOneSmartIdSends(): void
    {
        $this->service->flowType = FlowType::Web2App;
        $authenticator = $this->authenticator();
        $session = $authenticator->startDeviceLink(self::identity(), self::interactions(), initialCallbackUrl: self::CALLBACK_URL);
        self::assertSame(base64_encode(str_repeat("\x2a", 32)), $session->sessionSecret, 'the mock\'s secret');

        $callback = self::callbackFor($session)->parameters;
        $callback['sessionSecretDigest'] = 'VE5izugDNwnjieWydVND0ND6jEhQIVz7YzFxfoDRrqM';

        self::assertNotNull($authenticator->poll($session, new SmartIdCallback($callback)));
    }

    public function testACallbackForASessionStartedWithoutOneIsRefused(): void
    {
        $this->service->flowType = FlowType::Qr;
        $authenticator = $this->authenticator();
        $session = $authenticator->startAnonymous(self::interactions());

        $this->expectExceptionMessage('was not started with a callback URL');

        $authenticator->poll($session, new SmartIdCallback(['sessionSecretDigest' => 'x', 'userChallengeVerifier' => 'y']));
    }

    public function testACallbackUrlThatWouldShiftTheSignedFieldsIsRefusedBeforeSmartIdIsAsked(): void
    {
        try {
            $this->authenticator()->startDeviceLink(self::identity(), self::interactions(), initialCallbackUrl: 'https://rp.example.test/back|Web2App');
            self::fail('A callback URL containing "|" was accepted');
        } catch (\Allkiri\Exception\InvalidArgumentException $exception) {
            self::assertStringContainsString('must not be empty or contain "|"', $exception->getMessage());
        }

        self::assertSame([], $this->service->received, 'nothing was sent to Smart-ID');
    }

    public function testTheVerificationCodeChoiceIsNotOfferedOnADeviceLink(): void
    {
        $authenticator = $this->authenticator();
        $interactions = Interactions::of(
            Interaction::confirmationMessageAndVerificationCodeChoice('Log in?'),
            Interaction::displayTextAndPin('Log in?'),
        );

        $session = $authenticator->startAnonymous($interactions);

        self::assertCount(1, $session->interactions->interactions);
        self::assertSame(InteractionType::DisplayTextAndPin, $session->interactions->interactions[0]->type);
    }

    // --- what the signature actually covers ---------------------------------

    /**
     * The payload names the scheme, so a signature made for the demo service
     * cannot be replayed against production or the reverse.
     */
    public function testTheSchemeIsPartOfWhatIsSigned(): void
    {
        $authenticator = $this->authenticator();
        $session = $authenticator->startNotification(self::identity(), self::interactions());
        $status = $this->client->sessionStatus($session->sessionId);

        $production = $this->service->configuration();
        $productionClient = new SmartIdClient(
            new \Allkiri\SmartId\SmartIdConfiguration($production->url, $production->relyingPartyUuid, $production->relyingPartyName, \Allkiri\SmartId\SmartIdConfiguration::SCHEME_PRODUCTION),
            $this->http,
        );

        $this->expectExceptionMessageMatches('/does not match this session/');

        (new SmartIdAuthenticator($productionClient, $this->trustedChainBuilder(), $this->ocspClient(), clock: $this->clock))->complete($session, $status);
    }

    /**
     * The interaction list is signed as a digest, so an answer cannot be
     * re-used against a session that offered different dialogues.
     */
    public function testTheInteractionsArePartOfWhatIsSigned(): void
    {
        $authenticator = $this->authenticator();
        $session = $authenticator->startNotification(self::identity(), self::interactions());
        $status = $this->client->sessionStatus($session->sessionId);

        $substituted = new SmartIdSession(
            $session->sessionId,
            $session->type,
            $session->challenge,
            Interactions::of(Interaction::displayTextAndPin('Something else entirely')),
            $session->verificationCode,
        );

        $this->expectExceptionMessageMatches('/does not match this session/');

        $authenticator->complete($substituted, $status);
    }

    public function testTheChallengeIsPartOfWhatIsSigned(): void
    {
        $authenticator = $this->authenticator();
        $session = $authenticator->startNotification(self::identity(), self::interactions());
        $status = $this->client->sessionStatus($session->sessionId);

        $substituted = new SmartIdSession(
            $session->sessionId,
            $session->type,
            random_bytes(64),
            $session->interactions,
            $session->verificationCode,
        );

        $this->expectExceptionMessageMatches('/does not match this session/');

        $authenticator->complete($substituted, $status);
    }

    /**
     * The eleven parts of the payload, in the order the protocol fixes. The
     * callback URL's place is checked against SK's own example in
     * AcspV2PayloadTest.
     */
    public function testThePayloadHasElevenPartsInTheProtocolsOrder(): void
    {
        $payload = new AcspV2Payload(
            'smart-id-demo',
            base64_encode('server'),
            base64_encode('challenge'),
            'user-challenge',
            base64_encode('DEMO'),
            null,
            'digest',
            InteractionType::DisplayTextAndPin,
            FlowType::Qr,
        );

        $parts = explode('|', $payload->bytes());

        self::assertCount(11, $parts);
        self::assertSame('smart-id-demo', $parts[0]);
        self::assertSame('ACSP_V2', $parts[1]);
        self::assertSame(base64_encode('server'), $parts[2]);
        self::assertSame(base64_encode('challenge'), $parts[3]);
        self::assertSame('user-challenge', $parts[4]);
        self::assertSame(base64_encode('DEMO'), $parts[5]);
        self::assertSame('', $parts[6], 'no brokered relying party');
        self::assertSame('digest', $parts[7]);
        self::assertSame('displayTextAndPIN', $parts[8]);
        self::assertSame('', $parts[9], 'a QR code signs no callback URL');
        self::assertSame('QR', $parts[10]);
    }

    /**
     * A deploy must not end the sign-ins in flight, so a session stored in the
     * format before the callback URL was kept still restores and completes.
     */
    public function testASessionStoredBeforeTheCallbackUrlWasKeptStillCompletes(): void
    {
        $authenticator = $this->authenticator();
        $session = $authenticator->startNotification(self::identity(), self::interactions());

        // What version 1 wrote: the same keys, without the callback URL.
        $stored = $session->jsonSerialize();
        unset($stored['initialCallbackUrl']);
        $stored['version'] = 1;
        $restored = SmartIdSession::fromArray($stored);

        self::assertNull($restored->initialCallbackUrl);
        self::assertSame($session->challenge, $restored->challenge);
        self::assertNotNull($authenticator->poll($restored));

        $stored['version'] = 3;
        $this->expectExceptionMessage('Unsupported Smart-ID session version');
        SmartIdSession::fromArray($stored);
    }

    // --- refusals -----------------------------------------------------------

    public function testACorruptSignatureIsRefused(): void
    {
        $this->service->corruptSignature = true;
        $authenticator = $this->authenticator();
        $session = $authenticator->startNotification(self::identity(), self::interactions());

        $this->expectExceptionMessageMatches('/does not match this session/');

        $authenticator->poll($session);
    }

    /**
     * @return iterable<string, array{SmartIdEndResult}>
     */
    public static function refusals(): iterable
    {
        yield 'cancelled' => [SmartIdEndResult::UserRefused];
        yield 'timed out' => [SmartIdEndResult::Timeout];
        yield 'wrong code chosen' => [SmartIdEndResult::WrongVerificationCode];
        yield 'account unusable' => [SmartIdEndResult::DocumentUnusable];
        yield 'app too old' => [SmartIdEndResult::RequiredInteractionNotSupportedByApp];
        yield 'protocol failure' => [SmartIdEndResult::ProtocolFailure];
    }

    #[DataProvider('refusals')]
    public function testEveryRefusalArrivesAsItself(SmartIdEndResult $expected): void
    {
        $this->service->endResult = $expected;
        $authenticator = $this->authenticator();
        $session = $authenticator->startNotification(self::identity(), self::interactions());

        try {
            $authenticator->poll($session);
            self::fail('Expected a SmartIdSessionException');
        } catch (SmartIdSessionException $exception) {
            self::assertSame($expected, $exception->result);
            self::assertStringContainsString($expected->message(), $exception->getMessage());
        }
    }

    public function testARefusedDialogueIsNamed(): void
    {
        $this->service->endResult = SmartIdEndResult::UserRefusedInteraction;
        $this->service->refusedInteraction = InteractionType::ConfirmationMessage;
        $authenticator = $this->authenticator();
        $session = $authenticator->startNotification(self::identity(), self::interactions());

        try {
            $authenticator->poll($session);
            self::fail('Expected a SmartIdSessionException');
        } catch (SmartIdSessionException $exception) {
            self::assertSame(InteractionType::ConfirmationMessage, $exception->refusedInteraction);
            self::assertStringContainsString('confirmationMessage', $exception->getMessage());
        }
    }

    /**
     * @return iterable<string, array{\Closure(MockSmartIdService): void, string}>
     */
    public static function unusableParameters(): iterable
    {
        yield 'salt of the wrong length' => [
            static function (MockSmartIdService $service): void {
                $service->saltLengthOverride = 20;
            },
            'salt is 20 bytes',
        ];
        yield 'mask over another hash' => [
            static function (MockSmartIdService $service): void {
                $service->maskHashOverride = HashAlgorithm::SHA512;
            },
            'mask generation function',
        ];
        yield 'wrong trailer field' => [
            static function (MockSmartIdService $service): void {
                $service->trailerFieldOverride = '0x01';
            },
            'trailer field',
        ];
    }

    #[DataProvider('unusableParameters')]
    public function testPssParametersOutsideTheProfileAreRefused(\Closure $configure, string $expected): void
    {
        $configure($this->service);
        $authenticator = $this->authenticator();
        $session = $authenticator->startNotification(self::identity(), self::interactions());

        $this->expectExceptionMessageMatches('/' . preg_quote($expected, '/') . '/');

        $authenticator->poll($session);
    }

    public function testALegacyPkcs1AnswerIsRefusedForAuthentication(): void
    {
        $this->service->legacyRsa = true;
        $authenticator = $this->authenticator();
        $session = $authenticator->startNotification(self::identity(), self::interactions());

        $this->expectExceptionMessageMatches('/signature algorithm this library does not accept/');

        $authenticator->poll($session);
    }

    public function testACertificateWeakerThanRequestedIsRefused(): void
    {
        $this->service->certificateLevel = CertificateLevel::Advanced;
        $authenticator = $this->authenticator();
        $session = $authenticator->startNotification(self::identity(), self::interactions());

        $this->expectExceptionMessageMatches('/ADVANCED certificate where QUALIFIED was requested/');

        $authenticator->poll($session);
    }

    public function testAnESealCertificateIsRefusedBecauseItNamesNoPerson(): void
    {
        $eSeal = \Allkiri\Tests\Support\Pki\TestCertificates::issue(TestPki::signerRsa(), [
            'id-at-countryName' => 'EE',
            'id-at-organizationName' => 'Allkiri OÜ',
            'id-at-commonName' => 'Allkiri test e-seal',
        ], self::policies(CertificateLevel::Qualified));
        $this->answerWith($eSeal);
        $authenticator = $this->authenticator();
        $session = $authenticator->startNotification(self::identity(), self::interactions());

        $this->expectExceptionMessageMatches('/The Smart-ID certificate does not name a person/');

        $authenticator->poll($session);
    }

    public function testALevelTheCallAsksForReplacesTheConfiguredOne(): void
    {
        // The configuration asks for QUALIFIED; this call asks for less.
        $this->answerWith(self::signer(CertificateLevel::Advanced));
        $this->service->certificateLevel = CertificateLevel::Advanced;
        $authenticator = $this->authenticator();

        $session = $authenticator->startNotification(self::identity(), self::interactions(), CertificateLevel::Advanced);

        self::assertSame(CertificateLevel::Advanced, $session->certificateLevel);
        self::assertNotNull($authenticator->poll($session));
    }

    public function testACallAskingForMoreThanTheConfigurationIsHeldToIt(): void
    {
        $configuration = $this->service->configuration();
        $this->client = new SmartIdClient(
            new \Allkiri\SmartId\SmartIdConfiguration($configuration->url, $configuration->relyingPartyUuid, $configuration->relyingPartyName, $configuration->scheme, CertificateLevel::Advanced),
            $this->http,
        );
        $this->service->certificateLevel = CertificateLevel::Advanced;
        $authenticator = $this->authenticator();
        $session = $authenticator->startNotification(self::identity(), self::interactions(), CertificateLevel::Qualified);

        $this->expectExceptionMessageMatches('/ADVANCED certificate where QUALIFIED was requested/');

        $authenticator->poll($session);
    }

    public function testAnAnswerThatDoesNotSayItsLevelIsRefused(): void
    {
        $authenticator = $this->authenticator();
        $session = $authenticator->startNotification(self::identity(), self::interactions());
        $status = $this->client->sessionStatus($session->sessionId);
        $withoutLevel = new \Allkiri\SmartId\SmartIdSessionStatus(
            $status->state,
            $status->result,
            $status->documentNumber,
            $status->signatureValue,
            $status->signatureAlgorithmName,
            $status->pssParameters,
            $status->certificate,
            null,
            $status->serverRandom,
            $status->userChallenge,
            $status->flowType,
            $status->interactionTypeUsed,
            $status->refusedInteraction,
            $status->deviceIpAddress,
            $status->signatureProtocol,
        );

        $this->expectExceptionMessage('without saying what level of certificate answered');

        $authenticator->complete($session, $withoutLevel);
    }

    public function testALevelTheCertificateDoesNotBearOutIsRefused(): void
    {
        // The committed certificate carries no certificate policies at all.
        $this->answerWith(TestPki::signerRsaPerson());
        $authenticator = $this->authenticator();
        $session = $authenticator->startNotification(self::identity(), self::interactions());

        $this->expectExceptionMessage('Smart-ID reported a QUALIFIED certificate, but the certificate lacks the policies of one: 1.3.6.1.4.1.10015.17.2, 0.4.0.2042.1.2');

        $authenticator->poll($session);
    }

    public function testAnAdvancedCertificateReportedAsQualifiedIsRefused(): void
    {
        $this->answerWith(self::signer(CertificateLevel::Advanced));
        $authenticator = $this->authenticator();
        $session = $authenticator->startNotification(self::identity(), self::interactions());

        $this->expectExceptionMessage('Smart-ID reported a QUALIFIED certificate, but the certificate lacks the policies of one');

        $authenticator->poll($session);
    }

    // --- revocation ---------------------------------------------------------

    public function testTheCertificatesRevocationStatusIsChecked(): void
    {
        $authenticator = $this->authenticator();
        $session = $authenticator->startNotification(self::identity(), self::interactions());

        $before = $this->ocsp->requests;
        self::assertNotNull($authenticator->poll($session));

        self::assertSame($before + 1, $this->ocsp->requests, 'the responder should have been asked');
    }

    public function testARevokedCertificateIsRefused(): void
    {
        $this->ocsp->revoke(self::signer()->certificate->serialNumber(), $this->clock->now()->modify('-1 day'));
        $authenticator = $this->authenticator();
        $session = $authenticator->startNotification(self::identity(), self::interactions());

        $this->expectExceptionMessage('The Smart-ID certificate has been revoked');

        $authenticator->poll($session);
    }

    public function testACertificateTheResponderDoesNotKnowIsRefused(): void
    {
        $this->ocsp->unknown(self::signer()->certificate->serialNumber());
        $authenticator = $this->authenticator();
        $session = $authenticator->startNotification(self::identity(), self::interactions());

        $this->expectExceptionMessage('The OCSP responder does not recognise the Smart-ID certificate');

        $authenticator->poll($session);
    }

    public function testRevocationCheckingCanBeTurnedOffDeliberately(): void
    {
        $this->ocsp->revoke(self::signer()->certificate->serialNumber(), $this->clock->now()->modify('-1 day'));
        $this->client = new SmartIdClient($this->service->configuration()->withoutRevocationCheck(), $this->http);
        $authenticator = $this->authenticator();
        $session = $authenticator->startNotification(self::identity(), self::interactions());

        self::assertNotNull($authenticator->poll($session));
    }

    // --- the account that answered ------------------------------------------

    public function testAnAnswerFromAnotherAccountIsRefused(): void
    {
        $authenticator = $this->authenticator();
        $session = $authenticator->startNotification(new DocumentNumber('PNOEE-40504040001-OTHR-Q'), self::interactions());

        // The type and country stay, so the two can be told apart; the person goes.
        $this->expectExceptionMessage('Smart-ID answered from account PNOEE-[redacted] but the session was started for a different one, PNOEE-[redacted]');

        $authenticator->poll($session);
    }

    public function testAnAnswerForAnotherPersonIsRefused(): void
    {
        $authenticator = $this->authenticator();
        $session = $authenticator->startNotification(SemanticsIdentifier::estonian('60001019906'), self::interactions());

        $this->expectExceptionMessage('Smart-ID answered for PNOEE-[redacted] but the session was started for a different person, PNOEE-[redacted]');

        $authenticator->poll($session);
    }

    /**
     * SK issues the authentication certificate with digitalSignature and the
     * signing one with nonRepudiation. A sign-in answered with the signing key
     * is the service answering with the wrong one.
     */
    public function testASignInAnsweredWithASigningCertificateIsRefused(): void
    {
        $this->service->authenticator = TestPki::signerRsaPerson();
        $authenticator = $this->authenticator();
        $session = $authenticator->startNotification(new DocumentNumber(MockSmartIdService::DOCUMENT_NUMBER), self::interactions());

        $this->expectExceptionMessage('Smart-ID answered with a certificate that is not for authentication');

        $authenticator->poll($session);
    }

    public function testAnAnonymousAnswerWhoseCertificateIsNotTheAccountsIsRefused(): void
    {
        $this->service->flowType = FlowType::Qr;
        $this->service->documentNumberOverride = 'PNOEE-60001019906-MOCK-Q';
        $authenticator = $this->authenticator();
        $session = $authenticator->startAnonymous(self::interactions());

        $this->expectExceptionMessage('The Smart-ID certificate belongs to PNOEE-[redacted] but the account that answered belongs to a different person, PNOEE-[redacted]');

        $authenticator->poll($session);
    }

    public function testTheLevelAndThePersonAskedForSurviveJson(): void
    {
        $session = $this->authenticator()->startNotification(self::identity(), self::interactions(), CertificateLevel::Qscd);

        $restored = SmartIdSession::fromJson(json_encode($session, JSON_THROW_ON_ERROR));

        self::assertSame(CertificateLevel::Qscd, $restored->certificateLevel);
        self::assertSame('PNOEE-' . self::IDENTITY_CODE, (string) $restored->semanticsIdentifier);
        self::assertNull($restored->documentNumber);
    }

    public function testACertificateFromAnUnknownAuthorityIsRefused(): void
    {
        $authenticator = $this->authenticator(new ChainBuilder(new InMemoryTrustStore([])));
        $session = $authenticator->startNotification(self::identity(), self::interactions());

        $this->expectExceptionMessageMatches('/does not chain to a trusted authority/');

        $authenticator->poll($session);
    }

    public function testACertificateOutsideItsValidityIsRefused(): void
    {
        $this->clock->set('2060-01-01T00:00:00Z');
        $authenticator = $this->authenticator();
        $session = $authenticator->startNotification(self::identity(), self::interactions());

        $this->expectExceptionMessageMatches('/not valid at this moment/');

        $authenticator->poll($session);
    }

    /**
     * The parser tolerates a session that signed nothing, because a certificate
     * choice looks like that. An authentication must not.
     */
    public function testAnAuthenticationWithoutASignatureIsRefused(): void
    {
        $authenticator = $this->authenticator();
        $session = $authenticator->startNotification(self::identity(), self::interactions());

        $status = new SmartIdSessionStatus(
            SmartIdSessionStatus::STATE_COMPLETE,
            result: SmartIdEndResult::Ok,
            documentNumber: new DocumentNumber(MockSmartIdService::DOCUMENT_NUMBER),
            certificate: $this->service->certificate(),
            certificateLevel: CertificateLevel::Qualified,
            signatureProtocol: AcspV2Payload::PROTOCOL,
            interactionTypeUsed: InteractionType::DisplayTextAndPin,
        );

        $this->expectExceptionMessageMatches('/does not accept for authentication/');

        $authenticator->complete($session, $status);
    }

    public function testAnAuthenticationWithoutACertificateIsRefused(): void
    {
        $authenticator = $this->authenticator();
        $session = $authenticator->startNotification(self::identity(), self::interactions());

        $status = new SmartIdSessionStatus(
            SmartIdSessionStatus::STATE_COMPLETE,
            result: SmartIdEndResult::Ok,
            documentNumber: new DocumentNumber(MockSmartIdService::DOCUMENT_NUMBER),
            signatureProtocol: AcspV2Payload::PROTOCOL,
        );

        $this->expectExceptionMessageMatches('/without returning a certificate/');

        $authenticator->complete($session, $status);
    }

    public function testASigningSessionCannotBeCompletedAsAnAuthentication(): void
    {
        $authenticator = $this->authenticator();
        $session = $authenticator->startNotification(self::identity(), self::interactions());
        $status = $this->client->sessionStatus($session->sessionId);

        $signing = new SmartIdSession($session->sessionId, SmartIdSession::TYPE_SIGNATURE, $session->challenge, $session->interactions);

        $this->expectException(SmartIdException::class);

        $authenticator->complete($signing, $status);
    }

    // --- session storage ----------------------------------------------------

    public function testASessionSurvivesJsonBetweenTwoRequests(): void
    {
        $this->service->flowType = FlowType::Qr;
        $authenticator = $this->authenticator($this->trustedChainBuilder());
        $session = $authenticator->startAnonymous(self::interactions());

        $restored = SmartIdSession::fromJson(json_encode($session, JSON_THROW_ON_ERROR));

        self::assertSame($session->sessionId, $restored->sessionId);
        self::assertSame($session->challenge, $restored->challenge);
        self::assertSame($session->interactions->encoded, $restored->interactions->encoded);
        self::assertSame($session->sessionSecret, $restored->sessionSecret);
        self::assertSame($session->sessionToken, $restored->sessionToken);

        // And it still verifies, which is the point of keeping it.
        self::assertNotNull($authenticator->poll($restored));
    }

    public function testADeviceLinkBuiltFromARestoredSessionIsIdentical(): void
    {
        $this->service->flowType = FlowType::Qr;
        $session = $this->authenticator()->startAnonymous(self::interactions());
        $restored = SmartIdSession::fromJson(json_encode($session, JSON_THROW_ON_ERROR));
        $configuration = $this->service->configuration();

        self::assertNotNull($session->sessionSecret);
        self::assertSame(
            $session->deviceLink($configuration->scheme, $configuration->relyingPartyNameBase64())->url($session->sessionSecret, 3),
            $restored->deviceLink($configuration->scheme, $configuration->relyingPartyNameBase64())->url($session->sessionSecret, 3),
        );
    }

    public function testTheBase64UrlHelperMatchesTheProtocol(): void
    {
        // No padding, and the two substituted characters.
        self::assertSame('_w', DeviceLink::base64Url("\xff"));
        self::assertSame('-_8', DeviceLink::base64Url("\xfb\xff"));
    }
}
