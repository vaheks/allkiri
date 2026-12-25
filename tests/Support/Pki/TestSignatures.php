<?php

declare(strict_types=1);

namespace Allkiri\Tests\Support\Pki;

use Allkiri\Crypto\Asn1\Oids;
use Allkiri\Crypto\HashAlgorithm;
use Allkiri\Crypto\Phpseclib;
use Allkiri\Crypto\SignatureAlgorithm;
use phpseclib3\Crypt\RSA;

/**
 * Signers for the mock OCSP responder and TSA ({@see MockOcspResponder::$sign},
 * {@see MockTsa::$sign}), for algorithms allkiri's own PrivateKey will not
 * produce.
 */
final class TestSignatures
{
    private function __construct() {}

    /**
     * sha1WithRSAEncryption or ecdsa-with-SHA1, by the key's type.
     *
     * @return \Closure(string): array{string, string} the AlgorithmIdentifier DER, and the signature over the data
     */
    public static function sha1(TestKey $key): \Closure
    {
        return static function (string $data) use ($key): array {
            $raw = $key->raw;
            if ($raw instanceof RSA\PrivateKey) {
                $signer = Phpseclib::rsaPrivate(Phpseclib::rsaPrivate($raw->withPadding(RSA::SIGNATURE_PKCS1))->withHash('sha1'));

                return [Asn1Encoders::algorithmIdentifier('1.2.840.113549.1.1.5', true), Phpseclib::string($signer->sign($data))];
            }
            $signer = Phpseclib::ecPrivate(Phpseclib::ecPrivate($raw->withSignatureFormat('ASN1'))->withHash('sha1'));

            return [Asn1Encoders::algorithmIdentifier('1.2.840.10045.4.1'), Phpseclib::string($signer->sign($data))];
        };
    }

    /**
     * RSA PKCS#1 v1.5 named only as rsaEncryption, as CMS allows: the digest is
     * the one the signer names beside it, which here is always SHA-256.
     *
     * @param string $hashName the digest really used, another one for negative tests
     *
     * @return \Closure(string): array{string, string} the AlgorithmIdentifier DER, and the signature over the data
     */
    public static function plainRsa(TestKey $key, string $hashName = 'sha256'): \Closure
    {
        return static function (string $data) use ($key, $hashName): array {
            $signer = Phpseclib::rsaPrivate(Phpseclib::rsaPrivate(Phpseclib::rsaPrivate($key->raw)->withPadding(RSA::SIGNATURE_PKCS1))->withHash($hashName));

            return [Asn1Encoders::algorithmIdentifier(Oids::RSA_ENCRYPTION, true), Phpseclib::string($signer->sign($data))];
        };
    }

    /**
     * RSASSA-PSS with SHA-256, MGF1 with SHA-256 and a 32-byte salt, from an RSA key.
     *
     * @return \Closure(string): array{string, string} the AlgorithmIdentifier DER, and the signature over the data
     */
    public static function pss(TestKey $key): \Closure
    {
        return static fn(string $data): array => [
            Asn1Encoders::pssAlgorithmIdentifier(HashAlgorithm::SHA256),
            $key->privateKey->sign(SignatureAlgorithm::PS256, $data),
        ];
    }
}
